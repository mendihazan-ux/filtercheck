// Package check performs one automated reachability check of a domain from
// the machine it runs on, and classifies what happened.
//
// What it never does: render pages, run JavaScript, keep cookies, use a
// browser profile, save content to disk, or follow redirects to forbidden
// destinations. It reads at most MaxBody bytes and throws them away.
package check

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/mendihazan-ux/filtercheck/internal/rules"
	"github.com/mendihazan-ux/filtercheck/internal/target"
)

// Outcomes of a single hop.
const (
	OutcomeOK              = "ok"
	OutcomeDNSNXDomain     = "dns_nxdomain"
	OutcomeDNSTimeout      = "dns_timeout"
	OutcomeDNSError        = "dns_error"
	OutcomeDNSPrivate      = "dns_private_answer" // DNS answered with an internal address: typical sinkhole
	OutcomeTLSUntrusted    = "tls_untrusted_cert"
	OutcomeTLSCertError    = "tls_cert_error"
	OutcomeTLSError        = "tls_error"
	OutcomeConnReset       = "connection_reset"
	OutcomeConnRefused     = "connection_refused"
	OutcomeTimeout         = "timeout"
	OutcomeNetError        = "network_error"
	OutcomeRefusedPolicy   = "refused_by_policy"
	OutcomeRedirectRefused = "redirect_refused"
)

// Verdicts: the coarse answer. "blocked_matched" is the only verdict that
// claims a block, and only when a provider fingerprint matched.
const (
	VerdictReachable      = "reachable"
	VerdictBlockedMatched = "blocked_matched"
	VerdictBlockedSuspect = "blocked_suspected"
	VerdictInconclusive   = "inconclusive"
	VerdictRefused        = "refused"
)

type Options struct {
	Timeout      time.Duration // whole check, default 15s
	MaxBody      int64         // bytes read from a response, default 64 KiB
	MaxRedirects int           // default 3
	Rules        *rules.Set
	// Control asks a public DNS-over-HTTPS resolver whether the domain exists,
	// to tell a DNS block from a domain that simply does not exist.
	// Off by default: it sends the domain to a third party.
	Control bool

	resolver          *net.Resolver
	testAllowInternal bool // tests only: allow loopback and odd ports
	controlURL        string
}

func (o *Options) defaults() {
	if o.Timeout <= 0 {
		o.Timeout = 15 * time.Second
	}
	if o.MaxBody <= 0 {
		o.MaxBody = 64 << 10
	}
	if o.MaxRedirects <= 0 {
		o.MaxRedirects = 3
	}
	if o.controlURL == "" {
		o.controlURL = "https://cloudflare-dns.com/dns-query"
	}
}

// Hop is one request in the redirect chain.
type Hop struct {
	Host       string `json:"host"`
	Stage      string `json:"stage"` // last stage reached: dns, connect, tls, http
	Outcome    string `json:"outcome"`
	HTTPStatus int    `json:"http_status,omitempty"`
	TLSIssuer  string `json:"tls_issuer,omitempty"`
	ChainTopFP string `json:"tls_chain_top_fp,omitempty"`

	// Local only, never serialised: used for fingerprint matching and -v.
	title        string
	ips          []net.IP
	err          error
	bodyBytes    int
	contentType  string
	server       string
	snippet      string
	rawHead      string
	plain        bool // fetched over http, without TLS
	interstitial bool // tiny page that only redirects by script: typical of a filter's block page
}

// LocalDetail describes the page that answered: for showing on the volunteer's
// own screen with -v, to help collect provider fingerprints. Never serialised.
func (h Hop) LocalDetail() string {
	if h.HTTPStatus == 0 {
		return ""
	}
	return fmt.Sprintf("title=%q bytes_read=%d content_type=%q server=%q text=%q\n            raw_start=%q", h.title, h.bodyBytes, h.contentType, h.server, h.snippet, truncate(h.rawHead, 600))
}

// LocalError is the raw error text of a failed hop. It is for showing on the
// volunteer's own screen only and is never part of the JSON result.
func (h Hop) LocalError() string {
	if h.err == nil {
		return ""
	}
	return h.err.Error()
}

type Control struct {
	Used      bool  `json:"used"`
	Available bool  `json:"available"`
	Exists    *bool `json:"domain_exists,omitempty"`
}

type Result struct {
	Domain     string    `json:"domain"`
	CheckedAt  time.Time `json:"checked_at"`
	DurationMS int64     `json:"duration_ms"`
	Verdict    string    `json:"verdict"`
	Confidence string    `json:"confidence"` // high, medium, low
	Reason     string    `json:"reason"`
	Outcome    string    `json:"outcome"` // outcome of the last hop
	Hops       []Hop     `json:"hops"`
	RuleID     string    `json:"rule_id,omitempty"`
	Provider   string    `json:"rule_provider,omitempty"`
	Control    Control   `json:"control"`
}

// Run validates raw and checks it. The error is non-nil only for an address
// that is not allowed to be checked at all.
func Run(ctx context.Context, raw string, opts Options) (Result, error) {
	t, err := target.Parse(raw)
	if err != nil {
		return Result{}, err
	}
	return run(ctx, t, opts), nil
}

func run(ctx context.Context, t target.Target, opts Options) Result {
	opts.defaults()
	start := time.Now()
	ctx, cancel := context.WithTimeout(ctx, opts.Timeout)
	defer cancel()

	res := Result{Domain: t.Host, CheckedAt: start.UTC()}
	cur, curURL := t, t.URL()
	for i := 0; i <= opts.MaxRedirects; i++ {
		hop, next := fetchHop(ctx, cur, curURL, &opts)
		res.Hops = append(res.Hops, hop)
		if next == nil {
			break
		}
		nt, err := nextTarget(cur, next, opts.testAllowInternal)
		if err != nil {
			res.Hops = append(res.Hops, Hop{Host: next.Hostname(), Stage: "redirect", Outcome: OutcomeRedirectRefused})
			break
		}
		// Only the path and query are kept, to follow the redirect. The
		// scheme, host and port always come from the validated target.
		u := url.URL{Scheme: nt.Scheme, Host: hostPort(nt), Path: next.Path, RawQuery: next.RawQuery}
		if len(u.String()) > 2048 {
			res.Hops = append(res.Hops, Hop{Host: nt.Host, Stage: "redirect", Outcome: OutcomeRedirectRefused})
			break
		}
		cur, curURL = nt, u.String()
	}

	var feat rules.Features
	for i, h := range res.Hops {
		if h.TLSIssuer != "" && feat.CertIssuer == "" {
			feat.CertIssuer = h.TLSIssuer
		}
		if h.title != "" && feat.Title == "" {
			feat.Title = h.title
		}
		feat.DNSIPs = append(feat.DNSIPs, h.ips...)
		if i > 0 {
			feat.RedirectHosts = append(feat.RedirectHosts, h.Host)
		}
		if h.HTTPStatus != 0 {
			// The final page that answered is the one that can be a block page.
			feat.BodyHead, feat.BodyBytes, feat.PlainHTTP = h.rawHead, h.bodyBytes, h.plain
			feat.BodyIssuer = h.TLSIssuer
		}
	}
	if m, ok := opts.Rules.Match(feat); ok {
		res.RuleID, res.Provider = m.RuleID, m.Provider
		if m.Verified {
			res.Verdict, res.Confidence, res.Reason = VerdictBlockedMatched, "medium", "provider fingerprint matched"
		}
	}

	first := res.Hops[0]
	if opts.Control && isDNSOutcome(first.Outcome) {
		res.Control = queryControl(ctx, t.Host, &opts)
	}
	if res.Verdict == "" {
		res.Verdict, res.Confidence, res.Reason = decide(res)
	}
	res.Outcome = res.Hops[len(res.Hops)-1].Outcome
	res.DurationMS = time.Since(start).Milliseconds()
	return res
}

func isDNSOutcome(o string) bool {
	return o == OutcomeDNSNXDomain || o == OutcomeDNSError || o == OutcomeDNSPrivate || o == OutcomeDNSTimeout
}

// decide turns hop outcomes into a verdict. It is conservative: anything that
// could also be an ordinary network or site failure stays "inconclusive".
func decide(res Result) (verdict, confidence, reason string) {
	first := res.Hops[0]
	last := res.Hops[len(res.Hops)-1]
	switch {
	case first.Outcome == OutcomeRefusedPolicy:
		return VerdictRefused, "high", "destination refused by safety policy"
	case last.Outcome == OutcomeOK && last.HTTPStatus >= 300 && last.HTTPStatus < 400:
		return VerdictInconclusive, "low", "redirect chain did not end within the limit"
	case last.Outcome == OutcomeOK && last.interstitial:
		return VerdictBlockedSuspect, "low", "tiny page that only redirects by script, typical of a filter's block page (provider not recognised)"
	case last.Outcome == OutcomeOK:
		if last.HTTPStatus >= 200 && last.HTTPStatus < 400 {
			return VerdictReachable, "medium", "a page answered; its content was not compared with a control, and a filter's block page can also answer 200"
		}
		if strings.Contains(strings.ToLower(last.server), "cloudflare") && (last.HTTPStatus == 403 || last.HTTPStatus == 429 || last.HTTPStatus == 503) {
			return VerdictInconclusive, "low", "the site's own bot protection (Cloudflare) answered; this says nothing about the filter"
		}
		return VerdictInconclusive, "low", "page answered with an error status, which may come from the site itself"
	case first.Outcome == OutcomeDNSPrivate:
		return VerdictBlockedSuspect, "low", "DNS answered with an internal address, typical of a DNS block"
	case first.Outcome == OutcomeDNSNXDomain && res.Control.Exists != nil:
		if *res.Control.Exists {
			return VerdictBlockedSuspect, "medium", "DNS says the domain does not exist, public resolver says it does"
		}
		return VerdictInconclusive, "high", "domain does not exist"
	case first.Outcome == OutcomeTLSUntrusted:
		return VerdictInconclusive, "low", "certificate not trusted on this machine: a filter certificate may be missing, or the site is broken"
	default:
		return VerdictInconclusive, "low", "no clear sign of a block; repeat from another station before concluding anything"
	}
}

func nextTarget(from target.Target, loc *url.URL, allowInternal bool) (target.Target, error) {
	if allowInternal {
		// Tests only: keep the host and port of the test server.
		return target.Target{Scheme: loc.Scheme, Host: loc.Hostname(), Port: portOf(loc)}, nil
	}
	return target.FromURL(loc)
}

func hostPort(t target.Target) string {
	def := 443
	if t.Scheme == "http" {
		def = 80
	}
	if t.Port == def || t.Port == 0 {
		return t.Host
	}
	return net.JoinHostPort(t.Host, strconv.Itoa(t.Port))
}

func portOf(u *url.URL) int {
	if p := u.Port(); p != "" {
		n := 0
		for _, c := range p {
			n = n*10 + int(c-'0')
		}
		return n
	}
	if u.Scheme == "http" {
		return 80
	}
	return 443
}

var errForbiddenDest = errors.New("destination not allowed")

var titleRe = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)
var spaceRe = regexp.MustCompile(`\s+`)

func fetchHop(ctx context.Context, t target.Target, reqURL string, o *Options) (Hop, *url.URL) {
	hop := Hop{Host: t.Host, Stage: "dns", plain: t.Scheme == "http"}

	resolver := o.resolver
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	addrs, err := resolver.LookupIPAddr(ctx, t.Host)
	if err != nil {
		hop.err = err
		hop.Outcome = classify(err, hop.Stage)
		return hop, nil
	}
	if len(addrs) == 0 {
		hop.Outcome = OutcomeDNSNXDomain
		return hop, nil
	}
	for _, a := range addrs {
		hop.ips = append(hop.ips, a.IP)
	}
	if !o.testAllowInternal {
		for _, ip := range hop.ips {
			if target.IsForbiddenIP(ip) {
				hop.Outcome = OutcomeDNSPrivate
				return hop, nil // never connect to it
			}
		}
	}

	guard := func(network, address string, _ syscall.RawConn) error {
		if o.testAllowInternal {
			return nil
		}
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return errForbiddenDest
		}
		if (port != "80" && port != "443") || target.IsForbiddenIP(net.ParseIP(host)) {
			return errForbiddenDest
		}
		return nil
	}
	dialer := &net.Dialer{Timeout: 8 * time.Second, Control: guard, Resolver: resolver}
	tr := &http.Transport{
		Proxy:                 nil, // see README: system proxy settings are not used
		DialContext:           dialer.DialContext,
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout:   8 * time.Second,
		ResponseHeaderTimeout: 8 * time.Second,
		DisableKeepAlives:     true,
		DisableCompression:    true,
		TLSNextProto:          map[string]func(string, *tls.Conn) http.RoundTripper{}, // HTTP/1.1 only
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{
		Transport:     tr, // no cookie jar: nothing is kept between requests
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}

	trace := &httptrace.ClientTrace{
		ConnectStart:      func(string, string) { hop.Stage = "connect" },
		TLSHandshakeStart: func() { hop.Stage = "tls" },
		GotFirstResponseByte: func() {
			hop.Stage = "http"
		},
	}
	req, _ := http.NewRequestWithContext(httptrace.WithClientTrace(ctx, trace), http.MethodGet, reqURL, nil)
	req.Header.Set("User-Agent", "FilterCheck/0.1 (+https://github.com/mendihazan-ux/filtercheck)")
	req.Header.Set("Accept", "text/html,*/*;q=0.5")

	resp, err := client.Do(req)
	if err != nil {
		hop.err = err
		hop.Outcome = classify(err, hop.Stage)
		return hop, nil
	}
	defer resp.Body.Close()
	hop.Outcome = OutcomeOK
	hop.HTTPStatus = resp.StatusCode
	if resp.TLS != nil && len(resp.TLS.PeerCertificates) > 0 {
		leaf := resp.TLS.PeerCertificates[0]
		hop.TLSIssuer = strings.Join(append(append([]string{}, leaf.Issuer.Organization...), leaf.Issuer.CommonName), " ")
		hop.TLSIssuer = strings.TrimSpace(hop.TLSIssuer)
		top := resp.TLS.PeerCertificates[len(resp.TLS.PeerCertificates)-1]
		sum := sha256.Sum256(top.RawSubjectPublicKeyInfo)
		hop.ChainTopFP = hex.EncodeToString(sum[:8])
	}

	body, _ := io.ReadAll(io.LimitReader(resp.Body, o.MaxBody)) // read and discard
	hop.bodyBytes = len(body)
	hop.contentType = resp.Header.Get("Content-Type")
	hop.server = resp.Header.Get("Server")
	hop.snippet = textSnippet(body)
	hop.interstitial = looksLikeInterstitial(body, hop.snippet)
	if len(body) > 2048 {
		hop.rawHead = string(body[:2048])
	} else {
		hop.rawHead = string(body)
	}
	if m := titleRe.FindSubmatch(body); m != nil {
		title := spaceRe.ReplaceAllString(strings.TrimSpace(string(m[1])), " ")
		if r := []rune(title); len(r) > 200 {
			title = string(r[:200])
		}
		hop.title = title
	}

	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		if loc, err := resp.Location(); err == nil {
			return hop, loc
		}
	}
	return hop, nil
}

var redirectScriptRe = regexp.MustCompile(`(?i)(window\.location|document\.location|location\.href|location\.replace)\s*[=(]|http-equiv\s*=\s*["']?refresh`)

// looksLikeInterstitial reports a tiny page with no visible text whose only job
// is to redirect. Filters often answer blocked requests this way, with HTTP 200.
// It is a hint, never proof: ordinary sites can also redirect by script.
func looksLikeInterstitial(body []byte, text string) bool {
	return len(body) > 0 && len(body) <= 2048 && len([]rune(text)) < 40 && redirectScriptRe.Match(body)
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

var tagRe = regexp.MustCompile(`(?is)<(script|style)[^>]*>.*?</(script|style)>|<[^>]+>`)

// textSnippet returns the first 200 characters of visible text. Local only.
func textSnippet(body []byte) string {
	t := spaceRe.ReplaceAllString(strings.TrimSpace(tagRe.ReplaceAllString(string(body), " ")), " ")
	if r := []rune(t); len(r) > 200 {
		t = string(r[:200])
	}
	return t
}

// classify maps a Go error to an outcome using what we know about the stage.
func classify(err error, stage string) string {
	var dnsErr *net.DNSError
	var unknownAuth x509UnknownAuthority
	switch {
	case errors.Is(err, errForbiddenDest):
		return OutcomeRefusedPolicy
	case errors.As(err, &dnsErr):
		switch {
		case dnsErr.IsNotFound:
			return OutcomeDNSNXDomain
		case dnsErr.IsTimeout:
			return OutcomeDNSTimeout
		}
		return OutcomeDNSError
	case errors.As(err, &unknownAuth):
		return OutcomeTLSUntrusted
	case isCertError(err):
		return OutcomeTLSCertError
	case errors.Is(err, syscall.ECONNRESET):
		return OutcomeConnReset
	case errors.Is(err, syscall.ECONNREFUSED):
		return OutcomeConnRefused
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() || errors.Is(err, context.DeadlineExceeded) {
		return OutcomeTimeout
	}
	if stage == "tls" {
		return OutcomeTLSError
	}
	return OutcomeNetError
}
