// Package rules matches what a check observed against provider fingerprints.
//
// Fingerprints are data, not code: they live in a JSON file so they can be
// collected, reviewed and updated without rebuilding the tool. The shipped
// default file is intentionally empty. Real fingerprints must be collected on
// real devices behind each provider, never guessed.
package rules

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"strings"
)

//go:embed default.json
var defaultJSON []byte

// Rule types.
const (
	CertIssuerContains = "cert_issuer_contains" // issuer text of the certificate seen
	RedirectHost       = "redirect_host"        // exact host of a redirect target
	TitleContains      = "title_contains"       // text in the page title (matched locally, never reported)
	DNSAnswerIn        = "dns_answer_in"        // an IP or CIDR returned by DNS
	BodyContains       = "body_contains"        // text in the first bytes of the page (matched locally, never reported)
)

type Rule struct {
	ID       string `json:"id"`
	Provider string `json:"provider"`
	Type     string `json:"type"`
	Value    string `json:"value"`
	// Verified is true only after the rule was confirmed on a real device
	// behind the provider. Unverified rules never produce a "matched" verdict.
	Verified bool   `json:"verified"`
	Note     string `json:"note,omitempty"`

	// Optional extra conditions. All must hold, so that an ordinary website
	// that merely mentions a provider cannot fake a block page.
	MaxBodyBytes      int    `json:"max_body_bytes,omitempty"`      // the page must be at most this big
	RequireCertIssuer string `json:"require_cert_issuer,omitempty"` // the certificate on the hop that served the final page must contain this
	RequirePlainHTTP  bool   `json:"require_plain_http,omitempty"`  // the final page must have been fetched without TLS
}

type Set struct {
	Version int    `json:"version"`
	Rules   []Rule `json:"rules"`
}

// Features is what a check observed. It stays on the machine.
type Features struct {
	CertIssuer    string // issuer seen on any hop of the chain
	BodyIssuer    string // issuer on the hop that served the final page
	RedirectHosts []string
	Title         string
	DNSIPs        []net.IP
	BodyHead      string // first bytes of the final page
	BodyBytes     int    // size of what was read from the final page
	PlainHTTP     bool   // the final page was fetched over http, without TLS
}

// Match is a rule that fired.
type Match struct {
	RuleID   string
	Provider string
	Verified bool
}

func Default() *Set {
	s, err := Parse(defaultJSON)
	if err != nil {
		panic(err)
	}
	return s
}

func Load(path string) (*Set, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Parse(b)
}

func Parse(b []byte) (*Set, error) {
	var s Set
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, err
	}
	for i, r := range s.Rules {
		switch r.Type {
		case CertIssuerContains, RedirectHost, TitleContains, DNSAnswerIn, BodyContains:
		default:
			return nil, fmt.Errorf("rule %d (%s): unknown type %q", i, r.ID, r.Type)
		}
		if r.ID == "" || r.Provider == "" || r.Value == "" {
			return nil, fmt.Errorf("rule %d: id, provider and value are required", i)
		}
	}
	return &s, nil
}

// Match returns the first rule that fires, preferring verified rules.
func (s *Set) Match(f Features) (Match, bool) {
	if s == nil {
		return Match{}, false
	}
	var fallback *Match
	for _, r := range s.Rules {
		if !r.matches(f) {
			continue
		}
		m := Match{RuleID: r.ID, Provider: r.Provider, Verified: r.Verified}
		if r.Verified {
			return m, true
		}
		if fallback == nil {
			fallback = &m
		}
	}
	if fallback != nil {
		return *fallback, true
	}
	return Match{}, false
}

func (r Rule) matches(f Features) bool {
	v := strings.ToLower(r.Value)
	if r.MaxBodyBytes > 0 && (f.BodyBytes == 0 || f.BodyBytes > r.MaxBodyBytes) {
		return false
	}
	if r.RequirePlainHTTP && !f.PlainHTTP {
		return false
	}
	if r.RequireCertIssuer != "" && !strings.Contains(strings.ToLower(f.BodyIssuer), strings.ToLower(r.RequireCertIssuer)) {
		return false
	}
	switch r.Type {
	case BodyContains:
		return f.BodyHead != "" && strings.Contains(strings.ToLower(f.BodyHead), v)
	case CertIssuerContains:
		return f.CertIssuer != "" && strings.Contains(strings.ToLower(f.CertIssuer), v)
	case RedirectHost:
		for _, h := range f.RedirectHosts {
			if strings.ToLower(h) == v {
				return true
			}
		}
	case TitleContains:
		return f.Title != "" && strings.Contains(strings.ToLower(f.Title), v)
	case DNSAnswerIn:
		if _, n, err := net.ParseCIDR(r.Value); err == nil {
			for _, ip := range f.DNSIPs {
				if n.Contains(ip) {
					return true
				}
			}
			return false
		}
		if want := net.ParseIP(r.Value); want != nil {
			for _, ip := range f.DNSIPs {
				if ip.Equal(want) {
					return true
				}
			}
		}
	}
	return false
}
