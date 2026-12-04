// Package target validates the addresses a station is allowed to check.
//
// The rules here are the first line of defence against the station being
// abused (SSRF, scanning, internal network access). They are deliberately
// strict: domain names only, HTTP/HTTPS only, ports 80 and 443 only.
package target

import (
	"errors"
	"net"
	"net/url"
	"strconv"
	"strings"
)

var (
	ErrEmpty       = errors.New("empty address")
	ErrTooLong     = errors.New("address too long")
	ErrScheme      = errors.New("only http and https are allowed")
	ErrUserInfo    = errors.New("credentials in address are not allowed")
	ErrPort        = errors.New("only ports 80 and 443 are allowed")
	ErrIPLiteral   = errors.New("IP addresses are not allowed, use a domain name")
	ErrHost        = errors.New("invalid domain name")
	ErrInternal    = errors.New("internal or reserved domain names are not allowed")
	ErrNonASCII    = errors.New("non-ASCII domain, use the punycode form (xn--...)")
	maxAddressLen  = 2048
	forbiddenSufix = []string{".local", ".localhost", ".internal", ".localdomain", ".lan", ".home", ".corp", ".intranet", ".arpa"}
)

// Target is a validated check destination. Only the domain is kept: the path
// and query of the original address are dropped on purpose, so a station never
// requests a specific page and the server never stores one.
type Target struct {
	Scheme string
	Host   string
	Port   int
}

// URL returns the address that will be requested: scheme, host, root path.
func (t Target) URL() string {
	def := 443
	if t.Scheme == "http" {
		def = 80
	}
	if t.Port == def || t.Port == 0 {
		return t.Scheme + "://" + t.Host + "/"
	}
	return t.Scheme + "://" + net.JoinHostPort(t.Host, strconv.Itoa(t.Port)) + "/"
}

// Parse validates a user supplied address. A missing scheme means https.
func Parse(raw string) (Target, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return Target{}, ErrEmpty
	}
	if len(raw) > maxAddressLen {
		return Target{}, ErrTooLong
	}
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return Target{}, ErrHost
	}
	return FromURL(u)
}

// FromURL validates an already parsed URL (used for redirect targets too).
func FromURL(u *url.URL) (Target, error) {
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return Target{}, ErrScheme
	}
	if u.User != nil {
		return Target{}, ErrUserInfo
	}
	port := 443
	if scheme == "http" {
		port = 80
	}
	if p := u.Port(); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil || (n != 80 && n != 443) {
			return Target{}, ErrPort
		}
		port = n
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if err := ValidateHost(host); err != nil {
		return Target{}, err
	}
	return Target{Scheme: scheme, Host: host, Port: port}, nil
}

// ValidateHost accepts only plain ASCII domain names with at least one dot.
func ValidateHost(host string) error {
	if host == "" || len(host) > 253 {
		return ErrHost
	}
	if net.ParseIP(host) != nil || strings.ContainsAny(host, ":[]") {
		return ErrIPLiteral
	}
	for i := 0; i < len(host); i++ {
		if host[i] >= 0x80 {
			return ErrNonASCII
		}
	}
	if isAllDigits(host) {
		return ErrIPLiteral // e.g. 2130706433, a decimal-encoded IPv4 address
	}
	if !strings.Contains(host, ".") {
		return ErrInternal
	}
	for _, s := range forbiddenSufix {
		if strings.HasSuffix(host, s) {
			return ErrInternal
		}
	}
	labels := strings.Split(host, ".")
	for _, l := range labels {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return ErrHost
		}
		for i := 0; i < len(l); i++ {
			c := l[i]
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return ErrHost
			}
		}
	}
	// A numeric last label looks like a (possibly obfuscated) IPv4 address.
	if last := labels[len(labels)-1]; isAllDigits(last) {
		return ErrIPLiteral
	}
	return nil
}

func isAllDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return s != ""
}

var forbiddenNets = mustCIDRs(
	"0.0.0.0/8",       // "this" network
	"10.0.0.0/8",      // private
	"100.64.0.0/10",   // carrier-grade NAT
	"127.0.0.0/8",     // loopback
	"169.254.0.0/16",  // link-local, includes cloud metadata 169.254.169.254
	"172.16.0.0/12",   // private
	"192.0.0.0/24",    // IETF protocol assignments
	"192.0.2.0/24",    // documentation
	"192.168.0.0/16",  // private
	"198.18.0.0/15",   // benchmarking
	"198.51.100.0/24", // documentation
	"203.0.113.0/24",  // documentation
	"224.0.0.0/4",     // multicast
	"240.0.0.0/4",     // reserved
	"::/128",          // unspecified
	"::1/128",         // loopback
	"64:ff9b::/96",    // NAT64
	"100::/64",        // discard
	"2001:db8::/32",   // documentation
	"fc00::/7",        // unique local
	"fe80::/10",       // link-local
	"ff00::/8",        // multicast
)

func mustCIDRs(list ...string) []*net.IPNet {
	out := make([]*net.IPNet, 0, len(list))
	for _, c := range list {
		_, n, err := net.ParseCIDR(c)
		if err != nil {
			panic(err)
		}
		out = append(out, n)
	}
	return out
}

// IsForbiddenIP reports whether a station must never connect to ip.
func IsForbiddenIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if v4 := ip.To4(); v4 != nil {
		ip = v4 // also unwraps IPv4-mapped IPv6 addresses
	}
	for _, n := range forbiddenNets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}
