package rules

import (
	"net"
	"strings"
	"testing"
)

func TestDefaultRulesAreDocumentedAndAnonymous(t *testing.T) {
	for _, r := range Default().Rules {
		if r.Note == "" {
			t.Errorf("rule %s has no note saying where it was observed", r.ID)
		}
		for _, bad := range []string{"user_id", "sigid", "565"} {
			if strings.Contains(strings.ToLower(r.Value+r.Note), bad) {
				t.Errorf("rule %s contains an account identifier (%s)", r.ID, bad)
			}
		}
	}
}

func TestEtrogBlockPageRule(t *testing.T) {
	page := `<html><head></head><body><script type="text/javascript">try{window.location="https://safepage.etrog.net.il/?a=block/block1&url=x";}catch(e){}</script></body></html>`
	f := Features{BodyIssuer: "Netspark www.netspark.com", BodyHead: page, BodyBytes: len(page)}
	m, ok := Default().Match(f)
	if !ok || m.Provider != "etrog" || !m.Verified {
		t.Fatalf("block page not matched: %+v ok=%v", m, ok)
	}

	// A big ordinary page that mentions the same text must not match.
	f.BodyBytes = 50000
	if _, ok := Default().Match(f); ok {
		t.Error("a large page must not match the block page rule")
	}
	// Same page without the filter's certificate must not match.
	f.BodyBytes = len(page)
	f.BodyIssuer = "DigiCert Inc"
	if _, ok := Default().Match(f); ok {
		t.Error("the block page rule must require the filter certificate")
	}
}

func TestParseRejectsBadRules(t *testing.T) {
	for _, in := range []string{
		`{"rules":[{"id":"a","provider":"p","type":"nope","value":"x"}]}`,
		`{"rules":[{"id":"","provider":"p","type":"title_contains","value":"x"}]}`,
		`not json`,
	} {
		if _, err := Parse([]byte(in)); err == nil {
			t.Errorf("Parse(%s) should fail", in)
		}
	}
}

func TestMatch(t *testing.T) {
	s, err := Parse([]byte(`{"rules":[
	 {"id":"issuer","provider":"A","type":"cert_issuer_contains","value":"AcmeFilter","verified":true},
	 {"id":"host","provider":"B","type":"redirect_host","value":"block.example.net","verified":true},
	 {"id":"ip","provider":"C","type":"dns_answer_in","value":"10.9.0.0/16","verified":true},
	 {"id":"draft","provider":"D","type":"title_contains","value":"draft","verified":false}
	]}`))
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		f    Features
		want string
	}{
		{"issuer", Features{CertIssuer: "ACMEFILTER Root CA"}, "issuer"},
		{"redirect", Features{RedirectHosts: []string{"Block.Example.net"}}, "host"},
		{"dns", Features{DNSIPs: []net.IP{net.ParseIP("10.9.3.4")}}, "ip"},
		{"unverified only", Features{Title: "a draft page"}, "draft"},
		{"none", Features{Title: "hello", CertIssuer: "DigiCert"}, ""},
	}
	for _, c := range cases {
		m, ok := s.Match(c.f)
		if c.want == "" {
			if ok {
				t.Errorf("%s: unexpected match %v", c.name, m)
			}
			continue
		}
		if !ok || m.RuleID != c.want {
			t.Errorf("%s: got %v ok=%v, want %s", c.name, m, ok, c.want)
		}
	}
	if m, _ := s.Match(Features{Title: "draft"}); m.Verified {
		t.Error("draft rule must not be reported as verified")
	}
}

func TestEtrogBlockPageOverPlainHTTP(t *testing.T) {
	page := `<html><body><script>window.location="https://safepage.etrog.net.il/?a=block/block1";</script></body></html>`
	f := Features{BodyHead: page, BodyBytes: len(page), PlainHTTP: true}
	if m, ok := Default().Match(f); !ok || m.Provider != "etrog" {
		t.Fatalf("plain http block page not matched: %+v ok=%v", m, ok)
	}
	// Over https the same page without the filter certificate must not match.
	f.PlainHTTP = false
	if _, ok := Default().Match(f); ok {
		t.Error("https page without the filter certificate must not match")
	}
}

// Regression: youtube.com redirects (Google certificate) to www.youtube.com, where
// the filter answers with its block page (filter certificate). The certificate
// requirement must look at the hop that served the page, not the first hop.
func TestBlockPageAfterRedirectUsesFinalHopCertificate(t *testing.T) {
	page := `<html><body><script>window.location="https://safepage.etrog.net.il/?a=block/block1";</script></body></html>`
	f := Features{
		CertIssuer: "Google Trust Services WE2",
		BodyIssuer: "Netspark www.netspark.com",
		BodyHead:   page,
		BodyBytes:  len(page),
	}
	if m, ok := Default().Match(f); !ok || m.Provider != "etrog" {
		t.Fatalf("block page after a redirect not matched: %+v ok=%v", m, ok)
	}
}
