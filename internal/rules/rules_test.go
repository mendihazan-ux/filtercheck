package rules

import (
	"net"
	"testing"
)

func TestDefaultIsEmptyAndValid(t *testing.T) {
	if n := len(Default().Rules); n != 0 {
		t.Fatalf("default rule set must ship empty, has %d rules", n)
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
