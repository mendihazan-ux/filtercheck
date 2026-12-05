package check

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/mendihazan-ux/filtercheck/internal/rules"
	"github.com/mendihazan-ux/filtercheck/internal/target"
)

func srvTarget(t *testing.T, s *httptest.Server) target.Target {
	t.Helper()
	u, err := url.Parse(s.URL)
	if err != nil {
		t.Fatal(err)
	}
	return target.Target{Scheme: u.Scheme, Host: u.Hostname(), Port: portOf(u)}
}

func testOpts() Options { return Options{Timeout: 3 * time.Second, testAllowInternal: true} }

func TestReachable(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Cookie") != "" {
			t.Error("a cookie was sent")
		}
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte("<html><title>Hello</title></html>"))
	}))
	defer s.Close()
	res := run(context.Background(), srvTarget(t, s), testOpts())
	if res.Verdict != VerdictReachable || res.Outcome != OutcomeOK || res.Confidence != "medium" {
		t.Fatalf("got %+v", res)
	}
}

func TestBodyIsCapped(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(strings.Repeat("x", 5<<20)))
	}))
	defer s.Close()
	o := testOpts()
	o.MaxBody = 1024
	res := run(context.Background(), srvTarget(t, s), o)
	if res.Verdict != VerdictReachable {
		t.Fatalf("got %+v", res)
	}
}

func TestErrorStatusIsInconclusive(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "no", http.StatusForbidden)
	}))
	defer s.Close()
	res := run(context.Background(), srvTarget(t, s), testOpts())
	if res.Verdict != VerdictInconclusive {
		t.Fatalf("a 403 must not count as a block: %+v", res)
	}
}

func TestRedirectToBlockPageMatchesVerifiedRule(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/blocked", http.StatusFound)
	})
	mux.HandleFunc("/blocked", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("<title>  Access   Denied by TestFilter </title>"))
	})
	s := httptest.NewServer(mux)
	defer s.Close()

	set, err := rules.Parse([]byte(`{"version":1,"rules":[{"id":"t1","provider":"testfilter","type":"title_contains","value":"denied by testfilter","verified":true}]}`))
	if err != nil {
		t.Fatal(err)
	}
	o := testOpts()
	o.Rules = set
	res := run(context.Background(), srvTarget(t, s), o)
	if res.Verdict != VerdictBlockedMatched || res.RuleID != "t1" || res.Provider != "testfilter" {
		t.Fatalf("got %+v", res)
	}
	if len(res.Hops) != 2 {
		t.Fatalf("want 2 hops, got %d", len(res.Hops))
	}
	// The page title must never appear in the serialised result.
	b, _ := json.Marshal(res)
	if strings.Contains(strings.ToLower(string(b)), "denied") {
		t.Fatalf("page content leaked into JSON: %s", b)
	}
}

func TestUnverifiedRuleDoesNotClaimBlock(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("<title>blockme</title>"))
	}))
	defer s.Close()
	set, _ := rules.Parse([]byte(`{"version":1,"rules":[{"id":"u1","provider":"p","type":"title_contains","value":"blockme","verified":false}]}`))
	o := testOpts()
	o.Rules = set
	res := run(context.Background(), srvTarget(t, s), o)
	if res.Verdict == VerdictBlockedMatched {
		t.Fatalf("unverified rule must not produce a matched verdict: %+v", res)
	}
	if res.RuleID != "u1" {
		t.Fatalf("rule should still be reported for review: %+v", res)
	}
}

func TestUntrustedCertificate(t *testing.T) {
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer s.Close()
	res := run(context.Background(), srvTarget(t, s), testOpts())
	if res.Outcome != OutcomeTLSUntrusted || res.Verdict != VerdictInconclusive {
		t.Fatalf("got %+v", res)
	}
}

func TestConnectionRefused(t *testing.T) {
	s := httptest.NewServer(http.NotFoundHandler())
	tg := srvTarget(t, s)
	s.Close() // port is now closed
	res := run(context.Background(), tg, testOpts())
	if res.Outcome != OutcomeConnRefused {
		t.Fatalf("got %+v", res)
	}
}

func TestTimeout(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(2 * time.Second)
	}))
	defer s.Close()
	o := testOpts()
	o.Timeout = 300 * time.Millisecond
	res := run(context.Background(), srvTarget(t, s), o)
	if res.Outcome != OutcomeTimeout {
		t.Fatalf("got %+v", res)
	}
}

func TestInternalAnswerIsNeverContacted(t *testing.T) {
	hit := false
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hit = true }))
	defer s.Close()
	// "localhost" resolves to a loopback address: the safety policy must stop
	// before any connection is made.
	res := run(context.Background(), target.Target{Scheme: "http", Host: "localhost", Port: 80}, Options{Timeout: 3 * time.Second})
	if res.Outcome != OutcomeDNSPrivate || res.Verdict != VerdictBlockedSuspect || res.Confidence != "low" {
		t.Fatalf("got %+v", res)
	}
	if hit {
		t.Fatal("connected to an internal address")
	}
}

func TestRunRejectsForbiddenInput(t *testing.T) {
	for _, in := range []string{"http://127.0.0.1", "localhost", "http://example.com:8080", "ftp://example.com"} {
		if _, err := Run(context.Background(), in, Options{}); err == nil {
			t.Errorf("Run(%q) should be rejected", in)
		}
	}
}

func TestRedirectToForbiddenTargetRefused(t *testing.T) {
	for _, loc := range []string{"http://127.0.0.1/", "http://169.254.169.254/", "ftp://example.com/", "http://example.com:8080/", "http://intranet/"} {
		u, _ := url.Parse(loc)
		if _, err := nextTarget(target.Target{}, u, false); err == nil {
			t.Errorf("redirect to %s must be refused", loc)
		}
	}
}

func TestControlDistinguishesDNSBlockFromMissingDomain(t *testing.T) {
	doh := func(status int, answers string) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/dns-json")
			w.Write([]byte(`{"Status":` + itoa(status) + `,"Answer":` + answers + `}`))
		}))
	}
	exists := doh(0, `[{"type":1}]`)
	defer exists.Close()
	missing := doh(3, `[]`)
	defer missing.Close()

	nx := Result{Hops: []Hop{{Outcome: OutcomeDNSNXDomain}}}

	o := Options{controlURL: exists.URL}
	nx.Control = queryControl(context.Background(), "example.com", &o)
	if v, _, _ := decide(nx); v != VerdictBlockedSuspect {
		t.Errorf("control says exists: want blocked_suspected, got %s", v)
	}

	o = Options{controlURL: missing.URL}
	nx.Control = queryControl(context.Background(), "example.com", &o)
	if v, _, _ := decide(nx); v != VerdictInconclusive {
		t.Errorf("control says missing: want inconclusive, got %s", v)
	}

	o = Options{controlURL: "http://127.0.0.1:1"}
	nx.Control = queryControl(context.Background(), "example.com", &o)
	if nx.Control.Available {
		t.Error("unreachable control must be reported unavailable")
	}
	if v, _, _ := decide(nx); v != VerdictInconclusive {
		t.Errorf("no control: want inconclusive, got %s", v)
	}
}

func itoa(n int) string { return string(rune('0' + n)) }

func TestRedirectLoopEndsInconclusive(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/again", http.StatusFound)
	}))
	defer s.Close()
	res := run(context.Background(), srvTarget(t, s), testOpts())
	if res.Verdict != VerdictInconclusive || len(res.Hops) != 4 {
		t.Fatalf("got verdict %s with %d hops", res.Verdict, len(res.Hops))
	}
}

func TestBlockPageInBodyMatchesVerifiedRule(t *testing.T) {
	page := `<html><body><script>window.location="https://safepage.example-filter.test/?a=block"</script></body></html>`
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte(page)) // HTTP 200, like the real filter
	}))
	defer s.Close()
	set, _ := rules.Parse([]byte(`{"version":1,"rules":[{"id":"b1","provider":"examplefilter","type":"body_contains","value":"safepage.example-filter.test","verified":true,"max_body_bytes":2048}]}`))
	o := testOpts()
	o.Rules = set
	res := run(context.Background(), srvTarget(t, s), o)
	if res.Verdict != VerdictBlockedMatched || res.Provider != "examplefilter" {
		t.Fatalf("a block page answered with 200 must be recognised: %+v", res)
	}
	b, _ := json.Marshal(res)
	if strings.Contains(string(b), "safepage") {
		t.Fatalf("page content leaked into JSON: %s", b)
	}
}

func TestUnknownBlockPageLooksSuspicious(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`<html><body><script>try{window.location="https://block.unknown-filter.test/?x=1";}catch(e){}</script></body></html>`))
	}))
	defer s.Close()
	res := run(context.Background(), srvTarget(t, s), testOpts())
	if res.Verdict != VerdictBlockedSuspect || res.Confidence != "low" || res.Provider != "" {
		t.Fatalf("an unrecognised tiny redirect page should be a low-confidence suspicion: %+v", res)
	}
}

func TestOrdinaryPageIsNotAnInterstitial(t *testing.T) {
	page := `<html><head><title>News</title></head><body><h1>Today</h1><p>` + strings.Repeat("real article text ", 30) + `</p><script>window.location.hash="x"</script></body></html>`
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(page)) }))
	defer s.Close()
	res := run(context.Background(), srvTarget(t, s), testOpts())
	if res.Verdict != VerdictReachable {
		t.Fatalf("a normal page with visible text must stay reachable: %+v", res)
	}
}

func TestCloudflareChallengeIsNotAFilterBlock(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "cloudflare")
		w.WriteHeader(http.StatusForbidden)
		w.Write([]byte("<title>Just a moment...</title>"))
	}))
	defer s.Close()
	res := run(context.Background(), srvTarget(t, s), testOpts())
	if res.Verdict != VerdictInconclusive || !strings.Contains(res.Reason, "Cloudflare") {
		t.Fatalf("got %+v", res)
	}
}
