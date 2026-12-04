package target

import (
	"errors"
	"net"
	"testing"
)

func TestParse(t *testing.T) {
	ok := []struct{ in, url string }{
		{"example.com", "https://example.com/"},
		{"  Example.COM  ", "https://example.com/"},
		{"http://example.com/some/path?x=1", "http://example.com/"},
		{"https://sub.example.co.il:443/a", "https://sub.example.co.il/"},
		{"http://example.com:80", "http://example.com/"},
		{"example.com.", "https://example.com/"},
	}
	for _, c := range ok {
		got, err := Parse(c.in)
		if err != nil {
			t.Errorf("Parse(%q) error: %v", c.in, err)
			continue
		}
		if got.URL() != c.url {
			t.Errorf("Parse(%q) = %s, want %s", c.in, got.URL(), c.url)
		}
	}

	bad := []struct {
		in  string
		err error
	}{
		{"", ErrEmpty},
		{"ftp://example.com", ErrScheme},
		{"file:///etc/passwd", ErrScheme},
		{"gopher://example.com", ErrScheme},
		{"http://user:pw@example.com", ErrUserInfo},
		{"http://example.com:8080", ErrPort},
		{"https://example.com:22", ErrPort},
		{"http://127.0.0.1", ErrIPLiteral},
		{"http://[::1]/", ErrIPLiteral},
		{"http://169.254.169.254/latest/meta-data", ErrIPLiteral},
		{"http://2130706433/", ErrIPLiteral},
		{"http://0x7f.1/", ErrIPLiteral},
		{"localhost", ErrInternal},
		{"router.local", ErrInternal},
		{"intranet", ErrInternal},
		{"metadata.internal", ErrInternal},
		{"bad_name.com", ErrHost},
		{"-bad.com", ErrHost},
		{"exa mple.com", ErrHost},
		{"דוגמה.co.il", ErrNonASCII},
	}
	for _, c := range bad {
		_, err := Parse(c.in)
		if !errors.Is(err, c.err) {
			t.Errorf("Parse(%q) error = %v, want %v", c.in, err, c.err)
		}
	}
}

func TestIsForbiddenIP(t *testing.T) {
	forbidden := []string{
		"127.0.0.1", "10.1.2.3", "172.16.0.1", "172.31.255.255", "192.168.1.1",
		"169.254.169.254", "100.64.0.1", "0.0.0.0", "224.0.0.1", "240.0.0.1",
		"::1", "::", "fe80::1", "fc00::1", "fd12:3456::1", "::ffff:127.0.0.1", "::ffff:10.0.0.1",
	}
	for _, s := range forbidden {
		if !IsForbiddenIP(net.ParseIP(s)) {
			t.Errorf("%s should be forbidden", s)
		}
	}
	allowed := []string{"1.1.1.1", "8.8.8.8", "93.184.216.34", "172.32.0.1", "2606:4700:4700::1111"}
	for _, s := range allowed {
		if IsForbiddenIP(net.ParseIP(s)) {
			t.Errorf("%s should be allowed", s)
		}
	}
	if !IsForbiddenIP(nil) {
		t.Error("nil must be forbidden")
	}
}
