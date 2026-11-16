package server

import (
	"errors"
	"strings"
	"testing"
)

func TestNormalizeHostnameValid(t *testing.T) {
	cases := []struct{ in, want string }{
		{"example.com", "example.com"},
		{"Example.COM", "example.com"},
		{"localhost", "localhost"},
		{"my-host", "my-host"},
		{"a.b.c.d.e.f", "a.b.c.d.e.f"},
		{"  example.com  ", "example.com"},
		{"192.168.1.10", "192.168.1.10"},
		{"0.0.0.0", "0.0.0.0"},
		{"2001:db8::1", "2001:db8::1"},
		{"2001:0DB8::0001", "2001:db8::1"},
		{"[2001:db8::1]", "2001:db8::1"},
		{"::1", "::1"},
		{"[::1]", "::1"},
		{"xn--85x722f.example.org", "xn--85x722f.example.org"}, // punycode ASCII is fine
	}
	for _, c := range cases {
		got, err := NormalizeHostname(c.in)
		if err != nil {
			t.Errorf("NormalizeHostname(%q): %v", c.in, err)
			continue
		}
		if got != c.want {
			t.Errorf("NormalizeHostname(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestNormalizeHostnameInvalid(t *testing.T) {
	cases := map[string]string{
		"empty":              "",
		"whitespace only":    "   ",
		"host:port":          "example.com:22",
		"ipv4:port":          "192.168.1.10:2222",
		"bracketed ipv4":     "[192.168.1.10]",
		"empty bracket":      "[]",
		"unbalanced bracket": "[example.com",
		"url":                "http://example.com",
		"url https":          "https://example.com/path",
		"path":               "/etc/hosts",
		"query":              "example.com?x=1",
		"fragment":           "example.com#frag",
		"userinfo":           "root@example.com",
		"slash":              "exa/mple.com",
		"backslash":          `exa\mple.com`,
		"space inside":       "exa mple.com",
		"colon space":        "exa:mple.com",
		"percent":            "exa%mple.com",
		"underscore":         "my_host",
		"plus":               "my+host",
		"non-ascii":          "exämple.com",
		"unicode idn":        "münchen.de",
		"pseudo ipv4 long":   "999.1.1.1",
		"pseudo ipv4 short":  "10.0.0",
		"pseudo ipv4 empty":  "10..1",
		"pseudo ipv4 five":   "1.2.3.4.5",
		"leading hyphen":     "-example.com",
		"trailing hyphen":    "example.com-",
		"label hyphen":       "ex-ample.-com",
		"double dot":         "example..com",
		"leading dot":        ".example.com",
		"trailing dot only":  ".",
		"too long":           strings.Repeat("a", 254),
		"label too long":     strings.Repeat("a", 64) + ".com",
	}
	for name, in := range cases {
		_, err := NormalizeHostname(in)
		if err == nil {
			t.Errorf("NormalizeHostname(%q) [%s]: accepted, want rejection", in, name)
			continue
		}
		if !errors.Is(err, ErrInvalidHost) {
			t.Errorf("NormalizeHostname(%q) [%s]: err = %v, want ErrInvalidHost wrap", in, name, err)
		}
	}
}

func TestNormalizeHostnameLength253Accepted(t *testing.T) {
	// 63 + 1 + 63 + 1 + 63 + 1 + 61 = 253 characters total.
	host := strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." +
		strings.Repeat("c", 63) + "." + strings.Repeat("d", 61)
	if got, err := NormalizeHostname(host); err != nil || got != host {
		t.Fatalf("253-char host: got %q, err %v", got, err)
	}
}

func TestSingleDigitLabelAccepted(t *testing.T) {
	// A single all-digit label is a valid (if unusual) hostname; only
	// multi-label dotted quads are rejected as broken addresses.
	for _, in := range []string{"12345", "123456", "7"} {
		if _, err := NormalizeHostname(in); err != nil {
			t.Fatalf("single numeric label %q rejected: %v", in, err)
		}
	}
}

func TestValidateName(t *testing.T) {
	if _, err := ValidateName("web-01"); err != nil {
		t.Fatalf("valid name rejected: %v", err)
	}
	for _, bad := range []string{"", "   ", strings.Repeat("x", 129), "a\x00b", "a\nb"} {
		if _, err := ValidateName(bad); err == nil {
			t.Errorf("ValidateName(%q) accepted, want rejection", bad)
		}
	}
}

func TestValidateUsername(t *testing.T) {
	if _, err := ValidateUsername("root"); err != nil {
		t.Fatalf("valid username rejected: %v", err)
	}
	for _, bad := range []string{"", "   ", strings.Repeat("u", 65), "ro ot", "a\tb", "a\nb"} {
		if _, err := ValidateUsername(bad); err == nil {
			t.Errorf("ValidateUsername(%q) accepted, want rejection", bad)
		}
	}
}

func TestValidatePort(t *testing.T) {
	for _, ok := range []int{1, 22, 65535} {
		if err := ValidatePort(ok); err != nil {
			t.Errorf("port %d rejected: %v", ok, err)
		}
	}
	for _, bad := range []int{0, -1, 65536} {
		if err := ValidatePort(bad); err == nil {
			t.Errorf("port %d accepted, want rejection", bad)
		}
	}
}
