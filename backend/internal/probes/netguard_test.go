package probes

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"testing"
)

type stubResolver struct {
	addrs []netip.Addr
	err   error
}

func (s stubResolver) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return s.addrs, s.err
}

func TestValidateHTTPTargetURL(t *testing.T) {
	valid := []string{
		"http://example.com",
		"https://api.example.com:8443/health?ready=1",
		"https://[2606:2800:220:1:248:1893:25c8:1946]:443/ping",
	}
	for _, raw := range valid {
		if _, err := ValidateHTTPTargetURL(raw); err != nil {
			t.Fatalf("expected valid URL %q, got %v", raw, err)
		}
	}

	invalid := []string{
		"",
		"http://example.com/has space",
		"http://example.com/\nheader",
		"file:///etc/passwd",
		"gopher://127.0.0.1:6379/_INFO",
		"https://user:pass@example.com/health",
		"https:///no-host",
		"https://example.com:0/health",
		"https://example.com:65536/health",
		"://bad-url",
		"http://[fe80::1%25eth0]/",
		"https://[::1%25lo]:8443/health",
	}
	for _, raw := range invalid {
		if _, err := ValidateHTTPTargetURL(raw); !errors.Is(err, ErrInvalidTarget) {
			t.Fatalf("expected ErrInvalidTarget for %q, got %v", raw, err)
		}
	}
}

func TestValidateHostPortTarget(t *testing.T) {
	h, p, err := ValidateHostPortTarget("db.example.com:5432")
	if err != nil || h != "db.example.com" || p != "5432" {
		t.Fatalf("unexpected result: h=%q p=%q err=%v", h, p, err)
	}
	h, p, err = ValidateHostPortTarget("[2606:2800:220:1:248:1893:25c8:1946]:443")
	if err != nil || p != "443" {
		t.Fatalf("unexpected ipv6 result: h=%q p=%q err=%v", h, p, err)
	}

	invalid := []string{
		"",
		"example.com:443 ",
		"https://example.com:443",
		"example.com:443/path",
		"user@example.com:443",
		"example.com",
		":443",
		"example.com:0",
		"example.com:70000",
		"example.com:abc",
		"[fe80::1%eth0]:443",
		"[::1%lo]:80",
	}
	for _, raw := range invalid {
		if _, _, err := ValidateHostPortTarget(raw); !errors.Is(err, ErrInvalidTarget) {
			t.Fatalf("expected ErrInvalidTarget for %q, got %v", raw, err)
		}
	}
}

func TestIPPolicyDualTierAndImmutableDeny(t *testing.T) {
	if _, err := NewIPPolicy([]string{"not-a-cidr"}); err == nil {
		t.Fatal("expected error for malformed CIDR")
	}

	// Default policy: public allowed, private/CGNAT/loopback/metadata/mapped denied.
	defaultPolicy, err := NewIPPolicy([]string{"", "   "})
	if err != nil {
		t.Fatalf("NewIPPolicy: %v", err)
	}
	if err := defaultPolicy.Check(netip.MustParseAddr("93.184.216.34")); err != nil {
		t.Fatalf("expected public IP allowed, got %v", err)
	}
	if err := defaultPolicy.Check(netip.Addr{}); !errors.Is(err, ErrIPBlocked) {
		t.Fatalf("expected invalid addr blocked, got %v", err)
	}

	defaultDenied := []string{
		"127.0.0.1",
		"169.254.169.254",
		"::ffff:127.0.0.1",
		"::ffff:169.254.169.254",
		"0.0.0.0",
		"10.0.0.5",
		"172.16.1.1",
		"192.168.1.10",
		"100.64.0.1",
		"::1",
		"fe80::1",
		"fe80::1%eth0",
		"::1%lo",
		"fc00::1",
		"fec0::1",
		"2001:db8::1",
		"64:ff9b::169.254.169.254",
		"2002:a9fe:a9fe::1",
		"2001::1",
		"::127.0.0.1",
		"::ffff:0:127.0.0.1",
	}
	for _, raw := range defaultDenied {
		addr := netip.MustParseAddr(raw)
		if err := defaultPolicy.Check(addr); !errors.Is(err, ErrIPBlocked) {
			t.Fatalf("default policy must block %s, got %v", raw, err)
		}
	}
	immutableDenied := []string{
		"127.0.0.1",
		"169.254.169.254",
		"::ffff:127.0.0.1",
		"::ffff:169.254.169.254",
		"0.0.0.0",
		"::1",
		"fe80::1",
		"fe80::1%eth0",
		"::1%lo",
		"fec0::1",
		"64:ff9b::169.254.169.254",
		"2002:a9fe:a9fe::1",
		"2001::1",
		"::127.0.0.1",
		"::ffff:0:127.0.0.1",
	}
	for _, raw := range immutableDenied {
		addr := netip.MustParseAddr(raw)
		if err := CheckAuditIP(addr, defaultPolicy, true); !errors.Is(err, ErrIPBlocked) {
			t.Fatalf("CheckAuditIP must block %s even with allowPrivateIPs=true, got %v", raw, err)
		}
	}

	// Attempting to bypass immutable deny via allowedCIDRs MUST FAIL.
	bypassPolicy, err := NewIPPolicy([]string{"127.0.0.0/8", "169.254.0.0/16", "10.20.0.0/16", "100.64.0.0/10"})
	if err != nil {
		t.Fatalf("NewIPPolicy bypass test: %v", err)
	}
	for _, mustStayBlocked := range []string{"127.0.0.1", "::ffff:127.0.0.1", "169.254.169.254", "::ffff:169.254.169.254", "10.30.0.1", "192.168.1.1"} {
		if err := bypassPolicy.Check(netip.MustParseAddr(mustStayBlocked)); !errors.Is(err, ErrIPBlocked) {
			t.Fatalf("bypass policy must block %s, got %v", mustStayBlocked, err)
		}
	}
	for _, allowed := range []string{"10.20.1.5", "::ffff:10.20.1.5", "100.64.0.5"} {
		if err := bypassPolicy.Check(netip.MustParseAddr(allowed)); err != nil {
			t.Fatalf("expected opt-in CIDR to allow %s, got %v", allowed, err)
		}
	}
}

func TestSafeDialerPinningFallbackAndFailClosed(t *testing.T) {
	ctx := context.Background()
	policy, _ := NewIPPolicy(nil)

	// 1. Pins dialed address to literal IP (never hostname) and falls back to 2nd public IP.
	var dialed []string
	c1, c2 := net.Pipe()
	defer func() { _ = c1.Close(); _ = c2.Close() }()

	dialer := &SafeDialer{
		Policy: policy,
		Resolver: stubResolver{
			addrs: []netip.Addr{
				netip.MustParseAddr("93.184.216.34"),
				netip.MustParseAddr("93.184.216.35"),
			},
		},
		DialFunc: func(_ context.Context, _ string, address string) (net.Conn, error) {
			dialed = append(dialed, address)
			if len(dialed) == 1 {
				return nil, errors.New("first IP unreachable")
			}
			return c1, nil
		},
	}

	conn, err := dialer.DialContext(ctx, "tcp", "example.com:443")
	if err != nil {
		t.Fatalf("expected fallback dial success, got %v", err)
	}
	if conn != c1 {
		t.Fatalf("unexpected conn returned")
	}
	if len(dialed) != 2 || dialed[0] != "93.184.216.34:443" || dialed[1] != "93.184.216.35:443" {
		t.Fatalf("expected pinned IP literals, got %v", dialed)
	}

	// 2. Dual-record DNS (1 public + 1 loopback) MUST fail closed before dialing anything.
	dialCount := 0
	mixedDialer := &SafeDialer{
		Policy: policy,
		Resolver: stubResolver{
			addrs: []netip.Addr{
				netip.MustParseAddr("93.184.216.34"),
				netip.MustParseAddr("::ffff:127.0.0.1"),
			},
		},
		DialFunc: func(context.Context, string, string) (net.Conn, error) {
			dialCount++
			return nil, errors.New("must not dial")
		},
	}
	if _, err := mixedDialer.DialContext(ctx, "tcp", "rebind.example.com:443"); !errors.Is(err, ErrIPBlocked) {
		t.Fatalf("expected ErrIPBlocked for mixed DNS result, got %v", err)
	}
	if dialCount != 0 {
		t.Fatalf("dialer must not dial when any resolved IP is blocked (dialed %d times)", dialCount)
	}

	// 3. Literal IP path, empty DNS, DNS error, bad address/port.
	defaultDialer := NewSafeDialer(nil)
	defaultDialer.DialFunc = func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New("stub dial err")
	}
	if _, err := defaultDialer.DialContext(ctx, "tcp", "93.184.216.34:443"); err == nil || err.Error() != "stub dial err" {
		t.Fatalf("expected stub dial err for public literal, got %v", err)
	}
	if _, err := defaultDialer.DialContext(ctx, "tcp", "bad-address"); !errors.Is(err, ErrInvalidTarget) {
		t.Fatalf("expected ErrInvalidTarget, got %v", err)
	}
	if _, err := defaultDialer.DialContext(ctx, "tcp", "example.com:99999"); !errors.Is(err, ErrInvalidTarget) {
		t.Fatalf("expected ErrInvalidTarget for invalid port, got %v", err)
	}
	// CRIT-01: IPv6 zone IDs and transition prefixes MUST be blocked in SafeDialer (literal & resolved).
	for _, badTarget := range []string{
		"[fe80::1%eth0]:80",
		"[::1%lo]:443",
		"[64:ff9b::169.254.169.254]:80",
		"[2002:a9fe:a9fe::1]:80",
	} {
		if _, err := defaultDialer.DialContext(ctx, "tcp", badTarget); !errors.Is(err, ErrIPBlocked) {
			t.Fatalf("SafeDialer must block %s with ErrIPBlocked, got %v", badTarget, err)
		}
	}
	zonedResolverDialer := &SafeDialer{
		Policy:   policy,
		Resolver: stubResolver{addrs: []netip.Addr{netip.MustParseAddr("fe80::1%eth0")}},
		DialFunc: func(context.Context, string, string) (net.Conn, error) {
			t.Fatal("must not dial zoned resolved IP")
			return nil, nil
		},
	}
	if _, err := zonedResolverDialer.DialContext(ctx, "tcp", "zoned.example.com:443"); !errors.Is(err, ErrIPBlocked) {
		t.Fatalf("expected ErrIPBlocked for zoned resolved IP, got %v", err)
	}

	emptyDialer := &SafeDialer{Policy: policy, Resolver: stubResolver{addrs: nil}}
	if _, err := emptyDialer.DialContext(ctx, "tcp", "empty.example.com:443"); !errors.Is(err, ErrNoResolvedIPs) {
		t.Fatalf("expected ErrNoResolvedIPs, got %v", err)
	}
	errDialer := &SafeDialer{Policy: policy, Resolver: stubResolver{err: errors.New("dns boom")}}
	if _, err := errDialer.DialContext(ctx, "tcp", "err.example.com:443"); err == nil {
		t.Fatal("expected DNS lookup error")
	}
}

func TestSafeCheckRedirect(t *testing.T) {
	mkReq := func(raw string) *http.Request {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatalf("parse url %q: %v", raw, err)
		}
		return &http.Request{URL: u}
	}

	noFollow := SafeCheckRedirect(false)
	if err := noFollow(mkReq("https://example.com/next"), nil); !errors.Is(err, http.ErrUseLastResponse) {
		t.Fatalf("expected ErrUseLastResponse, got %v", err)
	}

	follow := SafeCheckRedirect(true)
	if err := follow(mkReq("https://example.com/1"), []*http.Request{mkReq("https://example.com/0")}); err != nil {
		t.Fatalf("expected 1 hop allowed, got %v", err)
	}
	if err := follow(mkReq("https://example.com/3"), make([]*http.Request, MaxRedirects)); !errors.Is(err, ErrTooManyRedirects) {
		t.Fatalf("expected ErrTooManyRedirects at limit, got %v", err)
	}
	if err := follow(mkReq("file:///etc/passwd"), nil); !errors.Is(err, ErrInvalidTarget) {
		t.Fatalf("expected ErrInvalidTarget for file:// redirect, got %v", err)
	}
	if err := follow(mkReq("https://user:pass@example.com/x"), nil); !errors.Is(err, ErrInvalidTarget) {
		t.Fatalf("expected ErrInvalidTarget for userinfo redirect, got %v", err)
	}
}
