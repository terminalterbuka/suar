// Package probes implements SSRF-safe target validation, IP policy
// enforcement, and dial-time DNS pinning for outbound endpoint probes.
package probes

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"unicode"
)

const (
	// MaxRedirects bounds the number of HTTP redirects followed per probe.
	MaxRedirects = 3
	// MaxResponseBytes bounds the response body bytes read per HTTP probe.
	MaxResponseBytes = 64 * 1024
)

var (
	// ErrInvalidTarget is returned when a probe target URL or host:port fails static validation.
	ErrInvalidTarget = errors.New("invalid probe target")
	// ErrIPBlocked is returned when a resolved or literal IP is denied by IPPolicy.
	ErrIPBlocked = errors.New("probe target IP is blocked by policy")
	// ErrTooManyRedirects is returned when an HTTP redirect chain exceeds MaxRedirects.
	ErrTooManyRedirects = errors.New("probe exceeded maximum redirect limit")
	// ErrNoResolvedIPs is returned when DNS lookup yields zero IP addresses.
	ErrNoResolvedIPs = errors.New("no IP addresses resolved for probe target")
)

var immutableDenyPrefixes = mustParsePrefixes([]string{
	"0.0.0.0/8",
	"127.0.0.0/8",
	"169.254.0.0/16",
	"192.0.2.0/24",
	"198.18.0.0/15",
	"198.51.100.0/24",
	"203.0.113.0/24",
	"224.0.0.0/4",
	"240.0.0.0/4",
	"::/128",
	"::1/128",
	"::/96",
	"::ffff:0:0:0/96",
	"64:ff9b::/96",
	"2001::/32",
	"2001:db8::/32",
	"2002::/16",
	"fe80::/10",
	"fec0::/10",
	"ff00::/8",
})

var privateOrCGNATPrefixes = mustParsePrefixes([]string{
	"10.0.0.0/8",
	"172.16.0.0/12",
	"192.168.0.0/16",
	"100.64.0.0/10",
	"fc00::/7",
})

func mustParsePrefixes(raw []string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(raw))
	for _, s := range raw {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

func hasControlOrSpace(s string) bool {
	for _, r := range s {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return true
		}
	}
	return false
}

func validatePortString(portStr string) error {
	p, err := strconv.Atoi(portStr)
	if err != nil || p < 1 || p > 65535 {
		return fmt.Errorf("%w: invalid port %q", ErrInvalidTarget, portStr)
	}
	return nil
}

// ValidateHTTPTargetURL validates an HTTP/HTTPS probe URL statically.
// Rejects non-http(s) schemes, empty hostnames, userinfo credentials,
// control characters/whitespace, and invalid ports.
func ValidateHTTPTargetURL(raw string) (*url.URL, error) {
	if raw == "" || hasControlOrSpace(raw) {
		return nil, fmt.Errorf("%w: URL must be non-empty without whitespace or control characters", ErrInvalidTarget)
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: malformed URL", ErrInvalidTarget)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil, fmt.Errorf("%w: unsupported scheme %q", ErrInvalidTarget, u.Scheme)
	}
	if u.User != nil {
		return nil, fmt.Errorf("%w: URL must not contain userinfo", ErrInvalidTarget)
	}
	host := u.Hostname()
	if host == "" {
		return nil, fmt.Errorf("%w: URL host must not be empty", ErrInvalidTarget)
	}
	if strings.Contains(host, "%") || strings.Contains(u.Host, "%") {
		return nil, fmt.Errorf("%w: IPv6 zone identifiers are not permitted", ErrInvalidTarget)
	}
	if portStr := u.Port(); portStr != "" {
		if err := validatePortString(portStr); err != nil {
			return nil, err
		}
	}
	return u, nil
}

// ValidateHostPortTarget validates a host:port target for tls/tcp probes.
// Rejects schemes, paths, userinfo, whitespace/control chars, empty hosts, and invalid ports.
func ValidateHostPortTarget(raw string) (host, port string, err error) {
	if raw == "" || hasControlOrSpace(raw) {
		return "", "", fmt.Errorf("%w: target must be non-empty without whitespace or control characters", ErrInvalidTarget)
	}
	if strings.Contains(raw, "://") || strings.ContainsAny(raw, "/?#@") {
		return "", "", fmt.Errorf("%w: host:port must not contain scheme, path, query, fragment, or userinfo", ErrInvalidTarget)
	}
	h, p, splitErr := net.SplitHostPort(raw)
	if splitErr != nil {
		return "", "", fmt.Errorf("%w: expected host:port format", ErrInvalidTarget)
	}
	if h == "" {
		return "", "", fmt.Errorf("%w: host must not be empty", ErrInvalidTarget)
	}
	if strings.Contains(h, "%") {
		return "", "", fmt.Errorf("%w: IPv6 zone identifiers are not permitted", ErrInvalidTarget)
	}
	if err := validatePortString(p); err != nil {
		return "", "", err
	}
	return h, p, nil
}

// IPPolicy enforces a dual-tier fail-closed IP policy for outbound probes.
// Immutable deny prefixes can never be bypassed by allowedCIDRs.
type IPPolicy struct {
	allowedPrivate []netip.Prefix
}

// NewIPPolicy parses optional opt-in CIDR allowlist entries for private/CGNAT ranges.
// Returns an error if any CIDR string is invalid (fail-fast).
func NewIPPolicy(allowedCIDRs []string) (*IPPolicy, error) {
	prefixes := make([]netip.Prefix, 0, len(allowedCIDRs))
	for _, raw := range allowedCIDRs {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		pfx, err := netip.ParsePrefix(trimmed)
		if err != nil {
			return nil, fmt.Errorf("invalid allowed CIDR %q: %w", trimmed, err)
		}
		prefixes = append(prefixes, pfx.Masked())
	}
	return &IPPolicy{allowedPrivate: prefixes}, nil
}

// Check evaluates a single IP address after rejecting IPv6 zone identifiers
// and unmapping IPv4-mapped IPv6 addresses.
func (p *IPPolicy) Check(addr netip.Addr) error {
	if !addr.IsValid() {
		return fmt.Errorf("%w: invalid address", ErrIPBlocked)
	}
	if addr.Zone() != "" {
		return fmt.Errorf("%w: IPv6 zone identifiers are not permitted", ErrIPBlocked)
	}
	ip := addr.WithZone("").Unmap()

	if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsMulticast() || ip.IsUnspecified() {
		return fmt.Errorf("%w: %s is in immutable deny range", ErrIPBlocked, ip)
	}

	for _, deny := range immutableDenyPrefixes {
		if deny.Contains(ip) {
			return fmt.Errorf("%w: %s is in immutable deny range %s", ErrIPBlocked, ip, deny)
		}
	}

	for _, priv := range privateOrCGNATPrefixes {
		if priv.Contains(ip) {
			if p != nil && p.isExplicitlyAllowed(ip) {
				return nil
			}
			return fmt.Errorf("%w: %s is in private/CGNAT range %s", ErrIPBlocked, ip, priv)
		}
	}
	return nil
}

func (p *IPPolicy) isExplicitlyAllowed(ip netip.Addr) bool {
	for _, allowed := range p.allowedPrivate {
		if allowed.Contains(ip) {
			return true
		}
	}
	return false
}

// IPResolver resolves hostnames to netip.Addr slices.
type IPResolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// SafeDialer resolves target hosts at dial time, enforces IPPolicy over every
// resolved address (fail-closed), and dials directly to the pinned IP literal.
type SafeDialer struct {
	Policy   *IPPolicy
	Resolver IPResolver
	DialFunc func(ctx context.Context, network, address string) (net.Conn, error)
}

// NewSafeDialer builds a SafeDialer using the system resolver and standard net.Dialer.
func NewSafeDialer(policy *IPPolicy) *SafeDialer {
	if policy == nil {
		policy = &IPPolicy{}
	}
	return &SafeDialer{
		Policy:   policy,
		Resolver: net.DefaultResolver,
		DialFunc: (&net.Dialer{}).DialContext,
	}
}

// DialContext resolves address, validates every resolved IP against Policy, and
// connects directly to the pinned IP literal(s). If dialing an approved IP fails,
// it falls back to the next approved IP.
func (d *SafeDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidTarget, err)
	}
	if host == "" {
		return nil, fmt.Errorf("%w: host must not be empty", ErrInvalidTarget)
	}
	if strings.Contains(host, "%") {
		return nil, fmt.Errorf("%w: IPv6 zone identifiers are not permitted", ErrIPBlocked)
	}
	if err := validatePortString(port); err != nil {
		return nil, err
	}

	policy := d.Policy
	if policy == nil {
		policy = &IPPolicy{}
	}

	var addrs []netip.Addr
	if literal, parseErr := netip.ParseAddr(host); parseErr == nil {
		if literal.Zone() != "" {
			return nil, fmt.Errorf("%w: IPv6 zone identifiers are not permitted", ErrIPBlocked)
		}
		addrs = []netip.Addr{literal}
	} else {
		resolver := d.Resolver
		if resolver == nil {
			resolver = net.DefaultResolver
		}
		addrs, err = resolver.LookupNetIP(ctx, "ip", host)
		if err != nil {
			return nil, fmt.Errorf("resolve probe target %q: %w", host, err)
		}
	}

	if len(addrs) == 0 {
		return nil, fmt.Errorf("%w: %q", ErrNoResolvedIPs, host)
	}

	// Fail-closed: validate EVERY resolved IP before dialing any of them.
	pinned := make([]netip.Addr, 0, len(addrs))
	for _, a := range addrs {
		if a.Zone() != "" {
			return nil, fmt.Errorf("%w: IPv6 zone identifiers are not permitted", ErrIPBlocked)
		}
		if err := policy.Check(a); err != nil {
			return nil, err
		}
		pinned = append(pinned, a.WithZone("").Unmap())
	}

	dialFn := d.DialFunc
	if dialFn == nil {
		dialFn = (&net.Dialer{}).DialContext
	}

	var lastErr error
	for _, ip := range pinned {
		conn, dialErr := dialFn(ctx, network, net.JoinHostPort(ip.String(), port))
		if dialErr == nil {
			return conn, nil
		}
		lastErr = dialErr
	}
	return nil, lastErr
}

// SafeCheckRedirect returns an http.Client CheckRedirect callback that enforces
// follow mode, MaxRedirects, and static URL validation on every redirect hop.
func SafeCheckRedirect(follow bool) func(req *http.Request, via []*http.Request) error {
	return func(req *http.Request, via []*http.Request) error {
		if !follow {
			return http.ErrUseLastResponse
		}
		if len(via) >= MaxRedirects {
			return fmt.Errorf("%w: limit is %d", ErrTooManyRedirects, MaxRedirects)
		}
		if _, err := ValidateHTTPTargetURL(req.URL.String()); err != nil {
			return err
		}
		return nil
	}
}
