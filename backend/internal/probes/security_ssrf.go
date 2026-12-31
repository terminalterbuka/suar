package probes

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"syscall"
	"time"
)

const (
	// MaxAuditRedirects caps HTTP redirect hops followed during a security audit.
	MaxAuditRedirects = 5
	// MaxAuditResponseBytes caps response body bytes drained during a security audit.
	MaxAuditResponseBytes   = 64 * 1024
	defaultAuditDialTimeout = 10 * time.Second
)

var ipv4BroadcastAddr = netip.MustParseAddr("255.255.255.255")

// SecurityDialerOptions configures the dial-time SSRF-guarded net.Dialer used
// by the probe security audit engine.
type SecurityDialerOptions struct {
	// Policy optionally reuses the existing CIDR opt-in policy (SUAR_PROBE_ALLOWED_CIDRS).
	Policy *IPPolicy
	// AllowPrivateIPs allows RFC1918, ULA, and CGNAT ranges when true.
	// Loopback, link-local/cloud metadata, unspecified, multicast, and broadcast
	// remain unconditionally blocked even when AllowPrivateIPs is true.
	AllowPrivateIPs bool
	// Timeout sets the underlying net.Dialer timeout (defaults to 10s).
	Timeout time.Duration
}

// CheckAuditIP validates a resolved or literal IP address for security audit
// connections. It always unmaps IPv4-mapped IPv6 addresses and strips IPv6 zones
// before checking immutable deny ranges and private/CGNAT ranges.
func CheckAuditIP(addr netip.Addr, policy *IPPolicy, allowPrivateIPs bool) error {
	if !addr.IsValid() {
		return fmt.Errorf("%w: invalid address", ErrIPBlocked)
	}
	ip := addr.WithZone("").Unmap()

	// Immutable absolute deny tier: never bypassable even when allowPrivateIPs is true.
	if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsMulticast() || ip.IsUnspecified() || ip == ipv4BroadcastAddr {
		return fmt.Errorf("%w: %s is in immutable deny range", ErrIPBlocked, ip)
	}
	for _, deny := range immutableDenyPrefixes {
		if deny.Contains(ip) {
			return fmt.Errorf("%w: %s is in immutable deny range %s", ErrIPBlocked, ip, deny)
		}
	}

	// Private / ULA / CGNAT tier: blocked by default unless explicitly allowed.
	for _, priv := range privateOrCGNATPrefixes {
		if priv.Contains(ip) {
			if allowPrivateIPs {
				return nil
			}
			if policy != nil && policy.isExplicitlyAllowed(ip) {
				return nil
			}
			return fmt.Errorf("%w: %s is in private/CGNAT range %s", ErrIPBlocked, ip, priv)
		}
	}
	return nil
}

// SecurityDialControl returns a net.Dialer.Control hook that validates the
// resolved peer IP address right before socket connect (mitigating DNS rebinding).
func SecurityDialControl(policy *IPPolicy, allowPrivateIPs bool) func(network, address string, c syscall.RawConn) error {
	return func(_ string, address string, _ syscall.RawConn) error {
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			return fmt.Errorf("%w: malformed dial address %q", ErrIPBlocked, address)
		}
		addr, err := netip.ParseAddr(host)
		if err != nil {
			return fmt.Errorf("%w: non-IP dial address %q", ErrIPBlocked, host)
		}
		return CheckAuditIP(addr, policy, allowPrivateIPs)
	}
}

// NewSecurityDialer constructs a *net.Dialer whose Control hook enforces
// dial-time SSRF validation on every outbound connection.
func NewSecurityDialer(opts SecurityDialerOptions) *net.Dialer {
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = defaultAuditDialTimeout
	}
	return &net.Dialer{
		Timeout: timeout,
		Control: SecurityDialControl(opts.Policy, opts.AllowPrivateIPs),
	}
}

// AuditCheckRedirect returns an http.Client CheckRedirect callback that enforces
// a maximum redirect hop limit (default MaxAuditRedirects = 5) and validates
// every redirect target URL scheme (http/https only) and syntax.
func AuditCheckRedirect(maxHops int) func(req *http.Request, via []*http.Request) error {
	if maxHops <= 0 {
		maxHops = MaxAuditRedirects
	}
	return func(req *http.Request, via []*http.Request) error {
		if len(via) >= maxHops {
			return fmt.Errorf("%w: limit is %d", ErrTooManyRedirects, maxHops)
		}
		if _, err := ValidateHTTPTargetURL(req.URL.String()); err != nil {
			return err
		}
		return nil
	}
}

// DrainLimitedBody reads at most maxBytes from body and closes it so response
// bodies can never cause unbounded memory or bandwidth exhaustion.
func DrainLimitedBody(body io.ReadCloser, maxBytes int64) error {
	if body == nil {
		return nil
	}
	if maxBytes <= 0 {
		maxBytes = MaxAuditResponseBytes
	}
	_, copyErr := io.Copy(io.Discard, io.LimitReader(body, maxBytes))
	closeErr := body.Close()
	if copyErr != nil {
		return copyErr
	}
	return closeErr
}
