package cert

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"math"
	"net"
	"strconv"
	"strings"
	"time"

	"suar/internal/probes"
)

const maxSANEntries = 64

// DialContextFunc dials a network connection with context cancellation.
type DialContextFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// Inspector connects directly to TCP/TLS endpoints using Go's standard library
// through an SSRF-safe dialer without requiring SSH access.
type Inspector struct {
	Timeout     time.Duration
	RootCAs     *x509.CertPool
	Now         func() time.Time
	DialContext DialContextFunc
}

// NewInspector builds an Inspector with the given handshake/dial timeout.
func NewInspector(timeout time.Duration) *Inspector {
	if timeout <= 0 {
		timeout = DefaultCheckTimeout
	}
	return &Inspector{
		Timeout: timeout,
		Now:     time.Now,
	}
}

func (i *Inspector) clock() time.Time {
	if i != nil && i.Now != nil {
		return i.Now().UTC()
	}
	return time.Now().UTC()
}

// EvaluateStatus derives the certificate status and whole days remaining from
// expiry timestamp, chain verification status, and warning threshold.
func EvaluateStatus(now time.Time, notAfter *time.Time, chainValid bool, warningDays int) (string, *int) {
	if notAfter == nil {
		return StatusError, nil
	}
	nowUTC := now.UTC()
	expiryUTC := notAfter.UTC()
	days := int(math.Floor(expiryUTC.Sub(nowUTC).Hours() / 24))

	switch {
	case nowUTC.After(expiryUTC) || days < 0:
		return StatusExpired, &days
	case !chainValid:
		return StatusError, &days
	case days <= warningDays:
		return StatusExpiring, &days
	default:
		return StatusValid, &days
	}
}

// Inspect dials host:port, verifies the TLS certificate chain using sni (or
// host when sni is empty), and falls back to an unverified handshake solely to
// capture leaf certificate metadata when verification fails.
func (i *Inspector) Inspect(ctx context.Context, host string, port int, sni string, warningDays int) InspectionResult {
	checkedAt := i.clock()
	timeout := DefaultCheckTimeout
	if i != nil && i.Timeout > 0 {
		timeout = i.Timeout
	}

	serverName := strings.TrimSpace(sni)
	if serverName == "" {
		serverName = strings.TrimSpace(host)
	}
	addr := net.JoinHostPort(strings.TrimSpace(host), strconv.Itoa(port))

	// First pass: strict chain and hostname verification.
	dialCtx, cancel := context.WithTimeout(ctx, timeout)
	leaf, verifyErr := i.dialLeaf(dialCtx, addr, serverName, false)
	cancel()
	if verifyErr == nil && leaf != nil {
		return buildLeafResult(leaf, checkedAt, true, "", warningDays)
	}
	// Never attempt an unverified fallback if the dial was blocked by SSRF policy.
	if errors.Is(verifyErr, probes.ErrIPBlocked) {
		msg := formatSSRFBlockedMessage(verifyErr)
		return InspectionResult{
			Status:     StatusError,
			SANs:       []string{},
			ChainValid: false,
			LastError:  &msg,
			CheckedAt:  checkedAt,
		}
	}

	// Second pass: capture leaf metadata even when expired/self-signed/mismatched.
	fallbackCtx, cancelFallback := context.WithTimeout(ctx, timeout)
	fallbackLeaf, fallbackErr := i.dialLeaf(fallbackCtx, addr, serverName, true)
	cancelFallback()
	if fallbackErr == nil && fallbackLeaf != nil {
		reason := "certificate verification failed"
		if verifyErr != nil {
			reason = sanitizeInspectionError(verifyErr)
		}
		return buildLeafResult(fallbackLeaf, checkedAt, false, reason, warningDays)
	}

	errMsg := "TLS connection failed"
	if verifyErr != nil {
		errMsg = sanitizeInspectionError(verifyErr)
	} else if fallbackErr != nil {
		errMsg = sanitizeInspectionError(fallbackErr)
	}
	return InspectionResult{
		Status:     StatusError,
		SANs:       []string{},
		ChainValid: false,
		LastError:  &errMsg,
		CheckedAt:  checkedAt,
	}
}

func (i *Inspector) dialLeaf(ctx context.Context, addr, serverName string, insecureSkipVerify bool) (*x509.Certificate, error) {
	var rootCAs *x509.CertPool
	var dialFn DialContextFunc
	if i != nil {
		rootCAs = i.RootCAs
		dialFn = i.DialContext
	}
	if dialFn == nil {
		dialFn = probes.NewSafeDialer(nil).DialContext
	}
	minVersion := uint16(tls.VersionTLS12)
	if insecureSkipVerify {
		minVersion = tls.VersionTLS10
	}
	rawConn, err := dialFn(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	tlsConn := tls.Client(rawConn, &tls.Config{
		ServerName:         serverName,
		RootCAs:            rootCAs,
		InsecureSkipVerify: insecureSkipVerify, //nolint:gosec // Fallback metadata inspection only; chainValid is marked false.
		MinVersion:         minVersion,
	})
	defer func() { _ = tlsConn.Close() }()

	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	state := tlsConn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		return nil, nil
	}
	return state.PeerCertificates[0], nil
}

func formatSSRFBlockedMessage(err error) string {
	return sanitizeInspectionError(err) + " (private/CGNAT ranges can be opted in via SUAR_PROBE_ALLOWED_CIDRS; loopback and link-local remain blocked)"
}

func buildLeafResult(leaf *x509.Certificate, checkedAt time.Time, chainValid bool, lastErr string, warningDays int) InspectionResult {
	notBefore := leaf.NotBefore.UTC()
	notAfter := leaf.NotAfter.UTC()
	status, days := EvaluateStatus(checkedAt, &notAfter, chainValid, warningDays)

	subject := formatCertSubject(leaf.Subject.CommonName, leaf.Subject.String())
	issuer := formatCertSubject(leaf.Issuer.CommonName, leaf.Issuer.String())
	fingerprint := formatSHA256Fingerprint(leaf.Raw)
	sans := extractSANs(leaf)

	var errPtr *string
	if strings.TrimSpace(lastErr) != "" {
		msg := lastErr
		errPtr = &msg
	}

	return InspectionResult{
		Status:            status,
		Subject:           subject,
		Issuer:            issuer,
		SANs:              sans,
		NotBefore:         &notBefore,
		NotAfter:          &notAfter,
		DaysRemaining:     days,
		ChainValid:        chainValid,
		FingerprintSHA256: &fingerprint,
		LastError:         errPtr,
		CheckedAt:         checkedAt,
	}
}

func formatCertSubject(cn, full string) *string {
	v := strings.TrimSpace(cn)
	if v == "" {
		v = strings.TrimSpace(full)
	}
	if v == "" {
		return nil
	}
	return &v
}

func formatSHA256Fingerprint(raw []byte) string {
	sum := sha256.Sum256(raw)
	hexStr := strings.ToUpper(hex.EncodeToString(sum[:]))
	var b strings.Builder
	b.Grow(len(hexStr) + len(hexStr)/2)
	for idx := 0; idx < len(hexStr); idx += 2 {
		if idx > 0 {
			b.WriteByte(':')
		}
		b.WriteString(hexStr[idx : idx+2])
	}
	return b.String()
}

func extractSANs(leaf *x509.Certificate) []string {
	if leaf == nil {
		return []string{}
	}
	seen := make(map[string]struct{}, len(leaf.DNSNames)+len(leaf.IPAddresses))
	out := make([]string, 0, len(leaf.DNSNames)+len(leaf.IPAddresses))
	appendUnique := func(v string) {
		v = strings.TrimSpace(v)
		if v == "" || len(out) >= maxSANEntries {
			return
		}
		if _, exists := seen[v]; exists {
			return
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	for _, dns := range leaf.DNSNames {
		appendUnique(dns)
	}
	for _, ip := range leaf.IPAddresses {
		appendUnique(ip.String())
	}
	return out
}

func sanitizeInspectionError(err error) string {
	if err == nil {
		return ""
	}
	msg := strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' {
			return ' '
		}
		return r
	}, strings.TrimSpace(err.Error()))
	runes := []rune(msg)
	if len(runes) > 300 {
		return string(runes[:300])
	}
	return msg
}
