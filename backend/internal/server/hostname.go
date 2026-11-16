package server

import (
	"errors"
	"fmt"
	"net"
	"strings"
	"unicode"
)

// Hostname and identifier bounds.
const (
	// MaxHostnameLen is the DNS maximum name length.
	MaxHostnameLen = 253
	// MaxLabelLen is the DNS maximum label length.
	MaxLabelLen = 63
	// MaxNameLen bounds the operator-chosen server name.
	MaxNameLen = 128
	// MaxUsernameLen bounds the SSH login user.
	MaxUsernameLen = 64
	// MinPort and MaxPort bound the SSH port.
	MinPort = 1
	MaxPort = 65535
)

// ErrInvalidHost is returned for hostnames that fail validation. The
// message stays generic on purpose: it names the expectation, not the
// parsed content.
var ErrInvalidHost = errors.New("invalid hostname")

// NormalizeHostname validates and normalizes a hostname or IP literal:
//
//   - surrounding whitespace is trimmed,
//   - bracketed IPv6 ("[2001:db8::1]") is unbracketed,
//   - "host:port" in one field is rejected (the port is a separate column),
//   - valid IPv4/IPv6 literals are stored in canonical form,
//   - dotted strings that resemble an IPv4 address but fail parsing
//     ("999.1.1.1", "10.0.0") are rejected instead of treated as names,
//   - otherwise an RFC 1123 hostname (labels of a-z, 0-9 and '-', 1-63
//     chars each, no leading or trailing hyphen) is accepted; single
//     labels such as "localhost" are valid,
//   - non-ASCII (IDN), URLs, paths and any other illegal character are
//     rejected.
func NormalizeHostname(input string) (string, error) {
	host := strings.TrimSpace(input)
	if host == "" {
		return "", fmt.Errorf("%w: empty", ErrInvalidHost)
	}

	// Bracketed IPv6: strip the brackets and validate as an IP literal.
	if strings.HasPrefix(host, "[") {
		if !strings.HasSuffix(host, "]") {
			return "", fmt.Errorf("%w: unterminated bracket", ErrInvalidHost)
		}
		inner := host[1 : len(host)-1]
		ip := net.ParseIP(inner)
		if ip == nil || !strings.Contains(inner, ":") {
			return "", fmt.Errorf("%w: bracketed value is not an IPv6 address", ErrInvalidHost)
		}
		return ip.String(), nil
	}

	// Any remaining colon is either an IPv6 literal or an illegal
	// "host:port" mixture; ParseIP decides.
	if strings.Contains(host, ":") {
		ip := net.ParseIP(host)
		if ip == nil {
			return "", fmt.Errorf("%w: contains a port or is not a valid IPv6 address", ErrInvalidHost)
		}
		return ip.String(), nil
	}

	if len(host) > MaxHostnameLen {
		return "", fmt.Errorf("%w: exceeds %d characters", ErrInvalidHost, MaxHostnameLen)
	}

	// Lowercase before validating so mixed case names normalize; the
	// unique indexes compare case-insensitively too.
	host = strings.ToLower(host)

	if ip := net.ParseIP(host); ip != nil {
		// Canonical form: "0:0::1" collapses, IPv6 becomes lowercase.
		return ip.String(), nil
	}

	if looksLikeDottedQuad(host) {
		return "", fmt.Errorf("%w: looks like an IPv4 address but is not one", ErrInvalidHost)
	}

	return validateName(host)
}

// looksLikeDottedQuad reports whether s is two or more dot-separated
// all-digit labels, i.e. someone typing an IP that failed parsing.
func looksLikeDottedQuad(s string) bool {
	labels := strings.Split(s, ".")
	if len(labels) < 2 {
		return false
	}
	for _, l := range labels {
		if l == "" {
			return true // "10..0" smells like an address attempt
		}
		for _, r := range l {
			if r < '0' || r > '9' {
				return false
			}
		}
	}
	return true
}

// validateName applies the RFC 1123 label rules to a non-IP hostname.
func validateName(host string) (string, error) {
	// Only ASCII letters, digits, dots and hyphens may reach this point.
	for _, r := range host {
		if r > unicode.MaxASCII {
			return "", fmt.Errorf("%w: non-ASCII characters (IDN) are not supported", ErrInvalidHost)
		}
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '-', r == '.':
		default:
			return "", fmt.Errorf("%w: illegal character", ErrInvalidHost)
		}
	}

	if strings.HasPrefix(host, "-") || strings.HasSuffix(host, "-") {
		return "", fmt.Errorf("%w: starts or ends with a hyphen", ErrInvalidHost)
	}
	if strings.HasPrefix(host, ".") || strings.HasSuffix(host, ".") || strings.Contains(host, "..") {
		return "", fmt.Errorf("%w: empty label", ErrInvalidHost)
	}

	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > MaxLabelLen {
			return "", fmt.Errorf("%w: label length", ErrInvalidHost)
		}
		if strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return "", fmt.Errorf("%w: label starts or ends with a hyphen", ErrInvalidHost)
		}
	}
	return host, nil
}

// ValidateName checks the operator-chosen server display name: non-empty,
// bounded, no control characters. Names are matched case-insensitively by
// the unique index, so the service lowercases for comparison but stores
// the original.
func ValidateName(name string) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return "", fmt.Errorf("name must not be empty")
	}
	if len(name) > MaxNameLen {
		return "", fmt.Errorf("name exceeds %d characters", MaxNameLen)
	}
	for _, r := range name {
		if unicode.IsControl(r) {
			return "", fmt.Errorf("name must not contain control characters")
		}
	}
	return name, nil
}

// ValidateUsername checks the SSH login user: non-empty, bounded, no
// whitespace or control characters.
func ValidateUsername(username string) (string, error) {
	username = strings.TrimSpace(username)
	if username == "" {
		return "", fmt.Errorf("username must not be empty")
	}
	if len(username) > MaxUsernameLen {
		return "", fmt.Errorf("username exceeds %d characters", MaxUsernameLen)
	}
	for _, r := range username {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return "", fmt.Errorf("username must not contain whitespace or control characters")
		}
	}
	return username, nil
}

// ValidatePort checks the SSH port bounds.
func ValidatePort(port int) error {
	if port < MinPort || port > MaxPort {
		return fmt.Errorf("port must be between %d and %d", MinPort, MaxPort)
	}
	return nil
}
