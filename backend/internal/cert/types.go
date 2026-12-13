// Package cert implements agentless SSL/TLS certificate inspection,
// storage, periodic polling, and expiry alerting integration.
package cert

import (
	"errors"
	"fmt"
	"net"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	StatusPending  = "pending"
	StatusValid    = "valid"
	StatusExpiring = "expiring"
	StatusExpired  = "expired"
	StatusError    = "error"

	AlertStateValid    = "valid"
	AlertStateWarning  = "warning"
	AlertStateCritical = "critical"
	AlertStateExpired  = "expired"
	AlertStateError    = "error"

	DefaultPort          = 443
	DefaultWarningDays   = 30
	DefaultCriticalDays  = 7
	DefaultCheckTimeout  = 10 * time.Second
	DefaultCheckInterval = 6 * time.Hour

	MaxNameRunes   = 120
	MaxHostRunes   = 255
	MaxWarningDays = 3650
)

var (
	ErrNotFound         = errors.New("certificate not found")
	ErrInvalidInput     = errors.New("invalid certificate input")
	ErrForbidden        = errors.New("insufficient server scope")
	ErrAuditUnavailable = errors.New("audit logging unavailable")
)

// Certificate is a persisted SSL/TLS monitoring target and its latest inspection state.
type Certificate struct {
	ID                int64
	Name              string
	Host              string
	Port              int
	SNI               *string
	ServerID          *int64
	ServerName        *string
	Enabled           bool
	WarningDays       int
	CriticalDays      int
	Status            string
	Subject           *string
	Issuer            *string
	SANs              []string
	NotBefore         *time.Time
	NotAfter          *time.Time
	DaysRemaining     *int
	ChainValid        *bool
	FingerprintSHA256 *string
	LastError         *string
	LastCheckedAt     *time.Time
	LastAlertState    *string
	LastAlertedAt     *time.Time
	CreatedBy         *int64
	UpdatedBy         *int64
	CreatedAt         time.Time
	UpdatedAt         time.Time
}

// Summary aggregates certificate statuses across the visible scope.
type Summary struct {
	Total    int `json:"total"`
	Valid    int `json:"valid"`
	Expiring int `json:"expiring"`
	Expired  int `json:"expired"`
	Error    int `json:"error"`
	Pending  int `json:"pending"`
}

// ListResult holds scoped certificates and their summary counts.
type ListResult struct {
	Summary      Summary
	Certificates []Certificate
}

// CreateInput creates a new SSL/TLS monitoring target.
type CreateInput struct {
	Name         string
	Host         string
	Port         int
	SNI          *string
	ServerID     *int64
	Enabled      *bool
	WarningDays  *int
	CriticalDays *int
}

// UpdateInput partially updates an existing SSL/TLS monitoring target.
type UpdateInput struct {
	Name         *string
	Host         *string
	Port         *int
	SNISet       bool
	SNI          *string
	ServerIDSet  bool
	ServerID     *int64
	Enabled      *bool
	WarningDays  *int
	CriticalDays *int
}

// InspectionResult captures the outcome of one agentless TLS handshake inspection.
type InspectionResult struct {
	Status            string
	Subject           *string
	Issuer            *string
	SANs              []string
	NotBefore         *time.Time
	NotAfter          *time.Time
	DaysRemaining     *int
	ChainValid        bool
	FingerprintSHA256 *string
	LastError         *string
	CheckedAt         time.Time
}

func normalizeAndValidateHost(raw string) (string, error) {
	host := strings.TrimSpace(raw)
	if host == "" {
		return "", fmt.Errorf("%w: host is required", ErrInvalidInput)
	}
	if utf8.RuneCountInString(host) > MaxHostRunes {
		return "", fmt.Errorf("%w: host exceeds %d characters", ErrInvalidInput, MaxHostRunes)
	}
	if strings.ContainsAny(host, " \t\r\n/?#@") || strings.Contains(host, "://") {
		return "", fmt.Errorf("%w: host must be a bare hostname or IP address", ErrInvalidInput)
	}
	// Reject host:port strings unless it is a valid bare IPv6 literal.
	if strings.Contains(host, ":") && net.ParseIP(host) == nil {
		return "", fmt.Errorf("%w: host must not include a port", ErrInvalidInput)
	}
	return host, nil
}

func normalizeAndValidateSNI(raw *string) (*string, error) {
	if raw == nil {
		return nil, nil
	}
	sni := strings.TrimSpace(*raw)
	if sni == "" {
		return nil, nil
	}
	if utf8.RuneCountInString(sni) > MaxHostRunes {
		return nil, fmt.Errorf("%w: sni exceeds %d characters", ErrInvalidInput, MaxHostRunes)
	}
	if strings.ContainsAny(sni, " \t\r\n/?#@:") || strings.Contains(sni, "://") {
		return nil, fmt.Errorf("%w: sni must be a bare DNS hostname", ErrInvalidInput)
	}
	return &sni, nil
}

func normalizeAndValidateName(raw, host string, port int) (string, error) {
	name := strings.TrimSpace(raw)
	if name == "" {
		if port != DefaultPort {
			name = fmt.Sprintf("%s:%d", host, port)
		} else {
			name = host
		}
	}
	if utf8.RuneCountInString(name) > MaxNameRunes {
		return "", fmt.Errorf("%w: name exceeds %d characters", ErrInvalidInput, MaxNameRunes)
	}
	return name, nil
}

func validatePort(port int) error {
	if port < 1 || port > 65535 {
		return fmt.Errorf("%w: port must be between 1 and 65535", ErrInvalidInput)
	}
	return nil
}

func validateThresholds(warningDays, criticalDays int) error {
	if criticalDays < 0 {
		return fmt.Errorf("%w: criticalDays must be >= 0", ErrInvalidInput)
	}
	if warningDays <= criticalDays {
		return fmt.Errorf("%w: warningDays must be greater than criticalDays", ErrInvalidInput)
	}
	if warningDays > MaxWarningDays {
		return fmt.Errorf("%w: warningDays must not exceed %d", ErrInvalidInput, MaxWarningDays)
	}
	return nil
}
