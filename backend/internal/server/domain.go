package server

import (
	"time"
)

// Status values for a server's last connectivity result.
const (
	StatusUnknown     = "unknown"
	StatusReachable   = "reachable"
	StatusUnreachable = "unreachable"
)

// Credential status as reported to clients: never material, only state.
const (
	// CredentialUnset: the server has no stored credential yet.
	CredentialUnset = "unset"
	// CredentialOK: a credential is stored and decryptable.
	CredentialOK = "ok"
	// CredentialUnavailable: ciphertext exists but the vault cannot
	// decrypt it (key missing or changed).
	CredentialUnavailable = "unavailable"
)

// Host-key trust states shown to clients.
const (
	HostKeyUntrusted = "untrusted"
	HostKeyTrusted   = "trusted"
	HostKeyChanged   = "changed"
)

// Server is an inventory entry. Credential material never appears here:
// only ciphertext presence/decryptability (via CredentialStatus).
type Server struct {
	ID                int64
	Name              string
	Hostname          string
	Port              int
	Username          string
	AuthMethod        string
	Credential        string // ciphertext stored in the vault format; never sent to clients
	SSHKeyID          *int64
	SSHKeyName        string
	SSHKeyFingerprint string
	JumpHostID        *int64
	JumpHostName      string
	// JumpHostIDs is the ordered jump-host chain (hop 1 first). It mirrors
	// the legacy single JumpHostID at index 0 for backward compatibility.
	JumpHostIDs              []int64
	PowerMode                string
	IdleWatts                *float64
	MaxWatts                 *float64
	HiddenFromFleet          bool
	HostKey                  string // approved OpenSSH public key; empty when untrusted
	HostKeyAdded             time.Time
	OS                       string
	Kernel                   string
	Architecture             string
	RemoteHostname           string
	Status                   string
	LastTested               time.Time
	SecurityGrade            *string
	SecurityScore            *int
	SecurityOpenCritical     int
	SecurityOpenHigh         int
	SecurityRestrictedChecks int
	SecurityUpdatesPending   int
	RebootRequiredSince      *time.Time
	SecurityAuditedAt        *time.Time
	SecurityDriftDetected    bool
	SecurityPersistenceDrift bool
	AuthorizedKeysCount      int
	AuthAnomalyDetected      bool
	AuthFailedLogins1h       int
	AuthGuardEngine          string
	AuthAuditedAt            *time.Time
	JITApprovalRequired      bool
	JITMaxDurationMinutes    int
	JITEnforceForAdmins      bool
	CreatedAt                time.Time
	UpdatedAt                time.Time

	sshKeyEncryptedPrivate    []byte
	sshKeyEncryptedPassphrase []byte
}

// HasCredential reports whether credential ciphertext or an attached vault key is stored.
func (s Server) HasCredential() bool {
	return s.Credential != "" || (s.AuthMethod == AuthMethodVaultKey && s.SSHKeyID != nil)
}

// IsTrusted reports whether a host key has been approved.
func (s Server) IsTrusted() bool { return s.HostKey != "" }

// Capability is one detected capability of a server.
type Capability struct {
	Capability string
	Available  bool
	Version    string
	DetectedAt time.Time
}

// ServerRef is a minimal server identifier pair used for dependency reports.
type ServerRef struct {
	ID   int64
	Name string
}
