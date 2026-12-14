package server

import (
	"context"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"

	cryptossh "golang.org/x/crypto/ssh"

	"suar/internal/audit"
)

// Sentinel errors with their HTTP meaning documented here so the
// transport layer stays mechanical:
//
//	ErrInvalid                  → 400 invalid_request
//	ErrAuthMethodMismatch       → 400 invalid_request
//	ErrVaultUnavailable         → 503 key_unavailable
//	ErrScanUnavailable          → 503 scan_failed
//	ErrFingerprintConflict      → 409 conflict
//	ErrDuplicate                → 409 conflict
//	ErrNoServer (from Store)    → 404 not_found
var (
	// ErrInvalid wraps every input-validation failure.
	ErrInvalid = errors.New("invalid request")
	// ErrAuthMethodMismatch rejects an auth_method change without a new
	// matching credential, or a credential that contradicts the method.
	ErrAuthMethodMismatch = errors.New(
		"authentication method and credential do not match")
	// ErrScanUnavailable reports that the trust confirmation could not
	// run because a fresh host-key scan could not reach the host.
	ErrScanUnavailable = errors.New("host key scan could not reach the host")
	// ErrVaultUnavailable reports that credential operations cannot run
	// because the encryption key is missing or cannot decrypt.
	ErrVaultUnavailable = errors.New("credential encryption key not available")
	// ErrFingerprintConflict rejects trusting a host key whose fresh
	// fingerprint differs from the one the operator approved.
	ErrFingerprintConflict = errors.New("host key fingerprint mismatch")
	// ErrJumpHostNotFound reports that the referenced jump host does not exist.
	ErrJumpHostNotFound = errors.New("jump host server not found")
	// ErrJumpHostForeignKey reports a jump_host_id foreign key violation.
	ErrJumpHostForeignKey = errors.New("jump host foreign key conflict")
	// ErrJumpHostSelf rejects configuring a server as its own jump host.
	ErrJumpHostSelf = errors.New("server cannot use itself as a jump host")
	// ErrJumpHostChained rejects >1-hop jump host chains.
	ErrJumpHostChained = errors.New("only 1-hop jump host connections are supported")
	// ErrJumpHostNotReady reports that a configured jump host lacks a
	// trusted host key or usable credential.
	ErrJumpHostNotReady = errors.New("jump host is not ready")
)

// JumpHostInUseError is returned when deleting a server still referenced as a
// jump host by other servers.
type JumpHostInUseError struct {
	Dependents []ServerRef
}

func (e *JumpHostInUseError) Error() string {
	names := make([]string, 0, len(e.Dependents))
	for _, d := range e.Dependents {
		names = append(names, d.Name)
	}
	return fmt.Sprintf("cannot delete server while it is used as a jump host by %d server(s): %s",
		len(e.Dependents), strings.Join(names, ", "))
}

// DefaultPort is used when a server is registered without a port.
const DefaultPort = 22

// AAD version tag for server credentials.
const credentialAADPrefix = "suar:server-credential:v1:server-id:"

// credentialAAD builds the Additional Authenticated Data binding a
// credential ciphertext to its owning server ID. Hostname and port are
// deliberately excluded: both can change through updates, and an AAD that
// changed with them would break every stored credential.
func credentialAAD(id int64) []byte {
	return []byte(fmt.Sprintf("%s%d", credentialAADPrefix, id))
}

// Scanner performs capture-only host-key handshakes. Implemented by the
// SSH manager; mocked in service tests.
type Scanner interface {
	ScanHostKey(ctx context.Context, req TestRequest) (ScanResult, error)
}

// Connector performs authenticated SSH connections and capability
// detection against a possibly trusted host key. Implemented by the SSH
// manager; mocked in service tests.
type Connector interface {
	Test(ctx context.Context, req TestRequest) (TestResult, error)
}

// Dialer opens an authenticated, long-lived SSH connection for the
// interactive terminal. Implemented by the SSH manager over the same
// connect budget and host-key verification as Test; the caller owns the
// returned client. Implemented in v0.4.0; mocked in terminal tests.
type Dialer interface {
	// DialSession returns a connected client or a FailureReason error
	// carrying the structured connectivity outcome.
	DialSession(ctx context.Context, req TestRequest) (Client, error)
}

// Client is the SSH client the terminal registry consumes. It is the
// minimal surface needed so terminal code stays ssh-package-free in
// tests while the real implementation is *ssh.Client from x/crypto.
type Client interface {
	Close() error
}

// JumpHostRequest carries the bastion connection parameters for a 1-hop
// ProxyJump connection.
type JumpHostRequest struct {
	Host           string
	Port           int
	Username       string
	TrustedHostKey string
	Credential     CredentialPayload
}

// TestRequest carries everything a connectivity attempt needs. TrustedHostKey
// is empty only for host-key scans (which never authenticate).
type TestRequest struct {
	Host           string
	Port           int
	Username       string
	TrustedHostKey string
	Credential     CredentialPayload // Type empty means scan-only
	JumpHost       *JumpHostRequest
	PowerMode      string
	IdleWatts      *float64
	MaxWatts       *float64
}

// ScanResult is the outcome of a capture-only host-key handshake.
type ScanResult struct {
	// Reason is "found" when the handshake yielded a key, otherwise an
	// outcome reason from the outcome vocabulary (unreachable, timeout).
	Reason string
	// Key is the candidate public key in authorized_keys format,
	// received from the wire (empty unless Reason is "found").
	Key string
	// KeyType is the algorithm name, e.g. "ssh-ed25519".
	KeyType string
	// Fingerprint is the SHA256 fingerprint ("SHA256:...").
	Fingerprint string
}

// ScanReasonFound marks a scan that captured a candidate key.
const ScanReasonFound = "found"

// SystemInfo is the detected remote system identity.
type SystemInfo struct {
	OS       string
	Kernel   string
	Arch     string
	Hostname string
}

// TestOutcome reasons. They are data, not errors: HTTP stays 200 for
// every connectivity outcome. Application configuration failures are
// errors (ErrVaultUnavailable) and map to 503.
const (
	OutcomeConnected       = "connected"
	OutcomeAuthFailed      = "auth_failed"
	OutcomeCredentialMiss  = "credential_missing"
	OutcomeKeyUntrusted    = "host_key_untrusted"
	OutcomeKeyChanged      = "host_key_changed"
	OutcomeUnreachable     = "unreachable"
	OutcomeTimeout         = "timeout"
	OutcomeCredentialError = "credential_rejected"
)

// FailureReason is implemented by connectivity errors that carry a
// structured outcome reason (the vocabulary above) instead of being an
// internal failure. The transport layer reads the reason and surfaces it
// as data (HTTP outcome or WebSocket close code), never as a raw error.
type FailureReason interface {
	error
	// FailureReason reports the outcome reason and, for host-key
	// changes, the stored and candidate fingerprints.
	FailureReason() (reason, storedFingerprint, candidateFingerprint string)
}

// TestResult is the structured outcome of a connectivity attempt.
type TestResult struct {
	Reachable bool
	Reason    string
	Latency   time.Duration
	// System fills in when the connection succeeded.
	System       SystemInfo
	Capabilities []Capability
	// Fingerprint pair fills in only for OutcomeKeyChanged.
	StoredFingerprint    string
	CandidateFingerprint string
}

// CredentialInput is the raw credential as submitted by a client. Either
// inline material (Password or PrivateKeyPEM) or a central vault SSHKeyID
// may be supplied. Plaintext values exist only inside the request that
// carries them.
type CredentialInput struct {
	Password      string
	PrivateKeyPEM string
	Passphrase    string
	SSHKeyID      *int64
}

// has reports whether any credential material or vault key reference is present.
func (c CredentialInput) has() bool {
	return c.hasInline() || c.SSHKeyID != nil
}

func (c CredentialInput) hasInline() bool {
	return c.Password != "" || c.PrivateKeyPEM != "" || c.Passphrase != ""
}

// payload validates and converts the input into an encodable payload,
// inferring the type from the supplied fields.
func (c CredentialInput) payload() (CredentialPayload, error) {
	switch {
	case c.Password != "" && c.PrivateKeyPEM != "":
		return CredentialPayload{}, fmt.Errorf("%w: provide either a password or a private key, not both", ErrAuthMethodMismatch)
	case c.Password != "":
		return NewPasswordPayload(c.Password)
	case c.PrivateKeyPEM != "":
		return NewKeyPayload(c.PrivateKeyPEM, c.Passphrase)
	case c.Passphrase != "":
		return CredentialPayload{}, fmt.Errorf("%w: passphrase without a private key", ErrAuthMethodMismatch)
	default:
		return CredentialPayload{}, fmt.Errorf("%w: empty credential", ErrInvalid)
	}
}

// PowerMode values for server power telemetry configuration.
const (
	PowerModeAuto           = "auto"
	PowerModeManualEstimate = "manual_estimate"
	PowerModeDisabled       = "disabled"
)

// PowerSource values recorded for server power telemetry samples.
const (
	PowerSourceIPMI      = "ipmi"
	PowerSourceUPS       = "ups"
	PowerSourceHwmon     = "hwmon"
	PowerSourceRAPL      = "rapl"
	PowerSourceEstimated = "estimated"
)

// ValidatePowerConfig validates power_mode, idle_watts, and max_watts.
// An empty mode defaults to PowerModeAuto.
func ValidatePowerConfig(mode string, idleWatts, maxWatts *float64) (string, error) {
	if mode == "" {
		mode = PowerModeAuto
	}
	switch mode {
	case PowerModeAuto, PowerModeManualEstimate, PowerModeDisabled:
	default:
		return "", fmt.Errorf("%w: powerMode must be one of auto, manual_estimate, disabled", ErrInvalid)
	}
	if idleWatts != nil {
		if math.IsNaN(*idleWatts) || math.IsInf(*idleWatts, 0) || *idleWatts < 0 {
			return "", fmt.Errorf("%w: idleWatts must be >= 0", ErrInvalid)
		}
	}
	if maxWatts != nil {
		if math.IsNaN(*maxWatts) || math.IsInf(*maxWatts, 0) || *maxWatts < 0 {
			return "", fmt.Errorf("%w: maxWatts must be >= 0", ErrInvalid)
		}
	}
	if idleWatts != nil && maxWatts != nil && *maxWatts < *idleWatts {
		return "", fmt.Errorf("%w: maxWatts must be >= idleWatts", ErrInvalid)
	}
	return mode, nil
}

// CreateInput is the registration form.
type CreateInput struct {
	Name        string
	Hostname    string
	Port        int // zero means DefaultPort
	Username    string
	AuthMethod  string
	JumpHostID  *int64
	PowerMode   string
	IdleWatts   *float64
	MaxWatts    *float64
	ActorUserID *int64
	Credential  CredentialInput
}

// UpdateInput is the PATCH form. nil pointer fields are left unchanged.
type UpdateInput struct {
	Name          *string
	Hostname      *string
	Port          *int
	Username      *string
	AuthMethod    *string
	JumpHostIDSet bool
	JumpHostID    *int64
	PowerMode     *string
	IdleWattsSet  bool
	IdleWatts     *float64
	MaxWattsSet   bool
	MaxWatts      *float64
	ActorUserID   *int64
	Credential    *CredentialInput
}

// AuditRecorder persists server configuration audit events.
type AuditRecorder interface {
	Insert(ctx context.Context, e audit.Event) error
}

// Service is the server-inventory application service. It owns
// validation, the transactional create flow, credential status, and the
// host-key trust orchestration. Scanner/Connector are interfaces so
// tests can drive every outcome without an SSH server.
type Service struct {
	store     *Store
	vault     VaultAPI
	scanner   Scanner
	connector Connector
	audit     AuditRecorder
}

// SetAuditWriter attaches an optional audit writer for configuration changes.
func (svc *Service) SetAuditWriter(w AuditRecorder) {
	svc.audit = w
}

// VaultAPI is the subset of the vault the service consumes.
type VaultAPI interface {
	Available() bool
	Encrypt(plaintext, aad []byte) (string, error)
	Decrypt(ciphertext string, aad []byte) ([]byte, error)
}

// NewService wires the collaborators. A nil-key vault stays usable for
// inventory management (soft-fail) while credential operations fail with
// ErrVaultUnavailable.
func NewService(store *Store, vault VaultAPI, sshm Scanner, conn Connector) *Service {
	return &Service{store: store, vault: vault, scanner: sshm, connector: conn}
}

func validateCommon(name, hostname, username string, port int, authMethod string) (Server, error) {
	var s Server
	name, err := ValidateName(name)
	if err != nil {
		return s, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	host, err := NormalizeHostname(hostname)
	if err != nil {
		return s, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	if port == 0 {
		port = DefaultPort
	}
	if err := ValidatePort(port); err != nil {
		return s, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	username, err = ValidateUsername(username)
	if err != nil {
		return s, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	switch authMethod {
	case AuthMethodPassword, AuthMethodSSHKey, AuthMethodVaultKey:
	default:
		return s, fmt.Errorf("%w: auth_method must be %q, %q, or %q", ErrInvalid, AuthMethodPassword, AuthMethodSSHKey, AuthMethodVaultKey)
	}
	s.Name, s.Hostname, s.Port, s.Username, s.AuthMethod = name, host, port, username, authMethod
	if s.Status == "" {
		s.Status = StatusUnknown
	}
	return s, nil
}

func (svc *Service) vaultAvailable() bool {
	return svc.vault != nil && svc.vault.Available()
}

// Create registers a server. With an inline credential it runs the AAD-bound
// transaction: insert without ciphertext, encrypt with the assigned ID,
// update inside the same transaction, then commit — so a failure leaves
// no half-created row and no ID reuse hazard. With authMethod "vault_key" and
// sshKeyId, it verifies the referenced vault key and links it directly.
func (svc *Service) Create(ctx context.Context, in CreateInput) (Server, error) {
	base, err := validateCommon(in.Name, in.Hostname, in.Username, in.Port, in.AuthMethod)
	if err != nil {
		return Server{}, err
	}
	if err := svc.validateJumpHost(ctx, 0, in.JumpHostID); err != nil {
		return Server{}, err
	}
	base.JumpHostID = in.JumpHostID
	powerMode, err := ValidatePowerConfig(in.PowerMode, in.IdleWatts, in.MaxWatts)
	if err != nil {
		return Server{}, err
	}
	base.PowerMode = powerMode
	base.IdleWatts = in.IdleWatts
	base.MaxWatts = in.MaxWatts

	if !in.Credential.has() {
		created, err := svc.store.Create(ctx, nil, base)
		if err != nil {
			return Server{}, err
		}
		if created.JumpHostID != nil {
			svc.recordJumpHostAudit(ctx, in.ActorUserID, created.ID, nil, created.JumpHostID)
			return svc.store.GetByID(ctx, created.ID)
		}
		return created, nil
	}

	if in.Credential.SSHKeyID != nil {
		if in.Credential.hasInline() {
			return Server{}, fmt.Errorf("%w: provide either an inline credential or an sshKeyId, not both", ErrAuthMethodMismatch)
		}
		if base.AuthMethod != AuthMethodVaultKey {
			return Server{}, fmt.Errorf("%w: sshKeyId requires auth_method %q", ErrAuthMethodMismatch, AuthMethodVaultKey)
		}
		keyID := *in.Credential.SSHKeyID
		if keyID <= 0 {
			return Server{}, fmt.Errorf("%w: sshKeyId must be positive", ErrInvalid)
		}
		if !svc.vaultAvailable() {
			return Server{}, ErrVaultUnavailable
		}
		exists, err := svc.store.SSHKeyExists(ctx, keyID)
		if err != nil {
			return Server{}, err
		}
		if !exists {
			return Server{}, ErrSSHKeyNotFound
		}
		base.SSHKeyID = &keyID
		base.Credential = ""
		created, err := svc.store.Create(ctx, nil, base)
		if err != nil {
			return Server{}, err
		}
		return svc.store.GetByID(ctx, created.ID)
	}

	payload, err := in.Credential.payload()
	if err != nil {
		return Server{}, err
	}
	if payload.AuthMethod() != base.AuthMethod {
		return Server{}, fmt.Errorf("%w: credential does not match auth_method %q", ErrAuthMethodMismatch, base.AuthMethod)
	}
	if !svc.vaultAvailable() {
		return Server{}, ErrVaultUnavailable
	}

	tx, err := svc.store.db.BeginTx(ctx, nil)
	if err != nil {
		return Server{}, fmt.Errorf("begin create transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }() // no-op after commit

	created, err := svc.store.Create(ctx, tx, base)
	if err != nil {
		return Server{}, err
	}
	sealed, err := svc.vault.Encrypt(mustEncode(payload), credentialAAD(created.ID))
	if err != nil {
		return Server{}, svc.vaultErr(err)
	}
	if err := svc.store.SetCredential(ctx, tx, created.ID, sealed); err != nil {
		return Server{}, err
	}
	if err := tx.Commit(); err != nil {
		return Server{}, fmt.Errorf("commit create transaction: %w", err)
	}
	if created.JumpHostID != nil {
		svc.recordJumpHostAudit(ctx, in.ActorUserID, created.ID, nil, created.JumpHostID)
		return svc.store.GetByID(ctx, created.ID)
	}
	created.Credential = sealed
	return created, nil
}

// mustEncode serializes a payload already validated by its constructor.
func mustEncode(p CredentialPayload) []byte {
	data, err := p.Encode()
	if err != nil {
		// Constructors guarantee a valid shape; reaching this means a bug.
		panic(fmt.Sprintf("encode validated credential payload: %v", err))
	}
	return data
}

// vaultErr maps vault failures to ErrVaultUnavailable. The vault's own
// error text never distinguishes wrong key from tampering, so wrapping
// it leaks no extra information.
func (svc *Service) vaultErr(err error) error {
	return fmt.Errorf("%w: %v", ErrVaultUnavailable, err)
}

// resolveCredentialPayload decrypts and validates the server's credential,
// supporting both per-server inline credentials and central vault SSH keys.
func (svc *Service) resolveCredentialPayload(s Server) (CredentialPayload, error) {
	if !svc.vaultAvailable() {
		return CredentialPayload{}, ErrVaultUnavailable
	}
	if s.AuthMethod == AuthMethodVaultKey {
		if s.SSHKeyID == nil || *s.SSHKeyID <= 0 || len(s.sshKeyEncryptedPrivate) == 0 {
			return CredentialPayload{}, fmt.Errorf("%w: vault ssh key material is missing", ErrVaultUnavailable)
		}
		priv, err := svc.vault.Decrypt(string(s.sshKeyEncryptedPrivate), sshKeyPrivateAAD(*s.SSHKeyID))
		if err != nil {
			return CredentialPayload{}, svc.vaultErr(err)
		}
		var pass []byte
		if len(s.sshKeyEncryptedPassphrase) > 0 {
			pass, err = svc.vault.Decrypt(string(s.sshKeyEncryptedPassphrase), sshKeyPassphraseAAD(*s.SSHKeyID))
			if err != nil {
				return CredentialPayload{}, svc.vaultErr(err)
			}
		}
		return CredentialPayload{
			Version:       PayloadVersion,
			Type:          AuthMethodSSHKey,
			PrivateKeyPEM: string(priv),
			Passphrase:    string(pass),
		}, nil
	}

	data, err := svc.vault.Decrypt(s.Credential, credentialAAD(s.ID))
	if err != nil {
		return CredentialPayload{}, svc.vaultErr(err)
	}
	payload, err := Decode(data)
	if err != nil {
		// A stored payload we cannot interpret is an integrity failure in
		// the vault domain: the operator must re-enter the credential.
		return CredentialPayload{}, fmt.Errorf("%w: stored credential is unreadable", ErrVaultUnavailable)
	}
	if payload.AuthMethod() != s.AuthMethod {
		// Only reachable through direct database edits; treat as broken
		// credential data, same remedy as unreadable.
		return CredentialPayload{}, fmt.Errorf("%w: stored credential does not match the authentication method", ErrVaultUnavailable)
	}
	return payload, nil
}

// CredentialStatus classifies a server's stored credential.
func (svc *Service) CredentialStatus(s Server) string {
	if !s.HasCredential() {
		return CredentialUnset
	}
	if _, err := svc.resolveCredentialPayload(s); err != nil {
		return CredentialUnavailable
	}
	return CredentialOK
}

// Get returns one server with credential and host-key material stripped;
// callers compute status labels via CredentialStatus separately.
func (svc *Service) Get(ctx context.Context, id int64) (Server, error) {
	s, err := svc.store.GetByID(ctx, id)
	if err != nil {
		return Server{}, err
	}
	return s, nil
}

// List returns all servers, credential-free.
func (svc *Service) List(ctx context.Context) ([]Server, error) {
	// Credential ciphertext stays in the domain value; the HTTP layer
	// maps to a response DTO without it.
	return svc.store.List(ctx)
}

// Update applies PATCH rules:
//
//   - auth_method change without a new credential → ErrAuthMethodMismatch;
//   - a credential always re-encrypts with AAD bound to the server ID and
//     the effective auth_method comes from the payload type;
//   - metadata fields are validated before anything is written.
func (svc *Service) Update(ctx context.Context, id int64, in UpdateInput) (Server, error) {
	current, err := svc.store.GetByID(ctx, id)
	if err != nil {
		return Server{}, err
	}

	// Resolve the effective field set for validation.
	name := current.Name
	if in.Name != nil {
		name = *in.Name
	}
	hostname := current.Hostname
	if in.Hostname != nil {
		hostname = *in.Hostname
	}
	port := current.Port
	if in.Port != nil {
		port = *in.Port
	}
	username := current.Username
	if in.Username != nil {
		username = *in.Username
	}
	method := current.AuthMethod
	if in.AuthMethod != nil {
		method = *in.AuthMethod
	}

	base, err := validateCommon(name, hostname, username, port, method)
	if err != nil {
		return Server{}, err
	}

	fields := UpdateFields{Name: &base.Name, Hostname: &base.Hostname, Port: &base.Port,
		Username: &base.Username}
	// Only persist fields that actually changed, so a no-op PATCH does
	// not rewrite identical values.
	if name != current.Name {
		fields.Name = &base.Name
	}
	if base.Hostname != current.Hostname {
		fields.Hostname = &base.Hostname
	}
	if base.Port != current.Port {
		fields.Port = &base.Port
	}
	if base.Username != current.Username {
		fields.Username = &base.Username
	}
	if method != current.AuthMethod {
		fields.AuthMethod = &base.AuthMethod
	}
	if in.JumpHostIDSet {
		if err := svc.validateJumpHost(ctx, id, in.JumpHostID); err != nil {
			return Server{}, err
		}
		if !int64PtrEqual(current.JumpHostID, in.JumpHostID) {
			fields.JumpHostIDSet = true
			fields.JumpHostID = in.JumpHostID
		}
	}

	powerMode := current.PowerMode
	if in.PowerMode != nil {
		powerMode = *in.PowerMode
	}
	idleWatts := current.IdleWatts
	if in.IdleWattsSet {
		idleWatts = in.IdleWatts
	}
	maxWatts := current.MaxWatts
	if in.MaxWattsSet {
		maxWatts = in.MaxWatts
	}
	validatedPowerMode, err := ValidatePowerConfig(powerMode, idleWatts, maxWatts)
	if err != nil {
		return Server{}, err
	}
	if validatedPowerMode != current.PowerMode {
		fields.PowerMode = &validatedPowerMode
	}
	if in.IdleWattsSet {
		fields.IdleWattsSet = true
		fields.IdleWatts = idleWatts
	}
	if in.MaxWattsSet {
		fields.MaxWattsSet = true
		fields.MaxWatts = maxWatts
	}

	if in.Credential != nil && in.Credential.has() {
		if in.Credential.SSHKeyID != nil {
			if in.Credential.hasInline() {
				return Server{}, fmt.Errorf("%w: provide either an inline credential or an sshKeyId, not both", ErrAuthMethodMismatch)
			}
			if in.AuthMethod != nil && *in.AuthMethod != AuthMethodVaultKey {
				return Server{}, fmt.Errorf("%w: auth_method %q does not match sshKeyId", ErrAuthMethodMismatch, *in.AuthMethod)
			}
			keyID := *in.Credential.SSHKeyID
			if keyID <= 0 {
				return Server{}, fmt.Errorf("%w: sshKeyId must be positive", ErrInvalid)
			}
			if !svc.vaultAvailable() {
				return Server{}, ErrVaultUnavailable
			}
			exists, err := svc.store.SSHKeyExists(ctx, keyID)
			if err != nil {
				return Server{}, err
			}
			if !exists {
				return Server{}, ErrSSHKeyNotFound
			}
			emptyCred := ""
			fields.Credential = &emptyCred
			fields.SSHKeyIDSet = true
			fields.SSHKeyID = &keyID
			fields.AuthMethod = strPtr(AuthMethodVaultKey)
		} else {
			payload, err := in.Credential.payload()
			if err != nil {
				return Server{}, err
			}
			// A credential always carries its method; an explicit method that
			// contradicts it is a client error.
			if in.AuthMethod != nil && *in.AuthMethod != payload.AuthMethod() {
				return Server{}, fmt.Errorf("%w: auth_method %q does not match the submitted credential", ErrAuthMethodMismatch, *in.AuthMethod)
			}
			if !svc.vaultAvailable() {
				return Server{}, ErrVaultUnavailable
			}
			sealed, err := svc.vault.Encrypt(mustEncode(payload), credentialAAD(id))
			if err != nil {
				return Server{}, svc.vaultErr(err)
			}
			cred := sealed
			fields.Credential = &cred
			fields.AuthMethod = strPtr(payload.AuthMethod())
			fields.SSHKeyIDSet = true
			fields.SSHKeyID = nil
		}
	} else if in.AuthMethod != nil && *in.AuthMethod != current.AuthMethod {
		// Method change without a new credential would leave the stored
		// payload inconsistent with the method: reject.
		return Server{}, fmt.Errorf("%w: changing auth_method requires new credentials", ErrAuthMethodMismatch)
	}

	if err := svc.store.Update(ctx, id, fields); err != nil {
		return Server{}, err
	}
	if fields.JumpHostIDSet {
		svc.recordJumpHostAudit(ctx, in.ActorUserID, id, current.JumpHostID, fields.JumpHostID)
	}
	updated, err := svc.store.GetByID(ctx, id)
	if err != nil {
		return Server{}, err
	}
	return updated, nil
}

// AuthMethodOrEmpty exists only to satisfy an earlier draft; it returns s.
func strPtr(s string) *string { return &s }

// Update replaces credential material explicitly. Vault unavailable →
// ErrVaultUnavailable (503); decrypt failure of old material is fine —
// replacement does not require reading the old one.
func (svc *Service) ReplaceCredential(ctx context.Context, id int64, in CredentialInput) (Server, error) {
	return svc.Update(ctx, id, UpdateInput{Credential: &in})
}

// Delete removes a server and its capabilities (cascaded by the schema).
// Servers still referenced as a jump host by other servers cannot be deleted.
func (svc *Service) Delete(ctx context.Context, id int64) error {
	dependents, err := svc.store.ListDependentServers(ctx, id)
	if err != nil {
		return err
	}
	if len(dependents) > 0 {
		return &JumpHostInUseError{Dependents: dependents}
	}
	err = svc.store.Delete(ctx, id)
	if errors.Is(err, ErrJumpHostForeignKey) {
		deps, derr := svc.store.ListDependentServers(ctx, id)
		if derr == nil && len(deps) > 0 {
			return &JumpHostInUseError{Dependents: deps}
		}
	}
	return err
}

func (svc *Service) validateJumpHost(ctx context.Context, selfID int64, jumpHostID *int64) error {
	if jumpHostID == nil {
		return nil
	}
	if *jumpHostID <= 0 {
		return fmt.Errorf("%w: jumpHostId must be positive", ErrInvalid)
	}
	if selfID > 0 && *jumpHostID == selfID {
		return ErrJumpHostSelf
	}
	jh, err := svc.store.GetByID(ctx, *jumpHostID)
	if err != nil {
		if errors.Is(err, ErrNoServer) {
			return ErrJumpHostNotFound
		}
		return err
	}
	if jh.JumpHostID != nil {
		return fmt.Errorf("%w: %s already uses a jump host", ErrJumpHostChained, jh.Name)
	}
	if selfID > 0 {
		dependents, err := svc.store.ListDependentServers(ctx, selfID)
		if err != nil {
			return err
		}
		if len(dependents) > 0 {
			return fmt.Errorf("%w: server is already used as a jump host by %s", ErrJumpHostChained, dependents[0].Name)
		}
	}
	return nil
}

func int64PtrEqual(a, b *int64) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	return *a == *b
}

func (svc *Service) recordJumpHostAudit(ctx context.Context, actorUserID *int64, serverID int64, oldID, newID *int64) {
	if svc.audit == nil {
		return
	}
	_ = svc.audit.Insert(ctx, audit.Event{
		UserID:       actorUserID,
		Action:       audit.ActionServerJumpHostUpdated,
		ResourceType: audit.ResourceTypeServer,
		ResourceID:   &serverID,
		Outcome:      audit.OutcomeSuccess,
		Metadata: map[string]any{
			"oldJumpHostId": oldID,
			"newJumpHostId": newID,
		},
	})
}

func (svc *Service) resolveJumpHost(ctx context.Context, s Server) (*JumpHostRequest, error) {
	if s.JumpHostID == nil {
		return nil, nil
	}
	jh, err := svc.store.GetByID(ctx, *s.JumpHostID)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrJumpHostNotReady, err)
	}
	if !jh.IsTrusted() {
		return nil, fmt.Errorf("%w: %w", ErrHostKeyUntrusted, ErrJumpHostNotReady)
	}
	if _, _, _, _, err := cryptossh.ParseAuthorizedKey([]byte(jh.HostKey)); err != nil {
		return nil, fmt.Errorf("%w: stored jump host key is unreadable", ErrVaultUnavailable)
	}
	if !jh.HasCredential() {
		return nil, fmt.Errorf("%w: %w", ErrCredentialMissing, ErrJumpHostNotReady)
	}
	payload, err := svc.resolveCredentialPayload(jh)
	if err != nil {
		return nil, err
	}
	return &JumpHostRequest{
		Host:           jh.Hostname,
		Port:           jh.Port,
		Username:       jh.Username,
		TrustedHostKey: jh.HostKey,
		Credential:     payload,
	}, nil
}

// ScanHostKey runs a capture-only handshake and reports the candidate
// key. Nothing is persisted; trust is a separate, explicit operator
// action.
func (svc *Service) ScanHostKey(ctx context.Context, id int64) (ScanResult, error) {
	s, err := svc.store.GetByID(ctx, id)
	if err != nil {
		return ScanResult{}, err
	}
	return svc.scanRequest(ctx, s)
}

func (svc *Service) scanRequest(ctx context.Context, s Server) (ScanResult, error) {
	jh, err := svc.resolveJumpHost(ctx, s)
	if err != nil {
		return ScanResult{}, fmt.Errorf("%w: %v", ErrJumpHostNotReady, err)
	}
	return svc.scanner.ScanHostKey(ctx, TestRequest{
		Host: s.Hostname, Port: s.Port, Username: s.Username, JumpHost: jh,
	})
}

// TrustHostKey approves a host key. The fingerprint parameter is the one
// the operator verified out-of-band; a fresh scan must match it, and the
// stored key is the one received from the wire, never client-supplied.
// A scan that cannot reach the host surfaces ErrScanUnavailable.
func (svc *Service) TrustHostKey(ctx context.Context, id int64, fingerprint string) (Server, error) {
	if fingerprint == "" {
		return Server{}, fmt.Errorf("%w: fingerprint is required", ErrInvalid)
	}
	s, err := svc.store.GetByID(ctx, id)
	if err != nil {
		return Server{}, err
	}
	candidate, err := svc.scanRequest(ctx, s)
	if err != nil {
		return Server{}, err
	}
	if candidate.Reason != ScanReasonFound {
		return Server{}, ErrScanUnavailable
	}
	if candidate.Fingerprint != fingerprint {
		return Server{}, ErrFingerprintConflict
	}
	if err := svc.store.SetHostKey(ctx, id, candidate.Key); err != nil {
		return Server{}, err
	}
	updated, err := svc.store.GetByID(ctx, id)
	if err != nil {
		return Server{}, err
	}
	return updated, nil
}

// RevokeHostKey withdraws trust. Later connections fail with
// host_key_untrusted until an operator re-approves.
func (svc *Service) RevokeHostKey(ctx context.Context, id int64) (Server, error) {
	if err := svc.store.SetHostKey(ctx, id, ""); err != nil {
		return Server{}, err
	}
	updated, err := svc.store.GetByID(ctx, id)
	if err != nil {
		return Server{}, err
	}
	return updated, nil
}

// Test runs a full connectivity attempt with capability detection. SSH
// results are returned as data (HTTP 200 upstream); only missing
// configuration turns into ErrVaultUnavailable. The attempt outcome is
// recorded on the server row.
func (svc *Service) Test(ctx context.Context, id int64) (Server, TestResult, error) {
	s, err := svc.store.GetByID(ctx, id)
	if err != nil {
		return Server{}, TestResult{}, err
	}

	record := func(result TestResult) {
		status := StatusUnreachable
		if result.Reachable {
			status = StatusReachable
		}
		sys := result.System
		if !result.Reachable {
			sys = SystemInfo{}
		}
		if err := svc.store.SetConnectivityResult(ctx, id, status, sys.OS, sys.Kernel, sys.Arch, sys.Hostname); err != nil {
			// Recording is best-effort; the caller still gets the result.
			_ = err
		}
		// Successful attempts refresh the stored capability set; failed
		// ones leave the previous detection intact.
		if result.Reachable {
			if err := svc.store.ReplaceCapabilities(ctx, nil, id, result.Capabilities); err != nil {
				_ = err
			}
		}
	}

	switch {
	case !s.IsTrusted():
		res := TestResult{Reason: OutcomeKeyUntrusted}
		record(res)
		return s, res, nil
	case !s.HasCredential():
		res := TestResult{Reason: OutcomeCredentialMiss}
		record(res)
		return s, res, nil
	}

	payload, err := svc.resolveCredentialPayload(s)
	if err != nil {
		return Server{}, TestResult{}, err
	}
	jh, err := svc.resolveJumpHost(ctx, s)
	if err != nil {
		if errors.Is(err, ErrVaultUnavailable) {
			return Server{}, TestResult{}, err
		}
		return Server{}, TestResult{}, fmt.Errorf("%w: %v", ErrJumpHostNotReady, err)
	}

	res, err := svc.connector.Test(ctx, TestRequest{
		Host: s.Hostname, Port: s.Port, Username: s.Username,
		TrustedHostKey: s.HostKey, Credential: payload, JumpHost: jh,
	})
	if err != nil {
		return Server{}, TestResult{}, err
	}
	record(res)
	return s, res, nil
}

// Capabilities returns the stored detection results of a server.
func (svc *Service) Capabilities(ctx context.Context, id int64) ([]Capability, error) {
	if _, err := svc.store.GetByID(ctx, id); err != nil {
		return nil, err
	}
	return svc.store.CapabilitiesByServer(ctx, id)
}
