package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"suar/internal/auth"
	"suar/internal/database"
	"suar/internal/server"
)

// ServerService is the application service consumed by the server
// inventory endpoints.
type ServerService interface {
	List(ctx context.Context) ([]server.Server, error) //nolint:context-as-argument // interface shape
	Get(ctx context.Context, id int64) (server.Server, error)
	Create(ctx context.Context, in server.CreateInput) (server.Server, error)
	Update(ctx context.Context, id int64, in server.UpdateInput) (server.Server, error)
	SetVisibility(ctx context.Context, id int64, hidden bool, actorUserID *int64) (server.Server, error)
	Delete(ctx context.Context, id int64) error
	CredentialStatus(s server.Server) string
	Test(ctx context.Context, id int64) (server.Server, server.TestResult, error)
	ScanHostKey(ctx context.Context, id int64) (server.ScanResult, error)
	TrustHostKey(ctx context.Context, id int64, fingerprint string) (server.Server, error)
	RevokeHostKey(ctx context.Context, id int64) (server.Server, error)
	Capabilities(ctx context.Context, id int64) ([]server.Capability, error)
	// TerminalPrereqs verifies the terminal preconditions (server
	// exists, host key trusted, credential available) and returns the
	// trusted host key's fingerprint.
	TerminalPrereqs(ctx context.Context, id int64) (fingerprint string, err error)
}

// maxServersBody bounds request bodies for server endpoints; the largest
// legitimate payload is a PEM private key (capped at 32 KiB by the
// service) plus JSON overhead.
const maxServersBody = 96 << 10

// serverResponse is the API projection of a server. Credential
// ciphertext and host-key material are structurally absent: the fields
// are never serialized, so a response cannot leak them.
type serverResponse struct {
	ID                       int64    `json:"id"`
	Name                     string   `json:"name"`
	Hostname                 string   `json:"hostname"`
	Port                     int      `json:"port"`
	Username                 string   `json:"username"`
	AuthMethod               string   `json:"authMethod"`
	CredentialStatus         string   `json:"credentialStatus"`
	SSHKeyID                 *int64   `json:"sshKeyId,omitempty"`
	SSHKeyName               string   `json:"sshKeyName,omitempty"`
	SSHKeyFingerprint        string   `json:"sshKeyFingerprint,omitempty"`
	JumpHostID               *int64   `json:"jumpHostId"`
	JumpHostName             string   `json:"jumpHostName,omitempty"`
	JumpHostIDs              []int64  `json:"jumpHostIds"`
	PowerMode                string   `json:"powerMode"`
	IdleWatts                *float64 `json:"idleWatts"`
	MaxWatts                 *float64 `json:"maxWatts"`
	HiddenFromFleet          bool     `json:"hiddenFromFleet"`
	HostKeyStatus            string   `json:"hostKeyStatus"`
	HostKeyAddedAt           *string  `json:"hostKeyAddedAt"`
	OS                       *string  `json:"os"`
	Kernel                   *string  `json:"kernel"`
	Architecture             *string  `json:"architecture"`
	RemoteHostname           *string  `json:"remoteHostname"`
	Status                   string   `json:"status"`
	LastTestedAt             *string  `json:"lastTestedAt"`
	SecurityGrade            *string  `json:"security_grade"`
	SecurityScore            *int     `json:"security_score"`
	SecurityOpenCritical     int      `json:"security_open_critical"`
	SecurityOpenHigh         int      `json:"security_open_high"`
	SecurityRestrictedChecks int      `json:"security_restricted_checks"`
	SecurityUpdatesPending   int      `json:"security_updates_pending"`
	RebootRequiredSince      *string  `json:"reboot_required_since"`
	SecurityAuditedAt        *string  `json:"security_audited_at"`
	SecurityDriftDetected    bool     `json:"security_drift_detected"`
	SecurityPersistenceDrift bool     `json:"security_persistence_drift"`
	AuthorizedKeysCount      int      `json:"authorized_keys_count"`
	AuthAnomalyDetected      bool     `json:"auth_anomaly_detected"`
	AuthFailedLogins1h       int      `json:"auth_failed_logins_1h"`
	AuthGuardEngine          string   `json:"auth_guard_engine"`
	AuthAuditedAt            *string  `json:"auth_audited_at"`
	JITApprovalRequired      bool     `json:"jit_approval_required"`
	JITMaxDurationMinutes    int      `json:"jit_max_duration_minutes"`
	JITEnforceForAdmins      bool     `json:"jit_enforce_for_admins"`
	CreatedAt                string   `json:"createdAt"`
	UpdatedAt                string   `json:"updatedAt"`
}

func strOrNil(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func timeOrNil(t time.Time) *string {
	if t.IsZero() {
		return nil
	}
	s := t.UTC().Format(time.RFC3339)
	return &s
}

// toServerResponse projects a domain server to its API shape. The
// credentialStatus argument comes from the service (it may need vault
// access, which the DTO must not know about).
func toServerResponse(s server.Server, credStatus string) serverResponse {
	hostKeyStatus := server.HostKeyUntrusted
	if s.IsTrusted() {
		hostKeyStatus = server.HostKeyTrusted
	}
	return serverResponse{
		ID: s.ID, Name: s.Name, Hostname: s.Hostname, Port: s.Port,
		Username: s.Username, AuthMethod: s.AuthMethod,
		CredentialStatus:         credStatus,
		SSHKeyID:                 s.SSHKeyID,
		SSHKeyName:               s.SSHKeyName,
		SSHKeyFingerprint:        s.SSHKeyFingerprint,
		JumpHostID:               s.JumpHostID,
		JumpHostName:             s.JumpHostName,
		JumpHostIDs:              jumpHostIDsOrEmpty(s),
		PowerMode:                s.PowerMode,
		IdleWatts:                s.IdleWatts,
		MaxWatts:                 s.MaxWatts,
		HiddenFromFleet:          s.HiddenFromFleet,
		HostKeyStatus:            hostKeyStatus,
		HostKeyAddedAt:           timeOrNil(s.HostKeyAdded),
		OS:                       strOrNil(s.OS),
		Kernel:                   strOrNil(s.Kernel),
		Architecture:             strOrNil(s.Architecture),
		RemoteHostname:           strOrNil(s.RemoteHostname),
		Status:                   s.Status,
		LastTestedAt:             timeOrNil(s.LastTested),
		SecurityGrade:            s.SecurityGrade,
		SecurityScore:            s.SecurityScore,
		SecurityOpenCritical:     s.SecurityOpenCritical,
		SecurityOpenHigh:         s.SecurityOpenHigh,
		SecurityRestrictedChecks: s.SecurityRestrictedChecks,
		SecurityUpdatesPending:   s.SecurityUpdatesPending,
		RebootRequiredSince:      timeOrNilPtr(s.RebootRequiredSince),
		SecurityAuditedAt:        timeOrNilPtr(s.SecurityAuditedAt),
		SecurityDriftDetected:    s.SecurityDriftDetected,
		SecurityPersistenceDrift: s.SecurityPersistenceDrift,
		AuthorizedKeysCount:      s.AuthorizedKeysCount,
		AuthAnomalyDetected:      s.AuthAnomalyDetected,
		AuthFailedLogins1h:       s.AuthFailedLogins1h,
		AuthGuardEngine:          s.AuthGuardEngine,
		AuthAuditedAt:            timeOrNilPtr(s.AuthAuditedAt),
		JITApprovalRequired:      s.JITApprovalRequired,
		JITMaxDurationMinutes:    s.JITMaxDurationMinutes,
		JITEnforceForAdmins:      s.JITEnforceForAdmins,
		CreatedAt:                s.CreatedAt.UTC().Format(time.RFC3339),
		UpdatedAt:                s.UpdatedAt.UTC().Format(time.RFC3339),
	}
}

func timeOrNilPtr(t *time.Time) *string {
	if t == nil || t.IsZero() {
		return nil
	}
	s := t.UTC().Format(time.RFC3339)
	return &s
}

// credentialRequest is the credential part of create/patch bodies.
type credentialRequest struct {
	Password      string `json:"password"`
	PrivateKeyPEM string `json:"privateKeyPEM"`
	Passphrase    string `json:"passphrase"`
	SSHKeyID      *int64 `json:"sshKeyId"`
}

func (c credentialRequest) input() server.CredentialInput {
	return server.CredentialInput{
		Password: c.Password, PrivateKeyPEM: c.PrivateKeyPEM, Passphrase: c.Passphrase,
		SSHKeyID: c.SSHKeyID,
	}
}

type createServerRequest struct {
	Name                  string             `json:"name"`
	Hostname              string             `json:"hostname"`
	Port                  int                `json:"port"`
	Username              string             `json:"username"`
	AuthMethod            string             `json:"authMethod"`
	JumpHostID            *int64             `json:"jumpHostId"`
	JumpHostIDs           []int64            `json:"jumpHostIds"`
	GroupIDs              []int64            `json:"groupIds"`
	TagIDs                []int64            `json:"tagIds"`
	PowerMode             string             `json:"powerMode"`
	IdleWatts             *float64           `json:"idleWatts"`
	MaxWatts              *float64           `json:"maxWatts"`
	HiddenFromFleet       bool               `json:"hiddenFromFleet"`
	JITApprovalRequired   bool               `json:"jit_approval_required"`
	JITMaxDurationMinutes int                `json:"jit_max_duration_minutes"`
	JITEnforceForAdmins   bool               `json:"jit_enforce_for_admins"`
	Credential            *credentialRequest `json:"credential"`
}

// jumpHostIDsOrEmpty renders the ordered chain as a JSON array, falling back
// to the legacy single jump_host_id for rows written before v1.7.0.
func jumpHostIDsOrEmpty(s server.Server) []int64 {
	if len(s.JumpHostIDs) > 0 {
		return s.JumpHostIDs
	}
	if s.JumpHostID != nil {
		return []int64{*s.JumpHostID}
	}
	return []int64{}
}

type updateServerRequest struct {
	Name                  *string            `json:"name"`
	Hostname              *string            `json:"hostname"`
	Port                  *int               `json:"port"`
	Username              *string            `json:"username"`
	AuthMethod            *string            `json:"authMethod"`
	JumpHostID            optionalInt64      `json:"jumpHostId"`
	JumpHostIDs           optionalInt64Slice `json:"jumpHostIds"`
	PowerMode             *string            `json:"powerMode"`
	IdleWatts             optionalFloat64    `json:"idleWatts"`
	MaxWatts              optionalFloat64    `json:"maxWatts"`
	HiddenFromFleet       *bool              `json:"hiddenFromFleet"`
	JITApprovalRequired   *bool              `json:"jit_approval_required"`
	JITMaxDurationMinutes *int               `json:"jit_max_duration_minutes"`
	JITEnforceForAdmins   *bool              `json:"jit_enforce_for_admins"`
	Credential            *credentialRequest `json:"credential"`
}

func derefInt64Slice(v []int64) []int64 { return v }

type hostKeyRequest struct {
	Fingerprint string `json:"fingerprint"`
}

// decodeBody parses a single JSON value of at most limit bytes, rejecting
// unknown fields and any trailing tokens after the root value.
func decodeBody(w http.ResponseWriter, r *http.Request, limit int64, v any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeError(w, http.StatusRequestEntityTooLarge, "invalid_request", "request body too large")
			return false
		}
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid JSON body")
		return false
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeError(w, http.StatusRequestEntityTooLarge, "invalid_request", "request body too large")
			return false
		}
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid JSON body")
		return false
	}
	return true
}

// writeServiceError maps service-layer errors to the HTTP contract:
// 400/404/409/503 per the documented vocabulary; anything else is an
// internal error whose message never reaches the client.
func writeServiceError(w http.ResponseWriter, log *slog.Logger, err error) bool {
	if err == nil {
		return false
	}
	var dup server.ErrDuplicate
	var jhInUse *server.JumpHostInUseError
	switch {
	case errors.Is(err, server.ErrNoServer), errors.Is(err, server.ErrSSHKeyNotFound), errors.Is(err, server.ErrJumpHostNotFound):
		writeError(w, http.StatusNotFound, "not_found", "resource not found")
	case errors.Is(err, server.ErrAuthMethodMismatch):
		writeError(w, http.StatusBadRequest, "invalid_request", "authentication method and credential do not match")
	case errors.Is(err, server.ErrJumpHostSelf):
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
	case errors.Is(err, server.ErrVaultUnavailable):
		writeError(w, http.StatusServiceUnavailable, "key_unavailable", "credential encryption key not available")
	case errors.Is(err, server.ErrScanUnavailable):
		writeError(w, http.StatusServiceUnavailable, "scan_failed", "host unreachable during trust confirmation")
	case errors.As(err, &jhInUse):
		type dependentDTO struct {
			ID   int64  `json:"id"`
			Name string `json:"name"`
		}
		deps := make([]dependentDTO, 0, len(jhInUse.Dependents))
		for _, dep := range jhInUse.Dependents {
			deps = append(deps, dependentDTO{ID: dep.ID, Name: dep.Name})
		}
		writeJSON(w, http.StatusConflict, map[string]any{
			"error": map[string]any{
				"code":       "jump_host_in_use",
				"message":    jhInUse.Error(),
				"dependents": deps,
			},
		})
	case errors.Is(err, server.ErrJumpHostChained):
		writeError(w, http.StatusConflict, "jump_host_chained", err.Error())
	case errors.Is(err, server.ErrJumpHostNotReady):
		writeError(w, http.StatusConflict, "jump_host_not_ready", "jump host must have a trusted host key and valid credential before connecting")
	case errors.Is(err, server.ErrFingerprintConflict):
		writeError(w, http.StatusConflict, "conflict", "host key fingerprint does not match the scanned key")
	case errors.Is(err, server.ErrSoloAdminLockout):
		writeError(w, http.StatusConflict, "solo_admin_lockout", "cannot enforce JIT approvals for admins with fewer than 2 active administrators")
	case errors.Is(err, server.ErrForbidden):
		writeError(w, http.StatusForbidden, "forbidden", "insufficient permissions")
	case errors.As(err, &dup):
		writeError(w, http.StatusConflict, "conflict", "duplicate "+dup.Constraint)
	case errors.Is(err, server.ErrPayloadInvalid), errors.Is(err, server.ErrUnknownPayloadVersion), errors.Is(err, server.ErrInvalid):
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid request")
	default:
		log.Error("server service error", "error", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
	}
	return true
}

func parseID(w http.ResponseWriter, r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusNotFound, "not_found", "resource not found")
		return 0, false
	}
	return id, true
}

// handleListServers lists the inventory, credential-free.
func handleListServers(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		servers, err := d.Servers.List(r.Context())
		if !writeServiceError(w, d.Log, err) {
			out := make([]serverResponse, 0, len(servers))
			for _, s := range servers {
				out = append(out, toServerResponse(s, d.Servers.CredentialStatus(s)))
			}
			writeJSON(w, http.StatusOK, map[string]any{"servers": out})
		}
	}
}

// handleGetServer returns one server's projection.
func handleGetServer(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := parseID(w, r)
		if !ok {
			return
		}
		if !enforceServerScope(w, r, d, id) {
			return
		}
		s, err := d.Servers.Get(r.Context(), id)
		if !writeServiceError(w, d.Log, err) {
			writeJSON(w, http.StatusOK, toServerResponse(s, d.Servers.CredentialStatus(s)))
		}
	}
}

// handleCreateServer registers a server, credential optional.
func handleCreateServer(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req createServerRequest
		if !decodeBody(w, r, maxServersBody, &req) {
			return
		}
		// jumpHostIds, when present, is the source of truth; the legacy
		// single jumpHostId still works on its own.
		chain := req.JumpHostIDs
		legacy := req.JumpHostID
		if chain != nil {
			legacy = nil
			for _, hopID := range chain {
				if hopID > 0 && !enforceServerScope(w, r, d, hopID) {
					return
				}
			}
		} else if legacy != nil && *legacy > 0 {
			if !enforceServerScope(w, r, d, *legacy) {
				return
			}
		}
		for _, gid := range req.GroupIDs {
			if !enforceGroupScope(w, r, gid) {
				return
			}
		}
		for _, tid := range req.TagIDs {
			if !enforceTagScope(w, r, tid) {
				return
			}
		}
		var actorRole string
		if id, ok := IdentityFrom(r.Context()); ok {
			actorRole = string(id.Role)
		}
		if auth.Role(actorRole) != auth.RoleAdmin {
			if req.JITApprovalRequired || req.JITEnforceForAdmins || (req.JITMaxDurationMinutes != 0 && req.JITMaxDurationMinutes != server.DefaultJITMaxDurationMinutes) {
				writeError(w, http.StatusForbidden, "forbidden", "only administrators may configure server JIT approval policy")
				return
			}
		}
		in := server.CreateInput{
			Name: req.Name, Hostname: req.Hostname, Port: req.Port,
			Username: req.Username, AuthMethod: req.AuthMethod,
			JumpHostID:            legacy,
			JumpHostIDs:           chain,
			GroupIDs:              req.GroupIDs,
			TagIDs:                req.TagIDs,
			PowerMode:             req.PowerMode,
			IdleWatts:             req.IdleWatts,
			MaxWatts:              req.MaxWatts,
			HiddenFromFleet:       req.HiddenFromFleet,
			JITApprovalRequired:   req.JITApprovalRequired,
			JITMaxDurationMinutes: req.JITMaxDurationMinutes,
			JITEnforceForAdmins:   req.JITEnforceForAdmins,
			ActorRole:             actorRole,
		}
		if id, ok := IdentityFrom(r.Context()); ok {
			uid := id.ID
			in.ActorUserID = &uid
		}
		if req.Credential != nil {
			cred := req.Credential.input()
			in.Credential = cred
		}
		created, err := d.Servers.Create(r.Context(), in)
		if !writeServiceError(w, d.Log, err) {
			writeJSON(w, http.StatusCreated, toServerResponse(created, d.Servers.CredentialStatus(created)))
		}
	}
}

// handleUpdateServer applies PATCH rules to one server.
func handleUpdateServer(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := parseID(w, r)
		if !ok {
			return
		}
		if !enforceServerScope(w, r, d, id) {
			return
		}
		var req updateServerRequest
		if !decodeBody(w, r, maxServersBody, &req) {
			return
		}
		if req.JumpHostID.Set && req.JumpHostID.Value != nil && *req.JumpHostID.Value > 0 {
			if !enforceServerScope(w, r, d, *req.JumpHostID.Value) {
				return
			}
		}
		if req.JumpHostIDs.Set {
			for _, hopID := range derefInt64Slice(req.JumpHostIDs.Value) {
				if hopID > 0 && !enforceServerScope(w, r, d, hopID) {
					return
				}
			}
		}
		var actorRole string
		if identity, ok := IdentityFrom(r.Context()); ok {
			actorRole = string(identity.Role)
		}
		if auth.Role(actorRole) != auth.RoleAdmin && (req.JITApprovalRequired != nil || req.JITMaxDurationMinutes != nil || req.JITEnforceForAdmins != nil) {
			cur, err := d.Servers.Get(r.Context(), id)
			if writeServiceError(w, d.Log, err) {
				return
			}
			jitChanged := (req.JITApprovalRequired != nil && *req.JITApprovalRequired != cur.JITApprovalRequired) ||
				(req.JITMaxDurationMinutes != nil && *req.JITMaxDurationMinutes != cur.JITMaxDurationMinutes) ||
				(req.JITEnforceForAdmins != nil && *req.JITEnforceForAdmins != cur.JITEnforceForAdmins)
			if jitChanged {
				writeError(w, http.StatusForbidden, "forbidden", "only administrators may modify server JIT approval policy")
				return
			}
		}
		in := server.UpdateInput{
			Name: req.Name, Hostname: req.Hostname, Port: req.Port,
			Username: req.Username, AuthMethod: req.AuthMethod,
			JumpHostIDSet:         req.JumpHostID.Set,
			JumpHostID:            req.JumpHostID.Value,
			JumpHostIDsSet:        req.JumpHostIDs.Set,
			JumpHostIDs:           derefInt64Slice(req.JumpHostIDs.Value),
			PowerMode:             req.PowerMode,
			IdleWattsSet:          req.IdleWatts.Set,
			IdleWatts:             req.IdleWatts.Value,
			MaxWattsSet:           req.MaxWatts.Set,
			MaxWatts:              req.MaxWatts.Value,
			HiddenFromFleet:       req.HiddenFromFleet,
			JITApprovalRequired:   req.JITApprovalRequired,
			JITMaxDurationMinutes: req.JITMaxDurationMinutes,
			JITEnforceForAdmins:   req.JITEnforceForAdmins,
			ActorRole:             actorRole,
		}
		if identity, ok := IdentityFrom(r.Context()); ok {
			uid := identity.ID
			in.ActorUserID = &uid
		}
		if req.Credential != nil {
			cred := req.Credential.input()
			in.Credential = &cred
		}
		updated, err := d.Servers.Update(r.Context(), id, in)
		if !writeServiceError(w, d.Log, err) {
			invalidateFilesServer(d.Files, id)
			writeJSON(w, http.StatusOK, toServerResponse(updated, d.Servers.CredentialStatus(updated)))
		}
	}
}

type setServerVisibilityRequest struct {
	HiddenFromFleet *bool `json:"hiddenFromFleet"`
}

// handleSetServerVisibility toggles a server's hiddenFromFleet flag.
func handleSetServerVisibility(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := parseID(w, r)
		if !ok {
			return
		}
		if !enforceServerScope(w, r, d, id) {
			return
		}
		var req setServerVisibilityRequest
		if !decodeBody(w, r, maxServersBody, &req) {
			return
		}
		if req.HiddenFromFleet == nil {
			writeError(w, http.StatusBadRequest, "invalid_request", "hiddenFromFleet is required")
			return
		}
		var actorID *int64
		if identity, ok := IdentityFrom(r.Context()); ok {
			uid := identity.ID
			actorID = &uid
		}
		updated, err := d.Servers.SetVisibility(r.Context(), id, *req.HiddenFromFleet, actorID)
		if !writeServiceError(w, d.Log, err) {
			writeJSON(w, http.StatusOK, toServerResponse(updated, d.Servers.CredentialStatus(updated)))
		}
	}
}

// handleDeleteServer removes a server and its capabilities.
func handleDeleteServer(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := parseID(w, r)
		if !ok {
			return
		}
		if !enforceServerScope(w, r, d, id) {
			return
		}
		err := d.Servers.Delete(r.Context(), id)
		var jhInUse *server.JumpHostInUseError
		if errors.As(err, &jhInUse) {
			jhName := fmt.Sprintf("server %d", id)
			jhHost := ""
			if srv, gerr := d.Servers.Get(r.Context(), id); gerr == nil {
				jhName = srv.Name
				jhHost = srv.Hostname
			}
			deps := make([]database.JumpHostDependency, 0, len(jhInUse.Dependents))
			for _, dep := range jhInUse.Dependents {
				deps = append(deps, database.JumpHostDependency{
					JumpHostID:    id,
					JumpHostName:  jhName,
					JumpHostHost:  jhHost,
					DependentID:   dep.ID,
					DependentName: dep.Name,
				})
			}
			writeJumpHostInUseConflict(w, r, d, deps)
			return
		}
		if !writeServiceError(w, d.Log, err) {
			killServerStreams(d, id)
			if d.Security != nil && d.Security.Runner != nil {
				d.Security.Runner.PruneServerState(id)
			}
			if d.AuthWatch != nil && d.AuthWatch.Runner != nil {
				d.AuthWatch.Runner.PruneServerState(id)
			}
			writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
		}
	}
}

// handleScanHostKey runs a capture-only host-key handshake. It never
// writes the database.
func handleScanHostKey(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := parseID(w, r)
		if !ok {
			return
		}
		if !enforceServerScope(w, r, d, id) {
			return
		}
		res, err := d.Servers.ScanHostKey(r.Context(), id)
		if !writeServiceError(w, d.Log, err) {
			if res.Reason != server.ScanReasonFound {
				// Connectivity outcome, not an error: 200.
				writeJSON(w, http.StatusOK, map[string]string{"reason": res.Reason})
				return
			}
			writeJSON(w, http.StatusOK, map[string]string{
				"algorithm":         res.KeyType,
				"sha256Fingerprint": res.Fingerprint,
			})
		}
	}
}

// handleTrustHostKey stores the operator-approved host key after a fresh
// scan matches the confirmed fingerprint. Requires servers.update.
func handleTrustHostKey(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := parseID(w, r)
		if !ok {
			return
		}
		if !enforceServerScope(w, r, d, id) {
			return
		}
		var req hostKeyRequest
		if !decodeBody(w, r, maxServersBody, &req) {
			return
		}
		updated, err := d.Servers.TrustHostKey(r.Context(), id, strings.TrimSpace(req.Fingerprint))
		if !writeServiceError(w, d.Log, err) {
			writeJSON(w, http.StatusOK, toServerResponse(updated, d.Servers.CredentialStatus(updated)))
		}
	}
}

// handleRevokeHostKey withdraws host-key trust.
func handleRevokeHostKey(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := parseID(w, r)
		if !ok {
			return
		}
		if !enforceServerScope(w, r, d, id) {
			return
		}
		updated, err := d.Servers.RevokeHostKey(r.Context(), id)
		if !writeServiceError(w, d.Log, err) {
			writeJSON(w, http.StatusOK, toServerResponse(updated, d.Servers.CredentialStatus(updated)))
		}
	}
}

// handleTestServer runs the connectivity attempt and returns its
// structured outcome with HTTP 200.
func handleTestServer(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := parseID(w, r)
		if !ok {
			return
		}
		if !enforceServerScope(w, r, d, id) {
			return
		}
		_, res, err := d.Servers.Test(r.Context(), id)
		if !writeServiceError(w, d.Log, err) {
			writeJSON(w, http.StatusOK, toTestResult(res))
		}
	}
}

// testResultResponse mirrors server.TestResult for the API.
type testResultResponse struct {
	Reachable            bool   `json:"reachable"`
	Reason               string `json:"reason"`
	LatencyMs            int64  `json:"latencyMs"`
	*systemResponse      `json:"system,omitempty"`
	Capabilities         []capabilityResponse `json:"capabilities,omitempty"`
	StoredFingerprint    string               `json:"storedFingerprint,omitempty"`
	CandidateFingerprint string               `json:"candidateFingerprint,omitempty"`
	Detail               string               `json:"detail,omitempty"`
}

type systemResponse struct {
	OS       string `json:"os"`
	Kernel   string `json:"kernel"`
	Arch     string `json:"architecture"`
	Hostname string `json:"hostname"`
}

type capabilityResponse struct {
	Capability string  `json:"capability"`
	Available  bool    `json:"available"`
	Version    *string `json:"version"`
}

func toTestResult(res server.TestResult) testResultResponse {
	out := testResultResponse{
		Reachable:            res.Reachable,
		Reason:               res.Reason,
		LatencyMs:            res.Latency.Milliseconds(),
		StoredFingerprint:    res.StoredFingerprint,
		CandidateFingerprint: res.CandidateFingerprint,
		Detail:               res.Detail,
	}
	if res.Reachable {
		out.systemResponse = &systemResponse{
			OS: res.System.OS, Kernel: res.System.Kernel,
			Arch: res.System.Arch, Hostname: res.System.Hostname,
		}
		out.Capabilities = toCapabilityResponses(res.Capabilities)
	}
	return out
}

func toCapabilityResponses(caps []server.Capability) []capabilityResponse {
	if len(caps) == 0 {
		return nil
	}
	out := make([]capabilityResponse, 0, len(caps))
	for _, c := range caps {
		var version *string
		if c.Version != "" {
			version = &c.Version
		}
		out = append(out, capabilityResponse{
			Capability: c.Capability, Available: c.Available, Version: version,
		})
	}
	return out
}

// handleServerCapabilities returns the stored detection results.
func handleServerCapabilities(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := parseID(w, r)
		if !ok {
			return
		}
		if !enforceServerScope(w, r, d, id) {
			return
		}
		caps, err := d.Servers.Capabilities(r.Context(), id)
		if !writeServiceError(w, d.Log, err) {
			writeJSON(w, http.StatusOK, map[string]any{
				"capabilities": toCapabilityResponses(caps),
			})
		}
	}
}
