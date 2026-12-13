package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"

	"suar/internal/authz"
	"suar/internal/server"
)

// SSHKeyService is the API-facing contract for the central SSH key vault.
type SSHKeyService interface {
	List(ctx context.Context) ([]server.SSHKey, error)
	Get(ctx context.Context, id int64) (server.SSHKeyDetail, error)
	Create(ctx context.Context, actorID int64, in server.CreateSSHKeyInput) (server.SSHKey, error)
	Generate(ctx context.Context, actorID int64, in server.GenerateSSHKeyInput) (server.SSHKey, error)
	Update(ctx context.Context, actorID, id int64, in server.UpdateSSHKeyInput) (server.SSHKey, error)
	Rotate(ctx context.Context, actorID, id int64, in server.RotateSSHKeyInput) (server.SSHKey, error)
	Delete(ctx context.Context, actorID, id int64) error
}

const maxSSHKeyBody = 128 << 10

type sshKeyResponse struct {
	ID                  int64  `json:"id"`
	Name                string `json:"name"`
	Description         string `json:"description"`
	KeyType             string `json:"keyType"`
	FingerprintSHA256   string `json:"fingerprintSha256"`
	PublicKey           string `json:"publicKey"`
	HasPassphrase       bool   `json:"hasPassphrase"`
	AttachedServerCount int    `json:"attachedServerCount"`
	CreatedBy           *int64 `json:"createdBy,omitempty"`
	UpdatedBy           *int64 `json:"updatedBy,omitempty"`
	CreatedAt           string `json:"createdAt"`
	UpdatedAt           string `json:"updatedAt"`
}

type attachedServerResponse struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
	Host string `json:"host"`
}

type sshKeyDetailResponse struct {
	sshKeyResponse
	AttachedServers []attachedServerResponse `json:"attachedServers"`
}

type createSSHKeyRequest struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	PrivateKey  string `json:"privateKey"`
	Passphrase  string `json:"passphrase"`
}

type generateSSHKeyRequest struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Passphrase  string `json:"passphrase"`
}

type updateSSHKeyRequest struct {
	Name        *string `json:"name"`
	Description *string `json:"description"`
}

type rotateSSHKeyRequest struct {
	Mode       string `json:"mode"`
	PrivateKey string `json:"privateKey"`
	Passphrase string `json:"passphrase"`
}

func toSSHKeyResponse(k server.SSHKey) sshKeyResponse {
	return sshKeyResponse{
		ID:                  k.ID,
		Name:                k.Name,
		Description:         k.Description,
		KeyType:             k.KeyType,
		FingerprintSHA256:   k.FingerprintSHA256,
		PublicKey:           k.PublicKey,
		HasPassphrase:       k.HasPassphrase,
		AttachedServerCount: k.AttachedServerCount,
		CreatedBy:           k.CreatedBy,
		UpdatedBy:           k.UpdatedBy,
		CreatedAt:           timeString(k.CreatedAt),
		UpdatedAt:           timeString(k.UpdatedAt),
	}
}

func toSSHKeyDetailResponse(d server.SSHKeyDetail) sshKeyDetailResponse {
	attached := make([]attachedServerResponse, 0, len(d.AttachedServers))
	for _, srv := range d.AttachedServers {
		attached = append(attached, attachedServerResponse{
			ID:   srv.ID,
			Name: srv.Name,
			Host: srv.Host,
		})
	}
	return sshKeyDetailResponse{
		sshKeyResponse:  toSSHKeyResponse(d.SSHKey),
		AttachedServers: attached,
	}
}

func registerSSHKeyRoutes(mux *http.ServeMux, d Deps) {
	read := func(h http.HandlerFunc) http.HandlerFunc {
		return requirePermission(authz.SSHKeysRead, d.Auth, h)
	}
	manage := func(h http.HandlerFunc) http.HandlerFunc {
		return requirePermission(authz.SSHKeysManage, d.Auth, h)
	}

	mux.HandleFunc("GET /api/v1/ssh-keys", read(handleListSSHKeys(d)))
	mux.HandleFunc("GET /api/v1/ssh-keys/{id}", read(handleGetSSHKey(d)))
	mux.HandleFunc("POST /api/v1/ssh-keys", manage(handleCreateSSHKey(d)))
	mux.HandleFunc("POST /api/v1/ssh-keys/generate", manage(handleGenerateSSHKey(d)))
	mux.HandleFunc("PATCH /api/v1/ssh-keys/{id}", manage(handleUpdateSSHKey(d)))
	mux.HandleFunc("POST /api/v1/ssh-keys/{id}/rotate", manage(handleRotateSSHKey(d)))
	mux.HandleFunc("DELETE /api/v1/ssh-keys/{id}", manage(handleDeleteSSHKey(d)))
}

func decodeSSHKeyJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, maxSSHKeyBody)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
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
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid JSON body")
		return false
	}
	return true
}

func sshKeyActorID(w http.ResponseWriter, r *http.Request) (int64, bool) {
	identity, ok := IdentityFrom(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
		return 0, false
	}
	return identity.ID, true
}

func writeSSHKeyError(w http.ResponseWriter, log *slog.Logger, err error) bool {
	if err == nil {
		return false
	}
	var dup server.ErrDuplicate
	switch {
	case errors.Is(err, server.ErrSSHKeyNotFound):
		writeError(w, http.StatusNotFound, "not_found", "resource not found")
	case errors.Is(err, server.ErrSSHKeyInUse):
		writeError(w, http.StatusConflict, "key_in_use", "ssh key is attached to one or more servers")
	case errors.As(err, &dup):
		writeError(w, http.StatusConflict, "conflict", "duplicate "+dup.Constraint)
	case errors.Is(err, server.ErrInvalidPrivateKey):
		writeError(w, http.StatusBadRequest, "invalid_private_key", "invalid private key")
	case errors.Is(err, server.ErrInvalid):
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid request")
	case errors.Is(err, server.ErrAuditUnavailable):
		writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "audit logging unavailable")
	case errors.Is(err, server.ErrVaultUnavailable):
		writeError(w, http.StatusServiceUnavailable, "key_unavailable", "credential encryption key not available")
	default:
		if log != nil {
			log.Error("ssh key service error", "error", err)
		}
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
	}
	return true
}

func handleListSSHKeys(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		keys, err := d.SSHKeys.List(r.Context())
		if writeSSHKeyError(w, d.Log, err) {
			return
		}
		out := make([]sshKeyResponse, 0, len(keys))
		for _, k := range keys {
			out = append(out, toSSHKeyResponse(k))
		}
		writeJSON(w, http.StatusOK, map[string]any{"sshKeys": out})
	}
}

func handleGetSSHKey(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := parseID(w, r)
		if !ok {
			return
		}
		detail, err := d.SSHKeys.Get(r.Context(), id)
		if writeSSHKeyError(w, d.Log, err) {
			return
		}
		writeJSON(w, http.StatusOK, toSSHKeyDetailResponse(detail))
	}
}

func handleCreateSSHKey(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req createSSHKeyRequest
		if !decodeSSHKeyJSON(w, r, &req) {
			return
		}
		actorID, ok := sshKeyActorID(w, r)
		if !ok {
			return
		}
		created, err := d.SSHKeys.Create(r.Context(), actorID, server.CreateSSHKeyInput{
			Name:        req.Name,
			Description: req.Description,
			PrivateKey:  req.PrivateKey,
			Passphrase:  req.Passphrase,
		})
		if writeSSHKeyError(w, d.Log, err) {
			return
		}
		writeJSON(w, http.StatusCreated, toSSHKeyResponse(created))
	}
}

func handleGenerateSSHKey(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req generateSSHKeyRequest
		if !decodeSSHKeyJSON(w, r, &req) {
			return
		}
		actorID, ok := sshKeyActorID(w, r)
		if !ok {
			return
		}
		created, err := d.SSHKeys.Generate(r.Context(), actorID, server.GenerateSSHKeyInput{
			Name:        req.Name,
			Description: req.Description,
			Passphrase:  req.Passphrase,
		})
		if writeSSHKeyError(w, d.Log, err) {
			return
		}
		writeJSON(w, http.StatusCreated, toSSHKeyResponse(created))
	}
}

func handleUpdateSSHKey(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := parseID(w, r)
		if !ok {
			return
		}
		var req updateSSHKeyRequest
		if !decodeSSHKeyJSON(w, r, &req) {
			return
		}
		actorID, ok := sshKeyActorID(w, r)
		if !ok {
			return
		}
		updated, err := d.SSHKeys.Update(r.Context(), actorID, id, server.UpdateSSHKeyInput{
			Name:        req.Name,
			Description: req.Description,
		})
		if writeSSHKeyError(w, d.Log, err) {
			return
		}
		writeJSON(w, http.StatusOK, toSSHKeyResponse(updated))
	}
}

func handleRotateSSHKey(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := parseID(w, r)
		if !ok {
			return
		}
		var req rotateSSHKeyRequest
		if !decodeSSHKeyJSON(w, r, &req) {
			return
		}
		actorID, ok := sshKeyActorID(w, r)
		if !ok {
			return
		}
		rotated, err := d.SSHKeys.Rotate(r.Context(), actorID, id, server.RotateSSHKeyInput{
			Mode:       req.Mode,
			PrivateKey: req.PrivateKey,
			Passphrase: req.Passphrase,
		})
		if writeSSHKeyError(w, d.Log, err) {
			return
		}
		writeJSON(w, http.StatusOK, toSSHKeyResponse(rotated))
	}
}

func handleDeleteSSHKey(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := parseID(w, r)
		if !ok {
			return
		}
		actorID, ok := sshKeyActorID(w, r)
		if !ok {
			return
		}
		if err := d.SSHKeys.Delete(r.Context(), actorID, id); writeSSHKeyError(w, d.Log, err) {
			return
		}
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	}
}
