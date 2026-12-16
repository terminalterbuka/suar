package httpapi

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"

	"github.com/coder/websocket"

	"suar/internal/auth"
	"suar/internal/authz"
	"suar/internal/logs"
	"suar/internal/server"
)

// LogsService is the application service consumed by the log target and
// snapshot endpoints.
type LogsService interface {
	ListTargets(ctx context.Context, serverID int64, req logs.TargetsRequest) (logs.TargetsResult, error)
	ListArchives(ctx context.Context, userID, serverID int64, req logs.ArchivesRequest) (logs.ArchivesResult, error)
	GetSnapshot(ctx context.Context, userID, serverID int64, req logs.SnapshotRequest) (logs.SnapshotResult, error)
}

// LogsDeps enable server log discovery, snapshot reads, and live streaming.
type LogsDeps struct {
	Service       LogsService
	Registry      *logs.Registry
	Dialer        logs.Dialer
	TrustedOrigin string
	Development   bool
}

func (ld *LogsDeps) originPolicy() wsOriginPolicy {
	if ld == nil {
		return wsOriginPolicy{}
	}
	return wsOriginPolicy{TrustedOrigin: ld.TrustedOrigin, Development: ld.Development}
}

func registerLogsRoutes(mux *http.ServeMux, d Deps) {
	if d.Logs.Service != nil {
		mux.HandleFunc("GET /api/v1/servers/{id}/logs/targets",
			requirePermission(authz.LogsRead, d.Auth, handleLogTargets(d)))
		mux.HandleFunc("GET /api/v1/servers/{id}/logs/archives",
			requirePermission(authz.LogsRead, d.Auth, handleLogArchives(d)))
		mux.HandleFunc("GET /api/v1/servers/{id}/logs",
			requirePermission(authz.LogsRead, d.Auth, handleLogSnapshot(d)))
	}
	if d.Logs.Registry != nil && d.Logs.Dialer != nil {
		mux.HandleFunc("GET /api/v1/servers/{id}/logs/stream",
			requireAuth(d.Auth, wsOriginGate(d.Logs.originPolicy(), checkPermission(authz.LogsRead, handleLogStream(d)))))
	}
}

func parseLogsServerID(w http.ResponseWriter, r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "invalid_id", "invalid server id")
		return 0, false
	}
	return id, true
}

func parseStreamOrSnapshotQuery(r *http.Request) (logs.SnapshotRequest, error) {
	q := r.URL.Query()
	return logs.ParseSnapshotParamsExtended(
		q.Get("source"),
		q.Get("target"),
		q.Get("lines"),
		q.Get("since"),
		q.Get("until"),
		q.Get("priority"),
		q.Get("archive"),
		q.Get("filter"),
	)
}

func writeLogsError(w http.ResponseWriter, d Deps, serverID int64, err error) {
	var sshErr *server.SSHFailure
	switch {
	case errors.Is(err, logs.ErrInvalidParams):
		writeError(w, http.StatusBadRequest, "invalid_params", "invalid log query parameters")
	case errors.Is(err, logs.ErrTargetNotFound):
		writeError(w, http.StatusNotFound, "target_not_found", "requested log target was not found")
	case errors.Is(err, server.ErrNoServer):
		writeError(w, http.StatusNotFound, "not_found", "resource not found")
	case errors.Is(err, server.ErrHostKeyUntrusted):
		writeError(w, http.StatusConflict, "host_key_untrusted",
			"server host key is not trusted; run a scan and approve it first")
	case errors.Is(err, server.ErrCredentialMissing):
		writeError(w, http.StatusConflict, "credential_missing",
			"server credential is not configured")
	case errors.Is(err, server.ErrVaultUnavailable):
		writeError(w, http.StatusServiceUnavailable, "vault_unavailable",
			"credential encryption key not available")
	case errors.Is(err, context.DeadlineExceeded):
		writeError(w, http.StatusGatewayTimeout, "ssh_timeout", "SSH log command timed out")
	case errors.As(err, &sshErr):
		switch sshErr.Reason {
		case server.ReasonHostKeyUntrusted:
			writeError(w, http.StatusConflict, "host_key_untrusted",
				"server host key is not trusted; run a scan and approve it first")
		case server.ReasonCredentialMissing:
			writeError(w, http.StatusConflict, "credential_missing",
				"server credential is not configured")
		case server.ReasonSSHTimeout, server.ReasonConnectionTimeout:
			writeError(w, http.StatusGatewayTimeout, "ssh_timeout", "SSH log command timed out")
		default:
			writeError(w, http.StatusBadGateway, "ssh_error", "SSH log command failed")
		}
	default:
		d.Log.Error("logs request failed", "server_id", serverID, "error", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
	}
}

func handleLogTargets(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := parseLogsServerID(w, r)
		if !ok {
			return
		}
		if !enforceServerScope(w, r, d, id) {
			return
		}
		source, err := logs.ValidateSource(r.URL.Query().Get("source"))
		if err != nil {
			writeLogsError(w, d, id, err)
			return
		}
		res, err := d.Logs.Service.ListTargets(r.Context(), id, logs.TargetsRequest{Source: source})
		if err != nil {
			writeLogsError(w, d, id, err)
			return
		}
		writeJSON(w, http.StatusOK, res)
	}
}

func handleLogArchives(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := parseLogsServerID(w, r)
		if !ok {
			return
		}
		if !enforceServerScope(w, r, d, id) {
			return
		}
		identity, ok := IdentityFrom(r.Context())
		if !ok {
			writeError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
			return
		}
		req := logs.ArchivesRequest{Target: r.URL.Query().Get("target")}
		res, err := d.Logs.Service.ListArchives(r.Context(), identity.ID, id, req)
		if err != nil {
			writeLogsError(w, d, id, err)
			return
		}
		writeJSON(w, http.StatusOK, res)
	}
}

func handleLogSnapshot(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := parseLogsServerID(w, r)
		if !ok {
			return
		}
		if !enforceServerScope(w, r, d, id) {
			return
		}
		req, err := parseStreamOrSnapshotQuery(r)
		if err != nil {
			writeLogsError(w, d, id, err)
			return
		}
		identity, ok := IdentityFrom(r.Context())
		if !ok {
			writeError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
			return
		}
		res, err := d.Logs.Service.GetSnapshot(r.Context(), identity.ID, id, req)
		if err != nil {
			writeLogsError(w, d, id, err)
			return
		}
		writeJSON(w, http.StatusOK, res)
	}
}

func streamFailureFor(err error) (code int, reason, errCode, errMsg string) {
	var sshErr *server.SSHFailure
	var fr server.FailureReason
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return logs.CloseSSHError, logs.ReasonSSHTimeout, "ssh_timeout", "SSH connection timed out"
	case errors.As(err, &sshErr):
		switch sshErr.Reason {
		case server.ReasonHostKeyUntrusted:
			return logs.CloseHostKeyUntrusted, "host_key_untrusted", "host_key_untrusted", "server host key is not trusted"
		case server.ReasonHostKeyChanged:
			return logs.CloseHostKeyChanged, "host_key_changed", "host_key_changed", "server host key changed"
		case server.ReasonCredentialMissing:
			return logs.CloseKeyUnavailable, "credential_missing", "credential_missing", "server credential is not configured"
		case server.ReasonSSHTimeout, server.ReasonConnectionTimeout:
			return logs.CloseSSHError, logs.ReasonSSHTimeout, "ssh_timeout", "SSH connection timed out"
		default:
			return logs.CloseSSHError, logs.ReasonSSHError, "ssh_error", "SSH connection failed"
		}
	case errors.As(err, &fr):
		reasonStr, _, _ := fr.FailureReason()
		switch reasonStr {
		case "credential_missing":
			return logs.CloseKeyUnavailable, "credential_missing", "credential_missing", "server credential is not configured"
		case "host_key_untrusted":
			return logs.CloseHostKeyUntrusted, "host_key_untrusted", "host_key_untrusted", "server host key is not trusted"
		case "host_key_changed":
			return logs.CloseHostKeyChanged, "host_key_changed", "host_key_changed", "server host key changed"
		}
	}
	return logs.CloseSSHError, logs.ReasonSSHError, "ssh_error", "SSH connection failed"
}

func handleLogStream(d Deps) http.HandlerFunc {
	ld := d.Logs
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := parseLogsServerID(w, r)
		if !ok {
			return
		}
		if !enforceServerScope(w, r, d, id) {
			return
		}
		req, err := parseStreamOrSnapshotQuery(r)
		if err != nil {
			writeLogsError(w, d, id, err)
			return
		}
		if req.Source == logs.SourceFile || req.Until != "" || req.Archive != "" || req.Filter != "" {
			writeLogsError(w, d, id, fmt.Errorf("%w: unsupported parameter for live stream", logs.ErrInvalidParams))
			return
		}

		fingerprint, err := d.Servers.TerminalPrereqs(r.Context(), id)
		if err != nil {
			writeLogsError(w, d, id, err)
			return
		}

		c, err := r.Cookie(auth.SessionCookieName)
		if err != nil || c.Value == "" {
			writeError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
			return
		}
		session, err := ld.Registry.Reserve(r.Context(), auth.HashToken(c.Value), id, fingerprint, req)
		switch {
		case errors.Is(err, auth.ErrUnauthenticated):
			writeError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
			return
		case errors.Is(err, logs.ErrUserStreamLimit),
			errors.Is(err, logs.ErrServerStreamLimit),
			errors.Is(err, logs.ErrGlobalStreamLimit):
			writeError(w, http.StatusTooManyRequests, "stream_limit",
				"too many concurrent log streams")
			return
		case err != nil:
			d.Log.Error("logs stream reservation failed", "server_id", id, "error", err)
			writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
			return
		}

		session.BeginAudit()
		if !session.WaitAuditOpen(r.Context()) {
			writeError(w, http.StatusServiceUnavailable, "service_unavailable",
				"log stream service temporarily unavailable")
			session.Release()
			return
		}

		if err := setWSHandshakeDeadlines(w); err != nil {
			d.Log.Error("logs: set handshake deadline", "error", err)
			writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
			session.Release()
			return
		}

		var wsc *websocket.Conn
		conn := &wsConn{}
		upgradeErr := session.Upgrade(conn, func() error {
			var err error
			wsc, err = websocket.Accept(w, r, wsAcceptOptions(ld.originPolicy()))
			if err != nil {
				return err
			}
			conn.c = wsc
			wsc.SetReadLimit(int64(ld.Registry.Limits().ReadLimit))
			return nil
		})
		if upgradeErr != nil {
			if errors.Is(upgradeErr, logs.ErrKilled) {
				writeError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
			}
			session.Release()
			return
		}

		if session.Killed() {
			session.FailBeforeActivate(logs.CloseRevoked, logs.ReasonLogout, "", "")
			return
		}

		stream, err := ld.Dialer.OpenLogStream(session.Context(), id, req)
		if err != nil {
			code, reason, errCode, errMsg := streamFailureFor(err)
			d.Log.Info("logs ssh stream open failed",
				"server_id", id, "correlation_id", session.CorrelationID(), "reason", reason)
			session.FailBeforeActivate(code, reason, errCode, errMsg)
			return
		}

		if err := session.Activate(stream); err != nil {
			return
		}
	}
}
