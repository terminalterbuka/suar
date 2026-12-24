package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"suar/internal/audit"
	"suar/internal/auth"
	"suar/internal/backup"
)

const (
	maxBackupExportBody      = 64 << 10                        // 64 KiB JSON request limit
	maxBackupUploadBody      = backup.MaxBundleBytes + 128<<10 // 10 MiB bundle + multipart overhead
	backupRateWindow         = time.Minute
	backupRateMaxPerWindow   = 5
	backupMaxConcurrentOps   = 2
	backupBusyRetryAfterSecs = 5
)

type backupLimiter struct {
	mu       sync.Mutex
	userHits map[int64][]time.Time
	sem      chan struct{}
	now      func() time.Time
}

func newBackupLimiter(now func() time.Time) *backupLimiter {
	if now == nil {
		now = time.Now
	}
	return &backupLimiter{
		userHits: make(map[int64][]time.Time),
		sem:      make(chan struct{}, backupMaxConcurrentOps),
		now:      now,
	}
}

func (l *backupLimiter) allowRate(userID int64) (bool, int) {
	l.mu.Lock()
	defer l.mu.Unlock()

	now := l.now()
	cutoff := now.Add(-backupRateWindow)
	hits := l.userHits[userID]
	kept := hits[:0]
	for _, ts := range hits {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	if len(kept) >= backupRateMaxPerWindow {
		l.userHits[userID] = kept
		return false, retryAfterSecs(kept[0].Add(backupRateWindow).Sub(now))
	}
	l.userHits[userID] = append(kept, now)
	return true, 0
}

func (l *backupLimiter) acquireSlot() (release func(), ok bool) {
	select {
	case l.sem <- struct{}{}:
		return func() { <-l.sem }, true
	default:
		return nil, false
	}
}

func withBackupRateLimit(limiter *backupLimiter, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		setBackupSecurityHeaders(w)
		var userID int64
		if id, ok := IdentityFrom(r.Context()); ok {
			userID = id.ID
		}
		if allowed, retryAfter := limiter.allowRate(userID); !allowed {
			w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
			writeErrorWithRetry(w, http.StatusTooManyRequests, "rate_limited", "too many backup requests, try again later", retryAfter)
			return
		}
		next(w, r)
	}
}

func acquireBackupSlot(w http.ResponseWriter, limiter *backupLimiter) (func(), bool) {
	release, ok := limiter.acquireSlot()
	if !ok {
		w.Header().Set("Retry-After", strconv.Itoa(backupBusyRetryAfterSecs))
		writeErrorWithRetry(w, http.StatusTooManyRequests, "backup_busy", "too many concurrent backup operations, try again shortly", backupBusyRetryAfterSecs)
		return nil, false
	}
	return release, true
}

// BackupService is the application contract consumed by the backup HTTP API.
type BackupService interface {
	Export(ctx context.Context, req backup.ExportRequest, actor backup.Actor) ([]byte, error)
	Preview(ctx context.Context, rawBundle []byte, passphrase string, mode backup.ConflictMode) (*backup.PreviewResult, error)
	Restore(ctx context.Context, rawBundle []byte, passphrase string, mode backup.ConflictMode, actor backup.Actor) (*backup.RestoreResult, error)
}

// BackupStepUpVerifier verifies the current admin's account password (and a
// fresh 6-digit TOTP code when 2FA is enabled) before high-blast-radius backup
// export or restore operations run.
type BackupStepUpVerifier interface {
	VerifyStepUp(ctx context.Context, userID int64, currentPassword, totpCode string) error
}

type backupExportHTTPRequest struct {
	backup.ExportRequest
	CurrentPassword string `json:"currentPassword"`
	TOTPCode        string `json:"totpCode"`
}

func registerBackupRoutes(mux *http.ServeMux, d Deps) {
	limiter := newBackupLimiter(d.BackupNow)
	mux.HandleFunc("POST /api/v1/system/backup/export", requireAuth(d.Auth, requireAdmin(withBackupRateLimit(limiter, handleBackupExport(d, limiter)))))
	mux.HandleFunc("POST /api/v1/system/backup/preview", requireAuth(d.Auth, requireAdmin(withBackupRateLimit(limiter, handleBackupPreview(d, limiter)))))
	mux.HandleFunc("POST /api/v1/system/backup/restore", requireAuth(d.Auth, requireAdmin(withBackupRateLimit(limiter, handleBackupRestore(d, limiter)))))
}

func requireAdmin(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := IdentityFrom(r.Context())
		if !ok {
			writeError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
			return
		}
		if id.Role != auth.RoleAdmin || (id.AccessScope != "" && id.AccessScope != auth.AccessScopeAll) {
			writeError(w, http.StatusForbidden, "forbidden", "administrator access required")
			return
		}
		next(w, r)
	}
}

func setBackupSecurityHeaders(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
}

func backupActorFromRequest(r *http.Request) backup.Actor {
	actor := backup.Actor{
		CorrelationID: strings.TrimSpace(r.Header.Get("X-Correlation-ID")),
		Source:        audit.SourceWeb,
	}
	if id, ok := IdentityFrom(r.Context()); ok && id.ID > 0 {
		uid := id.ID
		actor.UserID = &uid
	}
	return actor
}

func verifyBackupStepUp(w http.ResponseWriter, r *http.Request, d Deps, op, currentPassword, totpCode string) bool {
	if d.BackupStepUp == nil {
		writeError(w, http.StatusServiceUnavailable, "step_up_unavailable", "step-up verification service unavailable")
		return false
	}
	if strings.TrimSpace(currentPassword) == "" {
		writeError(w, http.StatusBadRequest, "step_up_required", "Current account password is required to export or restore a backup.")
		return false
	}
	var userID int64
	if id, ok := IdentityFrom(r.Context()); ok {
		userID = id.ID
	}
	err := d.BackupStepUp.VerifyStepUp(r.Context(), userID, currentPassword, totpCode)
	if err == nil {
		return true
	}
	switch {
	case errors.Is(err, auth.ErrStepUpInvalidPassword):
		if d.Log != nil {
			d.Log.Warn("backup step-up failed", "user_id", userID, "operation", op, "reason", "step_up_failed")
		}
		writeError(w, http.StatusForbidden, "step_up_failed", "Invalid current password.")
	case errors.Is(err, auth.ErrStepUpTOTPRequired):
		if d.Log != nil {
			d.Log.Warn("backup step-up failed", "user_id", userID, "operation", op, "reason", "totp_required")
		}
		writeError(w, http.StatusForbidden, "totp_required", "Two-factor authentication code is required.")
	case errors.Is(err, auth.ErrStepUpInvalidTOTP):
		if d.Log != nil {
			d.Log.Warn("backup step-up failed", "user_id", userID, "operation", op, "reason", "invalid_totp")
		}
		writeError(w, http.StatusForbidden, "invalid_totp", "Invalid two-factor authentication code.")
	case errors.Is(err, auth.ErrVaultUnavailable):
		writeError(w, http.StatusServiceUnavailable, "vault_unavailable", "credential encryption vault unavailable")
	default:
		if d.Log != nil {
			d.Log.Error("backup step-up error", "user_id", userID, "operation", op, "error", err)
		}
		writeError(w, http.StatusInternalServerError, "internal_error", "step-up verification failed")
	}
	return false
}

func handleBackupExport(d Deps, limiter *backupLimiter) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		setBackupSecurityHeaders(w)
		if d.Backup == nil {
			writeError(w, http.StatusServiceUnavailable, "backup_unavailable", "backup service unavailable")
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxBackupExportBody)
		var req backupExportHTTPRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			var maxErr *http.MaxBytesError
			if errors.As(err, &maxErr) {
				writeError(w, http.StatusRequestEntityTooLarge, "bundle_too_large", "request body exceeds maximum allowed size")
				return
			}
			writeError(w, http.StatusBadRequest, "invalid_request", "invalid JSON body")
			return
		}
		if !verifyBackupStepUp(w, r, d, "export", req.CurrentPassword, req.TOTPCode) {
			return
		}
		release, ok := acquireBackupSlot(w, limiter)
		if !ok {
			return
		}
		defer release()

		raw, err := d.Backup.Export(r.Context(), req.ExportRequest, backupActorFromRequest(r))
		if err != nil {
			writeBackupError(w, err)
			return
		}

		filename := fmt.Sprintf("suar-backup-%s.suarbak", time.Now().UTC().Format("20060102-150405"))
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", filename))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(raw)
	}
}

func handleBackupPreview(d Deps, limiter *backupLimiter) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		setBackupSecurityHeaders(w)
		if d.Backup == nil {
			writeError(w, http.StatusServiceUnavailable, "backup_unavailable", "backup service unavailable")
			return
		}
		raw, passphrase, mode, _, _, ok := parseBackupMultipart(w, r)
		if !ok {
			return
		}
		release, ok := acquireBackupSlot(w, limiter)
		if !ok {
			return
		}
		defer release()
		res, err := d.Backup.Preview(r.Context(), raw, passphrase, mode)
		if err != nil {
			writeBackupError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, res)
	}
}

func handleBackupRestore(d Deps, limiter *backupLimiter) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		setBackupSecurityHeaders(w)
		if d.Backup == nil {
			writeError(w, http.StatusServiceUnavailable, "backup_unavailable", "backup service unavailable")
			return
		}
		raw, passphrase, mode, currentPassword, totpCode, ok := parseBackupMultipart(w, r)
		if !ok {
			return
		}
		if !verifyBackupStepUp(w, r, d, "restore", currentPassword, totpCode) {
			return
		}
		release, ok := acquireBackupSlot(w, limiter)
		if !ok {
			return
		}
		defer release()
		res, err := d.Backup.Restore(r.Context(), raw, passphrase, mode, backupActorFromRequest(r))
		if err != nil {
			writeBackupError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, res)
	}
}

func parseBackupMultipart(w http.ResponseWriter, r *http.Request) (raw []byte, passphrase string, mode backup.ConflictMode, currentPassword, totpCode string, ok bool) {
	r.Body = http.MaxBytesReader(w, r.Body, maxBackupUploadBody)
	if err := r.ParseMultipartForm(backup.MaxBundleBytes + 64<<10); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeError(w, http.StatusRequestEntityTooLarge, "bundle_too_large", "backup bundle exceeds maximum allowed size")
			return nil, "", "", "", "", false
		}
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid multipart form")
		return nil, "", "", "", "", false
	}
	if r.MultipartForm != nil {
		defer func() { _ = r.MultipartForm.RemoveAll() }()
	}

	file, _, err := r.FormFile("file")
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_bundle", "backup file is required")
		return nil, "", "", "", "", false
	}
	defer func() { _ = file.Close() }()

	raw, err = io.ReadAll(io.LimitReader(file, backup.MaxBundleBytes+1))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_bundle", "unable to read backup file")
		return nil, "", "", "", "", false
	}
	if len(raw) > backup.MaxBundleBytes {
		writeError(w, http.StatusRequestEntityTooLarge, "bundle_too_large", "backup bundle exceeds maximum allowed size")
		return nil, "", "", "", "", false
	}
	if len(raw) == 0 {
		writeError(w, http.StatusBadRequest, "invalid_bundle", "backup file is empty")
		return nil, "", "", "", "", false
	}

	passphrase = r.FormValue("passphrase")
	rawMode := strings.TrimSpace(r.FormValue("conflictMode"))
	if rawMode == "" {
		mode = backup.ConflictModeSkip
	} else {
		mode = backup.ConflictMode(rawMode)
	}
	if err := backup.ValidateConflictMode(mode); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "conflictMode must be skip or overwrite")
		return nil, "", "", "", "", false
	}
	currentPassword = r.FormValue("currentPassword")
	totpCode = r.FormValue("totpCode")
	return raw, passphrase, mode, currentPassword, totpCode, true
}

func writeBackupError(w http.ResponseWriter, err error) {
	var maxErr *http.MaxBytesError
	switch {
	case errors.As(err, &maxErr), errors.Is(err, backup.ErrBundleTooLarge):
		writeError(w, http.StatusRequestEntityTooLarge, "bundle_too_large", "backup bundle exceeds maximum allowed size")
	case errors.Is(err, backup.ErrSplitConflict):
		writeError(w, http.StatusConflict, "split_conflict", "imported server conflicts with two distinct existing servers")
	case errors.Is(err, backup.ErrVaultUnavailable):
		writeError(w, http.StatusServiceUnavailable, "vault_unavailable", "credential encryption vault unavailable")
	case errors.Is(err, backup.ErrInvalidPassphrase):
		writeError(w, http.StatusBadRequest, "invalid_passphrase", "passphrase does not meet policy requirements")
	case errors.Is(err, backup.ErrInvalidSelection):
		writeError(w, http.StatusBadRequest, "invalid_selection", "invalid backup export selection")
	case errors.Is(err, backup.ErrUnsupportedVersion):
		writeError(w, http.StatusBadRequest, "unsupported_version", "unsupported backup bundle version")
	case errors.Is(err, backup.ErrInvalidPassphraseOrCorrupt):
		writeError(w, http.StatusBadRequest, "decryption_failed", "invalid passphrase or corrupted backup bundle")
	case errors.Is(err, backup.ErrInvalidPayload):
		writeError(w, http.StatusBadRequest, "invalid_bundle", "invalid backup bundle payload")
	default:
		writeError(w, http.StatusInternalServerError, "internal_error", "backup operation failed")
	}
}
