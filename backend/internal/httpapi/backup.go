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

func withBackupGuard(limiter *backupLimiter, next http.HandlerFunc) http.HandlerFunc {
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
		release, ok := limiter.acquireSlot()
		if !ok {
			w.Header().Set("Retry-After", strconv.Itoa(backupBusyRetryAfterSecs))
			writeErrorWithRetry(w, http.StatusTooManyRequests, "backup_busy", "too many concurrent backup operations, try again shortly", backupBusyRetryAfterSecs)
			return
		}
		defer release()
		next(w, r)
	}
}

// BackupService is the application contract consumed by the backup HTTP API.
type BackupService interface {
	Export(ctx context.Context, req backup.ExportRequest, actor backup.Actor) ([]byte, error)
	Preview(ctx context.Context, rawBundle []byte, passphrase string, mode backup.ConflictMode) (*backup.PreviewResult, error)
	Restore(ctx context.Context, rawBundle []byte, passphrase string, mode backup.ConflictMode, actor backup.Actor) (*backup.RestoreResult, error)
}

func registerBackupRoutes(mux *http.ServeMux, d Deps) {
	limiter := newBackupLimiter(d.BackupNow)
	mux.HandleFunc("POST /api/v1/system/backup/export", requireAuth(d.Auth, requireAdmin(withBackupGuard(limiter, handleBackupExport(d)))))
	mux.HandleFunc("POST /api/v1/system/backup/preview", requireAuth(d.Auth, requireAdmin(withBackupGuard(limiter, handleBackupPreview(d)))))
	mux.HandleFunc("POST /api/v1/system/backup/restore", requireAuth(d.Auth, requireAdmin(withBackupGuard(limiter, handleBackupRestore(d)))))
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

func handleBackupExport(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		setBackupSecurityHeaders(w)
		if d.Backup == nil {
			writeError(w, http.StatusServiceUnavailable, "backup_unavailable", "backup service unavailable")
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxBackupExportBody)
		var req backup.ExportRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			var maxErr *http.MaxBytesError
			if errors.As(err, &maxErr) {
				writeError(w, http.StatusRequestEntityTooLarge, "bundle_too_large", "request body exceeds maximum allowed size")
				return
			}
			writeError(w, http.StatusBadRequest, "invalid_request", "invalid JSON body")
			return
		}

		raw, err := d.Backup.Export(r.Context(), req, backupActorFromRequest(r))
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

func handleBackupPreview(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		setBackupSecurityHeaders(w)
		if d.Backup == nil {
			writeError(w, http.StatusServiceUnavailable, "backup_unavailable", "backup service unavailable")
			return
		}
		raw, passphrase, mode, ok := parseBackupMultipart(w, r)
		if !ok {
			return
		}
		res, err := d.Backup.Preview(r.Context(), raw, passphrase, mode)
		if err != nil {
			writeBackupError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, res)
	}
}

func handleBackupRestore(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		setBackupSecurityHeaders(w)
		if d.Backup == nil {
			writeError(w, http.StatusServiceUnavailable, "backup_unavailable", "backup service unavailable")
			return
		}
		raw, passphrase, mode, ok := parseBackupMultipart(w, r)
		if !ok {
			return
		}
		res, err := d.Backup.Restore(r.Context(), raw, passphrase, mode, backupActorFromRequest(r))
		if err != nil {
			writeBackupError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, res)
	}
}

func parseBackupMultipart(w http.ResponseWriter, r *http.Request) (raw []byte, passphrase string, mode backup.ConflictMode, ok bool) {
	r.Body = http.MaxBytesReader(w, r.Body, maxBackupUploadBody)
	if err := r.ParseMultipartForm(backup.MaxBundleBytes + 64<<10); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeError(w, http.StatusRequestEntityTooLarge, "bundle_too_large", "backup bundle exceeds maximum allowed size")
			return nil, "", "", false
		}
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid multipart form")
		return nil, "", "", false
	}
	if r.MultipartForm != nil {
		defer func() { _ = r.MultipartForm.RemoveAll() }()
	}

	file, _, err := r.FormFile("file")
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_bundle", "backup file is required")
		return nil, "", "", false
	}
	defer func() { _ = file.Close() }()

	raw, err = io.ReadAll(io.LimitReader(file, backup.MaxBundleBytes+1))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_bundle", "unable to read backup file")
		return nil, "", "", false
	}
	if len(raw) > backup.MaxBundleBytes {
		writeError(w, http.StatusRequestEntityTooLarge, "bundle_too_large", "backup bundle exceeds maximum allowed size")
		return nil, "", "", false
	}
	if len(raw) == 0 {
		writeError(w, http.StatusBadRequest, "invalid_bundle", "backup file is empty")
		return nil, "", "", false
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
		return nil, "", "", false
	}
	return raw, passphrase, mode, true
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
