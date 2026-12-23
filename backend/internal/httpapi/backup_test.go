package httpapi

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"suar/internal/audit"
	"suar/internal/auth"
	"suar/internal/backup"
	"suar/internal/database"
	"suar/internal/vault"
)

type fakeBackupService struct {
	exportFn  func(ctx context.Context, req backup.ExportRequest, actor backup.Actor) ([]byte, error)
	previewFn func(ctx context.Context, raw []byte, passphrase string, mode backup.ConflictMode) (*backup.PreviewResult, error)
	restoreFn func(ctx context.Context, raw []byte, passphrase string, mode backup.ConflictMode, actor backup.Actor) (*backup.RestoreResult, error)
}

func (f *fakeBackupService) Export(ctx context.Context, req backup.ExportRequest, actor backup.Actor) ([]byte, error) {
	return f.exportFn(ctx, req, actor)
}

func (f *fakeBackupService) Preview(ctx context.Context, raw []byte, passphrase string, mode backup.ConflictMode) (*backup.PreviewResult, error) {
	return f.previewFn(ctx, raw, passphrase, mode)
}

func (f *fakeBackupService) Restore(ctx context.Context, raw []byte, passphrase string, mode backup.ConflictMode, actor backup.Actor) (*backup.RestoreResult, error) {
	return f.restoreFn(ctx, raw, passphrase, mode, actor)
}

func newBackupTestHandler(id auth.Identity, svc BackupService) http.Handler {
	return NewHandler(Deps{
		Log:    slog.New(slog.NewTextHandler(io.Discard, nil)),
		Health: fakeHealth{},
		Auth:   &fakeAuth{loginUser: id},
		Backup: svc,
	})
}

func newBackupMultipartRequest(t *testing.T, path string, fileBytes []byte, includeFile bool, passphrase, conflictMode string) *http.Request {
	t.Helper()
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	if includeFile {
		fw, err := w.CreateFormFile("file", "backup.suarbak")
		if err != nil {
			t.Fatalf("CreateFormFile: %v", err)
		}
		if _, err := fw.Write(fileBytes); err != nil {
			t.Fatalf("write file bytes: %v", err)
		}
	}
	if err := w.WriteField("passphrase", passphrase); err != nil {
		t.Fatalf("write passphrase: %v", err)
	}
	if conflictMode != "" {
		if err := w.WriteField("conflictMode", conflictMode); err != nil {
			t.Fatalf("write conflictMode: %v", err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatalf("close multipart writer: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, path, &buf)
	req.Header.Set("Content-Type", w.FormDataContentType())
	req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: "sess-token"})
	return req
}

func TestBackupRBACAndAuth(t *testing.T) {
	noop := &fakeBackupService{
		exportFn: func(context.Context, backup.ExportRequest, backup.Actor) ([]byte, error) { return []byte("ok"), nil },
		previewFn: func(context.Context, []byte, string, backup.ConflictMode) (*backup.PreviewResult, error) {
			return &backup.PreviewResult{}, nil
		},
		restoreFn: func(context.Context, []byte, string, backup.ConflictMode, backup.Actor) (*backup.RestoreResult, error) {
			return &backup.RestoreResult{}, nil
		},
	}

	endpoints := []string{
		"/api/v1/system/backup/export",
		"/api/v1/system/backup/preview",
		"/api/v1/system/backup/restore",
	}

	// Unauthenticated -> 401
	unauthH := NewHandler(Deps{
		Log:    slog.New(slog.NewTextHandler(io.Discard, nil)),
		Health: fakeHealth{},
		Auth:   &fakeAuth{identityErr: errors.New("invalid session")},
		Backup: noop,
	})
	for _, ep := range endpoints {
		req := httptest.NewRequest(http.MethodPost, ep, nil)
		rec := httptest.NewRecorder()
		unauthH.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("unauth %s: expected 401, got %d", ep, rec.Code)
		}
	}

	// Viewer, Operator, and scoped Admin -> 403
	denied := []auth.Identity{
		{ID: 2, Username: "viewer", Role: auth.RoleViewer, AccessScope: auth.AccessScopeAll},
		{ID: 3, Username: "operator", Role: auth.RoleOperator, AccessScope: auth.AccessScopeAll},
		{ID: 4, Username: "scoped-admin", Role: auth.RoleAdmin, AccessScope: auth.AccessScopeRestricted},
	}
	for _, id := range denied {
		h := newBackupTestHandler(id, noop)
		for _, ep := range endpoints {
			var req *http.Request
			if strings.HasSuffix(ep, "/export") {
				req = httptest.NewRequest(http.MethodPost, ep, strings.NewReader(`{}`))
				req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: "sess-token"})
			} else {
				req = newBackupMultipartRequest(t, ep, []byte("x"), true, "pass", "skip")
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusForbidden {
				t.Fatalf("%s %s: expected 403, got %d", id.Username, ep, rec.Code)
			}
		}
	}
}

func TestBackupServiceUnavailableWhenNil(t *testing.T) {
	admin := auth.Identity{ID: 1, Username: "admin", Role: auth.RoleAdmin, AccessScope: auth.AccessScopeAll}
	h := newBackupTestHandler(admin, nil)
	for _, ep := range []string{"/api/v1/system/backup/export", "/api/v1/system/backup/preview", "/api/v1/system/backup/restore"} {
		req := httptest.NewRequest(http.MethodPost, ep, strings.NewReader(`{}`))
		req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: "sess-token"})
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("nil Backup %s: expected 503, got %d", ep, rec.Code)
		}
		if rec.Header().Get("Cache-Control") != "no-store" || rec.Header().Get("X-Content-Type-Options") != "nosniff" {
			t.Fatalf("missing security headers on %s: %v", ep, rec.Header())
		}
	}
}

func TestBackupHTTPValidationAndErrorMapping(t *testing.T) {
	admin := auth.Identity{ID: 1, Username: "admin", Role: auth.RoleAdmin, AccessScope: auth.AccessScopeAll}

	// Bad JSON & oversized JSON on export
	h := newBackupTestHandler(admin, &fakeBackupService{
		exportFn: func(context.Context, backup.ExportRequest, backup.Actor) ([]byte, error) { return []byte("x"), nil },
	})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/system/backup/export", strings.NewReader("{bad"))
	req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: "sess-token"})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("bad JSON export: expected 400, got %d", rec.Code)
	}

	hugeJSON := `{"passphrase":"` + strings.Repeat("a", maxBackupExportBody) + `"}`
	req = httptest.NewRequest(http.MethodPost, "/api/v1/system/backup/export", strings.NewReader(hugeJSON))
	req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: "sess-token"})
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized JSON export: expected 413, got %d", rec.Code)
	}

	// Invalid multipart, missing file, empty file, invalid conflictMode, oversized bundle
	req = httptest.NewRequest(http.MethodPost, "/api/v1/system/backup/preview", strings.NewReader("not-multipart"))
	req.Header.Set("Content-Type", "text/plain")
	req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: "sess-token"})
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("non-multipart preview: expected 400, got %d", rec.Code)
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, newBackupMultipartRequest(t, "/api/v1/system/backup/preview", nil, false, "valid-passphrase-123", "skip"))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("missing file: expected 400, got %d", rec.Code)
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, newBackupMultipartRequest(t, "/api/v1/system/backup/preview", []byte{}, true, "valid-passphrase-123", "skip"))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("empty file: expected 400, got %d", rec.Code)
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, newBackupMultipartRequest(t, "/api/v1/system/backup/preview", []byte("abc"), true, "valid-passphrase-123", "merge"))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid conflictMode: expected 400, got %d", rec.Code)
	}

	oversizedBundle := make([]byte, backup.MaxBundleBytes+1)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, newBackupMultipartRequest(t, "/api/v1/system/backup/preview", oversizedBundle, true, "valid-passphrase-123", "skip"))
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized bundle: expected 413, got %d", rec.Code)
	}

	// Error mapping matrix
	errCases := []struct {
		name     string
		err      error
		wantCode int
		wantSlug string
	}{
		{"invalid_passphrase", backup.ErrInvalidPassphrase, http.StatusBadRequest, "invalid_passphrase"},
		{"invalid_selection", backup.ErrInvalidSelection, http.StatusBadRequest, "invalid_selection"},
		{"unsupported_version", backup.ErrUnsupportedVersion, http.StatusBadRequest, "unsupported_version"},
		{"decryption_failed", backup.ErrInvalidPassphraseOrCorrupt, http.StatusBadRequest, "decryption_failed"},
		{"invalid_bundle", backup.ErrInvalidPayload, http.StatusBadRequest, "invalid_bundle"},
		{"split_conflict", backup.ErrSplitConflict, http.StatusConflict, "split_conflict"},
		{"bundle_too_large", backup.ErrBundleTooLarge, http.StatusRequestEntityTooLarge, "bundle_too_large"},
		{"vault_unavailable", backup.ErrVaultUnavailable, http.StatusServiceUnavailable, "vault_unavailable"},
		{"internal_error", errors.New("super-secret-db-password-leak"), http.StatusInternalServerError, "internal_error"},
	}

	for _, tc := range errCases {
		t.Run(tc.name, func(t *testing.T) {
			eh := newBackupTestHandler(admin, &fakeBackupService{
				exportFn: func(context.Context, backup.ExportRequest, backup.Actor) ([]byte, error) { return nil, tc.err },
				previewFn: func(context.Context, []byte, string, backup.ConflictMode) (*backup.PreviewResult, error) {
					return nil, tc.err
				},
				restoreFn: func(context.Context, []byte, string, backup.ConflictMode, backup.Actor) (*backup.RestoreResult, error) {
					return nil, tc.err
				},
			})

			rec := httptest.NewRecorder()
			eh.ServeHTTP(rec, newBackupMultipartRequest(t, "/api/v1/system/backup/restore", []byte("abc"), true, "pass", ""))
			if rec.Code != tc.wantCode {
				t.Fatalf("%s: expected %d, got %d (%s)", tc.name, tc.wantCode, rec.Code, rec.Body.String())
			}
			if !strings.Contains(rec.Body.String(), tc.wantSlug) {
				t.Fatalf("%s: expected code %q in body %s", tc.name, tc.wantSlug, rec.Body.String())
			}
			if strings.Contains(rec.Body.String(), "super-secret-db-password-leak") {
				t.Fatalf("%s: internal error leaked into response", tc.name)
			}
		})
	}
}

func TestBackupHTTPEndToEndPG(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	dbA := database.OpenTestDB(t)
	dbB := database.OpenTestDB(t)

	keyA := make([]byte, 32)
	keyB := make([]byte, 32)
	_, _ = rand.Read(keyA)
	_, _ = rand.Read(keyB)

	now := time.Now().UTC()
	if _, err := dbA.ExecContext(ctx,
		`INSERT INTO server_groups (name, name_key, description, created_at, updated_at) VALUES ('Core', 'core', 'Main', $1, $1)`,
		now); err != nil {
		t.Fatalf("seed group: %v", err)
	}

	admin := auth.Identity{ID: 1, Username: "admin", Role: auth.RoleAdmin, AccessScope: auth.AccessScopeAll}
	hA := newBackupTestHandler(admin, backup.NewStore(dbA, vault.New(keyA), audit.NewStore(dbA), "2.5.0"))
	hB := newBackupTestHandler(admin, backup.NewStore(dbB, vault.New(keyB), audit.NewStore(dbB), "2.5.0"))

	pass := "http-roundtrip-passphrase-123"
	exportBody := `{"selection":{"servers":true,"watchlists":false,"alerts":false,"runbooks":false},"passphrase":"` + pass + `"}`

	// 1. Export
	expReq := httptest.NewRequest(http.MethodPost, "/api/v1/system/backup/export", strings.NewReader(exportBody))
	expReq.Header.Set("Content-Type", "application/json")
	expReq.Header.Set("X-Correlation-ID", "corr-http-export")
	expReq.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: "sess-token"})
	expRec := httptest.NewRecorder()
	hA.ServeHTTP(expRec, expReq)
	if expRec.Code != http.StatusOK {
		t.Fatalf("export expected 200, got %d: %s", expRec.Code, expRec.Body.String())
	}
	if !strings.Contains(expRec.Header().Get("Content-Disposition"), ".suarbak") {
		t.Fatalf("missing .suarbak filename in Content-Disposition: %q", expRec.Header().Get("Content-Disposition"))
	}
	if expRec.Header().Get("Cache-Control") != "no-store" || expRec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("missing security headers on export")
	}
	rawBundle := expRec.Body.Bytes()

	// 2. Preview on DB B
	prevRec := httptest.NewRecorder()
	hB.ServeHTTP(prevRec, newBackupMultipartRequest(t, "/api/v1/system/backup/preview", rawBundle, true, pass, "skip"))
	if prevRec.Code != http.StatusOK {
		t.Fatalf("preview expected 200, got %d: %s", prevRec.Code, prevRec.Body.String())
	}
	var prev backup.PreviewResult
	if err := json.Unmarshal(prevRec.Body.Bytes(), &prev); err != nil {
		t.Fatalf("decode preview: %v", err)
	}
	if prev.Create.ServerGroups != 1 {
		t.Fatalf("expected 1 server group to create, got %+v", prev.Create)
	}

	// 3. Restore on DB B (create)
	resRec := httptest.NewRecorder()
	hB.ServeHTTP(resRec, newBackupMultipartRequest(t, "/api/v1/system/backup/restore", rawBundle, true, pass, "skip"))
	if resRec.Code != http.StatusOK {
		t.Fatalf("restore expected 200, got %d: %s", resRec.Code, resRec.Body.String())
	}
	var res backup.RestoreResult
	if err := json.Unmarshal(resRec.Body.Bytes(), &res); err != nil {
		t.Fatalf("decode restore: %v", err)
	}
	if res.Created.ServerGroups != 1 {
		t.Fatalf("expected 1 created group, got %+v", res.Created)
	}

	// 4. Restore again with overwrite
	owRec := httptest.NewRecorder()
	hB.ServeHTTP(owRec, newBackupMultipartRequest(t, "/api/v1/system/backup/restore", rawBundle, true, pass, "overwrite"))
	if owRec.Code != http.StatusOK {
		t.Fatalf("overwrite restore expected 200, got %d: %s", owRec.Code, owRec.Body.String())
	}
	var owRes backup.RestoreResult
	if err := json.Unmarshal(owRec.Body.Bytes(), &owRes); err != nil {
		t.Fatalf("decode overwrite restore: %v", err)
	}
	if owRes.Updated.ServerGroups != 1 {
		t.Fatalf("expected 1 updated group, got %+v", owRes.Updated)
	}
}
