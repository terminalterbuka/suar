package httpapi

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"suar/internal/auth"
	"suar/internal/database"
	"suar/internal/server"
)

type fakeStorageRefresher struct {
	snap  database.ServerStorageSnapshot
	err   error
	calls int
}

func (f *fakeStorageRefresher) CollectAndStoreServer(_ context.Context, serverID int64) (database.ServerStorageSnapshot, error) {
	f.calls++
	if f.err != nil {
		return database.ServerStorageSnapshot{}, f.err
	}
	out := f.snap
	out.ServerID = serverID
	return out, nil
}

type storageAPIFixture struct {
	db        *sql.DB
	handler   http.Handler
	auth      *fakeAuth
	refresher *fakeStorageRefresher
	srvProd   int64
	srvTag    int64
	srvOther  int64
	grpProd   int64
	tagNVMe   int64
	now       time.Time
}

func newStorageAPIFixture(t *testing.T, withRefresher bool) *storageAPIFixture {
	t.Helper()
	ctx := context.Background()
	db := database.OpenTestDB(t)
	srvStore := server.NewStore(db)
	fa := &fakeAuth{
		loginUser: auth.Identity{ID: 1, Username: "admin", Role: auth.RoleAdmin, AccessScope: auth.AccessScopeAll},
	}

	var srvProd, srvTag, srvOther, grpProd, tagNVMe int64
	if err := db.QueryRowContext(ctx, `INSERT INTO server_groups (name, name_key, created_at, updated_at) VALUES ('prod', 'prod', NOW(), NOW()) RETURNING id`).Scan(&grpProd); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx, `INSERT INTO server_tags (name, name_key, created_at) VALUES ('nvme', 'nvme', NOW()) RETURNING id`).Scan(&tagNVMe); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx, `INSERT INTO servers (name, hostname, port, username, auth_method, status, created_at, updated_at) VALUES ('prod-1', '10.0.1.1', 22, 'ops', 'password', 'reachable', NOW(), NOW()) RETURNING id`).Scan(&srvProd); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx, `INSERT INTO servers (name, hostname, port, username, auth_method, status, created_at, updated_at) VALUES ('tag-1', '10.0.1.2', 22, 'ops', 'password', 'reachable', NOW(), NOW()) RETURNING id`).Scan(&srvTag); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx, `INSERT INTO servers (name, hostname, port, username, auth_method, status, created_at, updated_at) VALUES ('other-1', '10.0.1.3', 22, 'ops', 'password', 'reachable', NOW(), NOW()) RETURNING id`).Scan(&srvOther); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO server_group_members (server_id, group_id, created_at) VALUES ($1, $2, NOW())`, srvProd, grpProd); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO server_tag_members (server_id, tag_id, created_at) VALUES ($1, $2, NOW())`, srvTag, tagNVMe); err != nil {
		t.Fatal(err)
	}

	fix := &storageAPIFixture{
		db:       db,
		auth:     fa,
		srvProd:  srvProd,
		srvTag:   srvTag,
		srvOther: srvOther,
		grpProd:  grpProd,
		tagNVMe:  tagNVMe,
		now:      time.Date(2026, 12, 24, 16, 0, 0, 0, time.UTC),
	}
	if withRefresher {
		fix.refresher = &fakeStorageRefresher{
			snap: database.ServerStorageSnapshot{
				OverallStatus:    "healthy",
				ZFSCapability:    "available",
				MdadmCapability:  "unsupported",
				SMARTCapability:  "available",
				ZFSPoolCount:     1,
				SMARTDeviceCount: 2,
				Payload:          json.RawMessage(`{"schemaVersion":1,"zfs":{"capability":"available","pools":[{"name":"rpool","health":"ONLINE"}]},"mdadm":{"capability":"unsupported","arrays":[]},"smart":{"capability":"available","devices":[]}}`),
				CollectedAt:      fix.now,
			},
		}
	}

	var ref StorageRefresher
	if fix.refresher != nil {
		ref = fix.refresher
	}
	fix.handler = NewHandler(Deps{
		Log:          slog.New(slog.DiscardHandler),
		Auth:         fa,
		ScopeChecker: srvStore,
		Storage: &StorageDeps{
			DB:        db,
			Refresher: ref,
			Now:       func() time.Time { return fix.now },
		},
	})
	return fix
}

func (f *storageAPIFixture) as(id auth.Identity) {
	f.auth.loginUser = id
}

func (f *storageAPIFixture) do(method, path string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, nil)
	req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: "valid-token"})
	rec := httptest.NewRecorder()
	f.handler.ServeHTTP(rec, req)
	return rec
}

func TestStorageGetAndSummaryRBACScoping(t *testing.T) {
	ctx := context.Background()
	fix := newStorageAPIFixture(t, true)

	admin := auth.Identity{ID: 1, Username: "admin", Role: auth.RoleAdmin, AccessScope: auth.AccessScopeAll}
	viewer := auth.Identity{ID: 3, Username: "viewer", Role: auth.RoleViewer, AccessScope: auth.AccessScopeAll}
	grpOp := auth.Identity{ID: 4, Username: "grp-op", Role: auth.RoleOperator, AccessScope: auth.AccessScopeRestricted, AllowedGroups: []auth.ScopeRef{{ID: fix.grpProd}}}
	tagOp := auth.Identity{ID: 5, Username: "tag-op", Role: auth.RoleOperator, AccessScope: auth.AccessScopeRestricted, AllowedTags: []auth.ScopeRef{{ID: fix.tagNVMe}}}
	empty := auth.Identity{ID: 6, Username: "empty", Role: auth.RoleViewer, AccessScope: auth.AccessScopeRestricted}

	// Invalid / missing ID -> 404.
	fix.as(admin)
	if rec := fix.do(http.MethodGet, "/api/v1/servers/abc/storage"); rec.Code != http.StatusNotFound {
		t.Fatalf("invalid id = %d, want 404", rec.Code)
	}
	if rec := fix.do(http.MethodGet, "/api/v1/servers/999999/storage"); rec.Code != http.StatusNotFound {
		t.Fatalf("missing id = %d, want 404", rec.Code)
	}

	// Uncollected server returns 200 with collected=false.
	fix.as(viewer)
	rec := fix.do(http.MethodGet, "/api/v1/servers/"+strconv.FormatInt(fix.srvProd, 10)+"/storage")
	if rec.Code != http.StatusOK {
		t.Fatalf("uncollected get = %d (%s)", rec.Code, rec.Body.String())
	}
	var got storageSnapshotResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Collected || got.OverallStatus != "unknown" || got.CollectedAt != nil || got.Payload.SchemaVersion != 1 {
		t.Fatalf("unexpected uncollected response: %+v", got)
	}

	// Seed snapshots with diverse statuses across all 3 servers.
	for _, s := range []database.ServerStorageSnapshot{
		{ServerID: fix.srvProd, OverallStatus: "healthy", ZFSCapability: "available", MdadmCapability: "unsupported", SMARTCapability: "available", ZFSPoolCount: 1, CollectedAt: fix.now},
		{ServerID: fix.srvTag, OverallStatus: "degraded", ZFSCapability: "unsupported", MdadmCapability: "available", SMARTCapability: "unsupported", MdadmArrayCount: 1, MdadmDegradedCount: 1, CollectedAt: fix.now},
		{ServerID: fix.srvOther, OverallStatus: "failing", ZFSCapability: "unsupported", MdadmCapability: "unsupported", SMARTCapability: "available", SMARTDeviceCount: 1, SMARTFailingCount: 1, CollectedAt: fix.now},
	} {
		if _, err := database.UpsertServerStorageSnapshot(ctx, fix.db, s); err != nil {
			t.Fatal(err)
		}
	}

	// Restricted group-only and tag-only access checks on single-server GET.
	fix.as(grpOp)
	if r := fix.do(http.MethodGet, "/api/v1/servers/"+strconv.FormatInt(fix.srvProd, 10)+"/storage"); r.Code != http.StatusOK {
		t.Fatalf("grp-op in-scope get = %d", r.Code)
	}
	if r := fix.do(http.MethodGet, "/api/v1/servers/"+strconv.FormatInt(fix.srvOther, 10)+"/storage"); r.Code != http.StatusNotFound {
		t.Fatalf("grp-op out-of-scope get = %d, want 404", r.Code)
	}
	fix.as(tagOp)
	if r := fix.do(http.MethodGet, "/api/v1/servers/"+strconv.FormatInt(fix.srvTag, 10)+"/storage"); r.Code != http.StatusOK {
		t.Fatalf("tag-op in-scope get = %d", r.Code)
	}
	if r := fix.do(http.MethodGet, "/api/v1/servers/"+strconv.FormatInt(fix.srvProd, 10)+"/storage"); r.Code != http.StatusNotFound {
		t.Fatalf("tag-op out-of-scope get = %d, want 404", r.Code)
	}

	// Admin summary sees all 3.
	fix.as(admin)
	sumAdmin := fix.do(http.MethodGet, "/api/v1/storage/summary")
	if sumAdmin.Code != http.StatusOK {
		t.Fatalf("admin summary = %d", sumAdmin.Code)
	}
	var sr storageSummaryResponse
	if err := json.Unmarshal(sumAdmin.Body.Bytes(), &sr); err != nil {
		t.Fatal(err)
	}
	if sr.Counts.Total != 3 || sr.Counts.Healthy != 1 || sr.Counts.Degraded != 1 || sr.Counts.Failing != 1 {
		t.Fatalf("unexpected admin summary counts: %+v", sr.Counts)
	}

	// Tag-restricted user sees ONLY srvTag.
	fix.as(tagOp)
	sumTag := fix.do(http.MethodGet, "/api/v1/storage/summary")
	if sumTag.Code != http.StatusOK {
		t.Fatalf("tag summary = %d", sumTag.Code)
	}
	var srTag storageSummaryResponse
	if err := json.Unmarshal(sumTag.Body.Bytes(), &srTag); err != nil {
		t.Fatal(err)
	}
	if srTag.Counts.Total != 1 || len(srTag.Items) != 1 || srTag.Items[0].ServerID != fix.srvTag {
		t.Fatalf("unexpected tag summary: %+v", srTag)
	}

	// Empty restricted user sees 0 items.
	fix.as(empty)
	sumEmpty := fix.do(http.MethodGet, "/api/v1/storage/summary")
	if sumEmpty.Code != http.StatusOK {
		t.Fatalf("empty summary = %d", sumEmpty.Code)
	}
	var srEmpty storageSummaryResponse
	if err := json.Unmarshal(sumEmpty.Body.Bytes(), &srEmpty); err != nil {
		t.Fatal(err)
	}
	if srEmpty.Counts.Total != 0 || len(srEmpty.Items) != 0 {
		t.Fatalf("unexpected empty summary: %+v", srEmpty)
	}
}

func TestStorageRefreshRBACRateLimitAndErrors(t *testing.T) {
	fix := newStorageAPIFixture(t, true)
	prodPath := "/api/v1/servers/" + strconv.FormatInt(fix.srvProd, 10) + "/storage/refresh"
	otherPath := "/api/v1/servers/" + strconv.FormatInt(fix.srvOther, 10) + "/storage/refresh"

	admin := auth.Identity{ID: 1, Username: "admin", Role: auth.RoleAdmin, AccessScope: auth.AccessScopeAll}
	op := auth.Identity{ID: 2, Username: "op", Role: auth.RoleOperator, AccessScope: auth.AccessScopeAll}
	viewer := auth.Identity{ID: 3, Username: "viewer", Role: auth.RoleViewer, AccessScope: auth.AccessScopeAll}
	grpOp := auth.Identity{ID: 4, Username: "grp-op", Role: auth.RoleOperator, AccessScope: auth.AccessScopeRestricted, AllowedGroups: []auth.ScopeRef{{ID: fix.grpProd}}}

	// Viewer -> 403, restricted out-of-scope -> 404 (anti-enumeration), missing -> 404.
	fix.as(viewer)
	if r := fix.do(http.MethodPost, prodPath); r.Code != http.StatusForbidden {
		t.Fatalf("viewer refresh = %d, want 403", r.Code)
	}
	fix.as(grpOp)
	if r := fix.do(http.MethodPost, otherPath); r.Code != http.StatusNotFound {
		t.Fatalf("out-of-scope refresh = %d, want 404", r.Code)
	}
	fix.as(admin)
	if r := fix.do(http.MethodPost, "/api/v1/servers/999999/storage/refresh"); r.Code != http.StatusNotFound {
		t.Fatalf("missing refresh = %d, want 404", r.Code)
	}

	// First refresh succeeds -> 200 collected=true.
	fix.as(op)
	okRec := fix.do(http.MethodPost, prodPath)
	if okRec.Code != http.StatusOK {
		t.Fatalf("refresh = %d (%s)", okRec.Code, okRec.Body.String())
	}
	var got storageSnapshotResponse
	if err := json.Unmarshal(okRec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if !got.Collected || got.OverallStatus != "healthy" || got.ZFSPoolCount != 1 {
		t.Fatalf("unexpected refresh response: %+v", got)
	}

	// Immediate second refresh on same server hits 30s cooldown -> 429 + Retry-After.
	rlRec := fix.do(http.MethodPost, prodPath)
	if rlRec.Code != http.StatusTooManyRequests || rlRec.Header().Get("Retry-After") == "" {
		t.Fatalf("expected 429 with Retry-After, got %d headers=%v", rlRec.Code, rlRec.Header())
	}

	// Advance fake clock 30s -> refresher error returns 502.
	fix.now = fix.now.Add(30 * time.Second)
	fix.refresher.err = errors.New("ssh unreachable")
	errRec := fix.do(http.MethodPost, prodPath)
	if errRec.Code != http.StatusBadGateway {
		t.Fatalf("expected 502 on refresher error, got %d", errRec.Code)
	}

	// Nil refresher -> 503.
	noRef := newStorageAPIFixture(t, false)
	noRef.as(admin)
	if r := noRef.do(http.MethodPost, "/api/v1/servers/"+strconv.FormatInt(noRef.srvProd, 10)+"/storage/refresh"); r.Code != http.StatusServiceUnavailable {
		t.Fatalf("nil refresher = %d, want 503", r.Code)
	}
}
