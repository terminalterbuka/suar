package server

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"suar/internal/database"
)

// testDB opens a migrated, disposable database.
func testDB(t *testing.T) (*sql.DB, *Store) {
	t.Helper()
	ctx := context.Background()
	db, err := database.Open(ctx, filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if _, err := database.Migrate(ctx, db, database.Migrations()); err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	return db, NewStore(db)
}

func sampleServer(name string) Server {
	return Server{
		Name:       name,
		Hostname:   name + ".internal",
		Port:       22,
		Username:   "root",
		AuthMethod: AuthMethodPassword,
		Status:     StatusUnknown,
	}
}

func TestCreateAndGet(t *testing.T) {
	ctx := context.Background()
	_, store := testDB(t)

	created, err := store.Create(ctx, nil, sampleServer("web-01"))
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if created.ID <= 0 {
		t.Fatalf("ID = %d", created.ID)
	}

	got, err := store.GetByID(ctx, created.ID)
	if err != nil {
		t.Fatalf("GetByID: %v", err)
	}
	if got.Name != "web-01" || got.Hostname != "web-01.internal" || got.Port != 22 ||
		got.Username != "root" || got.AuthMethod != AuthMethodPassword {
		t.Fatalf("roundtrip mismatch: %+v", got)
	}
	if got.Status != StatusUnknown || got.HasCredential() || got.IsTrusted() {
		t.Fatalf("unexpected defaults: status=%q credential=%q hostKey=%q",
			got.Status, got.Credential, got.HostKey)
	}
	if got.CreatedAt.IsZero() || got.UpdatedAt.IsZero() {
		t.Fatal("timestamps not set")
	}
}

func TestGetMissing(t *testing.T) {
	if _, err := testStore(t).GetByID(context.Background(), 999); !errors.Is(err, ErrNoServer) {
		t.Fatalf("err = %v, want ErrNoServer", err)
	}
}

func testStore(t *testing.T) *Store {
	t.Helper()
	_, s := testDB(t)
	return s
}

func TestDuplicateName(t *testing.T) {
	ctx := context.Background()
	store := testStore(t)
	if _, err := store.Create(ctx, nil, sampleServer("web-01")); err != nil {
		t.Fatal(err)
	}
	other := sampleServer("WEB-01")
	other.Hostname = "other.internal" // only the name collides
	_, err := store.Create(ctx, nil, other)
	var dup ErrDuplicate
	if !errors.As(err, &dup) || dup.Constraint != "name" {
		t.Fatalf("err = %v, want duplicate name", err)
	}
}

func TestDuplicateHostPort(t *testing.T) {
	ctx := context.Background()
	store := testStore(t)
	if _, err := store.Create(ctx, nil, sampleServer("a")); err != nil {
		t.Fatal(err)
	}
	// Different name, same host:port.
	s := sampleServer("b")
	s.Hostname = "a.internal"
	_, err := store.Create(ctx, nil, s)
	var dup ErrDuplicate
	if !errors.As(err, &dup) || dup.Constraint != "hostname/port" {
		t.Fatalf("err = %v, want duplicate hostname/port", err)
	}
	// Same name+host also collides on the name index first, but must not
	// slip through either.
}

func TestSameHostDifferentPortAllowed(t *testing.T) {
	ctx := context.Background()
	store := testStore(t)
	if _, err := store.Create(ctx, nil, sampleServer("a")); err != nil {
		t.Fatal(err)
	}
	s := sampleServer("b")
	s.Port = 2222
	if _, err := store.Create(ctx, nil, s); err != nil {
		t.Fatalf("same host different port rejected: %v", err)
	}
}

func TestPortCheckConstraint(t *testing.T) {
	s := sampleServer("bad-port")
	s.Port = 0
	if _, err := testStore(t).Create(context.Background(), nil, s); err == nil {
		t.Fatal("port 0 accepted, want CHECK failure")
	}
}

func TestListOrderedByName(t *testing.T) {
	ctx := context.Background()
	store := testStore(t)
	for _, name := range []string{"gamma", "alpha", "beta"} {
		if _, err := store.Create(ctx, nil, sampleServer(name)); err != nil {
			t.Fatal(err)
		}
	}
	servers, err := store.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(servers) != 3 {
		t.Fatalf("len = %d", len(servers))
	}
	if servers[0].Name != "alpha" || servers[1].Name != "beta" || servers[2].Name != "gamma" {
		t.Fatalf("order wrong: %v", []string{servers[0].Name, servers[1].Name, servers[2].Name})
	}
}

func TestSetCredential(t *testing.T) {
	ctx := context.Background()
	store := testStore(t)
	created, err := store.Create(ctx, nil, sampleServer("a"))
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetCredential(ctx, nil, created.ID, "v1.nonce.sealed"); err != nil {
		t.Fatalf("SetCredential: %v", err)
	}
	got, _ := store.GetByID(ctx, created.ID)
	if got.Credential != "v1.nonce.sealed" || !got.HasCredential() {
		t.Fatalf("credential not stored: %q", got.Credential)
	}
	// Clearing it again is allowed (credential removal).
	if err := store.SetCredential(ctx, nil, created.ID, ""); err != nil {
		t.Fatalf("SetCredential clear: %v", err)
	}
	got, _ = store.GetByID(ctx, created.ID)
	if got.HasCredential() {
		t.Fatal("credential not cleared")
	}
	if err := store.SetCredential(ctx, nil, 999, "x"); !errors.Is(err, ErrNoServer) {
		t.Fatalf("missing id: err = %v", err)
	}
}

func TestUpdateFields(t *testing.T) {
	ctx := context.Background()
	store := testStore(t)
	// Advancing fake clock so updated_at provably moves past created_at.
	clock := time.Now().UTC().Truncate(time.Second)
	store.SetClock(func() time.Time {
		clock = clock.Add(2 * time.Second)
		return clock
	})
	created, err := store.Create(ctx, nil, sampleServer("a"))
	if err != nil {
		t.Fatal(err)
	}

	port := 2222
	hostname := "example.org"
	username := "deploy"
	method := AuthMethodSSHKey
	name := "renamed"
	err = store.Update(ctx, created.ID, UpdateFields{
		Name: &name, Hostname: &hostname, Port: &port,
		Username: &username, AuthMethod: &method,
	})
	if err != nil {
		t.Fatalf("Update: %v", err)
	}

	got, _ := store.GetByID(ctx, created.ID)
	if got.Name != "renamed" || got.Hostname != "example.org" || got.Port != 2222 ||
		got.Username != "deploy" || got.AuthMethod != AuthMethodSSHKey {
		t.Fatalf("update not applied: %+v", got)
	}
	if !got.UpdatedAt.After(got.CreatedAt) {
		t.Fatalf("updated_at %v should move past created_at %v", got.UpdatedAt, got.CreatedAt)
	}

	if err := store.Update(ctx, 999, UpdateFields{}); !errors.Is(err, ErrNoServer) {
		t.Fatalf("missing id: err = %v", err)
	}
}

func TestSetConnectivityResult(t *testing.T) {
	ctx := context.Background()
	store := testStore(t)
	created, err := store.Create(ctx, nil, sampleServer("a"))
	if err != nil {
		t.Fatal(err)
	}
	err = store.SetConnectivityResult(ctx, created.ID, StatusReachable,
		"fedora", "6.12.0", "x86_64", "srv1.internal")
	if err != nil {
		t.Fatalf("SetConnectivityResult: %v", err)
	}
	got, _ := store.GetByID(ctx, created.ID)
	if got.Status != StatusReachable || got.OS != "fedora" || got.Kernel != "6.12.0" ||
		got.Architecture != "x86_64" || got.RemoteHostname != "srv1.internal" {
		t.Fatalf("result not stored: %+v", got)
	}
	if got.LastTested.IsZero() {
		t.Fatal("last_tested_at not set")
	}
	// An unreachable result clears stale system metadata.
	err = store.SetConnectivityResult(ctx, created.ID, StatusUnreachable, "", "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	got, _ = store.GetByID(ctx, created.ID)
	if got.OS != "" || got.RemoteHostname != "" {
		t.Fatalf("stale metadata: %+v", got)
	}
}

func TestHostKeyLifecycle(t *testing.T) {
	ctx := context.Background()
	store := testStore(t)
	created, err := store.Create(ctx, nil, sampleServer("a"))
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := store.GetByID(ctx, created.ID); got.IsTrusted() {
		t.Fatal("trusted before any host key set")
	}
	if err := store.SetHostKey(ctx, created.ID, "ssh-ed25519 AAAA..."); err != nil {
		t.Fatalf("SetHostKey: %v", err)
	}
	got, _ := store.GetByID(ctx, created.ID)
	if !got.IsTrusted() || got.HostKeyAdded.IsZero() {
		t.Fatalf("trust not recorded: key=%q added=%v", got.HostKey, got.HostKeyAdded)
	}
	// Revocation clears key and timestamp.
	if err := store.SetHostKey(ctx, created.ID, ""); err != nil {
		t.Fatal(err)
	}
	got, _ = store.GetByID(ctx, created.ID)
	if got.IsTrusted() || !got.HostKeyAdded.IsZero() {
		t.Fatalf("revocation not recorded: %+v", got)
	}
}

func TestDeleteAndCascade(t *testing.T) {
	ctx := context.Background()
	store := testStore(t)
	created, err := store.Create(ctx, nil, sampleServer("a"))
	if err != nil {
		t.Fatal(err)
	}
	caps := []Capability{
		{Capability: "systemctl", Available: true},
		{Capability: "sftp", Available: true},
		{Capability: "docker", Available: false},
	}
	if err := store.ReplaceCapabilities(ctx, nil, created.ID, caps); err != nil {
		t.Fatalf("ReplaceCapabilities: %v", err)
	}
	if err := store.Delete(ctx, created.ID); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, err := store.GetByID(ctx, created.ID); !errors.Is(err, ErrNoServer) {
		t.Fatalf("err = %v, want ErrNoServer", err)
	}
	remaining, err := store.CapabilitiesByServer(ctx, created.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(remaining) != 0 {
		t.Fatalf("capabilities not cascaded: %d remain", len(remaining))
	}
	if err := store.Delete(ctx, 999); !errors.Is(err, ErrNoServer) {
		t.Fatalf("missing id: err = %v", err)
	}
}

func TestCapabilitiesRoundtrip(t *testing.T) {
	ctx := context.Background()
	store := testStore(t)
	created, err := store.Create(ctx, nil, sampleServer("a"))
	if err != nil {
		t.Fatal(err)
	}
	caps := []Capability{
		{Capability: "docker", Available: true, Version: "27.3.1"},
		{Capability: "sftp", Available: true}, // no version
		{Capability: "podman", Available: false},
	}
	if err := store.ReplaceCapabilities(ctx, nil, created.ID, caps); err != nil {
		t.Fatal(err)
	}
	got, err := store.CapabilitiesByServer(ctx, created.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 {
		t.Fatalf("len = %d", len(got))
	}
	if got[0].Capability != "docker" || !got[0].Available || got[0].Version != "27.3.1" {
		t.Fatalf("docker row: %+v", got[0])
	}
	if got[1].Capability != "podman" || got[1].Available {
		t.Fatalf("podman row: %+v", got[1])
	}
	if got[2].Capability != "sftp" || !got[2].Available || got[2].Version != "" {
		t.Fatalf("sftp row: %+v", got[2])
	}
	for _, c := range got {
		if c.DetectedAt.IsZero() {
			t.Fatalf("detected_at missing on %s", c.Capability)
		}
	}

	// Re-detection overwrites.
	if err := store.ReplaceCapabilities(ctx, nil, created.ID,
		[]Capability{{Capability: "docker", Available: true, Version: "28.0.0"}}); err != nil {
		t.Fatal(err)
	}
	got, _ = store.CapabilitiesByServer(ctx, created.ID)
	if len(got) != 1 || got[0].Version != "28.0.0" {
		t.Fatalf("overwrite failed: %+v", got)
	}
}

func TestMigrationVersionNullableCapability(t *testing.T) {
	// version NULL must be storable and read back empty (portable schema).
	ctx := context.Background()
	db, store := testDB(t)
	created, err := store.Create(ctx, nil, sampleServer("a"))
	if err != nil {
		t.Fatal(err)
	}
	if err := store.ReplaceCapabilities(ctx, nil, created.ID,
		[]Capability{{Capability: "sftp", Available: true}}); err != nil {
		t.Fatal(err)
	}
	var raw sql.NullString
	if err := db.QueryRowContext(ctx,
		`SELECT version FROM capabilities WHERE server_id = ? AND capability = 'sftp'`,
		created.ID).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	if raw.Valid {
		t.Fatalf("version should be NULL, got %q", raw.String)
	}
}
