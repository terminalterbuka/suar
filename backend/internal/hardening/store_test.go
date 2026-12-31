package hardening

import (
	"context"
	"database/sql"
	"errors"
	"io/fs"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"suar/internal/database"
	"suar/internal/secposture"
)

func seedTestServer(t *testing.T, db *sql.DB, name, hostname, osName string) int64 {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	var id int64
	if err := db.QueryRowContext(ctx, `
		INSERT INTO servers (name, hostname, port, username, auth_method, os)
		VALUES ($1, $2, 22, 'suar', 'ssh_key', $3)
		RETURNING id`,
		name, hostname, osName,
	).Scan(&id); err != nil {
		t.Fatalf("seed server %s: %v", name, err)
	}
	return id
}

func seedTestUser(t *testing.T, db *sql.DB, username, role string) int64 {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	var id int64
	if err := db.QueryRowContext(ctx, `
		INSERT INTO users (username, password_hash, role)
		VALUES ($1, '$argon2id$v=19$m=65536,t=3,p=4$dGVzdA$dGVzdA', $2)
		RETURNING id`,
		username, role,
	).Scan(&id); err != nil {
		t.Fatalf("seed user %s: %v", username, err)
	}
	return id
}

func TestMigration0041DefaultsConstraintsAndIdempotency(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	db := database.OpenBareTestDB(t)
	allMigs := database.Migrations()
	entries, err := fs.ReadDir(allMigs, ".")
	if err != nil {
		t.Fatalf("read migrations dir: %v", err)
	}

	upTo40 := fstest.MapFS{}
	upTo41 := fstest.MapFS{}
	var m41SQL string
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		data, err := fs.ReadFile(allMigs, entry.Name())
		if err != nil {
			t.Fatalf("read migration %s: %v", entry.Name(), err)
		}
		if strings.HasPrefix(entry.Name(), "0041_") {
			m41SQL = string(data)
			upTo41[entry.Name()] = &fstest.MapFile{Data: data}
			continue
		}
		if entry.Name() > "0041_" {
			continue
		}
		upTo40[entry.Name()] = &fstest.MapFile{Data: data}
		upTo41[entry.Name()] = &fstest.MapFile{Data: data}
	}
	if m41SQL == "" {
		t.Fatal("migration 0041 not found in embedded migrations")
	}

	if _, err := database.Migrate(ctx, db, upTo40); err != nil {
		t.Fatalf("migrate to 40: %v", err)
	}

	// Seed an existing server before migration 0041 to verify safe defaults on upgrade.
	srvID := seedTestServer(t, db, "pre-upgrade-01", "10.0.1.10", "Debian 12")

	applied, err := database.Migrate(ctx, db, upTo41)
	if err != nil {
		t.Fatalf("apply migration 41: %v", err)
	}
	if len(applied) != 1 || applied[0] != 41 {
		t.Fatalf("applied = %v, want [41]", applied)
	}

	var (
		grade       sql.NullString
		score       sql.NullInt32
		openCrit    int
		openHigh    int
		restricted  int
		secUpdates  int
		rebootSince sql.NullTime
		auditedAt   sql.NullTime
	)
	if err := db.QueryRowContext(ctx, `
		SELECT security_grade, security_score, security_open_critical, security_open_high,
		       security_restricted_checks, security_updates_pending, reboot_required_since, security_audited_at
		FROM servers WHERE id = $1`, srvID).Scan(
		&grade, &score, &openCrit, &openHigh, &restricted, &secUpdates, &rebootSince, &auditedAt,
	); err != nil {
		t.Fatalf("query post-0041 server columns: %v", err)
	}
	if grade.Valid || score.Valid || openCrit != 0 || openHigh != 0 || restricted != 0 || secUpdates != 0 || rebootSince.Valid || auditedAt.Valid {
		t.Fatalf("unexpected post-0041 defaults: grade=%v score=%v crit=%d high=%d rest=%d upd=%d reboot=%v audit=%v",
			grade, score, openCrit, openHigh, restricted, secUpdates, rebootSince, auditedAt)
	}

	// Re-executing 0041 SQL must be idempotent.
	if _, err := db.ExecContext(ctx, m41SQL); err != nil {
		t.Fatalf("migration 0041 is not idempotent: %v", err)
	}

	// CHECK constraints on servers.
	if _, err := db.ExecContext(ctx, `UPDATE servers SET security_grade = 'E' WHERE id = $1`, srvID); err == nil {
		t.Fatal("expected CHECK violation for invalid servers.security_grade")
	}
	if _, err := db.ExecContext(ctx, `UPDATE servers SET security_score = -1 WHERE id = $1`, srvID); err == nil {
		t.Fatal("expected CHECK violation for negative servers.security_score")
	}
	if _, err := db.ExecContext(ctx, `UPDATE servers SET security_score = 101 WHERE id = $1`, srvID); err == nil {
		t.Fatal("expected CHECK violation for servers.security_score > 100")
	}

	// CHECK constraints on server_security_snapshots.
	if _, err := db.ExecContext(ctx, `
		INSERT INTO server_security_snapshots (server_id, grade, score, raw_score, audited_at, updated_at)
		VALUES ($1, 'Z', 80, 80, NOW(), NOW())`, srvID); err == nil {
		t.Fatal("expected CHECK violation for invalid snapshot grade")
	}
	if _, err := db.ExecContext(ctx, `
		INSERT INTO server_security_snapshots (server_id, grade, score, raw_score, audited_at, updated_at)
		VALUES ($1, 'A', 105, 100, NOW(), NOW())`, srvID); err == nil {
		t.Fatal("expected CHECK violation for snapshot score > 100")
	}

	// CHECK constraints on server_security_waivers.
	if _, err := db.ExecContext(ctx, `
		INSERT INTO server_security_waivers (server_id, finding_code, reason)
		VALUES ($1, '   ', 'valid reason')`, srvID); err == nil {
		t.Fatal("expected CHECK violation for blank finding_code")
	}
	if _, err := db.ExecContext(ctx, `
		INSERT INTO server_security_waivers (server_id, finding_code, reason)
		VALUES ($1, 'firewall.inactive', 'no')`, srvID); err == nil {
		t.Fatal("expected CHECK violation for short waiver reason")
	}
}

func TestStoreSnapshotRebootSinceWaiversFleetAndCascade(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	db := database.OpenTestDB(t)
	store := NewStore(db)
	baseNow := time.Now().UTC().Truncate(time.Second)
	store.now = func() time.Time { return baseNow }

	adminID := seedTestUser(t, db, "sec-admin", "admin")
	srv1 := seedTestServer(t, db, "app-01", "10.0.10.1", "AlmaLinux 9.4")
	srv2 := seedTestServer(t, db, "web-01", "10.0.10.2", "Debian 12")
	srv3 := seedTestServer(t, db, "unaudited-01", "10.0.10.3", "Ubuntu 24.04")

	// Before audit, GetServerSecuritySnapshot returns ErrServerSecuritySnapshotNotFound.
	if _, err := store.GetServerSecuritySnapshot(ctx, srv1); !errors.Is(err, ErrServerSecuritySnapshotNotFound) {
		t.Fatalf("GetServerSecuritySnapshot unaudited err = %v, want ErrServerSecuritySnapshotNotFound", err)
	}

	// Upserting for non-existent server returns ErrServerNotFound.
	if _, err := store.UpsertServerSecuritySnapshot(ctx, ServerSecuritySnapshot{ServerID: 999999}); !errors.Is(err, ErrServerNotFound) {
		t.Fatalf("UpsertServerSecuritySnapshot missing server err = %v, want ErrServerNotFound", err)
	}

	// 1. Initial audit on srv1 with reboot_required = true at T-10d.
	t0 := baseNow.Add(-10 * 24 * time.Hour)
	snap1In, err := Evaluate(RawTelemetry{
		SSHPermitRoot:     "no",
		SSHPasswordAuth:   "no",
		SSHEmptyPasswords: "yes", // critical -> cap F / 39
		SSHMaxAuthTries:   "4",
		SSHX11Forwarding:  "no",
		ExtraUID0Count:    "0",
		ShadowEmpty:       "0",
		SudoNoPasswdAll:   "no",
		Firewall:          "active:firewalld",
		SysctlSyncookies:  "1",
		SysctlRedirects:   "0",
		SysctlDmesg:       "1",
		SysctlKptr:        "1",
		MAC:               "selinux:enforcing",
		RunningKernel:     "5.14.0-1",
		LatestKernel:      "5.14.0-2",
		RebootRequired:    "yes",
		SecurityUpdates:   "3", // high (-20)
	}, EvaluateOptions{ServerID: srv1, Now: t0})
	if err != nil {
		t.Fatalf("Evaluate srv1 t0: %v", err)
	}
	saved1, err := store.UpsertServerSecuritySnapshot(ctx, snap1In)
	if err != nil {
		t.Fatalf("UpsertServerSecuritySnapshot srv1 t0: %v", err)
	}
	if saved1.PatchExposure.RebootRequiredSince == nil || !saved1.PatchExposure.RebootRequiredSince.Equal(t0) {
		t.Fatalf("initial RebootRequiredSince = %v, want %v", saved1.PatchExposure.RebootRequiredSince, t0)
	}
	// Open findings at t0: empty_passwords (critical -40), security_updates (high -20), reboot <7d (medium -10) => 30 (F).
	if saved1.Grade != secposture.GradeF || saved1.Score != 30 || saved1.RawScore != 30 {
		t.Fatalf("initial srv1 grade=%s score=%d raw=%d, want F/30/30", saved1.Grade, saved1.Score, saved1.RawScore)
	}

	// 2. Subsequent audit on srv1 at baseNow (10 days later) still reboot_required=true:
	//    must preserve original reboot_required_since = t0 and escalate reboot finding to high!
	snap1LaterIn, err := Evaluate(RawTelemetry{
		SSHPermitRoot:     "no",
		SSHPasswordAuth:   "no",
		SSHEmptyPasswords: "yes",
		SSHMaxAuthTries:   "4",
		SSHX11Forwarding:  "no",
		ExtraUID0Count:    "0",
		ShadowEmpty:       "0",
		SudoNoPasswdAll:   "no",
		Firewall:          "active:firewalld",
		SysctlSyncookies:  "1",
		SysctlRedirects:   "0",
		SysctlDmesg:       "1",
		SysctlKptr:        "1",
		MAC:               "selinux:enforcing",
		RunningKernel:     "5.14.0-1",
		LatestKernel:      "5.14.0-2",
		RebootRequired:    "yes",
		SecurityUpdates:   "3",
	}, EvaluateOptions{ServerID: srv1, Now: baseNow})
	if err != nil {
		t.Fatalf("Evaluate srv1 baseNow: %v", err)
	}
	saved1Later, err := store.UpsertServerSecuritySnapshot(ctx, snap1LaterIn)
	if err != nil {
		t.Fatalf("UpsertServerSecuritySnapshot srv1 baseNow: %v", err)
	}
	if saved1Later.PatchExposure.RebootRequiredSince == nil || !saved1Later.PatchExposure.RebootRequiredSince.Equal(t0) {
		t.Fatalf("RebootRequiredSince was not preserved: got %v, want %v", saved1Later.PatchExposure.RebootRequiredSince, t0)
	}
	if saved1Later.PatchExposure.RebootPendingDays != 10 {
		t.Fatalf("RebootPendingDays = %d, want 10", saved1Later.PatchExposure.RebootPendingDays)
	}
	if saved1Later.PostureFacts.PatchesKernelRebootState != "pending_>=7d" {
		t.Fatalf("PatchesKernelRebootState = %q, want pending_>=7d", saved1Later.PostureFacts.PatchesKernelRebootState)
	}
	// Open findings: empty_passwords (critical -40), security_updates (high -20), reboot >=7d (high -20) => raw 20 (F), openHigh=2, openCrit=1.
	if saved1Later.OpenCritical != 1 || saved1Later.OpenHigh != 2 {
		t.Fatalf("openCrit=%d openHigh=%d, want 1/2", saved1Later.OpenCritical, saved1Later.OpenHigh)
	}

	// 3. Upsert waiver for critical finding ssh.empty_passwords_allowed:
	//    must atomically recompute snapshot AND servers summary columns!
	futureExpiry := baseNow.Add(7 * 24 * time.Hour)
	waiver, recomputed, err := store.UpsertServerSecurityWaiver(ctx, Waiver{
		ServerID:    srv1,
		FindingCode: CodeSSHEmptyPasswordsAllowed,
		Reason:      "Approved exception during PAM migration",
		CreatedBy:   &adminID,
		ExpiresAt:   &futureExpiry,
	})
	if err != nil {
		t.Fatalf("UpsertServerSecurityWaiver: %v", err)
	}
	if waiver.FindingCode != CodeSSHEmptyPasswordsAllowed || waiver.CreatedBy == nil || *waiver.CreatedBy != adminID {
		t.Fatalf("unexpected saved waiver: %+v", waiver)
	}
	// Remaining open findings: 2 high in patches category (NOT in HighCapCategories): 100 - 20 - 20 = 60 => Grade C.
	if recomputed == nil || recomputed.Score != 60 || recomputed.Grade != secposture.GradeC || recomputed.RawScore != 20 {
		t.Fatalf("recomputed after waiver = %+v, want score=60 grade=C raw=20", recomputed)
	}
	if recomputed.OpenCritical != 0 || recomputed.OpenHigh != 2 {
		t.Fatalf("recomputed counts crit=%d high=%d, want 0/2", recomputed.OpenCritical, recomputed.OpenHigh)
	}

	// Confirm servers summary columns were updated in lockstep.
	var dbGrade string
	var dbScore, dbCrit, dbHigh int
	if err := db.QueryRowContext(ctx, `
		SELECT security_grade, security_score, security_open_critical, security_open_high
		FROM servers WHERE id = $1`, srv1).Scan(&dbGrade, &dbScore, &dbCrit, &dbHigh); err != nil {
		t.Fatalf("query servers summary after waiver: %v", err)
	}
	if dbGrade != secposture.GradeC || dbScore != 60 || dbCrit != 0 || dbHigh != 2 {
		t.Fatalf("servers summary after waiver = %s/%d crit=%d high=%d, want C/60/0/2", dbGrade, dbScore, dbCrit, dbHigh)
	}

	// Confirm GetServerSecuritySnapshot returns the updated snapshot + active waiver.
	fetched, err := store.GetServerSecuritySnapshot(ctx, srv1)
	if err != nil {
		t.Fatalf("GetServerSecuritySnapshot: %v", err)
	}
	if fetched.Score != 60 || fetched.Grade != secposture.GradeC || len(fetched.Waivers) != 1 {
		t.Fatalf("fetched snapshot mismatch: score=%d grade=%s waivers=%d", fetched.Score, fetched.Grade, len(fetched.Waivers))
	}

	// 4. Delete waiver -> score/grade must atomically drop back to 20/F in both tables.
	afterDel, err := store.DeleteServerSecurityWaiver(ctx, srv1, CodeSSHEmptyPasswordsAllowed)
	if err != nil {
		t.Fatalf("DeleteServerSecurityWaiver: %v", err)
	}
	if afterDel == nil || afterDel.Score != 20 || afterDel.Grade != secposture.GradeF || afterDel.OpenCritical != 1 {
		t.Fatalf("after waiver delete = %+v, want 20/F openCrit=1", afterDel)
	}
	if err := db.QueryRowContext(ctx, `
		SELECT security_grade, security_score, security_open_critical
		FROM servers WHERE id = $1`, srv1).Scan(&dbGrade, &dbScore, &dbCrit); err != nil {
		t.Fatalf("query servers summary after waiver delete: %v", err)
	}
	if dbGrade != secposture.GradeF || dbScore != 20 || dbCrit != 1 {
		t.Fatalf("servers summary after delete = %s/%d crit=%d, want F/20/1", dbGrade, dbScore, dbCrit)
	}

	// Deleting again returns ErrWaiverNotFound; invalid waiver input returns ErrInvalidWaiver.
	if _, err := store.DeleteServerSecurityWaiver(ctx, srv1, CodeSSHEmptyPasswordsAllowed); !errors.Is(err, ErrWaiverNotFound) {
		t.Fatalf("delete missing waiver err = %v, want ErrWaiverNotFound", err)
	}
	if _, _, err := store.UpsertServerSecurityWaiver(ctx, Waiver{ServerID: srv1, FindingCode: "bad.code", Reason: "reason"}); !errors.Is(err, ErrInvalidWaiver) {
		t.Fatalf("invalid waiver err = %v, want ErrInvalidWaiver", err)
	}

	// 5. Audit srv2 cleanly (grade A / 100) and verify reboot_required_since resets to NULL on srv1 when reboot_required becomes false.
	snap2In, err := EvaluateOutput(fixtureDebian12Hardened, EvaluateOptions{ServerID: srv2, Now: baseNow})
	if err != nil {
		t.Fatalf("EvaluateOutput srv2: %v", err)
	}
	if _, err := store.UpsertServerSecuritySnapshot(ctx, snap2In); err != nil {
		t.Fatalf("UpsertServerSecuritySnapshot srv2: %v", err)
	}

	// Fleet posture queries: nil (all), scoped subset, and empty slice.
	fleetAll, err := store.ListFleetSecurityPosture(ctx, nil)
	if err != nil {
		t.Fatalf("ListFleetSecurityPosture nil: %v", err)
	}
	if fleetAll.Summary.TotalServers != 3 || fleetAll.Summary.AuditedServers != 2 {
		t.Fatalf("fleetAll counts = total:%d audited:%d, want 3/2", fleetAll.Summary.TotalServers, fleetAll.Summary.AuditedServers)
	}
	if fleetAll.Summary.AverageScore == nil || *fleetAll.Summary.AverageScore != 60.0 {
		t.Fatalf("fleetAll average = %v, want 60.0 ((20+100)/2)", fleetAll.Summary.AverageScore)
	}
	if fleetAll.Summary.GradeDistribution[secposture.GradeA] != 1 || fleetAll.Summary.GradeDistribution[secposture.GradeF] != 1 {
		t.Fatalf("unexpected grade distribution: %+v", fleetAll.Summary.GradeDistribution)
	}
	if fleetAll.Summary.ServersWithOpenCritical != 1 || fleetAll.Summary.ServersWithOpenHigh != 1 ||
		fleetAll.Summary.TotalSecurityUpdatesPending != 3 || fleetAll.Summary.ServersRebootRequired != 1 {
		t.Fatalf("unexpected fleet summary counters: %+v", fleetAll.Summary)
	}
	// Worst score first, unaudited last.
	if len(fleetAll.Servers) != 3 || fleetAll.Servers[0].ServerID != srv1 || fleetAll.Servers[1].ServerID != srv2 || fleetAll.Servers[2].ServerID != srv3 {
		t.Fatalf("unexpected server ordering: %+v", fleetAll.Servers)
	}

	fleetScoped, err := store.ListFleetSecurityPosture(ctx, []int64{srv2})
	if err != nil {
		t.Fatalf("ListFleetSecurityPosture scoped: %v", err)
	}
	if fleetScoped.Summary.TotalServers != 1 || len(fleetScoped.Servers) != 1 || fleetScoped.Servers[0].ServerID != srv2 {
		t.Fatalf("unexpected scoped fleet: %+v", fleetScoped)
	}

	fleetEmpty, err := store.ListFleetSecurityPosture(ctx, []int64{})
	if err != nil {
		t.Fatalf("ListFleetSecurityPosture empty: %v", err)
	}
	if fleetEmpty.Summary.TotalServers != 0 || len(fleetEmpty.Servers) != 0 || fleetEmpty.Summary.AverageScore != nil {
		t.Fatalf("unexpected empty scoped fleet: %+v", fleetEmpty)
	}

	// Reset reboot_required to false on srv1 -> servers.reboot_required_since must become NULL.
	snap1Clean, err := EvaluateOutput(fixtureDebian12Hardened, EvaluateOptions{ServerID: srv1, Now: baseNow.Add(time.Hour)})
	if err != nil {
		t.Fatalf("EvaluateOutput srv1 clean: %v", err)
	}
	savedClean, err := store.UpsertServerSecuritySnapshot(ctx, snap1Clean)
	if err != nil {
		t.Fatalf("UpsertServerSecuritySnapshot srv1 clean: %v", err)
	}
	if savedClean.PatchExposure.RebootRequiredSince != nil {
		t.Fatalf("expected RebootRequiredSince nil after clean audit, got %v", savedClean.PatchExposure.RebootRequiredSince)
	}
	var rebootSinceAfter sql.NullTime
	if err := db.QueryRowContext(ctx, `SELECT reboot_required_since FROM servers WHERE id = $1`, srv1).Scan(&rebootSinceAfter); err != nil {
		t.Fatalf("query reboot_required_since: %v", err)
	}
	if rebootSinceAfter.Valid {
		t.Fatalf("expected servers.reboot_required_since IS NULL, got %v", rebootSinceAfter.Time)
	}

	// 6. Add waiver on srv1, then delete srv1 -> ON DELETE CASCADE must remove snapshot and waiver.
	if _, _, err := store.UpsertServerSecurityWaiver(ctx, Waiver{
		ServerID:    srv1,
		FindingCode: CodeMACNotEnforcing,
		Reason:      "Testing ON DELETE CASCADE cleanup",
		CreatedBy:   &adminID,
	}); err != nil {
		t.Fatalf("UpsertServerSecurityWaiver before cascade: %v", err)
	}
	if _, err := db.ExecContext(ctx, `DELETE FROM servers WHERE id = $1`, srv1); err != nil {
		t.Fatalf("delete server srv1: %v", err)
	}
	var snapCount, waiverCount int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM server_security_snapshots WHERE server_id = $1`, srv1).Scan(&snapCount); err != nil {
		t.Fatalf("count snapshots after delete: %v", err)
	}
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM server_security_waivers WHERE server_id = $1`, srv1).Scan(&waiverCount); err != nil {
		t.Fatalf("count waivers after delete: %v", err)
	}
	if snapCount != 0 || waiverCount != 0 {
		t.Fatalf("ON DELETE CASCADE failed: snapshots=%d waivers=%d", snapCount, waiverCount)
	}
}
