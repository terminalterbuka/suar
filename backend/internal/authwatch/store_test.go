package authwatch

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"

	"suar/internal/database"
)

func insertTestServer(t *testing.T, db *sql.DB, name, host string) int64 {
	t.Helper()
	var id int64
	err := db.QueryRowContext(context.Background(), `
		INSERT INTO servers (name, hostname, port, username, auth_method)
		VALUES ($1, $2, 22, 'ops', 'ssh_key')
		RETURNING id`, name, host).Scan(&id)
	if err != nil {
		t.Fatalf("insert test server %s: %v", name, err)
	}
	return id
}

func TestStoreLifecycleAcknowledgeTrustedCIDRAndScope(t *testing.T) {
	ctx := context.Background()
	db := database.OpenTestDB(t)
	store := NewStore(db)

	srv1 := insertTestServer(t, db, "alpha-01", "10.0.0.1")
	srv2 := insertTestServer(t, db, "beta-02", "10.0.0.2")
	srv3 := insertTestServer(t, db, "gamma-03", "10.0.0.3")

	// 1. Unaudited server -> ErrNotFound; invalid ID -> ErrInvalidInput.
	if _, err := store.GetServerAuthSnapshot(ctx, srv1); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unaudited GetServerAuthSnapshot err = %v, want ErrNotFound", err)
	}
	if _, err := store.GetServerAuthSnapshot(ctx, 0); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("zero serverID err = %v, want ErrInvalidInput", err)
	}
	if _, err := store.AcknowledgeServerAuthWatch(ctx, srv1); !errors.Is(err, ErrNotFound) {
		t.Fatalf("ack unaudited server err = %v, want ErrNotFound", err)
	}
	if _, err := store.AcknowledgeServerAuthWatch(ctx, 0); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("ack zero serverID err = %v, want ErrInvalidInput", err)
	}
	if _, err := store.UpsertServerAuthSnapshot(ctx, ServerAuthSnapshot{ServerID: 0}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("upsert zero serverID err = %v, want ErrInvalidInput", err)
	}
	if _, err := store.UpsertServerAuthSnapshot(ctx, ServerAuthSnapshot{ServerID: 999999}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("upsert missing serverID err = %v, want ErrNotFound", err)
	}

	// CreateTrustedCIDR when zero anomalous servers exist + with real createdBy user.
	var actorID int64
	if err := db.QueryRowContext(ctx, `
		INSERT INTO users (username, password_hash, role)
		VALUES ('authwatch-admin', 'hash', 'admin')
		RETURNING id`).Scan(&actorID); err != nil {
		t.Fatalf("insert test user: %v", err)
	}
	initCIDR, initAffected, err := store.CreateTrustedCIDR(ctx, "192.0.2.0/24", "Initial Lab", &actorID)
	if err != nil {
		t.Fatalf("initial CreateTrustedCIDR: %v", err)
	}
	if len(initAffected) != 0 || initCIDR.CreatedBy == nil || *initCIDR.CreatedBy != actorID {
		t.Fatalf("unexpected initial CIDR: %+v affected=%v", initCIDR, initAffected)
	}
	if err := store.DeleteTrustedCIDR(ctx, initCIDR.ID); err != nil {
		t.Fatalf("cleanup initial CIDR: %v", err)
	}
	if _, _, err := store.CreateTrustedCIDR(ctx, "bad-cidr", "Invalid", nil); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("invalid CIDR err = %v, want ErrInvalidInput", err)
	}

	t0 := time.Now().UTC().Add(-30 * time.Minute).Truncate(time.Second)
	t1 := time.Now().UTC().Add(-15 * time.Minute).Truncate(time.Second)
	t2 := time.Now().UTC().Truncate(time.Second)

	// 2. First scan on srv1 -> auto-baseline, seeds server_known_login_ips, updates servers summary.
	snap1, err := store.UpsertServerAuthSnapshot(ctx, ServerAuthSnapshot{
		ServerID:          srv1,
		LogSource:         LogSourceJournalctl,
		FailedLogins1h:    5,
		FailedLogins24h:   12,
		AcceptedLogins24h: 2,
		TopFailedIPs:      []TopFailedIP{{IP: "198.51.100.4", Count1h: 5, Count24h: 12}},
		RecentLogins: []AcceptedLogin{
			{OSUser: "ops", SourceIP: "198.51.100.10", AuthMethod: "publickey", ObservedAt: t0.Format(time.RFC3339)},
		},
		KnownPasswdUsers: []PasswdUserFact{
			{Username: "ops", UID: 1000, Shell: "/bin/bash"},
			{Username: "root", UID: 0, Shell: "/bin/bash"},
		},
		GuardStatus: GuardStatus{Engine: GuardEngineFail2ban, Active: true, BannedCount: 3, Jails: []string{"sshd"}},
		AuditedAt:   t0,
	})
	if err != nil {
		t.Fatalf("first UpsertServerAuthSnapshot: %v", err)
	}
	if !snap1.BaselineInitialized || snap1.AnomalyDetected || len(snap1.KnownLoginIPs) != 1 {
		t.Fatalf("first scan baseline unexpected: %+v", snap1)
	}
	origFirstSeen := snap1.KnownLoginIPs[0].FirstSeenAt

	// Verify 4 summary columns on servers.
	var srvAnomaly bool
	var srvFail1h int
	var srvGuard string
	var srvAuditedAt sql.NullTime
	if err := db.QueryRowContext(ctx, `
		SELECT auth_anomaly_detected, auth_failed_logins_1h, auth_guard_engine, auth_audited_at
		FROM servers WHERE id = $1`, srv1).Scan(&srvAnomaly, &srvFail1h, &srvGuard, &srvAuditedAt); err != nil {
		t.Fatalf("query server summary: %v", err)
	}
	if srvAnomaly || srvFail1h != 5 || srvGuard != GuardEngineFail2ban || !srvAuditedAt.Valid {
		t.Fatalf("unexpected server summary: anomaly=%v fail1h=%d guard=%q audited=%v", srvAnomaly, srvFail1h, srvGuard, srvAuditedAt.Valid)
	}

	// 3. Second scan on srv1 with known IP + new IP (100.64.55.2) + new user (auditbot).
	snap2, err := store.UpsertServerAuthSnapshot(ctx, ServerAuthSnapshot{
		ServerID:          srv1,
		LogSource:         LogSourceJournalctl,
		FailedLogins1h:    20,
		FailedLogins24h:   40,
		AcceptedLogins24h: 2,
		RecentLogins: []AcceptedLogin{
			{OSUser: "ops", SourceIP: "198.51.100.10", AuthMethod: "publickey", ObservedAt: t1.Format(time.RFC3339)},
			{OSUser: "deploy", SourceIP: "198.51.100.10", AuthMethod: "publickey", ObservedAt: t1.Format(time.RFC3339)},
			{OSUser: "root", SourceIP: "100.64.55.2", AuthMethod: "publickey", ObservedAt: t1.Format(time.RFC3339)},
		},
		KnownPasswdUsers: []PasswdUserFact{
			{Username: "auditbot", UID: 1005, Shell: "/bin/sh"},
			{Username: "ops", UID: 1000, Shell: "/bin/bash"},
			{Username: "root", UID: 0, Shell: "/bin/bash"},
		},
		GuardStatus: GuardStatus{Engine: GuardEngineFail2ban, Active: true, BannedCount: 4},
		AuditedAt:   t1,
	})
	if err != nil {
		t.Fatalf("second UpsertServerAuthSnapshot: %v", err)
	}
	if !snap2.AnomalyDetected || len(snap2.Anomalies) != 2 {
		t.Fatalf("expected 2 anomalies (new IP + new user), got %+v", snap2.Anomalies)
	}
	// Known login IPs must still contain ONLY the original IP, with preserved first_seen_at and updated last_seen_at.
	if len(snap2.KnownLoginIPs) != 1 || snap2.KnownLoginIPs[0].SourceIP != "198.51.100.10" {
		t.Fatalf("anomalous IP must NOT be auto-added to server_known_login_ips: %+v", snap2.KnownLoginIPs)
	}
	if !snap2.KnownLoginIPs[0].FirstSeenAt.Equal(origFirstSeen) {
		t.Fatalf("first_seen_at changed from %v to %v", origFirstSeen, snap2.KnownLoginIPs[0].FirstSeenAt)
	}
	if !snap2.KnownLoginIPs[0].LastSeenAt.After(origFirstSeen) {
		t.Fatalf("expected last_seen_at to advance, got %v vs %v", snap2.KnownLoginIPs[0].LastSeenAt, origFirstSeen)
	}

	// Also baseline + trigger IP-only anomaly on srv2 from 100.64.88.9 (same /10 NetBird range).
	_, err = store.UpsertServerAuthSnapshot(ctx, ServerAuthSnapshot{
		ServerID:          srv2,
		LogSource:         LogSourceAuthLog,
		FailedLogins1h:    2,
		FailedLogins24h:   2,
		AcceptedLogins24h: 1,
		RecentLogins:      []AcceptedLogin{{OSUser: "ops", SourceIP: "198.51.100.20", AuthMethod: "publickey"}},
		KnownPasswdUsers:  []PasswdUserFact{{Username: "root", UID: 0, Shell: "/bin/bash"}},
		GuardStatus:       GuardStatus{Engine: GuardEngineNone, Active: false},
		AuditedAt:         t0,
	})
	if err != nil {
		t.Fatalf("baseline srv2: %v", err)
	}
	srv2Anom, err := store.UpsertServerAuthSnapshot(ctx, ServerAuthSnapshot{
		ServerID:          srv2,
		LogSource:         LogSourceAuthLog,
		FailedLogins1h:    2,
		FailedLogins24h:   2,
		AcceptedLogins24h: 1,
		RecentLogins:      []AcceptedLogin{{OSUser: "ops", SourceIP: "100.64.88.9", AuthMethod: "publickey"}},
		KnownPasswdUsers:  []PasswdUserFact{{Username: "root", UID: 0, Shell: "/bin/bash"}},
		GuardStatus:       GuardStatus{Engine: GuardEngineNone, Active: false},
		AuditedAt:         t1,
	})
	if err != nil || !srv2Anom.AnomalyDetected {
		t.Fatalf("expected IP-only anomaly on srv2: err=%v snap=%+v", err, srv2Anom)
	}

	// Unrelated CIDR while anomalous servers exist leaves them untouched.
	unrelatedCIDR, unrelatedAffected, err := store.CreateTrustedCIDR(ctx, "172.16.0.0/12", "Unrelated", nil)
	if err != nil || len(unrelatedAffected) != 0 {
		t.Fatalf("unrelated CIDR expected 0 affected, got err=%v affected=%v", err, unrelatedAffected)
	}
	if err := store.DeleteTrustedCIDR(ctx, unrelatedCIDR.ID); err != nil {
		t.Fatalf("delete unrelated CIDR: %v", err)
	}

	// 4. CreateTrustedCIDR canonicalizes 100.64.55.2/10 -> 100.64.0.0/10, rejects duplicate,
	// and immediately re-evaluates both srv1 (resolves IP anomaly, keeps new user anomaly) and srv2 (clears anomaly completely!).
	createdCIDR, affectedIDs, err := store.CreateTrustedCIDR(ctx, "100.64.55.2/10", "NetBird Mesh", nil)
	if err != nil {
		t.Fatalf("CreateTrustedCIDR: %v", err)
	}
	if createdCIDR.CIDR != "100.64.0.0/10" {
		t.Fatalf("canonical CIDR = %q, want 100.64.0.0/10", createdCIDR.CIDR)
	}
	if len(affectedIDs) != 2 || affectedIDs[0] != srv1 || affectedIDs[1] != srv2 {
		t.Fatalf("affectedIDs = %v, want [%d, %d]", affectedIDs, srv1, srv2)
	}

	// Duplicate CIDR must return ErrDuplicateCIDR.
	if _, _, err := store.CreateTrustedCIDR(ctx, "100.64.0.0/10", "Duplicate", nil); !errors.Is(err, ErrDuplicateCIDR) {
		t.Fatalf("duplicate CIDR err = %v, want ErrDuplicateCIDR", err)
	}

	// Verify srv2 anomaly cleared completely while srv1 still has auth.new_linux_user.
	gotSrv2, err := store.GetServerAuthSnapshot(ctx, srv2)
	if err != nil {
		t.Fatalf("GetServerAuthSnapshot srv2: %v", err)
	}
	if gotSrv2.AnomalyDetected || len(gotSrv2.Anomalies) != 0 || !gotSrv2.RecentLogins[0].IsTrusted {
		t.Fatalf("expected srv2 anomaly resolved by trusted CIDR: %+v", gotSrv2)
	}
	gotSrv1, err := store.GetServerAuthSnapshot(ctx, srv1)
	if err != nil {
		t.Fatalf("GetServerAuthSnapshot srv1: %v", err)
	}
	if !gotSrv1.AnomalyDetected || len(gotSrv1.Anomalies) != 1 || gotSrv1.Anomalies[0].Code != AnomalyNewLinuxUser {
		t.Fatalf("expected srv1 to keep only auth.new_linux_user: %+v", gotSrv1.Anomalies)
	}

	// 5. ListFleetAuthWatch: unrestricted, subset, and non-nil empty slice.
	allFleet, err := store.ListFleetAuthWatch(ctx, nil)
	if err != nil {
		t.Fatalf("ListFleetAuthWatch all: %v", err)
	}
	if allFleet.Summary.TotalServers != 3 || allFleet.Summary.ScannedServers != 2 ||
		allFleet.Summary.ServersWithAnomalies != 1 || allFleet.Summary.TotalFailedLogins1h != 22 ||
		allFleet.Summary.ServersWithoutGuard != 1 || allFleet.Summary.TrustedCIDRsCount != 1 {
		t.Fatalf("unexpected fleet summary: %+v", allFleet.Summary)
	}
	if allFleet.Servers[0].ServerID != srv1 {
		t.Fatalf("expected anomalous server srv1 sorted first, got %+v", allFleet.Servers)
	}

	scopedFleet, err := store.ListFleetAuthWatch(ctx, []int64{srv2, srv3})
	if err != nil {
		t.Fatalf("ListFleetAuthWatch scoped: %v", err)
	}
	if scopedFleet.Summary.TotalServers != 2 || scopedFleet.Summary.ServersWithAnomalies != 0 {
		t.Fatalf("unexpected scoped fleet summary: %+v", scopedFleet.Summary)
	}

	emptyFleet, err := store.ListFleetAuthWatch(ctx, []int64{})
	if err != nil {
		t.Fatalf("ListFleetAuthWatch empty slice: %v", err)
	}
	if emptyFleet.Summary.TotalServers != 0 || len(emptyFleet.Servers) != 0 {
		t.Fatalf("empty allowedServerIDs must return 0 servers: %+v", emptyFleet)
	}

	// 6. AcknowledgeServerAuthWatch on srv1 clears anomalies, merges new user, and adds observed IPs.
	acked, err := store.AcknowledgeServerAuthWatch(ctx, srv1)
	if err != nil {
		t.Fatalf("AcknowledgeServerAuthWatch: %v", err)
	}
	if acked.AnomalyDetected || len(acked.Anomalies) != 0 || len(acked.NewUsersDetected) != 0 {
		t.Fatalf("acked snapshot should be clean: %+v", acked)
	}
	if len(acked.KnownPasswdUsers) != 3 || len(acked.KnownLoginIPs) != 2 {
		t.Fatalf("expected 3 baseline users and 2 known IPs after ack, got users=%d ips=%d", len(acked.KnownPasswdUsers), len(acked.KnownLoginIPs))
	}

	// Subsequent scan on srv1 with auditbot & 100.64.55.2 must remain clean.
	snap3, err := store.UpsertServerAuthSnapshot(ctx, ServerAuthSnapshot{
		ServerID:          srv1,
		LogSource:         LogSourceJournalctl,
		FailedLogins1h:    0,
		FailedLogins24h:   1,
		AcceptedLogins24h: 1,
		RecentLogins:      []AcceptedLogin{{OSUser: "root", SourceIP: "100.64.55.2", AuthMethod: "publickey"}},
		KnownPasswdUsers: []PasswdUserFact{
			{Username: "auditbot", UID: 1005, Shell: "/bin/sh"},
			{Username: "ops", UID: 1000, Shell: "/bin/bash"},
			{Username: "root", UID: 0, Shell: "/bin/bash"},
		},
		GuardStatus: GuardStatus{Engine: GuardEngineFail2ban, Active: true},
		AuditedAt:   t2,
	})
	if err != nil || snap3.AnomalyDetected {
		t.Fatalf("expected clean scan after acknowledge: err=%v anomalies=%+v", err, snap3.Anomalies)
	}

	// 7. DeleteTrustedCIDR & ListTrustedCIDRs.
	cidrs, err := store.ListTrustedCIDRs(ctx)
	if err != nil || len(cidrs) != 1 {
		t.Fatalf("ListTrustedCIDRs = (%d, %v), want 1", len(cidrs), err)
	}
	if err := store.DeleteTrustedCIDR(ctx, createdCIDR.ID); err != nil {
		t.Fatalf("DeleteTrustedCIDR: %v", err)
	}
	if err := store.DeleteTrustedCIDR(ctx, createdCIDR.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("delete missing CIDR err = %v, want ErrNotFound", err)
	}
	if err := store.DeleteTrustedCIDR(ctx, 0); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("delete zero CIDR err = %v, want ErrInvalidInput", err)
	}

	// Zero AuditedAt + nil slices normalize cleanly on srv3.
	snapNil, err := store.UpsertServerAuthSnapshot(ctx, ServerAuthSnapshot{ServerID: srv3})
	if err != nil || snapNil.AuditedAt.IsZero() || snapNil.TopFailedIPs == nil || snapNil.GuardStatus.Engine != GuardEngineNone {
		t.Fatalf("nil-slice upsert failed: err=%v snap=%+v", err, snapNil)
	}

	// 8. CHECK constraints on migration 0043 & ON DELETE CASCADE on server deletion.
	if _, err := db.ExecContext(ctx, `UPDATE servers SET auth_failed_logins_1h = -1 WHERE id = $1`, srv1); err == nil {
		t.Fatal("expected CHECK violation for negative auth_failed_logins_1h")
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO auth_trusted_cidrs (cidr, label) VALUES ('10.0.0.0/8', '   ')`); err == nil {
		t.Fatal("expected CHECK violation for whitespace-only label")
	}
	if _, err := db.ExecContext(ctx, `DELETE FROM servers WHERE id = $1`, srv1); err != nil {
		t.Fatalf("delete server srv1: %v", err)
	}
	var remainingSnaps, remainingIPs int
	_ = db.QueryRowContext(ctx, `SELECT COUNT(*) FROM server_auth_snapshots WHERE server_id = $1`, srv1).Scan(&remainingSnaps)
	_ = db.QueryRowContext(ctx, `SELECT COUNT(*) FROM server_known_login_ips WHERE server_id = $1`, srv1).Scan(&remainingIPs)
	if remainingSnaps != 0 || remainingIPs != 0 {
		t.Fatalf("ON DELETE CASCADE failed: snapshots=%d ips=%d", remainingSnaps, remainingIPs)
	}
}
