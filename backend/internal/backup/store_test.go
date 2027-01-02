package backup

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"suar/internal/alerts"
	"suar/internal/audit"
	"suar/internal/database"
	"suar/internal/server"
	"suar/internal/vault"
)

func newTestVault(t *testing.T) *vault.Vault {
	t.Helper()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatalf("generate vault key: %v", err)
	}
	return vault.New(key)
}

func seedFullSourceDB(t *testing.T, ctx context.Context, db *sql.DB, v *vault.Vault) {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)

	var grpID, tagID, sshKeyID, bastionID, midID, appID, chTGID, chWHID, rule1ID, rule2ID, rbID int64

	if err := db.QueryRowContext(ctx,
		`INSERT INTO server_groups (name, name_key, description, created_at, updated_at) VALUES ($1, $2, $3, $4, $4) RETURNING id`,
		"Production", "production", "Core prod nodes", now).Scan(&grpID); err != nil {
		t.Fatalf("seed group: %v", err)
	}
	if err := db.QueryRowContext(ctx,
		`INSERT INTO server_tags (name, name_key, created_at) VALUES ($1, $2, $3) RETURNING id`,
		"web", "web", now).Scan(&tagID); err != nil {
		t.Fatalf("seed tag: %v", err)
	}

	// SSH Key Vault
	if err := db.QueryRowContext(ctx,
		`INSERT INTO ssh_keys (name, description, key_type, fingerprint_sha256, public_key, encrypted_private_key, has_passphrase, created_at, updated_at) VALUES ($1, $2, $3, $4, $5, $6, TRUE, $7, $7) RETURNING id`,
		"deploy-ed25519", "Primary deploy key", "ssh-ed25519", "SHA256:testfp123", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAISeedKey", []byte{}, now).Scan(&sshKeyID); err != nil {
		t.Fatalf("seed ssh key: %v", err)
	}
	encPriv, err := v.Encrypt([]byte("-----BEGIN OPENSSH PRIVATE KEY-----\nvault-key-material\n-----END OPENSSH PRIVATE KEY-----"), sshKeyPrivateAAD(sshKeyID))
	if err != nil {
		t.Fatalf("encrypt ssh key: %v", err)
	}
	encPass, err := v.Encrypt([]byte("vault-key-passphrase!"), sshKeyPassphraseAAD(sshKeyID))
	if err != nil {
		t.Fatalf("encrypt ssh key pass: %v", err)
	}
	if _, err := db.ExecContext(ctx, `UPDATE ssh_keys SET encrypted_private_key = $1, encrypted_passphrase = $2 WHERE id = $3`, []byte(encPriv), []byte(encPass), sshKeyID); err != nil {
		t.Fatalf("update ssh key: %v", err)
	}

	// Server 1: bastion (ssh_key inline)
	if err := db.QueryRowContext(ctx,
		`INSERT INTO servers (name, hostname, port, username, auth_method, host_key, power_mode, hidden_from_fleet, watchlist_mode, created_at, updated_at) VALUES ($1, $2, 22, 'ops', 'ssh_key', 'ssh-ed25519 AAAABastion', 'auto', FALSE, 'inherit', $3, $3) RETURNING id`,
		"bastion-01", "bastion.example.com", now).Scan(&bastionID); err != nil {
		t.Fatalf("seed bastion: %v", err)
	}
	bastionCred, _ := json.Marshal(server.CredentialPayload{
		Version:       server.PayloadVersion,
		Type:          server.AuthMethodSSHKey,
		PrivateKeyPEM: "-----BEGIN OPENSSH PRIVATE KEY-----\nbastion-inline-key\n-----END OPENSSH PRIVATE KEY-----",
		Passphrase:    "inline-pass",
	})
	bastionCT, err := v.Encrypt(bastionCred, serverCredentialAAD(bastionID))
	if err != nil {
		t.Fatalf("encrypt bastion cred: %v", err)
	}
	if _, err := db.ExecContext(ctx, `UPDATE servers SET credential_ciphertext = $1 WHERE id = $2`, bastionCT, bastionID); err != nil {
		t.Fatalf("update bastion cred: %v", err)
	}

	// Server 2: mid-hop (password)
	if err := db.QueryRowContext(ctx,
		`INSERT INTO servers (name, hostname, port, username, auth_method, power_mode, idle_watts, max_watts, hidden_from_fleet, watchlist_mode, created_at, updated_at) VALUES ($1, $2, 2222, 'deploy', 'password', 'manual_estimate', 12.5, 45.0, FALSE, 'inherit', $3, $3) RETURNING id`,
		"mid-01", "10.0.1.10", now).Scan(&midID); err != nil {
		t.Fatalf("seed mid: %v", err)
	}
	midCred, _ := json.Marshal(server.CredentialPayload{
		Version:  server.PayloadVersion,
		Type:     server.AuthMethodPassword,
		Password: "mid-secret-password!",
	})
	midCT, err := v.Encrypt(midCred, serverCredentialAAD(midID))
	if err != nil {
		t.Fatalf("encrypt mid cred: %v", err)
	}
	if _, err := db.ExecContext(ctx, `UPDATE servers SET credential_ciphertext = $1 WHERE id = $2`, midCT, midID); err != nil {
		t.Fatalf("update mid cred: %v", err)
	}

	// Server 3: app-01 (vault_key, hidden_from_fleet=true, watchlist_mode=override, 2-hop jump chain)
	if err := db.QueryRowContext(ctx,
		`INSERT INTO servers (name, hostname, port, username, auth_method, ssh_key_id, power_mode, hidden_from_fleet, watchlist_mode, created_at, updated_at) VALUES ($1, $2, 22, 'app', 'vault_key', $3, 'auto', TRUE, 'override', $4, $4) RETURNING id`,
		"app-01", "10.0.2.20", sshKeyID, now).Scan(&appID); err != nil {
		t.Fatalf("seed app: %v", err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO server_group_members (server_id, group_id) VALUES ($1, $2), ($3, $2)`, midID, grpID, appID); err != nil {
		t.Fatalf("seed group members: %v", err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO server_tag_members (server_id, tag_id) VALUES ($1, $2)`, appID, tagID); err != nil {
		t.Fatalf("seed tag members: %v", err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO server_jump_hosts (server_id, jump_host_id, position) VALUES ($1, $2, 1), ($1, $3, 2)`, appID, bastionID, midID); err != nil {
		t.Fatalf("seed jump hosts: %v", err)
	}

	// Watchlists (group & server)
	if _, err := db.ExecContext(ctx,
		`INSERT INTO service_watchlist_items (scope_type, target_id, runtime, unit_name, display_name, enabled, created_at, updated_at) VALUES ('group', $1, 'systemd', 'nginx.service', 'Nginx', TRUE, $3, $3), ('server', $2, 'docker', 'api-web', 'API Web', TRUE, $3, $3)`,
		grpID, appID, now); err != nil {
		t.Fatalf("seed watchlists: %v", err)
	}

	// Alert channels (telegram & webhook)
	tgRaw, _ := json.Marshal(alerts.ChannelSecretConfig{BotToken: "111222:TG-SECRET-TOKEN", ChatID: "-100123456"})
	tgCT, err := v.Encrypt(tgRaw, alertChannelAAD(alerts.KindTelegram))
	if err != nil {
		t.Fatalf("encrypt tg: %v", err)
	}
	if err := db.QueryRowContext(ctx,
		`INSERT INTO alert_channels (name, kind, enabled, encrypted_config, target_hint, created_at, updated_at) VALUES ($1, 'telegram', TRUE, $2, '-100123456', $3, $3) RETURNING id`,
		"Ops Telegram", []byte(tgCT), now).Scan(&chTGID); err != nil {
		t.Fatalf("seed tg channel: %v", err)
	}

	whRaw, _ := json.Marshal(alerts.ChannelSecretConfig{
		URL:               "https://hooks.example.com/alerts",
		Secret:            "whsec_supersecret",
		CustomHeaderName:  "X-Auth-Key",
		CustomHeaderValue: "hdr-secret-value",
	})
	whCT, err := v.Encrypt(whRaw, alertChannelAAD(alerts.KindWebhook))
	if err != nil {
		t.Fatalf("encrypt wh: %v", err)
	}
	if err := db.QueryRowContext(ctx,
		`INSERT INTO alert_channels (name, kind, enabled, encrypted_config, target_hint, created_at, updated_at) VALUES ($1, 'webhook', TRUE, $2, 'hooks.example.com', $3, $3) RETURNING id`,
		"Pager Webhook", []byte(whCT), now).Scan(&chWHID); err != nil {
		t.Fatalf("seed wh channel: %v", err)
	}

	// Alert rules
	if err := db.QueryRowContext(ctx,
		`INSERT INTO alert_rules (name, enabled, severity, condition, threshold, consecutive_samples, cooldown_minutes, notify_on_resolve, scope_type, scope_id, created_at, updated_at) VALUES ($1, TRUE, 'critical', 'service_down', NULL, 1, 15, TRUE, 'group', $2, $3, $3) RETURNING id`,
		"Service Down Prod", grpID, now).Scan(&rule1ID); err != nil {
		t.Fatalf("seed rule1: %v", err)
	}
	if err := db.QueryRowContext(ctx,
		`INSERT INTO alert_rules (name, enabled, severity, condition, threshold, consecutive_samples, cooldown_minutes, notify_on_resolve, scope_type, scope_id, created_at, updated_at) VALUES ($1, TRUE, 'warning', 'cpu_high', 85, 3, 10, TRUE, 'all', NULL, $2, $2) RETURNING id`,
		"High CPU All", now).Scan(&rule2ID); err != nil {
		t.Fatalf("seed rule2: %v", err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO alert_rule_channels (rule_id, channel_id) VALUES ($1, $2), ($1, $3), ($4, $2)`, rule1ID, chTGID, chWHID, rule2ID); err != nil {
		t.Fatalf("seed rule channels: %v", err)
	}

	// Runbook + recurring & once schedules
	if err := db.QueryRowContext(ctx,
		`INSERT INTO runbooks (name, description, script, interpreter, timeout_seconds, max_concurrency, default_scope_type, default_scope_id, parameters, created_at, updated_at) VALUES ($1, 'Cleanup logs', 'echo clean', 'sh', 60, 5, 'group', $2, '[{"name":"days","label":"Days","defaultValue":"7","required":false,"secret":false}]'::jsonb, $3, $3) RETURNING id`,
		"Log Cleanup", grpID, now).Scan(&rbID); err != nil {
		t.Fatalf("seed runbook: %v", err)
	}
	if _, err := db.ExecContext(ctx,
		`INSERT INTO runbook_schedules (name, runbook_id, enabled, schedule_type, cron_expr, timezone, scope_mode, scope_type, server_ids, parameter_values, overlap_policy, misfire_policy, timeout_seconds, created_at, updated_at) VALUES ($1, $2, TRUE, 'recurring', '0 3 * * *', 'UTC', 'override', 'custom', $3, '{"days":"14"}'::jsonb, 'skip', 'skip', 120, $4, $4)`,
		"Nightly Cleanup", rbID, []int64{appID}, now); err != nil {
		t.Fatalf("seed recurring schedule: %v", err)
	}
	runAt := now.Add(24 * time.Hour)
	if _, err := db.ExecContext(ctx,
		`INSERT INTO runbook_schedules (name, runbook_id, enabled, schedule_type, run_at, timezone, scope_mode, scope_type, scope_id, overlap_policy, misfire_policy, timeout_seconds, created_at, updated_at) VALUES ($1, $2, TRUE, 'once', $3, 'UTC', 'inherit', 'server', $4, 'allow', 'run_once', 60, $5, $5)`,
		"One-Time Check", rbID, runAt, appID, now); err != nil {
		t.Fatalf("seed once schedule: %v", err)
	}
}

func TestBackupCrossHostReencryptionAndConflictModes(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	dbA := database.OpenTestDB(t)
	dbB := database.OpenTestDB(t)

	vaultA := newTestVault(t)
	vaultB := newTestVault(t)

	auditA := audit.NewStore(dbA)
	auditB := audit.NewStore(dbB)

	storeA := NewStore(dbA, vaultA, auditA, "2.5.0")
	storeB := NewStore(dbB, vaultB, auditB, "2.5.0")

	seedFullSourceDB(t, ctx, dbA, vaultA)

	passphrase := "cross-host-passphrase-12345"
	fullSel := ExportSelection{Servers: true, Watchlists: true, Alerts: true, Runbooks: true}
	actor := Actor{CorrelationID: "corr-v250-test", Source: audit.SourceWeb}

	// 1. Export from DB A with vaultA
	raw, err := storeA.Export(ctx, ExportRequest{Selection: fullSel, Passphrase: passphrase}, actor)
	if err != nil {
		t.Fatalf("Export failed: %v", err)
	}

	// Verify audit event recorded without secret leakage
	var exportMeta string
	if err := dbA.QueryRowContext(ctx, `SELECT metadata::text FROM audit_events WHERE action = $1`, ActionBackupExported).Scan(&exportMeta); err != nil {
		t.Fatalf("query export audit: %v", err)
	}
	for _, secret := range []string{passphrase, "mid-secret-password!", "TG-SECRET-TOKEN", "whsec_supersecret", "vault-key-material"} {
		if strings.Contains(exportMeta, secret) {
			t.Fatalf("secret leaked into export audit metadata: %s", secret)
		}
	}

	// 2. Preview on empty DB B (must be read-only)
	preview, err := storeB.Preview(ctx, raw, passphrase, ConflictModeSkip)
	if err != nil {
		t.Fatalf("Preview failed: %v", err)
	}
	if preview.Create.Servers != 3 || preview.Create.SSHKeys != 1 || preview.Create.ServerGroups != 1 ||
		preview.Create.ServerTags != 1 || preview.Create.WatchlistItems != 2 ||
		preview.Create.AlertChannels != 2 || preview.Create.AlertRules != 2 ||
		preview.Create.Runbooks != 1 || preview.Create.RunbookSchedules != 2 {
		t.Fatalf("unexpected preview create counts: %+v", preview.Create)
	}
	var srvCount int
	if err := dbB.QueryRowContext(ctx, `SELECT COUNT(*) FROM servers`).Scan(&srvCount); err != nil {
		t.Fatalf("count servers after preview: %v", err)
	}
	if srvCount != 0 {
		t.Fatalf("Preview mutated DB B: found %d servers", srvCount)
	}

	// 3. Restore into DB B with vaultB (different key!)
	res, err := storeB.Restore(ctx, raw, passphrase, ConflictModeSkip, actor)
	if err != nil {
		t.Fatalf("Restore failed: %v", err)
	}
	if res.Created.Servers != 3 || res.Created.SSHKeys != 1 || res.Created.AlertChannels != 2 {
		t.Fatalf("unexpected restore created counts: %+v", res.Created)
	}

	// Verify SSH key vault re-encrypted under vaultB
	var bKeyID int64
	var bEncPriv, bEncPass []byte
	if err := dbB.QueryRowContext(ctx, `SELECT id, encrypted_private_key, encrypted_passphrase FROM ssh_keys WHERE name = 'deploy-ed25519'`).Scan(&bKeyID, &bEncPriv, &bEncPass); err != nil {
		t.Fatalf("load restored ssh key: %v", err)
	}
	decPriv, err := vaultB.Decrypt(string(bEncPriv), sshKeyPrivateAAD(bKeyID))
	if err != nil || !strings.Contains(string(decPriv), "vault-key-material") {
		t.Fatalf("ssh key private key did not re-encrypt cleanly: err=%v", err)
	}
	decPass, err := vaultB.Decrypt(string(bEncPass), sshKeyPassphraseAAD(bKeyID))
	if err != nil || string(decPass) != "vault-key-passphrase!" {
		t.Fatalf("ssh key passphrase did not re-encrypt cleanly: err=%v", err)
	}

	// Verify server credentials re-encrypted under vaultB (password & inline ssh_key)
	var bMidID int64
	var bMidCT string
	if err := dbB.QueryRowContext(ctx, `SELECT id, credential_ciphertext FROM servers WHERE name = 'mid-01'`).Scan(&bMidID, &bMidCT); err != nil {
		t.Fatalf("load restored mid-01: %v", err)
	}
	midPlain, err := vaultB.Decrypt(bMidCT, serverCredentialAAD(bMidID))
	if err != nil {
		t.Fatalf("decrypt mid-01 with vaultB: %v", err)
	}
	var midPayload server.CredentialPayload
	if err := json.Unmarshal(midPlain, &midPayload); err != nil || midPayload.Password != "mid-secret-password!" {
		t.Fatalf("unexpected mid-01 password payload: %+v err=%v", midPayload, err)
	}

	// Verify vault_key server flags + 2-hop jump host chain
	var bAppID int64
	var hidden bool
	var wlMode string
	var linkedKeyID int64
	if err := dbB.QueryRowContext(ctx, `SELECT id, hidden_from_fleet, watchlist_mode, ssh_key_id FROM servers WHERE name = 'app-01'`).Scan(&bAppID, &hidden, &wlMode, &linkedKeyID); err != nil {
		t.Fatalf("load restored app-01: %v", err)
	}
	if !hidden || wlMode != "override" || linkedKeyID != bKeyID {
		t.Fatalf("app-01 metadata mismatch: hidden=%v wlMode=%s keyID=%d (want %d)", hidden, wlMode, linkedKeyID, bKeyID)
	}
	var hopCount int
	if err := dbB.QueryRowContext(ctx, `SELECT COUNT(*) FROM server_jump_hosts WHERE server_id = $1`, bAppID).Scan(&hopCount); err != nil || hopCount != 2 {
		t.Fatalf("expected 2 jump hops for app-01, got %d (err=%v)", hopCount, err)
	}

	// Verify alert channels re-encrypted under vaultB
	var bTGCT []byte
	if err := dbB.QueryRowContext(ctx, `SELECT encrypted_config FROM alert_channels WHERE name = 'Ops Telegram'`).Scan(&bTGCT); err != nil {
		t.Fatalf("load restored telegram channel: %v", err)
	}
	tgPlain, err := vaultB.Decrypt(string(bTGCT), alertChannelAAD(alerts.KindTelegram))
	if err != nil || !strings.Contains(string(tgPlain), "111222:TG-SECRET-TOKEN") {
		t.Fatalf("telegram channel did not re-encrypt cleanly: err=%v", err)
	}

	// Verify audit event on DB B
	var restoreMeta string
	if err := dbB.QueryRowContext(ctx, `SELECT metadata::text FROM audit_events WHERE action = $1`, ActionBackupRestored).Scan(&restoreMeta); err != nil {
		t.Fatalf("query restore audit: %v", err)
	}
	if strings.Contains(restoreMeta, passphrase) || strings.Contains(restoreMeta, "TG-SECRET-TOKEN") {
		t.Fatalf("secret leaked into restore audit metadata")
	}

	// 4. Restore again with ConflictModeSkip -> all skipped
	skipRes, err := storeB.Restore(ctx, raw, passphrase, ConflictModeSkip, actor)
	if err != nil {
		t.Fatalf("skip restore failed: %v", err)
	}
	if skipRes.Skipped.Servers != 3 || skipRes.Skipped.SSHKeys != 1 || skipRes.Skipped.AlertChannels != 2 || skipRes.Skipped.RunbookSchedules != 2 {
		t.Fatalf("unexpected skip counts: %+v", skipRes.Skipped)
	}

	// 5. Restore again with ConflictModeOverwrite -> all updated
	owPreview, err := storeB.Preview(ctx, raw, passphrase, ConflictModeOverwrite)
	if err != nil {
		t.Fatalf("overwrite preview failed: %v", err)
	}
	if owPreview.Update.Servers != 3 || owPreview.Update.AlertChannels != 2 {
		t.Fatalf("unexpected overwrite preview counts: %+v", owPreview.Update)
	}
	owRes, err := storeB.Restore(ctx, raw, passphrase, ConflictModeOverwrite, actor)
	if err != nil {
		t.Fatalf("overwrite restore failed: %v", err)
	}
	if owRes.Updated.Servers != 3 || owRes.Updated.SSHKeys != 1 || owRes.Updated.AlertChannels != 2 || owRes.Updated.RunbookSchedules != 2 {
		t.Fatalf("unexpected overwrite counts: %+v", owRes.Updated)
	}

	// 6. Test Split Conflict: swap hostname/port clash across 2 different servers
	dbC := database.OpenTestDB(t)
	storeC := NewStore(dbC, vaultB, audit.NewStore(dbC), "2.5.0")
	now := time.Now().UTC()
	if _, err := dbC.ExecContext(ctx,
		`INSERT INTO servers (name, hostname, port, username, auth_method, power_mode, watchlist_mode, created_at, updated_at) VALUES ('bastion-01', 'other-a.example.com', 22, 'ops', 'password', 'auto', 'inherit', $1, $1), ('other-b', 'bastion.example.com', 22, 'ops', 'password', 'auto', 'inherit', $1, $1)`,
		now); err != nil {
		t.Fatalf("seed split conflict dbC: %v", err)
	}
	splitPrev, err := storeC.Preview(ctx, raw, passphrase, ConflictModeOverwrite)
	if err != nil {
		t.Fatalf("split preview failed: %v", err)
	}
	if len(splitPrev.Warnings) == 0 {
		t.Fatalf("expected split conflict warning in Preview")
	}
	if _, err := storeC.Restore(ctx, raw, passphrase, ConflictModeOverwrite, actor); !errors.Is(err, ErrSplitConflict) {
		t.Fatalf("expected ErrSplitConflict on Restore, got %v", err)
	}
	var cGroups int
	if err := dbC.QueryRowContext(ctx, `SELECT COUNT(*) FROM server_groups`).Scan(&cGroups); err != nil {
		t.Fatalf("check rollback: %v", err)
	}
	if cGroups != 0 {
		t.Fatalf("expected atomic rollback after ErrSplitConflict, found %d groups", cGroups)
	}
}

func TestBackupSelectiveExportAndVaultUnavailable(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	dbA := database.OpenTestDB(t)
	vaultA := newTestVault(t)
	seedFullSourceDB(t, ctx, dbA, vaultA)

	passphrase := "selective-export-pass-123"
	actor := Actor{CorrelationID: "corr-sel", Source: audit.SourceWeb}

	// Vault unavailable fails closed on Export
	noVaultStore := NewStore(dbA, vault.New(nil), audit.NewStore(dbA), "2.5.0")
	if _, err := noVaultStore.Export(ctx, ExportRequest{Selection: ExportSelection{Servers: true}, Passphrase: passphrase}, actor); !errors.Is(err, ErrVaultUnavailable) {
		t.Fatalf("expected ErrVaultUnavailable on Export without vault, got %v", err)
	}

	// Selective Alerts-only export and restore into empty DB (triggers missing target warning)
	storeA := NewStore(dbA, vaultA, audit.NewStore(dbA), "2.5.0")
	alertsRaw, err := storeA.Export(ctx, ExportRequest{Selection: ExportSelection{Alerts: true}, Passphrase: passphrase}, actor)
	if err != nil {
		t.Fatalf("Alerts-only export failed: %v", err)
	}

	dbB := database.OpenTestDB(t)
	storeB := NewStore(dbB, newTestVault(t), audit.NewStore(dbB), "2.5.0")
	prev, err := storeB.Preview(ctx, alertsRaw, passphrase, ConflictModeSkip)
	if err != nil {
		t.Fatalf("Alerts-only preview failed: %v", err)
	}
	if len(prev.Warnings) == 0 {
		t.Fatalf("expected warning for missing scoped group on Alerts-only restore")
	}
	res, err := storeB.Restore(ctx, alertsRaw, passphrase, ConflictModeSkip, actor)
	if err != nil {
		t.Fatalf("Alerts-only restore failed: %v", err)
	}
	if res.Created.AlertChannels != 2 || res.Created.AlertRules != 2 || res.Created.Servers != 0 {
		t.Fatalf("unexpected Alerts-only restore counts: %+v", res.Created)
	}
	if len(res.Warnings) == 0 {
		t.Fatalf("expected warning in RestoreResult for missing target scope")
	}

	// Vault unavailable fails closed on Restore when encrypted channels present
	noVaultB := NewStore(dbB, vault.New(nil), audit.NewStore(dbB), "2.5.0")
	if _, err := noVaultB.Restore(ctx, alertsRaw, passphrase, ConflictModeOverwrite, actor); !errors.Is(err, ErrVaultUnavailable) {
		t.Fatalf("expected ErrVaultUnavailable on Restore without vault, got %v", err)
	}

	// HIGH-13: Nil audit fails closed on Restore BEFORE mutating database.
	dbNoAudit := database.OpenTestDB(t)
	noAuditStore := NewStore(dbNoAudit, newTestVault(t), nil, "3.6.1")
	if _, err := noAuditStore.Restore(ctx, alertsRaw, passphrase, ConflictModeSkip, actor); !errors.Is(err, ErrAuditUnavailable) {
		t.Fatalf("Restore with nil audit err = %v, want ErrAuditUnavailable", err)
	}
	var chCnt int
	if err := dbNoAudit.QueryRowContext(ctx, `SELECT COUNT(*) FROM alert_channels`).Scan(&chCnt); err != nil || chCnt != 0 {
		t.Fatalf("nil-audit Restore mutated DB: channels=%d err=%v", chCnt, err)
	}

	// HIGH-13: Export & Restore round-trip with newer v3.2-v3.5 security/auth alert conditions.
	dbSec := database.OpenTestDB(t)
	vSec := newTestVault(t)
	seedFullSourceDB(t, ctx, dbSec, vSec)
	now := time.Now().UTC()
	var chID int64
	if err := dbSec.QueryRowContext(ctx, `SELECT id FROM alert_channels LIMIT 1`).Scan(&chID); err != nil {
		t.Fatal(err)
	}
	for _, rc := range []struct {
		name string
		cond string
		th   *float64
	}{
		{"sec-drift", alerts.ConditionServerSecurityDrift, nil},
		{"auth-anom", alerts.ConditionServerAuthAnomaly, nil},
		{"auth-spike", alerts.ConditionServerAuthFailedSpike, floatPtr(50)},
		{"tls-weak", alerts.ConditionProbeTLSWeak, nil},
	} {
		var rid int64
		if err := dbSec.QueryRowContext(ctx, `
			INSERT INTO alert_rules (name, enabled, severity, condition, threshold, consecutive_samples, cooldown_minutes, notify_on_resolve, scope_type, created_at, updated_at)
			VALUES ($1, TRUE, 'critical', $2, $3, 1, 15, FALSE, 'all', $4, $4) RETURNING id`,
			rc.name, rc.cond, rc.th, now).Scan(&rid); err != nil {
			t.Fatalf("insert rule %s: %v", rc.name, err)
		}
		if _, err := dbSec.ExecContext(ctx, `INSERT INTO alert_rule_channels (rule_id, channel_id) VALUES ($1, $2)`, rid, chID); err != nil {
			t.Fatal(err)
		}
	}
	secStoreA := NewStore(dbSec, vSec, audit.NewStore(dbSec), "3.6.1")
	secBundle, err := secStoreA.Export(ctx, ExportRequest{Selection: ExportSelection{Alerts: true}, Passphrase: passphrase}, actor)
	if err != nil {
		t.Fatalf("Export with v3.5 alert conditions failed: %v", err)
	}
	dbSecDest := database.OpenTestDB(t)
	secStoreB := NewStore(dbSecDest, newTestVault(t), audit.NewStore(dbSecDest), "3.6.1")
	secRes, err := secStoreB.Restore(ctx, secBundle, passphrase, ConflictModeSkip, actor)
	if err != nil {
		t.Fatalf("Restore with v3.5 alert conditions failed: %v", err)
	}
	if secRes.Created.AlertRules < 6 {
		t.Fatalf("expected >=6 restored rules including security conditions, got %+v", secRes.Created)
	}
}

func floatPtr(v float64) *float64 { return &v }
