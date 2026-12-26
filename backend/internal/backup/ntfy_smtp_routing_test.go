package backup

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"testing"
	"time"

	"suar/internal/alerts"
	"suar/internal/audit"
	"suar/internal/database"
	"suar/internal/vault"
)

func TestBackupCrossHostReEncryptionForNtfySMTPAndRoutingRules(t *testing.T) {
	ctx := context.Background()
	dbSrc := database.OpenTestDB(t)
	now := time.Date(2026, 12, 26, 14, 0, 0, 0, time.UTC)

	keyA := make([]byte, 32)
	keyB := make([]byte, 32)
	_, _ = rand.Read(keyA)
	_, _ = rand.Read(keyB)
	vaultA := vault.New(keyA)
	vaultB := vault.New(keyB)

	auditSrc := audit.NewStore(dbSrc)
	alertsSrc := alerts.NewService(alerts.ServiceOptions{
		DB:                dbSrc,
		Vault:             vaultA,
		Audit:             auditSrc,
		AllowInsecureHTTP: true,
		Clock:             func() time.Time { return now },
	})

	var uid, grpID int64
	if err := dbSrc.QueryRowContext(ctx, `
		INSERT INTO users (username, password_hash, role, created_at, updated_at)
		VALUES ('bak-admin', 'h', 'admin', $1, $1) RETURNING id`, now).Scan(&uid); err != nil {
		t.Fatalf("seed user: %v", err)
	}
	if err := dbSrc.QueryRowContext(ctx, `
		INSERT INTO server_groups (name, name_key, created_at, updated_at)
		VALUES ('prod', 'prod', $1, $1) RETURNING id`, now).Scan(&grpID); err != nil {
		t.Fatalf("seed group: %v", err)
	}

	ntfyCh, err := alertsSrc.CreateChannel(ctx, uid, alerts.CreateChannelInput{
		Name: "Backup ntfy",
		Kind: alerts.KindNtfy,
		Ntfy: &alerts.NtfyChannelInput{
			ServerURL: "https://ntfy.sh",
			Topic:     "suar-bak-topic",
			AuthMode:  alerts.NtfyAuthBearer,
			Secret:    "ntfy-host-a-secret",
		},
	})
	if err != nil {
		t.Fatalf("create ntfy: %v", err)
	}
	smtpCh, err := alertsSrc.CreateChannel(ctx, uid, alerts.CreateChannelInput{
		Name: "Backup SMTP",
		Kind: alerts.KindSMTP,
		SMTP: &alerts.SMTPChannelInput{
			Host:        "smtp.example.com",
			Port:        587,
			TLSMode:     alerts.SMTPTLSStartTLS,
			Username:    "alerts@example.com",
			Password:    "smtp-host-a-password",
			FromAddress: "alerts@example.com",
			ToAddresses: []string{"ops@example.com"},
		},
	})
	if err != nil {
		t.Fatalf("create smtp: %v", err)
	}
	if _, err := alertsSrc.CreateRoutingRule(ctx, uid, alerts.UpsertRoutingRuleInput{
		Name:        "Route Prod Critical",
		Enabled:     true,
		Priority:    5,
		ChannelID:   ntfyCh.ID,
		Severities:  []string{alerts.SeverityCritical},
		GroupID:     &grpID,
		StopOnMatch: true,
	}); err != nil {
		t.Fatalf("create routing rule 1: %v", err)
	}
	if _, err := alertsSrc.CreateRoutingRule(ctx, uid, alerts.UpsertRoutingRuleInput{
		Name:       "Route All Warnings",
		Enabled:    true,
		Priority:   50,
		ChannelID:  smtpCh.ID,
		Severities: []string{alerts.SeverityWarning},
	}); err != nil {
		t.Fatalf("create routing rule 2: %v", err)
	}

	// Export from Host A
	bakSrc := NewStore(dbSrc, vaultA, auditSrc, "3.0.0")
	passphrase := "cross-host-backup-passphrase-123!"
	bundle, err := bakSrc.Export(ctx, ExportRequest{
		Selection:  ExportSelection{Servers: true, Alerts: true},
		Passphrase: passphrase,
	}, Actor{UserID: &uid})
	if err != nil {
		t.Fatalf("Export: %v", err)
	}

	// Restore onto clean Host B with Vault Key B
	dbDst := database.OpenTestDB(t)
	var dstUID int64
	if err := dbDst.QueryRowContext(ctx, `
		INSERT INTO users (username, password_hash, role, created_at, updated_at)
		VALUES ('dst-admin', 'h', 'admin', $1, $1) RETURNING id`, now).Scan(&dstUID); err != nil {
		t.Fatalf("seed dst user: %v", err)
	}
	auditDst := audit.NewStore(dbDst)
	bakDst := NewStore(dbDst, vaultB, auditDst, "3.0.0")

	preview, err := bakDst.Preview(ctx, bundle, passphrase, ConflictModeSkip)
	if err != nil {
		t.Fatalf("Preview: %v", err)
	}
	if preview.Counts.AlertChannels != 2 || preview.Counts.AlertRoutingRules != 2 || preview.Create.AlertRoutingRules != 2 {
		t.Fatalf("unexpected preview counts: %+v create=%+v", preview.Counts, preview.Create)
	}

	res, err := bakDst.Restore(ctx, bundle, passphrase, ConflictModeSkip, Actor{UserID: &dstUID})
	if err != nil {
		t.Fatalf("Restore: %v", err)
	}
	if res.Created.AlertChannels != 2 || res.Created.AlertRoutingRules != 2 {
		t.Fatalf("unexpected restore counts: %+v", res.Created)
	}

	// Verify secrets were re-encrypted under Vault Key B and decrypt cleanly!
	var encNtfy, encSMTP []byte
	if err := dbDst.QueryRowContext(ctx, `SELECT encrypted_config FROM alert_channels WHERE name = 'Backup ntfy'`).Scan(&encNtfy); err != nil {
		t.Fatalf("load dst ntfy: %v", err)
	}
	plainNtfy, err := vaultB.Decrypt(string(encNtfy), alertChannelAAD(alerts.KindNtfy))
	if err != nil {
		t.Fatalf("decrypt ntfy with Host B key: %v", err)
	}
	var decNtfy alerts.ChannelSecretConfig
	if err := json.Unmarshal(plainNtfy, &decNtfy); err != nil || decNtfy.NtfySecret != "ntfy-host-a-secret" {
		t.Fatalf("ntfy secret mismatch after re-encryption: %+v err=%v", decNtfy, err)
	}

	if err := dbDst.QueryRowContext(ctx, `SELECT encrypted_config FROM alert_channels WHERE name = 'Backup SMTP'`).Scan(&encSMTP); err != nil {
		t.Fatalf("load dst smtp: %v", err)
	}
	plainSMTP, err := vaultB.Decrypt(string(encSMTP), alertChannelAAD(alerts.KindSMTP))
	if err != nil {
		t.Fatalf("decrypt smtp with Host B key: %v", err)
	}
	var decSMTP alerts.ChannelSecretConfig
	if err := json.Unmarshal(plainSMTP, &decSMTP); err != nil || decSMTP.SMTPPassword != "smtp-host-a-password" {
		t.Fatalf("smtp password mismatch after re-encryption: %+v err=%v", decSMTP, err)
	}

	// Legacy archive without alertRoutingRules restores cleanly.
	legacyPayload := BundlePayload{
		Format:      BundleFormat,
		Version:     CurrentBundleVersion,
		ExportedAt:  now,
		SuarVersion: "2.9.0",
		Selection:   ExportSelection{Alerts: true},
		AlertChannels: []AlertChannelEntry{
			{
				Ref:     "ch-1",
				Name:    "Legacy Hook",
				Kind:    "webhook",
				Enabled: true,
				Config:  AlertChannelSecret{URL: "https://hooks.example.com/suar"},
			},
		},
	}
	legacyBundle, err := SealBundle(&legacyPayload, passphrase, "2.9.0", now)
	if err != nil {
		t.Fatalf("SealBundle legacy: %v", err)
	}
	legacyRes, err := bakDst.Restore(ctx, legacyBundle, passphrase, ConflictModeSkip, Actor{UserID: &dstUID})
	if err != nil || legacyRes.Created.AlertChannels != 1 || legacyRes.Created.AlertRoutingRules != 0 {
		t.Fatalf("legacy restore failed: %+v err=%v", legacyRes, err)
	}
}
