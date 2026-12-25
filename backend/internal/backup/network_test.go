package backup

import (
	"context"
	"encoding/json"
	"testing"

	"suar/internal/audit"
	"suar/internal/database"
)

func TestBackupNetworkAlertConditionsValidationAndRoundTrip(t *testing.T) {
	validJSON := `{
		"format": "suar-backup",
		"version": 1,
		"selection": {"servers": false, "watchlists": false, "alerts": true, "runbooks": false},
		"alertChannels": [{"ref": "ch-1", "name": "ops-wh", "kind": "webhook", "enabled": true, "config": {"url": "https://hooks.example.com/1"}}],
		"alertRules": [
			{"ref": "ar-1", "name": "port-drift", "enabled": true, "severity": "warning", "condition": "public_port_drift", "consecutiveSamples": 1, "cooldownMinutes": 15, "notifyOnResolve": true, "scopeType": "all", "channelRefs": ["ch-1"]},
			{"ref": "ar-2", "name": "fw-inactive", "enabled": true, "severity": "critical", "condition": "firewall_inactive", "consecutiveSamples": 1, "cooldownMinutes": 15, "notifyOnResolve": true, "scopeType": "all", "channelRefs": ["ch-1"]}
		]
	}`
	var payload BundlePayload
	if err := json.Unmarshal([]byte(validJSON), &payload); err != nil {
		t.Fatalf("unmarshal payload: %v", err)
	}
	if err := ValidatePayload(&payload); err != nil {
		t.Fatalf("ValidatePayload rejected network alert conditions: %v", err)
	}

	ctx := context.Background()
	srcDB := database.OpenTestDB(t)
	dstDB := database.OpenTestDB(t)
	srcVault := newTestVault(t)
	dstVault := newTestVault(t)

	srcStore := NewStore(srcDB, srcVault, audit.NewStore(srcDB), "2.7.2")
	dstStore := NewStore(dstDB, dstVault, audit.NewStore(dstDB), "2.7.2")

	var userID, dstUserID int64
	if err := srcDB.QueryRowContext(ctx,
		`INSERT INTO users (username, password_hash, role, created_at, updated_at) VALUES ('admin', 'x', 'admin', NOW(), NOW()) RETURNING id`,
	).Scan(&userID); err != nil {
		t.Fatal(err)
	}
	if err := dstDB.QueryRowContext(ctx,
		`INSERT INTO users (username, password_hash, role, created_at, updated_at) VALUES ('admin', 'x', 'admin', NOW(), NOW()) RETURNING id`,
	).Scan(&dstUserID); err != nil {
		t.Fatal(err)
	}
	for _, cond := range []string{"public_port_drift", "firewall_inactive"} {
		if _, err := srcDB.ExecContext(ctx,
			`INSERT INTO alert_rules (name, enabled, severity, condition, threshold, consecutive_samples, cooldown_minutes, notify_on_resolve, scope_type, scope_id, created_at, updated_at)
			 VALUES ($1, TRUE, 'warning', $2, NULL, 1, 15, TRUE, 'all', NULL, NOW(), NOW())`,
			"rule-"+cond, cond,
		); err != nil {
			t.Fatalf("seed rule %s: %v", cond, err)
		}
	}

	const pass = "NetworkBackupPass123!"
	bundle, err := srcStore.Export(ctx, ExportRequest{
		Selection:  ExportSelection{Alerts: true},
		Passphrase: pass,
	}, Actor{UserID: &userID})
	if err != nil {
		t.Fatalf("Export: %v", err)
	}
	preview, err := dstStore.Preview(ctx, bundle, pass, ConflictModeOverwrite)
	if err != nil {
		t.Fatalf("Preview: %v", err)
	}
	if preview.Create.AlertRules != 2 {
		t.Fatalf("preview Create.AlertRules = %d, want 2", preview.Create.AlertRules)
	}
	res, err := dstStore.Restore(ctx, bundle, pass, ConflictModeOverwrite, Actor{UserID: &dstUserID})
	if err != nil {
		t.Fatalf("Restore: %v", err)
	}
	if res.Created.AlertRules != 2 {
		t.Fatalf("restore Created.AlertRules = %d, want 2", res.Created.AlertRules)
	}
}
