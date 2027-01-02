package backup

import (
	"errors"
	"fmt"
	"testing"
	"time"

	"suar/internal/alerts"
)

func TestValidateSelection(t *testing.T) {
	if err := ValidateSelection(ExportSelection{}); !errors.Is(err, ErrInvalidSelection) {
		t.Fatalf("expected ErrInvalidSelection for empty selection, got %v", err)
	}
	if err := ValidateSelection(ExportSelection{Watchlists: true}); !errors.Is(err, ErrInvalidSelection) {
		t.Fatalf("expected ErrInvalidSelection for watchlists without servers, got %v", err)
	}
	if err := ValidateSelection(ExportSelection{Servers: true, Watchlists: true}); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if err := ValidateSelection(ExportSelection{Alerts: true}); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestValidateConflictMode(t *testing.T) {
	if err := ValidateConflictMode(ConflictModeSkip); err != nil {
		t.Fatalf("skip should be valid: %v", err)
	}
	if err := ValidateConflictMode(ConflictModeOverwrite); err != nil {
		t.Fatalf("overwrite should be valid: %v", err)
	}
	if err := ValidateConflictMode(ConflictMode("merge")); !errors.Is(err, ErrInvalidPayload) {
		t.Fatalf("expected ErrInvalidPayload for invalid conflict mode, got %v", err)
	}
}

func TestValidatePayloadValid(t *testing.T) {
	if err := ValidatePayload(samplePayload()); err != nil {
		t.Fatalf("samplePayload should be valid, got %v", err)
	}
}

func TestValidatePayloadHeaderAndRefs(t *testing.T) {
	if err := ValidatePayload(nil); !errors.Is(err, ErrInvalidPayload) {
		t.Fatalf("expected ErrInvalidPayload for nil payload, got %v", err)
	}

	cases := []struct {
		name    string
		mutate  func(*BundlePayload)
		wantErr error
	}{
		{"bad_format", func(p *BundlePayload) { p.Format = "x" }, ErrInvalidPayload},
		{"bad_version", func(p *BundlePayload) { p.Version = 2 }, ErrUnsupportedVersion},
		{"bad_selection", func(p *BundlePayload) { p.Selection = ExportSelection{Watchlists: true} }, ErrInvalidSelection},
		{"empty_group_ref", func(p *BundlePayload) { p.ServerGroups[0].Ref = "" }, ErrInvalidPayload},
		{"dup_group_ref", func(p *BundlePayload) {
			p.ServerGroups = append(p.ServerGroups, GroupEntry{Ref: "grp-1", Name: "Dup"})
		}, ErrInvalidPayload},
		{"empty_group_name", func(p *BundlePayload) { p.ServerGroups[0].Name = " " }, ErrInvalidPayload},
		{"dup_tag_ref", func(p *BundlePayload) {
			p.ServerTags = append(p.ServerTags, TagEntry{Ref: "tag-1", Name: "Dup"})
		}, ErrInvalidPayload},
		{"empty_tag_name", func(p *BundlePayload) { p.ServerTags[0].Name = "" }, ErrInvalidPayload},
		{"dup_server_ref", func(p *BundlePayload) {
			s := p.Servers[0]
			p.Servers = append(p.Servers, s)
		}, ErrInvalidPayload},
		{"server_missing_host", func(p *BundlePayload) { p.Servers[0].Hostname = "" }, ErrInvalidPayload},
		{"server_invalid_port", func(p *BundlePayload) { p.Servers[0].Port = 70000 }, ErrInvalidPayload},
		{"server_invalid_auth", func(p *BundlePayload) { p.Servers[0].AuthMethod = "telnet" }, ErrInvalidPayload},
		{"server_invalid_power_mode", func(p *BundlePayload) { p.Servers[0].PowerMode = "turbo" }, ErrInvalidPayload},
		{"server_negative_idle_watts", func(p *BundlePayload) { p.Servers[0].IdleWatts = f64Ptr(-1) }, ErrInvalidPayload},
		{"server_negative_max_watts", func(p *BundlePayload) { p.Servers[0].MaxWatts = f64Ptr(-1) }, ErrInvalidPayload},
		{"server_max_lt_idle_watts", func(p *BundlePayload) {
			p.Servers[0].IdleWatts = f64Ptr(50)
			p.Servers[0].MaxWatts = f64Ptr(10)
		}, ErrInvalidPayload},
		{"server_invalid_watchlist_mode", func(p *BundlePayload) { p.Servers[0].WatchlistMode = "merge" }, ErrInvalidPayload},
		{"server_missing_group_ref", func(p *BundlePayload) { p.Servers[0].GroupRefs = []string{"grp-999"} }, ErrInvalidPayload},
		{"server_missing_tag_ref", func(p *BundlePayload) { p.Servers[0].TagRefs = []string{"tag-999"} }, ErrInvalidPayload},
		{"server_jump_too_many_hops", func(p *BundlePayload) {
			p.Servers[0].JumpHostRefs = []string{"a", "b", "c", "d", "e", "f"}
		}, ErrInvalidPayload},
		{"server_jump_self", func(p *BundlePayload) {
			p.Servers[0].JumpHostRefs = []string{"srv-bastion"}
		}, ErrInvalidPayload},
		{"server_jump_missing", func(p *BundlePayload) {
			p.Servers[0].JumpHostRefs = []string{"srv-missing"}
		}, ErrInvalidPayload},
		{"server_jump_duplicate", func(p *BundlePayload) {
			p.Servers[1].JumpHostRefs = []string{"srv-bastion", "srv-bastion"}
		}, ErrInvalidPayload},
		{"server_jump_cycle", func(p *BundlePayload) {
			p.Servers[0].JumpHostRefs = []string{"srv-1"}
		}, ErrInvalidPayload},
		{"watchlist_missing_server", func(p *BundlePayload) {
			p.WatchlistItems[1].TargetRef = "srv-missing"
		}, ErrInvalidPayload},
		{"watchlist_missing_group", func(p *BundlePayload) {
			p.WatchlistItems[0].TargetRef = "grp-missing"
		}, ErrInvalidPayload},
		{"watchlist_bad_scope", func(p *BundlePayload) {
			p.WatchlistItems[0].ScopeType = "tag"
		}, ErrInvalidPayload},
		{"watchlist_bad_runtime", func(p *BundlePayload) {
			p.WatchlistItems[0].Runtime = "kubernetes"
		}, ErrInvalidPayload},
		{"watchlist_injection_unit", func(p *BundlePayload) {
			p.WatchlistItems[0].UnitName = "nginx;id"
		}, ErrInvalidPayload},
		{"watchlist_over_30_items", func(p *BundlePayload) {
			items := make([]WatchlistEntry, 31)
			for i := range items {
				items[i] = WatchlistEntry{
					ScopeType: "server",
					TargetRef: "srv-1",
					Runtime:   "systemd",
					UnitName:  fmt.Sprintf("svc-%d.service", i),
					Enabled:   true,
				}
			}
			p.WatchlistItems = items
		}, ErrInvalidPayload},
		{"channel_dup_ref", func(p *BundlePayload) {
			p.AlertChannels = append(p.AlertChannels, p.AlertChannels[0])
		}, ErrInvalidPayload},
		{"channel_empty_name", func(p *BundlePayload) { p.AlertChannels[0].Name = "" }, ErrInvalidPayload},
		{"channel_bad_kind", func(p *BundlePayload) { p.AlertChannels[0].Kind = "email" }, ErrInvalidPayload},
		{"rule_dup_ref", func(p *BundlePayload) {
			p.AlertRules = append(p.AlertRules, p.AlertRules[0])
		}, ErrInvalidPayload},
		{"rule_empty_name", func(p *BundlePayload) { p.AlertRules[0].Name = "" }, ErrInvalidPayload},
		{"rule_bad_severity", func(p *BundlePayload) { p.AlertRules[0].Severity = "fatal" }, ErrInvalidPayload},
		{"rule_bad_condition", func(p *BundlePayload) { p.AlertRules[0].Condition = "bad_cond" }, ErrInvalidPayload},
		{"rule_bad_samples", func(p *BundlePayload) { p.AlertRules[0].ConsecutiveSamples = 11 }, ErrInvalidPayload},
		{"rule_bad_cooldown", func(p *BundlePayload) { p.AlertRules[0].CooldownMinutes = 0 }, ErrInvalidPayload},
		{"rule_missing_scope_ref", func(p *BundlePayload) { p.AlertRules[0].ScopeRef = nil }, ErrInvalidPayload},
		{"rule_all_with_scope_ref", func(p *BundlePayload) {
			p.AlertRules[0].ScopeType = "all"
			p.AlertRules[0].ScopeRef = strPtr("grp-1")
		}, ErrInvalidPayload},
		{"rule_missing_channel", func(p *BundlePayload) { p.AlertRules[0].ChannelRefs = []string{"ch-missing"} }, ErrInvalidPayload},
		{"ssh_key_dup_ref", func(p *BundlePayload) {
			p.SSHKeys = []SSHKeyEntry{
				{Ref: "key-1", Name: "k1", KeyType: "ed25519", FingerprintSHA256: "SHA256:a", PublicKey: "ssh-ed25519 A", PrivateKey: "PEM"},
				{Ref: "key-1", Name: "k2", KeyType: "ed25519", FingerprintSHA256: "SHA256:b", PublicKey: "ssh-ed25519 B", PrivateKey: "PEM"},
			}
		}, ErrInvalidPayload},
		{"ssh_key_missing_field", func(p *BundlePayload) {
			p.SSHKeys = []SSHKeyEntry{{Ref: "key-1", Name: "k1"}}
		}, ErrInvalidPayload},
		{"server_vault_key_missing_ref", func(p *BundlePayload) {
			p.Servers[0].AuthMethod = "vault_key"
			p.Servers[0].SSHKeyRef = ""
		}, ErrInvalidPayload},
		{"server_vault_key_broken_ref", func(p *BundlePayload) {
			p.Servers[0].AuthMethod = "vault_key"
			p.Servers[0].SSHKeyRef = "key-missing"
		}, ErrInvalidPayload},
		{"runbook_dup_ref", func(p *BundlePayload) {
			p.Runbooks = append(p.Runbooks, p.Runbooks[0])
		}, ErrInvalidPayload},
		{"runbook_empty_script", func(p *BundlePayload) { p.Runbooks[0].Script = "" }, ErrInvalidPayload},
		{"runbook_bad_interpreter", func(p *BundlePayload) { p.Runbooks[0].Interpreter = "python" }, ErrInvalidPayload},
		{"runbook_bad_timeout", func(p *BundlePayload) { p.Runbooks[0].TimeoutSeconds = 1 }, ErrInvalidPayload},
		{"runbook_bad_concurrency", func(p *BundlePayload) { p.Runbooks[0].MaxConcurrency = 99 }, ErrInvalidPayload},
		{"runbook_bad_scope", func(p *BundlePayload) {
			p.Runbooks[0].DefaultScopeType = "server"
			p.Runbooks[0].DefaultScopeRef = strPtr("srv-missing")
		}, ErrInvalidPayload},
		{"schedule_dup_ref", func(p *BundlePayload) {
			p.RunbookSchedules = append(p.RunbookSchedules, p.RunbookSchedules[0])
		}, ErrInvalidPayload},
		{"schedule_empty_name", func(p *BundlePayload) { p.RunbookSchedules[0].Name = "" }, ErrInvalidPayload},
		{"schedule_missing_runbook", func(p *BundlePayload) { p.RunbookSchedules[0].RunbookRef = "rb-missing" }, ErrInvalidPayload},
		{"schedule_recurring_missing_cron", func(p *BundlePayload) { p.RunbookSchedules[0].CronExpr = nil }, ErrInvalidPayload},
		{"schedule_once_missing_run_at", func(p *BundlePayload) {
			p.RunbookSchedules[0].ScheduleType = "once"
			p.RunbookSchedules[0].CronExpr = nil
			p.RunbookSchedules[0].RunAt = nil
		}, ErrInvalidPayload},
		{"schedule_once_valid_then_bad_scope", func(p *BundlePayload) {
			p.RunbookSchedules[0].ScheduleType = "once"
			p.RunbookSchedules[0].CronExpr = nil
			p.RunbookSchedules[0].RunAt = timePtr(time.Now().UTC())
			p.RunbookSchedules[0].ScopeType = "tag"
			p.RunbookSchedules[0].ScopeRef = strPtr("tag-missing")
		}, ErrInvalidPayload},
		{"schedule_bad_type", func(p *BundlePayload) { p.RunbookSchedules[0].ScheduleType = "weekly" }, ErrInvalidPayload},
		{"schedule_bad_scope_mode", func(p *BundlePayload) { p.RunbookSchedules[0].ScopeMode = "auto" }, ErrInvalidPayload},
		{"schedule_custom_missing_server", func(p *BundlePayload) {
			p.RunbookSchedules[0].ServerRefs = []string{"srv-missing"}
		}, ErrInvalidPayload},
		{"schedule_bad_overlap", func(p *BundlePayload) { p.RunbookSchedules[0].OverlapPolicy = "queue" }, ErrInvalidPayload},
		{"schedule_bad_misfire", func(p *BundlePayload) { p.RunbookSchedules[0].MisfirePolicy = "retry" }, ErrInvalidPayload},
		{"schedule_bad_timeout", func(p *BundlePayload) { p.RunbookSchedules[0].TimeoutSeconds = 9999 }, ErrInvalidPayload},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := samplePayload()
			tc.mutate(p)
			if err := ValidatePayload(p); !errors.Is(err, tc.wantErr) {
				t.Fatalf("%s: expected %v, got %v", tc.name, tc.wantErr, err)
			}
		})
	}
}

func TestValidatePayloadAcceptsAll25AlertConditions(t *testing.T) {
	allConditions := []string{
		alerts.ConditionServerOffline,
		alerts.ConditionServiceDown,
		alerts.ConditionServerDegraded,
		alerts.ConditionCPUHigh,
		alerts.ConditionMemoryHigh,
		alerts.ConditionDiskHigh,
		alerts.ConditionDiskInode,
		alerts.ConditionNetRXHigh,
		alerts.ConditionNetTXHigh,
		alerts.ConditionTempHigh,
		alerts.ConditionProbeDown,
		alerts.ConditionTLSExpiring,
		alerts.ConditionProbeSecurityDrift,
		alerts.ConditionProbeTLSWeak,
		alerts.ConditionZFSDegraded,
		alerts.ConditionRAIDDegraded,
		alerts.ConditionSMARTFailing,
		alerts.ConditionPublicPortDrift,
		alerts.ConditionFirewallInactive,
		alerts.ConditionServerSecurityPostureLow,
		alerts.ConditionServerSecurityPatchesDue,
		alerts.ConditionServerSecurityDrift,
		alerts.ConditionServerPersistenceChanged,
		alerts.ConditionServerAuthAnomaly,
		alerts.ConditionServerAuthFailedSpike,
	}
	if len(allConditions) != 25 {
		t.Fatalf("expected 25 conditions, got %d", len(allConditions))
	}
	for _, cond := range allConditions {
		if !alerts.IsValidCondition(cond) {
			t.Fatalf("alerts.IsValidCondition(%q) = false, want true", cond)
		}
		p := samplePayload()
		p.AlertRules[0].Condition = cond
		if err := ValidatePayload(p); err != nil {
			t.Fatalf("ValidatePayload rejected valid condition %q: %v", cond, err)
		}
	}
	if alerts.IsValidCondition("nonexistent_condition") {
		t.Fatal("IsValidCondition accepted invalid condition")
	}
}
