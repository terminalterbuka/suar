package backup

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"time"

	"suar/internal/alerts"
	"suar/internal/audit"
	"suar/internal/server"
	"suar/internal/vault"
)

const (
	ActionBackupExported = "system.backup.exported"
	ActionBackupRestored = "system.backup.restored"
	ResourceTypeBackup   = "backup"

	serverCredentialAADPrefix = "suar:server-credential:v1:server-id:"
	alertChannelAADPrefix     = "suar:alert_channel:v1:"
)

// AuditWriter is implemented by *audit.Store.
type AuditWriter interface {
	Insert(ctx context.Context, e audit.Event) error
	InsertTx(ctx context.Context, tx *sql.Tx, e audit.Event) error
}

// Cipher defines the subset of *vault.Vault used for secret decryption and
// cross-host re-encryption.
type Cipher interface {
	Available() bool
	Encrypt(plaintext, aad []byte) (string, error)
	Decrypt(ciphertext string, aad []byte) ([]byte, error)
}

// Store implements portable backup Export, read-only Preview, and atomic Restore.
type Store struct {
	db          *sql.DB
	vault       Cipher
	audit       AuditWriter
	suarVersion string
	now         func() time.Time
}

// NewStore builds a backup Store over db, credential cipher v, and fail-closed audit writer a.
func NewStore(db *sql.DB, v Cipher, a AuditWriter, suarVersion string) *Store {
	return &Store{
		db:          db,
		vault:       v,
		audit:       a,
		suarVersion: strings.TrimSpace(suarVersion),
		now:         time.Now,
	}
}

func (s *Store) clock() time.Time { return s.now().UTC().Truncate(time.Second) }

func (s *Store) requireVault() error {
	if s.vault == nil || !s.vault.Available() {
		return ErrVaultUnavailable
	}
	return nil
}

func serverCredentialAAD(id int64) []byte {
	return []byte(fmt.Sprintf("%s%d", serverCredentialAADPrefix, id))
}

func sshKeyPrivateAAD(id int64) []byte {
	return []byte(fmt.Sprintf("suar:ssh_key:v1:%d:private_key", id))
}

func sshKeyPassphraseAAD(id int64) []byte {
	return []byte(fmt.Sprintf("suar:ssh_key:v1:%d:passphrase", id))
}

func alertChannelAAD(kind string) []byte {
	return []byte(alertChannelAADPrefix + kind)
}

func nameKey(name string) string {
	return strings.ToLower(strings.TrimSpace(name))
}

func sourceOrDefault(src string) string {
	if strings.TrimSpace(src) == "" {
		return audit.SourceWeb
	}
	return src
}

func channelTargetHint(kind string, cfg alerts.ChannelSecretConfig) string {
	if kind == alerts.KindTelegram {
		return strings.TrimSpace(cfg.ChatID)
	}
	if kind == alerts.KindWebhook {
		if u, err := url.Parse(strings.TrimSpace(cfg.URL)); err == nil && u.Host != "" {
			return u.Host
		}
	}
	if kind == alerts.KindNtfy {
		return alerts.NtfyTargetHint(cfg.NtfyServerURL, cfg.NtfyTopic)
	}
	if kind == alerts.KindSMTP {
		return alerts.SMTPTargetHint(cfg.SMTPHost, cfg.SMTPPort, cfg.SMTPToAddresses)
	}
	return ""
}

// Export reads selected configuration domains, decrypts secrets in memory using
// the origin vault, seals the payload into a .suarbak bundle, and writes a
// fail-closed audit event without any secrets or passphrases.
func (s *Store) Export(ctx context.Context, req ExportRequest, actor Actor) ([]byte, error) {
	if err := ValidateSelection(req.Selection); err != nil {
		return nil, err
	}
	if len(req.Passphrase) < MinPassphraseLength || strings.TrimSpace(req.Passphrase) == "" {
		return nil, fmt.Errorf("%w: must be at least %d characters", ErrInvalidPassphrase, MinPassphraseLength)
	}

	now := s.clock()
	payload := &BundlePayload{
		Format:      BundleFormat,
		Version:     CurrentBundleVersion,
		ExportedAt:  now,
		SuarVersion: s.suarVersion,
		Selection:   req.Selection,
	}

	groupIDToRef := map[int64]string{}
	groupIDToName := map[int64]string{}
	tagIDToRef := map[int64]string{}
	tagIDToName := map[int64]string{}
	sshKeyIDToRef := map[int64]string{}
	serverIDToRef := map[int64]string{}
	serverIDToName := map[int64]string{}

	if err := s.loadAllLookupNames(ctx, groupIDToName, tagIDToName, serverIDToName); err != nil {
		return nil, err
	}

	if req.Selection.Servers {
		if err := s.exportInventory(ctx, payload, groupIDToRef, tagIDToRef, sshKeyIDToRef, serverIDToRef); err != nil {
			return nil, err
		}
	}
	if req.Selection.Watchlists {
		if err := s.exportWatchlists(ctx, payload, serverIDToRef, groupIDToRef); err != nil {
			return nil, err
		}
	}
	if req.Selection.Alerts {
		if err := s.exportAlerts(ctx, payload, groupIDToRef, tagIDToRef, serverIDToRef, groupIDToName, tagIDToName, serverIDToName); err != nil {
			return nil, err
		}
	}
	if req.Selection.Runbooks {
		if err := s.exportRunbooks(ctx, payload, groupIDToRef, tagIDToRef, serverIDToRef, groupIDToName, tagIDToName, serverIDToName); err != nil {
			return nil, err
		}
	}
	if req.Selection.Probes {
		if err := s.exportProbes(ctx, payload, groupIDToRef, serverIDToRef, groupIDToName, serverIDToName); err != nil {
			return nil, err
		}
	}

	raw, err := SealBundle(payload, req.Passphrase, s.suarVersion, now)
	if err != nil {
		return nil, err
	}

	if s.audit != nil {
		if err := s.audit.Insert(ctx, audit.Event{
			UserID:        actor.UserID,
			Action:        ActionBackupExported,
			ResourceType:  ResourceTypeBackup,
			Outcome:       audit.OutcomeSuccess,
			CorrelationID: actor.CorrelationID,
			Source:        sourceOrDefault(actor.Source),
			Metadata: map[string]any{
				"selection":        req.Selection,
				"serverGroups":     len(payload.ServerGroups),
				"serverTags":       len(payload.ServerTags),
				"sshKeys":          len(payload.SSHKeys),
				"servers":          len(payload.Servers),
				"watchlistItems":   len(payload.WatchlistItems),
				"alertChannels":    len(payload.AlertChannels),
				"alertRules":       len(payload.AlertRules),
				"runbooks":         len(payload.Runbooks),
				"runbookSchedules": len(payload.RunbookSchedules),
				"probes":           len(payload.Probes),
			},
			CreatedAt: now,
		}); err != nil {
			return nil, fmt.Errorf("record export audit event: %w", err)
		}
	}

	return raw, nil
}

func (s *Store) loadAllLookupNames(ctx context.Context, groups, tags, servers map[int64]string) error {
	gRows, err := s.db.QueryContext(ctx, `SELECT id, name FROM server_groups ORDER BY id`)
	if err != nil {
		return err
	}
	defer gRows.Close()
	for gRows.Next() {
		var id int64
		var name string
		if err := gRows.Scan(&id, &name); err != nil {
			return err
		}
		groups[id] = name
	}
	if err := gRows.Err(); err != nil {
		return err
	}

	tRows, err := s.db.QueryContext(ctx, `SELECT id, name FROM server_tags ORDER BY id`)
	if err != nil {
		return err
	}
	defer tRows.Close()
	for tRows.Next() {
		var id int64
		var name string
		if err := tRows.Scan(&id, &name); err != nil {
			return err
		}
		tags[id] = name
	}
	if err := tRows.Err(); err != nil {
		return err
	}

	sRows, err := s.db.QueryContext(ctx, `SELECT id, name FROM servers ORDER BY id`)
	if err != nil {
		return err
	}
	defer sRows.Close()
	for sRows.Next() {
		var id int64
		var name string
		if err := sRows.Scan(&id, &name); err != nil {
			return err
		}
		servers[id] = name
	}
	return sRows.Err()
}

func (s *Store) exportInventory(ctx context.Context, payload *BundlePayload, groupIDToRef, tagIDToRef, sshKeyIDToRef, serverIDToRef map[int64]string) error {
	// 1. Groups
	gRows, err := s.db.QueryContext(ctx, `SELECT id, name, description FROM server_groups ORDER BY id`)
	if err != nil {
		return err
	}
	defer gRows.Close()
	for gRows.Next() {
		var id int64
		var name string
		var desc sql.NullString
		if err := gRows.Scan(&id, &name, &desc); err != nil {
			return err
		}
		ref := fmt.Sprintf("grp-%d", len(payload.ServerGroups)+1)
		groupIDToRef[id] = ref
		var descPtr *string
		if desc.Valid {
			d := desc.String
			descPtr = &d
		}
		payload.ServerGroups = append(payload.ServerGroups, GroupEntry{Ref: ref, Name: name, Description: descPtr})
	}
	if err := gRows.Err(); err != nil {
		return err
	}

	// 2. Tags
	tRows, err := s.db.QueryContext(ctx, `SELECT id, name FROM server_tags ORDER BY id`)
	if err != nil {
		return err
	}
	defer tRows.Close()
	for tRows.Next() {
		var id int64
		var name string
		if err := tRows.Scan(&id, &name); err != nil {
			return err
		}
		ref := fmt.Sprintf("tag-%d", len(payload.ServerTags)+1)
		tagIDToRef[id] = ref
		payload.ServerTags = append(payload.ServerTags, TagEntry{Ref: ref, Name: name})
	}
	if err := tRows.Err(); err != nil {
		return err
	}

	// 3. SSH Key Vault
	kRows, err := s.db.QueryContext(ctx, `
		SELECT id, name, description, key_type, fingerprint_sha256, public_key,
		       encrypted_private_key, encrypted_passphrase, has_passphrase
		FROM ssh_keys ORDER BY id`)
	if err != nil {
		return err
	}
	defer kRows.Close()
	for kRows.Next() {
		var id int64
		var name, desc, keyType, fp, pub string
		var encPriv, encPass []byte
		var hasPass bool
		if err := kRows.Scan(&id, &name, &desc, &keyType, &fp, &pub, &encPriv, &encPass, &hasPass); err != nil {
			return err
		}
		if err := s.requireVault(); err != nil {
			return err
		}
		privPlain, err := s.vault.Decrypt(string(encPriv), sshKeyPrivateAAD(id))
		if err != nil {
			return fmt.Errorf("decrypt ssh key %q: %w", name, vault.ErrDecrypt)
		}
		passPlain := ""
		if len(encPass) > 0 {
			dec, err := s.vault.Decrypt(string(encPass), sshKeyPassphraseAAD(id))
			if err != nil {
				return fmt.Errorf("decrypt ssh key passphrase %q: %w", name, vault.ErrDecrypt)
			}
			passPlain = string(dec)
		}
		ref := fmt.Sprintf("key-%d", len(payload.SSHKeys)+1)
		sshKeyIDToRef[id] = ref
		payload.SSHKeys = append(payload.SSHKeys, SSHKeyEntry{
			Ref:               ref,
			Name:              name,
			Description:       desc,
			KeyType:           keyType,
			FingerprintSHA256: fp,
			PublicKey:         pub,
			PrivateKey:        string(privPlain),
			Passphrase:        passPlain,
			HasPassphrase:     hasPass,
		})
	}
	if err := kRows.Err(); err != nil {
		return err
	}

	// 4. Servers
	sRows, err := s.db.QueryContext(ctx, `
		SELECT id, name, hostname, port, username, auth_method, credential_ciphertext,
		       ssh_key_id, host_key, power_mode, idle_watts, max_watts, hidden_from_fleet, watchlist_mode
		FROM servers ORDER BY id`)
	if err != nil {
		return err
	}
	defer sRows.Close()
	serverIdxByID := map[int64]int{}
	for sRows.Next() {
		var id int64
		var entry ServerEntry
		var credCT, hostKey sql.NullString
		var sshKeyID sql.NullInt64
		var idleW, maxW sql.NullFloat64
		if err := sRows.Scan(
			&id, &entry.Name, &entry.Hostname, &entry.Port, &entry.Username,
			&entry.AuthMethod, &credCT, &sshKeyID, &hostKey, &entry.PowerMode,
			&idleW, &maxW, &entry.HiddenFromFleet, &entry.WatchlistMode,
		); err != nil {
			return err
		}
		if credCT.Valid && credCT.String != "" {
			if err := s.requireVault(); err != nil {
				return err
			}
			plain, err := s.vault.Decrypt(credCT.String, serverCredentialAAD(id))
			if err != nil {
				return fmt.Errorf("decrypt server %q credential: %w", entry.Name, vault.ErrDecrypt)
			}
			var cp server.CredentialPayload
			if err := json.Unmarshal(plain, &cp); err != nil {
				return fmt.Errorf("decode server %q credential payload: %w", entry.Name, err)
			}
			if cp.Type == server.AuthMethodPassword {
				entry.Credential = cp.Password
			} else {
				entry.Credential = cp.PrivateKeyPEM
				entry.CredentialPassphrase = cp.Passphrase
			}
		}
		if sshKeyID.Valid {
			entry.SSHKeyRef = sshKeyIDToRef[sshKeyID.Int64]
		}
		if hostKey.Valid {
			hk := hostKey.String
			entry.HostKey = &hk
		}
		if idleW.Valid {
			v := idleW.Float64
			entry.IdleWatts = &v
		}
		if maxW.Valid {
			v := maxW.Float64
			entry.MaxWatts = &v
		}
		ref := fmt.Sprintf("srv-%d", len(payload.Servers)+1)
		entry.Ref = ref
		serverIDToRef[id] = ref
		serverIdxByID[id] = len(payload.Servers)
		payload.Servers = append(payload.Servers, entry)
	}
	if err := sRows.Err(); err != nil {
		return err
	}

	// 5. Group memberships
	gmRows, err := s.db.QueryContext(ctx, `SELECT server_id, group_id FROM server_group_members ORDER BY server_id, group_id`)
	if err != nil {
		return err
	}
	defer gmRows.Close()
	for gmRows.Next() {
		var sid, gid int64
		if err := gmRows.Scan(&sid, &gid); err != nil {
			return err
		}
		if idx, ok := serverIdxByID[sid]; ok {
			if ref, ok := groupIDToRef[gid]; ok {
				payload.Servers[idx].GroupRefs = append(payload.Servers[idx].GroupRefs, ref)
			}
		}
	}
	if err := gmRows.Err(); err != nil {
		return err
	}

	// 6. Tag memberships
	tmRows, err := s.db.QueryContext(ctx, `SELECT server_id, tag_id FROM server_tag_members ORDER BY server_id, tag_id`)
	if err != nil {
		return err
	}
	defer tmRows.Close()
	for tmRows.Next() {
		var sid, tid int64
		if err := tmRows.Scan(&sid, &tid); err != nil {
			return err
		}
		if idx, ok := serverIdxByID[sid]; ok {
			if ref, ok := tagIDToRef[tid]; ok {
				payload.Servers[idx].TagRefs = append(payload.Servers[idx].TagRefs, ref)
			}
		}
	}
	if err := tmRows.Err(); err != nil {
		return err
	}

	// 7. Jump host chains
	jhRows, err := s.db.QueryContext(ctx, `SELECT server_id, jump_host_id FROM server_jump_hosts ORDER BY server_id, position`)
	if err != nil {
		return err
	}
	defer jhRows.Close()
	for jhRows.Next() {
		var sid, jid int64
		if err := jhRows.Scan(&sid, &jid); err != nil {
			return err
		}
		if idx, ok := serverIdxByID[sid]; ok {
			if ref, ok := serverIDToRef[jid]; ok {
				payload.Servers[idx].JumpHostRefs = append(payload.Servers[idx].JumpHostRefs, ref)
			}
		}
	}
	return jhRows.Err()
}

func (s *Store) exportWatchlists(ctx context.Context, payload *BundlePayload, serverIDToRef, groupIDToRef map[int64]string) error {
	rows, err := s.db.QueryContext(ctx, `
		SELECT scope_type, target_id, runtime, unit_name, display_name, enabled
		FROM service_watchlist_items
		ORDER BY scope_type, target_id, runtime, unit_name`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var scopeType, runtime, unitName, displayName string
		var targetID int64
		var enabled bool
		if err := rows.Scan(&scopeType, &targetID, &runtime, &unitName, &displayName, &enabled); err != nil {
			return err
		}
		var targetRef string
		if scopeType == "server" {
			targetRef = serverIDToRef[targetID]
		} else {
			targetRef = groupIDToRef[targetID]
		}
		if targetRef == "" {
			continue
		}
		payload.WatchlistItems = append(payload.WatchlistItems, WatchlistEntry{
			ScopeType:   scopeType,
			TargetRef:   targetRef,
			Runtime:     runtime,
			UnitName:    unitName,
			DisplayName: displayName,
			Enabled:     enabled,
		})
	}
	return rows.Err()
}

func resolveExportScope(scopeType string, scopeID sql.NullInt64, groupRefs, tagRefs, serverRefs, groupNames, tagNames, serverNames map[int64]string) (refPtr, namePtr *string) {
	if !scopeID.Valid {
		return nil, nil
	}
	id := scopeID.Int64
	var ref, name string
	switch scopeType {
	case "group":
		ref, name = groupRefs[id], groupNames[id]
	case "tag":
		ref, name = tagRefs[id], tagNames[id]
	case "server":
		ref, name = serverRefs[id], serverNames[id]
	}
	if ref != "" {
		r := ref
		refPtr = &r
	}
	if name != "" {
		n := name
		namePtr = &n
	}
	return refPtr, namePtr
}

func (s *Store) exportAlerts(ctx context.Context, payload *BundlePayload, groupRefs, tagRefs, serverRefs, groupNames, tagNames, serverNames map[int64]string) error {
	chIDToRef := map[int64]string{}
	cRows, err := s.db.QueryContext(ctx, `SELECT id, name, kind, enabled, encrypted_config FROM alert_channels ORDER BY id`)
	if err != nil {
		return err
	}
	defer cRows.Close()
	for cRows.Next() {
		var id int64
		var entry AlertChannelEntry
		var encCfg []byte
		if err := cRows.Scan(&id, &entry.Name, &entry.Kind, &entry.Enabled, &encCfg); err != nil {
			return err
		}
		if len(encCfg) > 0 {
			if err := s.requireVault(); err != nil {
				return err
			}
			plain, err := s.vault.Decrypt(string(encCfg), alertChannelAAD(entry.Kind))
			if err != nil {
				return fmt.Errorf("decrypt alert channel %q: %w", entry.Name, vault.ErrDecrypt)
			}
			if err := json.Unmarshal(plain, &entry.Config); err != nil {
				return fmt.Errorf("decode alert channel %q config: %w", entry.Name, err)
			}
		}
		ref := fmt.Sprintf("ch-%d", len(payload.AlertChannels)+1)
		entry.Ref = ref
		chIDToRef[id] = ref
		payload.AlertChannels = append(payload.AlertChannels, entry)
	}
	if err := cRows.Err(); err != nil {
		return err
	}

	rRows, err := s.db.QueryContext(ctx, `
		SELECT id, name, enabled, severity, condition, threshold, consecutive_samples,
		       cooldown_minutes, notify_on_resolve, scope_type, scope_id
		FROM alert_rules ORDER BY id`)
	if err != nil {
		return err
	}
	defer rRows.Close()
	ruleIdxByID := map[int64]int{}
	for rRows.Next() {
		var id int64
		var entry AlertRuleEntry
		var threshold sql.NullFloat64
		var scopeID sql.NullInt64
		if err := rRows.Scan(
			&id, &entry.Name, &entry.Enabled, &entry.Severity, &entry.Condition,
			&threshold, &entry.ConsecutiveSamples, &entry.CooldownMinutes,
			&entry.NotifyOnResolve, &entry.ScopeType, &scopeID,
		); err != nil {
			return err
		}
		if threshold.Valid {
			v := threshold.Float64
			entry.Threshold = &v
		}
		entry.ScopeRef, entry.ScopeTargetName = resolveExportScope(entry.ScopeType, scopeID, groupRefs, tagRefs, serverRefs, groupNames, tagNames, serverNames)
		entry.Ref = fmt.Sprintf("rule-%d", len(payload.AlertRules)+1)
		ruleIdxByID[id] = len(payload.AlertRules)
		payload.AlertRules = append(payload.AlertRules, entry)
	}
	if err := rRows.Err(); err != nil {
		return err
	}

	rcRows, err := s.db.QueryContext(ctx, `SELECT rule_id, channel_id FROM alert_rule_channels ORDER BY rule_id, channel_id`)
	if err != nil {
		return err
	}
	defer rcRows.Close()
	for rcRows.Next() {
		var rid, cid int64
		if err := rcRows.Scan(&rid, &cid); err != nil {
			return err
		}
		if idx, ok := ruleIdxByID[rid]; ok {
			if ref, ok := chIDToRef[cid]; ok {
				payload.AlertRules[idx].ChannelRefs = append(payload.AlertRules[idx].ChannelRefs, ref)
			}
		}
	}
	if err := rcRows.Err(); err != nil {
		return err
	}

	rrRows, err := s.db.QueryContext(ctx, `
		SELECT id, name, enabled, priority, channel_id, severities, group_id, stop_on_match
		FROM alert_routing_rules
		ORDER BY priority ASC, id ASC`)
	if err != nil {
		return err
	}
	defer rrRows.Close()
	for rrRows.Next() {
		var id, cid int64
		var entry AlertRoutingRuleEntry
		var groupID sql.NullInt64
		if err := rrRows.Scan(
			&id, &entry.Name, &entry.Enabled, &entry.Priority, &cid,
			&entry.Severities, &groupID, &entry.StopOnMatch,
		); err != nil {
			return err
		}
		chRef, ok := chIDToRef[cid]
		if !ok {
			continue
		}
		entry.ChannelRef = chRef
		if groupID.Valid {
			if gref, ok := groupRefs[groupID.Int64]; ok {
				entry.GroupRef = &gref
			} else if gname, ok := groupNames[groupID.Int64]; ok {
				entry.GroupTargetName = &gname
			}
		}
		entry.Ref = fmt.Sprintf("route-%d", len(payload.AlertRoutingRules)+1)
		payload.AlertRoutingRules = append(payload.AlertRoutingRules, entry)
	}
	return rrRows.Err()
}

func (s *Store) exportRunbooks(ctx context.Context, payload *BundlePayload, groupRefs, tagRefs, serverRefs, groupNames, tagNames, serverNames map[int64]string) error {
	rbIDToRef := map[int64]string{}
	rbRows, err := s.db.QueryContext(ctx, `
		SELECT id, name, description, script, interpreter, timeout_seconds,
		       max_concurrency, default_scope_type, default_scope_id, parameters, mcp_allowed
		FROM runbooks ORDER BY id`)
	if err != nil {
		return err
	}
	defer rbRows.Close()
	for rbRows.Next() {
		var id int64
		var entry RunbookEntry
		var scopeID sql.NullInt64
		var paramsJSON []byte
		if err := rbRows.Scan(
			&id, &entry.Name, &entry.Description, &entry.Script, &entry.Interpreter,
			&entry.TimeoutSeconds, &entry.MaxConcurrency, &entry.DefaultScopeType,
			&scopeID, &paramsJSON, &entry.MCPAllowed,
		); err != nil {
			return err
		}
		entry.DefaultScopeRef, entry.ScopeTargetName = resolveExportScope(entry.DefaultScopeType, scopeID, groupRefs, tagRefs, serverRefs, groupNames, tagNames, serverNames)
		if len(paramsJSON) > 0 {
			if err := json.Unmarshal(paramsJSON, &entry.Parameters); err != nil {
				return fmt.Errorf("decode runbook %q parameters: %w", entry.Name, err)
			}
		}
		ref := fmt.Sprintf("rb-%d", len(payload.Runbooks)+1)
		entry.Ref = ref
		rbIDToRef[id] = ref
		payload.Runbooks = append(payload.Runbooks, entry)
	}
	if err := rbRows.Err(); err != nil {
		return err
	}

	scRows, err := s.db.QueryContext(ctx, `
		SELECT id, name, runbook_id, enabled, schedule_type, cron_expr, run_at, timezone,
		       scope_mode, scope_type, scope_id, server_ids, parameter_values,
		       overlap_policy, misfire_policy, timeout_seconds
		FROM runbook_schedules ORDER BY id`)
	if err != nil {
		return err
	}
	defer scRows.Close()
	for scRows.Next() {
		var id, rbID int64
		var entry RunbookScheduleEntry
		var cronExpr sql.NullString
		var runAt sql.NullTime
		var scopeID sql.NullInt64
		var serverIDs []int64
		var paramValsJSON []byte
		if err := scRows.Scan(
			&id, &entry.Name, &rbID, &entry.Enabled, &entry.ScheduleType,
			&cronExpr, &runAt, &entry.Timezone, &entry.ScopeMode, &entry.ScopeType,
			&scopeID, &serverIDs, &paramValsJSON, &entry.OverlapPolicy,
			&entry.MisfirePolicy, &entry.TimeoutSeconds,
		); err != nil {
			return err
		}
		entry.RunbookRef = rbIDToRef[rbID]
		if cronExpr.Valid {
			c := cronExpr.String
			entry.CronExpr = &c
		}
		if runAt.Valid {
			t := runAt.Time.UTC()
			entry.RunAt = &t
		}
		if entry.ScopeType == "custom" {
			for _, sid := range serverIDs {
				if ref := serverRefs[sid]; ref != "" {
					entry.ServerRefs = append(entry.ServerRefs, ref)
				}
				if name := serverNames[sid]; name != "" {
					entry.ServerTargetNames = append(entry.ServerTargetNames, name)
				}
			}
		} else {
			entry.ScopeRef, entry.ScopeTargetName = resolveExportScope(entry.ScopeType, scopeID, groupRefs, tagRefs, serverRefs, groupNames, tagNames, serverNames)
		}
		if len(paramValsJSON) > 0 {
			if err := json.Unmarshal(paramValsJSON, &entry.ParameterValues); err != nil {
				return fmt.Errorf("decode runbook schedule %q parameterValues: %w", entry.Name, err)
			}
		}
		entry.Ref = fmt.Sprintf("sch-%d", len(payload.RunbookSchedules)+1)
		payload.RunbookSchedules = append(payload.RunbookSchedules, entry)
	}
	return scRows.Err()
}

const sqlExportEndpointProbes = `
	SELECT
		name, probe_type, target, server_id, group_id,
		interval_sec, timeout_ms, http_method, expected_status_min, expected_status_max,
		follow_redirects, tls_verify, tls_warn_days, tls_crit_days, sni_server_name, enabled
	FROM endpoint_probes
	ORDER BY id`

func (s *Store) exportProbes(ctx context.Context, payload *BundlePayload, groupRefs, serverRefs, groupNames, serverNames map[int64]string) error {
	rows, err := s.db.QueryContext(ctx, sqlExportEndpointProbes)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var entry ProbeEntry
		var serverID, groupID sql.NullInt64
		if err := rows.Scan(
			&entry.Name, &entry.ProbeType, &entry.Target, &serverID, &groupID,
			&entry.IntervalSec, &entry.TimeoutMS, &entry.HTTPMethod, &entry.ExpectedStatusMin, &entry.ExpectedStatusMax,
			&entry.FollowRedirects, &entry.TLSVerify, &entry.TLSWarnDays, &entry.TLSCritDays, &entry.SNIServerName, &entry.Enabled,
		); err != nil {
			return err
		}
		if serverID.Valid {
			if ref := serverRefs[serverID.Int64]; ref != "" {
				r := ref
				entry.ServerRef = &r
			}
			if name := serverNames[serverID.Int64]; name != "" {
				n := name
				entry.ServerTargetName = &n
			}
		}
		if groupID.Valid {
			if ref := groupRefs[groupID.Int64]; ref != "" {
				r := ref
				entry.GroupRef = &r
			}
			if name := groupNames[groupID.Int64]; name != "" {
				n := name
				entry.GroupTargetName = &n
			}
		}
		entry.Ref = fmt.Sprintf("prb-%d", len(payload.Probes)+1)
		payload.Probes = append(payload.Probes, entry)
	}
	return rows.Err()
}
