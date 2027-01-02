package backup

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"

	"suar/internal/alerts"
	"suar/internal/audit"
	"suar/internal/server"
	"suar/internal/vault"
)

type queryable interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

type hostPortKey struct {
	hostname string
	port     int
}

type scheduleKey struct {
	runbookID int64
	nameLower string
}

type existingSnapshot struct {
	groupsByKey        map[string]int64
	tagsByKey          map[string]int64
	sshKeysByName      map[string]int64
	serversByName      map[string]int64
	serversByHost      map[hostPortKey]int64
	channelsByName     map[string]int64
	rulesByName        map[string]int64
	routingRulesByName map[string]int64
	runbooksByName     map[string]int64
	schedulesByKey     map[scheduleKey]int64
	probesByName       map[string]int64
	watchlistExists    map[watchlistDBKey]struct{}
}

type watchlistDBKey struct {
	scopeType string
	targetID  int64
	runtime   string
	unitName  string
}

func loadExistingSnapshot(ctx context.Context, q queryable) (*existingSnapshot, error) {
	sn := &existingSnapshot{
		groupsByKey:        map[string]int64{},
		tagsByKey:          map[string]int64{},
		sshKeysByName:      map[string]int64{},
		serversByName:      map[string]int64{},
		serversByHost:      map[hostPortKey]int64{},
		channelsByName:     map[string]int64{},
		rulesByName:        map[string]int64{},
		routingRulesByName: map[string]int64{},
		runbooksByName:     map[string]int64{},
		schedulesByKey:     map[scheduleKey]int64{},
		probesByName:       map[string]int64{},
		watchlistExists:    map[watchlistDBKey]struct{}{},
	}

	if err := scanIDKey(ctx, q, `SELECT id, name_key FROM server_groups`, sn.groupsByKey); err != nil {
		return nil, err
	}
	if err := scanIDKey(ctx, q, `SELECT id, name_key FROM server_tags`, sn.tagsByKey); err != nil {
		return nil, err
	}
	if err := scanIDKey(ctx, q, `SELECT id, LOWER(name) FROM ssh_keys`, sn.sshKeysByName); err != nil {
		return nil, err
	}
	if err := scanIDKey(ctx, q, `SELECT id, name FROM alert_channels`, sn.channelsByName); err != nil {
		return nil, err
	}
	if err := scanIDKey(ctx, q, `SELECT id, name FROM alert_rules`, sn.rulesByName); err != nil {
		return nil, err
	}
	if err := scanIDKey(ctx, q, `SELECT id, name FROM alert_routing_rules`, sn.routingRulesByName); err != nil {
		return nil, err
	}
	if err := scanIDKey(ctx, q, `SELECT id, name FROM runbooks`, sn.runbooksByName); err != nil {
		return nil, err
	}
	if err := scanIDKey(ctx, q, `SELECT id, LOWER(name) FROM endpoint_probes`, sn.probesByName); err != nil {
		return nil, err
	}

	sRows, err := q.QueryContext(ctx, `SELECT id, LOWER(name), LOWER(hostname), port FROM servers`)
	if err != nil {
		return nil, err
	}
	defer sRows.Close()
	for sRows.Next() {
		var id, port int64
		var nm, hn string
		if err := sRows.Scan(&id, &nm, &hn, &port); err != nil {
			return nil, err
		}
		sn.serversByName[nm] = id
		sn.serversByHost[hostPortKey{hostname: hn, port: int(port)}] = id
	}
	if err := sRows.Err(); err != nil {
		return nil, err
	}

	scRows, err := q.QueryContext(ctx, `SELECT runbook_id, LOWER(name), id FROM runbook_schedules`)
	if err != nil {
		return nil, err
	}
	defer scRows.Close()
	for scRows.Next() {
		var rbID, id int64
		var nm string
		if err := scRows.Scan(&rbID, &nm, &id); err != nil {
			return nil, err
		}
		sn.schedulesByKey[scheduleKey{runbookID: rbID, nameLower: nm}] = id
	}
	if err := scRows.Err(); err != nil {
		return nil, err
	}

	wRows, err := q.QueryContext(ctx, `SELECT scope_type, target_id, runtime, unit_name FROM service_watchlist_items`)
	if err != nil {
		return nil, err
	}
	defer wRows.Close()
	for wRows.Next() {
		var k watchlistDBKey
		if err := wRows.Scan(&k.scopeType, &k.targetID, &k.runtime, &k.unitName); err != nil {
			return nil, err
		}
		sn.watchlistExists[k] = struct{}{}
	}
	return sn, wRows.Err()
}

func scanIDKey(ctx context.Context, q queryable, query string, dst map[string]int64) error {
	rows, err := q.QueryContext(ctx, query)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var key string
		if err := rows.Scan(&id, &key); err != nil {
			return err
		}
		dst[key] = id
	}
	return rows.Err()
}

func matchServerConflict(sn *existingSnapshot, s ServerEntry) (existingID int64, exists bool, split bool) {
	idByName, okName := sn.serversByName[strings.ToLower(s.Name)]
	idByHost, okHost := sn.serversByHost[hostPortKey{hostname: strings.ToLower(s.Hostname), port: s.Port}]
	if okName && okHost && idByName != idByHost {
		return 0, false, true
	}
	if okName {
		return idByName, true, false
	}
	if okHost {
		return idByHost, true, false
	}
	return 0, false, false
}

func applyPlanCount(mode ConflictMode, exists bool, create, update, skip *int) {
	if !exists {
		*create++
		return
	}
	if mode == ConflictModeOverwrite {
		*update++
	} else {
		*skip++
	}
}

// Preview decrypts rawBundle and computes a read-only dry-run plan against the
// current database without mutating any rows.
func (s *Store) Preview(ctx context.Context, rawBundle []byte, passphrase string, mode ConflictMode) (*PreviewResult, error) {
	if err := ValidateConflictMode(mode); err != nil {
		return nil, err
	}
	payload, err := OpenBundle(rawBundle, passphrase)
	if err != nil {
		return nil, err
	}
	sn, err := loadExistingSnapshot(ctx, s.db)
	if err != nil {
		return nil, err
	}

	res := &PreviewResult{
		SuarVersion: payload.SuarVersion,
		ExportedAt:  payload.ExportedAt,
		Selection:   payload.Selection,
		Counts: EntityCounts{
			ServerGroups:      len(payload.ServerGroups),
			ServerTags:        len(payload.ServerTags),
			SSHKeys:           len(payload.SSHKeys),
			Servers:           len(payload.Servers),
			WatchlistItems:    len(payload.WatchlistItems),
			AlertChannels:     len(payload.AlertChannels),
			AlertRules:        len(payload.AlertRules),
			AlertRoutingRules: len(payload.AlertRoutingRules),
			Runbooks:          len(payload.Runbooks),
			RunbookSchedules:  len(payload.RunbookSchedules),
			Probes:            len(payload.Probes),
		},
		Conflicts: []PreviewConflict{},
		Warnings:  []string{},
	}

	groupIDByRef := map[string]int64{}
	for _, g := range payload.ServerGroups {
		id, ok := sn.groupsByKey[nameKey(g.Name)]
		if ok {
			groupIDByRef[g.Ref] = id
			res.Conflicts = append(res.Conflicts, PreviewConflict{Kind: "server_group", Ref: g.Ref, Name: g.Name, Reason: "name_exists"})
		}
		applyPlanCount(mode, ok, &res.Create.ServerGroups, &res.Update.ServerGroups, &res.Skip.ServerGroups)
	}
	for _, t := range payload.ServerTags {
		_, ok := sn.tagsByKey[nameKey(t.Name)]
		if ok {
			res.Conflicts = append(res.Conflicts, PreviewConflict{Kind: "server_tag", Ref: t.Ref, Name: t.Name, Reason: "name_exists"})
		}
		applyPlanCount(mode, ok, &res.Create.ServerTags, &res.Update.ServerTags, &res.Skip.ServerTags)
	}
	for _, k := range payload.SSHKeys {
		_, ok := sn.sshKeysByName[strings.ToLower(k.Name)]
		if ok {
			res.Conflicts = append(res.Conflicts, PreviewConflict{Kind: "ssh_key", Ref: k.Ref, Name: k.Name, Reason: "name_exists"})
		}
		applyPlanCount(mode, ok, &res.Create.SSHKeys, &res.Update.SSHKeys, &res.Skip.SSHKeys)
	}
	serverIDByRef := map[string]int64{}
	for _, srv := range payload.Servers {
		id, exists, split := matchServerConflict(sn, srv)
		if split {
			res.Conflicts = append(res.Conflicts, PreviewConflict{Kind: "server", Ref: srv.Ref, Name: srv.Name, Reason: "split_conflict"})
			res.Warnings = append(res.Warnings, fmt.Sprintf("server %q matches one server by name and another by %s:%d", srv.Name, srv.Hostname, srv.Port))
			continue
		}
		if exists {
			serverIDByRef[srv.Ref] = id
			res.Conflicts = append(res.Conflicts, PreviewConflict{Kind: "server", Ref: srv.Ref, Name: srv.Name, Reason: "name_or_host_exists"})
		}
		applyPlanCount(mode, exists, &res.Create.Servers, &res.Update.Servers, &res.Skip.Servers)
	}
	for _, w := range payload.WatchlistItems {
		var targetID int64
		if w.ScopeType == "server" {
			targetID = serverIDByRef[w.TargetRef]
		} else {
			targetID = groupIDByRef[w.TargetRef]
		}
		_, exists := sn.watchlistExists[watchlistDBKey{scopeType: w.ScopeType, targetID: targetID, runtime: w.Runtime, unitName: w.UnitName}]
		applyPlanCount(mode, targetID > 0 && exists, &res.Create.WatchlistItems, &res.Update.WatchlistItems, &res.Skip.WatchlistItems)
	}
	for _, ch := range payload.AlertChannels {
		_, ok := sn.channelsByName[ch.Name]
		if ok {
			res.Conflicts = append(res.Conflicts, PreviewConflict{Kind: "alert_channel", Ref: ch.Ref, Name: ch.Name, Reason: "name_exists"})
		}
		applyPlanCount(mode, ok, &res.Create.AlertChannels, &res.Update.AlertChannels, &res.Skip.AlertChannels)
	}
	for _, r := range payload.AlertRules {
		_, ok := sn.rulesByName[r.Name]
		if ok {
			res.Conflicts = append(res.Conflicts, PreviewConflict{Kind: "alert_rule", Ref: r.Ref, Name: r.Name, Reason: "name_exists"})
		}
		if r.ScopeRef == nil && r.ScopeTargetName != nil && !previewTargetExists(sn, r.ScopeType, *r.ScopeTargetName) {
			res.Warnings = append(res.Warnings, fmt.Sprintf("alert rule %q targets missing %s %q", r.Name, r.ScopeType, *r.ScopeTargetName))
		}
		applyPlanCount(mode, ok, &res.Create.AlertRules, &res.Update.AlertRules, &res.Skip.AlertRules)
	}
	for _, rr := range payload.AlertRoutingRules {
		_, ok := sn.routingRulesByName[rr.Name]
		if ok {
			res.Conflicts = append(res.Conflicts, PreviewConflict{Kind: "alert_routing_rule", Ref: rr.Ref, Name: rr.Name, Reason: "name_exists"})
		}
		applyPlanCount(mode, ok, &res.Create.AlertRoutingRules, &res.Update.AlertRoutingRules, &res.Skip.AlertRoutingRules)
	}
	rbIDByRef := map[string]int64{}
	for _, rb := range payload.Runbooks {
		id, ok := sn.runbooksByName[rb.Name]
		if ok {
			rbIDByRef[rb.Ref] = id
			res.Conflicts = append(res.Conflicts, PreviewConflict{Kind: "runbook", Ref: rb.Ref, Name: rb.Name, Reason: "name_exists"})
		}
		if rb.DefaultScopeRef == nil && rb.ScopeTargetName != nil && !previewTargetExists(sn, rb.DefaultScopeType, *rb.ScopeTargetName) {
			res.Warnings = append(res.Warnings, fmt.Sprintf("runbook %q targets missing %s %q", rb.Name, rb.DefaultScopeType, *rb.ScopeTargetName))
		}
		applyPlanCount(mode, ok, &res.Create.Runbooks, &res.Update.Runbooks, &res.Skip.Runbooks)
	}
	for _, sc := range payload.RunbookSchedules {
		rbID := rbIDByRef[sc.RunbookRef]
		_, ok := sn.schedulesByKey[scheduleKey{runbookID: rbID, nameLower: strings.ToLower(sc.Name)}]
		exists := rbID > 0 && ok
		if exists {
			res.Conflicts = append(res.Conflicts, PreviewConflict{Kind: "runbook_schedule", Ref: sc.Ref, Name: sc.Name, Reason: "name_exists"})
		}
		if sc.ScopeRef == nil && sc.ScopeTargetName != nil && !previewTargetExists(sn, sc.ScopeType, *sc.ScopeTargetName) {
			res.Warnings = append(res.Warnings, fmt.Sprintf("runbook schedule %q targets missing %s %q", sc.Name, sc.ScopeType, *sc.ScopeTargetName))
		}
		applyPlanCount(mode, exists, &res.Create.RunbookSchedules, &res.Update.RunbookSchedules, &res.Skip.RunbookSchedules)
	}
	for _, pr := range payload.Probes {
		_, ok := sn.probesByName[strings.ToLower(pr.Name)]
		if ok {
			res.Conflicts = append(res.Conflicts, PreviewConflict{Kind: "probe", Ref: pr.Ref, Name: pr.Name, Reason: "name_exists"})
		}
		if pr.ServerRef == nil && pr.ServerTargetName != nil && !previewTargetExists(sn, "server", *pr.ServerTargetName) {
			res.Warnings = append(res.Warnings, fmt.Sprintf("probe %q targets missing server %q (will restore standalone)", pr.Name, *pr.ServerTargetName))
		}
		if pr.GroupRef == nil && pr.GroupTargetName != nil && !previewTargetExists(sn, "group", *pr.GroupTargetName) {
			res.Warnings = append(res.Warnings, fmt.Sprintf("probe %q targets missing group %q (will restore standalone)", pr.Name, *pr.GroupTargetName))
		}
		applyPlanCount(mode, ok, &res.Create.Probes, &res.Update.Probes, &res.Skip.Probes)
	}

	return res, nil
}

func previewTargetExists(sn *existingSnapshot, scopeType, targetName string) bool {
	switch scopeType {
	case "group":
		_, ok := sn.groupsByKey[nameKey(targetName)]
		return ok
	case "tag":
		_, ok := sn.tagsByKey[nameKey(targetName)]
		return ok
	case "server":
		_, ok := sn.serversByName[strings.ToLower(targetName)]
		return ok
	default:
		return true
	}
}

// Restore decrypts rawBundle and applies it inside a single atomic PostgreSQL
// transaction, re-encrypting every secret with the destination vault and writing
// a fail-closed audit event.
func (s *Store) Restore(ctx context.Context, rawBundle []byte, passphrase string, mode ConflictMode, actor Actor) (*RestoreResult, error) {
	if s.audit == nil {
		return nil, ErrAuditUnavailable
	}
	if err := ValidateConflictMode(mode); err != nil {
		return nil, err
	}
	payload, err := OpenBundle(rawBundle, passphrase)
	if err != nil {
		return nil, err
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	sn, err := loadExistingSnapshot(ctx, tx)
	if err != nil {
		return nil, err
	}

	now := s.clock()
	res := &RestoreResult{Mode: mode, Warnings: []string{}}
	groupRefToID := map[string]int64{}
	tagRefToID := map[string]int64{}
	sshKeyRefToID := map[string]int64{}
	serverRefToID := map[string]int64{}
	channelRefToID := map[string]int64{}
	runbookRefToID := map[string]int64{}

	// 1. Groups & Tags
	for _, g := range payload.ServerGroups {
		id, err := s.restoreGroup(ctx, tx, sn, g, mode, now, res)
		if err != nil {
			return nil, err
		}
		groupRefToID[g.Ref] = id
	}
	for _, t := range payload.ServerTags {
		id, err := s.restoreTag(ctx, tx, sn, t, mode, now, res)
		if err != nil {
			return nil, err
		}
		tagRefToID[t.Ref] = id
	}

	// 2. SSH Keys
	for _, k := range payload.SSHKeys {
		id, err := s.restoreSSHKey(ctx, tx, sn, k, mode, actor.UserID, now, res)
		if err != nil {
			return nil, err
		}
		sshKeyRefToID[k.Ref] = id
	}

	// 3. Servers phase 1 (metadata, re-encrypted credentials, memberships)
	for _, srv := range payload.Servers {
		id, err := s.restoreServer(ctx, tx, sn, srv, mode, sshKeyRefToID, groupRefToID, tagRefToID, now, res)
		if err != nil {
			return nil, err
		}
		serverRefToID[srv.Ref] = id
	}

	// 4. Servers phase 2 (jump host chains)
	for _, srv := range payload.Servers {
		if len(srv.JumpHostRefs) == 0 {
			continue
		}
		sid := serverRefToID[srv.Ref]
		if existingID, exists, _ := matchServerConflict(sn, srv); exists && mode == ConflictModeSkip {
			_ = existingID
			continue
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM server_jump_hosts WHERE server_id = $1`, sid); err != nil {
			return nil, err
		}
		for i, hopRef := range srv.JumpHostRefs {
			jid := serverRefToID[hopRef]
			if _, err := tx.ExecContext(ctx,
				`INSERT INTO server_jump_hosts (server_id, jump_host_id, position) VALUES ($1, $2, $3)`,
				sid, jid, i+1); err != nil {
				return nil, err
			}
		}
		firstHopID := serverRefToID[srv.JumpHostRefs[0]]
		if _, err := tx.ExecContext(ctx, `UPDATE servers SET jump_host_id = $1 WHERE id = $2`, firstHopID, sid); err != nil {
			return nil, err
		}
	}

	// 5. Watchlists
	for _, w := range payload.WatchlistItems {
		if err := s.restoreWatchlistItem(ctx, tx, sn, w, mode, serverRefToID, groupRefToID, now, res); err != nil {
			return nil, err
		}
	}

	// 6. Alert Channels
	for _, ch := range payload.AlertChannels {
		id, err := s.restoreAlertChannel(ctx, tx, sn, ch, mode, actor.UserID, now, res)
		if err != nil {
			return nil, err
		}
		channelRefToID[ch.Ref] = id
	}

	// 7. Alert Rules & Routing Rules
	for _, r := range payload.AlertRules {
		if err := s.restoreAlertRule(ctx, tx, sn, r, mode, actor.UserID, now, groupRefToID, tagRefToID, serverRefToID, channelRefToID, res); err != nil {
			return nil, err
		}
	}
	for _, rr := range payload.AlertRoutingRules {
		if err := s.restoreAlertRoutingRule(ctx, tx, sn, rr, mode, actor.UserID, now, groupRefToID, channelRefToID, res); err != nil {
			return nil, err
		}
	}

	// 8. Runbooks & Schedules
	for _, rb := range payload.Runbooks {
		id, err := s.restoreRunbook(ctx, tx, sn, rb, mode, actor.UserID, now, groupRefToID, tagRefToID, serverRefToID, res)
		if err != nil {
			return nil, err
		}
		runbookRefToID[rb.Ref] = id
	}
	for _, sc := range payload.RunbookSchedules {
		if err := s.restoreRunbookSchedule(ctx, tx, sn, sc, mode, actor.UserID, now, runbookRefToID, groupRefToID, tagRefToID, serverRefToID, res); err != nil {
			return nil, err
		}
	}
	for _, pr := range payload.Probes {
		if err := s.restoreProbe(ctx, tx, sn, pr, mode, now, groupRefToID, serverRefToID, res); err != nil {
			return nil, err
		}
	}

	// 9. Fail-closed transactional audit event (no secrets/passphrases).
	if err := s.audit.InsertTx(ctx, tx, audit.Event{
		UserID:        actor.UserID,
		Action:        ActionBackupRestored,
		ResourceType:  ResourceTypeBackup,
		Outcome:       audit.OutcomeSuccess,
		CorrelationID: actor.CorrelationID,
		Source:        sourceOrDefault(actor.Source),
		Metadata: map[string]any{
			"mode":     mode,
			"created":  res.Created,
			"updated":  res.Updated,
			"skipped":  res.Skipped,
			"warnings": len(res.Warnings),
		},
		CreatedAt: now,
	}); err != nil {
		return nil, fmt.Errorf("%w: record restore audit event: %v", ErrAuditUnavailable, err)
	}

	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return res, nil
}

func (s *Store) restoreGroup(ctx context.Context, tx *sql.Tx, sn *existingSnapshot, g GroupEntry, mode ConflictMode, now interface{}, res *RestoreResult) (int64, error) {
	key := nameKey(g.Name)
	if id, ok := sn.groupsByKey[key]; ok {
		if mode == ConflictModeSkip {
			res.Skipped.ServerGroups++
			return id, nil
		}
		if _, err := tx.ExecContext(ctx,
			`UPDATE server_groups SET name = $1, description = $2, updated_at = $3 WHERE id = $4`,
			g.Name, g.Description, now, id); err != nil {
			return 0, err
		}
		res.Updated.ServerGroups++
		return id, nil
	}
	var id int64
	if err := tx.QueryRowContext(ctx,
		`INSERT INTO server_groups (name, name_key, description, created_at, updated_at) VALUES ($1, $2, $3, $4, $4) RETURNING id`,
		g.Name, key, g.Description, now).Scan(&id); err != nil {
		return 0, err
	}
	res.Created.ServerGroups++
	return id, nil
}

func (s *Store) restoreTag(ctx context.Context, tx *sql.Tx, sn *existingSnapshot, t TagEntry, mode ConflictMode, now interface{}, res *RestoreResult) (int64, error) {
	key := nameKey(t.Name)
	if id, ok := sn.tagsByKey[key]; ok {
		if mode == ConflictModeSkip {
			res.Skipped.ServerTags++
			return id, nil
		}
		if _, err := tx.ExecContext(ctx, `UPDATE server_tags SET name = $1 WHERE id = $2`, t.Name, id); err != nil {
			return 0, err
		}
		res.Updated.ServerTags++
		return id, nil
	}
	var id int64
	if err := tx.QueryRowContext(ctx,
		`INSERT INTO server_tags (name, name_key, created_at) VALUES ($1, $2, $3) RETURNING id`,
		t.Name, key, now).Scan(&id); err != nil {
		return 0, err
	}
	res.Created.ServerTags++
	return id, nil
}

func (s *Store) restoreSSHKey(ctx context.Context, tx *sql.Tx, sn *existingSnapshot, k SSHKeyEntry, mode ConflictMode, actorID *int64, now interface{}, res *RestoreResult) (int64, error) {
	existingID, exists := sn.sshKeysByName[strings.ToLower(k.Name)]
	if exists && mode == ConflictModeSkip {
		res.Skipped.SSHKeys++
		return existingID, nil
	}
	if err := s.requireVault(); err != nil {
		return 0, err
	}
	var id int64
	if exists {
		id = existingID
		if _, err := tx.ExecContext(ctx,
			`UPDATE ssh_keys SET name = $1, description = $2, key_type = $3, fingerprint_sha256 = $4, public_key = $5, has_passphrase = $6, updated_by = $7, updated_at = $8 WHERE id = $9`,
			k.Name, k.Description, k.KeyType, k.FingerprintSHA256, k.PublicKey, k.HasPassphrase, actorID, now, id); err != nil {
			return 0, err
		}
		res.Updated.SSHKeys++
	} else {
		if err := tx.QueryRowContext(ctx,
			`INSERT INTO ssh_keys (name, description, key_type, fingerprint_sha256, public_key, encrypted_private_key, has_passphrase, created_by, updated_by, created_at, updated_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $8, $9, $9) RETURNING id`,
			k.Name, k.Description, k.KeyType, k.FingerprintSHA256, k.PublicKey, []byte{}, k.HasPassphrase, actorID, now).Scan(&id); err != nil {
			return 0, err
		}
		res.Created.SSHKeys++
	}

	encPriv, err := s.vault.Encrypt([]byte(k.PrivateKey), sshKeyPrivateAAD(id))
	if err != nil {
		return 0, fmt.Errorf("encrypt ssh key %q: %w", k.Name, vault.ErrDecrypt)
	}
	var encPass []byte
	if k.Passphrase != "" {
		sealed, err := s.vault.Encrypt([]byte(k.Passphrase), sshKeyPassphraseAAD(id))
		if err != nil {
			return 0, fmt.Errorf("encrypt ssh key passphrase %q: %w", k.Name, vault.ErrDecrypt)
		}
		encPass = []byte(sealed)
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE ssh_keys SET encrypted_private_key = $1, encrypted_passphrase = $2 WHERE id = $3`,
		[]byte(encPriv), encPass, id); err != nil {
		return 0, err
	}
	return id, nil
}

func (s *Store) restoreServer(ctx context.Context, tx *sql.Tx, sn *existingSnapshot, srv ServerEntry, mode ConflictMode, sshKeyRefToID, groupRefToID, tagRefToID map[string]int64, now interface{}, res *RestoreResult) (int64, error) {
	existingID, exists, split := matchServerConflict(sn, srv)
	if split {
		return 0, fmt.Errorf("%w: server %q (%s:%d)", ErrSplitConflict, srv.Name, srv.Hostname, srv.Port)
	}
	if exists && mode == ConflictModeSkip {
		res.Skipped.Servers++
		return existingID, nil
	}

	var sshKeyID *int64
	if srv.AuthMethod == server.AuthMethodVaultKey {
		kid := sshKeyRefToID[srv.SSHKeyRef]
		sshKeyID = &kid
	}

	var id int64
	if exists {
		id = existingID
		if _, err := tx.ExecContext(ctx,
			`UPDATE servers SET name = $1, hostname = $2, port = $3, username = $4, auth_method = $5, ssh_key_id = $6, credential_ciphertext = NULL, host_key = $7, power_mode = $8, idle_watts = $9, max_watts = $10, hidden_from_fleet = $11, watchlist_mode = $12, updated_at = $13 WHERE id = $14`,
			srv.Name, srv.Hostname, srv.Port, srv.Username, srv.AuthMethod, sshKeyID, srv.HostKey,
			srv.PowerMode, srv.IdleWatts, srv.MaxWatts, srv.HiddenFromFleet, srv.WatchlistMode, now, id); err != nil {
			return 0, err
		}
		res.Updated.Servers++
	} else {
		if err := tx.QueryRowContext(ctx,
			`INSERT INTO servers (name, hostname, port, username, auth_method, ssh_key_id, host_key, power_mode, idle_watts, max_watts, hidden_from_fleet, watchlist_mode, created_at, updated_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $13) RETURNING id`,
			srv.Name, srv.Hostname, srv.Port, srv.Username, srv.AuthMethod, sshKeyID, srv.HostKey,
			srv.PowerMode, srv.IdleWatts, srv.MaxWatts, srv.HiddenFromFleet, srv.WatchlistMode, now).Scan(&id); err != nil {
			return 0, err
		}
		res.Created.Servers++
	}

	if srv.AuthMethod != server.AuthMethodVaultKey && srv.Credential != "" {
		if err := s.requireVault(); err != nil {
			return 0, err
		}
		cp := server.CredentialPayload{Version: server.PayloadVersion, Type: srv.AuthMethod}
		if srv.AuthMethod == server.AuthMethodPassword {
			cp.Password = srv.Credential
		} else {
			cp.PrivateKeyPEM = srv.Credential
			cp.Passphrase = srv.CredentialPassphrase
		}
		raw, err := json.Marshal(cp)
		if err != nil {
			return 0, err
		}
		sealed, err := s.vault.Encrypt(raw, serverCredentialAAD(id))
		if err != nil {
			return 0, fmt.Errorf("encrypt server %q credential: %w", srv.Name, err)
		}
		if _, err := tx.ExecContext(ctx, `UPDATE servers SET credential_ciphertext = $1 WHERE id = $2`, sealed, id); err != nil {
			return 0, err
		}
	}

	if _, err := tx.ExecContext(ctx, `DELETE FROM server_group_members WHERE server_id = $1`, id); err != nil {
		return 0, err
	}
	for _, gRef := range srv.GroupRefs {
		if gid, ok := groupRefToID[gRef]; ok {
			if _, err := tx.ExecContext(ctx, `INSERT INTO server_group_members (server_id, group_id) VALUES ($1, $2) ON CONFLICT DO NOTHING`, id, gid); err != nil {
				return 0, err
			}
		}
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM server_tag_members WHERE server_id = $1`, id); err != nil {
		return 0, err
	}
	for _, tRef := range srv.TagRefs {
		if tid, ok := tagRefToID[tRef]; ok {
			if _, err := tx.ExecContext(ctx, `INSERT INTO server_tag_members (server_id, tag_id) VALUES ($1, $2) ON CONFLICT DO NOTHING`, id, tid); err != nil {
				return 0, err
			}
		}
	}
	return id, nil
}

func (s *Store) restoreWatchlistItem(ctx context.Context, tx *sql.Tx, sn *existingSnapshot, w WatchlistEntry, mode ConflictMode, serverRefToID, groupRefToID map[string]int64, now interface{}, res *RestoreResult) error {
	var targetID int64
	if w.ScopeType == "server" {
		targetID = serverRefToID[w.TargetRef]
	} else {
		targetID = groupRefToID[w.TargetRef]
	}
	if targetID <= 0 {
		return nil
	}
	key := watchlistDBKey{scopeType: w.ScopeType, targetID: targetID, runtime: w.Runtime, unitName: w.UnitName}
	if _, exists := sn.watchlistExists[key]; exists {
		if mode == ConflictModeSkip {
			res.Skipped.WatchlistItems++
			return nil
		}
		if _, err := tx.ExecContext(ctx,
			`UPDATE service_watchlist_items SET display_name = $1, enabled = $2, updated_at = $3 WHERE scope_type = $4 AND target_id = $5 AND runtime = $6 AND unit_name = $7`,
			w.DisplayName, w.Enabled, now, w.ScopeType, targetID, w.Runtime, w.UnitName); err != nil {
			return err
		}
		res.Updated.WatchlistItems++
		return nil
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO service_watchlist_items (scope_type, target_id, runtime, unit_name, display_name, enabled, created_at, updated_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $7)`,
		w.ScopeType, targetID, w.Runtime, w.UnitName, w.DisplayName, w.Enabled, now); err != nil {
		return err
	}
	res.Created.WatchlistItems++
	return nil
}

func (s *Store) restoreAlertChannel(ctx context.Context, tx *sql.Tx, sn *existingSnapshot, ch AlertChannelEntry, mode ConflictMode, actorID *int64, now interface{}, res *RestoreResult) (int64, error) {
	if existingID, ok := sn.channelsByName[ch.Name]; ok && mode == ConflictModeSkip {
		res.Skipped.AlertChannels++
		return existingID, nil
	}
	if err := s.requireVault(); err != nil {
		return 0, err
	}
	cfg := alerts.ChannelSecretConfig{
		BotToken:          ch.Config.BotToken,
		ChatID:            ch.Config.ChatID,
		URL:               ch.Config.URL,
		Secret:            ch.Config.Secret,
		CustomHeaderName:  ch.Config.CustomHeaderName,
		CustomHeaderValue: ch.Config.CustomHeaderValue,
		NtfyServerURL:     ch.Config.NtfyServerURL,
		NtfyTopic:         ch.Config.NtfyTopic,
		NtfyAuthMode:      ch.Config.NtfyAuthMode,
		NtfyUsername:      ch.Config.NtfyUsername,
		NtfySecret:        ch.Config.NtfySecret,
		SMTPHost:          ch.Config.SMTPHost,
		SMTPPort:          ch.Config.SMTPPort,
		SMTPTLSMode:       ch.Config.SMTPTLSMode,
		SMTPUsername:      ch.Config.SMTPUsername,
		SMTPPassword:      ch.Config.SMTPPassword,
		SMTPFromAddress:   ch.Config.SMTPFromAddress,
		SMTPToAddresses:   ch.Config.SMTPToAddresses,
		SMTPSubjectPrefix: ch.Config.SMTPSubjectPrefix,
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		return 0, err
	}
	sealed, err := s.vault.Encrypt(raw, alertChannelAAD(ch.Kind))
	if err != nil {
		return 0, fmt.Errorf("encrypt alert channel %q: %w", ch.Name, err)
	}
	hint := channelTargetHint(ch.Kind, cfg)

	if existingID, ok := sn.channelsByName[ch.Name]; ok {
		if _, err := tx.ExecContext(ctx,
			`UPDATE alert_channels SET kind = $1, enabled = $2, encrypted_config = $3, target_hint = $4, updated_at = $5 WHERE id = $6`,
			ch.Kind, ch.Enabled, []byte(sealed), hint, now, existingID); err != nil {
			return 0, err
		}
		res.Updated.AlertChannels++
		return existingID, nil
	}
	var id int64
	if err := tx.QueryRowContext(ctx,
		`INSERT INTO alert_channels (name, kind, enabled, encrypted_config, target_hint, created_by, created_at, updated_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $7) RETURNING id`,
		ch.Name, ch.Kind, ch.Enabled, []byte(sealed), hint, actorID, now).Scan(&id); err != nil {
		return 0, err
	}
	res.Created.AlertChannels++
	return id, nil
}

func (s *Store) restoreAlertRoutingRule(ctx context.Context, tx *sql.Tx, sn *existingSnapshot, rr AlertRoutingRuleEntry, mode ConflictMode, actorID *int64, now interface{}, groupRefToID, channelRefToID map[string]int64, res *RestoreResult) error {
	if _, ok := sn.routingRulesByName[rr.Name]; ok && mode == ConflictModeSkip {
		res.Skipped.AlertRoutingRules++
		return nil
	}
	chID, ok := channelRefToID[rr.ChannelRef]
	if !ok || chID <= 0 {
		res.Warnings = append(res.Warnings, fmt.Sprintf("alert routing rule %q skipped: missing channel ref %q", rr.Name, rr.ChannelRef))
		res.Skipped.AlertRoutingRules++
		return nil
	}
	var groupID *int64
	if rr.GroupRef != nil && *rr.GroupRef != "" {
		if gid, ok := groupRefToID[*rr.GroupRef]; ok && gid > 0 {
			v := gid
			groupID = &v
		}
	} else if rr.GroupTargetName != nil && *rr.GroupTargetName != "" {
		if gid, ok := sn.groupsByKey[nameKey(*rr.GroupTargetName)]; ok && gid > 0 {
			v := gid
			groupID = &v
		}
	}
	sevs := rr.Severities
	if sevs == nil {
		sevs = []string{}
	}
	if existingID, ok := sn.routingRulesByName[rr.Name]; ok {
		if _, err := tx.ExecContext(ctx, `
			UPDATE alert_routing_rules
			SET enabled = $1, priority = $2, channel_id = $3, severities = $4,
			    group_id = $5, stop_on_match = $6, updated_at = $7
			WHERE id = $8`,
			rr.Enabled, rr.Priority, chID, sevs, groupID, rr.StopOnMatch, now, existingID,
		); err != nil {
			return err
		}
		res.Updated.AlertRoutingRules++
		return nil
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO alert_routing_rules (name, enabled, priority, channel_id, severities, group_id, stop_on_match, created_by, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $9)`,
		rr.Name, rr.Enabled, rr.Priority, chID, sevs, groupID, rr.StopOnMatch, actorID, now,
	); err != nil {
		return err
	}
	res.Created.AlertRoutingRules++
	return nil
}

func resolveRestoreScopeID(sn *existingSnapshot, owner, scopeType string, scopeRef, scopeTargetName *string, groupRefToID, tagRefToID, serverRefToID map[string]int64, res *RestoreResult) *int64 {
	if scopeType == "all" || scopeType == "custom" {
		return nil
	}
	if scopeRef != nil && *scopeRef != "" {
		var id int64
		switch scopeType {
		case "group":
			id = groupRefToID[*scopeRef]
		case "tag":
			id = tagRefToID[*scopeRef]
		case "server":
			id = serverRefToID[*scopeRef]
		}
		if id > 0 {
			return &id
		}
	}
	if scopeTargetName != nil && strings.TrimSpace(*scopeTargetName) != "" {
		var id int64
		var ok bool
		switch scopeType {
		case "group":
			id, ok = sn.groupsByKey[nameKey(*scopeTargetName)]
		case "tag":
			id, ok = sn.tagsByKey[nameKey(*scopeTargetName)]
		case "server":
			id, ok = sn.serversByName[strings.ToLower(*scopeTargetName)]
		}
		if ok {
			return &id
		}
		res.Warnings = append(res.Warnings, fmt.Sprintf("%s targets missing %s %q", owner, scopeType, *scopeTargetName))
	}
	return nil
}

func (s *Store) restoreAlertRule(ctx context.Context, tx *sql.Tx, sn *existingSnapshot, r AlertRuleEntry, mode ConflictMode, actorID *int64, now interface{}, groupRefToID, tagRefToID, serverRefToID, channelRefToID map[string]int64, res *RestoreResult) error {
	existingID, exists := sn.rulesByName[r.Name]
	if exists && mode == ConflictModeSkip {
		res.Skipped.AlertRules++
		return nil
	}
	scopeID := resolveRestoreScopeID(sn, "alert rule "+r.Name, r.ScopeType, r.ScopeRef, r.ScopeTargetName, groupRefToID, tagRefToID, serverRefToID, res)
	var id int64
	if exists {
		id = existingID
		if _, err := tx.ExecContext(ctx,
			`UPDATE alert_rules SET enabled = $1, severity = $2, condition = $3, threshold = $4, consecutive_samples = $5, cooldown_minutes = $6, notify_on_resolve = $7, scope_type = $8, scope_id = $9, updated_at = $10 WHERE id = $11`,
			r.Enabled, r.Severity, r.Condition, r.Threshold, r.ConsecutiveSamples, r.CooldownMinutes, r.NotifyOnResolve, r.ScopeType, scopeID, now, id); err != nil {
			return err
		}
		res.Updated.AlertRules++
	} else {
		if err := tx.QueryRowContext(ctx,
			`INSERT INTO alert_rules (name, enabled, severity, condition, threshold, consecutive_samples, cooldown_minutes, notify_on_resolve, scope_type, scope_id, created_by, created_at, updated_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $12) RETURNING id`,
			r.Name, r.Enabled, r.Severity, r.Condition, r.Threshold, r.ConsecutiveSamples, r.CooldownMinutes, r.NotifyOnResolve, r.ScopeType, scopeID, actorID, now).Scan(&id); err != nil {
			return err
		}
		res.Created.AlertRules++
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM alert_rule_channels WHERE rule_id = $1`, id); err != nil {
		return err
	}
	for _, chRef := range r.ChannelRefs {
		if cid, ok := channelRefToID[chRef]; ok {
			if _, err := tx.ExecContext(ctx, `INSERT INTO alert_rule_channels (rule_id, channel_id) VALUES ($1, $2) ON CONFLICT DO NOTHING`, id, cid); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *Store) restoreRunbook(ctx context.Context, tx *sql.Tx, sn *existingSnapshot, rb RunbookEntry, mode ConflictMode, actorID *int64, now interface{}, groupRefToID, tagRefToID, serverRefToID map[string]int64, res *RestoreResult) (int64, error) {
	if existingID, ok := sn.runbooksByName[rb.Name]; ok && mode == ConflictModeSkip {
		res.Skipped.Runbooks++
		return existingID, nil
	}
	params := rb.Parameters
	if params == nil {
		params = []RunbookParamEntry{}
	}
	paramsJSON, err := json.Marshal(params)
	if err != nil {
		return 0, err
	}
	scopeID := resolveRestoreScopeID(sn, "runbook "+rb.Name, rb.DefaultScopeType, rb.DefaultScopeRef, rb.ScopeTargetName, groupRefToID, tagRefToID, serverRefToID, res)
	if existingID, ok := sn.runbooksByName[rb.Name]; ok {
		if _, err := tx.ExecContext(ctx,
			`UPDATE runbooks SET description = $1, script = $2, interpreter = $3, timeout_seconds = $4, max_concurrency = $5, default_scope_type = $6, default_scope_id = $7, parameters = $8, mcp_allowed = $9, updated_by = $10, updated_at = $11 WHERE id = $12`,
			rb.Description, rb.Script, rb.Interpreter, rb.TimeoutSeconds, rb.MaxConcurrency, rb.DefaultScopeType, scopeID, paramsJSON, rb.MCPAllowed, actorID, now, existingID); err != nil {
			return 0, err
		}
		res.Updated.Runbooks++
		return existingID, nil
	}
	var id int64
	if err := tx.QueryRowContext(ctx,
		`INSERT INTO runbooks (name, description, script, interpreter, timeout_seconds, max_concurrency, default_scope_type, default_scope_id, parameters, mcp_allowed, created_by, updated_by, created_at, updated_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $11, $12, $12) RETURNING id`,
		rb.Name, rb.Description, rb.Script, rb.Interpreter, rb.TimeoutSeconds, rb.MaxConcurrency, rb.DefaultScopeType, scopeID, paramsJSON, rb.MCPAllowed, actorID, now).Scan(&id); err != nil {
		return 0, err
	}
	res.Created.Runbooks++
	return id, nil
}

func (s *Store) restoreRunbookSchedule(ctx context.Context, tx *sql.Tx, sn *existingSnapshot, sc RunbookScheduleEntry, mode ConflictMode, actorID *int64, now interface{}, runbookRefToID, groupRefToID, tagRefToID, serverRefToID map[string]int64, res *RestoreResult) error {
	rbID := runbookRefToID[sc.RunbookRef]
	key := scheduleKey{runbookID: rbID, nameLower: strings.ToLower(sc.Name)}
	existingID, exists := sn.schedulesByKey[key]
	if exists && mode == ConflictModeSkip {
		res.Skipped.RunbookSchedules++
		return nil
	}
	scopeID := resolveRestoreScopeID(sn, "runbook schedule "+sc.Name, sc.ScopeType, sc.ScopeRef, sc.ScopeTargetName, groupRefToID, tagRefToID, serverRefToID, res)
	serverIDs := make([]int64, 0, len(sc.ServerRefs))
	if sc.ScopeType == "custom" {
		for _, sRef := range sc.ServerRefs {
			if sid := serverRefToID[sRef]; sid > 0 {
				serverIDs = append(serverIDs, sid)
			}
		}
		if len(serverIDs) == 0 && len(sc.ServerTargetNames) > 0 {
			for _, name := range sc.ServerTargetNames {
				if sid, ok := sn.serversByName[strings.ToLower(name)]; ok {
					serverIDs = append(serverIDs, sid)
				}
			}
		}
	}
	pVals := sc.ParameterValues
	if pVals == nil {
		pVals = map[string]string{}
	}
	pValsJSON, err := json.Marshal(pVals)
	if err != nil {
		return err
	}
	if exists {
		if _, err := tx.ExecContext(ctx,
			`UPDATE runbook_schedules SET name = $1, enabled = $2, schedule_type = $3, cron_expr = $4, run_at = $5, timezone = $6, scope_mode = $7, scope_type = $8, scope_id = $9, server_ids = $10, parameter_values = $11, overlap_policy = $12, misfire_policy = $13, timeout_seconds = $14, updated_by = $15, updated_at = $16 WHERE id = $17`,
			sc.Name, sc.Enabled, sc.ScheduleType, sc.CronExpr, sc.RunAt, sc.Timezone, sc.ScopeMode, sc.ScopeType, scopeID, serverIDs, pValsJSON, sc.OverlapPolicy, sc.MisfirePolicy, sc.TimeoutSeconds, actorID, now, existingID); err != nil {
			return err
		}
		res.Updated.RunbookSchedules++
		return nil
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO runbook_schedules (name, runbook_id, enabled, schedule_type, cron_expr, run_at, timezone, scope_mode, scope_type, scope_id, server_ids, parameter_values, overlap_policy, misfire_policy, timeout_seconds, created_by, updated_by, created_at, updated_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $16, $17, $17)`,
		sc.Name, rbID, sc.Enabled, sc.ScheduleType, sc.CronExpr, sc.RunAt, sc.Timezone, sc.ScopeMode, sc.ScopeType, scopeID, serverIDs, pValsJSON, sc.OverlapPolicy, sc.MisfirePolicy, sc.TimeoutSeconds, actorID, now); err != nil {
		return err
	}
	res.Created.RunbookSchedules++
	return nil
}

const sqlUpdateRestoredProbe = `
	UPDATE endpoint_probes
	SET
		name = $1,
		probe_type = $2,
		target = $3,
		server_id = $4,
		group_id = $5,
		interval_sec = $6,
		timeout_ms = $7,
		http_method = $8,
		expected_status_min = $9,
		expected_status_max = $10,
		follow_redirects = $11,
		tls_verify = $12,
		tls_warn_days = $13,
		tls_crit_days = $14,
		sni_server_name = $15,
		enabled = $16,
		last_status = 'unknown',
		last_checked_at = NULL,
		last_latency_ms = NULL,
		last_http_status = NULL,
		last_tls_not_after = NULL,
		last_error_code = '',
		last_error_message = '',
		updated_at = $17
	WHERE id = $18`

const sqlInsertRestoredProbe = `
	INSERT INTO endpoint_probes (
		name, probe_type, target, server_id, group_id,
		interval_sec, timeout_ms, http_method, expected_status_min, expected_status_max,
		follow_redirects, tls_verify, tls_warn_days, tls_crit_days, sni_server_name,
		enabled, created_at, updated_at
	) VALUES (
		$1, $2, $3, $4, $5,
		$6, $7, $8, $9, $10,
		$11, $12, $13, $14, $15,
		$16, $17, $17
	)`

func (s *Store) restoreProbe(ctx context.Context, tx *sql.Tx, sn *existingSnapshot, pr ProbeEntry, mode ConflictMode, now interface{}, groupRefToID, serverRefToID map[string]int64, res *RestoreResult) error {
	existingID, exists := sn.probesByName[strings.ToLower(pr.Name)]
	if exists && mode == ConflictModeSkip {
		res.Skipped.Probes++
		return nil
	}

	var serverID, groupID *int64
	if pr.ServerRef != nil && *pr.ServerRef != "" {
		if id := serverRefToID[*pr.ServerRef]; id > 0 {
			serverID = &id
		}
	}
	if serverID == nil && pr.ServerTargetName != nil && strings.TrimSpace(*pr.ServerTargetName) != "" {
		if id, ok := sn.serversByName[strings.ToLower(*pr.ServerTargetName)]; ok {
			serverID = &id
		} else {
			res.Warnings = append(res.Warnings, fmt.Sprintf("probe %q targets missing server %q (restored standalone)", pr.Name, *pr.ServerTargetName))
		}
	}
	if serverID == nil {
		if pr.GroupRef != nil && *pr.GroupRef != "" {
			if id := groupRefToID[*pr.GroupRef]; id > 0 {
				groupID = &id
			}
		}
		if groupID == nil && pr.GroupTargetName != nil && strings.TrimSpace(*pr.GroupTargetName) != "" {
			if id, ok := sn.groupsByKey[nameKey(*pr.GroupTargetName)]; ok {
				groupID = &id
			} else {
				res.Warnings = append(res.Warnings, fmt.Sprintf("probe %q targets missing group %q (restored standalone)", pr.Name, *pr.GroupTargetName))
			}
		}
	}

	if exists {
		if _, err := tx.ExecContext(
			ctx, sqlUpdateRestoredProbe,
			pr.Name, pr.ProbeType, pr.Target, serverID, groupID,
			pr.IntervalSec, pr.TimeoutMS, pr.HTTPMethod, pr.ExpectedStatusMin, pr.ExpectedStatusMax,
			pr.FollowRedirects, pr.TLSVerify, pr.TLSWarnDays, pr.TLSCritDays, pr.SNIServerName,
			pr.Enabled, now, existingID,
		); err != nil {
			return err
		}
		res.Updated.Probes++
		return nil
	}

	if _, err := tx.ExecContext(
		ctx, sqlInsertRestoredProbe,
		pr.Name, pr.ProbeType, pr.Target, serverID, groupID,
		pr.IntervalSec, pr.TimeoutMS, pr.HTTPMethod, pr.ExpectedStatusMin, pr.ExpectedStatusMax,
		pr.FollowRedirects, pr.TLSVerify, pr.TLSWarnDays, pr.TLSCritDays, pr.SNIServerName,
		pr.Enabled, now,
	); err != nil {
		return err
	}
	res.Created.Probes++
	return nil
}
