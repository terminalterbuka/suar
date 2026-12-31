package hardening

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"suar/internal/secposture"
)

const (
	sqlListAllKnownSSHKeys = `
		SELECT fingerprint_sha256, label, owner, status, notes, updated_by, updated_at
		FROM ssh_known_keys
		ORDER BY fingerprint_sha256 ASC`

	sqlUpsertServerAuthorizedKey = `
		INSERT INTO server_authorized_keys (
			server_id,
			os_user,
			source_path,
			fingerprint_sha256,
			key_type,
			key_bits,
			is_weak,
			comment,
			options_flags,
			first_seen_at,
			last_seen_at
		) VALUES (
			$1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $10
		)
		ON CONFLICT (server_id, os_user, source_path, fingerprint_sha256) DO UPDATE SET
			key_type      = EXCLUDED.key_type,
			key_bits      = EXCLUDED.key_bits,
			is_weak       = EXCLUDED.is_weak,
			comment       = EXCLUDED.comment,
			options_flags = EXCLUDED.options_flags,
			last_seen_at  = EXCLUDED.last_seen_at
		RETURNING first_seen_at, last_seen_at`

	sqlDeleteAllServerAuthorizedKeys = `
		DELETE FROM server_authorized_keys
		WHERE server_id = $1`

	sqlDeleteRemovedServerAuthorizedKeys = `
		DELETE FROM server_authorized_keys
		WHERE server_id = $1
		  AND NOT (CONCAT(os_user, E'\t', source_path, E'\t', fingerprint_sha256) = ANY($2))`

	sqlListServerAuthorizedKeys = `
		SELECT
			sak.server_id,
			sak.os_user,
			sak.source_path,
			sak.fingerprint_sha256,
			sak.key_type,
			sak.key_bits,
			sak.is_weak,
			sak.comment,
			sak.options_flags,
			COALESCE(k.status, 'unclassified'),
			COALESCE(k.label, ''),
			COALESCE(k.owner, ''),
			sak.first_seen_at,
			sak.last_seen_at
		FROM server_authorized_keys sak
		LEFT JOIN ssh_known_keys k ON k.fingerprint_sha256 = sak.fingerprint_sha256
		WHERE sak.server_id = $1
		ORDER BY sak.os_user ASC, sak.source_path ASC, sak.fingerprint_sha256 ASC`

	sqlUpdateSnapshotBaseline = `
		UPDATE server_security_snapshots
		SET
			baseline_hash              = $1,
			baseline_facts             = $2::jsonb,
			drift_detected             = $3,
			drift_summary              = $4::jsonb,
			persistence_baseline       = $5::jsonb,
			persistence_drift_detected = $6,
			persistence_drift_summary  = $7::jsonb,
			updated_at                 = NOW()
		WHERE server_id = $8
		RETURNING updated_at`

	sqlUpdateServerDriftFlags = `
		UPDATE servers
		SET
			security_drift_detected    = $1,
			security_persistence_drift = $2,
			updated_at                 = NOW()
		WHERE id = $3`

	sqlListFleetAuthorizedKeysAll = `
		SELECT
			sak.server_id,
			s.name,
			sak.os_user,
			sak.source_path,
			sak.fingerprint_sha256,
			sak.key_type,
			sak.key_bits,
			sak.is_weak,
			sak.comment,
			sak.options_flags,
			sak.first_seen_at,
			sak.last_seen_at,
			COALESCE(k.status, 'unclassified'),
			COALESCE(k.label, ''),
			COALESCE(k.owner, ''),
			COALESCE(k.notes, '')
		FROM server_authorized_keys sak
		JOIN servers s ON s.id = sak.server_id
		LEFT JOIN ssh_known_keys k ON k.fingerprint_sha256 = sak.fingerprint_sha256
		WHERE ($1 = '' OR
			sak.fingerprint_sha256 ILIKE $1 ESCAPE '\' OR
			COALESCE(k.label, '') ILIKE $1 ESCAPE '\' OR
			COALESCE(k.owner, '') ILIKE $1 ESCAPE '\' OR
			sak.comment ILIKE $1 ESCAPE '\' OR
			s.name ILIKE $1 ESCAPE '\' OR
			sak.os_user ILIKE $1 ESCAPE '\')
		ORDER BY sak.fingerprint_sha256 ASC, LOWER(s.name) ASC, sak.os_user ASC, sak.source_path ASC`

	sqlListFleetAuthorizedKeysScoped = `
		SELECT
			sak.server_id,
			s.name,
			sak.os_user,
			sak.source_path,
			sak.fingerprint_sha256,
			sak.key_type,
			sak.key_bits,
			sak.is_weak,
			sak.comment,
			sak.options_flags,
			sak.first_seen_at,
			sak.last_seen_at,
			COALESCE(k.status, 'unclassified'),
			COALESCE(k.label, ''),
			COALESCE(k.owner, ''),
			COALESCE(k.notes, '')
		FROM server_authorized_keys sak
		JOIN servers s ON s.id = sak.server_id
		LEFT JOIN ssh_known_keys k ON k.fingerprint_sha256 = sak.fingerprint_sha256
		WHERE sak.server_id = ANY($1)
		  AND ($2 = '' OR
			sak.fingerprint_sha256 ILIKE $2 ESCAPE '\' OR
			COALESCE(k.label, '') ILIKE $2 ESCAPE '\' OR
			COALESCE(k.owner, '') ILIKE $2 ESCAPE '\' OR
			sak.comment ILIKE $2 ESCAPE '\' OR
			s.name ILIKE $2 ESCAPE '\' OR
			sak.os_user ILIKE $2 ESCAPE '\')
		ORDER BY sak.fingerprint_sha256 ASC, LOWER(s.name) ASC, sak.os_user ASC, sak.source_path ASC`

	sqlUpsertKnownSSHKey = `
		INSERT INTO ssh_known_keys (
			fingerprint_sha256,
			label,
			owner,
			status,
			notes,
			updated_by,
			updated_at
		) VALUES (
			$1, $2, $3, $4, $5, $6, NOW()
		)
		ON CONFLICT (fingerprint_sha256) DO UPDATE SET
			label      = EXCLUDED.label,
			owner      = EXCLUDED.owner,
			status     = EXCLUDED.status,
			notes      = EXCLUDED.notes,
			updated_by = EXCLUDED.updated_by,
			updated_at = NOW()
		RETURNING fingerprint_sha256, label, owner, status, notes, updated_by, updated_at`

	sqlDeleteKnownSSHKey = `
		DELETE FROM ssh_known_keys
		WHERE fingerprint_sha256 = $1`

	sqlListServerIDsWithFingerprint = `
		SELECT DISTINCT server_id
		FROM server_authorized_keys
		WHERE fingerprint_sha256 = $1
		ORDER BY server_id ASC`

	sqlUpdateSnapshotAfterKnownKeyChange = `
		UPDATE server_security_snapshots
		SET
			grade          = $1,
			score          = $2,
			raw_score      = $3,
			findings       = $4::jsonb,
			posture_hash   = $5,
			posture_facts  = $6::jsonb,
			drift_detected = $7,
			drift_summary  = $8::jsonb,
			updated_at     = NOW()
		WHERE server_id = $9
		RETURNING updated_at`

	sqlUpdateServerSummaryAfterKnownKeyChange = `
		UPDATE servers
		SET
			security_grade          = $1,
			security_score          = $2,
			security_open_critical  = $3,
			security_open_high      = $4,
			security_drift_detected = $5,
			updated_at              = NOW()
		WHERE id = $6`
)

// AcceptServerSecurityBaseline atomically promotes current posture and/or
// persistence state to baseline according to scope ("all" | "posture" | "persistence")
// and clears the corresponding drift flags on both server_security_snapshots and servers.
func (s *Store) AcceptServerSecurityBaseline(ctx context.Context, serverID int64, scope string) (ServerSecuritySnapshot, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return ServerSecuritySnapshot{}, err
	}
	defer func() { _ = tx.Rollback() }()

	snap, err := AcceptServerSecurityBaselineTx(ctx, tx, serverID, scope, s.clock())
	if err != nil {
		return ServerSecuritySnapshot{}, err
	}
	if err := tx.Commit(); err != nil {
		return ServerSecuritySnapshot{}, err
	}
	return snap, nil
}

// AcceptServerSecurityBaselineTx performs AcceptServerSecurityBaseline inside tx.
func AcceptServerSecurityBaselineTx(ctx context.Context, tx *sql.Tx, serverID int64, scope string, now time.Time) (ServerSecuritySnapshot, error) {
	normScope, err := ValidateBaselineScope(scope)
	if err != nil {
		return ServerSecuritySnapshot{}, err
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}

	var dummy sql.NullTime
	if err := tx.QueryRowContext(ctx, sqlLockServerRebootSince, serverID).Scan(&dummy); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ServerSecuritySnapshot{}, ErrServerNotFound
		}
		return ServerSecuritySnapshot{}, err
	}

	snap, err := scanServerSecuritySnapshot(tx.QueryRowContext(ctx, sqlGetServerSecuritySnapshotForUpdate, serverID))
	if errors.Is(err, sql.ErrNoRows) {
		return ServerSecuritySnapshot{}, ErrServerSecuritySnapshotNotFound
	}
	if err != nil {
		return ServerSecuritySnapshot{}, err
	}

	if normScope == BaselineScopeAll || normScope == BaselineScopePosture {
		snap.BaselineFacts = clonePostureFacts(snap.PostureFacts)
		snap.BaselineHash = snap.PostureHash
		snap.DriftDetected = false
		snap.DriftSummary = []PostureDriftEntry{}
	}
	if normScope == BaselineScopeAll || normScope == BaselineScopePersistence {
		snap.PersistenceBaseline = clonePersistenceItems(snap.PersistenceItems)
		snap.PersistenceDriftDetected = false
		snap.PersistenceDriftSummary = []PersistenceDriftEntry{}
	}

	baseFactsJSON, err := json.Marshal(snap.BaselineFacts)
	if err != nil {
		return ServerSecuritySnapshot{}, fmt.Errorf("marshal baseline_facts: %w", err)
	}
	driftSummaryJSON, err := json.Marshal(snap.DriftSummary)
	if err != nil {
		return ServerSecuritySnapshot{}, fmt.Errorf("marshal drift_summary: %w", err)
	}
	persistBaseJSON, err := json.Marshal(snap.PersistenceBaseline)
	if err != nil {
		return ServerSecuritySnapshot{}, fmt.Errorf("marshal persistence_baseline: %w", err)
	}
	persistDriftJSON, err := json.Marshal(snap.PersistenceDriftSummary)
	if err != nil {
		return ServerSecuritySnapshot{}, fmt.Errorf("marshal persistence_drift_summary: %w", err)
	}

	var updatedAt time.Time
	if err := tx.QueryRowContext(
		ctx,
		sqlUpdateSnapshotBaseline,
		snap.BaselineHash,
		string(baseFactsJSON),
		snap.DriftDetected,
		string(driftSummaryJSON),
		string(persistBaseJSON),
		snap.PersistenceDriftDetected,
		string(persistDriftJSON),
		serverID,
	).Scan(&updatedAt); err != nil {
		return ServerSecuritySnapshot{}, err
	}

	if _, err := tx.ExecContext(
		ctx,
		sqlUpdateServerDriftFlags,
		snap.DriftDetected,
		snap.PersistenceDriftDetected,
		serverID,
	); err != nil {
		return ServerSecuritySnapshot{}, err
	}

	waivers, err := listActiveWaiversTx(ctx, tx, serverID, now)
	if err != nil {
		return ServerSecuritySnapshot{}, err
	}
	keys, err := listServerAuthorizedKeysTx(ctx, tx, serverID)
	if err != nil {
		return ServerSecuritySnapshot{}, err
	}
	snap.Waivers = waivers
	snap.AuthorizedKeys = keys
	snap.UpdatedAt = updatedAt.UTC()
	return snap, nil
}

// ListFleetAuthorizedKeys aggregates observed SSH authorized_keys across all
// servers permitted by filter.AllowedServerIDs (nil = all, empty slice = 0 results).
func (s *Store) ListFleetAuthorizedKeys(ctx context.Context, filter FleetAuthorizedKeysFilter) (FleetAuthorizedKeysResponse, error) {
	resp := FleetAuthorizedKeysResponse{
		Keys: []FleetAuthorizedKey{},
	}
	if filter.AllowedServerIDs != nil && len(filter.AllowedServerIDs) == 0 {
		return resp, nil
	}

	likePattern := ""
	if trimmedQ := strings.TrimSpace(filter.Query); trimmedQ != "" {
		likePattern = "%" + escapeLikePattern(trimmedQ) + "%"
	}

	var (
		rows *sql.Rows
		err  error
	)
	if filter.AllowedServerIDs == nil {
		rows, err = s.db.QueryContext(ctx, sqlListFleetAuthorizedKeysAll, likePattern)
	} else {
		rows, err = s.db.QueryContext(ctx, sqlListFleetAuthorizedKeysScoped, filter.AllowedServerIDs, likePattern)
	}
	if err != nil {
		return FleetAuthorizedKeysResponse{}, err
	}
	defer rows.Close()

	type keyAgg struct {
		entry     FleetAuthorizedKey
		serverSet map[int64]struct{}
	}
	aggByFP := make(map[string]*keyAgg)

	for rows.Next() {
		var (
			loc     FleetAuthorizedKeyLocation
			fp      string
			keyType string
			keyBits int
			isWeak  bool
			status  string
			label   string
			owner   string
			notes   string
		)
		if err := rows.Scan(
			&loc.ServerID,
			&loc.ServerName,
			&loc.OSUser,
			&loc.SourcePath,
			&fp,
			&keyType,
			&keyBits,
			&isWeak,
			&loc.Comment,
			&loc.OptionsFlags,
			&loc.FirstSeenAt,
			&loc.LastSeenAt,
			&status,
			&label,
			&owner,
			&notes,
		); err != nil {
			return FleetAuthorizedKeysResponse{}, err
		}
		loc.FirstSeenAt = loc.FirstSeenAt.UTC()
		loc.LastSeenAt = loc.LastSeenAt.UTC()

		agg, ok := aggByFP[fp]
		if !ok {
			agg = &keyAgg{
				entry: FleetAuthorizedKey{
					FingerprintSHA256: fp,
					Status:            status,
					Label:             label,
					Owner:             owner,
					Notes:             notes,
					KeyType:           keyType,
					KeyBits:           keyBits,
					IsWeak:            isWeak,
					Locations:         []FleetAuthorizedKeyLocation{},
				},
				serverSet: make(map[int64]struct{}),
			}
			aggByFP[fp] = agg
		}
		agg.serverSet[loc.ServerID] = struct{}{}
		agg.entry.ServerCount = len(agg.serverSet)
		if strings.EqualFold(loc.OSUser, "root") {
			agg.entry.HasRootAccess = true
		}
		if isWeak {
			agg.entry.IsWeak = true
		}
		agg.entry.Locations = append(agg.entry.Locations, loc)
	}
	if err := rows.Err(); err != nil {
		return FleetAuthorizedKeysResponse{}, err
	}

	statusFilter := strings.ToLower(strings.TrimSpace(filter.Status))
	allAgg := make([]FleetAuthorizedKey, 0, len(aggByFP))
	for _, agg := range aggByFP {
		k := agg.entry
		resp.Summary.TotalUniqueKeys++
		if k.Status == KeyStatusUnclassified {
			resp.Summary.UnclassifiedCount++
		}
		if k.Status == KeyStatusRevoked {
			resp.Summary.RevokedCount++
		}
		if k.HasRootAccess {
			resp.Summary.RootAccessCount++
		}
		if k.IsWeak {
			resp.Summary.WeakCount++
		}
		if statusFilter != "" && k.Status != statusFilter {
			continue
		}
		if filter.RootOnly && !k.HasRootAccess {
			continue
		}
		if filter.WeakOnly && !k.IsWeak {
			continue
		}
		allAgg = append(allAgg, k)
	}

	sort.Slice(allAgg, func(i, j int) bool {
		ri := keyStatusRank(allAgg[i].Status)
		rj := keyStatusRank(allAgg[j].Status)
		if ri != rj {
			return ri < rj
		}
		if allAgg[i].HasRootAccess != allAgg[j].HasRootAccess {
			return allAgg[i].HasRootAccess
		}
		if allAgg[i].ServerCount != allAgg[j].ServerCount {
			return allAgg[i].ServerCount > allAgg[j].ServerCount
		}
		return allAgg[i].FingerprintSHA256 < allAgg[j].FingerprintSHA256
	})

	resp.Keys = allAgg
	return resp, nil
}

// UpsertKnownSSHKey creates or updates a fleet-wide SSH key classification in
// ssh_known_keys and atomically recomputes findings, scores, grades, and posture
// drift for every server currently hosting that fingerprint.
func (s *Store) UpsertKnownSSHKey(ctx context.Context, k KnownSSHKey) (KnownSSHKey, []int64, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return KnownSSHKey{}, nil, err
	}
	defer func() { _ = tx.Rollback() }()

	saved, affected, err := UpsertKnownSSHKeyTx(ctx, tx, k, s.clock())
	if err != nil {
		return KnownSSHKey{}, nil, err
	}
	if err := tx.Commit(); err != nil {
		return KnownSSHKey{}, nil, err
	}
	return saved, affected, nil
}

// UpsertKnownSSHKeyTx performs UpsertKnownSSHKey inside tx.
func UpsertKnownSSHKeyTx(ctx context.Context, tx *sql.Tx, k KnownSSHKey, now time.Time) (KnownSSHKey, []int64, error) {
	clean, err := ValidateKnownSSHKeyInput(k)
	if err != nil {
		return KnownSSHKey{}, nil, err
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}

	var (
		saved     KnownSSHKey
		updatedBy sql.NullInt64
	)
	if err := tx.QueryRowContext(
		ctx,
		sqlUpsertKnownSSHKey,
		clean.FingerprintSHA256,
		clean.Label,
		clean.Owner,
		clean.Status,
		clean.Notes,
		clean.UpdatedBy,
	).Scan(
		&saved.FingerprintSHA256,
		&saved.Label,
		&saved.Owner,
		&saved.Status,
		&saved.Notes,
		&updatedBy,
		&saved.UpdatedAt,
	); err != nil {
		return KnownSSHKey{}, nil, err
	}
	if updatedBy.Valid {
		v := updatedBy.Int64
		saved.UpdatedBy = &v
	}
	saved.UpdatedAt = saved.UpdatedAt.UTC()

	affected, err := recomputeAffectedServersForFingerprintTx(ctx, tx, saved.FingerprintSHA256, now)
	if err != nil {
		return KnownSSHKey{}, nil, err
	}
	return saved, affected, nil
}

// DeleteKnownSSHKey removes a key classification from ssh_known_keys and
// atomically recomputes every server currently hosting that fingerprint.
func (s *Store) DeleteKnownSSHKey(ctx context.Context, fingerprint string) ([]int64, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	affected, err := DeleteKnownSSHKeyTx(ctx, tx, fingerprint, s.clock())
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return affected, nil
}

// DeleteKnownSSHKeyTx performs DeleteKnownSSHKey inside tx.
func DeleteKnownSSHKeyTx(ctx context.Context, tx *sql.Tx, fingerprint string, now time.Time) ([]int64, error) {
	fp := strings.TrimSpace(fingerprint)
	if fp == "" {
		return nil, ErrKnownKeyNotFound
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}

	res, err := tx.ExecContext(ctx, sqlDeleteKnownSSHKey, fp)
	if err != nil {
		return nil, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return nil, err
	}
	if n == 0 {
		return nil, ErrKnownKeyNotFound
	}

	return recomputeAffectedServersForFingerprintTx(ctx, tx, fp, now)
}

func recomputeAffectedServersForFingerprintTx(ctx context.Context, tx *sql.Tx, fingerprint string, now time.Time) ([]int64, error) {
	rows, err := tx.QueryContext(ctx, sqlListServerIDsWithFingerprint, fingerprint)
	if err != nil {
		return nil, err
	}
	var serverIDs []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, err
		}
		serverIDs = append(serverIDs, id)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()

	if len(serverIDs) == 0 {
		return []int64{}, nil
	}

	knownMap, err := listAllKnownSSHKeysTx(ctx, tx)
	if err != nil {
		return nil, err
	}

	for _, srvID := range serverIDs {
		if err := recomputeOneServerAfterKnownKeyChangeTx(ctx, tx, srvID, knownMap, now); err != nil {
			return nil, err
		}
	}
	return serverIDs, nil
}

func recomputeOneServerAfterKnownKeyChangeTx(
	ctx context.Context,
	tx *sql.Tx,
	serverID int64,
	knownMap map[string]KnownSSHKey,
	now time.Time,
) error {
	var dummy sql.NullTime
	if err := tx.QueryRowContext(ctx, sqlLockServerRebootSince, serverID).Scan(&dummy); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		return err
	}

	snap, err := scanServerSecuritySnapshot(tx.QueryRowContext(ctx, sqlGetServerSecuritySnapshotForUpdate, serverID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}

	keys, err := listServerAuthorizedKeysTx(ctx, tx, serverID)
	if err != nil {
		return err
	}
	rootFPs, revokedFPs := EnrichAuthorizedKeysWithKnown(keys, knownMap)
	snap.PostureFacts.RootKeyFingerprints = rootFPs
	snap.PostureFacts.RevokedKeyFingerprints = revokedFPs
	if h, hErr := CanonicalPostureHash(snap.PostureFacts); hErr == nil {
		snap.PostureHash = h
	}

	// Reconcile revoked-key finding and recompute raw + effective scores with waivers.
	snap.Findings = reconcileRevokedKeyFinding(snap.Findings, revokedFPs)
	openAll := make([]secposture.Finding, len(snap.Findings))
	for i, f := range snap.Findings {
		f.Status = secposture.FindingStatusOpen
		openAll[i] = f
	}
	snap.RawScore, _ = secposture.ScoreFindings(openAll, HighCapCategories)

	activeWaivers, err := listActiveWaiversTx(ctx, tx, serverID, now)
	if err != nil {
		return err
	}
	waivedSet := ActiveWaivedCodeSet(activeWaivers, now)
	snap.Findings = secposture.ApplyWaivers(openAll, waivedSet)
	snap.Score, snap.Grade = secposture.ScoreFindings(snap.Findings, HighCapCategories)
	snap.OpenCritical, snap.OpenHigh = secposture.CountOpenBySeverity(snap.Findings)

	if snap.BaselineHash != "" {
		snap.DriftDetected, snap.DriftSummary = DetectPostureDrift(
			snap.BaselineFacts,
			snap.PostureFacts,
			snap.AuthorizedKeysRestricted,
		)
	}

	findingsJSON, err := json.Marshal(snap.Findings)
	if err != nil {
		return fmt.Errorf("marshal findings: %w", err)
	}
	factsJSON, err := json.Marshal(snap.PostureFacts)
	if err != nil {
		return fmt.Errorf("marshal posture_facts: %w", err)
	}
	driftJSON, err := json.Marshal(snap.DriftSummary)
	if err != nil {
		return fmt.Errorf("marshal drift_summary: %w", err)
	}

	var updatedAt time.Time
	if err := tx.QueryRowContext(
		ctx,
		sqlUpdateSnapshotAfterKnownKeyChange,
		snap.Grade,
		snap.Score,
		snap.RawScore,
		string(findingsJSON),
		snap.PostureHash,
		string(factsJSON),
		snap.DriftDetected,
		string(driftJSON),
		serverID,
	).Scan(&updatedAt); err != nil {
		return err
	}

	_, err = tx.ExecContext(
		ctx,
		sqlUpdateServerSummaryAfterKnownKeyChange,
		snap.Grade,
		snap.Score,
		snap.OpenCritical,
		snap.OpenHigh,
		snap.DriftDetected,
		serverID,
	)
	return err
}

func syncServerAuthorizedKeysTx(
	ctx context.Context,
	tx *sql.Tx,
	serverID int64,
	keys []AuthorizedKeyEntry,
	seenAt time.Time,
) ([]AuthorizedKeyEntry, error) {
	if len(keys) == 0 {
		if _, err := tx.ExecContext(ctx, sqlDeleteAllServerAuthorizedKeys, serverID); err != nil {
			return nil, err
		}
		return []AuthorizedKeyEntry{}, nil
	}

	compositeKeys := make([]string, 0, len(keys))
	out := make([]AuthorizedKeyEntry, len(keys))
	for i, k := range keys {
		var firstSeen, lastSeen time.Time
		if err := tx.QueryRowContext(
			ctx,
			sqlUpsertServerAuthorizedKey,
			serverID,
			k.OSUser,
			k.SourcePath,
			k.FingerprintSHA256,
			k.KeyType,
			k.KeyBits,
			k.IsWeak,
			k.Comment,
			k.OptionsFlags,
			seenAt.UTC(),
		).Scan(&firstSeen, &lastSeen); err != nil {
			return nil, err
		}
		fs := firstSeen.UTC()
		ls := lastSeen.UTC()
		k.ServerID = serverID
		k.FirstSeenAt = &fs
		k.LastSeenAt = &ls
		out[i] = k
		compositeKeys = append(compositeKeys, k.OSUser+"\t"+k.SourcePath+"\t"+k.FingerprintSHA256)
	}

	if _, err := tx.ExecContext(ctx, sqlDeleteRemovedServerAuthorizedKeys, serverID, compositeKeys); err != nil {
		return nil, err
	}
	return out, nil
}

func listAllKnownSSHKeysTx(ctx context.Context, tx *sql.Tx) (map[string]KnownSSHKey, error) {
	rows, err := tx.QueryContext(ctx, sqlListAllKnownSSHKeys)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make(map[string]KnownSSHKey)
	for rows.Next() {
		var (
			k         KnownSSHKey
			updatedBy sql.NullInt64
		)
		if err := rows.Scan(&k.FingerprintSHA256, &k.Label, &k.Owner, &k.Status, &k.Notes, &updatedBy, &k.UpdatedAt); err != nil {
			return nil, err
		}
		if updatedBy.Valid {
			v := updatedBy.Int64
			k.UpdatedBy = &v
		}
		k.UpdatedAt = k.UpdatedAt.UTC()
		out[k.FingerprintSHA256] = k
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func listServerAuthorizedKeysTx(ctx context.Context, tx *sql.Tx, serverID int64) ([]AuthorizedKeyEntry, error) {
	rows, err := tx.QueryContext(ctx, sqlListServerAuthorizedKeys, serverID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return collectServerAuthorizedKeys(rows)
}

func listServerAuthorizedKeysDB(ctx context.Context, db *sql.DB, serverID int64) ([]AuthorizedKeyEntry, error) {
	rows, err := db.QueryContext(ctx, sqlListServerAuthorizedKeys, serverID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return collectServerAuthorizedKeys(rows)
}

func collectServerAuthorizedKeys(rows *sql.Rows) ([]AuthorizedKeyEntry, error) {
	out := make([]AuthorizedKeyEntry, 0)
	for rows.Next() {
		var (
			k         AuthorizedKeyEntry
			firstSeen time.Time
			lastSeen  time.Time
		)
		if err := rows.Scan(
			&k.ServerID,
			&k.OSUser,
			&k.SourcePath,
			&k.FingerprintSHA256,
			&k.KeyType,
			&k.KeyBits,
			&k.IsWeak,
			&k.Comment,
			&k.OptionsFlags,
			&k.Status,
			&k.Label,
			&k.Owner,
			&firstSeen,
			&lastSeen,
		); err != nil {
			return nil, err
		}
		fs := firstSeen.UTC()
		ls := lastSeen.UTC()
		k.FirstSeenAt = &fs
		k.LastSeenAt = &ls
		out = append(out, k)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func keyStatusRank(status string) int {
	switch status {
	case KeyStatusRevoked:
		return 0
	case KeyStatusUnclassified:
		return 1
	case KeyStatusTrusted:
		return 2
	default:
		return 3
	}
}

func escapeLikePattern(raw string) string {
	var b strings.Builder
	b.Grow(len(raw))
	for _, r := range raw {
		switch r {
		case '\\', '%', '_':
			b.WriteByte('\\')
		}
		b.WriteRune(r)
	}
	return b.String()
}
