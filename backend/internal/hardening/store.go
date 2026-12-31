package hardening

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"time"

	"suar/internal/secposture"
)

const (
	sqlLockServerRebootSince = `
		SELECT reboot_required_since
		FROM servers
		WHERE id = $1
		FOR UPDATE`

	sqlListActiveWaiversForServer = `
		SELECT server_id, finding_code, reason, created_by, expires_at, created_at
		FROM server_security_waivers
		WHERE server_id = $1
		  AND (expires_at IS NULL OR expires_at > $2)
		ORDER BY finding_code ASC`

	sqlUpsertServerSecuritySnapshot = `
		INSERT INTO server_security_snapshots (
			server_id,
			grade,
			score,
			raw_score,
			checks_total,
			checks_passed,
			checks_failed,
			checks_restricted,
			checks,
			findings,
			patch_exposure,
			posture_hash,
			posture_facts,
			baseline_hash,
			baseline_facts,
			drift_detected,
			drift_summary,
			persistence_items,
			persistence_baseline,
			persistence_drift_detected,
			persistence_drift_summary,
			persistence_restricted,
			authorized_keys_restricted,
			audited_at,
			updated_at
		) VALUES (
			$1, $2, $3, $4, $5, $6, $7, $8,
			$9::jsonb, $10::jsonb, $11::jsonb, $12, $13::jsonb,
			$14, $15::jsonb, $16, $17::jsonb,
			$18::jsonb, $19::jsonb, $20, $21::jsonb, $22, $23,
			$24, NOW()
		)
		ON CONFLICT (server_id) DO UPDATE SET
			grade                      = EXCLUDED.grade,
			score                      = EXCLUDED.score,
			raw_score                  = EXCLUDED.raw_score,
			checks_total               = EXCLUDED.checks_total,
			checks_passed              = EXCLUDED.checks_passed,
			checks_failed              = EXCLUDED.checks_failed,
			checks_restricted          = EXCLUDED.checks_restricted,
			checks                     = EXCLUDED.checks,
			findings                   = EXCLUDED.findings,
			patch_exposure             = EXCLUDED.patch_exposure,
			posture_hash               = EXCLUDED.posture_hash,
			posture_facts              = EXCLUDED.posture_facts,
			baseline_hash              = EXCLUDED.baseline_hash,
			baseline_facts             = EXCLUDED.baseline_facts,
			drift_detected             = EXCLUDED.drift_detected,
			drift_summary              = EXCLUDED.drift_summary,
			persistence_items          = EXCLUDED.persistence_items,
			persistence_baseline       = EXCLUDED.persistence_baseline,
			persistence_drift_detected = EXCLUDED.persistence_drift_detected,
			persistence_drift_summary  = EXCLUDED.persistence_drift_summary,
			persistence_restricted     = EXCLUDED.persistence_restricted,
			authorized_keys_restricted = EXCLUDED.authorized_keys_restricted,
			audited_at                 = EXCLUDED.audited_at,
			updated_at                 = NOW()
		RETURNING audited_at, updated_at`

	sqlUpdateServerSecuritySummary = `
		UPDATE servers
		SET
			security_grade             = $1,
			security_score             = $2,
			security_open_critical     = $3,
			security_open_high         = $4,
			security_restricted_checks = $5,
			security_updates_pending   = $6,
			reboot_required_since      = $7,
			security_audited_at        = $8,
			security_drift_detected    = $9,
			security_persistence_drift = $10,
			authorized_keys_count      = $11,
			updated_at                 = NOW()
		WHERE id = $12`

	sqlUpdateServerSecurityScoresOnly = `
		UPDATE servers
		SET
			security_grade         = $1,
			security_score         = $2,
			security_open_critical = $3,
			security_open_high     = $4,
			updated_at             = NOW()
		WHERE id = $5`

	sqlGetServerSecuritySnapshot = `
		SELECT
			server_id,
			grade,
			score,
			raw_score,
			checks_total,
			checks_passed,
			checks_failed,
			checks_restricted,
			checks,
			findings,
			patch_exposure,
			posture_hash,
			posture_facts,
			baseline_hash,
			baseline_facts,
			drift_detected,
			drift_summary,
			persistence_items,
			persistence_baseline,
			persistence_drift_detected,
			persistence_drift_summary,
			persistence_restricted,
			authorized_keys_restricted,
			audited_at,
			updated_at
		FROM server_security_snapshots
		WHERE server_id = $1`

	sqlGetServerSecuritySnapshotForUpdate = `
		SELECT
			server_id,
			grade,
			score,
			raw_score,
			checks_total,
			checks_passed,
			checks_failed,
			checks_restricted,
			checks,
			findings,
			patch_exposure,
			posture_hash,
			posture_facts,
			baseline_hash,
			baseline_facts,
			drift_detected,
			drift_summary,
			persistence_items,
			persistence_baseline,
			persistence_drift_detected,
			persistence_drift_summary,
			persistence_restricted,
			authorized_keys_restricted,
			audited_at,
			updated_at
		FROM server_security_snapshots
		WHERE server_id = $1
		FOR UPDATE`

	sqlUpdateSnapshotAfterWaiverChange = `
		UPDATE server_security_snapshots
		SET
			grade      = $1,
			score      = $2,
			findings   = $3::jsonb,
			updated_at = NOW()
		WHERE server_id = $4
		RETURNING updated_at`

	sqlUpsertServerSecurityWaiver = `
		INSERT INTO server_security_waivers (
			server_id,
			finding_code,
			reason,
			created_by,
			expires_at,
			created_at
		) VALUES (
			$1, $2, $3, $4, $5, NOW()
		)
		ON CONFLICT (server_id, finding_code) DO UPDATE SET
			reason     = EXCLUDED.reason,
			created_by = EXCLUDED.created_by,
			expires_at = EXCLUDED.expires_at,
			created_at = NOW()
		RETURNING server_id, finding_code, reason, created_by, expires_at, created_at`

	sqlDeleteServerSecurityWaiver = `
		DELETE FROM server_security_waivers
		WHERE server_id = $1 AND finding_code = $2`

	sqlListFleetSecurityPostureAll = `
		SELECT
			s.id,
			s.name,
			s.hostname,
			COALESCE(s.os, ''),
			s.security_grade,
			s.security_score,
			snap.raw_score,
			s.security_open_critical,
			s.security_open_high,
			s.security_restricted_checks,
			s.security_updates_pending,
			s.reboot_required_since,
			s.security_audited_at,
			s.security_drift_detected,
			s.security_persistence_drift,
			s.authorized_keys_count
		FROM servers s
		LEFT JOIN server_security_snapshots snap ON snap.server_id = s.id
		ORDER BY
			CASE WHEN s.security_score IS NULL THEN 1 ELSE 0 END ASC,
			s.security_score ASC,
			LOWER(s.name) ASC,
			s.id ASC`

	sqlListFleetSecurityPostureScoped = `
		SELECT
			s.id,
			s.name,
			s.hostname,
			COALESCE(s.os, ''),
			s.security_grade,
			s.security_score,
			snap.raw_score,
			s.security_open_critical,
			s.security_open_high,
			s.security_restricted_checks,
			s.security_updates_pending,
			s.reboot_required_since,
			s.security_audited_at,
			s.security_drift_detected,
			s.security_persistence_drift,
			s.authorized_keys_count
		FROM servers s
		LEFT JOIN server_security_snapshots snap ON snap.server_id = s.id
		WHERE s.id = ANY($1)
		ORDER BY
			CASE WHEN s.security_score IS NULL THEN 1 ELSE 0 END ASC,
			s.security_score ASC,
			LOWER(s.name) ASC,
			s.id ASC`

	sqlCountFleetAuthorizedKeyStatusAll = `
		SELECT
			COUNT(DISTINCT CASE WHEN k.fingerprint_sha256 IS NULL THEN sak.fingerprint_sha256 END),
			COUNT(DISTINCT CASE WHEN k.status = 'revoked' THEN sak.fingerprint_sha256 END)
		FROM server_authorized_keys sak
		LEFT JOIN ssh_known_keys k ON k.fingerprint_sha256 = sak.fingerprint_sha256`

	sqlCountFleetAuthorizedKeyStatusScoped = `
		SELECT
			COUNT(DISTINCT CASE WHEN k.fingerprint_sha256 IS NULL THEN sak.fingerprint_sha256 END),
			COUNT(DISTINCT CASE WHEN k.status = 'revoked' THEN sak.fingerprint_sha256 END)
		FROM server_authorized_keys sak
		LEFT JOIN ssh_known_keys k ON k.fingerprint_sha256 = sak.fingerprint_sha256
		WHERE sak.server_id = ANY($1)`
)

// Store persists Linux hardening snapshots, summary columns on servers,
// authorized_keys inventory, known SSH key catalog, and waivers atomically in PostgreSQL.
type Store struct {
	db  *sql.DB
	now func() time.Time
}

// NewStore builds a Store backed by db.
func NewStore(db *sql.DB) *Store {
	return &Store{
		db:  db,
		now: time.Now,
	}
}

func (s *Store) clock() time.Time {
	if s != nil && s.now != nil {
		return s.now().UTC()
	}
	return time.Now().UTC()
}

// UpsertServerSecuritySnapshot atomically manages reboot_required_since, enriches
// authorized keys with ssh_known_keys, applies posture/persistence drift and
// active waivers, syncs server_authorized_keys, upserts server_security_snapshots,
// and updates servers summary columns.
func (s *Store) UpsertServerSecuritySnapshot(ctx context.Context, snap ServerSecuritySnapshot) (ServerSecuritySnapshot, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return ServerSecuritySnapshot{}, err
	}
	defer func() { _ = tx.Rollback() }()

	out, err := UpsertServerSecuritySnapshotTx(ctx, tx, snap)
	if err != nil {
		return ServerSecuritySnapshot{}, err
	}
	if err := tx.Commit(); err != nil {
		return ServerSecuritySnapshot{}, err
	}
	return out, nil
}

// UpsertServerSecuritySnapshotTx performs UpsertServerSecuritySnapshot inside tx.
func UpsertServerSecuritySnapshotTx(ctx context.Context, tx *sql.Tx, snap ServerSecuritySnapshot) (ServerSecuritySnapshot, error) {
	if snap.AuditedAt.IsZero() {
		snap.AuditedAt = time.Now().UTC()
	} else {
		snap.AuditedAt = snap.AuditedAt.UTC()
	}
	if snap.Checks == nil {
		snap.Checks = []CheckResult{}
	}
	if snap.Findings == nil {
		snap.Findings = []secposture.Finding{}
	}
	if snap.PersistenceItems == nil {
		snap.PersistenceItems = []PersistenceItem{}
	}
	if snap.AuthorizedKeys == nil {
		snap.AuthorizedKeys = []AuthorizedKeyEntry{}
	}

	// Lock server row and resolve authoritative reboot_required_since.
	var existingRebootSince sql.NullTime
	if err := tx.QueryRowContext(ctx, sqlLockServerRebootSince, snap.ServerID).Scan(&existingRebootSince); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ServerSecuritySnapshot{}, ErrServerNotFound
		}
		return ServerSecuritySnapshot{}, err
	}

	var nextRebootSince *time.Time
	if snap.PatchExposure.RebootRequired {
		if existingRebootSince.Valid {
			t := existingRebootSince.Time.UTC()
			nextRebootSince = &t
		} else if snap.PatchExposure.RebootRequiredSince != nil && !snap.PatchExposure.RebootRequiredSince.IsZero() {
			t := snap.PatchExposure.RebootRequiredSince.UTC()
			nextRebootSince = &t
		} else {
			t := snap.AuditedAt
			nextRebootSince = &t
		}
		snap.PatchExposure.RebootRequiredSince = nextRebootSince
		snap.PatchExposure.RebootPendingDays = computeRebootPendingDays(*nextRebootSince, snap.AuditedAt)
		syncRebootFindingSeverity(snap.Findings, snap.PatchExposure.RebootPendingDays)
		if snap.PatchExposure.RebootPendingDays >= 7 {
			snap.PostureFacts.PatchesKernelRebootState = "pending_>=7d"
		} else {
			snap.PostureFacts.PatchesKernelRebootState = "pending_<7d"
		}
	} else {
		snap.PatchExposure.RebootRequiredSince = nil
		snap.PatchExposure.RebootPendingDays = 0
	}

	// Load prior snapshot (if any) for baseline & drift comparison.
	var prevSnap *ServerSecuritySnapshot
	existing, err := scanServerSecuritySnapshot(tx.QueryRowContext(ctx, sqlGetServerSecuritySnapshotForUpdate, snap.ServerID))
	if err == nil {
		prevSnap = &existing
	} else if !errors.Is(err, sql.ErrNoRows) {
		return ServerSecuritySnapshot{}, err
	}

	// Enrich authorized keys against ssh_known_keys and reconcile revoked-key finding.
	knownKeys, err := listAllKnownSSHKeysTx(ctx, tx)
	if err != nil {
		return ServerSecuritySnapshot{}, err
	}
	for i := range snap.AuthorizedKeys {
		snap.AuthorizedKeys[i].ServerID = snap.ServerID
	}
	rootFPs, revokedFPs := EnrichAuthorizedKeysWithKnown(snap.AuthorizedKeys, knownKeys)
	snap.PostureFacts.RootKeyFingerprints = rootFPs
	snap.PostureFacts.RevokedKeyFingerprints = revokedFPs
	snap.Findings = reconcileRevokedKeyFinding(snap.Findings, revokedFPs)

	if h, hErr := CanonicalPostureHash(snap.PostureFacts); hErr == nil {
		snap.PostureHash = h
	}

	// Compute Posture Drift and Persistence Drift (auto-baseline on first audit).
	ApplyBaselineAndDrift(prevSnap, &snap)

	// Load active waivers at snapshot.AuditedAt and recompute raw + effective scores.
	activeWaivers, err := listActiveWaiversTx(ctx, tx, snap.ServerID, snap.AuditedAt)
	if err != nil {
		return ServerSecuritySnapshot{}, err
	}

	openAll := make([]secposture.Finding, len(snap.Findings))
	for i, f := range snap.Findings {
		f.Status = secposture.FindingStatusOpen
		openAll[i] = f
	}
	snap.RawScore, _ = secposture.ScoreFindings(openAll, HighCapCategories)

	waivedSet := ActiveWaivedCodeSet(activeWaivers, snap.AuditedAt)
	snap.Findings = secposture.ApplyWaivers(openAll, waivedSet)
	snap.Score, snap.Grade = secposture.ScoreFindings(snap.Findings, HighCapCategories)
	snap.OpenCritical, snap.OpenHigh = secposture.CountOpenBySeverity(snap.Findings)
	snap.Waivers = activeWaivers

	// Sync server_authorized_keys atomically while preserving first_seen_at.
	syncedKeys, err := syncServerAuthorizedKeysTx(ctx, tx, snap.ServerID, snap.AuthorizedKeys, snap.AuditedAt)
	if err != nil {
		return ServerSecuritySnapshot{}, err
	}
	snap.AuthorizedKeys = syncedKeys

	checksJSON, err := json.Marshal(snap.Checks)
	if err != nil {
		return ServerSecuritySnapshot{}, fmt.Errorf("marshal checks: %w", err)
	}
	findingsJSON, err := json.Marshal(snap.Findings)
	if err != nil {
		return ServerSecuritySnapshot{}, fmt.Errorf("marshal findings: %w", err)
	}
	patchJSON, err := json.Marshal(snap.PatchExposure)
	if err != nil {
		return ServerSecuritySnapshot{}, fmt.Errorf("marshal patch_exposure: %w", err)
	}
	factsJSON, err := json.Marshal(snap.PostureFacts)
	if err != nil {
		return ServerSecuritySnapshot{}, fmt.Errorf("marshal posture_facts: %w", err)
	}
	baseFactsJSON, err := json.Marshal(snap.BaselineFacts)
	if err != nil {
		return ServerSecuritySnapshot{}, fmt.Errorf("marshal baseline_facts: %w", err)
	}
	driftSummaryJSON, err := json.Marshal(snap.DriftSummary)
	if err != nil {
		return ServerSecuritySnapshot{}, fmt.Errorf("marshal drift_summary: %w", err)
	}
	persistItemsJSON, err := json.Marshal(snap.PersistenceItems)
	if err != nil {
		return ServerSecuritySnapshot{}, fmt.Errorf("marshal persistence_items: %w", err)
	}
	persistBaseJSON, err := json.Marshal(snap.PersistenceBaseline)
	if err != nil {
		return ServerSecuritySnapshot{}, fmt.Errorf("marshal persistence_baseline: %w", err)
	}
	persistDriftJSON, err := json.Marshal(snap.PersistenceDriftSummary)
	if err != nil {
		return ServerSecuritySnapshot{}, fmt.Errorf("marshal persistence_drift_summary: %w", err)
	}

	var auditedAt, updatedAt time.Time
	if err := tx.QueryRowContext(
		ctx,
		sqlUpsertServerSecuritySnapshot,
		snap.ServerID,
		snap.Grade,
		snap.Score,
		snap.RawScore,
		snap.ChecksTotal,
		snap.ChecksPassed,
		snap.ChecksFailed,
		snap.ChecksRestricted,
		string(checksJSON),
		string(findingsJSON),
		string(patchJSON),
		snap.PostureHash,
		string(factsJSON),
		snap.BaselineHash,
		string(baseFactsJSON),
		snap.DriftDetected,
		string(driftSummaryJSON),
		string(persistItemsJSON),
		string(persistBaseJSON),
		snap.PersistenceDriftDetected,
		string(persistDriftJSON),
		snap.PersistenceRestricted,
		snap.AuthorizedKeysRestricted,
		snap.AuditedAt,
	).Scan(&auditedAt, &updatedAt); err != nil {
		return ServerSecuritySnapshot{}, err
	}

	if _, err := tx.ExecContext(
		ctx,
		sqlUpdateServerSecuritySummary,
		snap.Grade,
		snap.Score,
		snap.OpenCritical,
		snap.OpenHigh,
		snap.ChecksRestricted,
		snap.PatchExposure.SecurityUpdates,
		nextRebootSince,
		auditedAt.UTC(),
		snap.DriftDetected,
		snap.PersistenceDriftDetected,
		len(snap.AuthorizedKeys),
		snap.ServerID,
	); err != nil {
		return ServerSecuritySnapshot{}, err
	}

	snap.AuditedAt = auditedAt.UTC()
	snap.UpdatedAt = updatedAt.UTC()
	return snap, nil
}

// GetServerSecuritySnapshot returns the stored security snapshot, active waivers,
// and classified authorized keys for serverID, or ErrServerSecuritySnapshotNotFound.
func (s *Store) GetServerSecuritySnapshot(ctx context.Context, serverID int64) (ServerSecuritySnapshot, error) {
	snap, err := scanServerSecuritySnapshot(s.db.QueryRowContext(ctx, sqlGetServerSecuritySnapshot, serverID))
	if errors.Is(err, sql.ErrNoRows) {
		return ServerSecuritySnapshot{}, ErrServerSecuritySnapshotNotFound
	}
	if err != nil {
		return ServerSecuritySnapshot{}, err
	}
	waivers, err := listActiveWaiversDB(ctx, s.db, serverID, s.clock())
	if err != nil {
		return ServerSecuritySnapshot{}, err
	}
	keys, err := listServerAuthorizedKeysDB(ctx, s.db, serverID)
	if err != nil {
		return ServerSecuritySnapshot{}, err
	}
	snap.Waivers = waivers
	snap.AuthorizedKeys = keys
	return snap, nil
}

// ListActiveWaivers returns all non-expired waivers for serverID at the store's clock.
func (s *Store) ListActiveWaivers(ctx context.Context, serverID int64) ([]Waiver, error) {
	return listActiveWaiversDB(ctx, s.db, serverID, s.clock())
}

// ListFleetSecurityPosture returns fleet-wide security posture aggregates and
// per-server summary rows without fetching large JSONB snapshot columns.
//   - filterServerIDs == nil: returns all servers (unrestricted caller).
//   - filterServerIDs != nil && len == 0: returns empty result (scoped caller with 0 visible servers).
func (s *Store) ListFleetSecurityPosture(ctx context.Context, filterServerIDs []int64) (FleetSecurityPosture, error) {
	result := FleetSecurityPosture{
		Summary: FleetSecuritySummary{
			GradeDistribution: map[string]int{
				secposture.GradeA: 0,
				secposture.GradeB: 0,
				secposture.GradeC: 0,
				secposture.GradeD: 0,
				secposture.GradeF: 0,
			},
		},
		Servers: []FleetServerSecurityRow{},
	}

	if filterServerIDs != nil && len(filterServerIDs) == 0 {
		return result, nil
	}

	var (
		rows *sql.Rows
		err  error
	)
	if filterServerIDs == nil {
		rows, err = s.db.QueryContext(ctx, sqlListFleetSecurityPostureAll)
	} else {
		rows, err = s.db.QueryContext(ctx, sqlListFleetSecurityPostureScoped, filterServerIDs)
	}
	if err != nil {
		return FleetSecurityPosture{}, err
	}
	defer rows.Close()

	var scoreSum int
	for rows.Next() {
		var (
			row         FleetServerSecurityRow
			grade       sql.NullString
			score       sql.NullInt32
			rawScore    sql.NullInt32
			rebootSince sql.NullTime
			auditedAt   sql.NullTime
		)
		if err := rows.Scan(
			&row.ServerID,
			&row.ServerName,
			&row.Hostname,
			&row.OS,
			&grade,
			&score,
			&rawScore,
			&row.OpenCritical,
			&row.OpenHigh,
			&row.RestrictedChecks,
			&row.SecurityUpdatesPending,
			&rebootSince,
			&auditedAt,
			&row.SecurityDriftDetected,
			&row.SecurityPersistenceDrift,
			&row.AuthorizedKeysCount,
		); err != nil {
			return FleetSecurityPosture{}, err
		}
		if grade.Valid {
			v := grade.String
			row.SecurityGrade = &v
			result.Summary.GradeDistribution[v]++
		}
		if score.Valid {
			v := int(score.Int32)
			row.SecurityScore = &v
			result.Summary.AuditedServers++
			scoreSum += v
		}
		if rawScore.Valid {
			v := int(rawScore.Int32)
			row.RawScore = &v
		}
		if rebootSince.Valid {
			t := rebootSince.Time.UTC()
			row.RebootRequiredSince = &t
			row.RebootRequired = true
			result.Summary.ServersRebootRequired++
		}
		if auditedAt.Valid {
			t := auditedAt.Time.UTC()
			row.SecurityAuditedAt = &t
		}
		if row.OpenCritical > 0 {
			result.Summary.ServersWithOpenCritical++
		}
		if row.OpenHigh > 0 {
			result.Summary.ServersWithOpenHigh++
		}
		if row.SecurityDriftDetected {
			result.Summary.ServersWithSecurityDrift++
		}
		if row.SecurityPersistenceDrift {
			result.Summary.ServersWithPersistenceDrift++
		}
		result.Summary.TotalSecurityUpdatesPending += row.SecurityUpdatesPending
		result.Summary.TotalServers++
		result.Servers = append(result.Servers, row)
	}
	if err := rows.Err(); err != nil {
		return FleetSecurityPosture{}, err
	}
	if result.Summary.AuditedServers > 0 {
		avg := math.Round((float64(scoreSum)/float64(result.Summary.AuditedServers))*10) / 10
		result.Summary.AverageScore = &avg
	}

	// Count scoped unclassified and revoked authorized keys.
	var unclassCount, revokedCount int
	if filterServerIDs == nil {
		err = s.db.QueryRowContext(ctx, sqlCountFleetAuthorizedKeyStatusAll).Scan(&unclassCount, &revokedCount)
	} else {
		err = s.db.QueryRowContext(ctx, sqlCountFleetAuthorizedKeyStatusScoped, filterServerIDs).Scan(&unclassCount, &revokedCount)
	}
	if err != nil {
		return FleetSecurityPosture{}, err
	}
	result.Summary.UnclassifiedAuthorizedKeys = unclassCount
	result.Summary.RevokedKeysPresent = revokedCount
	return result, nil
}

// UpsertServerSecurityWaiver creates or replaces a finding waiver and atomically
// recomputes the server's snapshot and summary score/grade if audited.
func (s *Store) UpsertServerSecurityWaiver(ctx context.Context, w Waiver) (Waiver, *ServerSecuritySnapshot, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Waiver{}, nil, err
	}
	defer func() { _ = tx.Rollback() }()

	saved, updatedSnap, err := UpsertServerSecurityWaiverTx(ctx, tx, w, s.clock())
	if err != nil {
		return Waiver{}, nil, err
	}
	if err := tx.Commit(); err != nil {
		return Waiver{}, nil, err
	}
	return saved, updatedSnap, nil
}

// UpsertServerSecurityWaiverTx performs UpsertServerSecurityWaiver inside tx.
func UpsertServerSecurityWaiverTx(ctx context.Context, tx *sql.Tx, w Waiver, now time.Time) (Waiver, *ServerSecuritySnapshot, error) {
	clean, err := ValidateWaiverInput(w)
	if err != nil {
		return Waiver{}, nil, err
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}

	var dummy sql.NullTime
	if err := tx.QueryRowContext(ctx, sqlLockServerRebootSince, clean.ServerID).Scan(&dummy); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Waiver{}, nil, ErrServerNotFound
		}
		return Waiver{}, nil, err
	}

	var (
		saved     Waiver
		createdBy sql.NullInt64
		expiresAt sql.NullTime
	)
	if err := tx.QueryRowContext(
		ctx,
		sqlUpsertServerSecurityWaiver,
		clean.ServerID,
		clean.FindingCode,
		clean.Reason,
		clean.CreatedBy,
		clean.ExpiresAt,
	).Scan(&saved.ServerID, &saved.FindingCode, &saved.Reason, &createdBy, &expiresAt, &saved.CreatedAt); err != nil {
		return Waiver{}, nil, err
	}
	if createdBy.Valid {
		v := createdBy.Int64
		saved.CreatedBy = &v
	}
	if expiresAt.Valid {
		t := expiresAt.Time.UTC()
		saved.ExpiresAt = &t
	}
	saved.CreatedAt = saved.CreatedAt.UTC()

	updatedSnap, err := recomputeSnapshotWithWaiversTx(ctx, tx, clean.ServerID, now)
	if err != nil {
		return Waiver{}, nil, err
	}
	return saved, updatedSnap, nil
}

// DeleteServerSecurityWaiver deletes a finding waiver and atomically recomputes
// the server's snapshot and summary score/grade if audited.
func (s *Store) DeleteServerSecurityWaiver(ctx context.Context, serverID int64, findingCode string) (*ServerSecuritySnapshot, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	updatedSnap, err := DeleteServerSecurityWaiverTx(ctx, tx, serverID, findingCode, s.clock())
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return updatedSnap, nil
}

// DeleteServerSecurityWaiverTx performs DeleteServerSecurityWaiver inside tx.
func DeleteServerSecurityWaiverTx(ctx context.Context, tx *sql.Tx, serverID int64, findingCode string, now time.Time) (*ServerSecuritySnapshot, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}

	var dummy sql.NullTime
	if err := tx.QueryRowContext(ctx, sqlLockServerRebootSince, serverID).Scan(&dummy); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrServerNotFound
		}
		return nil, err
	}

	res, err := tx.ExecContext(ctx, sqlDeleteServerSecurityWaiver, serverID, findingCode)
	if err != nil {
		return nil, err
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return nil, err
	}
	if affected == 0 {
		return nil, ErrWaiverNotFound
	}

	return recomputeSnapshotWithWaiversTx(ctx, tx, serverID, now)
}

func recomputeSnapshotWithWaiversTx(ctx context.Context, tx *sql.Tx, serverID int64, now time.Time) (*ServerSecuritySnapshot, error) {
	snap, err := scanServerSecuritySnapshot(tx.QueryRowContext(ctx, sqlGetServerSecuritySnapshotForUpdate, serverID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}

	activeWaivers, err := listActiveWaiversTx(ctx, tx, serverID, now)
	if err != nil {
		return nil, err
	}
	waivedSet := ActiveWaivedCodeSet(activeWaivers, now)
	snap.Findings = secposture.ApplyWaivers(snap.Findings, waivedSet)
	snap.Score, snap.Grade = secposture.ScoreFindings(snap.Findings, HighCapCategories)
	snap.OpenCritical, snap.OpenHigh = secposture.CountOpenBySeverity(snap.Findings)
	snap.Waivers = activeWaivers

	findingsJSON, err := json.Marshal(snap.Findings)
	if err != nil {
		return nil, fmt.Errorf("marshal findings after waiver update: %w", err)
	}

	var updatedAt time.Time
	if err := tx.QueryRowContext(
		ctx,
		sqlUpdateSnapshotAfterWaiverChange,
		snap.Grade,
		snap.Score,
		string(findingsJSON),
		serverID,
	).Scan(&updatedAt); err != nil {
		return nil, err
	}

	if _, err := tx.ExecContext(
		ctx,
		sqlUpdateServerSecurityScoresOnly,
		snap.Grade,
		snap.Score,
		snap.OpenCritical,
		snap.OpenHigh,
		serverID,
	); err != nil {
		return nil, err
	}

	keys, err := listServerAuthorizedKeysTx(ctx, tx, serverID)
	if err != nil {
		return nil, err
	}
	snap.AuthorizedKeys = keys
	snap.UpdatedAt = updatedAt.UTC()
	return &snap, nil
}

func syncRebootFindingSeverity(findings []secposture.Finding, rebootDays int) {
	for i := range findings {
		if findings[i].Code != CodePatchesKernelRebootPending {
			continue
		}
		if rebootDays >= 7 {
			findings[i].Severity = secposture.SeverityHigh
		} else {
			findings[i].Severity = secposture.SeverityMedium
		}
	}
}

func reconcileRevokedKeyFinding(findings []secposture.Finding, revokedFPs []string) []secposture.Finding {
	out := make([]secposture.Finding, 0, len(findings)+1)
	for _, f := range findings {
		if f.Code == CodeSSHRevokedAuthorizedKey {
			continue
		}
		out = append(out, f)
	}
	if len(revokedFPs) > 0 {
		out = append(out, buildRevokedKeyFinding(revokedFPs))
	}
	secposture.SortFindings(out)
	return out
}

func listActiveWaiversTx(ctx context.Context, tx *sql.Tx, serverID int64, now time.Time) ([]Waiver, error) {
	rows, err := tx.QueryContext(ctx, sqlListActiveWaiversForServer, serverID, now.UTC())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return collectWaivers(rows)
}

func listActiveWaiversDB(ctx context.Context, db *sql.DB, serverID int64, now time.Time) ([]Waiver, error) {
	rows, err := db.QueryContext(ctx, sqlListActiveWaiversForServer, serverID, now.UTC())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return collectWaivers(rows)
}

func collectWaivers(rows *sql.Rows) ([]Waiver, error) {
	out := make([]Waiver, 0)
	for rows.Next() {
		var (
			w         Waiver
			createdBy sql.NullInt64
			expiresAt sql.NullTime
		)
		if err := rows.Scan(&w.ServerID, &w.FindingCode, &w.Reason, &createdBy, &expiresAt, &w.CreatedAt); err != nil {
			return nil, err
		}
		if createdBy.Valid {
			v := createdBy.Int64
			w.CreatedBy = &v
		}
		if expiresAt.Valid {
			t := expiresAt.Time.UTC()
			w.ExpiresAt = &t
		}
		w.CreatedAt = w.CreatedAt.UTC()
		out = append(out, w)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

type hardeningRowScanner interface {
	Scan(dest ...any) error
}

func scanServerSecuritySnapshot(row hardeningRowScanner) (ServerSecuritySnapshot, error) {
	var (
		snap            ServerSecuritySnapshot
		checksRaw       []byte
		findingsRaw     []byte
		patchRaw        []byte
		factsRaw        []byte
		baseFactsRaw    []byte
		driftSummaryRaw []byte
		persistItemsRaw []byte
		persistBaseRaw  []byte
		persistDriftRaw []byte
		auditedAt       time.Time
		updatedAt       time.Time
	)

	if err := row.Scan(
		&snap.ServerID,
		&snap.Grade,
		&snap.Score,
		&snap.RawScore,
		&snap.ChecksTotal,
		&snap.ChecksPassed,
		&snap.ChecksFailed,
		&snap.ChecksRestricted,
		&checksRaw,
		&findingsRaw,
		&patchRaw,
		&snap.PostureHash,
		&factsRaw,
		&snap.BaselineHash,
		&baseFactsRaw,
		&snap.DriftDetected,
		&driftSummaryRaw,
		&persistItemsRaw,
		&persistBaseRaw,
		&snap.PersistenceDriftDetected,
		&persistDriftRaw,
		&snap.PersistenceRestricted,
		&snap.AuthorizedKeysRestricted,
		&auditedAt,
		&updatedAt,
	); err != nil {
		return ServerSecuritySnapshot{}, err
	}

	if len(checksRaw) > 0 {
		if err := json.Unmarshal(checksRaw, &snap.Checks); err != nil {
			return ServerSecuritySnapshot{}, fmt.Errorf("unmarshal checks: %w", err)
		}
	}
	if len(findingsRaw) > 0 {
		if err := json.Unmarshal(findingsRaw, &snap.Findings); err != nil {
			return ServerSecuritySnapshot{}, fmt.Errorf("unmarshal findings: %w", err)
		}
	}
	if len(patchRaw) > 0 {
		if err := json.Unmarshal(patchRaw, &snap.PatchExposure); err != nil {
			return ServerSecuritySnapshot{}, fmt.Errorf("unmarshal patch_exposure: %w", err)
		}
	}
	if len(factsRaw) > 0 {
		if err := json.Unmarshal(factsRaw, &snap.PostureFacts); err != nil {
			return ServerSecuritySnapshot{}, fmt.Errorf("unmarshal posture_facts: %w", err)
		}
	}
	if len(baseFactsRaw) > 0 {
		if err := json.Unmarshal(baseFactsRaw, &snap.BaselineFacts); err != nil {
			return ServerSecuritySnapshot{}, fmt.Errorf("unmarshal baseline_facts: %w", err)
		}
	}
	if len(driftSummaryRaw) > 0 {
		if err := json.Unmarshal(driftSummaryRaw, &snap.DriftSummary); err != nil {
			return ServerSecuritySnapshot{}, fmt.Errorf("unmarshal drift_summary: %w", err)
		}
	}
	if len(persistItemsRaw) > 0 {
		if err := json.Unmarshal(persistItemsRaw, &snap.PersistenceItems); err != nil {
			return ServerSecuritySnapshot{}, fmt.Errorf("unmarshal persistence_items: %w", err)
		}
	}
	if len(persistBaseRaw) > 0 {
		if err := json.Unmarshal(persistBaseRaw, &snap.PersistenceBaseline); err != nil {
			return ServerSecuritySnapshot{}, fmt.Errorf("unmarshal persistence_baseline: %w", err)
		}
	}
	if len(persistDriftRaw) > 0 {
		if err := json.Unmarshal(persistDriftRaw, &snap.PersistenceDriftSummary); err != nil {
			return ServerSecuritySnapshot{}, fmt.Errorf("unmarshal persistence_drift_summary: %w", err)
		}
	}

	if snap.Checks == nil {
		snap.Checks = []CheckResult{}
	}
	if snap.Findings == nil {
		snap.Findings = []secposture.Finding{}
	}
	if snap.DriftSummary == nil {
		snap.DriftSummary = []PostureDriftEntry{}
	}
	if snap.PersistenceItems == nil {
		snap.PersistenceItems = []PersistenceItem{}
	}
	if snap.PersistenceBaseline == nil {
		snap.PersistenceBaseline = []PersistenceItem{}
	}
	if snap.PersistenceDriftSummary == nil {
		snap.PersistenceDriftSummary = []PersistenceDriftEntry{}
	}
	if snap.AuthorizedKeys == nil {
		snap.AuthorizedKeys = []AuthorizedKeyEntry{}
	}
	snap.OpenCritical, snap.OpenHigh = secposture.CountOpenBySeverity(snap.Findings)
	snap.AuditedAt = auditedAt.UTC()
	snap.UpdatedAt = updatedAt.UTC()
	return snap, nil
}
