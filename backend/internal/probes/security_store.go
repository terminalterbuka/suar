package probes

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"suar/internal/database"
)

const (
	sqlUpsertProbeSecuritySnapshot = `
		INSERT INTO probe_security_snapshots (
			probe_id,
			grade,
			score,
			tls_summary,
			header_summary,
			findings,
			baseline_hash,
			baseline_posture,
			drift_detected,
			drift_summary,
			audited_at,
			updated_at
		) VALUES (
			$1, $2, $3, $4::jsonb, $5::jsonb, $6::jsonb, $7, $8::jsonb, $9, $10::jsonb, $11, NOW()
		)
		ON CONFLICT (probe_id) DO UPDATE SET
			grade            = EXCLUDED.grade,
			score            = EXCLUDED.score,
			tls_summary      = EXCLUDED.tls_summary,
			header_summary   = EXCLUDED.header_summary,
			findings         = EXCLUDED.findings,
			baseline_hash    = EXCLUDED.baseline_hash,
			baseline_posture = EXCLUDED.baseline_posture,
			drift_detected   = EXCLUDED.drift_detected,
			drift_summary    = EXCLUDED.drift_summary,
			audited_at       = EXCLUDED.audited_at,
			updated_at       = NOW()
		RETURNING audited_at, updated_at`

	sqlUpdateProbeSecuritySummary = `
		UPDATE endpoint_probes
		SET
			security_grade = $1,
			security_score = $2,
			security_drift_detected = $3,
			security_audited_at = $4,
			updated_at = NOW()
		WHERE id = $5`

	sqlUpdateProbeSecuritySummaryWithLegacy = `
		UPDATE endpoint_probes
		SET
			security_grade = $1,
			security_score = $2,
			security_drift_detected = $3,
			security_audited_at = $4,
			security_legacy_tls_checked_at = $5,
			updated_at = NOW()
		WHERE id = $6`

	sqlGetProbeSecuritySnapshot = `
		SELECT
			probe_id,
			grade,
			score,
			tls_summary,
			header_summary,
			findings,
			baseline_hash,
			baseline_posture,
			drift_detected,
			drift_summary,
			audited_at,
			updated_at
		FROM probe_security_snapshots
		WHERE probe_id = $1`

	sqlGetProbeSecuritySnapshotForUpdate = `
		SELECT
			probe_id,
			grade,
			score,
			tls_summary,
			header_summary,
			findings,
			baseline_hash,
			baseline_posture,
			drift_detected,
			drift_summary,
			audited_at,
			updated_at
		FROM probe_security_snapshots
		WHERE probe_id = $1
		FOR UPDATE`

	sqlAcceptProbeSecurityBaseline = `
		UPDATE probe_security_snapshots
		SET
			baseline_hash = $1,
			baseline_posture = $2::jsonb,
			drift_detected = FALSE,
			drift_summary = '[]'::jsonb,
			updated_at = NOW()
		WHERE probe_id = $3
		RETURNING updated_at`

	sqlResetProbeSecurityDrift = `
		UPDATE endpoint_probes
		SET
			security_drift_detected = FALSE,
			updated_at = NOW()
		WHERE id = $1`
)

// SecurityStore persists probe security audit snapshots and synchronizes
// summary columns on endpoint_probes atomically.
type SecurityStore struct {
	db *sql.DB
}

// NewSecurityStore constructs a SecurityStore backed by db.
func NewSecurityStore(db *sql.DB) *SecurityStore {
	return &SecurityStore{db: db}
}

// UpsertProbeSecuritySnapshot atomically upserts probe_security_snapshots and
// updates the denormalized security summary columns on endpoint_probes.
func (s *SecurityStore) UpsertProbeSecuritySnapshot(
	ctx context.Context,
	snap ProbeSecuritySnapshot,
	legacyTLSCheckedAt *time.Time,
) (ProbeSecuritySnapshot, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return ProbeSecuritySnapshot{}, err
	}
	defer func() { _ = tx.Rollback() }()

	out, err := UpsertProbeSecuritySnapshotTx(ctx, tx, snap, legacyTLSCheckedAt)
	if err != nil {
		return ProbeSecuritySnapshot{}, err
	}
	if err := tx.Commit(); err != nil {
		return ProbeSecuritySnapshot{}, err
	}
	return out, nil
}

// UpsertProbeSecuritySnapshotTx performs UpsertProbeSecuritySnapshot inside an
// existing transaction (for atomic audit-log + snapshot writes).
func UpsertProbeSecuritySnapshotTx(
	ctx context.Context,
	tx *sql.Tx,
	snap ProbeSecuritySnapshot,
	legacyTLSCheckedAt *time.Time,
) (ProbeSecuritySnapshot, error) {
	normalized := normalizeSnapshotForWrite(snap)

	tlsJSON, err := json.Marshal(normalized.TLSSummary)
	if err != nil {
		return ProbeSecuritySnapshot{}, fmt.Errorf("marshal tls_summary: %w", err)
	}
	headerJSON, err := json.Marshal(normalized.HeaderSummary)
	if err != nil {
		return ProbeSecuritySnapshot{}, fmt.Errorf("marshal header_summary: %w", err)
	}
	findingsJSON, err := json.Marshal(normalized.Findings)
	if err != nil {
		return ProbeSecuritySnapshot{}, fmt.Errorf("marshal findings: %w", err)
	}
	baselineJSON, err := json.Marshal(normalized.BaselinePosture)
	if err != nil {
		return ProbeSecuritySnapshot{}, fmt.Errorf("marshal baseline_posture: %w", err)
	}
	driftJSON, err := json.Marshal(normalized.DriftSummary)
	if err != nil {
		return ProbeSecuritySnapshot{}, fmt.Errorf("marshal drift_summary: %w", err)
	}

	var auditedAt, updatedAt time.Time
	if err := tx.QueryRowContext(
		ctx,
		sqlUpsertProbeSecuritySnapshot,
		normalized.ProbeID,
		normalized.Grade,
		normalized.Score,
		string(tlsJSON),
		string(headerJSON),
		string(findingsJSON),
		normalized.BaselineHash,
		string(baselineJSON),
		normalized.DriftDetected,
		string(driftJSON),
		normalized.AuditedAt,
	).Scan(&auditedAt, &updatedAt); err != nil {
		return ProbeSecuritySnapshot{}, err
	}

	var res sql.Result
	if legacyTLSCheckedAt != nil {
		res, err = tx.ExecContext(
			ctx,
			sqlUpdateProbeSecuritySummaryWithLegacy,
			normalized.Grade,
			normalized.Score,
			normalized.DriftDetected,
			auditedAt.UTC(),
			legacyTLSCheckedAt.UTC(),
			normalized.ProbeID,
		)
	} else {
		res, err = tx.ExecContext(
			ctx,
			sqlUpdateProbeSecuritySummary,
			normalized.Grade,
			normalized.Score,
			normalized.DriftDetected,
			auditedAt.UTC(),
			normalized.ProbeID,
		)
	}
	if err != nil {
		return ProbeSecuritySnapshot{}, err
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return ProbeSecuritySnapshot{}, err
	}
	if affected == 0 {
		return ProbeSecuritySnapshot{}, database.ErrEndpointProbeNotFound
	}

	normalized.AuditedAt = auditedAt.UTC()
	normalized.UpdatedAt = updatedAt.UTC()
	return normalized, nil
}

// GetProbeSecuritySnapshot returns the stored security snapshot for probeID, or
// ErrProbeSecuritySnapshotNotFound if the probe has never been audited.
func (s *SecurityStore) GetProbeSecuritySnapshot(ctx context.Context, probeID int64) (ProbeSecuritySnapshot, error) {
	row := s.db.QueryRowContext(ctx, sqlGetProbeSecuritySnapshot, probeID)
	snap, err := scanProbeSecuritySnapshot(row)
	if errors.Is(err, sql.ErrNoRows) {
		return ProbeSecuritySnapshot{}, ErrProbeSecuritySnapshotNotFound
	}
	return snap, err
}

// AcceptProbeSecurityBaseline atomically promotes the snapshot's current posture
// to baseline_posture, recomputes baseline_hash, clears drift_detected and
// drift_summary, and resets endpoint_probes.security_drift_detected = FALSE.
func (s *SecurityStore) AcceptProbeSecurityBaseline(ctx context.Context, probeID int64) (ProbeSecuritySnapshot, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return ProbeSecuritySnapshot{}, err
	}
	defer func() { _ = tx.Rollback() }()

	snap, err := AcceptProbeSecurityBaselineTx(ctx, tx, probeID)
	if err != nil {
		return ProbeSecuritySnapshot{}, err
	}
	if err := tx.Commit(); err != nil {
		return ProbeSecuritySnapshot{}, err
	}
	return snap, nil
}

// AcceptProbeSecurityBaselineTx performs AcceptProbeSecurityBaseline inside tx.
func AcceptProbeSecurityBaselineTx(ctx context.Context, tx *sql.Tx, probeID int64) (ProbeSecuritySnapshot, error) {
	snap, err := scanProbeSecuritySnapshot(tx.QueryRowContext(ctx, sqlGetProbeSecuritySnapshotForUpdate, probeID))
	if errors.Is(err, sql.ErrNoRows) {
		return ProbeSecuritySnapshot{}, ErrProbeSecuritySnapshotNotFound
	}
	if err != nil {
		return ProbeSecuritySnapshot{}, err
	}

	newPosture := BuildBaselinePosture(snap.TLSSummary, snap.HeaderSummary)
	newHash, err := CanonicalBaselineHash(newPosture)
	if err != nil {
		return ProbeSecuritySnapshot{}, err
	}
	postureJSON, err := json.Marshal(newPosture)
	if err != nil {
		return ProbeSecuritySnapshot{}, fmt.Errorf("marshal accepted baseline_posture: %w", err)
	}

	var updatedAt time.Time
	if err := tx.QueryRowContext(
		ctx,
		sqlAcceptProbeSecurityBaseline,
		newHash,
		string(postureJSON),
		probeID,
	).Scan(&updatedAt); err != nil {
		return ProbeSecuritySnapshot{}, err
	}

	res, err := tx.ExecContext(ctx, sqlResetProbeSecurityDrift, probeID)
	if err != nil {
		return ProbeSecuritySnapshot{}, err
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return ProbeSecuritySnapshot{}, err
	}
	if affected == 0 {
		return ProbeSecuritySnapshot{}, database.ErrEndpointProbeNotFound
	}

	snap.BaselineHash = newHash
	snap.BaselinePosture = newPosture
	snap.DriftDetected = false
	snap.DriftSummary = []DriftEntry{}
	snap.UpdatedAt = updatedAt.UTC()
	return snap, nil
}

func normalizeSnapshotForWrite(snap ProbeSecuritySnapshot) ProbeSecuritySnapshot {
	if snap.Findings == nil {
		snap.Findings = []Finding{}
	}
	if snap.DriftSummary == nil {
		snap.DriftSummary = []DriftEntry{}
	}
	if snap.HeaderSummary.Checks == nil {
		snap.HeaderSummary.Checks = []HeaderCheck{}
	}
	if snap.AuditedAt.IsZero() {
		snap.AuditedAt = time.Now().UTC()
	} else {
		snap.AuditedAt = snap.AuditedAt.UTC()
	}
	return snap
}

type securityRowScanner interface {
	Scan(dest ...any) error
}

func scanProbeSecuritySnapshot(row securityRowScanner) (ProbeSecuritySnapshot, error) {
	var (
		snap        ProbeSecuritySnapshot
		tlsRaw      []byte
		headerRaw   []byte
		findingsRaw []byte
		baselineRaw []byte
		driftRaw    []byte
		auditedAt   time.Time
		updatedAt   time.Time
	)

	if err := row.Scan(
		&snap.ProbeID,
		&snap.Grade,
		&snap.Score,
		&tlsRaw,
		&headerRaw,
		&findingsRaw,
		&snap.BaselineHash,
		&baselineRaw,
		&snap.DriftDetected,
		&driftRaw,
		&auditedAt,
		&updatedAt,
	); err != nil {
		return ProbeSecuritySnapshot{}, err
	}

	if len(tlsRaw) > 0 {
		if err := json.Unmarshal(tlsRaw, &snap.TLSSummary); err != nil {
			return ProbeSecuritySnapshot{}, fmt.Errorf("unmarshal tls_summary: %w", err)
		}
	}
	if len(headerRaw) > 0 {
		if err := json.Unmarshal(headerRaw, &snap.HeaderSummary); err != nil {
			return ProbeSecuritySnapshot{}, fmt.Errorf("unmarshal header_summary: %w", err)
		}
	}
	if len(findingsRaw) > 0 {
		if err := json.Unmarshal(findingsRaw, &snap.Findings); err != nil {
			return ProbeSecuritySnapshot{}, fmt.Errorf("unmarshal findings: %w", err)
		}
	}
	if len(baselineRaw) > 0 {
		if err := json.Unmarshal(baselineRaw, &snap.BaselinePosture); err != nil {
			return ProbeSecuritySnapshot{}, fmt.Errorf("unmarshal baseline_posture: %w", err)
		}
	}
	if len(driftRaw) > 0 {
		if err := json.Unmarshal(driftRaw, &snap.DriftSummary); err != nil {
			return ProbeSecuritySnapshot{}, fmt.Errorf("unmarshal drift_summary: %w", err)
		}
	}

	if snap.Findings == nil {
		snap.Findings = []Finding{}
	}
	if snap.DriftSummary == nil {
		snap.DriftSummary = []DriftEntry{}
	}
	if snap.HeaderSummary.Checks == nil {
		snap.HeaderSummary.Checks = []HeaderCheck{}
	}
	snap.AuditedAt = auditedAt.UTC()
	snap.UpdatedAt = updatedAt.UTC()
	return snap, nil
}
