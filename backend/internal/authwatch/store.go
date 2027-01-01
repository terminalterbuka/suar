package authwatch

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

const (
	sqlLockServerForAuthWatch = `
		SELECT id
		FROM servers
		WHERE id = $1
		FOR UPDATE`

	sqlGetServerAuthSnapshot = `
		SELECT
			server_id,
			log_source,
			log_source_restricted,
			failed_logins_1h,
			failed_logins_24h,
			accepted_logins_24h,
			top_failed_ips,
			recent_logins,
			new_users_detected,
			known_passwd_users,
			guard_status,
			anomalies,
			anomaly_detected,
			baseline_initialized,
			audited_at,
			updated_at
		FROM server_auth_snapshots
		WHERE server_id = $1`

	sqlGetServerAuthSnapshotForUpdate = `
		SELECT
			server_id,
			log_source,
			log_source_restricted,
			failed_logins_1h,
			failed_logins_24h,
			accepted_logins_24h,
			top_failed_ips,
			recent_logins,
			new_users_detected,
			known_passwd_users,
			guard_status,
			anomalies,
			anomaly_detected,
			baseline_initialized,
			audited_at,
			updated_at
		FROM server_auth_snapshots
		WHERE server_id = $1
		FOR UPDATE`

	sqlListAnomalousSnapshotsForUpdate = `
		SELECT
			server_id,
			log_source,
			log_source_restricted,
			failed_logins_1h,
			failed_logins_24h,
			accepted_logins_24h,
			top_failed_ips,
			recent_logins,
			new_users_detected,
			known_passwd_users,
			guard_status,
			anomalies,
			anomaly_detected,
			baseline_initialized,
			audited_at,
			updated_at
		FROM server_auth_snapshots
		WHERE anomaly_detected = TRUE
		ORDER BY server_id ASC
		FOR UPDATE`

	sqlUpsertServerAuthSnapshot = `
		INSERT INTO server_auth_snapshots (
			server_id,
			log_source,
			log_source_restricted,
			failed_logins_1h,
			failed_logins_24h,
			accepted_logins_24h,
			top_failed_ips,
			recent_logins,
			new_users_detected,
			known_passwd_users,
			guard_status,
			anomalies,
			anomaly_detected,
			baseline_initialized,
			audited_at,
			updated_at
		) VALUES (
			$1, $2, $3, $4, $5, $6,
			$7::jsonb, $8::jsonb, $9::jsonb, $10::jsonb, $11::jsonb, $12::jsonb,
			$13, $14, $15, NOW()
		)
		ON CONFLICT (server_id) DO UPDATE SET
			log_source            = EXCLUDED.log_source,
			log_source_restricted = EXCLUDED.log_source_restricted,
			failed_logins_1h      = EXCLUDED.failed_logins_1h,
			failed_logins_24h     = EXCLUDED.failed_logins_24h,
			accepted_logins_24h   = EXCLUDED.accepted_logins_24h,
			top_failed_ips        = EXCLUDED.top_failed_ips,
			recent_logins         = EXCLUDED.recent_logins,
			new_users_detected    = EXCLUDED.new_users_detected,
			known_passwd_users    = EXCLUDED.known_passwd_users,
			guard_status          = EXCLUDED.guard_status,
			anomalies             = EXCLUDED.anomalies,
			anomaly_detected      = EXCLUDED.anomaly_detected,
			baseline_initialized  = EXCLUDED.baseline_initialized,
			audited_at            = EXCLUDED.audited_at,
			updated_at            = NOW()
		RETURNING audited_at, updated_at`

	sqlUpdateServerAuthSummary = `
		UPDATE servers
		SET
			auth_anomaly_detected = $1,
			auth_failed_logins_1h = $2,
			auth_guard_engine     = $3,
			auth_audited_at       = $4,
			updated_at            = NOW()
		WHERE id = $5`

	sqlUpdateServerAuthAnomalyFlagOnly = `
		UPDATE servers
		SET
			auth_anomaly_detected = $1,
			updated_at            = NOW()
		WHERE id = $2`

	sqlUpdateSnapshotAfterAck = `
		UPDATE server_auth_snapshots
		SET
			recent_logins        = $1::jsonb,
			new_users_detected   = $2::jsonb,
			known_passwd_users   = $3::jsonb,
			anomalies            = $4::jsonb,
			anomaly_detected     = FALSE,
			baseline_initialized = TRUE,
			updated_at           = NOW()
		WHERE server_id = $5
		RETURNING updated_at`

	sqlUpdateSnapshotAfterCIDRReeval = `
		UPDATE server_auth_snapshots
		SET
			recent_logins    = $1::jsonb,
			anomalies        = $2::jsonb,
			anomaly_detected = $3,
			updated_at       = NOW()
		WHERE server_id = $4`

	sqlListKnownLoginIPsForServer = `
		SELECT server_id, source_ip, first_seen_at, last_seen_at
		FROM server_known_login_ips
		WHERE server_id = $1
		ORDER BY source_ip ASC`

	sqlListKnownLoginIPsForServers = `
		SELECT server_id, source_ip, first_seen_at, last_seen_at
		FROM server_known_login_ips
		WHERE server_id = ANY($1)
		ORDER BY server_id ASC, source_ip ASC`

	sqlUpsertKnownLoginIP = `
		INSERT INTO server_known_login_ips (server_id, source_ip, first_seen_at, last_seen_at)
		VALUES ($1, $2, $3, $3)
		ON CONFLICT (server_id, source_ip) DO UPDATE SET
			last_seen_at = EXCLUDED.last_seen_at`

	sqlTouchKnownLoginIP = `
		UPDATE server_known_login_ips
		SET last_seen_at = $3
		WHERE server_id = $1 AND source_ip = $2`

	sqlListTrustedCIDRs = `
		SELECT id, cidr, label, created_by, created_at
		FROM auth_trusted_cidrs
		ORDER BY cidr ASC`

	sqlCountTrustedCIDRs = `
		SELECT COUNT(*)
		FROM auth_trusted_cidrs`

	sqlInsertTrustedCIDR = `
		INSERT INTO auth_trusted_cidrs (cidr, label, created_by)
		VALUES ($1, $2, $3)
		RETURNING id, cidr, label, created_by, created_at`

	sqlDeleteTrustedCIDR = `
		DELETE FROM auth_trusted_cidrs
		WHERE id = $1`

	sqlListFleetAuthWatchAll = `
		SELECT
			s.id,
			s.name,
			s.hostname,
			s.auth_anomaly_detected,
			s.auth_failed_logins_1h,
			COALESCE(sas.failed_logins_24h, 0),
			COALESCE(sas.accepted_logins_24h, 0),
			COALESCE(sas.log_source, ''),
			COALESCE(sas.log_source_restricted, FALSE),
			s.auth_guard_engine,
			COALESCE((sas.guard_status->>'active')::boolean, FALSE),
			COALESCE((sas.guard_status->>'restricted')::boolean, FALSE),
			COALESCE((sas.guard_status->>'banned_count')::integer, 0),
			COALESCE(jsonb_array_length(sas.anomalies), 0),
			s.auth_audited_at
		FROM servers s
		LEFT JOIN server_auth_snapshots sas ON sas.server_id = s.id
		ORDER BY s.auth_anomaly_detected DESC, s.auth_failed_logins_1h DESC, s.name ASC`

	sqlListFleetAuthWatchScoped = `
		SELECT
			s.id,
			s.name,
			s.hostname,
			s.auth_anomaly_detected,
			s.auth_failed_logins_1h,
			COALESCE(sas.failed_logins_24h, 0),
			COALESCE(sas.accepted_logins_24h, 0),
			COALESCE(sas.log_source, ''),
			COALESCE(sas.log_source_restricted, FALSE),
			s.auth_guard_engine,
			COALESCE((sas.guard_status->>'active')::boolean, FALSE),
			COALESCE((sas.guard_status->>'restricted')::boolean, FALSE),
			COALESCE((sas.guard_status->>'banned_count')::integer, 0),
			COALESCE(jsonb_array_length(sas.anomalies), 0),
			s.auth_audited_at
		FROM servers s
		LEFT JOIN server_auth_snapshots sas ON sas.server_id = s.id
		WHERE s.id = ANY($1)
		ORDER BY s.auth_anomaly_detected DESC, s.auth_failed_logins_1h DESC, s.name ASC`
)

// Store persists and queries Auth Watch snapshots, known login IPs, and trusted CIDRs.
type Store struct {
	db *sql.DB
}

// NewStore creates a new Auth Watch PostgreSQL store.
func NewStore(db *sql.DB) *Store {
	return &Store{db: db}
}

type queryRower interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

// UpsertServerAuthSnapshot atomically evaluates anomalies against the previous
// snapshot, known login IPs, and fleet trusted CIDRs, updates server_known_login_ips
// appropriately, upserts server_auth_snapshots, and refreshes the 4 summary
// columns on servers.
func (s *Store) UpsertServerAuthSnapshot(ctx context.Context, snap ServerAuthSnapshot) (ServerAuthSnapshot, error) {
	if snap.ServerID <= 0 {
		return ServerAuthSnapshot{}, fmt.Errorf("%w: server_id must be positive", ErrInvalidInput)
	}
	if snap.AuditedAt.IsZero() {
		snap.AuditedAt = time.Now().UTC()
	} else {
		snap.AuditedAt = snap.AuditedAt.UTC()
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return ServerAuthSnapshot{}, fmt.Errorf("begin auth watch upsert tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var lockedID int64
	if err := tx.QueryRowContext(ctx, sqlLockServerForAuthWatch, snap.ServerID).Scan(&lockedID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ServerAuthSnapshot{}, ErrNotFound
		}
		return ServerAuthSnapshot{}, fmt.Errorf("lock server %d: %w", snap.ServerID, err)
	}

	var prevPtr *ServerAuthSnapshot
	prevSnap, err := scanSnapshotRow(tx.QueryRowContext(ctx, sqlGetServerAuthSnapshotForUpdate, snap.ServerID))
	if err == nil {
		prevPtr = &prevSnap
	} else if !errors.Is(err, sql.ErrNoRows) {
		return ServerAuthSnapshot{}, fmt.Errorf("load previous auth snapshot: %w", err)
	}

	knownIPs, err := listKnownLoginIPs(ctx, tx, snap.ServerID)
	if err != nil {
		return ServerAuthSnapshot{}, err
	}
	trustedCIDRs, err := listTrustedCIDRs(ctx, tx)
	if err != nil {
		return ServerAuthSnapshot{}, err
	}

	seedIPs := EvaluateAnomalies(prevPtr, &snap, knownIPs, trustedCIDRs)

	if len(seedIPs) > 0 {
		for _, ip := range seedIPs {
			if _, err := tx.ExecContext(ctx, sqlUpsertKnownLoginIP, snap.ServerID, ip, snap.AuditedAt); err != nil {
				return ServerAuthSnapshot{}, fmt.Errorf("seed known login ip %s: %w", ip, err)
			}
		}
	} else if prevPtr != nil && prevPtr.BaselineInitialized {
		knownSet := buildKnownIPSet(knownIPs)
		touched := make(map[string]struct{})
		for _, l := range snap.RecentLogins {
			if _, ok := knownSet[l.SourceIP]; !ok {
				continue
			}
			if _, already := touched[l.SourceIP]; already {
				continue
			}
			touched[l.SourceIP] = struct{}{}
			if _, err := tx.ExecContext(ctx, sqlTouchKnownLoginIP, snap.ServerID, l.SourceIP, snap.AuditedAt); err != nil {
				return ServerAuthSnapshot{}, fmt.Errorf("touch known login ip %s: %w", l.SourceIP, err)
			}
		}
	}

	normalizeSnapshotSlices(&snap)

	topFailedJSON, err := json.Marshal(snap.TopFailedIPs)
	if err != nil {
		return ServerAuthSnapshot{}, fmt.Errorf("marshal top_failed_ips: %w", err)
	}
	recentLoginsJSON, err := json.Marshal(snap.RecentLogins)
	if err != nil {
		return ServerAuthSnapshot{}, fmt.Errorf("marshal recent_logins: %w", err)
	}
	newUsersJSON, err := json.Marshal(snap.NewUsersDetected)
	if err != nil {
		return ServerAuthSnapshot{}, fmt.Errorf("marshal new_users_detected: %w", err)
	}
	knownUsersJSON, err := json.Marshal(snap.KnownPasswdUsers)
	if err != nil {
		return ServerAuthSnapshot{}, fmt.Errorf("marshal known_passwd_users: %w", err)
	}
	guardJSON, err := json.Marshal(snap.GuardStatus)
	if err != nil {
		return ServerAuthSnapshot{}, fmt.Errorf("marshal guard_status: %w", err)
	}
	anomaliesJSON, err := json.Marshal(snap.Anomalies)
	if err != nil {
		return ServerAuthSnapshot{}, fmt.Errorf("marshal anomalies: %w", err)
	}

	if err := tx.QueryRowContext(
		ctx,
		sqlUpsertServerAuthSnapshot,
		snap.ServerID,
		snap.LogSource,
		snap.LogSourceRestricted,
		snap.FailedLogins1h,
		snap.FailedLogins24h,
		snap.AcceptedLogins24h,
		string(topFailedJSON),
		string(recentLoginsJSON),
		string(newUsersJSON),
		string(knownUsersJSON),
		string(guardJSON),
		string(anomaliesJSON),
		snap.AnomalyDetected,
		snap.BaselineInitialized,
		snap.AuditedAt,
	).Scan(&snap.AuditedAt, &snap.UpdatedAt); err != nil {
		return ServerAuthSnapshot{}, fmt.Errorf("upsert server_auth_snapshots: %w", err)
	}

	if _, err := tx.ExecContext(
		ctx,
		sqlUpdateServerAuthSummary,
		snap.AnomalyDetected,
		snap.FailedLogins1h,
		snap.GuardStatus.Engine,
		snap.AuditedAt,
		snap.ServerID,
	); err != nil {
		return ServerAuthSnapshot{}, fmt.Errorf("update server auth summary: %w", err)
	}

	updatedKnownIPs, err := listKnownLoginIPs(ctx, tx, snap.ServerID)
	if err != nil {
		return ServerAuthSnapshot{}, err
	}
	snap.KnownLoginIPs = updatedKnownIPs

	if err := tx.Commit(); err != nil {
		return ServerAuthSnapshot{}, fmt.Errorf("commit auth watch upsert tx: %w", err)
	}
	return snap, nil
}

// GetServerAuthSnapshot returns the persisted auth snapshot and known login IPs
// for serverID, or ErrNotFound if the server has not yet been scanned.
func (s *Store) GetServerAuthSnapshot(ctx context.Context, serverID int64) (ServerAuthSnapshot, error) {
	if serverID <= 0 {
		return ServerAuthSnapshot{}, fmt.Errorf("%w: server_id must be positive", ErrInvalidInput)
	}
	snap, err := scanSnapshotRow(s.db.QueryRowContext(ctx, sqlGetServerAuthSnapshot, serverID))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ServerAuthSnapshot{}, ErrNotFound
		}
		return ServerAuthSnapshot{}, fmt.Errorf("get server auth snapshot: %w", err)
	}
	knownIPs, err := listKnownLoginIPs(ctx, s.db, serverID)
	if err != nil {
		return ServerAuthSnapshot{}, err
	}
	snap.KnownLoginIPs = knownIPs
	return snap, nil
}

// AcknowledgeServerAuthWatch acknowledges current anomalies on serverID by
// promoting observed login IPs into server_known_login_ips, merging new users
// into known_passwd_users, and clearing anomalies.
func (s *Store) AcknowledgeServerAuthWatch(ctx context.Context, serverID int64) (ServerAuthSnapshot, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return ServerAuthSnapshot{}, fmt.Errorf("begin auth watch ack tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	snap, err := AcknowledgeServerAuthWatchTx(ctx, tx, serverID, time.Now().UTC())
	if err != nil {
		return ServerAuthSnapshot{}, err
	}
	if err := tx.Commit(); err != nil {
		return ServerAuthSnapshot{}, fmt.Errorf("commit auth watch ack tx: %w", err)
	}
	return snap, nil
}

// AcknowledgeServerAuthWatchTx performs baseline acknowledgement inside an
// caller-managed transaction (enabling atomic fail-closed audit logging).
func AcknowledgeServerAuthWatchTx(ctx context.Context, tx *sql.Tx, serverID int64, now time.Time) (ServerAuthSnapshot, error) {
	if serverID <= 0 {
		return ServerAuthSnapshot{}, fmt.Errorf("%w: server_id must be positive", ErrInvalidInput)
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}

	snap, err := scanSnapshotRow(tx.QueryRowContext(ctx, sqlGetServerAuthSnapshotForUpdate, serverID))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ServerAuthSnapshot{}, ErrNotFound
		}
		return ServerAuthSnapshot{}, fmt.Errorf("lock server auth snapshot: %w", err)
	}

	seenIPs := make(map[string]struct{})
	for i := range snap.RecentLogins {
		snap.RecentLogins[i].IsNewIP = false
		if _, normIP, ok := ParseNormalizedIP(snap.RecentLogins[i].SourceIP); ok {
			seenIPs[normIP] = struct{}{}
		}
	}
	sortedIPs := make([]string, 0, len(seenIPs))
	for ip := range seenIPs {
		sortedIPs = append(sortedIPs, ip)
	}
	sort.Strings(sortedIPs)

	for _, ip := range sortedIPs {
		if _, err := tx.ExecContext(ctx, sqlUpsertKnownLoginIP, serverID, ip, now); err != nil {
			return ServerAuthSnapshot{}, fmt.Errorf("ack upsert known login ip %s: %w", ip, err)
		}
	}

	// Merge newly detected users into the /etc/passwd baseline.
	userMap := make(map[string]PasswdUserFact, len(snap.KnownPasswdUsers)+len(snap.NewUsersDetected))
	for _, u := range snap.KnownPasswdUsers {
		userMap[u.Username] = u
	}
	for _, u := range snap.NewUsersDetected {
		userMap[u.Username] = PasswdUserFact{
			Username: u.Username,
			UID:      u.UID,
			Shell:    u.Shell,
		}
	}
	mergedUsers := make([]PasswdUserFact, 0, len(userMap))
	for _, u := range userMap {
		mergedUsers = append(mergedUsers, u)
	}
	sort.Slice(mergedUsers, func(i, j int) bool {
		return mergedUsers[i].Username < mergedUsers[j].Username
	})
	if len(mergedUsers) > MaxPasswdUsers {
		mergedUsers = mergedUsers[:MaxPasswdUsers]
	}

	snap.KnownPasswdUsers = mergedUsers
	snap.NewUsersDetected = []NewLinuxUser{}
	snap.Anomalies = []AuthAnomaly{}
	snap.AnomalyDetected = false
	snap.BaselineInitialized = true

	recentJSON, err := json.Marshal(snap.RecentLogins)
	if err != nil {
		return ServerAuthSnapshot{}, fmt.Errorf("marshal recent_logins: %w", err)
	}
	newUsersJSON, err := json.Marshal(snap.NewUsersDetected)
	if err != nil {
		return ServerAuthSnapshot{}, fmt.Errorf("marshal new_users_detected: %w", err)
	}
	knownUsersJSON, err := json.Marshal(snap.KnownPasswdUsers)
	if err != nil {
		return ServerAuthSnapshot{}, fmt.Errorf("marshal known_passwd_users: %w", err)
	}
	anomaliesJSON, err := json.Marshal(snap.Anomalies)
	if err != nil {
		return ServerAuthSnapshot{}, fmt.Errorf("marshal anomalies: %w", err)
	}

	if err := tx.QueryRowContext(
		ctx,
		sqlUpdateSnapshotAfterAck,
		string(recentJSON),
		string(newUsersJSON),
		string(knownUsersJSON),
		string(anomaliesJSON),
		serverID,
	).Scan(&snap.UpdatedAt); err != nil {
		return ServerAuthSnapshot{}, fmt.Errorf("update snapshot after ack: %w", err)
	}

	if _, err := tx.ExecContext(ctx, sqlUpdateServerAuthAnomalyFlagOnly, false, serverID); err != nil {
		return ServerAuthSnapshot{}, fmt.Errorf("clear server auth_anomaly_detected: %w", err)
	}

	knownIPs, err := listKnownLoginIPs(ctx, tx, serverID)
	if err != nil {
		return ServerAuthSnapshot{}, err
	}
	snap.KnownLoginIPs = knownIPs
	return snap, nil
}

// ListFleetAuthWatch returns scoped fleet Auth Watch summary aggregates and
// per-server rows ordered by anomaly first, then 1h failed logins descending,
// then server name ascending.
//
// Semantics of allowedServerIDs:
//   - nil: unrestricted (all servers)
//   - non-nil empty slice ([]int64{}): zero servers and zero aggregates
func (s *Store) ListFleetAuthWatch(ctx context.Context, allowedServerIDs []int64) (FleetAuthWatchResponse, error) {
	var trustedCount int
	if err := s.db.QueryRowContext(ctx, sqlCountTrustedCIDRs).Scan(&trustedCount); err != nil {
		return FleetAuthWatchResponse{}, fmt.Errorf("count trusted CIDRs: %w", err)
	}

	out := FleetAuthWatchResponse{
		Summary: FleetAuthWatchSummary{
			TrustedCIDRsCount: trustedCount,
		},
		Servers: []FleetAuthWatchRow{},
	}

	if allowedServerIDs != nil && len(allowedServerIDs) == 0 {
		return out, nil
	}

	var (
		rows *sql.Rows
		err  error
	)
	if allowedServerIDs == nil {
		rows, err = s.db.QueryContext(ctx, sqlListFleetAuthWatchAll)
	} else {
		rows, err = s.db.QueryContext(ctx, sqlListFleetAuthWatchScoped, allowedServerIDs)
	}
	if err != nil {
		return FleetAuthWatchResponse{}, fmt.Errorf("list fleet auth watch: %w", err)
	}
	defer func() { _ = rows.Close() }()

	for rows.Next() {
		var (
			r         FleetAuthWatchRow
			auditedAt sql.NullTime
		)
		if err := rows.Scan(
			&r.ServerID,
			&r.ServerName,
			&r.Hostname,
			&r.AuthAnomalyDetected,
			&r.AuthFailedLogins1h,
			&r.FailedLogins24h,
			&r.AcceptedLogins24h,
			&r.LogSource,
			&r.LogSourceRestricted,
			&r.AuthGuardEngine,
			&r.GuardActive,
			&r.GuardRestricted,
			&r.GuardBannedCount,
			&r.AnomaliesCount,
			&auditedAt,
		); err != nil {
			return FleetAuthWatchResponse{}, fmt.Errorf("scan fleet auth watch row: %w", err)
		}
		if auditedAt.Valid {
			t := auditedAt.Time.UTC()
			r.AuthAuditedAt = &t
			out.Summary.ScannedServers++
			if !r.GuardActive && !r.GuardRestricted {
				out.Summary.ServersWithoutGuard++
			}
		}
		if r.AuthAnomalyDetected {
			out.Summary.ServersWithAnomalies++
		}
		out.Summary.TotalFailedLogins1h += r.AuthFailedLogins1h
		out.Summary.TotalAcceptedLogins24 += r.AcceptedLogins24h
		out.Servers = append(out.Servers, r)
	}
	if err := rows.Err(); err != nil {
		return FleetAuthWatchResponse{}, fmt.Errorf("iterate fleet auth watch rows: %w", err)
	}

	out.Summary.TotalServers = len(out.Servers)
	return out, nil
}

// ListTrustedCIDRs returns all fleet-wide trusted CIDRs ordered by CIDR ascending.
func (s *Store) ListTrustedCIDRs(ctx context.Context) ([]TrustedCIDR, error) {
	return listTrustedCIDRs(ctx, s.db)
}

// CreateTrustedCIDR validates, canonicalizes, and inserts a new fleet-wide
// trusted CIDR, then re-evaluates auth.new_login_ip anomalies across all
// currently anomalous servers within the same transaction.
func (s *Store) CreateTrustedCIDR(ctx context.Context, cidr, label string, createdBy *int64) (TrustedCIDR, []int64, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return TrustedCIDR{}, nil, fmt.Errorf("begin create trusted CIDR tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	created, affectedIDs, err := CreateTrustedCIDRTx(ctx, tx, cidr, label, createdBy)
	if err != nil {
		return TrustedCIDR{}, nil, err
	}
	if err := tx.Commit(); err != nil {
		return TrustedCIDR{}, nil, fmt.Errorf("commit create trusted CIDR tx: %w", err)
	}
	return created, affectedIDs, nil
}

// CreateTrustedCIDRTx inserts a trusted CIDR and re-evaluates affected server
// snapshots inside a caller-managed transaction.
func CreateTrustedCIDRTx(ctx context.Context, tx *sql.Tx, cidr, label string, createdBy *int64) (TrustedCIDR, []int64, error) {
	canonicalCIDR, cleanLabel, err := ValidateTrustedCIDRInput(cidr, label)
	if err != nil {
		return TrustedCIDR{}, nil, err
	}

	var (
		out       TrustedCIDR
		createdID sql.NullInt64
	)
	var createdByArg any
	if createdBy != nil && *createdBy > 0 {
		createdByArg = *createdBy
	}
	err = tx.QueryRowContext(ctx, sqlInsertTrustedCIDR, canonicalCIDR, cleanLabel, createdByArg).Scan(
		&out.ID,
		&out.CIDR,
		&out.Label,
		&createdID,
		&out.CreatedAt,
	)
	if err != nil {
		if isUniqueViolation(err) {
			return TrustedCIDR{}, nil, ErrDuplicateCIDR
		}
		return TrustedCIDR{}, nil, fmt.Errorf("insert auth_trusted_cidrs: %w", err)
	}
	if createdID.Valid {
		v := createdID.Int64
		out.CreatedBy = &v
	}

	allCIDRs, err := listTrustedCIDRs(ctx, tx)
	if err != nil {
		return TrustedCIDR{}, nil, err
	}

	// Lock all currently anomalous snapshots and batch-preload their known login IPs.
	anomalousSnaps, err := listAnomalousSnapshotsForUpdate(ctx, tx)
	if err != nil {
		return TrustedCIDR{}, nil, err
	}
	if len(anomalousSnaps) == 0 {
		return out, []int64{}, nil
	}

	serverIDs := make([]int64, 0, len(anomalousSnaps))
	for _, snap := range anomalousSnaps {
		serverIDs = append(serverIDs, snap.ServerID)
	}
	knownByServer, err := listKnownLoginIPsBatch(ctx, tx, serverIDs)
	if err != nil {
		return TrustedCIDR{}, nil, err
	}

	affectedIDs := make([]int64, 0)
	for i := range anomalousSnaps {
		snap := &anomalousSnaps[i]
		if !ReevaluateLoginIPAnomalies(snap, knownByServer[snap.ServerID], allCIDRs) {
			continue
		}
		recentJSON, err := json.Marshal(snap.RecentLogins)
		if err != nil {
			return TrustedCIDR{}, nil, fmt.Errorf("marshal recent_logins: %w", err)
		}
		anomaliesJSON, err := json.Marshal(snap.Anomalies)
		if err != nil {
			return TrustedCIDR{}, nil, fmt.Errorf("marshal anomalies: %w", err)
		}
		if _, err := tx.ExecContext(
			ctx,
			sqlUpdateSnapshotAfterCIDRReeval,
			string(recentJSON),
			string(anomaliesJSON),
			snap.AnomalyDetected,
			snap.ServerID,
		); err != nil {
			return TrustedCIDR{}, nil, fmt.Errorf("update snapshot %d after CIDR add: %w", snap.ServerID, err)
		}
		if _, err := tx.ExecContext(ctx, sqlUpdateServerAuthAnomalyFlagOnly, snap.AnomalyDetected, snap.ServerID); err != nil {
			return TrustedCIDR{}, nil, fmt.Errorf("update server %d anomaly flag after CIDR add: %w", snap.ServerID, err)
		}
		affectedIDs = append(affectedIDs, snap.ServerID)
	}

	sort.Slice(affectedIDs, func(i, j int) bool { return affectedIDs[i] < affectedIDs[j] })
	return out, affectedIDs, nil
}

// DeleteTrustedCIDR removes a trusted CIDR by ID, returning ErrNotFound when absent.
func (s *Store) DeleteTrustedCIDR(ctx context.Context, id int64) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin delete trusted CIDR tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if err := DeleteTrustedCIDRTx(ctx, tx, id); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit delete trusted CIDR tx: %w", err)
	}
	return nil
}

// DeleteTrustedCIDRTx deletes a trusted CIDR inside a caller-managed transaction.
func DeleteTrustedCIDRTx(ctx context.Context, tx *sql.Tx, id int64) error {
	if id <= 0 {
		return fmt.Errorf("%w: id must be positive", ErrInvalidInput)
	}
	res, err := tx.ExecContext(ctx, sqlDeleteTrustedCIDR, id)
	if err != nil {
		return fmt.Errorf("delete auth_trusted_cidrs %d: %w", id, err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("rows affected delete auth_trusted_cidrs: %w", err)
	}
	if affected == 0 {
		return ErrNotFound
	}
	return nil
}

func scanSnapshotRow(row *sql.Row) (ServerAuthSnapshot, error) {
	var (
		snap          ServerAuthSnapshot
		topFailedRaw  []byte
		recentRaw     []byte
		newUsersRaw   []byte
		knownUsersRaw []byte
		guardRaw      []byte
		anomaliesRaw  []byte
	)
	if err := row.Scan(
		&snap.ServerID,
		&snap.LogSource,
		&snap.LogSourceRestricted,
		&snap.FailedLogins1h,
		&snap.FailedLogins24h,
		&snap.AcceptedLogins24h,
		&topFailedRaw,
		&recentRaw,
		&newUsersRaw,
		&knownUsersRaw,
		&guardRaw,
		&anomaliesRaw,
		&snap.AnomalyDetected,
		&snap.BaselineInitialized,
		&snap.AuditedAt,
		&snap.UpdatedAt,
	); err != nil {
		return ServerAuthSnapshot{}, err
	}
	if err := decodeSnapshotJSON(&snap, topFailedRaw, recentRaw, newUsersRaw, knownUsersRaw, guardRaw, anomaliesRaw); err != nil {
		return ServerAuthSnapshot{}, err
	}
	return snap, nil
}

func listAnomalousSnapshotsForUpdate(ctx context.Context, q queryRower) ([]ServerAuthSnapshot, error) {
	rows, err := q.QueryContext(ctx, sqlListAnomalousSnapshotsForUpdate)
	if err != nil {
		return nil, fmt.Errorf("list anomalous auth snapshots: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var snaps []ServerAuthSnapshot
	for rows.Next() {
		var (
			snap          ServerAuthSnapshot
			topFailedRaw  []byte
			recentRaw     []byte
			newUsersRaw   []byte
			knownUsersRaw []byte
			guardRaw      []byte
			anomaliesRaw  []byte
		)
		if err := rows.Scan(
			&snap.ServerID,
			&snap.LogSource,
			&snap.LogSourceRestricted,
			&snap.FailedLogins1h,
			&snap.FailedLogins24h,
			&snap.AcceptedLogins24h,
			&topFailedRaw,
			&recentRaw,
			&newUsersRaw,
			&knownUsersRaw,
			&guardRaw,
			&anomaliesRaw,
			&snap.AnomalyDetected,
			&snap.BaselineInitialized,
			&snap.AuditedAt,
			&snap.UpdatedAt,
		); err != nil {
			return nil, fmt.Errorf("scan anomalous auth snapshot: %w", err)
		}
		if err := decodeSnapshotJSON(&snap, topFailedRaw, recentRaw, newUsersRaw, knownUsersRaw, guardRaw, anomaliesRaw); err != nil {
			return nil, err
		}
		snaps = append(snaps, snap)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate anomalous auth snapshots: %w", err)
	}
	return snaps, nil
}

func decodeSnapshotJSON(
	snap *ServerAuthSnapshot,
	topFailedRaw, recentRaw, newUsersRaw, knownUsersRaw, guardRaw, anomaliesRaw []byte,
) error {
	if len(topFailedRaw) > 0 {
		if err := json.Unmarshal(topFailedRaw, &snap.TopFailedIPs); err != nil {
			return fmt.Errorf("unmarshal top_failed_ips: %w", err)
		}
	}
	if len(recentRaw) > 0 {
		if err := json.Unmarshal(recentRaw, &snap.RecentLogins); err != nil {
			return fmt.Errorf("unmarshal recent_logins: %w", err)
		}
	}
	if len(newUsersRaw) > 0 {
		if err := json.Unmarshal(newUsersRaw, &snap.NewUsersDetected); err != nil {
			return fmt.Errorf("unmarshal new_users_detected: %w", err)
		}
	}
	if len(knownUsersRaw) > 0 {
		if err := json.Unmarshal(knownUsersRaw, &snap.KnownPasswdUsers); err != nil {
			return fmt.Errorf("unmarshal known_passwd_users: %w", err)
		}
	}
	if len(guardRaw) > 0 {
		if err := json.Unmarshal(guardRaw, &snap.GuardStatus); err != nil {
			return fmt.Errorf("unmarshal guard_status: %w", err)
		}
	}
	if len(anomaliesRaw) > 0 {
		if err := json.Unmarshal(anomaliesRaw, &snap.Anomalies); err != nil {
			return fmt.Errorf("unmarshal anomalies: %w", err)
		}
	}
	normalizeSnapshotSlices(snap)
	return nil
}

func normalizeSnapshotSlices(snap *ServerAuthSnapshot) {
	if snap.TopFailedIPs == nil {
		snap.TopFailedIPs = []TopFailedIP{}
	}
	if snap.RecentLogins == nil {
		snap.RecentLogins = []AcceptedLogin{}
	}
	if snap.NewUsersDetected == nil {
		snap.NewUsersDetected = []NewLinuxUser{}
	}
	if snap.KnownPasswdUsers == nil {
		snap.KnownPasswdUsers = []PasswdUserFact{}
	}
	if snap.Anomalies == nil {
		snap.Anomalies = []AuthAnomaly{}
	}
	if snap.GuardStatus.Engine == "" {
		snap.GuardStatus.Engine = GuardEngineNone
	}
}

func listKnownLoginIPs(ctx context.Context, q queryRower, serverID int64) ([]KnownLoginIP, error) {
	rows, err := q.QueryContext(ctx, sqlListKnownLoginIPsForServer, serverID)
	if err != nil {
		return nil, fmt.Errorf("list known login ips for server %d: %w", serverID, err)
	}
	defer func() { _ = rows.Close() }()

	out := make([]KnownLoginIP, 0)
	for rows.Next() {
		var k KnownLoginIP
		if err := rows.Scan(&k.ServerID, &k.SourceIP, &k.FirstSeenAt, &k.LastSeenAt); err != nil {
			return nil, fmt.Errorf("scan known login ip: %w", err)
		}
		out = append(out, k)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate known login ips: %w", err)
	}
	return out, nil
}

func listKnownLoginIPsBatch(ctx context.Context, q queryRower, serverIDs []int64) (map[int64][]KnownLoginIP, error) {
	out := make(map[int64][]KnownLoginIP, len(serverIDs))
	if len(serverIDs) == 0 {
		return out, nil
	}
	rows, err := q.QueryContext(ctx, sqlListKnownLoginIPsForServers, serverIDs)
	if err != nil {
		return nil, fmt.Errorf("batch list known login ips: %w", err)
	}
	defer func() { _ = rows.Close() }()

	for rows.Next() {
		var k KnownLoginIP
		if err := rows.Scan(&k.ServerID, &k.SourceIP, &k.FirstSeenAt, &k.LastSeenAt); err != nil {
			return nil, fmt.Errorf("scan batch known login ip: %w", err)
		}
		out[k.ServerID] = append(out[k.ServerID], k)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate batch known login ips: %w", err)
	}
	return out, nil
}

func listTrustedCIDRs(ctx context.Context, q queryRower) ([]TrustedCIDR, error) {
	rows, err := q.QueryContext(ctx, sqlListTrustedCIDRs)
	if err != nil {
		return nil, fmt.Errorf("list auth_trusted_cidrs: %w", err)
	}
	defer func() { _ = rows.Close() }()

	out := make([]TrustedCIDR, 0)
	for rows.Next() {
		var (
			c         TrustedCIDR
			createdBy sql.NullInt64
		)
		if err := rows.Scan(&c.ID, &c.CIDR, &c.Label, &createdBy, &c.CreatedAt); err != nil {
			return nil, fmt.Errorf("scan auth_trusted_cidrs: %w", err)
		}
		if createdBy.Valid {
			v := createdBy.Int64
			c.CreatedBy = &v
		}
		out = append(out, c)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate auth_trusted_cidrs: %w", err)
	}
	return out, nil
}

func isUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}
