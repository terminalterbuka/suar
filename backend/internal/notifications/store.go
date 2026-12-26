package notifications

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	sqlInsertNotification = `
		INSERT INTO in_app_notifications (kind, severity, title, body, server_id, probe_id, rule_id, link_path)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		RETURNING id, created_at`

	sqlPruneNotifications = `
		DELETE FROM in_app_notifications
		WHERE created_at < NOW() - ($1 * INTERVAL '1 day')
		   OR id <= COALESCE(
		        (SELECT id FROM in_app_notifications ORDER BY id DESC OFFSET $2 LIMIT 1),
		        0
		      )`

	sqlListUnrestricted = `
		SELECT id, kind, severity, title, body, server_id, probe_id, rule_id, link_path, created_at
		FROM in_app_notifications
		WHERE ($1::bigint <= 0 OR id < $1::bigint)
		ORDER BY id DESC
		LIMIT $2`

	sqlListScoped = `
		SELECT id, kind, severity, title, body, server_id, probe_id, rule_id, link_path, created_at
		FROM in_app_notifications
		WHERE ($1::bigint <= 0 OR id < $1::bigint)
		  AND (
		    (server_id IS NOT NULL AND server_id = ANY($2))
		    OR (server_id IS NULL AND probe_id IS NOT NULL AND probe_id = ANY($3))
		    OR (server_id IS NULL AND probe_id IS NULL AND kind = 'system.info')
		  )
		ORDER BY id DESC
		LIMIT $4`

	sqlListSinceUnrestricted = `
		SELECT id, kind, severity, title, body, server_id, probe_id, rule_id, link_path, created_at
		FROM in_app_notifications
		WHERE id > $1
		ORDER BY id ASC
		LIMIT $2`

	sqlListSinceScoped = `
		SELECT id, kind, severity, title, body, server_id, probe_id, rule_id, link_path, created_at
		FROM in_app_notifications
		WHERE id > $1
		  AND (
		    (server_id IS NOT NULL AND server_id = ANY($2))
		    OR (server_id IS NULL AND probe_id IS NOT NULL AND probe_id = ANY($3))
		    OR (server_id IS NULL AND probe_id IS NULL AND kind = 'system.info')
		  )
		ORDER BY id ASC
		LIMIT $4`

	sqlCountUnreadUnrestricted = `
		SELECT COUNT(*)
		FROM in_app_notifications
		WHERE id > $1`

	sqlCountUnreadScoped = `
		SELECT COUNT(*)
		FROM in_app_notifications
		WHERE id > $1
		  AND (
		    (server_id IS NOT NULL AND server_id = ANY($2))
		    OR (server_id IS NULL AND probe_id IS NOT NULL AND probe_id = ANY($3))
		    OR (server_id IS NULL AND probe_id IS NULL AND kind = 'system.info')
		  )`

	sqlLatestIDUnrestricted = `
		SELECT COALESCE(MAX(id), 0)
		FROM in_app_notifications`

	sqlLatestIDScoped = `
		SELECT COALESCE(MAX(id), 0)
		FROM in_app_notifications
		WHERE (server_id IS NOT NULL AND server_id = ANY($1))
		   OR (server_id IS NULL AND probe_id IS NOT NULL AND probe_id = ANY($2))
		   OR (server_id IS NULL AND probe_id IS NULL AND kind = 'system.info')`

	sqlMarkReadUpTo = `
		INSERT INTO user_notification_prefs (user_id, last_read_notification_id, updated_at)
		VALUES ($1, $2, NOW())
		ON CONFLICT (user_id) DO UPDATE SET
			last_read_notification_id = GREATEST(user_notification_prefs.last_read_notification_id, EXCLUDED.last_read_notification_id),
			updated_at = NOW()
		RETURNING last_read_notification_id`

	sqlGetUserPrefs = `
		SELECT user_id, last_read_notification_id, last_seen_version, updated_at
		FROM user_notification_prefs
		WHERE user_id = $1`

	sqlSetLastSeenVersion = `
		INSERT INTO user_notification_prefs (user_id, last_read_notification_id, last_seen_version, updated_at)
		VALUES ($1, 0, $2, NOW())
		ON CONFLICT (user_id) DO UPDATE
		SET last_seen_version = EXCLUDED.last_seen_version,
		    updated_at = NOW()`
)

// Store persists in-app notifications and per-user notification preferences in PostgreSQL.
type Store struct {
	db               *sql.DB
	retentionDays    int
	retentionMaxRows int
}

// NewStore creates a PostgreSQL-backed notification store with default retention limits.
func NewStore(db *sql.DB) *Store {
	return &Store{
		db:               db,
		retentionDays:    DefaultRetentionDays,
		retentionMaxRows: DefaultRetentionMaxRows,
	}
}

// SetRetention overrides retention bounds (primarily for testing).
func (s *Store) SetRetention(days, maxRows int) {
	if days > 0 {
		s.retentionDays = days
	}
	if maxRows > 0 {
		s.retentionMaxRows = maxRows
	}
}

// Insert validates, sanitizes, and persists a notification, then prunes old records
// beyond the configured retention window and maximum row count.
func (s *Store) Insert(ctx context.Context, n Notification) (Notification, error) {
	if s == nil || s.db == nil {
		return Notification{}, errors.New("notifications store not initialized")
	}
	n.Kind = strings.TrimSpace(n.Kind)
	if !isValidKind(n.Kind) {
		return Notification{}, errors.New("invalid notification kind")
	}
	n.Severity = strings.TrimSpace(n.Severity)
	if !isValidSeverity(n.Severity) {
		return Notification{}, errors.New("invalid notification severity")
	}
	n.Title = sanitizeSingleLine(n.Title, MaxTitleRunes)
	if n.Title == "" {
		return Notification{}, errors.New("notification title is required")
	}
	n.Body = sanitizeSingleLine(n.Body, MaxBodyRunes)
	n.LinkPath = sanitizeSingleLine(n.LinkPath, MaxLinkRunes)

	err := s.db.QueryRowContext(ctx, sqlInsertNotification,
		n.Kind, n.Severity, n.Title, n.Body,
		n.ServerID, n.ProbeID, n.RuleID, n.LinkPath,
	).Scan(&n.ID, &n.CreatedAt)
	if err != nil {
		return Notification{}, err
	}
	n.CreatedAt = n.CreatedAt.UTC()

	if _, err := s.db.ExecContext(ctx, sqlPruneNotifications, s.retentionDays, s.retentionMaxRows); err != nil {
		return n, err
	}
	return n, nil
}

// ListForScope returns a paginated slice of notifications visible to scope,
// together with the user's lastReadId and unreadCount within that scope.
func (s *Store) ListForScope(ctx context.Context, userID int64, scope ScopeIDs, filter ListFilter) (ListPage, error) {
	if s == nil || s.db == nil {
		return ListPage{Items: make([]Notification, 0)}, errors.New("notifications store not initialized")
	}
	limit := filter.Limit
	if limit <= 0 {
		limit = DefaultListLimit
	}
	if limit > MaxListLimit {
		limit = MaxListLimit
	}
	beforeID := filter.BeforeID
	if beforeID < 0 {
		beforeID = 0
	}

	var rows *sql.Rows
	var err error
	if scope.Unrestricted {
		rows, err = s.db.QueryContext(ctx, sqlListUnrestricted, beforeID, limit+1)
	} else {
		rows, err = s.db.QueryContext(ctx, sqlListScoped, beforeID, nonNilInt64Slice(scope.ServerIDs), nonNilInt64Slice(scope.ProbeIDs), limit+1)
	}
	if err != nil {
		return ListPage{Items: make([]Notification, 0)}, err
	}
	defer rows.Close()

	items, err := scanNotifications(rows)
	if err != nil {
		return ListPage{Items: make([]Notification, 0)}, err
	}

	hasMore := len(items) > limit
	if hasMore {
		items = items[:limit]
	}

	unreadCount, lastReadID, err := s.CountUnreadForScope(ctx, userID, scope)
	if err != nil {
		return ListPage{Items: make([]Notification, 0)}, err
	}

	return ListPage{
		Items:       items,
		UnreadCount: unreadCount,
		LastReadID:  lastReadID,
		HasMore:     hasMore,
	}, nil
}

// ListSinceIDForScope returns notifications with id > afterID visible to scope,
// ordered ascending by id, capped at MaxReplayLimit. Used for SSE Last-Event-ID replay.
func (s *Store) ListSinceIDForScope(ctx context.Context, scope ScopeIDs, afterID int64, limit int) ([]Notification, error) {
	if s == nil || s.db == nil {
		return make([]Notification, 0), errors.New("notifications store not initialized")
	}
	if afterID < 0 {
		afterID = 0
	}
	if limit <= 0 {
		limit = DefaultReplayLimit
	}
	if limit > MaxReplayLimit {
		limit = MaxReplayLimit
	}

	var rows *sql.Rows
	var err error
	if scope.Unrestricted {
		rows, err = s.db.QueryContext(ctx, sqlListSinceUnrestricted, afterID, limit)
	} else {
		rows, err = s.db.QueryContext(ctx, sqlListSinceScoped, afterID, nonNilInt64Slice(scope.ServerIDs), nonNilInt64Slice(scope.ProbeIDs), limit)
	}
	if err != nil {
		return make([]Notification, 0), err
	}
	defer rows.Close()

	return scanNotifications(rows)
}

// CountUnreadForScope returns the unread notification count within scope for userID
// along with the user's current last_read_notification_id.
func (s *Store) CountUnreadForScope(ctx context.Context, userID int64, scope ScopeIDs) (int64, int64, error) {
	if s == nil || s.db == nil {
		return 0, 0, errors.New("notifications store not initialized")
	}
	prefs, err := s.GetPrefs(ctx, userID)
	if err != nil {
		return 0, 0, err
	}

	var count int64
	if scope.Unrestricted {
		err = s.db.QueryRowContext(ctx, sqlCountUnreadUnrestricted, prefs.LastReadNotificationID).Scan(&count)
	} else {
		err = s.db.QueryRowContext(ctx, sqlCountUnreadScoped, prefs.LastReadNotificationID, nonNilInt64Slice(scope.ServerIDs), nonNilInt64Slice(scope.ProbeIDs)).Scan(&count)
	}
	if err != nil {
		return 0, 0, err
	}
	return count, prefs.LastReadNotificationID, nil
}

// LatestIDForScope returns the highest notification ID visible within scope (0 if none).
func (s *Store) LatestIDForScope(ctx context.Context, scope ScopeIDs) (int64, error) {
	if s == nil || s.db == nil {
		return 0, errors.New("notifications store not initialized")
	}
	var maxID int64
	var err error
	if scope.Unrestricted {
		err = s.db.QueryRowContext(ctx, sqlLatestIDUnrestricted).Scan(&maxID)
	} else {
		err = s.db.QueryRowContext(ctx, sqlLatestIDScoped, nonNilInt64Slice(scope.ServerIDs), nonNilInt64Slice(scope.ProbeIDs)).Scan(&maxID)
	}
	if err != nil {
		return 0, err
	}
	return maxID, nil
}

// MarkReadUpTo monotonically advances userID's last_read_notification_id without
// ever moving it backwards or overwriting last_seen_version.
func (s *Store) MarkReadUpTo(ctx context.Context, userID, lastReadID int64) (int64, error) {
	if s == nil || s.db == nil {
		return 0, errors.New("notifications store not initialized")
	}
	if userID <= 0 {
		return 0, errors.New("invalid user id")
	}
	if lastReadID < 0 {
		lastReadID = 0
	}
	var updated int64
	if err := s.db.QueryRowContext(ctx, sqlMarkReadUpTo, userID, lastReadID).Scan(&updated); err != nil {
		return 0, err
	}
	return updated, nil
}

// GetPrefs returns userID's notification preferences, or a clean zero value when no row exists.
func (s *Store) GetPrefs(ctx context.Context, userID int64) (UserPrefs, error) {
	if s == nil || s.db == nil {
		return UserPrefs{}, errors.New("notifications store not initialized")
	}
	var p UserPrefs
	err := s.db.QueryRowContext(ctx, sqlGetUserPrefs, userID).Scan(
		&p.UserID, &p.LastReadNotificationID, &p.LastSeenVersion, &p.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return UserPrefs{UserID: userID}, nil
	}
	if err != nil {
		return UserPrefs{}, err
	}
	p.UpdatedAt = p.UpdatedAt.UTC()
	return p, nil
}

// SetLastSeenVersion records the latest release version acknowledged by userID
// without modifying last_read_notification_id.
func (s *Store) SetLastSeenVersion(ctx context.Context, userID int64, version string) error {
	if s == nil || s.db == nil {
		return errors.New("notifications store not initialized")
	}
	if userID <= 0 {
		return errors.New("invalid user id")
	}
	v := sanitizeSingleLine(version, 64)
	if v == "" {
		return errors.New("version is required")
	}
	_, err := s.db.ExecContext(ctx, sqlSetLastSeenVersion, userID, v)
	return err
}

func scanNotifications(rows *sql.Rows) ([]Notification, error) {
	items := make([]Notification, 0)
	for rows.Next() {
		var n Notification
		var serverID, probeID, ruleID sql.NullInt64
		if err := rows.Scan(
			&n.ID, &n.Kind, &n.Severity, &n.Title, &n.Body,
			&serverID, &probeID, &ruleID, &n.LinkPath, &n.CreatedAt,
		); err != nil {
			return make([]Notification, 0), err
		}
		if serverID.Valid {
			v := serverID.Int64
			n.ServerID = &v
		}
		if probeID.Valid {
			v := probeID.Int64
			n.ProbeID = &v
		}
		if ruleID.Valid {
			v := ruleID.Int64
			n.RuleID = &v
		}
		n.CreatedAt = n.CreatedAt.UTC()
		items = append(items, n)
	}
	if err := rows.Err(); err != nil {
		return make([]Notification, 0), err
	}
	return items, nil
}

func nonNilInt64Slice(in []int64) []int64 {
	if in == nil {
		return []int64{}
	}
	return in
}

func isValidKind(kind string) bool {
	switch kind {
	case KindAlertFiring, KindAlertResolved, KindSystemInfo:
		return true
	default:
		return false
	}
}

func isValidSeverity(sev string) bool {
	switch sev {
	case SeverityCritical, SeverityWarning, SeverityResolved, SeverityInfo:
		return true
	default:
		return false
	}
}

func sanitizeSingleLine(s string, maxRunes int) string {
	var b strings.Builder
	b.Grow(len(s))
	prevSpace := false
	for _, r := range s {
		if r == '\r' || r == '\n' || r == '\t' || unicode.IsControl(r) {
			if !prevSpace {
				b.WriteByte(' ')
				prevSpace = true
			}
			continue
		}
		if unicode.IsSpace(r) {
			if !prevSpace {
				b.WriteByte(' ')
				prevSpace = true
			}
			continue
		}
		b.WriteRune(r)
		prevSpace = false
	}
	out := strings.TrimSpace(b.String())
	if maxRunes <= 0 || utf8.RuneCountInString(out) <= maxRunes {
		return out
	}
	runes := []rune(out)
	return strings.TrimSpace(string(runes[:maxRunes]))
}
