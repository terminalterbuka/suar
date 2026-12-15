package audit

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	DefaultPage     = 1
	DefaultPageSize = 25
	MaxPageSize     = 100
	MaxPage         = 100000
	MaxQueryRunes   = 128
)

// ErrInvalidQuery indicates invalid audit query parameters.
var ErrInvalidQuery = errors.New("invalid audit query")

// QueryParams filters and paginates audit event queries.
type QueryParams struct {
	Q        string
	Action   string
	Source   string
	UserID   int64
	From     *time.Time
	To       *time.Time
	Page     int
	PageSize int
}

// NormalizeQueryParams trims string filters and fills default pagination values.
func NormalizeQueryParams(q QueryParams) QueryParams {
	q.Q = strings.TrimSpace(q.Q)
	q.Action = strings.TrimSpace(q.Action)
	q.Source = strings.ToLower(strings.TrimSpace(q.Source))
	if q.Page == 0 {
		q.Page = DefaultPage
	}
	if q.PageSize == 0 {
		q.PageSize = DefaultPageSize
	}
	return q
}

// ValidateQueryParams checks bounds on normalized audit query parameters.
func ValidateQueryParams(q QueryParams) error {
	if utf8.RuneCountInString(q.Q) > MaxQueryRunes {
		return fmt.Errorf("%w: q too long", ErrInvalidQuery)
	}
	if utf8.RuneCountInString(q.Action) > MaxQueryRunes {
		return fmt.Errorf("%w: action too long", ErrInvalidQuery)
	}
	if q.Source != "" && q.Source != SourceWeb && q.Source != SourceMCP {
		return fmt.Errorf("%w: invalid source", ErrInvalidQuery)
	}
	if q.UserID < 0 {
		return fmt.Errorf("%w: negative userId", ErrInvalidQuery)
	}
	if q.Page < 1 || q.Page > MaxPage {
		return fmt.Errorf("%w: invalid page", ErrInvalidQuery)
	}
	if q.PageSize < 1 || q.PageSize > MaxPageSize {
		return fmt.Errorf("%w: invalid pageSize", ErrInvalidQuery)
	}
	return nil
}

// EventRecord is one hydrated audit log entry joined with actor identity.
type EventRecord struct {
	ID            int64
	UserID        *int64
	Username      *string
	UserRole      *string
	Action        string
	ResourceType  string
	ResourceID    *int64
	Outcome       string
	CorrelationID string
	Source        string
	Metadata      map[string]any
	CreatedAt     time.Time
}

// Pagination describes the current page and total matching rows.
type Pagination struct {
	Page       int
	PageSize   int
	Total      int64
	TotalPages int
}

// FilterUser represents an account available for audit user filtering.
type FilterUser struct {
	ID       int64
	Username string
	Role     string
}

// FiltersMetadata provides distinct action names and users for filter UIs.
type FiltersMetadata struct {
	Actions []string
	Users   []FilterUser
}

// QueryResult holds one page of audit events, pagination metadata, and filters.
type QueryResult struct {
	Items      []EventRecord
	Pagination Pagination
	Filters    FiltersMetadata
}

func escapeLike(v string) string {
	var b strings.Builder
	b.Grow(len(v))
	for _, r := range v {
		switch r {
		case '\\', '%', '_':
			b.WriteByte('\\')
		}
		b.WriteRune(r)
	}
	return b.String()
}

func buildAuditWhere(q QueryParams) (string, []any) {
	clauses := make([]string, 0, 5)
	args := make([]any, 0, 6)
	nextParam := func(v any) string {
		args = append(args, v)
		return fmt.Sprintf("$%d", len(args))
	}

	if q.Q != "" {
		p := nextParam("%" + escapeLike(q.Q) + "%")
		clauses = append(clauses, fmt.Sprintf(
			`(ae.action ILIKE %s ESCAPE '\' OR COALESCE(u.username, '') ILIKE %s ESCAPE '\' OR ae.correlation_id ILIKE %s ESCAPE '\' OR COALESCE(ae.metadata::text, '') ILIKE %s ESCAPE '\')`,
			p, p, p, p,
		))
	}
	if q.Action != "" {
		if strings.Contains(q.Action, ".") {
			p := nextParam(q.Action)
			clauses = append(clauses, fmt.Sprintf(`ae.action = %s`, p))
		} else {
			exact := nextParam(q.Action)
			prefix := nextParam(escapeLike(q.Action) + ".%")
			clauses = append(clauses, fmt.Sprintf(`(ae.action = %s OR ae.action LIKE %s ESCAPE '\')`, exact, prefix))
		}
	}
	if q.UserID > 0 {
		p := nextParam(q.UserID)
		clauses = append(clauses, fmt.Sprintf(`ae.user_id = %s`, p))
	}
	if q.Source != "" {
		p := nextParam(q.Source)
		clauses = append(clauses, fmt.Sprintf(`ae.source = %s`, p))
	}
	if q.From != nil {
		p := nextParam(q.From.UTC())
		clauses = append(clauses, fmt.Sprintf(`ae.created_at >= %s`, p))
	}
	if q.To != nil {
		p := nextParam(q.To.UTC())
		clauses = append(clauses, fmt.Sprintf(`ae.created_at <= %s`, p))
	}

	return strings.Join(clauses, " AND "), args
}

// ListEvents returns a filtered, paginated page of audit events ordered newest
// first alongside distinct action and user filter metadata.
func (s *Store) ListEvents(ctx context.Context, q QueryParams) (QueryResult, error) {
	q = NormalizeQueryParams(q)
	if err := ValidateQueryParams(q); err != nil {
		return QueryResult{}, err
	}

	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return QueryResult{}, fmt.Errorf("begin audit query: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	where, args := buildAuditWhere(q)
	fromJoin := ` FROM audit_events ae LEFT JOIN users u ON u.id = ae.user_id`

	countSQL := `SELECT COUNT(*)` + fromJoin
	if where != "" {
		countSQL += ` WHERE ` + where
	}
	var total int64
	if err := tx.QueryRowContext(ctx, countSQL, args...).Scan(&total); err != nil {
		return QueryResult{}, fmt.Errorf("count audit events: %w", err)
	}

	totalPages := 0
	if total > 0 {
		totalPages = int((total + int64(q.PageSize) - 1) / int64(q.PageSize))
	}

	listArgs := append([]any(nil), args...)
	limitParam := fmt.Sprintf("$%d", len(listArgs)+1)
	offsetParam := fmt.Sprintf("$%d", len(listArgs)+2)
	listArgs = append(listArgs, q.PageSize, (q.Page-1)*q.PageSize)

	listSQL := `SELECT ae.id, ae.user_id, u.username, u.role, ae.action, ae.resource_type,
		ae.resource_id, ae.outcome, ae.correlation_id, ae.source, ae.metadata, ae.created_at` + fromJoin
	if where != "" {
		listSQL += ` WHERE ` + where
	}
	listSQL += fmt.Sprintf(` ORDER BY ae.created_at DESC, ae.id DESC LIMIT %s OFFSET %s`, limitParam, offsetParam)

	rows, err := tx.QueryContext(ctx, listSQL, listArgs...)
	if err != nil {
		return QueryResult{}, fmt.Errorf("query audit events: %w", err)
	}
	defer rows.Close()

	items := make([]EventRecord, 0)
	for rows.Next() {
		var rec EventRecord
		var userID, resourceID sql.NullInt64
		var username, userRole, rawMeta sql.NullString
		var createdAt time.Time

		if err := rows.Scan(
			&rec.ID, &userID, &username, &userRole, &rec.Action, &rec.ResourceType,
			&resourceID, &rec.Outcome, &rec.CorrelationID, &rec.Source, &rawMeta, &createdAt,
		); err != nil {
			return QueryResult{}, fmt.Errorf("scan audit event: %w", err)
		}
		if userID.Valid {
			v := userID.Int64
			rec.UserID = &v
		}
		if username.Valid {
			v := username.String
			rec.Username = &v
		}
		if userRole.Valid {
			v := userRole.String
			rec.UserRole = &v
		}
		if resourceID.Valid {
			v := resourceID.Int64
			rec.ResourceID = &v
		}
		if rawMeta.Valid && rawMeta.String != "" {
			var m map[string]any
			if err := json.Unmarshal([]byte(rawMeta.String), &m); err != nil {
				return QueryResult{}, fmt.Errorf("decode audit metadata: %w", err)
			}
			if len(m) > 0 {
				rec.Metadata = m
			}
		}
		rec.CreatedAt = createdAt.UTC()
		items = append(items, rec)
	}
	if err := rows.Err(); err != nil {
		return QueryResult{}, fmt.Errorf("iterate audit events: %w", err)
	}

	actions := make([]string, 0)
	actionRows, err := tx.QueryContext(ctx, `SELECT DISTINCT action FROM audit_events ORDER BY action ASC`)
	if err != nil {
		return QueryResult{}, fmt.Errorf("query audit actions: %w", err)
	}
	defer actionRows.Close()
	for actionRows.Next() {
		var act string
		if err := actionRows.Scan(&act); err != nil {
			return QueryResult{}, fmt.Errorf("scan audit action: %w", err)
		}
		actions = append(actions, act)
	}
	if err := actionRows.Err(); err != nil {
		return QueryResult{}, fmt.Errorf("iterate audit actions: %w", err)
	}

	users := make([]FilterUser, 0)
	userRows, err := tx.QueryContext(ctx, `SELECT id, username, role FROM users ORDER BY LOWER(username) ASC, id ASC`)
	if err != nil {
		return QueryResult{}, fmt.Errorf("query audit users: %w", err)
	}
	defer userRows.Close()
	for userRows.Next() {
		var fu FilterUser
		if err := userRows.Scan(&fu.ID, &fu.Username, &fu.Role); err != nil {
			return QueryResult{}, fmt.Errorf("scan audit user: %w", err)
		}
		users = append(users, fu)
	}
	if err := userRows.Err(); err != nil {
		return QueryResult{}, fmt.Errorf("iterate audit users: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return QueryResult{}, fmt.Errorf("commit audit query: %w", err)
	}

	return QueryResult{
		Items: items,
		Pagination: Pagination{
			Page:       q.Page,
			PageSize:   q.PageSize,
			Total:      total,
			TotalPages: totalPages,
		},
		Filters: FiltersMetadata{
			Actions: actions,
			Users:   users,
		},
	}, nil
}
