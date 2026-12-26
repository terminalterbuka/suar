package alerts

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"suar/internal/audit"
)

const (
	MinRoutingPriority = 0
	MaxRoutingPriority = 10000
)

// RoutingRule routes alerts matching severity and optional server group to a target channel.
type RoutingRule struct {
	ID          int64     `json:"id"`
	Name        string    `json:"name"`
	Enabled     bool      `json:"enabled"`
	Priority    int       `json:"priority"`
	ChannelID   int64     `json:"channel_id"`
	ChannelName string    `json:"channel_name,omitempty"`
	ChannelKind string    `json:"channel_kind,omitempty"`
	Severities  []string  `json:"severities"`
	GroupID     *int64    `json:"group_id,omitempty"`
	GroupName   string    `json:"group_name,omitempty"`
	StopOnMatch bool      `json:"stop_on_match"`
	CreatedBy   *int64    `json:"created_by,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// UpsertRoutingRuleInput is the validated payload for creating or updating a routing rule.
type UpsertRoutingRuleInput struct {
	Name        string
	Enabled     bool
	Priority    int
	ChannelID   int64
	Severities  []string
	GroupID     *int64
	StopOnMatch bool
}

// ValidateRoutingRuleInput validates and normalizes a routing rule payload.
func ValidateRoutingRuleInput(in UpsertRoutingRuleInput) (UpsertRoutingRuleInput, error) {
	name, err := validateName(in.Name)
	if err != nil {
		return UpsertRoutingRuleInput{}, err
	}
	if in.Priority < MinRoutingPriority || in.Priority > MaxRoutingPriority {
		return UpsertRoutingRuleInput{}, fmt.Errorf("%w: priority must be between %d and %d", ErrInvalidInput, MinRoutingPriority, MaxRoutingPriority)
	}
	if in.ChannelID <= 0 {
		return UpsertRoutingRuleInput{}, fmt.Errorf("%w: channel_id must be positive", ErrInvalidInput)
	}
	if in.GroupID != nil && *in.GroupID <= 0 {
		return UpsertRoutingRuleInput{}, fmt.Errorf("%w: group_id must be positive", ErrInvalidInput)
	}

	seen := make(map[string]struct{}, len(in.Severities))
	sevs := make([]string, 0, len(in.Severities))
	for _, raw := range in.Severities {
		s := strings.ToLower(strings.TrimSpace(raw))
		if s == "" {
			continue
		}
		if s != SeverityInfo && s != SeverityWarning && s != SeverityCritical {
			return UpsertRoutingRuleInput{}, fmt.Errorf("%w: invalid severity %q", ErrInvalidInput, raw)
		}
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		sevs = append(sevs, s)
	}

	var gid *int64
	if in.GroupID != nil {
		v := *in.GroupID
		gid = &v
	}

	return UpsertRoutingRuleInput{
		Name:        name,
		Enabled:     in.Enabled,
		Priority:    in.Priority,
		ChannelID:   in.ChannelID,
		Severities:  sevs,
		GroupID:     gid,
		StopOnMatch: in.StopOnMatch,
	}, nil
}

// ResolveRoutedChannelIDs evaluates enabled routing rules ordered by (priority ASC, id ASC).
// If zero enabled routing rules exist, routed is false and the caller preserves legacy v2.x dispatch.
// Once at least one enabled routing rule exists, routed is true and only matched channel IDs are returned.
func ResolveRoutedChannelIDs(rules []RoutingRule, severity string, serverGroupIDs []int64) (routed bool, channelIDs []int64) {
	enabled := make([]RoutingRule, 0, len(rules))
	for _, r := range rules {
		if r.Enabled {
			enabled = append(enabled, r)
		}
	}
	if len(enabled) == 0 {
		return false, nil
	}

	sort.Slice(enabled, func(i, j int) bool {
		if enabled[i].Priority != enabled[j].Priority {
			return enabled[i].Priority < enabled[j].Priority
		}
		return enabled[i].ID < enabled[j].ID
	})

	sev := strings.ToLower(strings.TrimSpace(severity))
	seen := make(map[int64]struct{})
	out := make([]int64, 0)

	for _, r := range enabled {
		if len(r.Severities) > 0 && !slices.Contains(r.Severities, sev) {
			continue
		}
		if r.GroupID != nil && !slices.Contains(serverGroupIDs, *r.GroupID) {
			continue
		}
		if _, dup := seen[r.ChannelID]; !dup {
			seen[r.ChannelID] = struct{}{}
			out = append(out, r.ChannelID)
		}
		if r.StopOnMatch {
			break
		}
	}
	return true, out
}

const (
	sqlListRoutingRules = `
		SELECT rr.id, rr.name, rr.enabled, rr.priority, rr.channel_id,
		       COALESCE(ch.name, ''), COALESCE(ch.kind, ''),
		       rr.severities, rr.group_id, COALESCE(grp.name, ''),
		       rr.stop_on_match, rr.created_by, rr.created_at, rr.updated_at
		FROM alert_routing_rules rr
		LEFT JOIN alert_channels ch ON ch.id = rr.channel_id
		LEFT JOIN server_groups grp ON grp.id = rr.group_id
		ORDER BY rr.priority ASC, rr.id ASC`

	sqlListEnabledRoutingRules = `
		SELECT rr.id, rr.name, rr.enabled, rr.priority, rr.channel_id,
		       COALESCE(ch.name, ''), COALESCE(ch.kind, ''),
		       rr.severities, rr.group_id, COALESCE(grp.name, ''),
		       rr.stop_on_match, rr.created_by, rr.created_at, rr.updated_at
		FROM alert_routing_rules rr
		LEFT JOIN alert_channels ch ON ch.id = rr.channel_id
		LEFT JOIN server_groups grp ON grp.id = rr.group_id
		WHERE rr.enabled = TRUE
		ORDER BY rr.priority ASC, rr.id ASC`

	sqlGetRoutingRuleByID = `
		SELECT rr.id, rr.name, rr.enabled, rr.priority, rr.channel_id,
		       COALESCE(ch.name, ''), COALESCE(ch.kind, ''),
		       rr.severities, rr.group_id, COALESCE(grp.name, ''),
		       rr.stop_on_match, rr.created_by, rr.created_at, rr.updated_at
		FROM alert_routing_rules rr
		LEFT JOIN alert_channels ch ON ch.id = rr.channel_id
		LEFT JOIN server_groups grp ON grp.id = rr.group_id
		WHERE rr.id = $1`

	sqlInsertRoutingRule = `
		INSERT INTO alert_routing_rules (
			name, enabled, priority, channel_id, severities, group_id,
			stop_on_match, created_by, created_at, updated_at
		)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $9)
		RETURNING id`

	sqlUpdateRoutingRule = `
		UPDATE alert_routing_rules
		SET name = $2,
		    enabled = $3,
		    priority = $4,
		    channel_id = $5,
		    severities = $6,
		    group_id = $7,
		    stop_on_match = $8,
		    updated_at = $9
		WHERE id = $1`

	sqlDeleteRoutingRule = `DELETE FROM alert_routing_rules WHERE id = $1`
)

func scanRoutingRule(row interface{ Scan(...any) error }) (RoutingRule, error) {
	var r RoutingRule
	var groupID, createdBy sql.NullInt64
	if err := row.Scan(
		&r.ID, &r.Name, &r.Enabled, &r.Priority, &r.ChannelID,
		&r.ChannelName, &r.ChannelKind,
		&r.Severities, &groupID, &r.GroupName,
		&r.StopOnMatch, &createdBy, &r.CreatedAt, &r.UpdatedAt,
	); err != nil {
		return RoutingRule{}, err
	}
	if r.Severities == nil {
		r.Severities = []string{}
	}
	r.CreatedAt = r.CreatedAt.UTC()
	r.UpdatedAt = r.UpdatedAt.UTC()
	if groupID.Valid {
		v := groupID.Int64
		r.GroupID = &v
	}
	if createdBy.Valid {
		v := createdBy.Int64
		r.CreatedBy = &v
	}
	return r, nil
}

// ListRoutingRules returns all alert routing rules ordered by priority ASC, id ASC.
func (s *Store) ListRoutingRules(ctx context.Context) ([]RoutingRule, error) {
	rows, err := s.db.QueryContext(ctx, sqlListRoutingRules)
	if err != nil {
		return nil, classifyDBError(err)
	}
	defer rows.Close()

	out := make([]RoutingRule, 0)
	for rows.Next() {
		r, err := scanRoutingRule(rows)
		if err != nil {
			return nil, classifyDBError(err)
		}
		out = append(out, r)
	}
	return out, classifyDBError(rows.Err())
}

// ListEnabledRoutingRules returns only enabled alert routing rules ordered by priority ASC, id ASC.
func (s *Store) ListEnabledRoutingRules(ctx context.Context) ([]RoutingRule, error) {
	rows, err := s.db.QueryContext(ctx, sqlListEnabledRoutingRules)
	if err != nil {
		return nil, classifyDBError(err)
	}
	defer rows.Close()

	out := make([]RoutingRule, 0)
	for rows.Next() {
		r, err := scanRoutingRule(rows)
		if err != nil {
			return nil, classifyDBError(err)
		}
		out = append(out, r)
	}
	return out, classifyDBError(rows.Err())
}

// GetRoutingRule returns a routing rule by ID or ErrNotFound.
func (s *Store) GetRoutingRule(ctx context.Context, id int64) (RoutingRule, error) {
	r, err := scanRoutingRule(s.db.QueryRowContext(ctx, sqlGetRoutingRuleByID, id))
	if errors.Is(err, sql.ErrNoRows) {
		return RoutingRule{}, ErrNotFound
	}
	return r, classifyDBError(err)
}

func verifyRoutingTargetsTx(ctx context.Context, tx *sql.Tx, channelID int64, groupID *int64) error {
	var chExists bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM alert_channels WHERE id = $1)`, channelID).Scan(&chExists); err != nil {
		return err
	}
	if !chExists {
		return fmt.Errorf("%w: target alert channel not found", ErrInvalidInput)
	}
	if groupID != nil {
		var grpExists bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM server_groups WHERE id = $1)`, *groupID).Scan(&grpExists); err != nil {
			return err
		}
		if !grpExists {
			return fmt.Errorf("%w: target server group not found", ErrInvalidInput)
		}
	}
	return nil
}

// CreateRoutingRule validates, inserts, and fail-closed audits a new routing rule.
func (s *Store) CreateRoutingRule(ctx context.Context, actorID int64, in UpsertRoutingRuleInput) (RoutingRule, error) {
	norm, err := ValidateRoutingRuleInput(in)
	if err != nil {
		return RoutingRule{}, err
	}
	now := s.clock()
	var created RoutingRule
	err = s.runTx(ctx, func(tx *sql.Tx) error {
		if err := verifyRoutingTargetsTx(ctx, tx, norm.ChannelID, norm.GroupID); err != nil {
			return err
		}
		var createdBy *int64
		if actorID > 0 {
			v := actorID
			createdBy = &v
		}
		var id int64
		if err := tx.QueryRowContext(ctx, sqlInsertRoutingRule,
			norm.Name, norm.Enabled, norm.Priority, norm.ChannelID,
			norm.Severities, norm.GroupID, norm.StopOnMatch, createdBy, now,
		).Scan(&id); err != nil {
			return err
		}
		created, err = scanRoutingRule(tx.QueryRowContext(ctx, sqlGetRoutingRuleByID, id))
		if err != nil {
			return err
		}
		rid := created.ID
		return s.writeAuditTx(ctx, tx, actorID, audit.ActionAlertRoutingRuleCreated, audit.ResourceTypeAlertRoutingRule, &rid, audit.OutcomeSuccess, map[string]any{
			"name":          created.Name,
			"priority":      created.Priority,
			"channel_id":    created.ChannelID,
			"severities":    created.Severities,
			"group_id":      created.GroupID,
			"stop_on_match": created.StopOnMatch,
		})
	})
	return created, err
}

// UpdateRoutingRule validates, updates, and fail-closed audits a routing rule.
func (s *Store) UpdateRoutingRule(ctx context.Context, actorID, id int64, in UpsertRoutingRuleInput) (RoutingRule, error) {
	if id <= 0 {
		return RoutingRule{}, ErrNotFound
	}
	norm, err := ValidateRoutingRuleInput(in)
	if err != nil {
		return RoutingRule{}, err
	}
	now := s.clock()
	var updated RoutingRule
	err = s.runTx(ctx, func(tx *sql.Tx) error {
		if err := verifyRoutingTargetsTx(ctx, tx, norm.ChannelID, norm.GroupID); err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx, sqlUpdateRoutingRule,
			id, norm.Name, norm.Enabled, norm.Priority, norm.ChannelID,
			norm.Severities, norm.GroupID, norm.StopOnMatch, now,
		)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n == 0 {
			return ErrNotFound
		}
		updated, err = scanRoutingRule(tx.QueryRowContext(ctx, sqlGetRoutingRuleByID, id))
		if err != nil {
			return err
		}
		rid := updated.ID
		return s.writeAuditTx(ctx, tx, actorID, audit.ActionAlertRoutingRuleUpdated, audit.ResourceTypeAlertRoutingRule, &rid, audit.OutcomeSuccess, map[string]any{
			"name":          updated.Name,
			"enabled":       updated.Enabled,
			"priority":      updated.Priority,
			"channel_id":    updated.ChannelID,
			"severities":    updated.Severities,
			"group_id":      updated.GroupID,
			"stop_on_match": updated.StopOnMatch,
		})
	})
	return updated, err
}

// DeleteRoutingRule removes a routing rule and writes a fail-closed audit event.
func (s *Store) DeleteRoutingRule(ctx context.Context, actorID, id int64) error {
	if id <= 0 {
		return ErrNotFound
	}
	return s.runTx(ctx, func(tx *sql.Tx) error {
		existing, err := scanRoutingRule(tx.QueryRowContext(ctx, sqlGetRoutingRuleByID, id))
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, sqlDeleteRoutingRule, id); err != nil {
			return err
		}
		rid := existing.ID
		return s.writeAuditTx(ctx, tx, actorID, audit.ActionAlertRoutingRuleDeleted, audit.ResourceTypeAlertRoutingRule, &rid, audit.OutcomeSuccess, map[string]any{
			"name":       existing.Name,
			"channel_id": existing.ChannelID,
			"group_id":   existing.GroupID,
		})
	})
}

// Service-level routing CRUD pass-throughs.
func (s *Service) ListRoutingRules(ctx context.Context) ([]RoutingRule, error) {
	return s.store.ListRoutingRules(ctx)
}

func (s *Service) GetRoutingRule(ctx context.Context, id int64) (RoutingRule, error) {
	return s.store.GetRoutingRule(ctx, id)
}

func (s *Service) CreateRoutingRule(ctx context.Context, actorID int64, in UpsertRoutingRuleInput) (RoutingRule, error) {
	return s.store.CreateRoutingRule(ctx, actorID, in)
}

func (s *Service) UpdateRoutingRule(ctx context.Context, actorID, id int64, in UpsertRoutingRuleInput) (RoutingRule, error) {
	return s.store.UpdateRoutingRule(ctx, actorID, id, in)
}

func (s *Service) DeleteRoutingRule(ctx context.Context, actorID, id int64) error {
	return s.store.DeleteRoutingRule(ctx, actorID, id)
}
