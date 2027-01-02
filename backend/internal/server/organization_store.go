// Database access for operator-managed groups, tags and their memberships.
// Methods accept an optional *sql.Tx and never commit or roll back a caller
// transaction. When tx is nil, single-statement methods use s.db directly
// and multi-statement methods open and manage their own transaction.
package server

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"suar/internal/auth"
)

type dbExecer interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func execFor(db *sql.DB, tx *sql.Tx) dbExecer {
	if tx == nil {
		return db
	}
	return tx
}

func uniqueOrganizationError(err error, constraint string) error {
	if err == nil {
		return nil
	}
	var dup ErrDuplicate
	if errors.As(classifyDBError(err, constraint), &dup) {
		return dup
	}
	return err
}

func (s *Store) runOrganizationTx(ctx context.Context, tx *sql.Tx, fn func(dbExecer) error) error {
	if tx != nil {
		return fn(tx)
	}
	own, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin organization transaction: %w", err)
	}
	defer func() { _ = own.Rollback() }()
	if err := fn(own); err != nil {
		return err
	}
	if err := own.Commit(); err != nil {
		return fmt.Errorf("commit organization transaction: %w", err)
	}
	return nil
}

func checkDuplicateIDs(ids []int64) error {
	seen := make(map[int64]struct{}, len(ids))
	for _, id := range ids {
		if id <= 0 {
			return fmt.Errorf("%w: non-positive id", ErrDuplicateIDs)
		}
		if _, ok := seen[id]; ok {
			return ErrDuplicateIDs
		}
		seen[id] = struct{}{}
	}
	return nil
}

func normalizedIDs(ids []int64) []int64 {
	if len(ids) == 0 {
		return []int64{}
	}
	out := append([]int64(nil), ids...)
	slices.Sort(out)
	return out
}

func equalIDSets(a, b []int64) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func (s *Store) readIDs(ctx context.Context, exec dbExecer, query string, args ...any) ([]int64, error) {
	rows, err := exec.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []int64{}
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	slices.Sort(out)
	return out, rows.Err()
}

func (s *Store) validateReferences(ctx context.Context, exec dbExecer, table string, ids []int64) error {
	if len(ids) == 0 {
		return nil
	}
	placeholders := make([]string, len(ids))
	args := make([]any, len(ids))
	for i, id := range ids {
		placeholders[i] = fmt.Sprintf("$%d", i+1)
		args[i] = id
	}
	query := fmt.Sprintf(`SELECT COUNT(*) FROM %s WHERE id IN (%s)`, table, strings.Join(placeholders, ","))
	var found int
	if err := exec.QueryRowContext(ctx, query, args...).Scan(&found); err != nil {
		return err
	}
	if found != len(ids) {
		switch table {
		case "servers":
			return ErrNoServer
		case "server_groups":
			return ErrNoGroup
		case "server_tags":
			return ErrNoTag
		default:
			return fmt.Errorf("unknown reference table %q", table)
		}
	}
	return nil
}

func (s *Store) ensureExistsQuery(ctx context.Context, exec dbExecer, table string, id int64, forUpdate bool) error {
	query := `SELECT 1 FROM ` + table + ` WHERE id = $1`
	if forUpdate {
		query += ` FOR UPDATE`
	}
	var one int
	if err := exec.QueryRowContext(ctx, query, id).Scan(&one); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			switch table {
			case "servers":
				return ErrNoServer
			case "server_groups":
				return ErrNoGroup
			case "server_tags":
				return ErrNoTag
			}
		}
		return err
	}
	return nil
}

func (s *Store) ensureExists(ctx context.Context, exec dbExecer, table string, id int64) error {
	return s.ensureExistsQuery(ctx, exec, table, id, false)
}

func (s *Store) ensureExistsForUpdate(ctx context.Context, exec dbExecer, table string, id int64) error {
	return s.ensureExistsQuery(ctx, exec, table, id, true)
}

// GroupServers returns the visible server IDs currently in one group.
func (s *Store) GroupServers(ctx context.Context, tx *sql.Tx, groupID int64) ([]int64, error) {
	exec := execFor(s.db, tx)
	if err := s.ensureExists(ctx, exec, "server_groups", groupID); err != nil {
		return nil, err
	}
	filter := auth.ScopeFilterFrom(ctx)
	if filter.Unrestricted {
		return s.readIDs(ctx, exec, `SELECT server_id FROM server_group_members WHERE group_id = $1`, groupID)
	}
	if filter.IsEmpty() {
		return []int64{}, nil
	}
	clause, scopeArgs, _ := auth.SQLServerScopeClause("s", filter, 2)
	args := append([]any{groupID}, scopeArgs...)
	return s.readIDs(ctx, exec,
		`SELECT m.server_id FROM server_group_members m JOIN servers s ON s.id = m.server_id WHERE m.group_id = $1 AND `+clause,
		args...)
}

// ServerGroups returns the group IDs currently attached to one server.
func (s *Store) ServerGroups(ctx context.Context, tx *sql.Tx, serverID int64) ([]int64, error) {
	exec := execFor(s.db, tx)
	if err := s.ensureExists(ctx, exec, "servers", serverID); err != nil {
		return nil, err
	}
	return s.readIDs(ctx, exec, `SELECT group_id FROM server_group_members WHERE server_id = $1`, serverID)
}

// ServerTags returns the tag IDs currently attached to one server.
func (s *Store) ServerTags(ctx context.Context, tx *sql.Tx, serverID int64) ([]int64, error) {
	exec := execFor(s.db, tx)
	if err := s.ensureExists(ctx, exec, "servers", serverID); err != nil {
		return nil, err
	}
	return s.readIDs(ctx, exec, `SELECT tag_id FROM server_tag_members WHERE server_id = $1`, serverID)
}

// TagServers returns the visible server IDs currently carrying one tag.
func (s *Store) TagServers(ctx context.Context, tx *sql.Tx, tagID int64) ([]int64, error) {
	exec := execFor(s.db, tx)
	if err := s.ensureExists(ctx, exec, "server_tags", tagID); err != nil {
		return nil, err
	}
	filter := auth.ScopeFilterFrom(ctx)
	if filter.Unrestricted {
		return s.readIDs(ctx, exec, `SELECT server_id FROM server_tag_members WHERE tag_id = $1`, tagID)
	}
	if filter.IsEmpty() {
		return []int64{}, nil
	}
	clause, scopeArgs, _ := auth.SQLServerScopeClause("s", filter, 2)
	args := append([]any{tagID}, scopeArgs...)
	return s.readIDs(ctx, exec,
		`SELECT m.server_id FROM server_tag_members m JOIN servers s ON s.id = m.server_id WHERE m.tag_id = $1 AND `+clause,
		args...)
}

// CreateGroup inserts a group. It validates before touching the database.
func (s *Store) CreateGroup(ctx context.Context, tx *sql.Tx, in Group) (Group, error) {
	name, err := ValidateOrganizationName(in.Name)
	if err != nil {
		return Group{}, err
	}
	desc, err := ValidateDescription(in.Description)
	if err != nil {
		return Group{}, err
	}
	now := s.clock()
	in.Name = name
	in.NameKey = NameKey(name)
	in.Description = desc
	in.CreatedAt = now
	in.UpdatedAt = now

	err = execFor(s.db, tx).QueryRowContext(ctx,
		`INSERT INTO server_groups (name, name_key, description, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5) RETURNING id`,
		in.Name, in.NameKey, nullString(valueOrEmpty(desc)), in.CreatedAt, in.UpdatedAt,
	).Scan(&in.ID)
	if err != nil {
		return Group{}, uniqueOrganizationError(err, "group_name_key")
	}
	return in, nil
}

func valueOrEmpty(v *string) string {
	if v == nil {
		return ""
	}
	return *v
}

func scanGroup(row interface{ Scan(...any) error }) (Group, error) {
	var g Group
	var description sql.NullString
	var created, updated time.Time
	if err := row.Scan(&g.ID, &g.Name, &g.NameKey, &description, &created, &updated); err != nil {
		return Group{}, err
	}
	if description.Valid {
		value := description.String
		g.Description = &value
	}
	g.CreatedAt = created.UTC()
	g.UpdatedAt = updated.UTC()
	return g, nil
}

func (s *Store) getGroupExec(ctx context.Context, exec dbExecer, id int64, forUpdate bool) (Group, error) {
	query := `SELECT id, name, name_key, description, created_at, updated_at
		FROM server_groups WHERE id = $1`
	if forUpdate {
		query += ` FOR UPDATE`
	}
	g, err := scanGroup(exec.QueryRowContext(ctx, query, id))
	if errors.Is(err, sql.ErrNoRows) {
		return Group{}, ErrNoGroup
	}
	return g, err
}

// GetGroup fetches a group by ID.
func (s *Store) GetGroup(ctx context.Context, id int64) (Group, error) {
	return s.getGroupExec(ctx, s.db, id, false)
}

// GetGroupTx fetches a group using the caller's transaction.
func (s *Store) GetGroupTx(ctx context.Context, tx *sql.Tx, id int64) (Group, error) {
	return s.getGroupExec(ctx, execFor(s.db, tx), id, tx != nil)
}

// ListGroups returns visible groups ordered by name key.
func (s *Store) ListGroups(ctx context.Context) ([]Group, error) {
	filter := auth.ScopeFilterFrom(ctx)
	var (
		rows *sql.Rows
		err  error
	)
	if filter.Unrestricted {
		rows, err = s.db.QueryContext(ctx,
			`SELECT id, name, name_key, description, created_at, updated_at
			FROM server_groups ORDER BY name_key, id`)
	} else {
		if len(filter.GroupIDs) == 0 {
			return []Group{}, nil
		}
		rows, err = s.db.QueryContext(ctx,
			`SELECT id, name, name_key, description, created_at, updated_at
			FROM server_groups WHERE id = ANY($1) ORDER BY name_key, id`, filter.GroupIDs)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Group{}
	for rows.Next() {
		g, err := scanGroup(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

// UpdateGroup applies a partial group update. Nil fields keep stored values.
func (s *Store) UpdateGroup(ctx context.Context, tx *sql.Tx, id int64, patch GroupPatch) (Group, error) {
	exec := execFor(s.db, tx)
	current, err := s.getGroupExec(ctx, exec, id, tx != nil)
	if err != nil {
		return Group{}, err
	}
	if patch.Name != nil {
		name, err := ValidateOrganizationName(*patch.Name)
		if err != nil {
			return Group{}, err
		}
		current.Name = name
		current.NameKey = NameKey(name)
	}
	if patch.Description != nil {
		desc, err := ValidateDescription(patch.Description)
		if err != nil {
			return Group{}, err
		}
		current.Description = desc
	}
	current.UpdatedAt = s.clock()
	res, err := exec.ExecContext(ctx,
		`UPDATE server_groups SET name = $1, name_key = $2, description = $3, updated_at = $4
		WHERE id = $5`,
		current.Name, current.NameKey, nullString(valueOrEmpty(current.Description)),
		current.UpdatedAt, id)
	if err != nil {
		return Group{}, uniqueOrganizationError(err, "group_name_key")
	}
	if n, err := res.RowsAffected(); err != nil {
		return Group{}, err
	} else if n == 0 {
		return Group{}, ErrNoGroup
	}
	return current, nil
}

// DeleteGroup removes a group. Membership rows cascade.
func (s *Store) DeleteGroup(ctx context.Context, tx *sql.Tx, id int64) error {
	res, err := execFor(s.db, tx).ExecContext(ctx, `DELETE FROM server_groups WHERE id = $1`, id)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return ErrNoGroup
	}
	return nil
}

// CreateTag inserts a tag.
func (s *Store) CreateTag(ctx context.Context, tx *sql.Tx, in Tag) (Tag, error) {
	name, err := ValidateOrganizationName(in.Name)
	if err != nil {
		return Tag{}, err
	}
	in.Name = name
	in.NameKey = NameKey(name)
	in.CreatedAt = s.clock()
	err = execFor(s.db, tx).QueryRowContext(ctx,
		`INSERT INTO server_tags (name, name_key, created_at) VALUES ($1, $2, $3) RETURNING id`,
		in.Name, in.NameKey, in.CreatedAt,
	).Scan(&in.ID)
	if err != nil {
		return Tag{}, uniqueOrganizationError(err, "tag_name_key")
	}
	return in, nil
}

func scanTag(row interface{ Scan(...any) error }) (Tag, error) {
	var t Tag
	var created time.Time
	if err := row.Scan(&t.ID, &t.Name, &t.NameKey, &created); err != nil {
		return Tag{}, err
	}
	t.CreatedAt = created.UTC()
	return t, nil
}

func (s *Store) getTagExec(ctx context.Context, exec dbExecer, id int64, forUpdate bool) (Tag, error) {
	query := `SELECT id, name, name_key, created_at FROM server_tags WHERE id = $1`
	if forUpdate {
		query += ` FOR UPDATE`
	}
	t, err := scanTag(exec.QueryRowContext(ctx, query, id))
	if errors.Is(err, sql.ErrNoRows) {
		return Tag{}, ErrNoTag
	}
	return t, err
}

// GetTag fetches a tag by ID.
func (s *Store) GetTag(ctx context.Context, id int64) (Tag, error) {
	return s.getTagExec(ctx, s.db, id, false)
}

// GetTagTx fetches a tag using the caller's transaction.
func (s *Store) GetTagTx(ctx context.Context, tx *sql.Tx, id int64) (Tag, error) {
	return s.getTagExec(ctx, execFor(s.db, tx), id, tx != nil)
}

// ListTags returns visible tags ordered by name key.
func (s *Store) ListTags(ctx context.Context) ([]Tag, error) {
	filter := auth.ScopeFilterFrom(ctx)
	var (
		rows *sql.Rows
		err  error
	)
	if filter.Unrestricted {
		rows, err = s.db.QueryContext(ctx,
			`SELECT id, name, name_key, created_at FROM server_tags ORDER BY name_key, id`)
	} else {
		if len(filter.TagIDs) == 0 {
			return []Tag{}, nil
		}
		rows, err = s.db.QueryContext(ctx,
			`SELECT id, name, name_key, created_at FROM server_tags WHERE id = ANY($1) ORDER BY name_key, id`, filter.TagIDs)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Tag{}
	for rows.Next() {
		t, err := scanTag(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// UpdateTag renames a tag.
func (s *Store) UpdateTag(ctx context.Context, tx *sql.Tx, id int64, name string) (Tag, error) {
	clean, err := ValidateOrganizationName(name)
	if err != nil {
		return Tag{}, err
	}
	nameKey := NameKey(clean)
	res, err := execFor(s.db, tx).ExecContext(ctx,
		`UPDATE server_tags SET name = $1, name_key = $2 WHERE id = $3`, clean, nameKey, id)
	if err != nil {
		return Tag{}, uniqueOrganizationError(err, "tag_name_key")
	}
	if n, err := res.RowsAffected(); err != nil {
		return Tag{}, err
	} else if n == 0 {
		return Tag{}, ErrNoTag
	}
	return s.getTagExec(ctx, execFor(s.db, tx), id, false)
}

// DeleteTag removes a tag. Membership rows cascade.
func (s *Store) DeleteTag(ctx context.Context, tx *sql.Tx, id int64) error {
	res, err := execFor(s.db, tx).ExecContext(ctx, `DELETE FROM server_tags WHERE id = $1`, id)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return ErrNoTag
	}
	return nil
}

// ReplaceGroupServers atomically replaces the server set of one group.
func (s *Store) ReplaceGroupServers(ctx context.Context, tx *sql.Tx, groupID int64, serverIDs []int64) (bool, error) {
	if err := checkDuplicateIDs(serverIDs); err != nil {
		return false, err
	}
	requested := normalizedIDs(serverIDs)
	changed := false
	err := s.runOrganizationTx(ctx, tx, func(exec dbExecer) error {
		if err := s.ensureExistsForUpdate(ctx, exec, "server_groups", groupID); err != nil {
			return err
		}
		if err := s.validateReferences(ctx, exec, "servers", requested); err != nil {
			return err
		}
		current, err := s.readIDs(ctx, exec, `SELECT server_id FROM server_group_members WHERE group_id = $1`, groupID)
		if err != nil {
			return err
		}
		if equalIDSets(current, requested) {
			return nil
		}
		changed = true
		if _, err := exec.ExecContext(ctx, `DELETE FROM server_group_members WHERE group_id = $1`, groupID); err != nil {
			return err
		}
		now := s.clock()
		for _, id := range requested {
			if _, err := exec.ExecContext(ctx,
				`INSERT INTO server_group_members (server_id, group_id, created_at) VALUES ($1, $2, $3)`,
				id, groupID, now); err != nil {
				return err
			}
		}
		return nil
	})
	return changed, err
}

const (
	sqlDeleteServerGroupsInScope = `DELETE FROM server_group_members WHERE server_id = $1 AND group_id = ANY($2)`
	sqlInsertServerGroupMember   = `INSERT INTO server_group_members (server_id, group_id, created_at) VALUES ($1, $2, $3) ON CONFLICT (server_id, group_id) DO NOTHING`
	sqlDeleteServerTagsInScope   = `DELETE FROM server_tag_members WHERE server_id = $1 AND tag_id = ANY($2)`
	sqlInsertServerTagMember     = `INSERT INTO server_tag_members (server_id, tag_id, created_at) VALUES ($1, $2, $3) ON CONFLICT (server_id, tag_id) DO NOTHING`
)

// ReplaceServerGroups atomically replaces the group set of one server.
// For callers with a restricted AccessScopeFilter, memberships outside the
// caller's allowed groups are preserved untouched.
func (s *Store) ReplaceServerGroups(ctx context.Context, tx *sql.Tx, serverID int64, groupIDs []int64) (bool, error) {
	if err := checkDuplicateIDs(groupIDs); err != nil {
		return false, err
	}
	requested := normalizedIDs(groupIDs)
	filter := auth.ScopeFilterFrom(ctx)
	if !filter.Unrestricted {
		for _, gid := range requested {
			if !filter.HasGroup(gid) {
				return false, ErrNoGroup
			}
		}
	}
	changed := false
	err := s.runOrganizationTx(ctx, tx, func(exec dbExecer) error {
		if err := s.ensureExistsForUpdate(ctx, exec, "servers", serverID); err != nil {
			return err
		}
		if err := s.validateReferences(ctx, exec, "server_groups", requested); err != nil {
			return err
		}
		current, err := s.readIDs(ctx, exec, `SELECT group_id FROM server_group_members WHERE server_id = $1`, serverID)
		if err != nil {
			return err
		}
		effective := requested
		if !filter.Unrestricted {
			preserved := make([]int64, 0, len(current)+len(requested))
			for _, gid := range current {
				if !filter.HasGroup(gid) {
					preserved = append(preserved, gid)
				}
			}
			preserved = append(preserved, requested...)
			effective = normalizedIDs(preserved)
		}
		if equalIDSets(current, effective) {
			return nil
		}
		changed = true
		if filter.Unrestricted {
			if _, err := exec.ExecContext(ctx, `DELETE FROM server_group_members WHERE server_id = $1`, serverID); err != nil {
				return err
			}
		} else if len(filter.GroupIDs) > 0 {
			if _, err := exec.ExecContext(ctx, sqlDeleteServerGroupsInScope, serverID, filter.GroupIDs); err != nil {
				return err
			}
		}
		now := s.clock()
		for _, id := range requested {
			if _, err := exec.ExecContext(ctx, sqlInsertServerGroupMember, serverID, id, now); err != nil {
				return err
			}
		}
		return nil
	})
	return changed, err
}

// ReplaceServerTags atomically replaces the tag set of one server.
// For callers with a restricted AccessScopeFilter, memberships outside the
// caller's allowed tags are preserved untouched.
func (s *Store) ReplaceServerTags(ctx context.Context, tx *sql.Tx, serverID int64, tagIDs []int64) (bool, error) {
	if err := checkDuplicateIDs(tagIDs); err != nil {
		return false, err
	}
	requested := normalizedIDs(tagIDs)
	filter := auth.ScopeFilterFrom(ctx)
	if !filter.Unrestricted {
		for _, tid := range requested {
			if !filter.HasTag(tid) {
				return false, ErrNoTag
			}
		}
	}
	changed := false
	err := s.runOrganizationTx(ctx, tx, func(exec dbExecer) error {
		if err := s.ensureExistsForUpdate(ctx, exec, "servers", serverID); err != nil {
			return err
		}
		if err := s.validateReferences(ctx, exec, "server_tags", requested); err != nil {
			return err
		}
		current, err := s.readIDs(ctx, exec, `SELECT tag_id FROM server_tag_members WHERE server_id = $1`, serverID)
		if err != nil {
			return err
		}
		effective := requested
		if !filter.Unrestricted {
			preserved := make([]int64, 0, len(current)+len(requested))
			for _, tid := range current {
				if !filter.HasTag(tid) {
					preserved = append(preserved, tid)
				}
			}
			preserved = append(preserved, requested...)
			effective = normalizedIDs(preserved)
		}
		if equalIDSets(current, effective) {
			return nil
		}
		changed = true
		if filter.Unrestricted {
			if _, err := exec.ExecContext(ctx, `DELETE FROM server_tag_members WHERE server_id = $1`, serverID); err != nil {
				return err
			}
		} else if len(filter.TagIDs) > 0 {
			if _, err := exec.ExecContext(ctx, sqlDeleteServerTagsInScope, serverID, filter.TagIDs); err != nil {
				return err
			}
		}
		now := s.clock()
		for _, id := range requested {
			if _, err := exec.ExecContext(ctx, sqlInsertServerTagMember, serverID, id, now); err != nil {
				return err
			}
		}
		return nil
	})
	return changed, err
}
