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
		placeholders[i] = "?"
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

func (s *Store) ensureExists(ctx context.Context, exec dbExecer, table string, id int64) error {
	var one int
	if err := exec.QueryRowContext(ctx, `SELECT 1 FROM `+table+` WHERE id = ?`, id).Scan(&one); err != nil {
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

// GroupServers returns the server IDs currently in one group.
func (s *Store) GroupServers(ctx context.Context, tx *sql.Tx, groupID int64) ([]int64, error) {
	exec := execFor(s.db, tx)
	if err := s.ensureExists(ctx, exec, "server_groups", groupID); err != nil {
		return nil, err
	}
	return s.readIDs(ctx, exec, `SELECT server_id FROM server_group_members WHERE group_id = ?`, groupID)
}

// ServerGroups returns the group IDs currently attached to one server.
func (s *Store) ServerGroups(ctx context.Context, tx *sql.Tx, serverID int64) ([]int64, error) {
	exec := execFor(s.db, tx)
	if err := s.ensureExists(ctx, exec, "servers", serverID); err != nil {
		return nil, err
	}
	return s.readIDs(ctx, exec, `SELECT group_id FROM server_group_members WHERE server_id = ?`, serverID)
}

// ServerTags returns the tag IDs currently attached to one server.
func (s *Store) ServerTags(ctx context.Context, tx *sql.Tx, serverID int64) ([]int64, error) {
	exec := execFor(s.db, tx)
	if err := s.ensureExists(ctx, exec, "servers", serverID); err != nil {
		return nil, err
	}
	return s.readIDs(ctx, exec, `SELECT tag_id FROM server_tag_members WHERE server_id = ?`, serverID)
}

// TagServers returns the server IDs currently carrying one tag.
func (s *Store) TagServers(ctx context.Context, tx *sql.Tx, tagID int64) ([]int64, error) {
	exec := execFor(s.db, tx)
	if err := s.ensureExists(ctx, exec, "server_tags", tagID); err != nil {
		return nil, err
	}
	return s.readIDs(ctx, exec, `SELECT server_id FROM server_tag_members WHERE tag_id = ?`, tagID)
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

	res, err := execFor(s.db, tx).ExecContext(ctx,
		`INSERT INTO server_groups (name, name_key, description, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?)`,
		in.Name, in.NameKey, nullString(valueOrEmpty(desc)), fromTime(in.CreatedAt), fromTime(in.UpdatedAt))
	if err != nil {
		return Group{}, uniqueOrganizationError(err, "group_name_key")
	}
	in.ID, err = res.LastInsertId()
	if err != nil {
		return Group{}, err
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
	var created, updated string
	if err := row.Scan(&g.ID, &g.Name, &g.NameKey, &description, &created, &updated); err != nil {
		return Group{}, err
	}
	if description.Valid {
		value := description.String
		g.Description = &value
	}
	var err error
	if g.CreatedAt, err = toTime(created); err != nil {
		return Group{}, err
	}
	if g.UpdatedAt, err = toTime(updated); err != nil {
		return Group{}, err
	}
	return g, nil
}

func (s *Store) getGroupExec(ctx context.Context, exec dbExecer, id int64) (Group, error) {
	g, err := scanGroup(exec.QueryRowContext(ctx,
		`SELECT id, name, name_key, description, created_at, updated_at
		FROM server_groups WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return Group{}, ErrNoGroup
	}
	return g, err
}

// GetGroup fetches a group by ID.
func (s *Store) GetGroup(ctx context.Context, id int64) (Group, error) {
	return s.getGroupExec(ctx, s.db, id)
}

// GetGroupTx fetches a group using the caller's transaction.
func (s *Store) GetGroupTx(ctx context.Context, tx *sql.Tx, id int64) (Group, error) {
	return s.getGroupExec(ctx, execFor(s.db, tx), id)
}

// ListGroups returns all groups ordered by name key.
func (s *Store) ListGroups(ctx context.Context) ([]Group, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, name, name_key, description, created_at, updated_at
		FROM server_groups ORDER BY name_key, id`)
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
	current, err := s.getGroupExec(ctx, exec, id)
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
		`UPDATE server_groups SET name = ?, name_key = ?, description = ?, updated_at = ?
		WHERE id = ?`,
		current.Name, current.NameKey, nullString(valueOrEmpty(current.Description)),
		fromTime(current.UpdatedAt), id)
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

// DeleteGroup removes a group. Membership rows cascade in SQLite.
func (s *Store) DeleteGroup(ctx context.Context, tx *sql.Tx, id int64) error {
	res, err := execFor(s.db, tx).ExecContext(ctx, `DELETE FROM server_groups WHERE id = ?`, id)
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
	res, err := execFor(s.db, tx).ExecContext(ctx,
		`INSERT INTO server_tags (name, name_key, created_at) VALUES (?, ?, ?)`,
		in.Name, in.NameKey, fromTime(in.CreatedAt))
	if err != nil {
		return Tag{}, uniqueOrganizationError(err, "tag_name_key")
	}
	in.ID, err = res.LastInsertId()
	return in, err
}

func scanTag(row interface{ Scan(...any) error }) (Tag, error) {
	var t Tag
	var created string
	if err := row.Scan(&t.ID, &t.Name, &t.NameKey, &created); err != nil {
		return Tag{}, err
	}
	var err error
	if t.CreatedAt, err = toTime(created); err != nil {
		return Tag{}, err
	}
	return t, nil
}

func (s *Store) getTagExec(ctx context.Context, exec dbExecer, id int64) (Tag, error) {
	t, err := scanTag(exec.QueryRowContext(ctx,
		`SELECT id, name, name_key, created_at FROM server_tags WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return Tag{}, ErrNoTag
	}
	return t, err
}

// GetTag fetches a tag by ID.
func (s *Store) GetTag(ctx context.Context, id int64) (Tag, error) {
	return s.getTagExec(ctx, s.db, id)
}

// GetTagTx fetches a tag using the caller's transaction.
func (s *Store) GetTagTx(ctx context.Context, tx *sql.Tx, id int64) (Tag, error) {
	return s.getTagExec(ctx, execFor(s.db, tx), id)
}

// ListTags returns all tags ordered by name key.
func (s *Store) ListTags(ctx context.Context) ([]Tag, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, name, name_key, created_at FROM server_tags ORDER BY name_key, id`)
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
		`UPDATE server_tags SET name = ?, name_key = ? WHERE id = ?`, clean, nameKey, id)
	if err != nil {
		return Tag{}, uniqueOrganizationError(err, "tag_name_key")
	}
	if n, err := res.RowsAffected(); err != nil {
		return Tag{}, err
	} else if n == 0 {
		return Tag{}, ErrNoTag
	}
	return s.getTagExec(ctx, execFor(s.db, tx), id)
}

// DeleteTag removes a tag. Membership rows cascade in SQLite.
func (s *Store) DeleteTag(ctx context.Context, tx *sql.Tx, id int64) error {
	res, err := execFor(s.db, tx).ExecContext(ctx, `DELETE FROM server_tags WHERE id = ?`, id)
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
		if err := s.ensureExists(ctx, exec, "server_groups", groupID); err != nil {
			return err
		}
		if err := s.validateReferences(ctx, exec, "servers", requested); err != nil {
			return err
		}
		current, err := s.readIDs(ctx, exec, `SELECT server_id FROM server_group_members WHERE group_id = ?`, groupID)
		if err != nil {
			return err
		}
		if equalIDSets(current, requested) {
			return nil
		}
		changed = true
		if _, err := exec.ExecContext(ctx, `DELETE FROM server_group_members WHERE group_id = ?`, groupID); err != nil {
			return err
		}
		now := fromTime(s.clock())
		for _, id := range requested {
			if _, err := exec.ExecContext(ctx,
				`INSERT INTO server_group_members (server_id, group_id, created_at) VALUES (?, ?, ?)`,
				id, groupID, now); err != nil {
				return err
			}
		}
		return nil
	})
	return changed, err
}

// ReplaceServerGroups atomically replaces the group set of one server.
func (s *Store) ReplaceServerGroups(ctx context.Context, tx *sql.Tx, serverID int64, groupIDs []int64) (bool, error) {
	if err := checkDuplicateIDs(groupIDs); err != nil {
		return false, err
	}
	requested := normalizedIDs(groupIDs)
	changed := false
	err := s.runOrganizationTx(ctx, tx, func(exec dbExecer) error {
		if err := s.ensureExists(ctx, exec, "servers", serverID); err != nil {
			return err
		}
		if err := s.validateReferences(ctx, exec, "server_groups", requested); err != nil {
			return err
		}
		current, err := s.readIDs(ctx, exec, `SELECT group_id FROM server_group_members WHERE server_id = ?`, serverID)
		if err != nil {
			return err
		}
		if equalIDSets(current, requested) {
			return nil
		}
		changed = true
		if _, err := exec.ExecContext(ctx, `DELETE FROM server_group_members WHERE server_id = ?`, serverID); err != nil {
			return err
		}
		now := fromTime(s.clock())
		for _, id := range requested {
			if _, err := exec.ExecContext(ctx,
				`INSERT INTO server_group_members (server_id, group_id, created_at) VALUES (?, ?, ?)`,
				serverID, id, now); err != nil {
				return err
			}
		}
		return nil
	})
	return changed, err
}

// ReplaceServerTags atomically replaces the tag set of one server.
func (s *Store) ReplaceServerTags(ctx context.Context, tx *sql.Tx, serverID int64, tagIDs []int64) (bool, error) {
	if err := checkDuplicateIDs(tagIDs); err != nil {
		return false, err
	}
	requested := normalizedIDs(tagIDs)
	changed := false
	err := s.runOrganizationTx(ctx, tx, func(exec dbExecer) error {
		if err := s.ensureExists(ctx, exec, "servers", serverID); err != nil {
			return err
		}
		if err := s.validateReferences(ctx, exec, "server_tags", requested); err != nil {
			return err
		}
		current, err := s.readIDs(ctx, exec, `SELECT tag_id FROM server_tag_members WHERE server_id = ?`, serverID)
		if err != nil {
			return err
		}
		if equalIDSets(current, requested) {
			return nil
		}
		changed = true
		if _, err := exec.ExecContext(ctx, `DELETE FROM server_tag_members WHERE server_id = ?`, serverID); err != nil {
			return err
		}
		now := fromTime(s.clock())
		for _, id := range requested {
			if _, err := exec.ExecContext(ctx,
				`INSERT INTO server_tag_members (server_id, tag_id, created_at) VALUES (?, ?, ?)`,
				serverID, id, now); err != nil {
				return err
			}
		}
		return nil
	})
	return changed, err
}
