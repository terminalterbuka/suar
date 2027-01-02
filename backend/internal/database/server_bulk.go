package database

import (
	"context"
	"database/sql"
	"time"
)

const (
	sqlCountExistingServers = `
		SELECT COUNT(*)
		FROM servers
		WHERE id = ANY($1)`

	sqlGroupExists = `
		SELECT EXISTS (
			SELECT 1
			FROM server_groups
			WHERE id = $1
		)`

	sqlCountExistingTags = `
		SELECT COUNT(*)
		FROM server_tags
		WHERE id = ANY($1)`

	sqlBulkSetServersVisibility = `
		UPDATE servers
		SET hidden_from_fleet = $1, updated_at = NOW()
		WHERE id = ANY($2)`

	sqlBulkDeleteServerGroupMembers = `
		DELETE FROM server_group_members
		WHERE server_id = ANY($1)`

	sqlBulkDeleteServerGroupMembersScoped = `
		DELETE FROM server_group_members
		WHERE server_id = ANY($1)
		  AND group_id = ANY($2)`

	sqlBulkInsertServerGroupMembers = `
		INSERT INTO server_group_members (server_id, group_id)
		SELECT id, $2
		FROM servers
		WHERE id = ANY($1)
		ON CONFLICT (server_id, group_id) DO NOTHING`

	sqlBulkDeleteServerTagMembers = `
		DELETE FROM server_tag_members
		WHERE server_id = ANY($1) AND tag_id = ANY($2)`

	sqlBulkInsertServerTagMembers = `
		INSERT INTO server_tag_members (server_id, tag_id)
		SELECT s.id, t.id
		FROM servers s
		CROSS JOIN server_tags t
		WHERE s.id = ANY($1) AND t.id = ANY($2)
		ON CONFLICT (server_id, tag_id) DO NOTHING`

	sqlBulkSupersedeServerSnoozes = `
		UPDATE alert_snoozes
		SET cleared_at = $2, cleared_by = $3
		WHERE scope_type = 'server'
		  AND target_id = ANY($1)
		  AND cleared_at IS NULL
		  AND (expires_at IS NULL OR expires_at > $2)`

	sqlBulkInsertServerSnoozes = `
		INSERT INTO alert_snoozes (scope_type, target_id, reason, starts_at, expires_at, created_by, created_at)
		SELECT 'server', id, $2, $3, $4, $5, $3
		FROM servers
		WHERE id = ANY($1)`

	sqlBulkDeleteServers = `
		DELETE FROM servers
		WHERE id = ANY($1)`

	sqlFindExternalJumpHostDependents = `
		SELECT jh.id, jh.name, jh.hostname, dep.id, dep.name, dep.hostname
		FROM servers dep
		JOIN servers jh ON jh.id = dep.jump_host_id
		WHERE dep.jump_host_id = ANY($1)
		  AND dep.id != ALL($1)
		UNION
		SELECT jh.id, jh.name, jh.hostname, dep.id, dep.name, dep.hostname
		FROM server_jump_hosts sjh
		JOIN servers dep ON dep.id = sjh.server_id
		JOIN servers jh ON jh.id = sjh.jump_host_id
		WHERE sjh.jump_host_id = ANY($1)
		  AND sjh.server_id != ALL($1)
		ORDER BY 1 ASC, 4 ASC`

	sqlClearInternalMultiHopJumpHostRefs = `
		DELETE FROM server_jump_hosts
		WHERE server_id = ANY($1)
		  AND jump_host_id = ANY($1)`

	sqlClearInternalLegacyJumpHostRefs = `
		UPDATE servers
		SET jump_host_id = NULL
		WHERE id = ANY($1)
		  AND jump_host_id = ANY($1)`
)

// JumpHostDependency describes a server outside a delete batch that still
// depends on one of the target servers as an SSH jump host.
type JumpHostDependency struct {
	JumpHostID    int64
	JumpHostName  string
	JumpHostHost  string
	DependentID   int64
	DependentName string
	DependentHost string
}

// CountExistingServersTx counts how many of serverIDs exist in servers.
func CountExistingServersTx(ctx context.Context, tx *sql.Tx, serverIDs []int64) (int, error) {
	var count int
	if err := tx.QueryRowContext(ctx, sqlCountExistingServers, serverIDs).Scan(&count); err != nil {
		return 0, err
	}
	return count, nil
}

// GroupExistsTx reports whether groupID exists in server_groups.
func GroupExistsTx(ctx context.Context, tx *sql.Tx, groupID int64) (bool, error) {
	var exists bool
	if err := tx.QueryRowContext(ctx, sqlGroupExists, groupID).Scan(&exists); err != nil {
		return false, err
	}
	return exists, nil
}

// CountExistingTagsTx counts how many of tagIDs exist in server_tags.
func CountExistingTagsTx(ctx context.Context, tx *sql.Tx, tagIDs []int64) (int, error) {
	if len(tagIDs) == 0 {
		return 0, nil
	}
	var count int
	if err := tx.QueryRowContext(ctx, sqlCountExistingTags, tagIDs).Scan(&count); err != nil {
		return 0, err
	}
	return count, nil
}

// BulkSetServersVisibilityTx updates hidden_from_fleet for all serverIDs.
func BulkSetServersVisibilityTx(ctx context.Context, tx *sql.Tx, serverIDs []int64, hidden bool) (int64, error) {
	res, err := tx.ExecContext(ctx, sqlBulkSetServersVisibility, hidden, serverIDs)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// BulkAssignServersGroupTx replaces group memberships for serverIDs with groupID (or clears them when groupID is nil).
func BulkAssignServersGroupTx(ctx context.Context, tx *sql.Tx, serverIDs []int64, groupID *int64) (int64, error) {
	if _, err := tx.ExecContext(ctx, sqlBulkDeleteServerGroupMembers, serverIDs); err != nil {
		return 0, err
	}
	if groupID == nil {
		return int64(len(serverIDs)), nil
	}
	res, err := tx.ExecContext(ctx, sqlBulkInsertServerGroupMembers, serverIDs, *groupID)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// BulkAssignServersGroupScopedTx replaces ONLY the group memberships within
// allowedGroupIDs for serverIDs, preserving any out-of-scope group memberships.
func BulkAssignServersGroupScopedTx(ctx context.Context, tx *sql.Tx, serverIDs []int64, groupID *int64, allowedGroupIDs []int64) (int64, error) {
	if len(allowedGroupIDs) > 0 {
		if _, err := tx.ExecContext(ctx, sqlBulkDeleteServerGroupMembersScoped, serverIDs, allowedGroupIDs); err != nil {
			return 0, err
		}
	}
	if groupID == nil {
		return int64(len(serverIDs)), nil
	}
	res, err := tx.ExecContext(ctx, sqlBulkInsertServerGroupMembers, serverIDs, *groupID)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// BulkUpdateServersTagsTx removes removeTagIDs and adds addTagIDs for all serverIDs.
func BulkUpdateServersTagsTx(ctx context.Context, tx *sql.Tx, serverIDs, addTagIDs, removeTagIDs []int64) error {
	if len(removeTagIDs) > 0 {
		if _, err := tx.ExecContext(ctx, sqlBulkDeleteServerTagMembers, serverIDs, removeTagIDs); err != nil {
			return err
		}
	}
	if len(addTagIDs) > 0 {
		if _, err := tx.ExecContext(ctx, sqlBulkInsertServerTagMembers, serverIDs, addTagIDs); err != nil {
			return err
		}
	}
	return nil
}

// BulkCreateServerSnoozesTx supersedes active snoozes and inserts new active snoozes for all serverIDs.
func BulkCreateServerSnoozesTx(
	ctx context.Context,
	tx *sql.Tx,
	serverIDs []int64,
	now time.Time,
	expiresAt *time.Time,
	reason string,
	createdBy *int64,
) (int64, error) {
	ts := now.UTC()
	if _, err := tx.ExecContext(ctx, sqlBulkSupersedeServerSnoozes, serverIDs, ts, createdBy); err != nil {
		return 0, err
	}
	res, err := tx.ExecContext(ctx, sqlBulkInsertServerSnoozes, serverIDs, reason, ts, expiresAt, createdBy)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// FindExternalJumpHostDependentsTx returns servers outside serverIDs that
// still reference any ID in serverIDs via servers.jump_host_id or
// server_jump_hosts.jump_host_id.
func FindExternalJumpHostDependentsTx(ctx context.Context, tx *sql.Tx, serverIDs []int64) ([]JumpHostDependency, error) {
	rows, err := tx.QueryContext(ctx, sqlFindExternalJumpHostDependents, serverIDs)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []JumpHostDependency
	for rows.Next() {
		var dep JumpHostDependency
		if err := rows.Scan(
			&dep.JumpHostID,
			&dep.JumpHostName,
			&dep.JumpHostHost,
			&dep.DependentID,
			&dep.DependentName,
			&dep.DependentHost,
		); err != nil {
			return nil, err
		}
		out = append(out, dep)
	}
	return out, rows.Err()
}

// ClearInternalJumpHostRefsTx clears jump-host references between servers that
// are all being deleted in the same transaction so FK ON DELETE RESTRICT checks
// do not reject same-batch deletes.
func ClearInternalJumpHostRefsTx(ctx context.Context, tx *sql.Tx, serverIDs []int64) error {
	if _, err := tx.ExecContext(ctx, sqlClearInternalMultiHopJumpHostRefs, serverIDs); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, sqlClearInternalLegacyJumpHostRefs, serverIDs); err != nil {
		return err
	}
	return nil
}

// BulkDeleteServersTx deletes all servers in serverIDs.
func BulkDeleteServersTx(ctx context.Context, tx *sql.Tx, serverIDs []int64) (int64, error) {
	res, err := tx.ExecContext(ctx, sqlBulkDeleteServers, serverIDs)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}
