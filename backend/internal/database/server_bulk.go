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
)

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

// BulkDeleteServersTx deletes all servers in serverIDs.
func BulkDeleteServersTx(ctx context.Context, tx *sql.Tx, serverIDs []int64) (int64, error) {
	res, err := tx.ExecContext(ctx, sqlBulkDeleteServers, serverIDs)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}
