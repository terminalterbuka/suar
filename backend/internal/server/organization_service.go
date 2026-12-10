// Organization service coordinates database mutation and audit writes in one
// PostgreSQL transaction. It owns commit, rollback and bounded retry. The store
// keeps its Phase 2 contract: a caller transaction is never committed or
// rolled back by store methods.
package server

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"fmt"
	"time"

	"suar/internal/audit"
)

type organizationAuditWriter interface {
	InsertTx(ctx context.Context, tx *sql.Tx, e audit.Event) error
}

// OrganizationService orchestrates organization mutation and audit insertion.
type OrganizationService struct {
	store *Store
	audit organizationAuditWriter
}

// NewOrganizationService builds the service from existing stores.
func NewOrganizationService(store *Store, auditStore organizationAuditWriter) *OrganizationService {
	return &OrganizationService{store: store, audit: auditStore}
}

const organizationTxAttempts = 3

func (s *OrganizationService) runTx(ctx context.Context, fn func(*sql.Tx) error) error {
	for attempt := 0; attempt < organizationTxAttempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		err := s.runTxAttempt(ctx, fn)
		if err == nil {
			return nil
		}
		if isConcurrentUpdate(err) && attempt+1 < organizationTxAttempts {
			if err := waitOrganizationBackoff(ctx, attempt); err != nil {
				return err
			}
			continue
		}
		return err
	}
	return ErrConcurrentUpdate
}

// runTxAttempt owns one transaction. The deferred rollback is installed as
// soon as BeginTx succeeds, so a callback error, a callback panic, or a failed
// commit all release the transaction. It is a no-op after a successful commit.
// Rollback errors are deliberately ignored so they cannot mask the primary
// error or a propagating panic.
func (s *OrganizationService) runTxAttempt(ctx context.Context, fn func(*sql.Tx) error) error {
	tx, err := s.store.db.BeginTx(ctx, nil)
	if err != nil {
		return classifyDBError(err, "")
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback()
		}
	}()

	if err := fn(tx); err != nil {
		return classifyDBError(err, "")
	}
	if err := tx.Commit(); err != nil {
		return classifyDBError(err, "")
	}
	committed = true
	return nil
}

func waitOrganizationBackoff(ctx context.Context, attempt int) error {
	delay := 10 * time.Millisecond
	if attempt == 1 {
		delay = 30 * time.Millisecond
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func newCorrelationID() (string, error) {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

func (s *OrganizationService) writeAudit(
	ctx context.Context,
	tx *sql.Tx,
	actor int64,
	action string,
	resourceType string,
	resourceID int64,
	metadata map[string]any,
) error {
	correlation, err := newCorrelationID()
	if err != nil {
		return fmt.Errorf("%w: correlation id: %v", ErrAuditWrite, err)
	}
	uid := actor
	rid := resourceID
	values := make(map[string]any, len(metadata))
	for key, value := range metadata {
		values[key] = value
	}
	err = s.audit.InsertTx(ctx, tx, audit.Event{
		UserID:        &uid,
		Action:        action,
		ResourceType:  resourceType,
		ResourceID:    &rid,
		Outcome:       "success",
		CorrelationID: correlation,
		Metadata:      values,
		CreatedAt:     time.Now().UTC(),
	})
	if err != nil {
		return fmt.Errorf("%w: %w", ErrAuditWrite, err)
	}
	return nil
}

func normalizedDescription(raw *string) (*string, error) {
	if raw == nil {
		return nil, nil
	}
	value, err := ValidateDescription(raw)
	if err != nil {
		return nil, err
	}
	if value == nil {
		empty := ""
		return &empty, nil
	}
	return value, nil
}

func sameStringPointer(a, b *string) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}

// ListGroups returns all groups.
func (s *OrganizationService) ListGroups(ctx context.Context) ([]Group, error) {
	return s.store.ListGroups(ctx)
}

// GetGroup returns one group.
func (s *OrganizationService) GetGroup(ctx context.Context, id int64) (Group, error) {
	return s.store.GetGroup(ctx, id)
}

// GroupServers returns server IDs in one group.
func (s *OrganizationService) GroupServers(ctx context.Context, id int64) ([]int64, error) {
	return s.store.GroupServers(ctx, nil, id)
}

// CreateGroup creates a group and writes one audit event.
func (s *OrganizationService) CreateGroup(ctx context.Context, actor int64, in Group) (Group, error) {
	var created Group
	err := s.runTx(ctx, func(tx *sql.Tx) error {
		group, err := s.store.CreateGroup(ctx, tx, in)
		if err != nil {
			return err
		}
		metadata := map[string]any{"action": "create", "name": group.Name}
		if err := s.writeAudit(ctx, tx, actor,
			audit.ActionGroupCreated, audit.ResourceTypeServerGroup, group.ID, metadata); err != nil {
			return err
		}
		created = group
		return nil
	})
	return created, err
}

// UpdateGroup updates a group only when normalized state changes.
func (s *OrganizationService) UpdateGroup(ctx context.Context, actor int64, id int64, patch GroupPatch) (Group, error) {
	if patch.Name == nil && patch.Description == nil {
		return Group{}, fmt.Errorf("%w: no fields to update", ErrInvalidName)
	}
	normalized := GroupPatch{}
	if patch.Name != nil {
		name, err := ValidateOrganizationName(*patch.Name)
		if err != nil {
			return Group{}, err
		}
		normalized.Name = &name
	}
	if patch.Description != nil {
		desc, err := normalizedDescription(patch.Description)
		if err != nil {
			return Group{}, err
		}
		normalized.Description = desc
	}

	var updated Group
	err := s.runTx(ctx, func(tx *sql.Tx) error {
		current, err := s.store.GetGroupTx(ctx, tx, id)
		if err != nil {
			return err
		}
		changed := false
		if normalized.Name != nil && *normalized.Name != current.Name {
			changed = true
		}
		if normalized.Description != nil && !sameStringPointer(normalized.Description, current.Description) {
			changed = true
		}
		if !changed {
			updated = current
			return nil
		}
		group, err := s.store.UpdateGroup(ctx, tx, id, normalized)
		if err != nil {
			return err
		}
		if err := s.writeAudit(ctx, tx, actor, audit.ActionGroupUpdated,
			audit.ResourceTypeServerGroup, group.ID,
			map[string]any{"action": "update", "name": group.Name}); err != nil {
			return err
		}
		updated = group
		return nil
	})
	return updated, err
}

// DeleteGroup deletes a group and audits the pre-delete name.
func (s *OrganizationService) DeleteGroup(ctx context.Context, actor int64, id int64) error {
	return s.runTx(ctx, func(tx *sql.Tx) error {
		current, err := s.store.GetGroupTx(ctx, tx, id)
		if err != nil {
			return err
		}
		if err := s.store.DeleteGroup(ctx, tx, id); err != nil {
			return err
		}
		return s.writeAudit(ctx, tx, actor, audit.ActionGroupDeleted,
			audit.ResourceTypeServerGroup, id,
			map[string]any{"action": "delete", "name": current.Name})
	})
}

// ListTags returns all tags.
func (s *OrganizationService) ListTags(ctx context.Context) ([]Tag, error) {
	return s.store.ListTags(ctx)
}

// GetTag returns one tag.
func (s *OrganizationService) GetTag(ctx context.Context, id int64) (Tag, error) {
	return s.store.GetTag(ctx, id)
}

// TagServers returns server IDs carrying one tag.
func (s *OrganizationService) TagServers(ctx context.Context, id int64) ([]int64, error) {
	return s.store.TagServers(ctx, nil, id)
}

// CreateTag creates a tag and writes one audit event.
func (s *OrganizationService) CreateTag(ctx context.Context, actor int64, in Tag) (Tag, error) {
	var created Tag
	err := s.runTx(ctx, func(tx *sql.Tx) error {
		tag, err := s.store.CreateTag(ctx, tx, in)
		if err != nil {
			return err
		}
		if err := s.writeAudit(ctx, tx, actor, audit.ActionTagCreated,
			audit.ResourceTypeServerTag, tag.ID,
			map[string]any{"action": "create", "name": tag.Name}); err != nil {
			return err
		}
		created = tag
		return nil
	})
	return created, err
}

// UpdateTag renames a tag only when the normalized name changes.
func (s *OrganizationService) UpdateTag(ctx context.Context, actor int64, id int64, name string) (Tag, error) {
	clean, err := ValidateOrganizationName(name)
	if err != nil {
		return Tag{}, err
	}
	var updated Tag
	err = s.runTx(ctx, func(tx *sql.Tx) error {
		current, err := s.store.GetTagTx(ctx, tx, id)
		if err != nil {
			return err
		}
		if clean == current.Name {
			updated = current
			return nil
		}
		tag, err := s.store.UpdateTag(ctx, tx, id, clean)
		if err != nil {
			return err
		}
		if err := s.writeAudit(ctx, tx, actor, audit.ActionTagUpdated,
			audit.ResourceTypeServerTag, tag.ID,
			map[string]any{"action": "update", "name": tag.Name}); err != nil {
			return err
		}
		updated = tag
		return nil
	})
	return updated, err
}

// DeleteTag deletes a tag and audits the pre-delete name.
func (s *OrganizationService) DeleteTag(ctx context.Context, actor int64, id int64) error {
	return s.runTx(ctx, func(tx *sql.Tx) error {
		current, err := s.store.GetTagTx(ctx, tx, id)
		if err != nil {
			return err
		}
		if err := s.store.DeleteTag(ctx, tx, id); err != nil {
			return err
		}
		return s.writeAudit(ctx, tx, actor, audit.ActionTagDeleted,
			audit.ResourceTypeServerTag, id,
			map[string]any{"action": "delete", "name": current.Name})
	})
}

// ServerGroups returns group IDs attached to one server.
func (s *OrganizationService) ServerGroups(ctx context.Context, id int64) ([]int64, error) {
	return s.store.ServerGroups(ctx, nil, id)
}

// ServerTags returns tag IDs attached to one server.
func (s *OrganizationService) ServerTags(ctx context.Context, id int64) ([]int64, error) {
	return s.store.ServerTags(ctx, nil, id)
}

// ReplaceGroupServers replaces the server membership of one group.
func (s *OrganizationService) ReplaceGroupServers(ctx context.Context, actor int64, groupID int64, serverIDs []int64) ([]int64, bool, error) {
	if err := checkDuplicateIDs(serverIDs); err != nil {
		return nil, false, err
	}
	requested := normalizedIDs(serverIDs)
	changed := false
	err := s.runTx(ctx, func(tx *sql.Tx) error {
		next, err := s.store.ReplaceGroupServers(ctx, tx, groupID, requested)
		if err != nil {
			return err
		}
		changed = next
		if !changed {
			return nil
		}
		return s.writeAudit(ctx, tx, actor, audit.ActionGroupMembersReplaced,
			audit.ResourceTypeServerGroup, groupID,
			map[string]any{"action": "replace_members", "count": len(requested)})
	})
	return requested, changed, err
}

// ReplaceServerGroups replaces the group membership of one server.
func (s *OrganizationService) ReplaceServerGroups(ctx context.Context, actor int64, serverID int64, groupIDs []int64) ([]int64, bool, error) {
	if err := checkDuplicateIDs(groupIDs); err != nil {
		return nil, false, err
	}
	requested := normalizedIDs(groupIDs)
	changed := false
	err := s.runTx(ctx, func(tx *sql.Tx) error {
		next, err := s.store.ReplaceServerGroups(ctx, tx, serverID, requested)
		if err != nil {
			return err
		}
		changed = next
		if !changed {
			return nil
		}
		return s.writeAudit(ctx, tx, actor, audit.ActionServerGroupsReplaced,
			audit.ResourceTypeServer, serverID,
			map[string]any{"action": "replace_groups", "count": len(requested)})
	})
	return requested, changed, err
}

// ReplaceServerTags replaces the tag membership of one server.
func (s *OrganizationService) ReplaceServerTags(ctx context.Context, actor int64, serverID int64, tagIDs []int64) ([]int64, bool, error) {
	if err := checkDuplicateIDs(tagIDs); err != nil {
		return nil, false, err
	}
	requested := normalizedIDs(tagIDs)
	changed := false
	err := s.runTx(ctx, func(tx *sql.Tx) error {
		next, err := s.store.ReplaceServerTags(ctx, tx, serverID, requested)
		if err != nil {
			return err
		}
		changed = next
		if !changed {
			return nil
		}
		return s.writeAudit(ctx, tx, actor, audit.ActionServerTagsReplaced,
			audit.ResourceTypeServer, serverID,
			map[string]any{"action": "replace_tags", "count": len(requested)})
	})
	return requested, changed, err
}
