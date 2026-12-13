package auth

import (
	"context"
	"fmt"
	"slices"
)

const (
	// AccessScopeAll allows a user to access all servers permitted by their role.
	AccessScopeAll = "all"
	// AccessScopeRestricted limits a user's access to explicitly assigned groups and tags.
	AccessScopeRestricted = "restricted"
)

// ScopeRef is a lightweight group or tag reference attached to a user's scope.
type ScopeRef struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
}

// AccessScopeFilter represents the effective server-visibility filter for a caller.
type AccessScopeFilter struct {
	Unrestricted bool
	GroupIDs     []int64
	TagIDs       []int64
}

type scopeFilterKey struct{}

// WithScopeFilter attaches filter to ctx.
func WithScopeFilter(ctx context.Context, filter AccessScopeFilter) context.Context {
	return context.WithValue(ctx, scopeFilterKey{}, filter)
}

// ScopeFilterFrom returns the AccessScopeFilter stored in ctx, defaulting to an
// unrestricted filter when absent so background workers and direct non-HTTP
// callers are unaffected.
func ScopeFilterFrom(ctx context.Context) AccessScopeFilter {
	if ctx == nil {
		return AccessScopeFilter{Unrestricted: true}
	}
	f, ok := ctx.Value(scopeFilterKey{}).(AccessScopeFilter)
	if !ok {
		return AccessScopeFilter{Unrestricted: true}
	}
	return f
}

// IsEmpty reports whether a restricted filter grants access to zero groups and zero tags.
func (f AccessScopeFilter) IsEmpty() bool {
	return !f.Unrestricted && len(f.GroupIDs) == 0 && len(f.TagIDs) == 0
}

// HasGroup reports whether group id is in f.GroupIDs.
func (f AccessScopeFilter) HasGroup(id int64) bool {
	if id <= 0 {
		return false
	}
	return slices.Contains(f.GroupIDs, id)
}

// HasTag reports whether tag id is in f.TagIDs.
func (f AccessScopeFilter) HasTag(id int64) bool {
	if id <= 0 {
		return false
	}
	return slices.Contains(f.TagIDs, id)
}

// SQLServerScopeClause builds a PostgreSQL boolean predicate constraining rows
// identified by serverAlias.id to servers visible under f, starting placeholder
// numbering at startIdx.
func SQLServerScopeClause(serverAlias string, f AccessScopeFilter, startIdx int) (clause string, args []any, nextIdx int) {
	if f.Unrestricted {
		return "", nil, startIdx
	}
	if f.IsEmpty() {
		return "FALSE", nil, startIdx
	}
	if serverAlias == "" {
		serverAlias = "s"
	}

	hasGroups := len(f.GroupIDs) > 0
	hasTags := len(f.TagIDs) > 0

	switch {
	case hasGroups && hasTags:
		groupClause := fmt.Sprintf(
			"EXISTS (SELECT 1 FROM server_group_members sgm WHERE sgm.server_id = %s.id AND sgm.group_id = ANY($%d))",
			serverAlias, startIdx,
		)
		tagClause := fmt.Sprintf(
			"EXISTS (SELECT 1 FROM server_tag_members stm WHERE stm.server_id = %s.id AND stm.tag_id = ANY($%d))",
			serverAlias, startIdx+1,
		)
		return "(" + groupClause + " OR " + tagClause + ")", []any{f.GroupIDs, f.TagIDs}, startIdx + 2
	case hasGroups:
		groupClause := fmt.Sprintf(
			"EXISTS (SELECT 1 FROM server_group_members sgm WHERE sgm.server_id = %s.id AND sgm.group_id = ANY($%d))",
			serverAlias, startIdx,
		)
		return groupClause, []any{f.GroupIDs}, startIdx + 1
	default:
		tagClause := fmt.Sprintf(
			"EXISTS (SELECT 1 FROM server_tag_members stm WHERE stm.server_id = %s.id AND stm.tag_id = ANY($%d))",
			serverAlias, startIdx,
		)
		return tagClause, []any{f.TagIDs}, startIdx + 1
	}
}
