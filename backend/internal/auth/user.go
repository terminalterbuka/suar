package auth

import (
	"errors"
	"fmt"
	"time"
)

// Role is a coarse authorization class. Permissions per role live in
// backend/internal/authz (the centralized matrix) and are enforced at HTTP
// boundaries by httpapi.requirePermission since v0.2.1.
type Role string

// Supported roles.
const (
	RoleAdmin    Role = "admin"
	RoleOperator Role = "operator"
	RoleViewer   Role = "viewer"
)

// Roles lists every supported role in definition order.
var Roles = []Role{RoleAdmin, RoleOperator, RoleViewer}

// ErrUnknownRole is returned for role values outside the supported set.
var ErrUnknownRole = errors.New("unknown role")

// ParseRole validates raw role text against the supported set.
func ParseRole(s string) (Role, error) {
	for _, r := range Roles {
		if r == Role(s) {
			return r, nil
		}
	}
	return "", fmt.Errorf("%w: %q (want one of admin, operator, viewer)", ErrUnknownRole, s)
}

// User is a persisted account. PasswordHash is internal: it must never be
// serialized into API responses or logs.
type User struct {
	ID            int64
	Username      string
	PasswordHash  string
	Role          Role
	IsOwner       bool
	TOTPEnabled   bool
	AccessScope   string
	AllowedGroups []ScopeRef
	AllowedTags   []ScopeRef
	DisabledAt    *time.Time
	LastLoginAt   *time.Time
	CreatedAt     time.Time
	UpdatedAt     time.Time
}

// Disabled reports whether the account has been disabled by an administrator.
func (u User) Disabled() bool {
	return u.DisabledAt != nil
}

func normalizeAccessScope(raw string) string {
	if raw == AccessScopeRestricted {
		return AccessScopeRestricted
	}
	return AccessScopeAll
}

func nonNilScopeRefs(refs []ScopeRef) []ScopeRef {
	if len(refs) == 0 {
		return []ScopeRef{}
	}
	out := make([]ScopeRef, len(refs))
	copy(out, refs)
	return out
}

// Identity is the API-safe projection of a user.
type Identity struct {
	ID            int64      `json:"id"`
	Username      string     `json:"username"`
	Role          Role       `json:"role"`
	IsOwner       bool       `json:"is_owner"`
	TOTPEnabled   bool       `json:"totpEnabled"`
	AccessScope   string     `json:"accessScope"`
	AllowedGroups []ScopeRef `json:"allowedGroups"`
	AllowedTags   []ScopeRef `json:"allowedTags"`
	CreatedAt     time.Time  `json:"createdAt"`
}

// ScopeFilter derives the effective server-access filter for id. Administrators
// and users with access_scope != "restricted" always receive an unrestricted filter.
func (id Identity) ScopeFilter() AccessScopeFilter {
	if id.Role == RoleAdmin || id.AccessScope != AccessScopeRestricted {
		return AccessScopeFilter{Unrestricted: true}
	}
	var groupIDs []int64
	if len(id.AllowedGroups) > 0 {
		groupIDs = make([]int64, len(id.AllowedGroups))
		for i, g := range id.AllowedGroups {
			groupIDs[i] = g.ID
		}
	}
	var tagIDs []int64
	if len(id.AllowedTags) > 0 {
		tagIDs = make([]int64, len(id.AllowedTags))
		for i, t := range id.AllowedTags {
			tagIDs[i] = t.ID
		}
	}
	return AccessScopeFilter{
		Unrestricted: false,
		GroupIDs:     groupIDs,
		TagIDs:       tagIDs,
	}
}

// ToIdentity projects a user without exposing the password hash.
func (u User) ToIdentity() Identity {
	return u.identity()
}

// identity projects a user without exposing the password hash.
func (u User) identity() Identity {
	return Identity{
		ID:            u.ID,
		Username:      u.Username,
		Role:          u.Role,
		IsOwner:       u.IsOwner,
		TOTPEnabled:   u.TOTPEnabled,
		AccessScope:   normalizeAccessScope(u.AccessScope),
		AllowedGroups: nonNilScopeRefs(u.AllowedGroups),
		AllowedTags:   nonNilScopeRefs(u.AllowedTags),
		CreatedAt:     u.CreatedAt,
	}
}
