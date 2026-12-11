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
	ID           int64
	Username     string
	PasswordHash string
	Role         Role
	TOTPEnabled  bool
	DisabledAt   *time.Time
	LastLoginAt  *time.Time
	CreatedAt    time.Time
	UpdatedAt    time.Time
}

// Disabled reports whether the account has been disabled by an administrator.
func (u User) Disabled() bool {
	return u.DisabledAt != nil
}

// Identity is the API-safe projection of a user.
type Identity struct {
	ID          int64     `json:"id"`
	Username    string    `json:"username"`
	Role        Role      `json:"role"`
	TOTPEnabled bool      `json:"totpEnabled"`
	CreatedAt   time.Time `json:"createdAt"`
}

// identity projects a user without exposing the password hash.
func (u User) identity() Identity {
	return Identity{
		ID:          u.ID,
		Username:    u.Username,
		Role:        u.Role,
		TOTPEnabled: u.TOTPEnabled,
		CreatedAt:   u.CreatedAt,
	}
}
