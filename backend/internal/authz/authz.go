// Package authz is the authorization policy layer: a centralized permission
// catalog and the role-to-permission matrix. Decisions made here are the
// single source of truth for what a role may do; HTTP middleware and future
// application services call these functions instead of comparing roles
// themselves. Every check is deny-by-default: an unknown role holds no
// permissions and a permission outside the catalog is never granted.
package authz

import "suar/internal/auth"

// Permission identifies an authorizable operation. Identifiers use a
// `<resource>.<action>` scheme and are part of the API contract (they appear
// in GET /auth/me responses); treat renames as breaking changes.
type Permission string

// The current catalog. Listing a permission does not imply its feature is
// implemented: the catalog is written once for the roadmap ahead, and
// features adopt existing identifiers as they ship. No permission here is
// enforced anywhere until an endpoint is registered with it.
const (
	ServersRead       Permission = "servers.read"
	ServersCreate     Permission = "servers.create"
	ServersUpdate     Permission = "servers.update"
	ServersDelete     Permission = "servers.delete"
	ServersConnect    Permission = "servers.connect"
	MonitoringRefresh Permission = "monitoring.refresh"
	ServersOrganize   Permission = "servers.organize"
	LogsRead          Permission = "logs.read"
	FilesRead         Permission = "files.read"
	FilesWrite        Permission = "files.write"
	RuntimeManage     Permission = "runtime.manage"
	RunbooksRead      Permission = "runbooks.read"
	RunbooksExecute   Permission = "runbooks.execute"
	RunbooksManage    Permission = "runbooks.manage"
	AlertsRead        Permission = "alerts.read"
	AlertsManage      Permission = "alerts.manage"
	AuditRead         Permission = "audit.read"
	UsersManage       Permission = "users.manage"
	SSHKeysRead       Permission = "ssh_keys.read"
	SSHKeysManage     Permission = "ssh_keys.manage"
	SettingsManage    Permission = "settings.manage"
)

// Permissions is the complete catalog in stable order. Duplicates would
// silently widen the matrix, so tests assert its integrity.
var Permissions = []Permission{
	ServersRead,
	ServersCreate,
	ServersUpdate,
	ServersDelete,
	ServersConnect,
	MonitoringRefresh,
	ServersOrganize,
	LogsRead,
	FilesRead,
	FilesWrite,
	RuntimeManage,
	RunbooksRead,
	RunbooksExecute,
	RunbooksManage,
	AlertsRead,
	AlertsManage,
	AuditRead,
	UsersManage,
	SSHKeysRead,
	SSHKeysManage,
	SettingsManage,
}

// IsKnown reports whether permission is in the catalog.
func IsKnown(permission Permission) bool {
	for _, p := range Permissions {
		if p == permission {
			return true
		}
	}
	return false
}

// rolePermissions is the current product policy: the complete matrix of what
// each supported role may do.
//
//	admin    all catalog permissions
//	operator servers up to update, plus connect
//	viewer   read-only
var rolePermissions = map[auth.Role][]Permission{
	auth.RoleAdmin: {
		ServersRead, ServersCreate, ServersUpdate, ServersDelete,
		ServersConnect, MonitoringRefresh, ServersOrganize,
		LogsRead, FilesRead, FilesWrite, RuntimeManage,
		RunbooksRead, RunbooksExecute, RunbooksManage,
		AlertsRead, AlertsManage, AuditRead, UsersManage, SSHKeysRead, SSHKeysManage, SettingsManage,
	},
	auth.RoleOperator: {
		ServersRead, ServersCreate, ServersUpdate,
		ServersConnect, MonitoringRefresh, ServersOrganize, LogsRead,
		FilesRead, FilesWrite, RuntimeManage,
		RunbooksRead, RunbooksExecute, AlertsRead, SSHKeysRead,
	},
	auth.RoleViewer: {
		ServersRead, RunbooksRead, AlertsRead, SSHKeysRead,
	},
}

// PermissionsForRole returns the permissions a role holds. Unknown roles
// (including the empty role) receive no permissions.
func PermissionsForRole(role auth.Role) []Permission {
	perms, ok := rolePermissions[role]
	if !ok {
		return nil
	}
	out := make([]Permission, len(perms))
	copy(out, perms)
	return out
}

// HasPermission reports whether role explicitly grants permission. Both
// inputs fail closed: a role outside the matrix grants nothing, and a
// permission outside the catalog is denied even for admin.
func HasPermission(role auth.Role, permission Permission) bool {
	if !IsKnown(permission) {
		return false
	}
	for _, p := range rolePermissions[role] {
		if p == permission {
			return true
		}
	}
	return false
}
