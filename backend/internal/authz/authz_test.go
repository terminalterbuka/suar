package authz

import (
	"slices"
	"testing"

	"suar/internal/auth"
)

func TestCatalogContainsExactlyTheDocumentedPermissions(t *testing.T) {
	want := []Permission{
		"users.manage", "settings.manage",
		"servers.read", "servers.create", "servers.update",
		"servers.delete", "servers.connect",
		"monitoring.refresh", "servers.organize",
		"logs.read",
		"files.read", "files.write", "runtime.manage",
		"runbooks.read", "runbooks.execute", "runbooks.manage",
		"alerts.read", "alerts.manage", "audit.read",
		"ssh_keys.read", "ssh_keys.manage",
	}
	got := slices.Clone(Permissions)
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("catalog changed; identifiers are part of the API contract\ngot  %v\nwant %v", got, want)
	}
}

func TestCatalogHasNoDuplicates(t *testing.T) {
	seen := map[Permission]bool{}
	for _, p := range Permissions {
		if seen[p] {
			t.Fatalf("duplicate catalog entry %q", p)
		}
		seen[p] = true
	}
}

func TestIsKnown(t *testing.T) {
	for _, p := range Permissions {
		if !IsKnown(p) {
			t.Fatalf("IsKnown(%q) = false for a catalog entry", p)
		}
	}
	if IsKnown("servers.pwn") {
		t.Fatal("unknown permission reported as known")
	}
	if IsKnown("") {
		t.Fatal("empty permission reported as known")
	}
}

func TestPermissionsForRoleMatrix(t *testing.T) {
	all := []Permission{
		ServersRead, ServersCreate, ServersUpdate, ServersDelete,
		ServersConnect, MonitoringRefresh, ServersOrganize,
		LogsRead, FilesRead, FilesWrite, RuntimeManage,
		RunbooksRead, RunbooksExecute, RunbooksManage,
		AlertsRead, AlertsManage, AuditRead, UsersManage, SSHKeysRead, SSHKeysManage, SettingsManage,
	}
	cases := []struct {
		role auth.Role
		want []Permission
	}{
		{auth.RoleAdmin, all},
		{auth.RoleOperator, []Permission{
			ServersRead, ServersCreate, ServersUpdate, ServersConnect,
			MonitoringRefresh, ServersOrganize, LogsRead,
			FilesRead, FilesWrite, RuntimeManage,
			RunbooksRead, RunbooksExecute, AlertsRead, SSHKeysRead,
		}},
		{auth.RoleViewer, []Permission{ServersRead, RunbooksRead, AlertsRead, SSHKeysRead}},
	}
	for _, tc := range cases {
		got := PermissionsForRole(tc.role)
		slices.Sort(got)
		want := slices.Clone(tc.want)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Fatalf("%s permissions = %v, want %v", tc.role, got, want)
		}
	}
}

func TestPermissionsForRoleUnknownRolesFailClosed(t *testing.T) {
	for _, role := range []auth.Role{"", "superadmin", "Admin", "viewer ", "\x00"} {
		if got := PermissionsForRole(role); len(got) != 0 {
			t.Fatalf("role %q got %v, want none", role, got)
		}
	}
}

func TestRolePermissionsNeverExceedTheCatalog(t *testing.T) {
	for role := range rolePermissions {
		for _, p := range PermissionsForRole(role) {
			if !IsKnown(p) {
				t.Fatalf("%s grants unknown permission %q", role, p)
			}
		}
	}
}

func TestHasPermission(t *testing.T) {
	// A sample of the matrix through HasPermission, both allowed and denied.
	cases := []struct {
		role    auth.Role
		perm    Permission
		allowed bool
	}{
		{auth.RoleAdmin, ServersDelete, true},
		{auth.RoleAdmin, UsersManage, true},
		{auth.RoleAdmin, AuditRead, true},
		{auth.RoleAdmin, AlertsRead, true},
		{auth.RoleAdmin, AlertsManage, true},
		{auth.RoleAdmin, LogsRead, true},
		{auth.RoleAdmin, RuntimeManage, true},
		{auth.RoleAdmin, RunbooksRead, true},
		{auth.RoleAdmin, RunbooksExecute, true},
		{auth.RoleAdmin, RunbooksManage, true},
		{auth.RoleAdmin, SSHKeysRead, true},
		{auth.RoleAdmin, SSHKeysManage, true},
		{auth.RoleOperator, AuditRead, false},
		{auth.RoleOperator, SSHKeysRead, true},
		{auth.RoleOperator, SSHKeysManage, false},
		{auth.RoleOperator, UsersManage, false},
		{auth.RoleOperator, AlertsRead, true},
		{auth.RoleOperator, AlertsManage, false},
		{auth.RoleOperator, RuntimeManage, true},
		{auth.RoleOperator, RunbooksRead, true},
		{auth.RoleOperator, RunbooksExecute, true},
		{auth.RoleOperator, RunbooksManage, false},
		{auth.RoleOperator, ServersDelete, false},
		{auth.RoleOperator, ServersConnect, true},
		{auth.RoleOperator, ServersOrganize, true},
		{auth.RoleOperator, MonitoringRefresh, true},
		{auth.RoleOperator, LogsRead, true},
		{auth.RoleOperator, FilesRead, true},
		{auth.RoleOperator, FilesWrite, true},
		{auth.RoleViewer, ServersRead, true},
		{auth.RoleViewer, RunbooksRead, true},
		{auth.RoleViewer, AlertsRead, true},
		{auth.RoleViewer, SSHKeysRead, true},
		{auth.RoleViewer, SSHKeysManage, false},
		{auth.RoleViewer, RunbooksExecute, false},
		{auth.RoleViewer, RunbooksManage, false},
		{auth.RoleViewer, RuntimeManage, false},
		{auth.RoleViewer, AlertsManage, false},
		{auth.RoleViewer, LogsRead, false},
		{auth.RoleViewer, FilesRead, false},
		{auth.RoleViewer, FilesWrite, false},
		{auth.RoleViewer, ServersOrganize, false},
		{auth.RoleViewer, MonitoringRefresh, false},
		{auth.RoleViewer, ServersCreate, false},
		{auth.RoleViewer, UsersManage, false},
		{auth.RoleViewer, AuditRead, false},
	}
	for _, tc := range cases {
		if got := HasPermission(tc.role, tc.perm); got != tc.allowed {
			t.Fatalf("HasPermission(%s, %s) = %v, want %v", tc.role, tc.perm, got, tc.allowed)
		}
	}
}

func TestHasPermissionUnknownInputsAreDenied(t *testing.T) {
	if HasPermission("root", ServersRead) {
		t.Fatal("unknown role granted a permission")
	}
	if HasPermission("", ServersRead) {
		t.Fatal("empty role granted a permission")
	}
	if HasPermission(auth.RoleAdmin, "servers.pwn") {
		t.Fatal("unknown permission granted, even to admin")
	}
	if HasPermission(auth.RoleAdmin, "") {
		t.Fatal("empty permission granted")
	}
}
