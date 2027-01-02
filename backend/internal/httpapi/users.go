package httpapi

import (
	"context"
	"errors"
	"log/slog"
	"net/http"

	"suar/internal/auth"
	"suar/internal/authz"
)

// UsersService is the API-facing contract for administrative user lifecycle
// management and self-service password updates.
type UsersService interface {
	ListUsers(ctx context.Context, q auth.UserListQuery) (auth.UserListResult, error)
	CreateUser(ctx context.Context, actorID int64, username, password string, role auth.Role) (auth.UserRecord, error)
	UpdateRole(ctx context.Context, actorID, targetID int64, role auth.Role) (bool, auth.UserRecord, error)
	UpdateScope(ctx context.Context, actorID, targetID int64, accessScope string, groupIDs, tagIDs []int64) (auth.UserRecord, error)
	DisableUser(ctx context.Context, actorID, targetID int64) (auth.UserRecord, int64, error)
	EnableUser(ctx context.Context, actorID, targetID int64) (auth.UserRecord, error)
	DeleteUser(ctx context.Context, actorID, targetID int64) error
	ResetPassword(ctx context.Context, actorID, targetID int64, currentTokenHash, newPassword string) (auth.UserRecord, int64, error)
	RevokeSessions(ctx context.Context, actorID, targetID int64) (auth.UserRecord, int64, error)
	ResetTwoFactor(ctx context.Context, actorID, targetID int64) (auth.UserRecord, int64, error)
	ChangePassword(ctx context.Context, userID int64, currentTokenHash, currentPassword, newPassword string) (int64, error)
}

const maxUserBody = 16 << 10

type createUserRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
	Role     string `json:"role"`
}

type updateRoleRequest struct {
	Role string `json:"role"`
}

type updateScopeRequest struct {
	AccessScope string  `json:"accessScope"`
	GroupIDs    []int64 `json:"groupIds"`
	TagIDs      []int64 `json:"tagIds"`
}

type resetPasswordRequest struct {
	Password string `json:"password"`
}

type changePasswordRequest struct {
	CurrentPassword string `json:"currentPassword"`
	NewPassword     string `json:"newPassword"`
}

type userDTO struct {
	ID             int64       `json:"id"`
	Username       string      `json:"username"`
	Role           string      `json:"role"`
	Status         string      `json:"status"`
	IsPrimary      bool        `json:"isPrimary"`
	IsOwner        bool        `json:"is_owner"`
	TOTPEnabled    bool        `json:"totpEnabled"`
	AccessScope    string      `json:"accessScope"`
	AllowedGroups  []orgRefDTO `json:"allowedGroups"`
	AllowedTags    []orgRefDTO `json:"allowedTags"`
	DisabledAt     *string     `json:"disabledAt"`
	ActiveSessions int64       `json:"activeSessions"`
	LastLoginAt    *string     `json:"lastLoginAt"`
	CreatedAt      string      `json:"createdAt"`
	UpdatedAt      string      `json:"updatedAt"`
}

type usersSummaryDTO struct {
	Total    int64 `json:"total"`
	Active   int64 `json:"active"`
	Disabled int64 `json:"disabled"`
	Admins   int64 `json:"admins"`
}

type usersListResponse struct {
	Users   []userDTO       `json:"users"`
	Summary usersSummaryDTO `json:"summary"`
}

type userSessionActionResponse struct {
	User            userDTO `json:"user"`
	RevokedSessions int64   `json:"revokedSessions"`
}

type changeOwnPasswordResponse struct {
	OK              bool  `json:"ok"`
	RevokedSessions int64 `json:"revokedSessions"`
}

func toScopeRefDTOs(refs []auth.ScopeRef) []orgRefDTO {
	out := make([]orgRefDTO, 0, len(refs))
	for _, ref := range refs {
		out = append(out, orgRefDTO{ID: ref.ID, Name: ref.Name})
	}
	return out
}

func toUserDTO(r auth.UserRecord) userDTO {
	status := "active"
	if r.Disabled() {
		status = "disabled"
	}
	accessScope := r.AccessScope
	if accessScope == "" {
		accessScope = auth.AccessScopeAll
	}
	return userDTO{
		ID:             r.ID,
		Username:       r.Username,
		Role:           string(r.Role),
		Status:         status,
		IsPrimary:      r.IsPrimary,
		IsOwner:        r.IsPrimary,
		TOTPEnabled:    r.TOTPEnabled,
		AccessScope:    accessScope,
		AllowedGroups:  toScopeRefDTOs(r.AllowedGroups),
		AllowedTags:    toScopeRefDTOs(r.AllowedTags),
		DisabledAt:     timeOrNilTime(r.DisabledAt),
		ActiveSessions: r.ActiveSessions,
		LastLoginAt:    timeOrNilTime(r.LastLoginAt),
		CreatedAt:      timeString(r.CreatedAt),
		UpdatedAt:      timeString(r.UpdatedAt),
	}
}

type filesPoolInvalidator interface {
	InvalidateUser(userID int64)
	InvalidateServer(serverID int64)
}

func invalidateFilesUser(f FilesService, userID int64) {
	if inv, ok := f.(filesPoolInvalidator); ok && inv != nil {
		inv.InvalidateUser(userID)
	}
}

func invalidateFilesServer(f FilesService, serverID int64) {
	if inv, ok := f.(filesPoolInvalidator); ok && inv != nil {
		inv.InvalidateServer(serverID)
	}
}

func killUserStreams(d Deps, userID int64) {
	if d.Terminal != nil && d.Terminal.Registry != nil {
		d.Terminal.Registry.KillUser(userID)
	}
	if d.Logs != nil && d.Logs.Registry != nil {
		d.Logs.Registry.KillUser(userID)
	}
	if d.Notifications != nil && d.Notifications.Hub != nil {
		d.Notifications.Hub.KillUser(userID)
	}
	invalidateFilesUser(d.Files, userID)
}

func killServerStreams(d Deps, serverID int64) {
	if d.Terminal != nil && d.Terminal.Registry != nil {
		d.Terminal.Registry.KillServer(serverID)
	}
	if d.Logs != nil && d.Logs.Registry != nil {
		d.Logs.Registry.KillServer(serverID)
	}
	invalidateFilesServer(d.Files, serverID)
}

func currentSessionTokenHash(r *http.Request) string {
	c, err := r.Cookie(auth.SessionCookieName)
	if err != nil || c.Value == "" {
		return ""
	}
	return auth.HashToken(c.Value)
}

func writeUsersError(w http.ResponseWriter, log *slog.Logger, err error) bool {
	if err == nil {
		return false
	}
	switch {
	case errors.Is(err, auth.ErrSelfActionForbidden):
		writeError(w, http.StatusBadRequest, "self_action_forbidden", "you cannot perform this action on your own account")
	case errors.Is(err, auth.ErrPrimaryAdminProtected):
		writeError(w, http.StatusConflict, "primary_admin_protected", "Primary administrator account cannot be deleted")
	case errors.Is(err, auth.ErrPrimaryAdminRoleProtected):
		writeError(w, http.StatusConflict, "primary_admin_protected", "Primary administrator role cannot be changed")
	case errors.Is(err, auth.ErrLastAdminProtected):
		writeError(w, http.StatusConflict, "last_admin_protected", "cannot demote or disable the last active admin account")
	case errors.Is(err, auth.ErrSoloAdminLockout):
		writeError(w, http.StatusConflict, "solo_admin_lockout", "cannot demote, disable, or delete administrator while JIT approval is enforced for admins")
	case errors.Is(err, auth.ErrDuplicateUsername):
		writeError(w, http.StatusConflict, "already_exists", "username already exists")
	case errors.Is(err, auth.ErrNoUser):
		writeError(w, http.StatusNotFound, "not_found", "user not found")
	case errors.Is(err, auth.ErrInvalidCredentials):
		writeError(w, http.StatusUnauthorized, "invalid_credentials", "current password is incorrect")
	case errors.Is(err, auth.ErrAuditUnavailable):
		writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "audit logging unavailable")
	case errors.Is(err, auth.ErrInvalidUserInput), errors.Is(err, auth.ErrUnknownRole):
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid request")
	default:
		log.Error("user service error", "error", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
	}
	return true
}

func registerUserRoutes(mux *http.ServeMux, d Deps) {
	manage := func(h http.HandlerFunc) http.HandlerFunc {
		return requirePermission(authz.UsersManage, d.Auth, h)
	}

	mux.HandleFunc("GET /api/v1/users", manage(handleListUsers(d)))
	mux.HandleFunc("POST /api/v1/users", manage(handleCreateUser(d)))
	mux.HandleFunc("PATCH /api/v1/users/{id}/role", manage(handleUpdateUserRole(d)))
	mux.HandleFunc("PUT /api/v1/users/{id}/scope", manage(handleUpdateUserScope(d)))
	mux.HandleFunc("POST /api/v1/users/{id}/disable", manage(handleDisableUser(d)))
	mux.HandleFunc("POST /api/v1/users/{id}/enable", manage(handleEnableUser(d)))
	mux.HandleFunc("DELETE /api/v1/users/{id}", manage(handleDeleteUser(d)))
	mux.HandleFunc("POST /api/v1/users/{id}/reset-password", manage(handleResetUserPassword(d)))
	mux.HandleFunc("POST /api/v1/users/{id}/revoke-sessions", manage(handleRevokeUserSessions(d)))
	mux.HandleFunc("POST /api/v1/users/{id}/reset-2fa", manage(handleResetUserTwoFactor(d)))
	mux.HandleFunc("POST /api/v1/auth/password", requireAuth(d.Auth, handleChangeOwnPassword(d)))
}

func handleListUsers(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		values := r.URL.Query()
		for _, name := range []string{"q", "role", "status"} {
			if len(values[name]) > 1 {
				writeError(w, http.StatusBadRequest, "invalid_request", "invalid query parameters")
				return
			}
		}
		res, err := d.Users.ListUsers(r.Context(), auth.UserListQuery{
			Q:      values.Get("q"),
			Role:   values.Get("role"),
			Status: values.Get("status"),
		})
		if writeUsersError(w, d.Log, err) {
			return
		}
		out := make([]userDTO, 0, len(res.Users))
		for _, u := range res.Users {
			out = append(out, toUserDTO(u))
		}
		writeJSON(w, http.StatusOK, usersListResponse{
			Users: out,
			Summary: usersSummaryDTO{
				Total:    res.Summary.Total,
				Active:   res.Summary.Active,
				Disabled: res.Summary.Disabled,
				Admins:   res.Summary.Admins,
			},
		})
	}
}

func handleCreateUser(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req createUserRequest
		if !decodeBody(w, r, maxUserBody, &req) {
			return
		}
		actorID, ok := organizationActor(w, r)
		if !ok {
			return
		}
		rec, err := d.Users.CreateUser(r.Context(), actorID, req.Username, req.Password, auth.Role(req.Role))
		if writeUsersError(w, d.Log, err) {
			return
		}
		d.seedNewUserReleaseVersion(r.Context(), rec.ID)
		writeJSON(w, http.StatusCreated, toUserDTO(rec))
	}
}

func handleUpdateUserRole(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		targetID, ok := parseID(w, r)
		if !ok {
			return
		}
		var req updateRoleRequest
		if !decodeBody(w, r, maxUserBody, &req) {
			return
		}
		actorID, ok := organizationActor(w, r)
		if !ok {
			return
		}
		downgraded, rec, err := d.Users.UpdateRole(r.Context(), actorID, targetID, auth.Role(req.Role))
		if writeUsersError(w, d.Log, err) {
			return
		}
		if downgraded {
			killUserStreams(d, targetID)
		} else if d.Notifications != nil && d.Notifications.Hub != nil {
			d.Notifications.Hub.KillUser(targetID)
		}
		writeJSON(w, http.StatusOK, toUserDTO(rec))
	}
}

func handleUpdateUserScope(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		targetID, ok := parseID(w, r)
		if !ok {
			return
		}
		var req updateScopeRequest
		if !decodeBody(w, r, maxUserBody, &req) {
			return
		}
		actorID, ok := organizationActor(w, r)
		if !ok {
			return
		}
		rec, err := d.Users.UpdateScope(r.Context(), actorID, targetID, req.AccessScope, req.GroupIDs, req.TagIDs)
		if writeUsersError(w, d.Log, err) {
			return
		}
		killUserStreams(d, targetID)
		writeJSON(w, http.StatusOK, toUserDTO(rec))
	}
}

func handleDisableUser(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		targetID, ok := parseID(w, r)
		if !ok {
			return
		}
		actorID, ok := organizationActor(w, r)
		if !ok {
			return
		}
		rec, revoked, err := d.Users.DisableUser(r.Context(), actorID, targetID)
		if writeUsersError(w, d.Log, err) {
			return
		}
		killUserStreams(d, targetID)
		writeJSON(w, http.StatusOK, userSessionActionResponse{
			User:            toUserDTO(rec),
			RevokedSessions: revoked,
		})
	}
}

func handleEnableUser(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		targetID, ok := parseID(w, r)
		if !ok {
			return
		}
		actorID, ok := organizationActor(w, r)
		if !ok {
			return
		}
		rec, err := d.Users.EnableUser(r.Context(), actorID, targetID)
		if writeUsersError(w, d.Log, err) {
			return
		}
		writeJSON(w, http.StatusOK, toUserDTO(rec))
	}
}

func handleResetUserPassword(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		targetID, ok := parseID(w, r)
		if !ok {
			return
		}
		var req resetPasswordRequest
		if !decodeBody(w, r, maxUserBody, &req) {
			return
		}
		actorID, ok := organizationActor(w, r)
		if !ok {
			return
		}
		rec, revoked, err := d.Users.ResetPassword(r.Context(), actorID, targetID, currentSessionTokenHash(r), req.Password)
		if errors.Is(err, auth.ErrPrimaryAdminProtected) {
			writeError(w, http.StatusForbidden, "primary_admin_protected", "primary administrator account is protected")
			return
		}
		if writeUsersError(w, d.Log, err) {
			return
		}
		if targetID != actorID {
			killUserStreams(d, targetID)
		}
		writeJSON(w, http.StatusOK, userSessionActionResponse{
			User:            toUserDTO(rec),
			RevokedSessions: revoked,
		})
	}
}

func handleRevokeUserSessions(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		targetID, ok := parseID(w, r)
		if !ok {
			return
		}
		actorID, ok := organizationActor(w, r)
		if !ok {
			return
		}
		rec, revoked, err := d.Users.RevokeSessions(r.Context(), actorID, targetID)
		if errors.Is(err, auth.ErrPrimaryAdminProtected) {
			writeError(w, http.StatusForbidden, "primary_admin_protected", "primary administrator account is protected")
			return
		}
		if writeUsersError(w, d.Log, err) {
			return
		}
		killUserStreams(d, targetID)
		writeJSON(w, http.StatusOK, userSessionActionResponse{
			User:            toUserDTO(rec),
			RevokedSessions: revoked,
		})
	}
}

func handleResetUserTwoFactor(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		targetID, ok := parseID(w, r)
		if !ok {
			return
		}
		actorID, ok := organizationActor(w, r)
		if !ok {
			return
		}
		rec, revoked, err := d.Users.ResetTwoFactor(r.Context(), actorID, targetID)
		if errors.Is(err, auth.ErrPrimaryAdminProtected) {
			writeError(w, http.StatusForbidden, "primary_admin_protected", "primary administrator account is protected")
			return
		}
		if writeUsersError(w, d.Log, err) {
			return
		}
		killUserStreams(d, targetID)
		writeJSON(w, http.StatusOK, userSessionActionResponse{
			User:            toUserDTO(rec),
			RevokedSessions: revoked,
		})
	}
}

func handleChangeOwnPassword(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req changePasswordRequest
		if !decodeBody(w, r, maxUserBody, &req) {
			return
		}
		userID, ok := organizationActor(w, r)
		if !ok {
			return
		}
		revoked, err := d.Users.ChangePassword(r.Context(), userID, currentSessionTokenHash(r), req.CurrentPassword, req.NewPassword)
		if writeUsersError(w, d.Log, err) {
			return
		}
		writeJSON(w, http.StatusOK, changeOwnPasswordResponse{
			OK:              true,
			RevokedSessions: revoked,
		})
	}
}

func handleDeleteUser(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		targetID, ok := parseID(w, r)
		if !ok {
			return
		}
		actorID, ok := organizationActor(w, r)
		if !ok {
			return
		}
		if err := d.Users.DeleteUser(r.Context(), actorID, targetID); writeUsersError(w, d.Log, err) {
			return
		}
		killUserStreams(d, targetID)
		w.WriteHeader(http.StatusNoContent)
	}
}
