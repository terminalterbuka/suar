package oidc

import (
	"fmt"
	"net/url"
	"slices"
	"sort"
	"strings"
	"unicode"

	"suar/internal/auth"
)

func roleRank(r auth.Role) int {
	switch r {
	case auth.RoleAdmin:
		return 3
	case auth.RoleOperator:
		return 2
	case auth.RoleViewer:
		return 1
	default:
		return 0
	}
}

// EvaluateMappings deterministically maps an identity's OIDC group claims to a
// Suar role and server AccessScope. It is strictly fail-closed: if zero mappings
// match (or userGroups is empty), ErrAccessDenied is returned.
func EvaluateMappings(userGroups []string, mappings []GroupMapping) (EffectiveAccess, error) {
	if len(userGroups) == 0 || len(mappings) == 0 {
		return EffectiveAccess{}, ErrAccessDenied
	}

	groupSet := make(map[string]struct{}, len(userGroups))
	for _, g := range userGroups {
		if g != "" {
			groupSet[g] = struct{}{}
		}
	}
	if len(groupSet) == 0 {
		return EffectiveAccess{}, ErrAccessDenied
	}

	ordered := make([]GroupMapping, len(mappings))
	copy(ordered, mappings)
	sort.Slice(ordered, func(i, j int) bool {
		if ordered[i].Priority != ordered[j].Priority {
			return ordered[i].Priority < ordered[j].Priority
		}
		return ordered[i].ID < ordered[j].ID
	})

	var (
		matched      bool
		bestRole     auth.Role
		unrestricted bool
		groupIDSet   = make(map[int64]struct{})
		tagIDSet     = make(map[int64]struct{})
		matchedNames []string
	)

	for _, m := range ordered {
		if _, ok := groupSet[m.GroupName]; !ok {
			continue
		}
		matched = true
		matchedNames = append(matchedNames, m.GroupName)
		if roleRank(m.Role) > roleRank(bestRole) {
			bestRole = m.Role
		}
		if m.Role == auth.RoleAdmin || m.ScopeMode == ScopeModeUnrestricted {
			unrestricted = true
		}
		for _, gid := range m.TargetGroupIDs {
			if gid > 0 {
				groupIDSet[gid] = struct{}{}
			}
		}
		for _, tid := range m.TargetTagIDs {
			if tid > 0 {
				tagIDSet[tid] = struct{}{}
			}
		}
	}

	if !matched || roleRank(bestRole) == 0 {
		return EffectiveAccess{}, ErrAccessDenied
	}

	out := EffectiveAccess{
		Role:          bestRole,
		Unrestricted:  unrestricted,
		MatchedGroups: matchedNames,
	}
	if !unrestricted {
		if len(groupIDSet) > 0 {
			out.GroupIDs = make([]int64, 0, len(groupIDSet))
			for id := range groupIDSet {
				out.GroupIDs = append(out.GroupIDs, id)
			}
			slices.Sort(out.GroupIDs)
		}
		if len(tagIDSet) > 0 {
			out.TagIDs = make([]int64, 0, len(tagIDSet))
			for id := range tagIDSet {
				out.TagIDs = append(out.TagIDs, id)
			}
			slices.Sort(out.TagIDs)
		}
	}
	return out, nil
}

// SanitizeReturnTo ensures post-login redirect targets are strictly relative
// SPA paths so open redirects (https://..., //evil.com, /\evil.com) are blocked.
func SanitizeReturnTo(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" || !strings.HasPrefix(s, "/") {
		return "/"
	}
	if strings.HasPrefix(s, "//") || strings.Contains(s, "\\") {
		return "/"
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return "/"
		}
	}
	parsed, err := url.Parse(s)
	if err != nil || parsed.Scheme != "" || parsed.Host != "" {
		return "/"
	}
	return s
}

func validateEndpointURL(raw string, allowInsecureHTTP bool, fieldName string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", nil
	}
	if len(s) > 512 {
		return "", fmt.Errorf("%w: %s exceeds maximum length", ErrInvalidConfig, fieldName)
	}
	for _, r := range s {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return "", fmt.Errorf("%w: %s must not contain whitespace or control characters", ErrInvalidConfig, fieldName)
		}
	}
	u, err := url.Parse(s)
	if err != nil || u.Hostname() == "" || u.User != nil {
		return "", fmt.Errorf("%w: %s must be a valid URL without userinfo", ErrInvalidConfig, fieldName)
	}
	if strings.Contains(u.Hostname(), "%") || strings.Contains(u.Host, "%") {
		return "", fmt.Errorf("%w: %s must not contain IPv6 zone identifiers", ErrInvalidConfig, fieldName)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && !(allowInsecureHTTP && scheme == "http") {
		return "", fmt.Errorf("%w: %s must use https://", ErrInvalidConfig, fieldName)
	}
	return strings.TrimRight(s, "/"), nil
}

func normalizeIDSlice(ids []int64) ([]int64, error) {
	if len(ids) == 0 {
		return []int64{}, nil
	}
	seen := make(map[int64]struct{}, len(ids))
	out := make([]int64, 0, len(ids))
	for _, id := range ids {
		if id <= 0 {
			return nil, fmt.Errorf("%w: target scope IDs must be positive integers", ErrInvalidConfig)
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		out = append(out, id)
	}
	slices.Sort(out)
	return out, nil
}

// ValidateUpdateInput validates and normalizes OIDC configuration and group mappings.
func ValidateUpdateInput(in UpdateConfigInput, allowInsecureHTTP bool) (UpdateConfigInput, error) {
	out := in
	out.ProviderName = strings.TrimSpace(out.ProviderName)
	if out.ProviderName == "" {
		out.ProviderName = defaultProviderName
	}
	if len(out.ProviderName) > 64 {
		return UpdateConfigInput{}, fmt.Errorf("%w: provider_name must be at most 64 characters", ErrInvalidConfig)
	}

	var err error
	out.IssuerURL, err = validateEndpointURL(out.IssuerURL, allowInsecureHTTP, "issuer_url")
	if err != nil {
		return UpdateConfigInput{}, err
	}
	out.RedirectURI, err = validateEndpointURL(out.RedirectURI, allowInsecureHTTP, "redirect_uri")
	if err != nil {
		return UpdateConfigInput{}, err
	}

	out.ClientID = strings.TrimSpace(out.ClientID)
	if len(out.ClientID) > 256 {
		return UpdateConfigInput{}, fmt.Errorf("%w: client_id must be at most 256 characters", ErrInvalidConfig)
	}
	if len(out.ClientSecret) > 4096 {
		return UpdateConfigInput{}, fmt.Errorf("%w: client_secret exceeds maximum length", ErrInvalidConfig)
	}

	out.Scopes = strings.Join(strings.Fields(out.Scopes), " ")
	if out.Scopes == "" {
		out.Scopes = defaultScopes
	}
	if len(out.Scopes) > 256 {
		return UpdateConfigInput{}, fmt.Errorf("%w: scopes must be at most 256 characters", ErrInvalidConfig)
	}
	if !slices.Contains(strings.Fields(out.Scopes), "openid") {
		return UpdateConfigInput{}, fmt.Errorf("%w: scopes must include \"openid\"", ErrInvalidConfig)
	}

	out.GroupsClaim = strings.TrimSpace(out.GroupsClaim)
	if out.GroupsClaim == "" {
		out.GroupsClaim = defaultGroupsClaim
	}
	if len(out.GroupsClaim) > 128 {
		return UpdateConfigInput{}, fmt.Errorf("%w: groups_claim must be at most 128 characters", ErrInvalidConfig)
	}

	out.UsernameClaim = strings.TrimSpace(out.UsernameClaim)
	if out.UsernameClaim == "" {
		out.UsernameClaim = defaultUsernameClaim
	}
	if len(out.UsernameClaim) > 128 {
		return UpdateConfigInput{}, fmt.Errorf("%w: username_claim must be at most 128 characters", ErrInvalidConfig)
	}

	if out.Enabled {
		if out.IssuerURL == "" {
			return UpdateConfigInput{}, fmt.Errorf("%w: issuer_url is required when OIDC is enabled", ErrInvalidConfig)
		}
		if out.ClientID == "" {
			return UpdateConfigInput{}, fmt.Errorf("%w: client_id is required when OIDC is enabled", ErrInvalidConfig)
		}
	}

	seenGroups := make(map[string]struct{}, len(out.Mappings))
	normalizedMappings := make([]GroupMappingInput, 0, len(out.Mappings))
	hasAdminMapping := false
	for _, m := range out.Mappings {
		gn := strings.TrimSpace(m.GroupName)
		if gn == "" || len(gn) > 256 {
			return UpdateConfigInput{}, fmt.Errorf("%w: group_name must be 1..256 characters", ErrInvalidConfig)
		}
		if _, dup := seenGroups[gn]; dup {
			return UpdateConfigInput{}, fmt.Errorf("%w: duplicate group_name %q", ErrInvalidConfig, gn)
		}
		seenGroups[gn] = struct{}{}

		if m.Priority < 0 || m.Priority > 10000 {
			return UpdateConfigInput{}, fmt.Errorf("%w: mapping priority must be between 0 and 10000", ErrInvalidConfig)
		}
		role, err := auth.ParseRole(strings.TrimSpace(m.Role))
		if err != nil {
			return UpdateConfigInput{}, fmt.Errorf("%w: %v", ErrInvalidConfig, err)
		}

		scopeMode := strings.TrimSpace(m.ScopeMode)
		if scopeMode == "" {
			if role == auth.RoleAdmin {
				scopeMode = ScopeModeUnrestricted
			} else {
				scopeMode = ScopeModeScoped
			}
		}
		if scopeMode != ScopeModeUnrestricted && scopeMode != ScopeModeScoped {
			return UpdateConfigInput{}, fmt.Errorf("%w: scope_mode must be \"unrestricted\" or \"scoped\"", ErrInvalidConfig)
		}
		if role == auth.RoleAdmin {
			scopeMode = ScopeModeUnrestricted
			hasAdminMapping = true
		}

		groupIDs, err := normalizeIDSlice(m.TargetGroupIDs)
		if err != nil {
			return UpdateConfigInput{}, err
		}
		tagIDs, err := normalizeIDSlice(m.TargetTagIDs)
		if err != nil {
			return UpdateConfigInput{}, err
		}
		if scopeMode == ScopeModeUnrestricted {
			groupIDs = []int64{}
			tagIDs = []int64{}
		}

		normalizedMappings = append(normalizedMappings, GroupMappingInput{
			GroupName:      gn,
			Priority:       m.Priority,
			Role:           string(role),
			ScopeMode:      scopeMode,
			TargetGroupIDs: groupIDs,
			TargetTagIDs:   tagIDs,
		})
	}
	out.Mappings = normalizedMappings

	if out.DisableLocalLogin {
		if !out.Enabled {
			return UpdateConfigInput{}, fmt.Errorf("%w: disable_local_login requires OIDC to be enabled", ErrInvalidConfig)
		}
		if !hasAdminMapping {
			return UpdateConfigInput{}, fmt.Errorf("%w: disable_local_login requires at least one admin group mapping", ErrInvalidConfig)
		}
	}

	return out, nil
}
