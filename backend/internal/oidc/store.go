package oidc

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"

	"suar/internal/audit"
	"suar/internal/auth"
)

type storedConfig struct {
	Config
	ClientSecretEnc string
}

type authStateRecord struct {
	Nonce           string
	PKCEVerifierEnc string
	RedirectAfter   string
}

type store struct {
	db *sql.DB
}

func newStore(db *sql.DB) *store {
	return &store{db: db}
}

func defaultStoredConfig() storedConfig {
	return storedConfig{
		Config: Config{
			Enabled:       false,
			ProviderName:  defaultProviderName,
			Scopes:        defaultScopes,
			GroupsClaim:   defaultGroupsClaim,
			UsernameClaim: defaultUsernameClaim,
		},
	}
}

func (s *store) GetConfig(ctx context.Context) (storedConfig, error) {
	var (
		sc        storedConfig
		updatedBy sql.NullInt64
		updatedAt sql.NullTime
	)
	err := s.db.QueryRowContext(ctx, `
		SELECT enabled, provider_name, issuer_url, client_id, client_secret_enc,
		       scopes, groups_claim, username_claim, redirect_uri, disable_local_login,
		       updated_by, updated_at
		FROM oidc_config
		WHERE id = 1`,
	).Scan(
		&sc.Enabled,
		&sc.ProviderName,
		&sc.IssuerURL,
		&sc.ClientID,
		&sc.ClientSecretEnc,
		&sc.Scopes,
		&sc.GroupsClaim,
		&sc.UsernameClaim,
		&sc.RedirectURI,
		&sc.DisableLocalLogin,
		&updatedBy,
		&updatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return defaultStoredConfig(), nil
	}
	if err != nil {
		return storedConfig{}, err
	}
	sc.HasClientSecret = sc.ClientSecretEnc != ""
	if updatedBy.Valid {
		v := updatedBy.Int64
		sc.UpdatedBy = &v
	}
	if updatedAt.Valid {
		t := updatedAt.Time.UTC()
		sc.UpdatedAt = &t
	}
	return sc, nil
}

func (s *store) ListMappings(ctx context.Context) ([]GroupMapping, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, group_name, priority, role, scope_mode, target_group_ids, target_tag_ids, created_at, updated_at
		FROM oidc_group_mappings
		ORDER BY priority ASC, id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []GroupMapping{}
	for rows.Next() {
		var (
			m         GroupMapping
			roleStr   string
			groupIDs  []int64
			tagIDs    []int64
			createdAt time.Time
			updatedAt time.Time
		)
		if err := rows.Scan(
			&m.ID, &m.GroupName, &m.Priority, &roleStr, &m.ScopeMode,
			&groupIDs, &tagIDs, &createdAt, &updatedAt,
		); err != nil {
			return nil, err
		}
		m.Role = auth.Role(roleStr)
		if groupIDs == nil {
			groupIDs = []int64{}
		}
		if tagIDs == nil {
			tagIDs = []int64{}
		}
		m.TargetGroupIDs = groupIDs
		m.TargetTagIDs = tagIDs
		m.CreatedAt = createdAt.UTC()
		m.UpdatedAt = updatedAt.UTC()
		out = append(out, m)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func (s *store) SaveConfigAndMappings(
	ctx context.Context,
	actorID int64,
	in UpdateConfigInput,
	secretEnc string,
	now time.Time,
	aw auditWriter,
) (SettingsResponse, error) {
	if aw == nil {
		return SettingsResponse{}, ErrAuditUnavailable
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return SettingsResponse{}, err
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx, `
		INSERT INTO oidc_config (
			id, enabled, provider_name, issuer_url, client_id, client_secret_enc,
			scopes, groups_claim, username_claim, redirect_uri, disable_local_login,
			updated_by, updated_at
		) VALUES (1, $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
		ON CONFLICT (id) DO UPDATE SET
			enabled             = EXCLUDED.enabled,
			provider_name       = EXCLUDED.provider_name,
			issuer_url          = EXCLUDED.issuer_url,
			client_id           = EXCLUDED.client_id,
			client_secret_enc   = EXCLUDED.client_secret_enc,
			scopes              = EXCLUDED.scopes,
			groups_claim        = EXCLUDED.groups_claim,
			username_claim      = EXCLUDED.username_claim,
			redirect_uri        = EXCLUDED.redirect_uri,
			disable_local_login = EXCLUDED.disable_local_login,
			updated_by          = EXCLUDED.updated_by,
			updated_at          = EXCLUDED.updated_at`,
		in.Enabled,
		in.ProviderName,
		in.IssuerURL,
		in.ClientID,
		secretEnc,
		in.Scopes,
		in.GroupsClaim,
		in.UsernameClaim,
		in.RedirectURI,
		in.DisableLocalLogin,
		actorID,
		now.UTC(),
	); err != nil {
		return SettingsResponse{}, err
	}

	if _, err := tx.ExecContext(ctx, `DELETE FROM oidc_group_mappings`); err != nil {
		return SettingsResponse{}, err
	}

	mappings := make([]GroupMapping, 0, len(in.Mappings))
	for _, m := range in.Mappings {
		var gm GroupMapping
		var roleStr string
		if err := tx.QueryRowContext(ctx, `
			INSERT INTO oidc_group_mappings (
				group_name, priority, role, scope_mode, target_group_ids, target_tag_ids, created_at, updated_at
			) VALUES ($1, $2, $3, $4, $5, $6, $7, $7)
			RETURNING id, group_name, priority, role, scope_mode, target_group_ids, target_tag_ids, created_at, updated_at`,
			m.GroupName, m.Priority, m.Role, m.ScopeMode, m.TargetGroupIDs, m.TargetTagIDs, now.UTC(),
		).Scan(
			&gm.ID, &gm.GroupName, &gm.Priority, &roleStr, &gm.ScopeMode,
			&gm.TargetGroupIDs, &gm.TargetTagIDs, &gm.CreatedAt, &gm.UpdatedAt,
		); err != nil {
			return SettingsResponse{}, err
		}
		gm.Role = auth.Role(roleStr)
		if gm.TargetGroupIDs == nil {
			gm.TargetGroupIDs = []int64{}
		}
		if gm.TargetTagIDs == nil {
			gm.TargetTagIDs = []int64{}
		}
		gm.CreatedAt = gm.CreatedAt.UTC()
		gm.UpdatedAt = gm.UpdatedAt.UTC()
		mappings = append(mappings, gm)
	}

	corr, err := newCorrelationID()
	if err != nil {
		return SettingsResponse{}, fmt.Errorf("%w: %v", ErrAuditUnavailable, err)
	}
	uid := actorID
	rid := int64(1)
	if err := aw.InsertTx(ctx, tx, audit.Event{
		UserID:        &uid,
		Action:        audit.ActionOIDCConfigUpdated,
		ResourceType:  audit.ResourceTypeOIDC,
		ResourceID:    &rid,
		Outcome:       audit.OutcomeSuccess,
		CorrelationID: corr,
		Source:        audit.SourceWeb,
		Metadata: map[string]any{
			"enabled":             in.Enabled,
			"provider_name":       in.ProviderName,
			"issuer_url":          in.IssuerURL,
			"disable_local_login": in.DisableLocalLogin,
			"mapping_count":       len(mappings),
		},
		CreatedAt: now.UTC(),
	}); err != nil {
		return SettingsResponse{}, fmt.Errorf("%w: %v", ErrAuditUnavailable, err)
	}

	if err := tx.Commit(); err != nil {
		return SettingsResponse{}, err
	}

	updatedAt := now.UTC()
	updatedBy := actorID
	return SettingsResponse{
		Config: Config{
			Enabled:           in.Enabled,
			ProviderName:      in.ProviderName,
			IssuerURL:         in.IssuerURL,
			ClientID:          in.ClientID,
			HasClientSecret:   secretEnc != "",
			Scopes:            in.Scopes,
			GroupsClaim:       in.GroupsClaim,
			UsernameClaim:     in.UsernameClaim,
			RedirectURI:       in.RedirectURI,
			DisableLocalLogin: in.DisableLocalLogin,
			UpdatedBy:         &updatedBy,
			UpdatedAt:         &updatedAt,
		},
		Mappings: mappings,
	}, nil
}

func (s *store) InsertAuthState(
	ctx context.Context,
	stateHash, nonce, pkceVerifierEnc, redirectAfter string,
	expiresAt, now time.Time,
) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx, `DELETE FROM oidc_auth_states WHERE expires_at <= $1`, now.UTC()); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO oidc_auth_states (state_hash, nonce, pkce_verifier_enc, redirect_after, expires_at, created_at)
		VALUES ($1, $2, $3, $4, $5, $6)`,
		stateHash, nonce, pkceVerifierEnc, redirectAfter, expiresAt.UTC(), now.UTC(),
	); err != nil {
		return err
	}
	return tx.Commit()
}

// ConsumeAuthState atomically deletes and returns a single-use OIDC auth state.
func (s *store) ConsumeAuthState(ctx context.Context, stateHash string, now time.Time) (authStateRecord, error) {
	var rec authStateRecord
	err := s.db.QueryRowContext(ctx, `
		DELETE FROM oidc_auth_states
		WHERE state_hash = $1 AND expires_at > $2
		RETURNING nonce, pkce_verifier_enc, redirect_after`,
		stateHash, now.UTC(),
	).Scan(&rec.Nonce, &rec.PKCEVerifierEnc, &rec.RedirectAfter)
	if errors.Is(err, sql.ErrNoRows) {
		return authStateRecord{}, ErrInvalidState
	}
	if err != nil {
		return authStateRecord{}, err
	}
	return rec, nil
}

func (s *store) RecordConfigTestedAudit(
	ctx context.Context,
	actorID int64,
	issuer string,
	ok bool,
	errMsg string,
	now time.Time,
	aw auditWriter,
) error {
	if aw == nil {
		return ErrAuditUnavailable
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	corr, err := newCorrelationID()
	if err != nil {
		return fmt.Errorf("%w: %v", ErrAuditUnavailable, err)
	}
	uid := actorID
	rid := int64(1)
	outcome := audit.OutcomeSuccess
	if !ok {
		outcome = audit.OutcomeFailed
	}
	if err := aw.InsertTx(ctx, tx, audit.Event{
		UserID:        &uid,
		Action:        audit.ActionOIDCConfigTested,
		ResourceType:  audit.ResourceTypeOIDC,
		ResourceID:    &rid,
		Outcome:       outcome,
		CorrelationID: corr,
		Source:        audit.SourceWeb,
		Metadata: map[string]any{
			"issuer_url": issuer,
			"ok":         ok,
			"error":      errMsg,
		},
		CreatedAt: now.UTC(),
	}); err != nil {
		return fmt.Errorf("%w: %v", ErrAuditUnavailable, err)
	}
	return tx.Commit()
}

func (s *store) RecordLoginDeniedAudit(
	ctx context.Context,
	issuer, subject, email, reason string,
	now time.Time,
	aw auditWriter,
) error {
	if aw == nil {
		return ErrAuditUnavailable
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	corr, err := newCorrelationID()
	if err != nil {
		return fmt.Errorf("%w: %v", ErrAuditUnavailable, err)
	}
	if err := aw.InsertTx(ctx, tx, audit.Event{
		Action:        audit.ActionOIDCLoginDenied,
		ResourceType:  audit.ResourceTypeOIDC,
		Outcome:       audit.OutcomeDenied,
		CorrelationID: corr,
		Source:        audit.SourceWeb,
		Metadata: map[string]any{
			"issuer":  issuer,
			"subject": subject,
			"email":   email,
			"reason":  reason,
		},
		CreatedAt: now.UTC(),
	}); err != nil {
		return fmt.Errorf("%w: %v", ErrAuditUnavailable, err)
	}
	return tx.Commit()
}

// UpsertOIDCUserTx provisions or synchronizes a subject-bound OIDC user inside
// a single atomic transaction with fail-closed audit logging. It never hijacks
// an existing local user by matching email or username.
func (s *store) UpsertOIDCUserTx(
	ctx context.Context,
	issuer, subject, email, preferredUsername string,
	access EffectiveAccess,
	now time.Time,
	aw auditWriter,
) (userID int64, username string, err error) {
	if aw == nil {
		return 0, "", ErrAuditUnavailable
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, "", err
	}
	defer func() { _ = tx.Rollback() }()

	accessScope := auth.AccessScopeRestricted
	if access.Unrestricted || access.Role == auth.RoleAdmin {
		accessScope = auth.AccessScopeAll
	}

	var existingUserID int64
	lookupErr := tx.QueryRowContext(ctx, `
		SELECT user_id FROM oidc_identities WHERE issuer = $1 AND subject = $2 FOR UPDATE`,
		issuer, subject,
	).Scan(&existingUserID)

	provisioned := false
	switch {
	case lookupErr == nil:
		var disabledAt sql.NullTime
		if err := tx.QueryRowContext(ctx, `
			SELECT username, disabled_at FROM users WHERE id = $1 FOR UPDATE`,
			existingUserID,
		).Scan(&username, &disabledAt); err != nil {
			return 0, "", err
		}
		if disabledAt.Valid {
			return 0, "", ErrUserDisabled
		}
		if _, err := tx.ExecContext(ctx, `
			UPDATE users SET role = $2, access_scope = $3, updated_at = $4 WHERE id = $1`,
			existingUserID, string(access.Role), accessScope, now.UTC(),
		); err != nil {
			return 0, "", err
		}
		if _, err := tx.ExecContext(ctx, `
			UPDATE oidc_identities SET email = $2, last_login_at = $3 WHERE user_id = $1`,
			existingUserID, email, now.UTC(),
		); err != nil {
			return 0, "", err
		}
		userID = existingUserID

	case errors.Is(lookupErr, sql.ErrNoRows):
		provisioned = true
		username, err = pickUniqueUsernameTx(ctx, tx, preferredUsername, email, subject)
		if err != nil {
			return 0, "", err
		}
		// Unguessable random password hash so OIDC-provisioned accounts cannot
		// authenticate via local password login.
		randPass, err := randomHex(32)
		if err != nil {
			return 0, "", err
		}
		passHash, err := auth.HashPassword(randPass)
		if err != nil {
			return 0, "", err
		}
		if err := tx.QueryRowContext(ctx, `
			INSERT INTO users (username, password_hash, role, access_scope, created_at, updated_at)
			VALUES ($1, $2, $3, $4, $5, $5)
			RETURNING id`,
			username, passHash, string(access.Role), accessScope, now.UTC(),
		).Scan(&userID); err != nil {
			return 0, "", err
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO oidc_identities (user_id, issuer, subject, email, last_login_at, created_at)
			VALUES ($1, $2, $3, $4, $5, $5)`,
			userID, issuer, subject, email, now.UTC(),
		); err != nil {
			return 0, "", err
		}

	default:
		return 0, "", lookupErr
	}

	// Synchronize scoped group/tag memberships to match current OIDC mappings.
	if _, err := tx.ExecContext(ctx, `DELETE FROM user_server_groups WHERE user_id = $1`, userID); err != nil {
		return 0, "", err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM user_server_tags WHERE user_id = $1`, userID); err != nil {
		return 0, "", err
	}
	if accessScope == auth.AccessScopeRestricted {
		if len(access.GroupIDs) > 0 {
			if _, err := tx.ExecContext(ctx, `
				INSERT INTO user_server_groups (user_id, group_id, created_at)
				SELECT $1, g.id, $3 FROM server_groups g WHERE g.id = ANY($2)
				ON CONFLICT DO NOTHING`,
				userID, access.GroupIDs, now.UTC(),
			); err != nil {
				return 0, "", err
			}
		}
		if len(access.TagIDs) > 0 {
			if _, err := tx.ExecContext(ctx, `
				INSERT INTO user_server_tags (user_id, tag_id, created_at)
				SELECT $1, t.id, $3 FROM server_tags t WHERE t.id = ANY($2)
				ON CONFLICT DO NOTHING`,
				userID, access.TagIDs, now.UTC(),
			); err != nil {
				return 0, "", err
			}
		}
	}

	corr, err := newCorrelationID()
	if err != nil {
		return 0, "", fmt.Errorf("%w: %v", ErrAuditUnavailable, err)
	}
	uid := userID
	rid := userID
	if err := aw.InsertTx(ctx, tx, audit.Event{
		UserID:        &uid,
		Action:        audit.ActionOIDCLoginSucceeded,
		ResourceType:  audit.ResourceTypeUser,
		ResourceID:    &rid,
		Outcome:       audit.OutcomeSuccess,
		CorrelationID: corr,
		Source:        audit.SourceWeb,
		Metadata: map[string]any{
			"issuer":         issuer,
			"subject":        subject,
			"role":           string(access.Role),
			"access_scope":   accessScope,
			"provisioned":    provisioned,
			"matched_groups": access.MatchedGroups,
		},
		CreatedAt: now.UTC(),
	}); err != nil {
		return 0, "", fmt.Errorf("%w: %v", ErrAuditUnavailable, err)
	}

	if err := tx.Commit(); err != nil {
		return 0, "", err
	}
	return userID, username, nil
}

func sanitizeUsernameBase(preferred, email, subject string) string {
	candidate := strings.TrimSpace(preferred)
	if candidate == "" && strings.Contains(email, "@") {
		candidate = strings.SplitN(email, "@", 2)[0]
	}
	if candidate == "" {
		candidate = "oidc-" + subject
	}
	var b strings.Builder
	for _, r := range strings.ToLower(candidate) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '.' || r == '_' || r == '-' {
			b.WriteRune(r)
		} else if unicode.IsSpace(r) {
			b.WriteRune('_')
		}
	}
	base := strings.Trim(b.String(), "._-")
	if len(base) < 3 {
		base = "sso_user"
	}
	if len(base) > 48 {
		base = base[:48]
	}
	return base
}

func pickUniqueUsernameTx(ctx context.Context, tx *sql.Tx, preferred, email, subject string) (string, error) {
	base := sanitizeUsernameBase(preferred, email, subject)
	for attempt := 0; attempt < 8; attempt++ {
		candidate := base
		if attempt > 0 {
			suffix, err := randomHex(3)
			if err != nil {
				return "", err
			}
			candidate = fmt.Sprintf("%s_%s", base, suffix)
		}
		var exists bool
		if err := tx.QueryRowContext(ctx,
			`SELECT EXISTS(SELECT 1 FROM users WHERE LOWER(username) = LOWER($1))`,
			candidate,
		).Scan(&exists); err != nil {
			return "", err
		}
		if !exists {
			return candidate, nil
		}
	}
	suffix, err := randomHex(6)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("sso_%s", suffix), nil
}

func newCorrelationID() (string, error) {
	return randomHex(16)
}

func randomHex(n int) (string, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}
