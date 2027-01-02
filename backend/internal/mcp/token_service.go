package mcp

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"suar/internal/approvals"
	"suar/internal/audit"
	"suar/internal/auth"
	"suar/internal/authz"
)

// Service manages MCP token lifecycle, token authentication, and scoped tool execution.
type Service struct {
	db            *sql.DB
	authStore     *auth.Store
	audit         auditWriter
	enabled       bool
	rateLimitRPM  int
	disabledTools map[string]struct{}
	limiter       *Limiter
	now           func() time.Time

	logs        LogsProvider
	triage      TriageProvider
	snoozes     SnoozeProvider
	maintenance MaintenanceProvider
	forensics   ForensicsProvider
	runbooks    RunbooksProvider
	uptime      UptimeProvider
	approvals   *approvals.Store
	cipher      approvals.PayloadCipher
	onApproval  func(ctx context.Context, req approvals.ApprovalRequest)
}

// NewService constructs the MCP application service.
func NewService(opts Options) *Service {
	rpm := opts.RateLimitRPM
	if rpm < 1 {
		rpm = 1
	} else if rpm > 600 {
		rpm = 600
	}
	disabled := make(map[string]struct{}, len(opts.DisabledTools))
	for _, name := range opts.DisabledTools {
		norm := strings.ToLower(strings.TrimSpace(name))
		if norm != "" {
			disabled[norm] = struct{}{}
		}
	}
	nowFn := opts.Clock
	if nowFn == nil {
		nowFn = time.Now
	}
	return &Service{
		db:            opts.DB,
		authStore:     opts.AuthStore,
		audit:         opts.Audit,
		enabled:       opts.Enabled,
		rateLimitRPM:  rpm,
		disabledTools: disabled,
		limiter:       NewLimiter(rpm, nowFn),
		now:           nowFn,
		logs:          opts.Logs,
		triage:        opts.Triage,
		snoozes:       opts.Snoozes,
		maintenance:   opts.Maintenance,
		forensics:     opts.Forensics,
		runbooks:      opts.Runbooks,
		uptime:        opts.Uptime,
		approvals:     opts.Approvals,
		cipher:        opts.Cipher,
		onApproval:    opts.OnApprovalRequested,
	}
}

func isUnrestrictedAdmin(ctx context.Context, actor auth.Identity) bool {
	if actor.Role != auth.RoleAdmin {
		return false
	}
	return actor.ScopeFilter().Unrestricted && auth.ScopeFilterFrom(ctx).Unrestricted
}

func approvalModeStrictness(mode string) int {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case approvals.ApprovalModeAllExec:
		return 2
	case approvals.ApprovalModeMutatingOnly:
		return 1
	default:
		return 0
	}
}

// CheckRateLimit checks and consumes one slot in the per-token RPM limiter.
func (s *Service) CheckRateLimit(tokenID int64) (allowed bool, retryAfterSeconds int) {
	if s.limiter == nil {
		return true, 0
	}
	return s.limiter.Allow(tokenID)
}

// Enabled reports whether SUAR_MCP_ENABLED is active.
func (s *Service) Enabled() bool { return s.enabled }

// RateLimitRPM returns the configured per-token requests-per-minute limit.
func (s *Service) RateLimitRPM() int { return s.rateLimitRPM }

// SetClock overrides the clock (tests only).
func (s *Service) SetClock(now func() time.Time) {
	if now != nil {
		s.now = now
		if s.limiter != nil {
			s.limiter.now = now
		}
	}
}

func (s *Service) clock() time.Time {
	return s.now().UTC()
}

// Status returns effective MCP status, permitted scopes, and tools available to actor.
func (s *Service) Status(actor auth.Identity) StatusInfo {
	availScopes := AvailableScopesForRole(actor.Role)
	scopeNames := make([]string, 0, len(availScopes))
	for _, sc := range availScopes {
		scopeNames = append(scopeNames, sc.Scope)
	}
	tools := FilterAvailableTools(actor.Role, s.disabledTools, scopeNames, nil)
	names := make([]string, 0, len(tools))
	details := make([]ToolSummary, 0, len(tools))
	for _, t := range tools {
		names = append(names, t.Name)
		details = append(details, ToolSummary{
			Name:        t.Name,
			Scope:       t.RequiredScope,
			Description: t.Description,
			Mutating:    !t.Annotations.ReadOnlyHint,
		})
	}
	return StatusInfo{
		Enabled:         s.enabled,
		RateLimitRPM:    s.rateLimitRPM,
		AvailableScopes: availScopes,
		AvailableTools:  names,
		ToolDetails:     details,
	}
}

// CreateToken mints a new suar_mcp_ token, stores only its SHA-256 hash, and
// records a fail-closed audit event within the same transaction.
func (s *Service) CreateToken(ctx context.Context, actor auth.Identity, in CreateTokenInput) (CreateTokenResult, error) {
	if !s.enabled {
		return CreateTokenResult{}, ErrMCPDisabled
	}
	if actor.ID <= 0 {
		return CreateTokenResult{}, ErrUnauthorized
	}

	name, err := validateTokenName(in.Name)
	if err != nil {
		return CreateTokenResult{}, err
	}
	if in.ExpiresInDays < MinExpiresInDays || in.ExpiresInDays > MaxExpiresInDays {
		return CreateTokenResult{}, fmt.Errorf("%w: expires_in_days must be between %d and %d", ErrInvalidInput, MinExpiresInDays, MaxExpiresInDays)
	}
	scopes, err := ValidateRequestedScopes(actor.Role, in.Scopes)
	if err != nil {
		return CreateTokenResult{}, err
	}
	allowedTools, err := s.validateRequestedTools(actor.Role, scopes, in.AllowedTools)
	if err != nil {
		return CreateTokenResult{}, err
	}

	rawMode := strings.TrimSpace(in.ApprovalMode)
	if rawMode == "" {
		if scopesRequireApprovalDefault(scopes) {
			rawMode = approvals.ApprovalModeMutatingOnly
		} else {
			rawMode = approvals.ApprovalModeNone
		}
	}
	rawBlast := approvals.DefaultMaxBlastRadius
	if in.MaxBlastRadius != nil {
		rawBlast = *in.MaxBlastRadius
	}
	approvalMode, maxBlastRadius, err := approvals.ValidateMCPPolicy(rawMode, rawBlast)
	if err != nil {
		return CreateTokenResult{}, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	if !isUnrestrictedAdmin(ctx, actor) {
		if scopesRequireApprovalDefault(scopes) && approvalMode == approvals.ApprovalModeNone {
			return CreateTokenResult{}, fmt.Errorf("%w: only unrestricted administrators may set approval_mode=none for mutating or execution tokens", ErrForbidden)
		}
		if maxBlastRadius > approvals.DefaultMaxBlastRadius {
			return CreateTokenResult{}, fmt.Errorf("%w: only unrestricted administrators may set max_blast_radius above %d", ErrForbidden, approvals.DefaultMaxBlastRadius)
		}
	}

	rawToken, prefix, tokenHash, err := generateMCPToken()
	if err != nil {
		return CreateTokenResult{}, err
	}

	now := s.clock().Truncate(time.Second)
	expiresAt := now.Add(time.Duration(in.ExpiresInDays) * 24 * time.Hour)

	var allowedJSON any
	if len(allowedTools) > 0 {
		b, err := json.Marshal(allowedTools)
		if err != nil {
			return CreateTokenResult{}, fmt.Errorf("marshal allowed tools: %w", err)
		}
		allowedJSON = string(b)
	}

	var tok Token
	err = s.runTx(ctx, func(tx *sql.Tx) error {
		var rawAllowed sql.NullString
		var scannedScopes []string
		if err := tx.QueryRowContext(ctx, `
			INSERT INTO mcp_tokens (user_id, name, token_prefix, token_hash, scopes, allowed_tools, approval_mode, max_blast_radius, expires_at, created_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
			RETURNING id, user_id, name, token_prefix, scopes, allowed_tools, approval_mode, max_blast_radius, expires_at, last_used_at, last_used_ip, revoked_at, created_at`,
			actor.ID, name, prefix, tokenHash, scopes, allowedJSON, approvalMode, maxBlastRadius, expiresAt, now,
		).Scan(
			&tok.ID, &tok.UserID, &tok.Name, &tok.TokenPrefix, &scannedScopes, &rawAllowed,
			&tok.ApprovalMode, &tok.MaxBlastRadius,
			&tok.ExpiresAt, new(sql.NullTime), new(sql.NullString), new(sql.NullTime), &tok.CreatedAt,
		); err != nil {
			return fmt.Errorf("insert mcp token: %w", err)
		}
		tok.Scopes = NormalizeTokenScopes(scannedScopes)
		tok.ExpiresAt = tok.ExpiresAt.UTC()
		tok.CreatedAt = tok.CreatedAt.UTC()
		if rawAllowed.Valid && rawAllowed.String != "" {
			_ = json.Unmarshal([]byte(rawAllowed.String), &tok.AllowedTools)
		}

		meta := map[string]any{
			"mcp_token_id":     tok.ID,
			"mcp_token_prefix": tok.TokenPrefix,
			"token_name":       tok.Name,
			"scopes":           tok.Scopes,
			"approval_mode":    tok.ApprovalMode,
			"max_blast_radius": tok.MaxBlastRadius,
			"expires_at":       tok.ExpiresAt.Format(time.RFC3339),
		}
		if len(tok.AllowedTools) > 0 {
			meta["allowed_tools"] = tok.AllowedTools
		}
		if err := s.writeAuditTx(ctx, tx, actor.ID, audit.ActionMCPTokenCreate, &tok.ID, audit.OutcomeSuccess, audit.SourceWeb, meta); err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		return CreateTokenResult{}, err
	}
	return CreateTokenResult{
		Token:     rawToken,
		TokenInfo: tok,
	}, nil
}

// ListTokens returns all non-revoked MCP tokens owned by actor (without hashes).
func (s *Service) ListTokens(ctx context.Context, actor auth.Identity) ([]Token, error) {
	if actor.ID <= 0 {
		return nil, ErrUnauthorized
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, user_id, name, token_prefix, scopes, allowed_tools, approval_mode, max_blast_radius, expires_at, last_used_at, last_used_ip, revoked_at, created_at
		FROM mcp_tokens
		WHERE user_id = $1 AND revoked_at IS NULL
		ORDER BY created_at DESC, id DESC`,
		actor.ID,
	)
	if err != nil {
		return nil, fmt.Errorf("list mcp tokens: %w", err)
	}
	defer rows.Close()

	tokens := make([]Token, 0)
	for rows.Next() {
		tok, err := scanToken(rows)
		if err != nil {
			return nil, fmt.Errorf("scan mcp token: %w", err)
		}
		tokens = append(tokens, tok)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate mcp tokens: %w", err)
	}
	return tokens, nil
}

// UpdateTokenPolicy updates approval_mode and max_blast_radius on an active token.
func (s *Service) UpdateTokenPolicy(ctx context.Context, actor auth.Identity, tokenID int64, in UpdateTokenPolicyInput) (Token, error) {
	if actor.ID <= 0 {
		return Token{}, ErrUnauthorized
	}
	if tokenID <= 0 {
		return Token{}, fmt.Errorf("%w: invalid token id", ErrInvalidInput)
	}
	if in.ApprovalMode == nil && in.MaxBlastRadius == nil {
		return Token{}, fmt.Errorf("%w: no policy fields to update", ErrInvalidInput)
	}

	var updated Token
	err := s.runTx(ctx, func(tx *sql.Tx) error {
		cur, err := scanToken(tx.QueryRowContext(ctx, `
			SELECT id, user_id, name, token_prefix, scopes, allowed_tools, approval_mode, max_blast_radius, expires_at, last_used_at, last_used_ip, revoked_at, created_at
			FROM mcp_tokens
			WHERE id = $1
			FOR UPDATE`, tokenID))
		if errors.Is(err, sql.ErrNoRows) {
			return ErrTokenNotFound
		}
		if err != nil {
			return fmt.Errorf("load mcp token for policy update: %w", err)
		}
		if cur.UserID != actor.ID && !authz.HasPermission(actor.Role, authz.UsersManage) {
			return ErrForbidden
		}
		if cur.RevokedAt != nil {
			return ErrTokenNotFound
		}

		mode := cur.ApprovalMode
		if in.ApprovalMode != nil {
			mode = *in.ApprovalMode
		}
		blast := cur.MaxBlastRadius
		if in.MaxBlastRadius != nil {
			blast = *in.MaxBlastRadius
		}
		cleanMode, cleanBlast, err := approvals.ValidateMCPPolicy(mode, blast)
		if err != nil {
			return fmt.Errorf("%w: %v", ErrInvalidInput, err)
		}
		if !isUnrestrictedAdmin(ctx, actor) {
			if approvalModeStrictness(cleanMode) < approvalModeStrictness(cur.ApprovalMode) {
				return fmt.Errorf("%w: only unrestricted administrators may relax token approval_mode", ErrForbidden)
			}
			if in.ApprovalMode != nil && scopesRequireApprovalDefault(cur.Scopes) && cleanMode == approvals.ApprovalModeNone {
				return fmt.Errorf("%w: only unrestricted administrators may set approval_mode=none for mutating or execution tokens", ErrForbidden)
			}
			if in.MaxBlastRadius != nil && cleanBlast > approvals.DefaultMaxBlastRadius {
				return fmt.Errorf("%w: only unrestricted administrators may set max_blast_radius above %d", ErrForbidden, approvals.DefaultMaxBlastRadius)
			}
		}

		tok, err := scanToken(tx.QueryRowContext(ctx, `
			UPDATE mcp_tokens
			SET approval_mode = $2, max_blast_radius = $3
			WHERE id = $1 AND revoked_at IS NULL
			RETURNING id, user_id, name, token_prefix, scopes, allowed_tools, approval_mode, max_blast_radius, expires_at, last_used_at, last_used_ip, revoked_at, created_at`,
			tokenID, cleanMode, cleanBlast,
		))
		if err != nil {
			return fmt.Errorf("update mcp token policy: %w", err)
		}
		updated = tok
		return s.writeAuditTx(ctx, tx, actor.ID, audit.ActionMCPTokenPolicyUpdate, &tok.ID, audit.OutcomeSuccess, audit.SourceWeb, map[string]any{
			"mcp_token_id":              tok.ID,
			"mcp_token_prefix":          tok.TokenPrefix,
			"token_name":                tok.Name,
			"previous_approval_mode":    cur.ApprovalMode,
			"approval_mode":             tok.ApprovalMode,
			"previous_max_blast_radius": cur.MaxBlastRadius,
			"max_blast_radius":          tok.MaxBlastRadius,
		})
	})
	if err != nil {
		return Token{}, err
	}
	return updated, nil
}

// RevokeToken revokes an active MCP token even when SUAR_MCP_ENABLED=false.
// A user may revoke their own token; users with users.manage may revoke any token.
func (s *Service) RevokeToken(ctx context.Context, actor auth.Identity, tokenID int64) error {
	if actor.ID <= 0 {
		return ErrUnauthorized
	}
	if tokenID <= 0 {
		return fmt.Errorf("%w: invalid token id", ErrInvalidInput)
	}

	return s.runTx(ctx, func(tx *sql.Tx) error {
		var ownerID int64
		var prefix, name string
		var revokedAt sql.NullTime
		err := tx.QueryRowContext(ctx, `
			SELECT user_id, token_prefix, name, revoked_at
			FROM mcp_tokens
			WHERE id = $1
			FOR UPDATE`,
			tokenID,
		).Scan(&ownerID, &prefix, &name, &revokedAt)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrTokenNotFound
		}
		if err != nil {
			return fmt.Errorf("load mcp token for revoke: %w", err)
		}
		if ownerID != actor.ID && !authz.HasPermission(actor.Role, authz.UsersManage) {
			return ErrForbidden
		}
		if revokedAt.Valid {
			return ErrTokenNotFound
		}

		now := s.clock().Truncate(time.Second)
		if _, err := tx.ExecContext(ctx, `
			UPDATE mcp_tokens
			SET revoked_at = $2
			WHERE id = $1 AND revoked_at IS NULL`,
			tokenID, now,
		); err != nil {
			return fmt.Errorf("revoke mcp token: %w", err)
		}

		meta := map[string]any{
			"mcp_token_id":     tokenID,
			"mcp_token_prefix": prefix,
			"token_name":       name,
			"token_owner_id":   ownerID,
		}
		return s.writeAuditTx(ctx, tx, actor.ID, audit.ActionMCPTokenRevoke, &tokenID, audit.OutcomeSuccess, audit.SourceWeb, meta)
	})
}

// AuthenticateToken validates a suar_mcp_ bearer token against SHA-256 hash,
// revocation/expiration state, and real-time user account status/role/scope.
// Any database error fails closed by returning an error.
func (s *Service) AuthenticateToken(ctx context.Context, rawToken string) (AuthenticatedToken, error) {
	if !s.enabled {
		return AuthenticatedToken{}, ErrMCPDisabled
	}
	if !strings.HasPrefix(rawToken, TokenPrefix) {
		return AuthenticatedToken{}, ErrUnauthorized
	}
	secretPart := strings.TrimPrefix(rawToken, TokenPrefix)
	if len(secretPart) < 32 {
		return AuthenticatedToken{}, ErrUnauthorized
	}

	hash := HashToken(rawToken)
	var tok Token
	var scannedScopes []string
	var rawAllowed sql.NullString
	var lastUsedAt, revokedAt sql.NullTime
	var lastUsedIP sql.NullString
	err := s.db.QueryRowContext(ctx, `
		SELECT id, user_id, name, token_prefix, scopes, allowed_tools, approval_mode, max_blast_radius, expires_at, last_used_at, last_used_ip, revoked_at, created_at
		FROM mcp_tokens
		WHERE token_hash = $1`,
		hash,
	).Scan(
		&tok.ID, &tok.UserID, &tok.Name, &tok.TokenPrefix, &scannedScopes, &rawAllowed,
		&tok.ApprovalMode, &tok.MaxBlastRadius,
		&tok.ExpiresAt, &lastUsedAt, &lastUsedIP, &revokedAt, &tok.CreatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return AuthenticatedToken{}, ErrUnauthorized
	}
	if err != nil {
		return AuthenticatedToken{}, fmt.Errorf("query mcp token: %w", err)
	}
	tok.Scopes = NormalizeTokenScopes(scannedScopes)
	tok.ExpiresAt = tok.ExpiresAt.UTC()
	tok.CreatedAt = tok.CreatedAt.UTC()
	if rawAllowed.Valid && rawAllowed.String != "" {
		if err := json.Unmarshal([]byte(rawAllowed.String), &tok.AllowedTools); err != nil {
			return AuthenticatedToken{}, fmt.Errorf("decode token allowed_tools: %w", err)
		}
	}
	if lastUsedAt.Valid {
		t := lastUsedAt.Time.UTC()
		tok.LastUsedAt = &t
	}
	if lastUsedIP.Valid && lastUsedIP.String != "" {
		ip := lastUsedIP.String
		tok.LastUsedIP = &ip
	}
	if revokedAt.Valid {
		return AuthenticatedToken{}, ErrUnauthorized
	}
	if !s.clock().Before(tok.ExpiresAt) {
		return AuthenticatedToken{}, ErrUnauthorized
	}

	user, err := s.authStore.UserByID(ctx, tok.UserID)
	if errors.Is(err, auth.ErrNoUser) {
		return AuthenticatedToken{}, ErrUnauthorized
	}
	if err != nil {
		return AuthenticatedToken{}, fmt.Errorf("reload mcp token user: %w", err)
	}
	if user.Disabled() {
		return AuthenticatedToken{}, ErrUnauthorized
	}

	return AuthenticatedToken{
		Token:    tok,
		Identity: user.ToIdentity(),
	}, nil
}

// TouchTokenUsage updates last_used_at and last_used_ip for an active token.
func (s *Service) TouchTokenUsage(ctx context.Context, tokenID int64, ip string) error {
	if tokenID <= 0 {
		return nil
	}
	cleanIP := strings.TrimSpace(ip)
	if len(cleanIP) > 64 {
		cleanIP = cleanIP[:64]
	}
	var ipParam any
	if cleanIP != "" {
		ipParam = cleanIP
	}
	_, err := s.db.ExecContext(ctx, `
		UPDATE mcp_tokens
		SET last_used_at = $2, last_used_ip = $3
		WHERE id = $1 AND revoked_at IS NULL`,
		tokenID, s.clock().Truncate(time.Second), ipParam,
	)
	return err
}

func (s *Service) validateRequestedTools(role auth.Role, scopes []string, requested []string) ([]string, error) {
	if len(requested) == 0 {
		return nil, nil
	}
	seen := make(map[string]struct{}, len(requested))
	out := make([]string, 0, len(requested))
	for _, raw := range requested {
		name := strings.ToLower(strings.TrimSpace(raw))
		if name == "" {
			return nil, fmt.Errorf("%w: empty tool name in allowed_tools", ErrInvalidInput)
		}
		def, ok := LookupTool(name)
		if !ok {
			return nil, fmt.Errorf("%w: unknown mcp tool %q", ErrInvalidInput, raw)
		}
		if _, disabled := s.disabledTools[def.Name]; disabled {
			return nil, fmt.Errorf("%w: tool %q is disabled", ErrInvalidInput, def.Name)
		}
		if !authz.HasPermission(role, def.RequiredPermission) {
			return nil, fmt.Errorf("%w: role %q cannot access tool %q", ErrForbidden, role, def.Name)
		}
		if !TokenHasScope(scopes, def.RequiredScope) {
			return nil, fmt.Errorf("%w: tool %q requires scope %q", ErrInvalidInput, def.Name, def.RequiredScope)
		}
		if _, dup := seen[def.Name]; dup {
			continue
		}
		seen[def.Name] = struct{}{}
		out = append(out, def.Name)
	}
	return out, nil
}

func validateTokenName(raw string) (string, error) {
	name := strings.TrimSpace(raw)
	n := utf8.RuneCountInString(name)
	if n < MinTokenNameRunes || n > MaxTokenNameRunes {
		return "", fmt.Errorf("%w: name must be between %d and %d characters", ErrInvalidInput, MinTokenNameRunes, MaxTokenNameRunes)
	}
	for _, r := range name {
		if unicode.IsControl(r) {
			return "", fmt.Errorf("%w: name contains invalid control characters", ErrInvalidInput)
		}
	}
	return name, nil
}

func generateMCPToken() (rawToken, prefix, tokenHash string, err error) {
	buf := make([]byte, tokenRandomBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", "", "", fmt.Errorf("generate mcp token: %w", err)
	}
	rawToken = TokenPrefix + base64.RawURLEncoding.EncodeToString(buf)
	if len(rawToken) >= storedPrefixLen {
		prefix = rawToken[:storedPrefixLen]
	} else {
		prefix = rawToken
	}
	tokenHash = HashToken(rawToken)
	return rawToken, prefix, tokenHash, nil
}

// HashToken returns the lowercase SHA-256 hex digest of rawToken.
func HashToken(rawToken string) string {
	sum := sha256.Sum256([]byte(rawToken))
	return hex.EncodeToString(sum[:])
}

func scanToken(row interface{ Scan(...any) error }) (Token, error) {
	var tok Token
	var scannedScopes []string
	var rawAllowed sql.NullString
	var lastUsedAt, revokedAt sql.NullTime
	var lastUsedIP sql.NullString
	if err := row.Scan(
		&tok.ID, &tok.UserID, &tok.Name, &tok.TokenPrefix, &scannedScopes, &rawAllowed,
		&tok.ApprovalMode, &tok.MaxBlastRadius,
		&tok.ExpiresAt, &lastUsedAt, &lastUsedIP, &revokedAt, &tok.CreatedAt,
	); err != nil {
		return Token{}, err
	}
	tok.Scopes = NormalizeTokenScopes(scannedScopes)
	tok.ExpiresAt = tok.ExpiresAt.UTC()
	tok.CreatedAt = tok.CreatedAt.UTC()
	if rawAllowed.Valid && rawAllowed.String != "" {
		if err := json.Unmarshal([]byte(rawAllowed.String), &tok.AllowedTools); err != nil {
			return Token{}, fmt.Errorf("decode allowed_tools: %w", err)
		}
	}
	if lastUsedAt.Valid {
		t := lastUsedAt.Time.UTC()
		tok.LastUsedAt = &t
	}
	if lastUsedIP.Valid && lastUsedIP.String != "" {
		ip := lastUsedIP.String
		tok.LastUsedIP = &ip
	}
	if revokedAt.Valid {
		t := revokedAt.Time.UTC()
		tok.RevokedAt = &t
	}
	return tok, nil
}

func (s *Service) runTx(ctx context.Context, fn func(*sql.Tx) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin mcp transaction: %w", err)
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback()
		}
	}()
	if err := fn(tx); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit mcp transaction: %w", err)
	}
	committed = true
	return nil
}

func newCorrelationID() (string, error) {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

func (s *Service) writeAuditTx(ctx context.Context, tx *sql.Tx, actorID int64, action string, resourceID *int64, outcome, source string, metadata map[string]any) error {
	if s.audit == nil {
		return ErrAuditUnavailable
	}
	corr, err := newCorrelationID()
	if err != nil {
		return fmt.Errorf("%w: %v", ErrAuditUnavailable, err)
	}
	var uid *int64
	if actorID > 0 {
		v := actorID
		uid = &v
	}
	resType := audit.ResourceTypeMCPToken
	if source == audit.SourceMCP {
		resType = audit.ResourceTypeMCPTool
	}
	if err := s.audit.InsertTx(ctx, tx, audit.Event{
		UserID:        uid,
		Action:        action,
		ResourceType:  resType,
		ResourceID:    resourceID,
		Outcome:       outcome,
		CorrelationID: corr,
		Source:        source,
		Metadata:      metadata,
		CreatedAt:     s.clock(),
	}); err != nil {
		return fmt.Errorf("%w: %v", ErrAuditUnavailable, err)
	}
	return nil
}
