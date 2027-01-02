package auth

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"suar/internal/audit"
)

// LoginResult describes the outcome of step 1 (username + password) login.
type LoginResult struct {
	Identity       Identity
	SessionToken   string
	MFARequired    bool
	ChallengeToken string
	ExpiresAt      time.Time
}

// TwoFactorStatus reports a user's current 2FA enrollment state.
type TwoFactorStatus struct {
	Enabled                bool       `json:"enabled"`
	EnrolledAt             *time.Time `json:"enrolledAt"`
	RecoveryCodesRemaining int        `json:"recoveryCodesRemaining"`
}

// TwoFactorSetup carries the provisioning secret, URI, and SVG QR code for a
// pending 2FA enrollment.
type TwoFactorSetup struct {
	Secret     string `json:"secret"`
	OtpauthURL string `json:"otpauthUrl"`
	QRSvg      string `json:"qrSvg"`
}

// TwoFactorConfirmResult returns enrollment confirmation and one-time recovery codes.
type TwoFactorConfirmResult struct {
	Enabled       bool      `json:"enabled"`
	EnrolledAt    time.Time `json:"enrolledAt"`
	RecoveryCodes []string  `json:"recoveryCodes"`
}

func totpAAD(userID int64) []byte {
	return []byte(fmt.Sprintf("suar:totp:v1:%d", userID))
}

func (s *Service) requireVault() error {
	if s.vault == nil || !s.vault.Available() {
		return ErrVaultUnavailable
	}
	return nil
}

// LoginStep1 verifies username and password, issuing either a full session (when
// 2FA is not enabled) or a short-lived step-2 login challenge (when 2FA is enabled).
func (s *Service) LoginStep1(ctx context.Context, clientKey, username, password string) (LoginResult, error) {
	return s.loginStep1(ctx, clientKey, username, password, true)
}

// IssueSessionForUser mints a standard Suar session for an already-authenticated
// user (used by OIDC / SSO callback after subject verification and mapping sync).
func (s *Service) IssueSessionForUser(ctx context.Context, userID int64) (Identity, string, error) {
	if userID <= 0 {
		return Identity{}, "", ErrNoUser
	}
	user, err := s.store.UserByID(ctx, userID)
	if err != nil {
		return Identity{}, "", err
	}
	if user.Disabled() {
		return Identity{}, "", ErrInvalidCredentials
	}
	now := s.now().UTC()
	meta := sessionMetaFromContext(ctx)
	token, hash, err := generateToken()
	if err != nil {
		return Identity{}, "", err
	}
	if err := s.store.CreateSession(ctx, Session{
		TokenHash:      hash,
		UserID:         user.ID,
		CreatedAt:      now,
		ExpiresAt:      now.Add(s.ttl),
		LastActivityAt: now,
		IPAddress:      meta.IPAddress,
		UserAgent:      meta.UserAgent,
	}); err != nil {
		return Identity{}, "", err
	}
	if err := s.store.TouchLastLogin(ctx, user.ID, now); err != nil {
		return Identity{}, "", err
	}
	return user.identity(), token, nil
}

func (s *Service) loginStep1(ctx context.Context, clientKey, username, password string, issueChallenge bool) (LoginResult, error) {
	// Reserve one rate-limit slot atomically BEFORE hitting the DB or Argon2id
	// so concurrent requests from the same client cannot race past DefaultLoginLimit.
	if !s.limiter.AllowOrRecord(clientKey) {
		return LoginResult{}, ErrRateLimited
	}
	if len(password) > MaxPasswordLength {
		return LoginResult{}, ErrInvalidCredentials
	}

	user, err := s.store.UserByUsername(ctx, username)
	if errors.Is(err, ErrNoUser) {
		// Burn hashing time anyway so response latency does not reveal
		// whether the username exists; the failed attempt is already recorded.
		_, _ = HashPasswordContext(ctx, password)
		return LoginResult{}, ErrInvalidCredentials
	}
	if err != nil {
		s.limiter.Release(clientKey)
		return LoginResult{}, err
	}

	if err := VerifyPasswordContext(ctx, password, user.PasswordHash); err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			s.limiter.Release(clientKey)
			return LoginResult{}, err
		}
		return LoginResult{}, ErrInvalidCredentials
	}
	if user.Disabled() {
		return LoginResult{}, ErrInvalidCredentials
	}

	if s.localLoginDisabled != nil {
		disabled, err := s.localLoginDisabled(ctx)
		if err != nil {
			s.limiter.Release(clientKey)
			return LoginResult{}, err
		}
		if disabled {
			primaryID, err := s.store.PrimaryAdminID(ctx)
			if err != nil {
				s.limiter.Release(clientKey)
				return LoginResult{}, err
			}
			if primaryID <= 0 || user.ID != primaryID {
				s.limiter.Release(clientKey)
				return LoginResult{}, ErrLocalLoginDisabled
			}
		}
	}

	now := s.now().UTC()
	meta := sessionMetaFromContext(ctx)
	ip := meta.IPAddress
	if ip == "" {
		ip = clientKey
	}
	if !user.TOTPEnabled {
		token, hash, err := generateToken()
		if err != nil {
			return LoginResult{}, err
		}
		if err := s.store.CreateSession(ctx, Session{
			TokenHash:      hash,
			UserID:         user.ID,
			CreatedAt:      now,
			ExpiresAt:      now.Add(s.ttl),
			LastActivityAt: now,
			IPAddress:      ip,
			UserAgent:      meta.UserAgent,
		}); err != nil {
			return LoginResult{}, err
		}
		if err := s.store.TouchLastLogin(ctx, user.ID, now); err != nil {
			return LoginResult{}, err
		}

		s.limiter.Reset(clientKey)
		return LoginResult{
			Identity:     user.identity(),
			SessionToken: token,
			MFARequired:  false,
		}, nil
	}

	if !issueChallenge {
		s.limiter.Release(clientKey)
		return LoginResult{MFARequired: true}, nil
	}

	challengeToken, challengeHash, err := generateToken()
	if err != nil {
		s.limiter.Release(clientKey)
		return LoginResult{}, err
	}
	expiresAt := now.Add(LoginChallengeTTL)
	if err := runDBTx(ctx, s.store.db, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM auth_challenges WHERE expires_at <= $1`, now); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx,
			`INSERT INTO auth_challenges (token_hash, user_id, expires_at, attempts, created_at)
			VALUES ($1, $2, $3, 0, $4)`,
			challengeHash, user.ID, expiresAt, now,
		)
		return err
	}); err != nil {
		s.limiter.Release(clientKey)
		return LoginResult{}, err
	}

	// Step-1 password succeeded; release the pre-reserved failure slot so valid
	// password logins do not consume the step-2 TOTP brute-force budget.
	s.limiter.Release(clientKey)
	return LoginResult{
		MFARequired:    true,
		ChallengeToken: challengeToken,
		ExpiresAt:      expiresAt,
	}, nil
}

// VerifyLoginTwoFactor completes step-2 login with either a 6-digit TOTP code
// (enforcing anti-replay) or a one-time recovery code.
func (s *Service) VerifyLoginTwoFactor(ctx context.Context, clientKey, challengeToken, code string) (Identity, string, error) {
	if s.limiter.Throttled(clientKey) {
		return Identity{}, "", ErrRateLimited
	}
	challengeToken = strings.TrimSpace(challengeToken)
	if challengeToken == "" {
		return Identity{}, "", ErrChallengeExpired
	}

	challengeHash := HashToken(challengeToken)
	now := s.now().UTC()

	var (
		identity     Identity
		sessionToken string
		outErr       error
		addLimiter   bool
	)

	txErr := runDBTx(ctx, s.store.db, func(tx *sql.Tx) error {
		var (
			userID    int64
			expiresAt time.Time
			attempts  int
		)
		err := tx.QueryRowContext(ctx,
			`SELECT user_id, expires_at, attempts FROM auth_challenges WHERE token_hash = $1 FOR UPDATE`,
			challengeHash,
		).Scan(&userID, &expiresAt, &attempts)
		if errors.Is(err, sql.ErrNoRows) {
			outErr = ErrChallengeExpired
			return nil
		}
		if err != nil {
			return err
		}

		if !now.Before(expiresAt) || attempts >= MaxLoginChallengeAttempts {
			if _, err := tx.ExecContext(ctx, `DELETE FROM auth_challenges WHERE token_hash = $1`, challengeHash); err != nil {
				return err
			}
			outErr = ErrChallengeExpired
			return nil
		}

		u, err := scanUser(tx.QueryRowContext(ctx,
			`SELECT `+userColumns+` FROM users WHERE id = $1 FOR UPDATE`,
			userID,
		))
		if errors.Is(err, sql.ErrNoRows) || (err == nil && u.Disabled()) {
			if _, delErr := tx.ExecContext(ctx, `DELETE FROM auth_challenges WHERE token_hash = $1`, challengeHash); delErr != nil {
				return delErr
			}
			outErr = ErrChallengeExpired
			return nil
		}
		if err != nil {
			return err
		}

		var (
			encryptedSecret []byte
			enabled         bool
			lastUsedStep    sql.NullInt64
		)
		err = tx.QueryRowContext(ctx,
			`SELECT encrypted_secret, enabled, last_used_step FROM user_totp WHERE user_id = $1 FOR UPDATE`,
			u.ID,
		).Scan(&encryptedSecret, &enabled, &lastUsedStep)
		if errors.Is(err, sql.ErrNoRows) || (err == nil && !enabled) {
			if _, delErr := tx.ExecContext(ctx, `DELETE FROM auth_challenges WHERE token_hash = $1`, challengeHash); delErr != nil {
				return delErr
			}
			outErr = ErrChallengeExpired
			return nil
		}
		if err != nil {
			return err
		}

		trimmedCode := strings.TrimSpace(code)
		valid := false
		if isSixDigits(trimmedCode) {
			if err := s.requireVault(); err != nil {
				return err
			}
			plain, err := s.vault.Decrypt(string(encryptedSecret), totpAAD(u.ID))
			if err != nil {
				return fmt.Errorf("decrypt totp secret: %w", err)
			}
			matchedStep, ok := VerifyTOTP(string(plain), trimmedCode, now)
			if ok && lastUsedStep.Valid && matchedStep <= lastUsedStep.Int64 {
				ok = false
			}
			if ok {
				if _, err := tx.ExecContext(ctx,
					`UPDATE user_totp SET last_used_step = $1, updated_at = $2 WHERE user_id = $3`,
					matchedStep, now, u.ID,
				); err != nil {
					return err
				}
				valid = true
			}
		} else {
			used, remaining, err := consumeRecoveryCodeTx(ctx, tx, u.ID, trimmedCode, now)
			if err != nil {
				return err
			}
			if used {
				if err := writeUserAuditTx(ctx, s.audit, tx, u.ID, audit.ActionAuth2FARecoveryUsed, u.ID, map[string]any{
					"remaining_codes": remaining,
				}, now); err != nil {
					return err
				}
				valid = true
			}
		}

		if !valid {
			addLimiter = true
			nextAttempts := attempts + 1
			if nextAttempts >= MaxLoginChallengeAttempts {
				if _, err := tx.ExecContext(ctx, `DELETE FROM auth_challenges WHERE token_hash = $1`, challengeHash); err != nil {
					return err
				}
				outErr = ErrChallengeExpired
				return nil
			}
			if _, err := tx.ExecContext(ctx,
				`UPDATE auth_challenges SET attempts = $1 WHERE token_hash = $2`,
				nextAttempts, challengeHash,
			); err != nil {
				return err
			}
			outErr = ErrInvalidTwoFactorCode
			return nil
		}

		if _, err := tx.ExecContext(ctx, `DELETE FROM auth_challenges WHERE token_hash = $1`, challengeHash); err != nil {
			return err
		}
		tok, sessHash, err := generateToken()
		if err != nil {
			return err
		}
		meta := sessionMetaFromContext(ctx)
		ip := meta.IPAddress
		if ip == "" {
			ip = clientKey
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO sessions (token_hash, user_id, created_at, expires_at, last_activity_at, ip_address, user_agent)
			VALUES ($1, $2, $3, $4, $5, NULLIF($6, ''), NULLIF($7, ''))`,
			sessHash, u.ID, now, now.Add(s.ttl), now, sanitizeSessionText(ip, 128), sanitizeSessionText(meta.UserAgent, 512),
		); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx,
			`UPDATE users SET last_login_at = $2 WHERE id = $1`,
			u.ID, now,
		); err != nil {
			return err
		}

		u.TOTPEnabled = true
		if err := loadUserScopeExec(ctx, tx, &u); err != nil {
			return err
		}
		if u.Role == RoleAdmin {
			primaryID, err := primaryAdminIDTx(ctx, tx)
			if err != nil {
				return err
			}
			u.IsOwner = primaryID > 0 && u.ID == primaryID
		}
		identity = u.identity()
		sessionToken = tok
		outErr = nil
		return nil
	})
	if txErr != nil {
		return Identity{}, "", txErr
	}
	if outErr != nil {
		if addLimiter {
			s.limiter.Add(clientKey)
		}
		return Identity{}, "", outErr
	}

	s.limiter.Reset(clientKey)
	return identity, sessionToken, nil
}

// TwoFactorStatus returns the user's current 2FA enrollment state and remaining
// unused recovery codes.
func (s *Service) TwoFactorStatus(ctx context.Context, userID int64) (TwoFactorStatus, error) {
	if userID <= 0 {
		return TwoFactorStatus{}, ErrNoUser
	}
	var (
		enabled    bool
		enrolledAt sql.NullTime
		remaining  int
	)
	err := s.store.db.QueryRowContext(ctx,
		`SELECT COALESCE(ut.enabled, FALSE), ut.enrolled_at,
			(SELECT COUNT(*) FROM user_recovery_codes urc WHERE urc.user_id = u.id AND urc.used_at IS NULL)
		FROM users u
		LEFT JOIN user_totp ut ON ut.user_id = u.id
		WHERE u.id = $1`,
		userID,
	).Scan(&enabled, &enrolledAt, &remaining)
	if errors.Is(err, sql.ErrNoRows) {
		return TwoFactorStatus{}, ErrNoUser
	}
	if err != nil {
		return TwoFactorStatus{}, err
	}
	status := TwoFactorStatus{
		Enabled:                enabled,
		RecoveryCodesRemaining: remaining,
	}
	if enabled && enrolledAt.Valid {
		t := enrolledAt.Time.UTC()
		status.EnrolledAt = &t
	}
	return status, nil
}

// SetupTwoFactor verifies currentPassword, generates a pending TOTP secret and
// QR SVG, and stores the encrypted secret in user_totp with enabled=FALSE.
func (s *Service) SetupTwoFactor(ctx context.Context, userID int64, currentPassword string) (TwoFactorSetup, error) {
	if err := s.requireVault(); err != nil {
		return TwoFactorSetup{}, err
	}
	if userID <= 0 {
		return TwoFactorSetup{}, ErrNoUser
	}

	var setup TwoFactorSetup
	err := runDBTx(ctx, s.store.db, func(tx *sql.Tx) error {
		u, err := lockActiveUserWithPasswordTx(ctx, tx, userID, currentPassword)
		if err != nil {
			return err
		}

		var enabled bool
		err = tx.QueryRowContext(ctx,
			`SELECT enabled FROM user_totp WHERE user_id = $1 FOR UPDATE`,
			userID,
		).Scan(&enabled)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if err == nil && enabled {
			return ErrTwoFactorAlreadyEnabled
		}

		secret, err := GenerateTOTPSecret()
		if err != nil {
			return err
		}
		otpauthURL := BuildTOTPURI(u.Username, secret)
		qrSVG, err := RenderQRSVG(otpauthURL)
		if err != nil {
			return err
		}
		encrypted, err := s.vault.Encrypt([]byte(secret), totpAAD(userID))
		if err != nil {
			return err
		}

		now := s.now().UTC()
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO user_totp (user_id, encrypted_secret, enabled, last_used_step, enrolled_at, updated_at)
			VALUES ($1, $2, FALSE, NULL, NULL, $3)
			ON CONFLICT (user_id) DO UPDATE
			SET encrypted_secret = EXCLUDED.encrypted_secret,
				enabled = FALSE,
				last_used_step = NULL,
				enrolled_at = NULL,
				updated_at = EXCLUDED.updated_at`,
			userID, []byte(encrypted), now,
		); err != nil {
			return err
		}

		setup = TwoFactorSetup{
			Secret:     secret,
			OtpauthURL: otpauthURL,
			QRSvg:      qrSVG,
		}
		return nil
	})
	return setup, err
}

// ConfirmTwoFactor verifies the initial 6-digit TOTP code for a pending setup,
// enables 2FA, generates recovery codes, revokes other sessions, and audits.
func (s *Service) ConfirmTwoFactor(ctx context.Context, userID int64, currentTokenHash, code string) (TwoFactorConfirmResult, error) {
	if err := s.requireVault(); err != nil {
		return TwoFactorConfirmResult{}, err
	}
	if userID <= 0 {
		return TwoFactorConfirmResult{}, ErrNoUser
	}

	var res TwoFactorConfirmResult
	err := runDBTx(ctx, s.store.db, func(tx *sql.Tx) error {
		u, err := scanUser(tx.QueryRowContext(ctx,
			`SELECT `+userColumns+` FROM users WHERE id = $1 FOR UPDATE`,
			userID,
		))
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNoUser
		}
		if err != nil {
			return err
		}
		if u.Disabled() {
			return ErrUnauthenticated
		}

		var (
			encryptedSecret []byte
			enabled         bool
		)
		err = tx.QueryRowContext(ctx,
			`SELECT encrypted_secret, enabled FROM user_totp WHERE user_id = $1 FOR UPDATE`,
			userID,
		).Scan(&encryptedSecret, &enabled)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrTwoFactorSetupMissing
		}
		if err != nil {
			return err
		}
		if enabled {
			return ErrTwoFactorAlreadyEnabled
		}

		plain, err := s.vault.Decrypt(string(encryptedSecret), totpAAD(userID))
		if err != nil {
			return fmt.Errorf("decrypt totp secret: %w", err)
		}
		now := s.now().UTC()
		matchedStep, ok := VerifyTOTP(string(plain), code, now)
		if !ok {
			return ErrInvalidTwoFactorCode
		}

		if _, err := tx.ExecContext(ctx,
			`UPDATE user_totp SET enabled = TRUE, enrolled_at = $1, last_used_step = $2, updated_at = $1 WHERE user_id = $3`,
			now, matchedStep, userID,
		); err != nil {
			return err
		}

		codes, err := replaceRecoveryCodesTx(ctx, tx, userID, now)
		if err != nil {
			return err
		}

		if currentTokenHash != "" {
			if _, err := tx.ExecContext(ctx,
				`DELETE FROM sessions WHERE user_id = $1 AND token_hash <> $2`,
				userID, currentTokenHash,
			); err != nil {
				return err
			}
		} else {
			if _, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = $1`, userID); err != nil {
				return err
			}
		}

		if err := writeUserAuditTx(ctx, s.audit, tx, userID, audit.ActionAuth2FAEnabled, userID, map[string]any{
			"recovery_codes_count": len(codes),
		}, now); err != nil {
			return err
		}

		res = TwoFactorConfirmResult{
			Enabled:       true,
			EnrolledAt:    now,
			RecoveryCodes: codes,
		}
		return nil
	})
	return res, err
}

// DisableTwoFactor verifies currentPassword and a valid TOTP or unused recovery
// code, removes 2FA enrollment and recovery codes, and writes a fail-closed audit.
func (s *Service) DisableTwoFactor(ctx context.Context, userID int64, currentPassword, code string) error {
	if userID <= 0 {
		return ErrNoUser
	}

	return runDBTx(ctx, s.store.db, func(tx *sql.Tx) error {
		u, err := lockActiveUserWithPasswordTx(ctx, tx, userID, currentPassword)
		if err != nil {
			return err
		}

		var (
			encryptedSecret []byte
			enabled         bool
			lastUsedStep    sql.NullInt64
		)
		err = tx.QueryRowContext(ctx,
			`SELECT encrypted_secret, enabled, last_used_step FROM user_totp WHERE user_id = $1 FOR UPDATE`,
			userID,
		).Scan(&encryptedSecret, &enabled, &lastUsedStep)
		if errors.Is(err, sql.ErrNoRows) || (err == nil && !enabled) {
			return ErrTwoFactorNotEnabled
		}
		if err != nil {
			return err
		}

		now := s.now().UTC()
		trimmedCode := strings.TrimSpace(code)
		valid := false
		if isSixDigits(trimmedCode) {
			if err := s.requireVault(); err != nil {
				return err
			}
			plain, err := s.vault.Decrypt(string(encryptedSecret), totpAAD(userID))
			if err != nil {
				return fmt.Errorf("decrypt totp secret: %w", err)
			}
			matchedStep, ok := VerifyTOTP(string(plain), trimmedCode, now)
			if ok && (!lastUsedStep.Valid || matchedStep > lastUsedStep.Int64) {
				valid = true
			}
		} else {
			used, _, err := consumeRecoveryCodeTx(ctx, tx, userID, trimmedCode, now)
			if err != nil {
				return err
			}
			valid = used
		}
		if !valid {
			return ErrInvalidTwoFactorCode
		}

		if _, err := tx.ExecContext(ctx, `DELETE FROM user_totp WHERE user_id = $1`, userID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM user_recovery_codes WHERE user_id = $1`, userID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM auth_challenges WHERE user_id = $1`, userID); err != nil {
			return err
		}

		return writeUserAuditTx(ctx, s.audit, tx, userID, audit.ActionAuth2FADisabled, userID, map[string]any{
			"target_user_id":  u.ID,
			"target_username": u.Username,
		}, now)
	})
}

// RegenerateRecoveryCodes verifies currentPassword and a fresh 6-digit TOTP
// code (enforcing anti-replay), atomically replaces all recovery codes, and
// writes a fail-closed audit event.
func (s *Service) RegenerateRecoveryCodes(ctx context.Context, userID int64, currentPassword, code string) ([]string, error) {
	if userID <= 0 {
		return nil, ErrNoUser
	}

	var codes []string
	err := runDBTx(ctx, s.store.db, func(tx *sql.Tx) error {
		_, err := lockActiveUserWithPasswordTx(ctx, tx, userID, currentPassword)
		if err != nil {
			return err
		}

		var (
			encryptedSecret []byte
			enabled         bool
			lastUsedStep    sql.NullInt64
		)
		err = tx.QueryRowContext(ctx,
			`SELECT encrypted_secret, enabled, last_used_step FROM user_totp WHERE user_id = $1 FOR UPDATE`,
			userID,
		).Scan(&encryptedSecret, &enabled, &lastUsedStep)
		if errors.Is(err, sql.ErrNoRows) || (err == nil && !enabled) {
			return ErrTwoFactorNotEnabled
		}
		if err != nil {
			return err
		}

		trimmedCode := strings.TrimSpace(code)
		if !isSixDigits(trimmedCode) {
			return ErrInvalidTwoFactorCode
		}
		if err := s.requireVault(); err != nil {
			return err
		}
		plain, err := s.vault.Decrypt(string(encryptedSecret), totpAAD(userID))
		if err != nil {
			return fmt.Errorf("decrypt totp secret: %w", err)
		}
		now := s.now().UTC()
		matchedStep, ok := VerifyTOTP(string(plain), trimmedCode, now)
		if !ok || (lastUsedStep.Valid && matchedStep <= lastUsedStep.Int64) {
			return ErrInvalidTwoFactorCode
		}

		if _, err := tx.ExecContext(ctx,
			`UPDATE user_totp SET last_used_step = $1, updated_at = $2 WHERE user_id = $3`,
			matchedStep, now, userID,
		); err != nil {
			return err
		}

		generated, err := replaceRecoveryCodesTx(ctx, tx, userID, now)
		if err != nil {
			return err
		}
		if err := writeUserAuditTx(ctx, s.audit, tx, userID, audit.ActionAuth2FARecoveryRegenerated, userID, map[string]any{
			"recovery_codes_count": len(generated),
		}, now); err != nil {
			return err
		}
		codes = generated
		return nil
	})
	return codes, err
}

// Step-up authentication sentinel errors (used for high-blast-radius operations
// such as .suarbak export/restore without terminating the active session).
var (
	ErrStepUpInvalidPassword = errors.New("invalid current password")
	ErrStepUpTOTPRequired    = errors.New("two-factor authentication code is required")
	ErrStepUpInvalidTOTP     = errors.New("invalid two-factor authentication code")
)

// VerifyStepUp verifies the active user's current password and, if 2FA/TOTP is
// enabled on the account, a fresh 6-digit TOTP code with anti-replay tracking.
func (s *Service) VerifyStepUp(ctx context.Context, userID int64, currentPassword, totpCode string) error {
	if userID <= 0 {
		return ErrNoUser
	}
	if strings.TrimSpace(currentPassword) == "" {
		return ErrStepUpInvalidPassword
	}

	return runDBTx(ctx, s.store.db, func(tx *sql.Tx) error {
		if _, err := lockActiveUserWithPasswordTx(ctx, tx, userID, currentPassword); err != nil {
			if errors.Is(err, ErrInvalidCredentials) {
				return ErrStepUpInvalidPassword
			}
			return err
		}

		var (
			encryptedSecret []byte
			enabled         bool
			lastUsedStep    sql.NullInt64
		)
		err := tx.QueryRowContext(ctx,
			`SELECT encrypted_secret, enabled, last_used_step FROM user_totp WHERE user_id = $1 FOR UPDATE`,
			userID,
		).Scan(&encryptedSecret, &enabled, &lastUsedStep)
		if errors.Is(err, sql.ErrNoRows) || (err == nil && !enabled) {
			return nil
		}
		if err != nil {
			return err
		}

		trimmedCode := strings.TrimSpace(totpCode)
		if trimmedCode == "" {
			return ErrStepUpTOTPRequired
		}
		if !isSixDigits(trimmedCode) {
			return ErrStepUpInvalidTOTP
		}
		if err := s.requireVault(); err != nil {
			return err
		}
		plain, err := s.vault.Decrypt(string(encryptedSecret), totpAAD(userID))
		if err != nil {
			return fmt.Errorf("decrypt totp secret: %w", err)
		}
		now := s.now().UTC()
		matchedStep, ok := VerifyTOTP(string(plain), trimmedCode, now)
		if !ok || (lastUsedStep.Valid && matchedStep <= lastUsedStep.Int64) {
			return ErrStepUpInvalidTOTP
		}

		if _, err := tx.ExecContext(ctx,
			`UPDATE user_totp SET last_used_step = $1, updated_at = $2 WHERE user_id = $3`,
			matchedStep, now, userID,
		); err != nil {
			return err
		}
		return nil
	})
}

func lockActiveUserWithPasswordTx(ctx context.Context, tx *sql.Tx, userID int64, currentPassword string) (User, error) {
	u, err := scanUser(tx.QueryRowContext(ctx,
		`SELECT `+userColumns+` FROM users WHERE id = $1 FOR UPDATE`,
		userID,
	))
	if errors.Is(err, sql.ErrNoRows) {
		return User{}, ErrNoUser
	}
	if err != nil {
		return User{}, err
	}
	if err := VerifyPasswordContext(ctx, currentPassword, u.PasswordHash); err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return User{}, err
		}
		return User{}, ErrInvalidCredentials
	}
	if u.Disabled() {
		return User{}, ErrInvalidCredentials
	}
	return u, nil
}

func replaceRecoveryCodesTx(ctx context.Context, tx *sql.Tx, userID int64, now time.Time) ([]string, error) {
	codes, err := GenerateRecoveryCodes()
	if err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM user_recovery_codes WHERE user_id = $1`, userID); err != nil {
		return nil, err
	}
	for _, c := range codes {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO user_recovery_codes (user_id, code_hash, created_at) VALUES ($1, $2, $3)`,
			userID, HashRecoveryCode(c), now.UTC(),
		); err != nil {
			return nil, err
		}
	}
	return codes, nil
}

func consumeRecoveryCodeTx(ctx context.Context, tx *sql.Tx, userID int64, rawCode string, now time.Time) (bool, int, error) {
	wantHash := HashRecoveryCode(rawCode)
	rows, err := tx.QueryContext(ctx,
		`SELECT id, code_hash FROM user_recovery_codes WHERE user_id = $1 AND used_at IS NULL FOR UPDATE`,
		userID,
	)
	if err != nil {
		return false, 0, err
	}
	defer rows.Close()

	var matchedID int64
	for rows.Next() {
		var id int64
		var rowHash string
		if err := rows.Scan(&id, &rowHash); err != nil {
			return false, 0, err
		}
		if len(rowHash) == len(wantHash) && subtle.ConstantTimeCompare([]byte(rowHash), []byte(wantHash)) == 1 && matchedID == 0 {
			matchedID = id
		}
	}
	if err := rows.Err(); err != nil {
		return false, 0, err
	}
	if matchedID == 0 {
		return false, 0, nil
	}

	res, err := tx.ExecContext(ctx,
		`UPDATE user_recovery_codes SET used_at = $1 WHERE id = $2 AND used_at IS NULL`,
		now.UTC(), matchedID,
	)
	if err != nil {
		return false, 0, err
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return false, 0, err
	}
	if affected != 1 {
		return false, 0, nil
	}

	var remaining int
	if err := tx.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM user_recovery_codes WHERE user_id = $1 AND used_at IS NULL`,
		userID,
	).Scan(&remaining); err != nil {
		return false, 0, err
	}
	return true, remaining, nil
}
