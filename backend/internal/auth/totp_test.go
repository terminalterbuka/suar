package auth

import (
	"context"
	"crypto/rand"
	"encoding/base32"
	"errors"
	"strings"
	"testing"
	"time"

	"suar/internal/audit"
	"suar/internal/database"
	"suar/internal/vault"
)

func TestTOTPRFC6238Vectors(t *testing.T) {
	// RFC 6238 Appendix B SHA-1 test secret: ASCII "12345678901234567890" (20 bytes).
	secretBytes := []byte("12345678901234567890")
	secretB32 := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(secretBytes)

	vectors := []struct {
		unix int64
		want string
	}{
		{59, "287082"},
		{1111111109, "081804"},
		{1111111111, "050471"},
		{1234567890, "005924"},
		{2000000000, "279037"},
		{20000000000, "353130"},
	}

	for _, tc := range vectors {
		step := tc.unix / TOTPPeriodSeconds
		got, err := GenerateTOTPCode(secretBytes, step)
		if err != nil {
			t.Fatalf("unix %d: GenerateTOTPCode: %v", tc.unix, err)
		}
		if got != tc.want {
			t.Fatalf("unix %d: got %q, want %q", tc.unix, got, tc.want)
		}
		matchedStep, ok := VerifyTOTP(secretB32, got, time.Unix(tc.unix, 0).UTC())
		if !ok || matchedStep != step {
			t.Fatalf("unix %d: VerifyTOTP = (%d, %v), want (%d, true)", tc.unix, matchedStep, ok, step)
		}
	}
}

func TestTOTPVerifyWindowAndProvisioning(t *testing.T) {
	secret, err := GenerateTOTPSecret()
	if err != nil {
		t.Fatalf("GenerateTOTPSecret: %v", err)
	}
	if len(secret) != 32 || strings.Contains(secret, "=") || strings.ToUpper(secret) != secret {
		t.Fatalf("unexpected secret format: %q", secret)
	}

	uri := BuildTOTPURI("alice.ops", secret)
	wantPrefix := "otpauth://totp/Suar:alice.ops?secret=" + secret + "&issuer=Suar&algorithm=SHA1&digits=6&period=30"
	if uri != wantPrefix {
		t.Fatalf("BuildTOTPURI = %q, want %q", uri, wantPrefix)
	}

	raw, err := decodeTOTPSecret(secret)
	if err != nil || len(raw) != TOTPSecretBytes {
		t.Fatalf("decodeTOTPSecret = len %d, err %v", len(raw), err)
	}

	now := time.Unix(1700000010, 0).UTC()
	currentStep := now.Unix() / TOTPPeriodSeconds

	for _, delta := range []int64{-1, 0, 1} {
		code, err := GenerateTOTPCode(raw, currentStep+delta)
		if err != nil {
			t.Fatal(err)
		}
		step, ok := VerifyTOTP(secret, code, now)
		if !ok || step != currentStep+delta {
			t.Fatalf("delta %d: VerifyTOTP = (%d, %v), want (%d, true)", delta, step, ok, currentStep+delta)
		}
	}

	for _, delta := range []int64{-2, 2} {
		code, err := GenerateTOTPCode(raw, currentStep+delta)
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := VerifyTOTP(secret, code, now); ok {
			t.Fatalf("delta %d: unexpectedly accepted code outside +-1 window", delta)
		}
	}

	for _, bad := range []string{"", "12345", "1234567", "12345a"} {
		if _, ok := VerifyTOTP(secret, bad, now); ok {
			t.Fatalf("bad code %q unexpectedly accepted", bad)
		}
	}
}

func TestRenderQRSVG(t *testing.T) {
	if _, err := RenderQRSVG(""); err == nil {
		t.Fatal("expected error for empty QR content")
	}

	uri := BuildTOTPURI("admin", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")
	svg, err := RenderQRSVG(uri)
	if err != nil {
		t.Fatalf("RenderQRSVG: %v", err)
	}
	for _, needle := range []string{
		`<svg xmlns="http://www.w3.org/2000/svg"`,
		`width="192"`,
		`height="192"`,
		`viewBox="0 0 `,
		`shape-rendering="crispEdges"`,
		`fill="#ffffff"`,
		`fill="#000000"`,
		`</svg>`,
	} {
		if !strings.Contains(svg, needle) {
			t.Fatalf("QR SVG missing %q: %s", needle, svg)
		}
	}
}

func TestRecoveryCodesGenerationAndNormalization(t *testing.T) {
	codes, err := GenerateRecoveryCodes()
	if err != nil {
		t.Fatalf("GenerateRecoveryCodes: %v", err)
	}
	if len(codes) != RecoveryCodeCount {
		t.Fatalf("count = %d, want %d", len(codes), RecoveryCodeCount)
	}
	seen := make(map[string]struct{}, len(codes))
	for _, c := range codes {
		if len(c) != 19 || c[4] != '-' || c[9] != '-' || c[14] != '-' {
			t.Fatalf("unexpected recovery code format: %q", c)
		}
		if _, dup := seen[c]; dup {
			t.Fatalf("duplicate recovery code generated: %q", c)
		}
		seen[c] = struct{}{}
		norm := NormalizeRecoveryCode(c)
		if len(norm) != 16 {
			t.Fatalf("normalized length = %d, want 16", len(norm))
		}
		for i := 0; i < len(norm); i++ {
			if !strings.ContainsRune(recoveryCodeAlphabet, rune(norm[i])) {
				t.Fatalf("invalid alphabet char %q in %q", norm[i], c)
			}
		}
		lowerSpaced := " " + strings.ToLower(strings.ReplaceAll(c, "-", " ")) + " "
		if HashRecoveryCode(lowerSpaced) != HashRecoveryCode(c) {
			t.Fatalf("HashRecoveryCode normalization mismatch for %q", c)
		}
	}
}

func testVaultKey(t *testing.T) *vault.Vault {
	t.Helper()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	return vault.New(key)
}

func TestTwoFactorLifecyclePostgres(t *testing.T) {
	ctx := context.Background()
	db, store, authSvc, userSvc, clock := newUserTestEnv(t)
	auditStore := audit.NewStore(db)

	admin, err := userSvc.CreateUser(ctx, 1, "admin", "adminpass123", RoleAdmin)
	if err != nil {
		t.Fatal(err)
	}
	bob, err := userSvc.CreateUser(ctx, admin.ID, "bob", "bobpass1234", RoleOperator)
	if err != nil {
		t.Fatal(err)
	}

	// Vault unavailable fails closed.
	if _, err := authSvc.SetupTwoFactor(ctx, bob.ID, "bobpass1234"); !errors.Is(err, ErrVaultUnavailable) {
		t.Fatalf("SetupTwoFactor without vault err = %v, want ErrVaultUnavailable", err)
	}

	v := testVaultKey(t)
	authSvc.ConfigureTwoFactor(v, auditStore)

	// Confirm before setup fails.
	if _, err := authSvc.ConfirmTwoFactor(ctx, bob.ID, "", "123456"); !errors.Is(err, ErrTwoFactorSetupMissing) {
		t.Fatalf("ConfirmTwoFactor before setup err = %v, want ErrTwoFactorSetupMissing", err)
	}

	// Wrong current password fails setup.
	if _, err := authSvc.SetupTwoFactor(ctx, bob.ID, "wrongpass"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("SetupTwoFactor bad pass err = %v, want ErrInvalidCredentials", err)
	}

	// Setup creates pending row (TOTPEnabled stays false).
	setup, err := authSvc.SetupTwoFactor(ctx, bob.ID, "bobpass1234")
	if err != nil {
		t.Fatalf("SetupTwoFactor: %v", err)
	}
	if setup.Secret == "" || !strings.Contains(setup.OtpauthURL, setup.Secret) || !strings.Contains(setup.QRSvg, "<svg") {
		t.Fatalf("unexpected setup payload: %+v", setup)
	}

	var storedCipher []byte
	if err := db.QueryRowContext(ctx, `SELECT encrypted_secret FROM user_totp WHERE user_id = $1`, bob.ID).Scan(&storedCipher); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(storedCipher), setup.Secret) {
		t.Fatal("user_totp.encrypted_secret contains plaintext secret")
	}

	// Create two sessions for bob: currentTok should survive ConfirmTwoFactor, otherTok should be revoked.
	_, currentTok, err := authSvc.Login(ctx, "10.0.0.1", "bob", "bobpass1234")
	if err != nil {
		t.Fatal(err)
	}
	_, otherTok, err := authSvc.Login(ctx, "10.0.0.2", "bob", "bobpass1234")
	if err != nil {
		t.Fatal(err)
	}

	rawSecret, err := decodeTOTPSecret(setup.Secret)
	if err != nil {
		t.Fatal(err)
	}
	step0 := clock.Now().Unix() / TOTPPeriodSeconds
	code0, err := GenerateTOTPCode(rawSecret, step0)
	if err != nil {
		t.Fatal(err)
	}

	// Invalid TOTP code rejected before enabling.
	if _, err := authSvc.ConfirmTwoFactor(ctx, bob.ID, HashToken(currentTok), "000000"); !errors.Is(err, ErrInvalidTwoFactorCode) {
		t.Fatalf("ConfirmTwoFactor bad code err = %v, want ErrInvalidTwoFactorCode", err)
	}

	confirm, err := authSvc.ConfirmTwoFactor(ctx, bob.ID, HashToken(currentTok), code0)
	if err != nil {
		t.Fatalf("ConfirmTwoFactor: %v", err)
	}
	if !confirm.Enabled || len(confirm.RecoveryCodes) != RecoveryCodeCount {
		t.Fatalf("confirm = %+v", confirm)
	}
	if _, err := authSvc.Identity(ctx, currentTok); err != nil {
		t.Fatalf("current session revoked by confirm: %v", err)
	}
	if _, err := authSvc.Identity(ctx, otherTok); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("other session survived confirm: %v", err)
	}

	// ListUsers and UserByID reflect totpEnabled = true.
	u, err := store.UserByID(ctx, bob.ID)
	if err != nil || !u.TOTPEnabled {
		t.Fatalf("UserByID TOTPEnabled = %v, err = %v", u.TOTPEnabled, err)
	}
	listRes, err := userSvc.ListUsers(ctx, UserListQuery{Q: "bob"})
	if err != nil || len(listRes.Users) != 1 || !listRes.Users[0].TOTPEnabled {
		t.Fatalf("ListUsers bob = %+v, err = %v", listRes.Users, err)
	}
	status, err := authSvc.TwoFactorStatus(ctx, bob.ID)
	if err != nil || !status.Enabled || status.RecoveryCodesRemaining != RecoveryCodeCount {
		t.Fatalf("TwoFactorStatus = %+v, err = %v", status, err)
	}

	// Legacy Login() rejects with ErrMFARequired.
	if _, _, err := authSvc.Login(ctx, "10.0.0.3", "bob", "bobpass1234"); !errors.Is(err, ErrMFARequired) {
		t.Fatalf("Login on 2FA user err = %v, want ErrMFARequired", err)
	}

	// Step 1 creates challenge, does not create session or touch last_login_at.
	step1Res, err := authSvc.LoginStep1(ctx, "10.0.0.3", "bob", "bobpass1234")
	if err != nil || !step1Res.MFARequired || step1Res.ChallengeToken == "" || step1Res.SessionToken != "" {
		t.Fatalf("LoginStep1 = %+v, err = %v", step1Res, err)
	}

	// 5 bad attempts burn the challenge.
	for i := 1; i <= MaxLoginChallengeAttempts; i++ {
		_, _, err := authSvc.VerifyLoginTwoFactor(ctx, "10.0.0.4", step1Res.ChallengeToken, "000000")
		if i < MaxLoginChallengeAttempts && !errors.Is(err, ErrInvalidTwoFactorCode) {
			t.Fatalf("bad attempt %d err = %v, want ErrInvalidTwoFactorCode", i, err)
		}
		if i == MaxLoginChallengeAttempts && !errors.Is(err, ErrChallengeExpired) {
			t.Fatalf("bad attempt %d err = %v, want ErrChallengeExpired", i, err)
		}
	}
	var chalCount int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM auth_challenges WHERE user_id = $1`, bob.ID).Scan(&chalCount); err != nil || chalCount != 0 {
		t.Fatalf("remaining challenges = %d, err = %v", chalCount, err)
	}

	// Anti-replay rejects same step0 code, accepts step0+1 after 30s advance.
	step1Res, err = authSvc.LoginStep1(ctx, "10.0.0.5", "bob", "bobpass1234")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := authSvc.VerifyLoginTwoFactor(ctx, "10.0.0.5", step1Res.ChallengeToken, code0); !errors.Is(err, ErrInvalidTwoFactorCode) {
		t.Fatalf("replayed TOTP code err = %v, want ErrInvalidTwoFactorCode", err)
	}
	clock.Advance(30 * time.Second)
	code1, err := GenerateTOTPCode(rawSecret, clock.Now().Unix()/TOTPPeriodSeconds)
	if err != nil {
		t.Fatal(err)
	}
	idAfter2FA, sessTok2FA, err := authSvc.VerifyLoginTwoFactor(ctx, "10.0.0.5", step1Res.ChallengeToken, code1)
	if err != nil || !idAfter2FA.TOTPEnabled || sessTok2FA == "" {
		t.Fatalf("VerifyLoginTwoFactor = %+v, %q, %v", idAfter2FA, sessTok2FA, err)
	}

	// Recovery code works once (even normalized), decrements remaining count.
	step1Rec, err := authSvc.LoginStep1(ctx, "10.0.0.6", "bob", "bobpass1234")
	if err != nil {
		t.Fatal(err)
	}
	recInput := strings.ToLower(strings.ReplaceAll(confirm.RecoveryCodes[0], "-", " "))
	if _, _, err := authSvc.VerifyLoginTwoFactor(ctx, "10.0.0.6", step1Rec.ChallengeToken, recInput); err != nil {
		t.Fatalf("recovery code login: %v", err)
	}
	status, err = authSvc.TwoFactorStatus(ctx, bob.ID)
	if err != nil || status.RecoveryCodesRemaining != RecoveryCodeCount-1 {
		t.Fatalf("status after recovery = %+v, err = %v", status, err)
	}
	// Same recovery code cannot be reused.
	step1Rec2, err := authSvc.LoginStep1(ctx, "10.0.0.6", "bob", "bobpass1234")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := authSvc.VerifyLoginTwoFactor(ctx, "10.0.0.6", step1Rec2.ChallengeToken, confirm.RecoveryCodes[0]); !errors.Is(err, ErrInvalidTwoFactorCode) {
		t.Fatalf("reused recovery code err = %v, want ErrInvalidTwoFactorCode", err)
	}

	// Regenerate recovery codes requires fresh TOTP (anti-replay) and replaces all codes.
	clock.Advance(30 * time.Second)
	code2, err := GenerateTOTPCode(rawSecret, clock.Now().Unix()/TOTPPeriodSeconds)
	if err != nil {
		t.Fatal(err)
	}
	regenCodes, err := authSvc.RegenerateRecoveryCodes(ctx, bob.ID, "bobpass1234", code2)
	if err != nil || len(regenCodes) != RecoveryCodeCount {
		t.Fatalf("RegenerateRecoveryCodes = %d, err = %v", len(regenCodes), err)
	}
	status, err = authSvc.TwoFactorStatus(ctx, bob.ID)
	if err != nil || status.RecoveryCodesRemaining != RecoveryCodeCount {
		t.Fatalf("status after regenerate = %+v, err = %v", status, err)
	}
	// Old recovery code no longer valid.
	if _, _, err := authSvc.VerifyLoginTwoFactor(ctx, "10.0.0.6", step1Rec2.ChallengeToken, confirm.RecoveryCodes[1]); !errors.Is(err, ErrInvalidTwoFactorCode) {
		t.Fatalf("old recovery code after regenerate err = %v", err)
	}

	// DisableTwoFactor works with a new recovery code and disables 2FA cleanly.
	if err := authSvc.DisableTwoFactor(ctx, bob.ID, "bobpass1234", regenCodes[0]); err != nil {
		t.Fatalf("DisableTwoFactor: %v", err)
	}
	status, err = authSvc.TwoFactorStatus(ctx, bob.ID)
	if err != nil || status.Enabled || status.RecoveryCodesRemaining != 0 {
		t.Fatalf("status after disable = %+v, err = %v", status, err)
	}
	directRes, err := authSvc.LoginStep1(ctx, "10.0.0.7", "bob", "bobpass1234")
	if err != nil || directRes.MFARequired || directRes.SessionToken == "" {
		t.Fatalf("login after disable = %+v, err = %v", directRes, err)
	}

	// Re-enroll bob and test Admin ResetTwoFactor + self-reset rejection + CleanupExpired.
	setup2, err := authSvc.SetupTwoFactor(ctx, bob.ID, "bobpass1234")
	if err != nil {
		t.Fatal(err)
	}
	raw2, err := decodeTOTPSecret(setup2.Secret)
	if err != nil {
		t.Fatal(err)
	}
	clock.Advance(30 * time.Second)
	c2, err := GenerateTOTPCode(raw2, clock.Now().Unix()/TOTPPeriodSeconds)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := authSvc.ConfirmTwoFactor(ctx, bob.ID, "", c2); err != nil {
		t.Fatal(err)
	}
	if _, _, err := userSvc.ResetTwoFactor(ctx, admin.ID, admin.ID); !errors.Is(err, ErrSelfActionForbidden) {
		t.Fatalf("self ResetTwoFactor err = %v, want ErrSelfActionForbidden", err)
	}
	// Login bob via 2FA so bob has an active session before admin reset.
	s1, err := authSvc.LoginStep1(ctx, "10.0.0.8", "bob", "bobpass1234")
	if err != nil {
		t.Fatal(err)
	}
	clock.Advance(30 * time.Second)
	c3, err := GenerateTOTPCode(raw2, clock.Now().Unix()/TOTPPeriodSeconds)
	if err != nil {
		t.Fatal(err)
	}
	_, bobSess, err := authSvc.VerifyLoginTwoFactor(ctx, "10.0.0.8", s1.ChallengeToken, c3)
	if err != nil {
		t.Fatal(err)
	}
	resetRec, revoked, err := userSvc.ResetTwoFactor(ctx, admin.ID, bob.ID)
	if err != nil || resetRec.TOTPEnabled || revoked != 1 {
		t.Fatalf("ResetTwoFactor rec=%+v revoked=%d err=%v", resetRec, revoked, err)
	}
	if _, err := authSvc.Identity(ctx, bobSess); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("bob session survived ResetTwoFactor: %v", err)
	}

	// Verify zero secret / recovery code / challenge token leakage in audit_events.
	rows, err := db.QueryContext(ctx, `SELECT COALESCE(metadata::text, '') FROM audit_events`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var meta string
		if err := rows.Scan(&meta); err != nil {
			t.Fatal(err)
		}
		for _, forbidden := range []string{setup.Secret, setup2.Secret, confirm.RecoveryCodes[0], regenCodes[0], step1Res.ChallengeToken} {
			if forbidden != "" && strings.Contains(meta, forbidden) {
				t.Fatalf("audit metadata leaked %q: %s", forbidden, meta)
			}
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}

	// Verify CleanupExpired removes expired auth_challenges.
	_ = database.Migrations() // keep import clear
	if _, err := db.ExecContext(ctx,
		`INSERT INTO auth_challenges (token_hash, user_id, expires_at, attempts, created_at) VALUES ($1, $2, $3, 0, $4)`,
		HashToken("expired-chal"), bob.ID, clock.Now().Add(-time.Minute), clock.Now().Add(-6*time.Minute),
	); err != nil {
		t.Fatal(err)
	}
	cleaned, err := authSvc.CleanupExpired(ctx)
	if err != nil || cleaned < 1 {
		t.Fatalf("CleanupExpired = %d, err = %v", cleaned, err)
	}
}

func TestVerifyStepUp(t *testing.T) {
	ctx := context.Background()
	db, _, svc, userSvc, clock := newUserTestEnv(t)
	svc.ConfigureTwoFactor(testVaultKey(t), audit.NewStore(db))

	user, err := userSvc.CreateUser(ctx, 1, "stepup-admin", "adminpass123", RoleAdmin)
	if err != nil {
		t.Fatal(err)
	}

	// 1. User without 2FA: empty/wrong password rejected, right password passes without TOTP.
	if err := svc.VerifyStepUp(ctx, user.ID, "", ""); !errors.Is(err, ErrStepUpInvalidPassword) {
		t.Fatalf("empty pass err = %v, want ErrStepUpInvalidPassword", err)
	}
	if err := svc.VerifyStepUp(ctx, user.ID, "wrongpass", ""); !errors.Is(err, ErrStepUpInvalidPassword) {
		t.Fatalf("wrong pass err = %v, want ErrStepUpInvalidPassword", err)
	}
	if err := svc.VerifyStepUp(ctx, user.ID, "adminpass123", ""); err != nil {
		t.Fatalf("valid pass without 2FA err = %v", err)
	}

	// 2. Enroll 2FA for user.
	setup, err := svc.SetupTwoFactor(ctx, user.ID, "adminpass123")
	if err != nil {
		t.Fatal(err)
	}
	rawSecret, err := decodeTOTPSecret(setup.Secret)
	if err != nil {
		t.Fatal(err)
	}
	code0, err := GenerateTOTPCode(rawSecret, clock.Now().Unix()/TOTPPeriodSeconds)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.ConfirmTwoFactor(ctx, user.ID, "", code0); err != nil {
		t.Fatal(err)
	}

	// 3. With 2FA enabled: missing TOTP, non-digit/wrong TOTP, and replayed TOTP rejected.
	if err := svc.VerifyStepUp(ctx, user.ID, "adminpass123", ""); !errors.Is(err, ErrStepUpTOTPRequired) {
		t.Fatalf("missing totp err = %v, want ErrStepUpTOTPRequired", err)
	}
	if err := svc.VerifyStepUp(ctx, user.ID, "adminpass123", "abc"); !errors.Is(err, ErrStepUpInvalidTOTP) {
		t.Fatalf("malformed totp err = %v, want ErrStepUpInvalidTOTP", err)
	}
	if err := svc.VerifyStepUp(ctx, user.ID, "adminpass123", code0); !errors.Is(err, ErrStepUpInvalidTOTP) {
		t.Fatalf("replayed totp err = %v, want ErrStepUpInvalidTOTP", err)
	}

	// 4. Advance clock -> fresh TOTP succeeds, then replay fails.
	clock.Advance(30 * time.Second)
	code1, err := GenerateTOTPCode(rawSecret, clock.Now().Unix()/TOTPPeriodSeconds)
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.VerifyStepUp(ctx, user.ID, "adminpass123", code1); err != nil {
		t.Fatalf("valid pass + fresh totp err = %v", err)
	}
	if err := svc.VerifyStepUp(ctx, user.ID, "adminpass123", code1); !errors.Is(err, ErrStepUpInvalidTOTP) {
		t.Fatalf("replayed fresh totp err = %v, want ErrStepUpInvalidTOTP", err)
	}

	// 5. Invalid userID -> ErrNoUser.
	if err := svc.VerifyStepUp(ctx, 0, "adminpass123", ""); !errors.Is(err, ErrNoUser) {
		t.Fatalf("userID=0 err = %v, want ErrNoUser", err)
	}
}
