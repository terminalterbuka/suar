package httpapi

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"suar/internal/auth"
)

type fakeTwoFactorAuth struct {
	fakeAuth

	step1Result auth.LoginResult
	step1Err    error
	verifyUser  auth.Identity
	verifyToken string
	verifyErr   error

	statusResult auth.TwoFactorStatus
	statusErr    error
	setupResult  auth.TwoFactorSetup
	setupErr     error
	confirmRes   auth.TwoFactorConfirmResult
	confirmErr   error
	disableErr   error
	regenCodes   []string
	regenErr     error

	lastChallenge   string
	lastCode        string
	lastConfirmHash string
	lastSetupPass   string
	lastDisablePass string
	lastRegenPass   string
	verifyCalls     int
	statusCalls     int
	setupCalls      int
	confirmCalls    int
	disableCalls    int
	regenCalls      int
}

func (f *fakeTwoFactorAuth) LoginStep1(_ context.Context, clientKey, _, _ string) (auth.LoginResult, error) {
	f.loginCalls++
	f.lastClientKey = clientKey
	if f.step1Err != nil {
		return auth.LoginResult{}, f.step1Err
	}
	return f.step1Result, nil
}

func (f *fakeTwoFactorAuth) VerifyLoginTwoFactor(_ context.Context, clientKey, challengeToken, code string) (auth.Identity, string, error) {
	f.verifyCalls++
	f.lastClientKey = clientKey
	f.lastChallenge = challengeToken
	f.lastCode = code
	if f.verifyErr != nil {
		return auth.Identity{}, "", f.verifyErr
	}
	return f.verifyUser, f.verifyToken, nil
}

func (f *fakeTwoFactorAuth) TwoFactorStatus(_ context.Context, _ int64) (auth.TwoFactorStatus, error) {
	f.statusCalls++
	return f.statusResult, f.statusErr
}

func (f *fakeTwoFactorAuth) SetupTwoFactor(_ context.Context, _ int64, currentPassword string) (auth.TwoFactorSetup, error) {
	f.setupCalls++
	f.lastSetupPass = currentPassword
	return f.setupResult, f.setupErr
}

func (f *fakeTwoFactorAuth) ConfirmTwoFactor(_ context.Context, _ int64, currentTokenHash, code string) (auth.TwoFactorConfirmResult, error) {
	f.confirmCalls++
	f.lastConfirmHash = currentTokenHash
	f.lastCode = code
	return f.confirmRes, f.confirmErr
}

func (f *fakeTwoFactorAuth) DisableTwoFactor(_ context.Context, _ int64, currentPassword, code string) error {
	f.disableCalls++
	f.lastDisablePass = currentPassword
	f.lastCode = code
	return f.disableErr
}

func (f *fakeTwoFactorAuth) RegenerateRecoveryCodes(_ context.Context, _ int64, currentPassword, code string) ([]string, error) {
	f.regenCalls++
	f.lastRegenPass = currentPassword
	f.lastCode = code
	return f.regenCodes, f.regenErr
}

func newTwoFactorHandler(svc AuthService, users UsersService) http.Handler {
	return NewHandler(Deps{
		Log:        slog.New(slog.NewTextHandler(io.Discard, nil)),
		Auth:       svc,
		Users:      users,
		SessionTTL: time.Hour,
	})
}

func TestTwoStepLoginHTTPFlow(t *testing.T) {
	now := time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)
	svc := &fakeTwoFactorAuth{
		fakeAuth: fakeAuth{
			loginUser: auth.Identity{ID: 7, Username: "alice", Role: auth.RoleOperator, TOTPEnabled: true},
		},
		step1Result: auth.LoginResult{
			MFARequired:    true,
			ChallengeToken: "chal-tok-abc",
			ExpiresAt:      now.Add(5 * time.Minute),
		},
		verifyUser:  auth.Identity{ID: 7, Username: "alice", Role: auth.RoleOperator, TOTPEnabled: true},
		verifyToken: "session-after-2fa",
	}
	h := newTwoFactorHandler(svc, nil)

	// Step 1 returns challenge without setting session cookie.
	rec := doAuthReq(h, http.MethodPost, "/api/v1/auth/login", `{"username":"alice","password":"secret"}`, "https://suar.example", false)
	if rec.Code != http.StatusOK {
		t.Fatalf("step 1 code = %d, body = %s", rec.Code, rec.Body.String())
	}
	if len(rec.Result().Cookies()) != 0 {
		t.Fatalf("step 1 must not set session cookie, got %v", rec.Result().Cookies())
	}
	var chal loginChallengeResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &chal); err != nil {
		t.Fatal(err)
	}
	if !chal.MFARequired || chal.ChallengeToken != "chal-tok-abc" || chal.ExpiresAt == "" {
		t.Fatalf("step 1 response = %+v", chal)
	}

	// Cross-origin POST on /api/v1/auth/login/2fa blocked with 403.
	csrfRec := doAuthReq(h, http.MethodPost, "/api/v1/auth/login/2fa", `{"challengeToken":"chal-tok-abc","code":"123456"}`, "https://evil.example", false)
	if csrfRec.Code != http.StatusForbidden {
		t.Fatalf("cross-origin login/2fa code = %d, want 403", csrfRec.Code)
	}
	if svc.verifyCalls != 0 {
		t.Fatal("cross-origin login/2fa reached service")
	}

	// Step 2 verifies code and sets session cookie.
	rec = doAuthReq(h, http.MethodPost, "/api/v1/auth/login/2fa", `{"challengeToken":"chal-tok-abc","code":"123456"}`, "https://suar.example", false)
	if rec.Code != http.StatusOK {
		t.Fatalf("step 2 code = %d, body = %s", rec.Code, rec.Body.String())
	}
	cookies := rec.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Name != auth.SessionCookieName || cookies[0].Value != "session-after-2fa" {
		t.Fatalf("step 2 cookies = %v", cookies)
	}
	var okResp loginSuccessResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &okResp); err != nil {
		t.Fatal(err)
	}
	if okResp.MFARequired || !okResp.User.TOTPEnabled || okResp.Username != "alice" {
		t.Fatalf("step 2 body = %+v", okResp)
	}

	// Non-2FA LoginStep1 sets cookie immediately and returns mfaRequired=false.
	svc.step1Result = auth.LoginResult{
		Identity:     auth.Identity{ID: 8, Username: "bob", Role: auth.RoleViewer, TOTPEnabled: false},
		SessionToken: "direct-sess",
		MFARequired:  false,
	}
	rec = doAuthReq(h, http.MethodPost, "/api/v1/auth/login", `{"username":"bob","password":"secret"}`, "https://suar.example", false)
	if rec.Code != http.StatusOK || len(rec.Result().Cookies()) != 1 {
		t.Fatalf("non-2fa login code=%d cookies=%v", rec.Code, rec.Result().Cookies())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &okResp); err != nil {
		t.Fatal(err)
	}
	if okResp.MFARequired || okResp.User.Username != "bob" || okResp.ID != 8 {
		t.Fatalf("non-2fa login body = %+v", okResp)
	}
}

func TestTwoFactorEndpointsValidationErrorsAndFailClosed(t *testing.T) {
	enrolledAt := time.Date(2026, 12, 11, 9, 30, 0, 0, time.UTC)
	svc := &fakeTwoFactorAuth{
		fakeAuth: fakeAuth{
			loginUser: auth.Identity{ID: 5, Username: "op", Role: auth.RoleOperator},
		},
		statusResult: auth.TwoFactorStatus{Enabled: true, EnrolledAt: &enrolledAt, RecoveryCodesRemaining: 6},
		setupResult:  auth.TwoFactorSetup{Secret: "ABCDEF", OtpauthURL: "otpauth://totp/Suar:op?secret=ABCDEF", QRSvg: "<svg></svg>"},
		confirmRes:   auth.TwoFactorConfirmResult{Enabled: true, EnrolledAt: enrolledAt, RecoveryCodes: []string{"AAAA-BBBB-CCCC-DDDD"}},
		regenCodes:   []string{"EEEE-FFFF-GGGG-HHHH"},
	}
	h := newTwoFactorHandler(svc, nil)

	// Unauthenticated protected endpoints return 401.
	for _, tc := range []struct{ method, path, body string }{
		{http.MethodGet, "/api/v1/auth/2fa/status", ""},
		{http.MethodPost, "/api/v1/auth/2fa/setup", `{"currentPassword":"pw"}`},
		{http.MethodPost, "/api/v1/auth/2fa/confirm", `{"code":"123456"}`},
		{http.MethodPost, "/api/v1/auth/2fa/disable", `{"currentPassword":"pw","code":"123456"}`},
		{http.MethodPost, "/api/v1/auth/2fa/recovery-codes/regenerate", `{"currentPassword":"pw","code":"123456"}`},
	} {
		rec := doAuthReq(h, tc.method, tc.path, tc.body, "", false)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("unauth %s %s = %d, want 401", tc.method, tc.path, rec.Code)
		}
		if tc.method == http.MethodPost {
			csrfRec := doAuthReq(h, tc.method, tc.path, tc.body, "https://evil.example", true)
			if csrfRec.Code != http.StatusForbidden {
				t.Fatalf("csrf %s %s = %d, want 403", tc.method, tc.path, csrfRec.Code)
			}
		}
	}

	// Happy paths with session cookie.
	rec := doAuthReq(h, http.MethodGet, "/api/v1/auth/2fa/status", "", "", true)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"recoveryCodesRemaining":6`) {
		t.Fatalf("status = %d %s", rec.Code, rec.Body.String())
	}
	rec = doAuthReq(h, http.MethodPost, "/api/v1/auth/2fa/setup", `{"currentPassword":"pw"}`, "https://suar.example", true)
	if rec.Code != http.StatusOK {
		t.Fatalf("setup = %d %s", rec.Code, rec.Body.String())
	}
	var setupResp auth.TwoFactorSetup
	if err := json.Unmarshal(rec.Body.Bytes(), &setupResp); err != nil {
		t.Fatal(err)
	}
	if setupResp.Secret != "ABCDEF" || setupResp.QRSvg != "<svg></svg>" {
		t.Fatalf("setup = %+v", setupResp)
	}
	rec = doAuthReq(h, http.MethodPost, "/api/v1/auth/2fa/confirm", `{"code":"123456"}`, "https://suar.example", true)
	if rec.Code != http.StatusOK || svc.lastConfirmHash != auth.HashToken("session-token-123") {
		t.Fatalf("confirm = %d hash=%q body=%s", rec.Code, svc.lastConfirmHash, rec.Body.String())
	}
	rec = doAuthReq(h, http.MethodPost, "/api/v1/auth/2fa/recovery-codes/regenerate", `{"currentPassword":"pw","code":"123456"}`, "https://suar.example", true)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "EEEE-FFFF-GGGG-HHHH") {
		t.Fatalf("regenerate = %d %s", rec.Code, rec.Body.String())
	}
	rec = doAuthReq(h, http.MethodPost, "/api/v1/auth/2fa/disable", `{"currentPassword":"pw","code":"123456"}`, "https://suar.example", true)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"ok":true`) || !strings.Contains(rec.Body.String(), `"enabled":false`) {
		t.Fatalf("disable = %d %s", rec.Code, rec.Body.String())
	}

	// Validation errors -> 400.
	for _, tc := range []struct{ path, body string }{
		{"/api/v1/auth/login/2fa", `{"challengeToken":"","code":"123456"}`},
		{"/api/v1/auth/2fa/setup", `{"currentPassword":""}`},
		{"/api/v1/auth/2fa/confirm", `{"code":""}`},
		{"/api/v1/auth/2fa/disable", `{"currentPassword":"","code":"123456"}`},
		{"/api/v1/auth/2fa/recovery-codes/regenerate", `{"currentPassword":"pw","code":""}`},
	} {
		rec := doAuthReq(h, http.MethodPost, tc.path, tc.body, "", true)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("bad body %s = %d, want 400", tc.path, rec.Code)
		}
	}

	// Error mappings on login/2fa + fail-closed 503.
	errCases := []struct {
		err      error
		wantCode int
		wantSlug string
	}{
		{auth.ErrChallengeExpired, http.StatusUnauthorized, "challenge_expired"},
		{auth.ErrInvalidTwoFactorCode, http.StatusUnauthorized, "invalid_2fa_code"},
		{auth.ErrRateLimited, http.StatusTooManyRequests, "rate_limited"},
		{auth.ErrVaultUnavailable, http.StatusServiceUnavailable, "key_unavailable"},
		{auth.ErrAuditUnavailable, http.StatusServiceUnavailable, "audit_unavailable"},
	}
	for _, tc := range errCases {
		svc.verifyErr = tc.err
		rec := doAuthReq(h, http.MethodPost, "/api/v1/auth/login/2fa", `{"challengeToken":"t","code":"123456"}`, "", false)
		if rec.Code != tc.wantCode {
			t.Fatalf("err %v code = %d, want %d", tc.err, rec.Code, tc.wantCode)
		}
		code, _ := errorBody(t, rec)
		if code != tc.wantSlug {
			t.Fatalf("err %v slug = %q, want %q", tc.err, code, tc.wantSlug)
		}
	}

	// Self-reset 400 and fail-closed 503 when TwoFactorService is absent.
	usersSvc := &fakeUsersService{reset2FAErr: auth.ErrSelfActionForbidden}
	hNo2FA := newTwoFactorHandler(newFakeAuth(t), usersSvc)
	rec = doAuthReq(hNo2FA, http.MethodPost, "/api/v1/users/1/reset-2fa", "", "", true)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("self reset-2fa code = %d, want 400", rec.Code)
	}
	rec = doAuthReq(hNo2FA, http.MethodGet, "/api/v1/auth/2fa/status", "", "", true)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("missing TwoFactorService status code = %d, want 503", rec.Code)
	}
	rec = doAuthReq(hNo2FA, http.MethodPost, "/api/v1/auth/login/2fa", `{"challengeToken":"t","code":"123456"}`, "", false)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("missing TwoFactorService login/2fa code = %d, want 503", rec.Code)
	}
}
