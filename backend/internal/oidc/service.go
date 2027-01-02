package oidc

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	coreoidc "github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"suar/internal/probes"
	"suar/internal/vault"
)

var clientSecretAAD = []byte("suar:oidc:client_secret:v1")

func pkceAAD(stateHash string) []byte {
	return []byte("suar:oidc:pkce:v1:" + stateHash)
}

// ServiceOptions configures the OIDC application service.
type ServiceOptions struct {
	DB                *sql.DB
	Vault             *vault.Vault
	Audit             auditWriter
	Dialer            *probes.SafeDialer
	HTTPClient        *http.Client
	AllowInsecureHTTP bool
	Now               func() time.Time
	Log               *slog.Logger
}

// Service manages OIDC configuration, PKCE authorization flows, and
// subject-bound user provisioning with zero global mutable state.
type Service struct {
	store             *store
	vault             *vault.Vault
	audit             auditWriter
	httpClient        *http.Client
	allowInsecureHTTP bool
	now               func() time.Time
	log               *slog.Logger
}

type boundedBodyTransport struct {
	base http.RoundTripper
}

func (t *boundedBodyTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := t.base.RoundTrip(req)
	if err != nil || resp == nil || resp.Body == nil {
		return resp, err
	}
	resp.Body = &limitedReadCloser{
		Reader: io.LimitReader(resp.Body, maxResponseBytes),
		Closer: resp.Body,
	}
	return resp, nil
}

type limitedReadCloser struct {
	io.Reader
	io.Closer
}

// NewSafeHTTPClient builds an http.Client backed by Suar's anti-SSRF SafeDialer,
// a strict 10s timeout, bounded redirect checks, and a 1 MiB response body cap.
func NewSafeHTTPClient(dialer *probes.SafeDialer) *http.Client {
	if dialer == nil {
		dialer = probes.NewSafeDialer(nil)
	}
	baseTransport := &http.Transport{
		DialContext:           dialer.DialContext,
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: 8 * time.Second,
		MaxIdleConns:          10,
		IdleConnTimeout:       30 * time.Second,
	}
	return &http.Client{
		Timeout:       defaultHTTPTimeout,
		Transport:     &boundedBodyTransport{base: baseTransport},
		CheckRedirect: probes.SafeCheckRedirect(true),
	}
}

// NewService constructs a new OIDC Service.
func NewService(opts ServiceOptions) *Service {
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	client := opts.HTTPClient
	if client == nil {
		client = NewSafeHTTPClient(opts.Dialer)
	}
	return &Service{
		store:             newStore(opts.DB),
		vault:             opts.Vault,
		audit:             opts.Audit,
		httpClient:        client,
		allowInsecureHTTP: opts.AllowInsecureHTTP,
		now:               nowFn,
		log:               opts.Log,
	}
}

// PublicStatus returns the public OIDC status used by the login page.
func (s *Service) PublicStatus(ctx context.Context) (PublicStatus, error) {
	cfg, err := s.store.GetConfig(ctx)
	if err != nil {
		return PublicStatus{}, err
	}
	return PublicStatus{
		Enabled:           cfg.Enabled,
		ProviderName:      cfg.ProviderName,
		DisableLocalLogin: cfg.Enabled && cfg.DisableLocalLogin,
	}, nil
}

// LocalLoginDisabled reports whether local password login is disabled for
// non-break-glass users.
func (s *Service) LocalLoginDisabled(ctx context.Context) (bool, error) {
	cfg, err := s.store.GetConfig(ctx)
	if err != nil {
		return false, err
	}
	return cfg.Enabled && cfg.DisableLocalLogin, nil
}

// GetSettings returns the API-safe OIDC configuration and ordered group mappings.
func (s *Service) GetSettings(ctx context.Context) (SettingsResponse, error) {
	cfg, err := s.store.GetConfig(ctx)
	if err != nil {
		return SettingsResponse{}, err
	}
	mappings, err := s.store.ListMappings(ctx)
	if err != nil {
		return SettingsResponse{}, err
	}
	return SettingsResponse{
		Config:   cfg.Config,
		Mappings: mappings,
	}, nil
}

// UpdateSettings validates, encrypts any new client_secret, and atomically
// persists OIDC configuration and group mappings with fail-closed audit logging.
func (s *Service) UpdateSettings(ctx context.Context, actorID int64, in UpdateConfigInput) (SettingsResponse, error) {
	clean, err := ValidateUpdateInput(in, s.allowInsecureHTTP)
	if err != nil {
		return SettingsResponse{}, err
	}

	existing, err := s.store.GetConfig(ctx)
	if err != nil {
		return SettingsResponse{}, err
	}

	secretEnc := existing.ClientSecretEnc
	switch {
	case clean.ClearClientSecret:
		secretEnc = ""
	case clean.ClientSecret != "":
		if s.vault == nil || !s.vault.Available() {
			return SettingsResponse{}, ErrVaultUnavailable
		}
		enc, err := s.vault.Encrypt([]byte(clean.ClientSecret), clientSecretAAD)
		if err != nil {
			return SettingsResponse{}, err
		}
		secretEnc = enc
	case clean.IssuerURL != existing.IssuerURL || clean.ClientID != existing.ClientID:
		// Never leak an existing client secret to a newly configured issuer or client_id.
		secretEnc = ""
	}

	return s.store.SaveConfigAndMappings(ctx, actorID, clean, secretEnc, s.now().UTC(), s.audit)
}

// TestDiscovery runs live OIDC discovery against issuerOverride (or the saved
// issuer_url when empty) through the SafeDialer HTTP client and records a
// fail-closed audit event.
func (s *Service) TestDiscovery(ctx context.Context, actorID int64, issuerOverride string) (DiscoveryTestResult, error) {
	issuer := strings.TrimSpace(issuerOverride)
	if issuer == "" {
		cfg, err := s.store.GetConfig(ctx)
		if err != nil {
			return DiscoveryTestResult{}, err
		}
		issuer = cfg.IssuerURL
	}
	validatedIssuer, err := validateEndpointURL(issuer, s.allowInsecureHTTP, "issuer_url")
	if err != nil || validatedIssuer == "" {
		return DiscoveryTestResult{}, fmt.Errorf("%w: issuer_url is required", ErrInvalidConfig)
	}

	discoverCtx, cancel := context.WithTimeout(ctx, defaultHTTPTimeout)
	defer cancel()
	discoverCtx = coreoidc.ClientContext(discoverCtx, s.httpClient)

	provider, discoverErr := coreoidc.NewProvider(discoverCtx, validatedIssuer)
	res := DiscoveryTestResult{Issuer: validatedIssuer}
	if discoverErr != nil {
		res.OK = false
		res.Error = sanitizeOIDCError(discoverErr)
	} else {
		var meta struct {
			Issuer                string `json:"issuer"`
			AuthorizationEndpoint string `json:"authorization_endpoint"`
			TokenEndpoint         string `json:"token_endpoint"`
			JWKSURI               string `json:"jwks_uri"`
		}
		_ = provider.Claims(&meta)
		res.OK = true
		if meta.Issuer != "" {
			res.Issuer = meta.Issuer
		}
		res.AuthorizationEndpoint = meta.AuthorizationEndpoint
		res.TokenEndpoint = meta.TokenEndpoint
		res.JWKSURI = meta.JWKSURI
	}

	if err := s.store.RecordConfigTestedAudit(ctx, actorID, validatedIssuer, res.OK, res.Error, s.now().UTC(), s.audit); err != nil {
		return DiscoveryTestResult{}, err
	}
	return res, nil
}

// BeginAuth starts a PKCE S256 OIDC authorization code flow, persisting the
// single-use state/nonce/verifier in PostgreSQL.
func (s *Service) BeginAuth(ctx context.Context, callbackURL, returnTo string) (AuthStartResult, error) {
	cfg, err := s.store.GetConfig(ctx)
	if err != nil {
		return AuthStartResult{}, err
	}
	if !cfg.Enabled || cfg.IssuerURL == "" || cfg.ClientID == "" {
		return AuthStartResult{}, ErrDisabled
	}

	redirectURI := cfg.RedirectURI
	if redirectURI == "" {
		redirectURI = strings.TrimSpace(callbackURL)
	}
	if redirectURI == "" {
		return AuthStartResult{}, fmt.Errorf("%w: callback redirect URI is unavailable", ErrInvalidConfig)
	}

	discoverCtx, cancel := context.WithTimeout(ctx, defaultHTTPTimeout)
	defer cancel()
	discoverCtx = coreoidc.ClientContext(discoverCtx, s.httpClient)

	provider, err := coreoidc.NewProvider(discoverCtx, cfg.IssuerURL)
	if err != nil {
		return AuthStartResult{}, fmt.Errorf("%w: %s", ErrDiscoveryFailed, sanitizeOIDCError(err))
	}

	state, err := randomBase64URL(32)
	if err != nil {
		return AuthStartResult{}, err
	}
	nonce, err := randomBase64URL(32)
	if err != nil {
		return AuthStartResult{}, err
	}
	verifier, err := randomBase64URL(48)
	if err != nil {
		return AuthStartResult{}, err
	}
	stateHash := HashState(state)
	challenge := pkceS256Challenge(verifier)

	verifierStored := verifier
	if s.vault != nil && s.vault.Available() {
		enc, err := s.vault.Encrypt([]byte(verifier), pkceAAD(stateHash))
		if err != nil {
			return AuthStartResult{}, err
		}
		verifierStored = enc
	}

	now := s.now().UTC()
	expiresAt := now.Add(authStateTTL)
	safeReturnTo := SanitizeReturnTo(returnTo)

	if err := s.store.InsertAuthState(ctx, stateHash, nonce, verifierStored, safeReturnTo, expiresAt, now); err != nil {
		return AuthStartResult{}, err
	}

	oauthCfg := oauth2.Config{
		ClientID:    cfg.ClientID,
		Endpoint:    provider.Endpoint(),
		RedirectURL: redirectURI,
		Scopes:      strings.Fields(cfg.Scopes),
	}
	authURL := oauthCfg.AuthCodeURL(
		state,
		oauth2.SetAuthURLParam("nonce", nonce),
		oauth2.SetAuthURLParam("code_challenge", challenge),
		oauth2.SetAuthURLParam("code_challenge_method", "S256"),
	)

	return AuthStartResult{
		AuthURL:   authURL,
		StateHash: stateHash,
		ExpiresAt: expiresAt,
	}, nil
}

// HandleCallback completes the OIDC authorization code flow: atomically consumes
// state, exchanges the code with PKCE code_verifier, verifies ID token signature,
// issuer, audience, expiry, and nonce, evaluates fail-closed group mappings, and
// provisions or synchronizes the subject-bound Suar user.
func (s *Service) HandleCallback(ctx context.Context, state, code, callbackURL string) (CallbackResult, error) {
	if strings.TrimSpace(state) == "" || strings.TrimSpace(code) == "" {
		return CallbackResult{}, ErrInvalidState
	}

	cfg, err := s.store.GetConfig(ctx)
	if err != nil {
		return CallbackResult{}, err
	}
	if !cfg.Enabled || cfg.IssuerURL == "" || cfg.ClientID == "" {
		return CallbackResult{}, ErrDisabled
	}

	now := s.now().UTC()
	stateHash := HashState(state)
	rec, err := s.store.ConsumeAuthState(ctx, stateHash, now)
	if err != nil {
		return CallbackResult{}, err
	}

	verifier := rec.PKCEVerifierEnc
	if strings.HasPrefix(verifier, "v1.") {
		if s.vault == nil || !s.vault.Available() {
			return CallbackResult{}, ErrVaultUnavailable
		}
		plain, err := s.vault.Decrypt(verifier, pkceAAD(stateHash))
		if err != nil {
			return CallbackResult{}, ErrInvalidState
		}
		verifier = string(plain)
	}

	var clientSecret string
	if cfg.ClientSecretEnc != "" {
		if s.vault == nil || !s.vault.Available() {
			return CallbackResult{}, ErrVaultUnavailable
		}
		plain, err := s.vault.Decrypt(cfg.ClientSecretEnc, clientSecretAAD)
		if err != nil {
			return CallbackResult{}, ErrTokenVerify
		}
		clientSecret = string(plain)
	}

	redirectURI := cfg.RedirectURI
	if redirectURI == "" {
		redirectURI = strings.TrimSpace(callbackURL)
	}

	reqCtx, cancel := context.WithTimeout(ctx, defaultHTTPTimeout)
	defer cancel()
	reqCtx = coreoidc.ClientContext(reqCtx, s.httpClient)

	provider, err := coreoidc.NewProvider(reqCtx, cfg.IssuerURL)
	if err != nil {
		return CallbackResult{}, fmt.Errorf("%w: %s", ErrDiscoveryFailed, sanitizeOIDCError(err))
	}

	oauthCfg := oauth2.Config{
		ClientID:     cfg.ClientID,
		ClientSecret: clientSecret,
		Endpoint:     provider.Endpoint(),
		RedirectURL:  redirectURI,
		Scopes:       strings.Fields(cfg.Scopes),
	}

	token, err := oauthCfg.Exchange(reqCtx, code, oauth2.SetAuthURLParam("code_verifier", verifier))
	if err != nil {
		return CallbackResult{}, fmt.Errorf("%w: code exchange failed", ErrTokenVerify)
	}

	rawIDToken, ok := token.Extra("id_token").(string)
	if !ok || strings.TrimSpace(rawIDToken) == "" {
		return CallbackResult{}, fmt.Errorf("%w: missing id_token", ErrTokenVerify)
	}

	verifierCfg := &coreoidc.Config{
		ClientID: cfg.ClientID,
		Now:      s.now,
	}
	idToken, err := provider.Verifier(verifierCfg).Verify(reqCtx, rawIDToken)
	if err != nil {
		return CallbackResult{}, fmt.Errorf("%w: id_token verification failed", ErrTokenVerify)
	}

	if subtle.ConstantTimeCompare([]byte(idToken.Nonce), []byte(rec.Nonce)) != 1 {
		return CallbackResult{}, ErrInvalidNonce
	}

	rawClaims := map[string]any{}
	if err := idToken.Claims(&rawClaims); err != nil {
		return CallbackResult{}, fmt.Errorf("%w: invalid claims", ErrTokenVerify)
	}

	subject := strings.TrimSpace(idToken.Subject)
	if subject == "" {
		return CallbackResult{}, fmt.Errorf("%w: missing subject", ErrTokenVerify)
	}
	email := stringClaim(rawClaims, "email")
	usernameClaim := stringClaim(rawClaims, cfg.UsernameClaim)
	groups, hasGroups := stringSliceClaim(rawClaims, cfg.GroupsClaim)

	// Fallback to UserInfo endpoint if groups claim is omitted from the ID token.
	if !hasGroups {
		if ui, uiErr := provider.UserInfo(reqCtx, oauth2.StaticTokenSource(token)); uiErr == nil && ui != nil {
			uiSub := strings.TrimSpace(ui.Subject)
			if subtle.ConstantTimeCompare([]byte(uiSub), []byte(subject)) != 1 {
				return CallbackResult{}, fmt.Errorf("%w: userinfo subject mismatch", ErrTokenVerify)
			}
			uiClaims := map[string]any{}
			if err := ui.Claims(&uiClaims); err == nil {
				if g, ok := stringSliceClaim(uiClaims, cfg.GroupsClaim); ok {
					groups = g
				}
				if email == "" {
					email = stringClaim(uiClaims, "email")
				}
				if usernameClaim == "" {
					usernameClaim = stringClaim(uiClaims, cfg.UsernameClaim)
				}
			}
		}
	}

	mappings, err := s.store.ListMappings(ctx)
	if err != nil {
		return CallbackResult{}, err
	}

	access, mapErr := EvaluateMappings(groups, mappings)
	if mapErr != nil {
		if auditErr := s.store.RecordLoginDeniedAudit(ctx, idToken.Issuer, subject, email, "no_matching_group_mapping", now, s.audit); auditErr != nil && s.log != nil {
			s.log.WarnContext(ctx, "failed to record oidc denied audit event", "error", auditErr)
		}
		return CallbackResult{}, ErrAccessDenied
	}

	userID, username, err := s.store.UpsertOIDCUserTx(ctx, idToken.Issuer, subject, email, usernameClaim, access, now, s.audit)
	if err != nil {
		if errors.Is(err, ErrUserDisabled) {
			_ = s.store.RecordLoginDeniedAudit(ctx, idToken.Issuer, subject, email, "user_disabled", now, s.audit)
		}
		return CallbackResult{}, err
	}

	return CallbackResult{
		UserID:        userID,
		Username:      username,
		Role:          access.Role,
		RedirectAfter: SanitizeReturnTo(rec.RedirectAfter),
	}, nil
}

// HashState computes the SHA-256 hex digest of a raw OIDC state token.
func HashState(state string) string {
	sum := sha256.Sum256([]byte(state))
	return hex.EncodeToString(sum[:])
}

func pkceS256Challenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func randomBase64URL(n int) (string, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

func stringClaim(claims map[string]any, key string) string {
	if key == "" {
		return ""
	}
	v, ok := claims[key]
	if !ok || v == nil {
		return ""
	}
	s, ok := v.(string)
	if !ok {
		return ""
	}
	return strings.TrimSpace(s)
}

func stringSliceClaim(claims map[string]any, key string) ([]string, bool) {
	if key == "" {
		return nil, false
	}
	raw, ok := claims[key]
	if !ok || raw == nil {
		return nil, false
	}
	switch v := raw.(type) {
	case []string:
		out := make([]string, 0, len(v))
		for _, item := range v {
			if s := strings.TrimSpace(item); s != "" {
				out = append(out, s)
			}
		}
		return out, true
	case []any:
		out := make([]string, 0, len(v))
		for _, item := range v {
			if s, ok := item.(string); ok {
				if trimmed := strings.TrimSpace(s); trimmed != "" {
					out = append(out, trimmed)
				}
			}
		}
		return out, true
	case string:
		if s := strings.TrimSpace(v); s != "" {
			return []string{s}, true
		}
		return []string{}, true
	default:
		return nil, false
	}
}

func sanitizeOIDCError(err error) string {
	if err == nil {
		return ""
	}
	switch {
	case errors.Is(err, probes.ErrIPBlocked):
		return "issuer host is blocked by network safety policy"
	case errors.Is(err, probes.ErrTooManyRedirects):
		return "issuer exceeded redirect limit"
	case errors.Is(err, context.DeadlineExceeded):
		return "issuer request timed out"
	default:
		return "unable to reach or parse OIDC provider discovery document"
	}
}
