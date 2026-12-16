package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"

	"suar/internal/audit"
	"suar/internal/auth"
	"suar/internal/logs"
	"suar/internal/server"
)

type logsResolverFake struct {
	mu       sync.Mutex
	sessions map[string]logs.Identity
}

func (f *logsResolverFake) BySessionHash(_ context.Context, hash string) (logs.Identity, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	id, ok := f.sessions[hash]
	if !ok {
		return logs.Identity{}, auth.ErrUnauthenticated
	}
	return id, nil
}

type logsAuditFake struct {
	mu     sync.Mutex
	events []audit.Event
	err    error
}

func (f *logsAuditFake) Insert(_ context.Context, e audit.Event) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return f.err
	}
	f.events = append(f.events, e)
	return nil
}

func (f *logsAuditFake) all() []audit.Event {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]audit.Event, len(f.events))
	copy(out, f.events)
	return out
}

type logsRunnerFake struct {
	mu      sync.Mutex
	lastCmd string
	res     logs.CommandResult
	err     error
}

func (f *logsRunnerFake) RunLogCommand(_ context.Context, _ server.TestRequest, cmd string) (logs.CommandResult, error) {
	f.mu.Lock()
	f.lastCmd = cmd
	f.mu.Unlock()
	return f.res, f.err
}

type httpFakeStream struct {
	ro, re *io.PipeReader
	wo, we *io.PipeWriter
	done   chan struct{}
	once   sync.Once
}

func newHTTPFakeStream() *httpFakeStream {
	ro, wo := io.Pipe()
	re, we := io.Pipe()
	return &httpFakeStream{ro: ro, wo: wo, re: re, we: we, done: make(chan struct{})}
}

func (s *httpFakeStream) Stdout() io.Reader { return s.ro }
func (s *httpFakeStream) Stderr() io.Reader { return s.re }
func (s *httpFakeStream) Wait() (int, bool, error) {
	<-s.done
	return 0, false, nil
}
func (s *httpFakeStream) Close() error {
	s.once.Do(func() {
		_ = s.wo.Close()
		_ = s.we.Close()
		_ = s.ro.Close()
		_ = s.re.Close()
		close(s.done)
	})
	return nil
}

type logsDialerFake struct {
	mu      sync.Mutex
	streams []*httpFakeStream
	err     error
	lastReq logs.SnapshotRequest
}

func (d *logsDialerFake) OpenLogStream(_ context.Context, _ int64, req logs.SnapshotRequest) (logs.Stream, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.lastReq = req
	if d.err != nil {
		return nil, d.err
	}
	st := newHTTPFakeStream()
	d.streams = append(d.streams, st)
	return st, nil
}

func (d *logsDialerFake) latest() *httpFakeStream {
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.streams) == 0 {
		return nil
	}
	return d.streams[len(d.streams)-1]
}

type logsRevalidatorStub struct{}

func (logsRevalidatorStub) Revalidate(context.Context, string, int64, string) (logs.RevocationReason, error) {
	return logs.RevocationNone, nil
}

type logsServiceResolver struct {
	svc *server.Service
	err error
}

func (r *logsServiceResolver) ResolveDialRequest(ctx context.Context, serverID int64) (server.TestRequest, string, error) {
	if r.err != nil {
		return server.TestRequest{}, "", r.err
	}
	return r.svc.TerminalDialRequest(ctx, serverID)
}

type logsFixture struct {
	servers      *serversFixture
	handler      http.Handler
	ts           *httptest.Server
	resolver     *logsResolverFake
	dialResolver *logsServiceResolver
	audit        *logsAuditFake
	runner       *logsRunnerFake
	dialer       *logsDialerFake
	registry     *logs.Registry
	limits       logs.Limits
	trusted      string
	dev          bool
	unconfigured bool
}

func newLogsFixture(t *testing.T, role auth.Role) *logsFixture {
	t.Helper()
	f := newServersFixture(t, role)
	f.scanner.res = terminalScanCandidate

	limits := logs.DefaultLimits()
	limits.IdleTimeout = time.Hour
	limits.MaxDuration = time.Hour
	limits.BatchFlushInterval = 10 * time.Millisecond

	fix := &logsFixture{
		servers:      f,
		resolver:     &logsResolverFake{sessions: map[string]logs.Identity{}},
		dialResolver: &logsServiceResolver{svc: f.svc},
		audit:        &logsAuditFake{},
		runner:       &logsRunnerFake{},
		dialer:       &logsDialerFake{},
		limits:       limits,
	}
	fix.resolver.sessions[auth.HashToken("valid-token")] = logs.Identity{UserID: 1, Role: string(role)}
	fix.registry = logs.NewRegistry(logs.RegistryOptions{
		Limits:           limits,
		IdentityResolver: fix.resolver,
		Audit:            fix.audit,
		Revalidator:      logsRevalidatorStub{},
		Log:              slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	fix.rebuild()
	return fix
}

func (fix *logsFixture) rebuild() {
	f := fix.servers
	svc := logs.NewService(logs.ServiceOptions{
		Resolver: fix.dialResolver,
		Runner:   fix.runner,
		Audit:    fix.audit,
		Limits:   fix.limits,
	})
	fix.handler = NewHandler(Deps{
		Log:          slog.New(slog.NewTextHandler(&f.log, nil)),
		Auth:         f.auth,
		SessionTTL:   3600,
		CookieSecure: false,
		Servers:      f.svc,
		Logs: &LogsDeps{
			Service:       svc,
			Registry:      fix.registry,
			Dialer:        fix.dialer,
			TrustedOrigin: fix.trusted,
			Development:   fix.dev,
		},
	})
}

func (fix *logsFixture) start(t *testing.T) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if fix.trusted == "" && !fix.dev && !fix.unconfigured {
		fix.trusted = "http://" + l.Addr().String()
		fix.rebuild()
	}
	fix.ts = &httptest.Server{Listener: l, Config: &http.Server{Handler: fix.handler}}
	fix.ts.Start()
	t.Cleanup(fix.ts.Close)
}

func (fix *logsFixture) createServer(t *testing.T, name string, withCred, trust bool) int64 {
	t.Helper()
	ctx := context.Background()
	in := server.CreateInput{
		Name: name, Hostname: name + ".internal", Username: "root",
		AuthMethod: server.AuthMethodPassword,
	}
	if withCred {
		in.Credential = server.CredentialInput{Password: "s3cret"}
	}
	s, err := fix.servers.svc.Create(ctx, in)
	if err != nil {
		t.Fatalf("create server: %v", err)
	}
	if trust {
		if _, err := fix.servers.svc.TrustHostKey(ctx, s.ID, terminalScanCandidate.Fingerprint); err != nil {
			t.Fatalf("trust host key: %v", err)
		}
	}
	return s.ID
}

func (fix *logsFixture) dialStream(t *testing.T, serverID int64, query, origin, hostOverride string) (*websocket.Conn, *http.Response, error) {
	t.Helper()
	urlHost := hostOverride
	if urlHost == "" {
		urlHost = hostOf(fix.ts.URL)
	}
	endpoint := fmt.Sprintf("ws://%s/api/v1/servers/%d/logs/stream?%s", urlHost, serverID, query)
	h := http.Header{}
	if origin != "" {
		h.Set("Origin", origin)
	}
	h.Set("Cookie", auth.SessionCookieName+"=valid-token")
	opts := &websocket.DialOptions{HTTPHeader: h}
	if hostOverride != "" {
		listener := hostOf(fix.ts.URL)
		opts.HTTPClient = &http.Client{
			Transport: &http.Transport{
				DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
					var d net.Dialer
					return d.DialContext(ctx, network, listener)
				},
			},
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return websocket.Dial(ctx, endpoint, opts)
}

func TestLogsRBACAndValidation(t *testing.T) {
	// 401 unauthenticated.
	fix := newLogsFixture(t, auth.RoleAdmin)
	sid := fix.createServer(t, "s1", true, true)

	rec := doWithCookie(fix.handler, http.MethodGet, fmt.Sprintf("/api/v1/servers/%d/logs/targets?source=journald", sid), "")
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauth targets = %d, want 401", rec.Code)
	}
	rec = doWithCookie(fix.handler, http.MethodGet, fmt.Sprintf("/api/v1/servers/%d/logs?source=journald", sid), "")
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauth snapshot = %d, want 401", rec.Code)
	}
	rec = doWithCookie(fix.handler, http.MethodGet, fmt.Sprintf("/api/v1/servers/%d/logs/archives?target=/var/log/syslog", sid), "")
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauth archives = %d, want 401", rec.Code)
	}

	// 403 viewer denied.
	vFix := newLogsFixture(t, auth.RoleViewer)
	vSid := vFix.createServer(t, "s1", true, true)
	rec = doWithCookie(vFix.handler, http.MethodGet, fmt.Sprintf("/api/v1/servers/%d/logs/targets?source=journald", vSid), "valid-token")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("viewer targets = %d, want 403", rec.Code)
	}
	rec = doWithCookie(vFix.handler, http.MethodGet, fmt.Sprintf("/api/v1/servers/%d/logs?source=journald", vSid), "valid-token")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("viewer snapshot = %d, want 403", rec.Code)
	}
	rec = doWithCookie(vFix.handler, http.MethodGet, fmt.Sprintf("/api/v1/servers/%d/logs/archives?target=/var/log/syslog", vSid), "valid-token")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("viewer archives = %d, want 403", rec.Code)
	}

	// 200 operator allowed.
	oFix := newLogsFixture(t, auth.RoleOperator)
	oSid := oFix.createServer(t, "s1", true, true)
	oFix.runner.res = logs.CommandResult{Stdout: []byte("sshd.service loaded active running OpenSSH\n")}
	rec = doWithCookie(oFix.handler, http.MethodGet, fmt.Sprintf("/api/v1/servers/%d/logs/targets?source=journald", oSid), "valid-token")
	if rec.Code != http.StatusOK {
		t.Fatalf("operator targets = %d: %s", rec.Code, rec.Body.String())
	}

	// 400 invalid_id & invalid_params.
	rec = doWithCookie(fix.handler, http.MethodGet, "/api/v1/servers/abc/logs/targets?source=journald", "valid-token")
	if code, _ := errorBody(t, rec); rec.Code != http.StatusBadRequest || code != "invalid_id" {
		t.Fatalf("invalid id = %d/%q", rec.Code, code)
	}
	badURLs := []string{
		fmt.Sprintf("/api/v1/servers/%d/logs/targets?source=bad", sid),
		fmt.Sprintf("/api/v1/servers/%d/logs?source=docker", sid), // missing container target
		fmt.Sprintf("/api/v1/servers/%d/logs?source=docker&target=app&priority=err", sid),
		fmt.Sprintf("/api/v1/servers/%d/logs?source=journald&lines=1001", sid),
		fmt.Sprintf("/api/v1/servers/%d/logs?source=journald&target=../evil", sid),
		fmt.Sprintf("/api/v1/servers/%d/logs?source=journald&since=5m", sid),
		fmt.Sprintf("/api/v1/servers/%d/logs?source=journald&since=2026-12-11&until=2026-12-10", sid),
		fmt.Sprintf("/api/v1/servers/%d/logs?source=file&target=/etc/passwd", sid),
		fmt.Sprintf("/api/v1/servers/%d/logs?source=file&target=/var/log/syslog&archive=syslog.1.xz", sid),
		fmt.Sprintf("/api/v1/servers/%d/logs?source=file&target=/var/log/syslog&since=1h", sid),
		fmt.Sprintf("/api/v1/servers/%d/logs/archives", sid),
		fmt.Sprintf("/api/v1/servers/%d/logs/archives?target=/etc/passwd", sid),
	}
	for _, u := range badURLs {
		rec = doWithCookie(fix.handler, http.MethodGet, u, "valid-token")
		if code, _ := errorBody(t, rec); rec.Code != http.StatusBadRequest || code != "invalid_params" {
			t.Fatalf("%s => %d/%q, want 400/invalid_params", u, rec.Code, code)
		}
	}
}

func TestLogsTargetsSnapshotContractsAndErrors(t *testing.T) {
	fix := newLogsFixture(t, auth.RoleAdmin)
	sid := fix.createServer(t, "s1", true, true)

	// 200 targets success.
	fix.runner.res = logs.CommandResult{
		Stdout: []byte("sshd.service loaded active running OpenSSH Daemon\n"),
	}
	rec := doWithCookie(fix.handler, http.MethodGet, fmt.Sprintf("/api/v1/servers/%d/logs/targets?source=journald", sid), "valid-token")
	if rec.Code != http.StatusOK {
		t.Fatalf("targets = %d: %s", rec.Code, rec.Body.String())
	}
	var tgtRes logs.TargetsResult
	if err := json.Unmarshal(rec.Body.Bytes(), &tgtRes); err != nil {
		t.Fatal(err)
	}
	if !tgtRes.Available || len(tgtRes.Targets) != 1 || tgtRes.Targets[0].ID != "sshd.service" {
		t.Fatalf("tgtRes = %+v", tgtRes)
	}

	// 200 targets unavailable (exit 127).
	fix.runner.res = logs.CommandResult{ExitCode: 127, StderrTail: "sh: docker: not found"}
	rec = doWithCookie(fix.handler, http.MethodGet, fmt.Sprintf("/api/v1/servers/%d/logs/targets?source=docker", sid), "valid-token")
	if rec.Code != http.StatusOK {
		t.Fatalf("unavailable targets = %d", rec.Code)
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &tgtRes); err != nil {
		t.Fatal(err)
	}
	if tgtRes.Available || tgtRes.UnavailableReason != logs.ReasonNotInstalled || tgtRes.Targets == nil {
		t.Fatalf("unavailable tgtRes = %+v", tgtRes)
	}

	// 200 snapshot with 7d->168h docker mapping + audit record.
	fix.runner.res = logs.CommandResult{
		Stdout: []byte("2026-12-10T02:15:01Z SECRET_SNAPSHOT_LINE\n"),
	}
	rec = doWithCookie(fix.handler, http.MethodGet, fmt.Sprintf("/api/v1/servers/%d/logs?source=docker&target=api&since=7d&lines=50", sid), "valid-token")
	if rec.Code != http.StatusOK {
		t.Fatalf("snapshot = %d: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(fix.runner.lastCmd, "--since=168h") {
		t.Fatalf("docker 7d cmd = %q", fix.runner.lastCmd)
	}
	var snap logs.SnapshotResult
	if err := json.Unmarshal(rec.Body.Bytes(), &snap); err != nil {
		t.Fatal(err)
	}
	if !snap.Available || len(snap.Lines) != 1 || snap.FetchedAt == "" {
		t.Fatalf("snap = %+v", snap)
	}
	events := fix.audit.all()
	if len(events) != 1 || events[0].Action != audit.ActionLogsSnapshotRead {
		t.Fatalf("audit events = %+v", events)
	}
	rawAudit, _ := json.Marshal(events)
	if strings.Contains(string(rawAudit), "SECRET_SNAPSHOT_LINE") {
		t.Fatalf("audit leaked snapshot text: %s", rawAudit)
	}

	// 404 target_not_found for missing container.
	fix.runner.res = logs.CommandResult{ExitCode: 1, StderrTail: "Error: No such container: missing"}
	rec = doWithCookie(fix.handler, http.MethodGet, fmt.Sprintf("/api/v1/servers/%d/logs?source=docker&target=missing", sid), "valid-token")
	if code, _ := errorBody(t, rec); rec.Code != http.StatusNotFound || code != "target_not_found" {
		t.Fatalf("target_not_found = %d/%q", rec.Code, code)
	}

	// 502 ssh_error / 504 ssh_timeout.
	fix.runner.err = &server.SSHFailure{Category: server.ErrSSHTransport, Reason: server.ReasonSSHError}
	rec = doWithCookie(fix.handler, http.MethodGet, fmt.Sprintf("/api/v1/servers/%d/logs/targets?source=journald", sid), "valid-token")
	if code, _ := errorBody(t, rec); rec.Code != http.StatusBadGateway || code != "ssh_error" {
		t.Fatalf("ssh_error = %d/%q", rec.Code, code)
	}
	fix.runner.err = &server.SSHFailure{Category: server.ErrSSHTransport, Reason: server.ReasonSSHTimeout}
	rec = doWithCookie(fix.handler, http.MethodGet, fmt.Sprintf("/api/v1/servers/%d/logs/targets?source=journald", sid), "valid-token")
	if code, _ := errorBody(t, rec); rec.Code != http.StatusGatewayTimeout || code != "ssh_timeout" {
		t.Fatalf("ssh_timeout = %d/%q", rec.Code, code)
	}
	fix.runner.err = nil

	// 404 not_found, 409 host_key_untrusted, 409 credential_missing, 503 vault_unavailable.
	rec = doWithCookie(fix.handler, http.MethodGet, "/api/v1/servers/99999/logs/targets?source=journald", "valid-token")
	if code, _ := errorBody(t, rec); rec.Code != http.StatusNotFound || code != "not_found" {
		t.Fatalf("missing server = %d/%q", rec.Code, code)
	}

	untrustedID := fix.createServer(t, "untrusted", true, false)
	rec = doWithCookie(fix.handler, http.MethodGet, fmt.Sprintf("/api/v1/servers/%d/logs/targets?source=journald", untrustedID), "valid-token")
	if code, _ := errorBody(t, rec); rec.Code != http.StatusConflict || code != "host_key_untrusted" {
		t.Fatalf("untrusted = %d/%q", rec.Code, code)
	}

	noCredID := fix.createServer(t, "nocred", false, true)
	rec = doWithCookie(fix.handler, http.MethodGet, fmt.Sprintf("/api/v1/servers/%d/logs/targets?source=journald", noCredID), "valid-token")
	if code, _ := errorBody(t, rec); rec.Code != http.StatusConflict || code != "credential_missing" {
		t.Fatalf("nocred = %d/%q", rec.Code, code)
	}

	fix.dialResolver.err = server.ErrVaultUnavailable
	rec = doWithCookie(fix.handler, http.MethodGet, fmt.Sprintf("/api/v1/servers/%d/logs/targets?source=journald", sid), "valid-token")
	if code, _ := errorBody(t, rec); rec.Code != http.StatusServiceUnavailable || code != "vault_unavailable" {
		t.Fatalf("vault unavailable = %d/%q", rec.Code, code)
	}
	fix.dialResolver.err = nil

	// File targets, archives, and file snapshot.
	fix.runner.res = logs.CommandResult{Stdout: []byte("/var/log/syslog\t1024\t1700000100\n")}
	rec = doWithCookie(fix.handler, http.MethodGet, fmt.Sprintf("/api/v1/servers/%d/logs/targets?source=file", sid), "valid-token")
	if rec.Code != http.StatusOK {
		t.Fatalf("file targets = %d: %s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &tgtRes); err != nil {
		t.Fatal(err)
	}
	if !tgtRes.Available || len(tgtRes.Targets) != 1 || tgtRes.Targets[0].ID != "/var/log/syslog" {
		t.Fatalf("file tgtRes = %+v", tgtRes)
	}

	fix.runner.res = logs.CommandResult{Stdout: []byte("syslog\t1024\t1700000200\t0\t1\nsyslog.1.gz\t512\t1700000100\t1\t0\n")}
	rec = doWithCookie(fix.handler, http.MethodGet, fmt.Sprintf("/api/v1/servers/%d/logs/archives?target=/var/log/syslog", sid), "valid-token")
	if rec.Code != http.StatusOK {
		t.Fatalf("file archives = %d: %s", rec.Code, rec.Body.String())
	}
	var archRes logs.ArchivesResult
	if err := json.Unmarshal(rec.Body.Bytes(), &archRes); err != nil {
		t.Fatal(err)
	}
	if !archRes.Available || len(archRes.Archives) != 2 || archRes.Archives[1].Name != "syslog.1.gz" || !archRes.Archives[1].IsGzip {
		t.Fatalf("archRes = %+v", archRes)
	}

	fix.runner.res = logs.CommandResult{Stdout: []byte("Dec 10 02:15:01 host nginx: timeout\n")}
	rec = doWithCookie(fix.handler, http.MethodGet, fmt.Sprintf("/api/v1/servers/%d/logs?source=file&target=/var/log/syslog&archive=syslog.1.gz&filter=timeout&lines=25", sid), "valid-token")
	if rec.Code != http.StatusOK {
		t.Fatalf("file snapshot = %d: %s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &snap); err != nil {
		t.Fatal(err)
	}
	if !snap.Available || snap.Archive != "syslog.1.gz" || len(snap.Lines) != 1 {
		t.Fatalf("file snap = %+v", snap)
	}

	// File exit 45 -> 404 target_not_found; exit 44 -> 200 available:false permission_denied.
	fix.runner.res = logs.CommandResult{ExitCode: 45}
	rec = doWithCookie(fix.handler, http.MethodGet, fmt.Sprintf("/api/v1/servers/%d/logs?source=file&target=/var/log/syslog&archive=syslog.99.gz", sid), "valid-token")
	if code, _ := errorBody(t, rec); rec.Code != http.StatusNotFound || code != "target_not_found" {
		t.Fatalf("file exit 45 = %d/%q", rec.Code, code)
	}
	fix.runner.res = logs.CommandResult{ExitCode: 44}
	rec = doWithCookie(fix.handler, http.MethodGet, fmt.Sprintf("/api/v1/servers/%d/logs?source=file&target=/var/log/syslog", sid), "valid-token")
	if rec.Code != http.StatusOK {
		t.Fatalf("file exit 44 = %d: %s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &snap); err != nil {
		t.Fatal(err)
	}
	if snap.Available || snap.UnavailableReason != logs.ReasonPermissionDenied {
		t.Fatalf("file exit 44 snap = %+v", snap)
	}

	// Journald absolute range + 30d docker preset.
	fix.runner.res = logs.CommandResult{Stdout: []byte("2026-12-10T02:15:01+0000 h sshd[1]: ok\n")}
	rec = doWithCookie(fix.handler, http.MethodGet, fmt.Sprintf("/api/v1/servers/%d/logs?source=journald&since=2026-12-10T00:00:00Z&until=2026-12-10T12:00:00Z", sid), "valid-token")
	if rec.Code != http.StatusOK || !strings.Contains(fix.runner.lastCmd, "--until='2026-12-10 12:00:00 UTC'") {
		t.Fatalf("journald abs range = %d cmd=%q body=%s", rec.Code, fix.runner.lastCmd, rec.Body.String())
	}
	rec = doWithCookie(fix.handler, http.MethodGet, fmt.Sprintf("/api/v1/servers/%d/logs?source=docker&target=api&since=30d", sid), "valid-token")
	if rec.Code != http.StatusOK || !strings.Contains(fix.runner.lastCmd, "--since=720h") {
		t.Fatalf("docker 30d = %d cmd=%q", rec.Code, fix.runner.lastCmd)
	}
}

func TestLogsStreamOriginReverseProxyLimitsAndLogoutKill(t *testing.T) {
	// Origin mismatch 403 vs reverse-proxy match 101.
	t.Run("origin mismatch 403 and reverse proxy 101", func(t *testing.T) {
		fix := newLogsFixture(t, auth.RoleAdmin)
		fix.trusted = "https://suar.example.com"
		fix.rebuild()
		fix.start(t)
		sid := fix.createServer(t, "s1", true, true)

		// Mismatch -> 403.
		conn, resp, err := fix.dialStream(t, sid, "source=journald", "https://evil.example.com", "suar:8080")
		if err == nil {
			_ = conn.Close(websocket.StatusNormalClosure, "")
			t.Fatal("expected 403 for origin mismatch")
		}
		if resp == nil || resp.StatusCode != http.StatusForbidden {
			t.Fatalf("status = %v, want 403", resp)
		}

		// Reverse-proxy match -> 101 + ready + lines + stop + end.
		conn, resp, err = fix.dialStream(t, sid, "source=journald&lines=50", "https://suar.example.com", "suar:8080")
		if err != nil {
			t.Fatalf("reverse proxy dial: %v", err)
		}
		if resp == nil || resp.StatusCode != http.StatusSwitchingProtocols {
			t.Fatalf("status = %v, want 101", resp)
		}

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, data, err := conn.Read(ctx)
		if err != nil || !strings.Contains(string(data), `"type":"ready"`) {
			t.Fatalf("first frame = %q, err=%v", data, err)
		}
		st := fix.dialer.latest()
		_, _ = io.WriteString(st.wo, "2026-12-10T02:15:01+0000 host SECRET_WS_LINE\n")
		_, data, err = conn.Read(ctx)
		if err != nil || !strings.Contains(string(data), "SECRET_WS_LINE") {
			t.Fatalf("lines frame = %q, err=%v", data, err)
		}
		_ = conn.Write(ctx, websocket.MessageText, []byte(`{"type":"stop"}`))
		_, data, err = conn.Read(ctx)
		if err != nil || !strings.Contains(string(data), `"type":"end"`) {
			t.Fatalf("end frame = %q, err=%v", data, err)
		}
		_ = conn.Close(websocket.StatusNormalClosure, "")
	})

	// Viewer RBAC on stream -> 403.
	t.Run("viewer denied 403 on stream", func(t *testing.T) {
		fix := newLogsFixture(t, auth.RoleViewer)
		fix.start(t)
		sid := fix.createServer(t, "s1", true, true)
		conn, resp, err := fix.dialStream(t, sid, "source=journald", fix.trusted, "")
		if err == nil {
			_ = conn.Close(websocket.StatusNormalClosure, "")
			t.Fatal("viewer allowed on log stream")
		}
		if resp == nil || resp.StatusCode != http.StatusForbidden {
			t.Fatalf("status = %v, want 403", resp)
		}
	})

	// Stream limits 429 + logout kills active stream cleanly.
	t.Run("stream limit 429 and logout kills active stream", func(t *testing.T) {
		fix := newLogsFixture(t, auth.RoleOperator)
		fix.limits.MaxStreamsPerUser = 1
		fix.registry = logs.NewRegistry(logs.RegistryOptions{
			Limits:           fix.limits,
			IdentityResolver: fix.resolver,
			Audit:            fix.audit,
			Revalidator:      logsRevalidatorStub{},
			Log:              slog.New(slog.NewTextHandler(io.Discard, nil)),
		})
		fix.rebuild()
		fix.start(t)
		sid := fix.createServer(t, "s1", true, true)

		conn1, _, err := fix.dialStream(t, sid, "source=journald", fix.trusted, "")
		if err != nil {
			t.Fatalf("first stream dial: %v", err)
		}
		defer func() { _ = conn1.Close(websocket.StatusNormalClosure, "") }()

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, data, err := conn1.Read(ctx)
		if err != nil || !strings.Contains(string(data), `"type":"ready"`) {
			t.Fatalf("ready = %q, err=%v", data, err)
		}

		// 2nd stream for same user -> 429 stream_limit.
		conn2, resp2, err := fix.dialStream(t, sid, "source=journald", fix.trusted, "")
		if err == nil {
			_ = conn2.Close(websocket.StatusNormalClosure, "")
			t.Fatal("expected 429 stream_limit")
		}
		if resp2 == nil || resp2.StatusCode != http.StatusTooManyRequests {
			t.Fatalf("status = %v, want 429", resp2)
		}
		body2, _ := io.ReadAll(resp2.Body)
		if !strings.Contains(string(body2), "stream_limit") {
			t.Fatalf("body = %s", body2)
		}

		// Logout kills conn1 and writes close audit.
		rec := doWithCookie(fix.handler, http.MethodPost, "/api/v1/auth/logout", "valid-token")
		if rec.Code != http.StatusOK {
			t.Fatalf("logout = %d: %s", rec.Code, rec.Body.String())
		}

		// Expect end frame with logout reason and closed registry.
		_, data, err = conn1.Read(ctx)
		if err == nil && !strings.Contains(string(data), `"reason":"logout"`) {
			t.Fatalf("unexpected frame on logout: %q", data)
		}
		if fix.registry.Count() != 0 {
			t.Fatalf("registry count after logout = %d", fix.registry.Count())
		}
		events := fix.audit.all()
		if len(events) != 2 || events[0].Action != audit.ActionLogsStreamOpen ||
			events[1].Action != audit.ActionLogsStreamClose ||
			events[1].Metadata["close_reason"] != logs.ReasonLogout {
			t.Fatalf("audit events = %+v", events)
		}
		var u url.Values
		_ = u
	})

	// Stream rejects source=file and until -> 400 invalid_params.
	t.Run("stream rejects file source and until 400", func(t *testing.T) {
		fix := newLogsFixture(t, auth.RoleAdmin)
		fix.start(t)
		sid := fix.createServer(t, "s1", true, true)

		for _, q := range []string{
			"source=file&target=/var/log/syslog",
			"source=journald&until=2026-12-10T12:00:00Z",
		} {
			conn, resp, err := fix.dialStream(t, sid, q, fix.trusted, "")
			if err == nil {
				_ = conn.Close(websocket.StatusNormalClosure, "")
				t.Fatalf("expected 400 for stream query %q", q)
			}
			if resp == nil || resp.StatusCode != http.StatusBadRequest {
				t.Fatalf("query %q status = %v, want 400", q, resp)
			}
		}
	})

	// Audit open failure -> 503 fail-closed.
	t.Run("audit open fail closed 503", func(t *testing.T) {
		fix := newLogsFixture(t, auth.RoleAdmin)
		fix.audit.err = errors.New("disk full")
		fix.start(t)
		sid := fix.createServer(t, "s1", true, true)

		conn, resp, err := fix.dialStream(t, sid, "source=journald", fix.trusted, "")
		if err == nil {
			_ = conn.Close(websocket.StatusNormalClosure, "")
			t.Fatal("expected 503 when audit open fails")
		}
		if resp == nil || resp.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("status = %v, want 503", resp)
		}
		if fix.registry.Count() != 0 {
			t.Fatalf("reservation leaked: %d", fix.registry.Count())
		}
	})
}
