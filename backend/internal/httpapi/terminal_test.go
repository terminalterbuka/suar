package httpapi

import (
	"context"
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
	"suar/internal/server"
	"suar/internal/terminal"
)

// --- fakes ---------------------------------------------------------------

// terminalResolver is an injectable terminal.IdentityResolver.
type terminalResolver struct {
	mu       sync.Mutex
	sessions map[string]terminal.Identity
}

func (f *terminalResolver) add(hash string, id terminal.Identity) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sessions[hash] = id
}

func (f *terminalResolver) BySessionHash(_ context.Context, hash string) (terminal.Identity, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	id, ok := f.sessions[hash]
	if !ok {
		return terminal.Identity{}, auth.ErrUnauthenticated
	}
	return id, nil
}

// terminalAudit is an injectable terminal.AuditStore.
type terminalAudit struct {
	mu     sync.Mutex
	events []audit.Event
	err    error
}

func (f *terminalAudit) Insert(_ context.Context, e audit.Event) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return f.err
	}
	f.events = append(f.events, e)
	return nil
}

func (f *terminalAudit) opens() []audit.Event {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.byAction(audit.ActionSessionOpen)
}

func (f *terminalAudit) closes() []audit.Event {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.byAction(audit.ActionSessionClose)
}

func (f *terminalAudit) byAction(action string) []audit.Event {
	var out []audit.Event
	for _, e := range f.events {
		if e.Action == action {
			out = append(out, e)
		}
	}
	return out
}

// terminalPTY is a fake terminal.PTY driven by the test.
type terminalPTY struct {
	out    chan []byte
	closed chan struct{}
	once   sync.Once

	mu     sync.Mutex
	writes []string
	status int
}

func newTerminalPTY() *terminalPTY {
	return &terminalPTY{out: make(chan []byte), closed: make(chan struct{})}
}

func (p *terminalPTY) Resize(cols, rows int) error {
	_ = cols
	_ = rows
	return nil
}

func (p *terminalPTY) Write(data []byte) (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.writes = append(p.writes, string(data))
	return len(data), nil
}

func (p *terminalPTY) Read(buf []byte) (int, error) {
	select {
	case <-p.closed:
		return 0, errors.New("pty closed")
	case b, ok := <-p.out:
		if !ok {
			return 0, io.EOF
		}
		return copy(buf, b), nil
	}
}

func (p *terminalPTY) Wait() (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.status, nil
}

func (p *terminalPTY) Close() {
	p.once.Do(func() { close(p.closed) })
}

func (p *terminalPTY) emit(data string) { p.out <- []byte(data) }

func (p *terminalPTY) endWith(status int) {
	p.mu.Lock()
	p.status = status
	p.mu.Unlock()
	close(p.out)
}

func (p *terminalPTY) writeCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.writes)
}

// fakeTerminalClient implements terminal.SSHClient over one fake PTY.
type fakeTerminalClient struct {
	pty     *terminalPTY
	openErr error

	mu     sync.Mutex
	closed bool
}

func (c *fakeTerminalClient) OpenPTY(_ context.Context, cols, rows int) (terminal.PTY, error) {
	_ = cols
	_ = rows
	if c.openErr != nil {
		return nil, c.openErr
	}
	return c.pty, nil
}

func (c *fakeTerminalClient) Keepalive(_ context.Context) error { return nil }

func (c *fakeTerminalClient) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closed = true
	if c.pty != nil {
		c.pty.Close()
	}
	return nil
}

// terminalDialer is an injectable terminal.Dialer. Every session gets
// its own PTY; the test keeps references through dialer.ptys.
type terminalDialer struct {
	mu       sync.Mutex
	dialErr  map[int64]error
	openErr  error // OpenPTY error after a successful dial
	ptys     []*terminalPTY
	dialCall int
}

func (d *terminalDialer) DialSession(_ context.Context, serverID int64) (terminal.SSHClient, error) {
	d.mu.Lock()
	d.dialCall++
	err := d.dialErr[serverID]
	var pty *terminalPTY
	if err == nil {
		pty = newTerminalPTY()
		d.ptys = append(d.ptys, pty)
	}
	d.mu.Unlock()
	if err != nil {
		return nil, err
	}
	return &fakeTerminalClient{pty: pty, openErr: d.openErr}, nil
}

func (d *terminalDialer) latestPTY() *terminalPTY {
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.ptys) == 0 {
		return nil
	}
	return d.ptys[len(d.ptys)-1]
}

// fakeRevalidator is a terminal.Revalidator stub that never revokes.
type fakeRevalidator struct{}

func (f *fakeRevalidator) Revalidate(context.Context, string, int64, string) (terminal.RevocationReason, error) {
	return terminal.RevocationNone, nil
}

// failureReasonStub implements server.FailureReason for dial errors.
type failureReasonStub struct{ reason string }

func (f *failureReasonStub) Error() string { return "terminal dial failure: " + f.reason }

func (f *failureReasonStub) FailureReason() (string, string, string) {
	return f.reason, "SHA256:STORED", "SHA256:CANDIDATE"
}

// --- fixture -------------------------------------------------------------

// terminalScanCandidate is the scan result used by the terminal
// fixture: a real (test-only) ed25519 host key, because
// TerminalPrereqs parses the stored key text to derive the SHA256
// fingerprint.
var terminalScanCandidate = server.ScanResult{
	Reason:      server.ScanReasonFound,
	Key:         "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAID4KWX64GwMzIlDe97MHM9Udy6H30nzW1cP9zrBGSv/4 test",
	KeyType:     "ssh-ed25519",
	Fingerprint: "SHA256:REALTESTKEY",
}

// newTerminalFixture is the full production handler stack with terminal
// fakes, backed by the servers fixture's real server service over
// PostgreSQL.
type terminalFixture struct {
	servers  *serversFixture
	handler  http.Handler
	ts       *httptest.Server
	resolver *terminalResolver
	audit    *terminalAudit
	dialer   *terminalDialer
	registry *terminal.Registry
	limits   terminal.Limits
	trusted  string
	dev      bool
	// unconfigured keeps production fail-closed in start(): without
	// it, start() would derive a trusted origin from the listener.
	unconfigured bool
}

func newTerminalFixture(t *testing.T, role auth.Role) *terminalFixture {
	t.Helper()
	f := newServersFixture(t, role)
	// Terminal prereqs parse the stored host key, so the fake scanner
	// must serve a real (test-only) key.
	f.scanner.res = terminalScanCandidate
	fix := &terminalFixture{
		servers:  f,
		resolver: &terminalResolver{sessions: map[string]terminal.Identity{}},
		audit:    &terminalAudit{},
		dialer:   &terminalDialer{},
		limits:   terminal.DefaultLimits(),
	}
	fix.limits.IdleTimeout = time.Hour
	fix.limits.SessionLifetime = time.Hour
	fix.registry = terminal.NewRegistry(terminal.Options{
		Limits:           fix.limits,
		IdentityResolver: fix.resolver,
		Audit:            fix.audit,
		Revalidator:      &fakeRevalidator{},
		Log:              slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	// The auth fixture accepts "valid-token"; the terminal resolver
	// resolves its hash. fakeAuth.Logout never invalidates, so tests
	// control invalidation explicitly through the registry.
	fix.resolver.add(auth.HashToken("valid-token"),
		terminal.Identity{UserID: 1, Role: string(role)})
	fix.rebuild()
	return fix
}

// rebuild re-creates the handler with the terminal deps and the current
// origin settings, reusing the servers fixture's collaborators.
func (fix *terminalFixture) rebuild() {
	f := fix.servers
	fix.handler = NewHandler(Deps{
		Log:          slog.New(slog.NewTextHandler(&f.log, nil)),
		Auth:         f.auth,
		SessionTTL:   3600,
		CookieSecure: false,
		Servers:      f.svc,
		Terminal: &TerminalDeps{
			Registry:      fix.registry,
			Dialer:        fix.dialer,
			TrustedOrigin: fix.trusted,
			Development:   fix.dev,
		},
	})
}

// start serves the handler over real TCP so the WebSocket client can
// dial. Without an explicit trusted origin, the test server's own
// origin is trusted so plain dials pass the exact-match gate (and
// coder/websocket's internal origin check, which requires the Origin
// host to equal the request Host).
func (fix *terminalFixture) start(t *testing.T) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	if fix.trusted == "" && !fix.dev && !fix.unconfigured {
		fix.trusted = "http://" + l.Addr().String()
		fix.rebuild()
	}
	fix.ts = &httptest.Server{Listener: l, Config: &http.Server{Handler: fix.handler}}
	fix.ts.Start()
	t.Cleanup(fix.ts.Close)
}

// createTerminalServer registers a server through the real service and
// optionally trusts its (fake) scanned host key and configures a
// credential.
func (fix *terminalFixture) createTerminalServer(t *testing.T, name string, withCred, trust bool) int64 {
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
		t.Fatalf("create server %s: %v", name, err)
	}
	if trust {
		if _, err := fix.servers.svc.TrustHostKey(ctx, s.ID, terminalScanCandidate.Fingerprint); err != nil {
			t.Fatalf("trust host key for %s: %v", name, err)
		}
	}
	return s.ID
}

// dial opens a WebSocket to the terminal endpoint with the session
// cookie and, when set, an Origin header. hostOverride routes the
// handshake with a request Host equal to that host while actually
// connecting to the test listener (needed when the trusted origin's
// host differs from the listener address).
func (fix *terminalFixture) dial(t *testing.T, serverID int64, origin, hostOverride string) (*websocket.Conn, *http.Response, error) {
	t.Helper()
	urlHost := hostOverride
	if urlHost == "" {
		urlHost = hostOf(fix.ts.URL)
	}
	endpoint := fmt.Sprintf("ws://%s/api/v1/servers/%d/terminal", urlHost, serverID)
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

func hostOf(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return rawURL
	}
	return u.Host
}

// --- tests ---------------------------------------------------------------

// TestTerminalOriginMatrix covers the handshake origin policy: exact
// match against the configured trusted origin, rejection of missing and
// null origins, and the fail-closed development fallback.
func TestTerminalOriginMatrix(t *testing.T) {
	cases := []struct {
		name          string
		trusted       string
		dev           bool
		origin        string
		dialFromHost  bool // dial with URL host = origin host
		wantOK        bool
		wantErrorCode string
	}{
		{"exact match", "https://suar.example.com", false, "https://suar.example.com", true, true, ""},
		{"missing origin", "https://suar.example.com", false, "", false, false, ""},
		{"null origin", "https://suar.example.com", false, "null", false, false, ""},
		{"cross origin", "https://suar.example.com", false, "https://evil.example.com", false, false, ""},
		{"origin case must match exactly", "https://suar.example.com", false, "https://SUAR.example.com", false, false, ""},
		{"production unconfigured", "", false, "https://suar.example.com", false, false, "origin_unconfigured"},
		{"production unconfigured no origin", "", false, "", false, false, "origin_unconfigured"},
		{"development host match", "", true, "@listener", false, true, ""},
		{"development cross host", "", true, "http://evil.example.com", false, false, ""},
		{"development null origin", "", true, "null", false, false, ""},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fix := newTerminalFixture(t, auth.RoleAdmin)
			fix.trusted = tc.trusted
			fix.dev = tc.dev
			fix.unconfigured = tc.trusted == "" && !tc.dev
			fix.rebuild()
			fix.start(t)
			fix.createTerminalServer(t, "web-01", true, true)

			origin := tc.origin
			if origin == "@listener" {
				origin = "http://" + hostOf(fix.ts.URL)
			}
			var hostOverride string
			if tc.dialFromHost && origin != "" {
				u, err := url.Parse(origin)
				if err != nil {
					t.Fatal(err)
				}
				hostOverride = u.Host
			}
			conn, resp, err := fix.dial(t, 1, origin, hostOverride)
			if tc.wantOK {
				if err != nil {
					t.Fatalf("dial: %v", err)
				}
				_ = conn.Close(websocket.StatusCode(1000), "")
				return
			}
			if err == nil {
				_ = conn.Close(websocket.StatusCode(1000), "")
				t.Fatal("dial succeeded, want rejection")
			}
			if resp == nil {
				t.Fatalf("dial error without response: %v", err)
			}
			body, _ := io.ReadAll(resp.Body)
			if tc.wantErrorCode != "" && !strings.Contains(string(body), tc.wantErrorCode) {
				t.Fatalf("error body = %s, want code %q", body, tc.wantErrorCode)
			}
			if resp.StatusCode != http.StatusForbidden {
				t.Fatalf("status = %d, want 403", resp.StatusCode)
			}
		})
	}
}

// TestTerminalReverseProxyOrigin covers production deployments behind a
// reverse proxy where the upstream Host header (e.g. suar:8080) differs from
// the browser Origin (e.g. https://suar.example.com).
func TestTerminalReverseProxyOrigin(t *testing.T) {
	t.Run("production unconfigured fails closed", func(t *testing.T) {
		fix := newTerminalFixture(t, auth.RoleAdmin)
		fix.unconfigured = true
		fix.rebuild()
		fix.start(t)
		fix.createTerminalServer(t, "web-01", true, true)

		conn, resp, err := fix.dial(t, 1, "https://suar.example.com", "suar:8080")
		if err == nil {
			_ = conn.Close(websocket.StatusCode(1000), "")
			t.Fatal("dial succeeded without SUAR_TRUSTED_ORIGIN")
		}
		if resp == nil || resp.StatusCode != http.StatusForbidden {
			t.Fatalf("resp = %v, want 403", resp)
		}
		body, _ := io.ReadAll(resp.Body)
		if !strings.Contains(string(body), "origin_unconfigured") {
			t.Fatalf("error body = %s, want origin_unconfigured", body)
		}
	})

	t.Run("reverse proxy trusted origin upgrades and relays PTY IO", func(t *testing.T) {
		fix := newTerminalFixture(t, auth.RoleAdmin)
		fix.trusted = "https://suar.example.com"
		fix.rebuild()
		fix.start(t)
		fix.createTerminalServer(t, "web-01", true, true)

		conn, resp, err := fix.dial(t, 1, "https://suar.example.com", "suar:8080")
		if err != nil {
			t.Fatalf("dial behind reverse proxy: %v", err)
		}
		defer func() { _ = conn.Close(websocket.StatusCode(1000), "") }()
		if resp == nil || resp.StatusCode != http.StatusSwitchingProtocols {
			t.Fatalf("status = %v, want 101", resp)
		}

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := conn.Write(ctx, websocket.MessageText, []byte(`{"type":"input","data":"uname\n"}`)); err != nil {
			t.Fatalf("write input: %v", err)
		}
		pty := waitForPTY(t, fix.dialer, 5*time.Second)
		waitForTerminal(t, 5*time.Second, "pty input", func() bool {
			return pty.writeCount() == 1
		})
		pty.emit("Linux\n")
		msgType, rdr, err := conn.Reader(ctx)
		if err != nil {
			t.Fatalf("read output: %v", err)
		}
		data, err := io.ReadAll(rdr)
		if err != nil {
			t.Fatalf("read output body: %v", err)
		}
		if msgType != websocket.MessageBinary || string(data) != "Linux\n" {
			t.Fatalf("output = (%d, %q), want binary %q", msgType, data, "Linux\n")
		}
		pty.endWith(0)
		expectTerminalClose(t, conn, terminal.CloseNormalExit, terminal.ReasonNormalExit)
	})

	t.Run("reverse proxy ipv6 trusted origin literal matches", func(t *testing.T) {
		fix := newTerminalFixture(t, auth.RoleAdmin)
		fix.trusted = "http://[::1]:8080"
		fix.rebuild()
		fix.start(t)
		fix.createTerminalServer(t, "web-01", true, true)

		conn, resp, err := fix.dial(t, 1, "http://[::1]:8080", "suar:8080")
		if err != nil {
			t.Fatalf("dial ipv6 origin behind reverse proxy: %v", err)
		}
		defer func() { _ = conn.Close(websocket.StatusCode(1000), "") }()
		if resp == nil || resp.StatusCode != http.StatusSwitchingProtocols {
			t.Fatalf("status = %v, want 101", resp)
		}
	})

	t.Run("reverse proxy mismatched origins rejected", func(t *testing.T) {
		for _, origin := range []string{"http://suar:8080", "https://evil.example.com"} {
			t.Run(origin, func(t *testing.T) {
				fix := newTerminalFixture(t, auth.RoleAdmin)
				fix.trusted = "https://suar.example.com"
				fix.rebuild()
				fix.start(t)
				fix.createTerminalServer(t, "web-01", true, true)

				conn, resp, err := fix.dial(t, 1, origin, "suar:8080")
				if err == nil {
					_ = conn.Close(websocket.StatusCode(1000), "")
					t.Fatalf("dial with mismatched origin %q succeeded", origin)
				}
				if resp == nil || resp.StatusCode != http.StatusForbidden {
					t.Fatalf("origin %q status = %v, want 403", origin, resp)
				}
			})
		}
	})
}

// TestTerminalRBAC: 401 without a session cookie, 403 for a role
// without servers.connect, upgrade for authorized roles.
func TestTerminalRBAC(t *testing.T) {
	for _, tc := range []struct {
		role      auth.Role
		withCreds bool
		want      int
	}{
		{auth.RoleAdmin, true, http.StatusSwitchingProtocols},
		{auth.RoleOperator, true, http.StatusSwitchingProtocols},
		{auth.RoleViewer, false, http.StatusForbidden},
	} {
		t.Run(string(tc.role), func(t *testing.T) {
			fix := newTerminalFixture(t, tc.role)
			fix.start(t)
			if tc.withCreds {
				fix.createTerminalServer(t, "web-01", true, true)
			}
			conn, resp, err := fix.dial(t, 1, fix.trusted, "")
			if tc.want == http.StatusSwitchingProtocols {
				if err != nil {
					t.Fatalf("dial: %v", err)
				}
				_ = conn.Close(websocket.StatusCode(1000), "")
				return
			}
			if err == nil {
				_ = conn.Close(websocket.StatusCode(1000), "")
				t.Fatal("dial succeeded for unauthorized role")
			}
			if resp.StatusCode != tc.want {
				t.Fatalf("status = %d, want %d", resp.StatusCode, tc.want)
			}
		})
	}
}

// TestTerminalUnauthenticated: a missing session cookie answers 401
// before any server lookup.
func TestTerminalUnauthenticated(t *testing.T) {
	fix := newTerminalFixture(t, auth.RoleAdmin)
	fix.start(t)
	endpoint := fmt.Sprintf("ws://%s/api/v1/servers/1/terminal", hostOf(fix.ts.URL))
	h := http.Header{}
	h.Set("Origin", fix.trusted)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, resp, err := websocket.Dial(ctx, endpoint, &websocket.DialOptions{HTTPHeader: h})
	if err == nil {
		t.Fatal("dial without cookie succeeded")
	}
	if resp == nil || resp.StatusCode != http.StatusUnauthorized {
		status := -1
		if resp != nil {
			status = resp.StatusCode
		}
		t.Fatalf("status = %d, want 401", status)
	}
}

// TestTerminalPrereqs: 404 unknown server, 409 untrusted host key, 409
// missing credential — all before the upgrade.
func TestTerminalPrereqs(t *testing.T) {
	fix := newTerminalFixture(t, auth.RoleAdmin)
	fix.start(t)

	dialStatus := func(serverID int64) (int, string) {
		_, resp, err := fix.dial(t, serverID, fix.trusted, "")
		if err == nil {
			_ = resp.Body.Close()
			t.Fatalf("dial to server %d succeeded", serverID)
		}
		if resp == nil {
			t.Fatalf("dial to server %d failed without response: %v", serverID, err)
		}
		body, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(body)
	}

	if status, _ := dialStatus(404); status != http.StatusNotFound {
		t.Fatalf("unknown server: %d, want 404", status)
	}

	// An untrusted server (created but never scanned/approved).
	untrusted := fix.createTerminalServer(t, "untrusted", true, false)
	if status, body := dialStatus(untrusted); status != http.StatusConflict {
		t.Fatalf("untrusted server: %d (%s), want 409", status, body)
	}

	// A trusted server without a credential.
	noCred := fix.createTerminalServer(t, "trusted-nocred", false, true)
	if status, _ := dialStatus(noCred); status != http.StatusConflict {
		t.Fatalf("no credential: %d, want 409", status)
	}
}

// TestTerminalSessionLimit: the per-user bound answers 429 before any
// upgrade.
func TestTerminalSessionLimit(t *testing.T) {
	fix := newTerminalFixture(t, auth.RoleAdmin)
	fix.start(t)
	fix.createTerminalServer(t, "web-01", true, true)

	var conns []*websocket.Conn
	defer func() {
		for _, c := range conns {
			_ = c.Close(websocket.StatusCode(1000), "")
		}
	}()
	for i := 0; i < fix.limits.MaxSessionsPerUser; i++ {
		conn, _, err := fix.dial(t, 1, fix.trusted, "")
		if err != nil {
			t.Fatalf("dial %d: %v", i, err)
		}
		conns = append(conns, conn)
	}
	_, resp, err := fix.dial(t, 1, fix.trusted, "")
	if err == nil {
		t.Fatal("5th session accepted")
	}
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("status = %d, want 429", resp.StatusCode)
	}
	body, _ := io.ReadAll(resp.Body)
	if !strings.Contains(string(body), "session_limit") {
		t.Fatalf("error body = %s", body)
	}
}

// TestTerminalHappyPath exercises the full pipeline: upgrade, input
// forwarded to the PTY, output streamed back as binary frames, exit and
// closed control frames, close 4000/exit and the audit pair.
func TestTerminalHappyPath(t *testing.T) {
	fix := newTerminalFixture(t, auth.RoleAdmin)
	fix.start(t)
	fix.createTerminalServer(t, "web-01", true, true)

	conn, _, err := fix.dial(t, 1, fix.trusted, "")
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer func() { _ = conn.Close(websocket.StatusCode(1000), "") }()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Input reaches the PTY.
	if err := conn.Write(ctx, websocket.MessageText,
		[]byte(`{"type":"input","data":"ls\n"}`)); err != nil {
		t.Fatalf("write input: %v", err)
	}
	pty := waitForPTY(t, fix.dialer, 5*time.Second)
	waitForTerminal(t, 5*time.Second, "pty input", func() bool {
		return pty.writeCount() == 1
	})

	// Resize does not error and does not count as input.
	if err := conn.Write(ctx, websocket.MessageText,
		[]byte(`{"type":"resize","cols":100,"rows":30}`)); err != nil {
		t.Fatalf("write resize: %v", err)
	}
	waitForTerminal(t, 5*time.Second, "input count unchanged", func() bool {
		return pty.writeCount() == 1
	})

	// Output arrives as a binary frame.
	pty.emit("hello\n")
	msgType, rdr, err := conn.Reader(ctx)
	if err != nil {
		t.Fatalf("read output: %v", err)
	}
	data, err := io.ReadAll(rdr)
	if err != nil {
		t.Fatalf("read output body: %v", err)
	}
	if msgType != websocket.MessageBinary {
		t.Fatalf("output frame type = %d, want binary", msgType)
	}
	if string(data) != "hello\n" {
		t.Fatalf("output = %q", data)
	}

	// Normal exit: exit frame, closed frame, then close 4000/exit.
	pty.endWith(0)
	expectTerminalClose(t, conn, terminal.CloseNormalExit, terminal.ReasonNormalExit)

	// Audit pair recorded.
	waitForTerminal(t, 5*time.Second, "audit pair", func() bool {
		return len(fix.audit.opens()) == 1 && len(fix.audit.closes()) == 1
	})
	closeEv := fix.audit.closes()[0]
	if reason, _ := closeEv.Metadata["close_reason"].(string); reason != terminal.ReasonNormalExit {
		t.Fatalf("audit close_reason = %q", reason)
	}
}

// TestTerminalDialFailureCloseCodes: post-upgrade dial failures close
// the WebSocket with the 4002–4008 vocabulary.
func TestTerminalDialFailureCloseCodes(t *testing.T) {
	cases := []struct {
		name       string
		err        error
		wantCode   int
		wantReason string
	}{
		{"host key changed", &failureReasonStub{reason: "host_key_changed"},
			terminal.CloseHostKeyChanged, "host_key_changed"},
		{"host key untrusted", &failureReasonStub{reason: "host_key_untrusted"},
			terminal.CloseHostKeyUntrusted, "host_key_untrusted"},
		{"credential missing", &failureReasonStub{reason: "credential_missing"},
			terminal.CloseKeyUnavailable, "key_unavailable"},
		{"generic ssh failure", errors.New("boom"),
			terminal.CloseSSHError, "connect_failed"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fix := newTerminalFixture(t, auth.RoleAdmin)
			fix.dialer.mu.Lock()
			fix.dialer.dialErr = map[int64]error{1: tc.err}
			fix.dialer.mu.Unlock()
			fix.start(t)
			fix.createTerminalServer(t, "web-01", true, true)

			conn, _, err := fix.dial(t, 1, fix.trusted, "")
			if err != nil {
				t.Fatalf("dial: %v", err)
			}
			defer func() { _ = conn.Close(websocket.StatusCode(1000), "") }()
			expectTerminalClose(t, conn, tc.wantCode, tc.wantReason)

			// A failed session releases its reservation and never
			// writes an audit close (the open succeeded but the session
			// was activated — the close is written with the failure).
			waitForTerminal(t, 5*time.Second, "registry drained", func() bool {
				return fix.registry.Count() == 0
			})
			waitForTerminal(t, 5*time.Second, "audit close", func() bool {
				return len(fix.audit.closes()) == 1
			})
		})
	}
}

// TestTerminalAuditFailClosed: a failed audit open answers 503 and the
// reservation is released; no close event is written for the failed
// open.
func TestTerminalAuditFailClosed(t *testing.T) {
	fix := newTerminalFixture(t, auth.RoleAdmin)
	fix.audit.mu.Lock()
	fix.audit.err = errors.New("db down")
	fix.audit.mu.Unlock()
	fix.start(t)
	fix.createTerminalServer(t, "web-01", true, true)

	_, resp, err := fix.dial(t, 1, fix.trusted, "")
	if err == nil {
		t.Fatal("dial succeeded despite audit failure")
	}
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", resp.StatusCode)
	}
	waitForTerminal(t, 5*time.Second, "reservation released", func() bool {
		return fix.registry.Count() == 0
	})
	if closes := fix.audit.closes(); len(closes) != 0 {
		t.Fatalf("closes = %d, want 0 after failed open", len(closes))
	}
}

// TestTerminalLogoutReapsSession: POST /auth/logout closes the open
// terminal with 4005/logout and its response arrives only after the
// session is fully reaped.
func TestTerminalLogoutReapsSession(t *testing.T) {
	fix := newTerminalFixture(t, auth.RoleAdmin)
	fix.start(t)
	fix.createTerminalServer(t, "web-01", true, true)

	conn, _, err := fix.dial(t, 1, fix.trusted, "")
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer func() { _ = conn.Close(websocket.StatusCode(1000), "") }()

	logoutReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/logout", nil)
	logoutReq.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: "valid-token"})
	// checkOrigin compares the Origin host with the request Host.
	logoutReq.Header.Set("Origin", "http://example.com")
	rec := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		fix.handler.ServeHTTP(rec, logoutReq)
		close(done)
	}()

	// The WS must be closed by the reaper with the logout code.
	expectTerminalClose(t, conn, terminal.CloseRevoked, terminal.ReasonLogout)

	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("logout did not return after the session was reaped")
	}
	if rec.Code != http.StatusOK {
		t.Fatalf("logout status = %d", rec.Code)
	}
	// After the logout response the audit bookkeeping is final.
	waitForTerminal(t, 5*time.Second, "audit close", func() bool {
		return len(fix.audit.closes()) == 1
	})
	if reason, _ := fix.audit.closes()[0].Metadata["close_reason"].(string); reason != terminal.ReasonLogout {
		t.Fatalf("audit close_reason = %q", reason)
	}
	if fix.servers.auth.lastLogout == "" {
		t.Fatal("auth session was not invalidated")
	}
}

// expectTerminalClose reads frames until the WebSocket closes and
// asserts the close code and reason.
func expectTerminalClose(t *testing.T, conn *websocket.Conn, wantCode int, wantReason string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for {
		_, rdr, err := conn.Reader(ctx)
		if err == nil {
			// coder/websocket requires draining the message body
			// before the next Reader call; leftover bytes would be
			// parsed as a new frame header.
			_, _ = io.Copy(io.Discard, rdr)
			continue
		}
		var ce websocket.CloseError
		if !errors.As(err, &ce) {
			t.Fatalf("read: %v (want close error)", err)
		}
		if int(ce.Code) != wantCode {
			t.Fatalf("close code = %d, want %d", ce.Code, wantCode)
		}
		if wantReason != "" && ce.Reason != wantReason {
			t.Fatalf("close reason = %q, want %q", ce.Reason, wantReason)
		}
		return
	}
}

// waitForPTY waits for the asynchronous session setup to allocate a PTY.
// The WebSocket handshake returns before the upgraded handler reaches
// DialSession, so a direct latestPTY() read may legitimately observe nil.
// The wait is bounded by both an explicit timeout and t.Context().
func waitForPTY(t *testing.T, d *terminalDialer, timeout time.Duration) *terminalPTY {
	t.Helper()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()
	for {
		if pty := d.latestPTY(); pty != nil {
			return pty
		}
		select {
		case <-t.Context().Done():
			t.Fatalf("waiting for PTY: test context cancelled: %v", t.Context().Err())
		case <-ticker.C:
		case <-timer.C:
			t.Fatal("timed out waiting for PTY allocation")
		}
	}
}

func waitForTerminal(t *testing.T, d time.Duration, what string, cond func() bool) {
	t.Helper()
	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()
	timer := time.NewTimer(d)
	defer timer.Stop()
	for {
		if cond() {
			return
		}
		select {
		case <-ticker.C:
		case <-timer.C:
			t.Fatalf("timed out waiting for %s", what)
		}
	}
}

func TestParseTerminalInitialSize(t *testing.T) {
	cases := []struct {
		name     string
		query    string
		wantCols int
		wantRows int
	}{
		{"default empty", "", 80, 24},
		{"valid custom", "cols=132&rows=42", 132, 42},
		{"min bounds", "cols=2&rows=2", 2, 2},
		{"max bounds", "cols=500&rows=300", 500, 300},
		{"below min falls back", "cols=1&rows=0", 80, 24},
		{"above max falls back", "cols=501&rows=301", 80, 24},
		{"non-numeric falls back", "cols=abc&rows=xyz", 80, 24},
		{"partial valid", "cols=120&rows=invalid", 120, 24},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			u := "/api/v1/servers/1/terminal"
			if tc.query != "" {
				u += "?" + tc.query
			}
			req := httptest.NewRequest(http.MethodGet, u, nil)
			cols, rows := parseTerminalInitialSize(req)
			if cols != tc.wantCols || rows != tc.wantRows {
				t.Fatalf("parseTerminalInitialSize(%q) = (%d, %d), want (%d, %d)",
					tc.query, cols, rows, tc.wantCols, tc.wantRows)
			}
		})
	}
}
