package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"suar/internal/audit"
	"suar/internal/auth"
	"suar/internal/runtime"
	"suar/internal/server"
	"suar/internal/ssh"
)

type runtimeFakeResolver struct {
	req  server.TestRequest
	name string
	err  error
}

func (r *runtimeFakeResolver) ResolveServer(_ context.Context, _ int64) (server.TestRequest, string, error) {
	if r.err != nil {
		return server.TestRequest{}, "", r.err
	}
	return r.req, r.name, nil
}

type runtimeFakeSession struct {
	replies map[string]ssh.RuntimeCommandResult
	err     error
}

func (s *runtimeFakeSession) Run(_ context.Context, cmd string, _ ssh.RuntimeCommandOptions) (ssh.RuntimeCommandResult, error) {
	if s.err != nil {
		return ssh.RuntimeCommandResult{}, s.err
	}
	if res, ok := s.replies[cmd]; ok {
		return res, nil
	}
	return ssh.RuntimeCommandResult{ExitCode: 1, StderrTail: "unexpected cmd: " + cmd}, nil
}

func (s *runtimeFakeSession) Close() error { return nil }

type runtimeFakeOpener struct {
	session *runtimeFakeSession
	err     error
}

func (o *runtimeFakeOpener) OpenRuntimeSession(_ context.Context, _ server.TestRequest) (runtime.CommandRunner, error) {
	if o.err != nil {
		return nil, o.err
	}
	return o.session, nil
}

type runtimeFakeAudit struct {
	events []audit.Event
	err    error
}

func (a *runtimeFakeAudit) Insert(_ context.Context, e audit.Event) error {
	if a.err != nil {
		return a.err
	}
	a.events = append(a.events, e)
	return nil
}

type runtimeTestEnv struct {
	auth     *fakeAuth
	resolver *runtimeFakeResolver
	session  *runtimeFakeSession
	opener   *runtimeFakeOpener
	audit    *runtimeFakeAudit
	handler  http.Handler
}

func newRuntimeTestEnv(t *testing.T, role auth.Role) *runtimeTestEnv {
	t.Helper()
	authSvc := newFakeAuth(t)
	authSvc.loginUser.Role = role

	resolver := &runtimeFakeResolver{name: "prod-1"}
	session := &runtimeFakeSession{
		replies: map[string]ssh.RuntimeCommandResult{
			"command -v systemctl >/dev/null 2>&1": {ExitCode: 0},
			"systemctl list-units --type=service --all --no-pager --plain --output=json": {
				Stdout: []byte(`[{"unit":"nginx.service","load":"loaded","active":"active","sub":"running","description":"nginx"}]`),
			},
			"command -v docker >/dev/null 2>&1": {ExitCode: 0},
			`docker ps -a --no-trunc --format '{{json .}}'`: {
				Stdout: []byte(`{"ID":"1234567890abcdef","Names":"web","Image":"nginx","State":"running","Status":"Up 1h","Ports":"80/tcp","CreatedAt":"2026-12-10T10:00:00Z"}`),
			},
			"command -v podman >/dev/null 2>&1":         {ExitCode: 1},
			"systemctl restart 'nginx.service'":         {ExitCode: 0, Stdout: []byte("ok\n")},
			"docker restart 'web'":                      {ExitCode: 0, Stdout: []byte("web\n")},
			"docker logs --tail 200 --timestamps 'web'": {Stdout: []byte("2026-12-10T10:00:00Z started\n"), Truncated: true},
		},
	}
	opener := &runtimeFakeOpener{session: session}
	aud := &runtimeFakeAudit{}
	rtSvc := runtime.NewService(runtime.ServiceOptions{
		Resolver: resolver,
		Opener:   opener,
		Audit:    aud,
		Now:      func() time.Time { return time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC) },
	})

	h := NewHandler(Deps{
		Log:        slog.New(slog.NewTextHandler(io.Discard, nil)),
		Auth:       authSvc,
		SessionTTL: time.Hour,
		Runtime:    rtSvc,
	})
	return &runtimeTestEnv{
		auth:     authSvc,
		resolver: resolver,
		session:  session,
		opener:   opener,
		audit:    aud,
		handler:  h,
	}
}

func doRuntimeReq(h http.Handler, method, target, body string, cookie bool, origin string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	var bodyReader io.Reader
	if body != "" {
		bodyReader = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, target, bodyReader)
	req.Host = "suar.local"
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if cookie {
		req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: "valid-token"})
	}
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	h.ServeHTTP(rec, req)
	return rec
}

func TestRuntimeRBACAndAuth(t *testing.T) {
	t.Run("unauthenticated returns 401", func(t *testing.T) {
		env := newRuntimeTestEnv(t, auth.RoleAdmin)
		for _, tc := range []struct {
			method string
			path   string
			body   string
		}{
			{http.MethodGet, "/api/v1/servers/1/runtime/overview", ""},
			{http.MethodPost, "/api/v1/servers/1/runtime/services/action", `{"unit":"nginx.service","action":"restart"}`},
			{http.MethodPost, "/api/v1/servers/1/runtime/containers/action", `{"runtime":"docker","container":"web","action":"restart"}`},
			{http.MethodGet, "/api/v1/servers/1/runtime/containers/docker/web/logs", ""},
		} {
			rec := doRuntimeReq(env.handler, tc.method, tc.path, tc.body, false, "")
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("%s %s: code = %d, want 401", tc.method, tc.path, rec.Code)
			}
		}
	})

	t.Run("viewer can read overview but cannot read container logs or run actions", func(t *testing.T) {
		env := newRuntimeTestEnv(t, auth.RoleViewer)

		rec := doRuntimeReq(env.handler, http.MethodGet, "/api/v1/servers/1/runtime/overview", "", true, "")
		if rec.Code != http.StatusOK {
			t.Fatalf("viewer overview: code = %d body = %s", rec.Code, rec.Body.String())
		}

		// HIGH-05: container logs require logs.read (viewer denied 403).
		rec = doRuntimeReq(env.handler, http.MethodGet, "/api/v1/servers/1/runtime/containers/docker/web/logs", "", true, "")
		if rec.Code != http.StatusForbidden {
			t.Fatalf("viewer logs: code = %d, want 403 (body=%s)", rec.Code, rec.Body.String())
		}

		rec = doRuntimeReq(env.handler, http.MethodPost, "/api/v1/servers/1/runtime/services/action", `{"unit":"nginx.service","action":"restart"}`, true, "")
		if rec.Code != http.StatusForbidden {
			t.Fatalf("viewer service action: code = %d, want 403", rec.Code)
		}

		rec = doRuntimeReq(env.handler, http.MethodPost, "/api/v1/servers/1/runtime/containers/action", `{"runtime":"docker","container":"web","action":"restart"}`, true, "")
		if rec.Code != http.StatusForbidden {
			t.Fatalf("viewer container action: code = %d, want 403", rec.Code)
		}
	})

	for _, role := range []auth.Role{auth.RoleOperator, auth.RoleAdmin} {
		t.Run(string(role)+" allowed on all 4 endpoints", func(t *testing.T) {
			env := newRuntimeTestEnv(t, role)

			rec := doRuntimeReq(env.handler, http.MethodGet, "/api/v1/servers/1/runtime/overview", "", true, "")
			if rec.Code != http.StatusOK {
				t.Fatalf("overview: code = %d body = %s", rec.Code, rec.Body.String())
			}

			rec = doRuntimeReq(env.handler, http.MethodPost, "/api/v1/servers/1/runtime/services/action", `{"unit":"nginx.service","action":"restart"}`, true, "")
			if rec.Code != http.StatusOK {
				t.Fatalf("service action: code = %d body = %s", rec.Code, rec.Body.String())
			}

			rec = doRuntimeReq(env.handler, http.MethodPost, "/api/v1/servers/1/runtime/containers/action", `{"runtime":"docker","container":"web","action":"restart"}`, true, "")
			if rec.Code != http.StatusOK {
				t.Fatalf("container action: code = %d body = %s", rec.Code, rec.Body.String())
			}

			rec = doRuntimeReq(env.handler, http.MethodGet, "/api/v1/servers/1/runtime/containers/docker/web/logs", "", true, "")
			if rec.Code != http.StatusOK {
				t.Fatalf("logs: code = %d body = %s", rec.Code, rec.Body.String())
			}
			var logsRes runtime.ContainerLogsResult
			if err := json.Unmarshal(rec.Body.Bytes(), &logsRes); err != nil {
				t.Fatal(err)
			}
			if !logsRes.Truncated || len(logsRes.Lines) != 1 || logsRes.Tail != 200 {
				t.Fatalf("logsRes = %+v", logsRes)
			}
			var sawLogsAudit bool
			for _, ev := range env.audit.events {
				if ev.Action == audit.ActionLogsSnapshotRead && ev.Outcome == audit.OutcomeSuccess {
					sawLogsAudit = true
				}
			}
			if !sawLogsAudit {
				t.Fatalf("expected logs.snapshot.read audit event for %s, got %+v", role, env.audit.events)
			}
		})
	}
}

func TestRuntimeCSRFAuditAndErrorMapping(t *testing.T) {
	t.Run("cross-origin POST rejected with 403", func(t *testing.T) {
		env := newRuntimeTestEnv(t, auth.RoleAdmin)
		rec := doRuntimeReq(env.handler, http.MethodPost, "/api/v1/servers/1/runtime/services/action",
			`{"unit":"nginx.service","action":"restart"}`, true, "https://evil.example")
		if rec.Code != http.StatusForbidden {
			t.Fatalf("cross-origin code = %d, want 403", rec.Code)
		}
	})

	t.Run("validation errors return 400 invalid_request", func(t *testing.T) {
		env := newRuntimeTestEnv(t, auth.RoleAdmin)

		rec := doRuntimeReq(env.handler, http.MethodPost, "/api/v1/servers/1/runtime/services/action",
			`{"unit":"nginx.service","action":"restart","extra":1}`, true, "")
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("unknown field code = %d, want 400", rec.Code)
		}
		if code, _ := errorBody(t, rec); code != "invalid_request" {
			t.Fatalf("code = %q", code)
		}

		rec = doRuntimeReq(env.handler, http.MethodPost, "/api/v1/servers/1/runtime/services/action",
			`{"unit":"-bad","action":"restart"}`, true, "")
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("invalid unit code = %d, want 400", rec.Code)
		}

		rec = doRuntimeReq(env.handler, http.MethodGet, "/api/v1/servers/1/runtime/containers/docker/web/logs?tail=999", "", true, "")
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("invalid tail code = %d, want 400", rec.Code)
		}
	})

	t.Run("audit fail-closed returns 503 audit_unavailable", func(t *testing.T) {
		env := newRuntimeTestEnv(t, auth.RoleAdmin)
		env.audit.err = errors.New("db offline")

		rec := doRuntimeReq(env.handler, http.MethodPost, "/api/v1/servers/1/runtime/services/action",
			`{"unit":"nginx.service","action":"restart"}`, true, "")
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("audit failure code = %d, want 503", rec.Code)
		}
		if code, _ := errorBody(t, rec); code != "audit_unavailable" {
			t.Fatalf("code = %q, want audit_unavailable", code)
		}

		// HIGH-05: container logs fail closed with 503 audit_unavailable when audit fails.
		logsRec := doRuntimeReq(env.handler, http.MethodGet, "/api/v1/servers/1/runtime/containers/docker/web/logs", "", true, "")
		if logsRec.Code != http.StatusServiceUnavailable {
			t.Fatalf("container logs audit failure code = %d, want 503", logsRec.Code)
		}
		if code, _ := errorBody(t, logsRec); code != "audit_unavailable" {
			t.Fatalf("container logs code = %q, want audit_unavailable", code)
		}
	})

	t.Run("non-zero action exit returns 422 action_failed", func(t *testing.T) {
		env := newRuntimeTestEnv(t, auth.RoleAdmin)
		env.session.replies["systemctl restart 'nginx.service'"] = ssh.RuntimeCommandResult{
			ExitCode: 5,
			Stdout:   []byte("Unit nginx.service not found.\n"),
		}

		rec := doRuntimeReq(env.handler, http.MethodPost, "/api/v1/servers/1/runtime/services/action",
			`{"unit":"nginx.service","action":"restart"}`, true, "")
		if rec.Code != http.StatusUnprocessableEntity {
			t.Fatalf("action failure code = %d, want 422", rec.Code)
		}
		if code, msg := errorBody(t, rec); code != "action_failed" || !strings.Contains(msg, "not found") {
			t.Fatalf("error = %q / %q", code, msg)
		}
	})

	t.Run("infrastructure errors map accurately", func(t *testing.T) {
		cases := []struct {
			name   string
			err    error
			status int
			code   string
		}{
			{"no server", server.ErrNoServer, http.StatusNotFound, "not_found"},
			{"untrusted", server.ErrHostKeyUntrusted, http.StatusConflict, "host_key_untrusted"},
			{"cred missing", server.ErrCredentialMissing, http.StatusConflict, "credential_missing"},
			{"vault", server.ErrVaultUnavailable, http.StatusServiceUnavailable, "vault_unavailable"},
			{"ssh timeout", &server.SSHFailure{Category: server.ErrSSHTransport, Reason: server.ReasonSSHTimeout}, http.StatusGatewayTimeout, "ssh_timeout"},
			{"ssh error", &server.SSHFailure{Category: server.ErrSSHTransport, Reason: server.ReasonSSHError}, http.StatusBadGateway, "ssh_error"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				env := newRuntimeTestEnv(t, auth.RoleAdmin)
				env.resolver.err = tc.err
				rec := doRuntimeReq(env.handler, http.MethodGet, "/api/v1/servers/1/runtime/overview", "", true, "")
				if rec.Code != tc.status {
					t.Fatalf("status = %d, want %d (body=%s)", rec.Code, tc.status, rec.Body.String())
				}
				if code, _ := errorBody(t, rec); code != tc.code {
					t.Fatalf("code = %q, want %q", code, tc.code)
				}
			})
		}
	})
}
