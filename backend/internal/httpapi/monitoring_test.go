package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"suar/internal/auth"
	"suar/internal/database"
	"suar/internal/server"
)

type fakeRefreshError struct{ code string }

func (e *fakeRefreshError) Error() string       { return e.code }
func (e *fakeRefreshError) RefreshCode() string { return e.code }

type fakeReservation struct {
	jobID       string
	joined      bool
	accepted    bool
	code        string
	waitErr     error
	acceptErr   error
	auditErr    error
	auditActors []int64
	aborted     bool
	done        int
	acceptCalls int
}

func (f *fakeReservation) Wait(context.Context) error { return f.waitErr }
func (f *fakeReservation) Outcome() (bool, string, string) {
	return f.accepted, f.code, f.jobID
}
func (f *fakeReservation) Accept() error {
	f.acceptCalls++
	if f.acceptErr != nil {
		return f.acceptErr
	}
	f.accepted = true
	return nil
}
func (f *fakeReservation) Abort(string) { f.aborted = true }
func (f *fakeReservation) Done()        { f.done++ }
func (f *fakeReservation) Joined() bool { return f.joined }
func (f *fakeReservation) WriteRequestedAudit(actor int64) error {
	f.auditActors = append(f.auditActors, actor)
	return f.auditErr
}

type fakeMonitoringService struct {
	reservation *fakeReservation
	err         error
	cooldown    time.Duration
	calls       int
}

func (f *fakeMonitoringService) ReserveManual(context.Context, int64) (MonitoringReservation, error) {
	f.calls++
	if f.err != nil {
		return nil, f.err
	}
	if f.reservation == nil {
		f.reservation = &fakeReservation{jobID: "job-1", accepted: true}
	}
	return f.reservation, nil
}

func (f *fakeMonitoringService) CooldownRemaining(int64) time.Duration { return f.cooldown }

type monitoringFixture struct {
	handler    http.Handler
	monitoring *fakeMonitoringService
	serverID   int64
}

func newMonitoringFixture(t *testing.T, role auth.Role, monitoringSvc *fakeMonitoringService) *monitoringFixture {
	t.Helper()
	ctx := context.Background()
	db, err := database.Open(ctx, filepath.Join(t.TempDir(), "refresh.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if _, err := database.Migrate(ctx, db, database.Migrations()); err != nil {
		t.Fatal(err)
	}
	store := server.NewStore(db)
	created, err := store.Create(ctx, nil, server.Server{
		Name: "refresh-target", Hostname: "refresh.internal", Port: 22,
		Username: "root", AuthMethod: server.AuthMethodPassword, Status: server.StatusUnknown,
	})
	if err != nil {
		t.Fatal(err)
	}
	svc := server.NewService(store, nil, nil, nil)
	authSvc := &fakeAuth{loginUser: auth.Identity{ID: 9, Username: "tester", Role: role}}
	handler := NewHandler(Deps{
		Log:        slog.New(slog.NewTextHandler(bytes.NewBuffer(nil), nil)),
		Auth:       authSvc,
		Servers:    svc,
		Monitoring: monitoringSvc,
	})
	return &monitoringFixture{handler: handler, monitoring: monitoringSvc, serverID: created.ID}
}

func (f *monitoringFixture) do(t *testing.T, method, target, body string) *httptest.ResponseRecorder {
	t.Helper()
	var reader *strings.Reader
	if body != "" {
		reader = strings.NewReader(body)
	} else {
		reader = strings.NewReader("")
	}
	req := httptest.NewRequest(method, target, reader)
	req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: "valid-token"})
	rec := httptest.NewRecorder()
	f.handler.ServeHTTP(rec, req)
	return rec
}

func (f *monitoringFixture) target() string {
	return "/api/v1/servers/" + strconv.FormatInt(f.serverID, 10) + "/monitoring/refresh"
}

func TestRefreshRBACAndResponse(t *testing.T) {
	for _, tc := range []struct {
		role   auth.Role
		status int
	}{
		{auth.RoleAdmin, http.StatusAccepted},
		{auth.RoleOperator, http.StatusAccepted},
		{auth.RoleViewer, http.StatusForbidden},
	} {
		t.Run(string(tc.role), func(t *testing.T) {
			f := newMonitoringFixture(t, tc.role, &fakeMonitoringService{})
			rec := f.do(t, http.MethodPost, f.target(), "")
			if rec.Code != tc.status {
				t.Fatalf("status = %d, want %d: %s", rec.Code, tc.status, rec.Body.String())
			}
			if tc.status != http.StatusAccepted {
				return
			}
			if rec.Header().Get("Cache-Control") != "no-store" {
				t.Fatal("missing no-store header")
			}
			var got refreshResponse
			if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
				t.Fatal(err)
			}
			if got.ID != "job-1" || got.ServerID != f.serverID ||
				got.State != refreshStateAccepted || got.JoinedExisting {
				t.Fatalf("response = %+v", got)
			}
			if strings.Contains(rec.Body.String(), "correlation") {
				t.Fatalf("correlation ID leaked: %s", rec.Body.String())
			}
			if f.monitoring.reservation.done != 1 {
				t.Fatalf("reservation Done called %d times", f.monitoring.reservation.done)
			}
		})
	}

	f := newMonitoringFixture(t, auth.RoleAdmin, &fakeMonitoringService{})
	req := httptest.NewRequest(http.MethodPost, f.target(), strings.NewReader(""))
	rec := httptest.NewRecorder()
	f.handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated = %d", rec.Code)
	}
}

func TestRefreshBodyContract(t *testing.T) {
	accepted := []string{"", "{}", "{ }", "{\n}"}
	for _, body := range accepted {
		f := newMonitoringFixture(t, auth.RoleAdmin, &fakeMonitoringService{})
		if rec := f.do(t, http.MethodPost, f.target(), body); rec.Code != http.StatusAccepted {
			t.Fatalf("body %q = %d: %s", body, rec.Code, rec.Body.String())
		}
	}
	rejected := []string{
		"null", "[]", "1", `"x"`, `{"a":1}`, "{} {}", "not-json",
		"{\n\"a\": 1\n}", strings.Repeat(" ", 4097),
	}
	for _, body := range rejected {
		f := newMonitoringFixture(t, auth.RoleAdmin, &fakeMonitoringService{})
		rec := f.do(t, http.MethodPost, f.target(), body)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("body %q = %d, want 400", body[:minInt(len(body), 20)], rec.Code)
		}
	}
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func TestRefreshErrorMapping(t *testing.T) {
	cases := []struct {
		name     string
		err      error
		cooldown time.Duration
		status   int
		code     string
		retry    bool
	}{
		{"cooldown", &fakeRefreshError{code: "cooldown_active"}, 1200 * time.Millisecond, http.StatusConflict, "cooldown_active", true},
		{"queue", &fakeRefreshError{code: "queue_full"}, 0, http.StatusTooManyRequests, "queue_full", false},
		{"shutdown", &fakeRefreshError{code: "shutting_down"}, 0, http.StatusServiceUnavailable, "shutting_down", false},
		{"audit", &fakeRefreshError{code: "audit_unavailable"}, 0, http.StatusServiceUnavailable, "audit_unavailable", false},
		{"internal", errors.New("boom"), 0, http.StatusInternalServerError, "internal_error", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newMonitoringFixture(t, auth.RoleAdmin, &fakeMonitoringService{
				err: tc.err, cooldown: tc.cooldown,
			})
			rec := f.do(t, http.MethodPost, f.target(), "")
			if rec.Code != tc.status || !strings.Contains(rec.Body.String(), tc.code) {
				t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
			}
			if tc.retry && !strings.Contains(rec.Body.String(), `"retryAfterSeconds":2`) {
				t.Fatalf("missing retryAfterSeconds: %s", rec.Body.String())
			}
		})
	}

	f := newMonitoringFixture(t, auth.RoleAdmin, &fakeMonitoringService{})
	rec := f.do(t, http.MethodPost, "/api/v1/servers/999999/monitoring/refresh", "")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("missing server = %d", rec.Code)
	}
	rec = f.do(t, http.MethodPost, "/api/v1/servers/not-a-number/monitoring/refresh", "")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("invalid id = %d", rec.Code)
	}
}

func TestRefreshJoinAndAuditFailure(t *testing.T) {
	f := newMonitoringFixture(t, auth.RoleAdmin, &fakeMonitoringService{
		reservation: &fakeReservation{jobID: "job-join", joined: true, accepted: true},
	})
	rec := f.do(t, http.MethodPost, f.target(), "")
	if rec.Code != http.StatusAccepted {
		t.Fatalf("join = %d: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"joinedExisting":true`) {
		t.Fatalf("join response = %s", rec.Body.String())
	}
	if f.monitoring.reservation.acceptCalls != 0 {
		t.Fatal("joiner called Accept")
	}
	if len(f.monitoring.reservation.auditActors) != 1 || f.monitoring.reservation.auditActors[0] != 9 {
		t.Fatalf("audit actors = %v", f.monitoring.reservation.auditActors)
	}

	f = newMonitoringFixture(t, auth.RoleAdmin, &fakeMonitoringService{
		reservation: &fakeReservation{jobID: "job-audit", accepted: true, auditErr: &fakeRefreshError{code: "audit_unavailable"}},
	})
	rec = f.do(t, http.MethodPost, f.target(), "")
	if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), "audit_unavailable") {
		t.Fatalf("audit failure = %d: %s", rec.Code, rec.Body.String())
	}
	if f.monitoring.reservation.acceptCalls != 0 || !f.monitoring.reservation.aborted {
		t.Fatal("audit failure did not abort reservation")
	}
}

func TestRefreshJoinerDoesNotAuditOnFailedDecision(t *testing.T) {
	f := newMonitoringFixture(t, auth.RoleAdmin, &fakeMonitoringService{
		reservation: &fakeReservation{
			jobID:    "job-failed",
			joined:   true,
			accepted: false,
			code:     "audit_failed",
		},
	})
	rec := f.do(t, http.MethodPost, f.target(), "")
	if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), "audit_unavailable") {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	if len(f.monitoring.reservation.auditActors) != 0 {
		t.Fatalf("joiner wrote requested audit on failed decision: %v", f.monitoring.reservation.auditActors)
	}
	if f.monitoring.reservation.acceptCalls != 0 {
		t.Fatal("joiner called Accept on failed decision")
	}
	if f.monitoring.reservation.done != 1 {
		t.Fatalf("reservation Done called %d times", f.monitoring.reservation.done)
	}
}
