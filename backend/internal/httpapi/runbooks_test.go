package httpapi

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"testing"
	"time"

	"suar/internal/auth"
	"suar/internal/runbooks"
)

type fakeRunbooksService struct {
	listResult runbooks.ListResponse
	listErr    error

	getResult runbooks.Runbook
	getErr    error

	createResult runbooks.Runbook
	createErr    error
	lastCreate   runbooks.CreateRequest

	updateResult runbooks.Runbook
	updateErr    error
	lastUpdate   runbooks.UpdateRequest

	deleteErr error

	executeResult runbooks.RunDetail
	executeErr    error
	lastExecute   runbooks.ExecuteRequest

	listRunsResult runbooks.RunListPage
	listRunsErr    error
	lastRunFilter  runbooks.RunListFilter

	getRunResult runbooks.RunDetail
	getRunErr    error

	cancelRunResult runbooks.RunDetail
	cancelRunErr    error

	lastActor runbooks.Actor
}

func (f *fakeRunbooksService) List(context.Context) (runbooks.ListResponse, error) {
	return f.listResult, f.listErr
}

func (f *fakeRunbooksService) Get(context.Context, int64) (runbooks.Runbook, error) {
	return f.getResult, f.getErr
}

func (f *fakeRunbooksService) Create(_ context.Context, actor runbooks.Actor, req runbooks.CreateRequest) (runbooks.Runbook, error) {
	f.lastActor = actor
	f.lastCreate = req
	return f.createResult, f.createErr
}

func (f *fakeRunbooksService) Update(_ context.Context, actor runbooks.Actor, _ int64, req runbooks.UpdateRequest) (runbooks.Runbook, error) {
	f.lastActor = actor
	f.lastUpdate = req
	return f.updateResult, f.updateErr
}

func (f *fakeRunbooksService) Delete(_ context.Context, actor runbooks.Actor, _ int64) error {
	f.lastActor = actor
	return f.deleteErr
}

func (f *fakeRunbooksService) Execute(_ context.Context, actor runbooks.Actor, _ int64, req runbooks.ExecuteRequest) (runbooks.RunDetail, error) {
	f.lastActor = actor
	f.lastExecute = req
	return f.executeResult, f.executeErr
}

func (f *fakeRunbooksService) ListRuns(_ context.Context, filter runbooks.RunListFilter) (runbooks.RunListPage, error) {
	f.lastRunFilter = filter
	return f.listRunsResult, f.listRunsErr
}

func (f *fakeRunbooksService) GetRun(context.Context, int64) (runbooks.RunDetail, error) {
	return f.getRunResult, f.getRunErr
}

func (f *fakeRunbooksService) CancelRun(_ context.Context, actor runbooks.Actor, _ int64) (runbooks.RunDetail, error) {
	f.lastActor = actor
	return f.cancelRunResult, f.cancelRunErr
}

func (f *fakeRunbooksService) ListSchedules(context.Context, runbooks.ScheduleListFilter) ([]runbooks.RunbookSchedule, error) {
	return []runbooks.RunbookSchedule{}, nil
}

func (f *fakeRunbooksService) GetSchedule(context.Context, int64) (runbooks.ScheduleDetail, error) {
	return runbooks.ScheduleDetail{}, runbooks.ErrNotFound
}

func (f *fakeRunbooksService) CreateSchedule(_ context.Context, actor runbooks.Actor, req runbooks.ScheduleCreateRequest) (runbooks.RunbookSchedule, error) {
	f.lastActor = actor
	return runbooks.RunbookSchedule{ID: 1, Name: req.Name, RunbookID: req.RunbookID, ScheduleType: req.ScheduleType, Timezone: req.Timezone}, nil
}

func (f *fakeRunbooksService) UpdateSchedule(_ context.Context, actor runbooks.Actor, id int64, _ runbooks.ScheduleUpdateRequest) (runbooks.RunbookSchedule, error) {
	f.lastActor = actor
	return runbooks.RunbookSchedule{ID: id}, nil
}

func (f *fakeRunbooksService) DeleteSchedule(_ context.Context, actor runbooks.Actor, _ int64) error {
	f.lastActor = actor
	return nil
}

func (f *fakeRunbooksService) PreviewSchedule(_ context.Context, req runbooks.SchedulePreviewRequest) (runbooks.SchedulePreviewResponse, error) {
	return runbooks.SchedulePreviewResponse{Timezone: req.Timezone, NextRuns: []runbooks.PreviewRunTime{}}, nil
}

func (f *fakeRunbooksService) RunNowSchedule(_ context.Context, actor runbooks.Actor, _ int64) (runbooks.RunDetail, error) {
	f.lastActor = actor
	return f.executeResult, f.executeErr
}

func TestRunbookScheduleRBACAndPreview(t *testing.T) {
	svc := &fakeRunbooksService{
		executeResult: runbooks.RunDetail{
			Run: runbooks.RunbookRun{ID: 77, Status: runbooks.RunStatusRunning, TriggerType: runbooks.TriggerScheduleManualNow},
		},
	}

	viewer := newRunbooksHandler(auth.RoleViewer, svc)
	if rec := doAuthReq(viewer, http.MethodGet, "/api/v1/runbook-schedules", "", "", false); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated list schedules = %d, want 401", rec.Code)
	}
	if rec := doAuthReq(viewer, http.MethodGet, "/api/v1/runbook-schedules", "", "", true); rec.Code != http.StatusOK {
		t.Fatalf("viewer list schedules = %d, want 200", rec.Code)
	}
	if rec := doAuthReq(viewer, http.MethodPost, "/api/v1/runbook-schedules/preview", `{"scheduleType":"recurring","cronExpr":"0 * * * *","timezone":"UTC"}`, "", true); rec.Code != http.StatusOK {
		t.Fatalf("viewer preview = %d, want 200", rec.Code)
	}
	if rec := doAuthReq(viewer, http.MethodPost, "/api/v1/runbook-schedules", `{"name":"x","runbookId":1,"scheduleType":"recurring","cronExpr":"0 * * * *","timezone":"UTC","scopeType":"all"}`, "", true); rec.Code != http.StatusForbidden {
		t.Fatalf("viewer create schedule = %d, want 403", rec.Code)
	}
	if rec := doAuthReq(viewer, http.MethodPost, "/api/v1/runbook-schedules/1/run-now", "", "", true); rec.Code != http.StatusForbidden {
		t.Fatalf("viewer run-now = %d, want 403", rec.Code)
	}

	op := newRunbooksHandler(auth.RoleOperator, svc)
	if rec := doAuthReq(op, http.MethodPost, "/api/v1/runbook-schedules/1/run-now", "", "", true); rec.Code != http.StatusAccepted {
		t.Fatalf("operator run-now = %d, want 202", rec.Code)
	}
	if rec := doAuthReq(op, http.MethodDelete, "/api/v1/runbook-schedules/1", "", "", true); rec.Code != http.StatusForbidden {
		t.Fatalf("operator delete schedule = %d, want 403", rec.Code)
	}

	admin := newRunbooksHandler(auth.RoleAdmin, svc)
	if rec := doAuthReq(admin, http.MethodPost, "/api/v1/runbook-schedules", `{"name":"Daily","runbookId":1,"scheduleType":"recurring","cronExpr":"0 2 * * *","timezone":"Asia/Jakarta","scopeType":"all"}`, "", true); rec.Code != http.StatusCreated {
		t.Fatalf("admin create schedule = %d, want 201", rec.Code)
	}
	if rec := doAuthReq(admin, http.MethodDelete, "/api/v1/runbook-schedules/1", "", "", true); rec.Code != http.StatusNoContent {
		t.Fatalf("admin delete schedule = %d, want 204", rec.Code)
	}
}

func newRunbooksHandler(role auth.Role, svc RunbooksService) http.Handler {
	authSvc := &fakeAuth{
		loginUser: auth.Identity{ID: 11, Username: "rb-actor", Role: role},
	}
	return NewHandler(Deps{
		Log:      slog.New(slog.NewTextHandler(io.Discard, nil)),
		Auth:     authSvc,
		Runbooks: svc,
	})
}

func TestRunbookRoutesRBACAndOrigin(t *testing.T) {
	svc := &fakeRunbooksService{
		listResult: runbooks.ListResponse{Items: []runbooks.Runbook{}},
		listRunsResult: runbooks.RunListPage{
			Items:      []runbooks.RunbookRun{},
			Pagination: runbooks.Pagination{Page: 1, PageSize: 20},
		},
		getRunResult: runbooks.RunDetail{Targets: []runbooks.RunbookRunTarget{}},
	}

	// Unauthenticated -> 401.
	h := newRunbooksHandler(auth.RoleAdmin, svc)
	rec := doAuthReq(h, http.MethodGet, "/api/v1/runbooks", "", "", false)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated GET /runbooks = %d, want 401", rec.Code)
	}

	// Viewer: can read, cannot execute or manage.
	viewerH := newRunbooksHandler(auth.RoleViewer, svc)
	for _, path := range []string{
		"/api/v1/runbooks",
		"/api/v1/runbooks/1",
		"/api/v1/runbooks/runs",
		"/api/v1/runbooks/runs/1",
	} {
		r := doAuthReq(viewerH, http.MethodGet, path, "", "", true)
		if r.Code != http.StatusOK {
			t.Fatalf("viewer GET %s = %d, want 200", path, r.Code)
		}
	}
	for _, tc := range []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodPost, "/api/v1/runbooks", `{"name":"a","script":"echo 1","interpreter":"sh","defaultScopeType":"all"}`},
		{http.MethodPatch, "/api/v1/runbooks/1", `{"name":"b"}`},
		{http.MethodDelete, "/api/v1/runbooks/1", ""},
		{http.MethodPost, "/api/v1/runbooks/1/execute", `{"scopeType":"all"}`},
		{http.MethodPost, "/api/v1/runbooks/runs/1/cancel", ""},
	} {
		r := doAuthReq(viewerH, tc.method, tc.path, tc.body, "http://suar.example", true)
		if r.Code != http.StatusForbidden {
			t.Fatalf("viewer %s %s = %d, want 403", tc.method, tc.path, r.Code)
		}
	}

	// Operator: can read + execute + cancel, cannot manage (create/patch/delete).
	opH := newRunbooksHandler(auth.RoleOperator, svc)
	for _, tc := range []struct {
		method string
		path   string
		body   string
		want   int
	}{
		{http.MethodPost, "/api/v1/runbooks/1/execute", `{"scopeType":"all"}`, http.StatusAccepted},
		{http.MethodPost, "/api/v1/runbooks/runs/1/cancel", "", http.StatusOK},
		{http.MethodPost, "/api/v1/runbooks", `{"name":"a","script":"echo 1","interpreter":"sh","defaultScopeType":"all"}`, http.StatusForbidden},
		{http.MethodPatch, "/api/v1/runbooks/1", `{"name":"b"}`, http.StatusForbidden},
		{http.MethodDelete, "/api/v1/runbooks/1", "", http.StatusForbidden},
	} {
		r := doAuthReq(opH, tc.method, tc.path, tc.body, "http://suar.example", true)
		if r.Code != tc.want {
			t.Fatalf("operator %s %s = %d, want %d", tc.method, tc.path, r.Code, tc.want)
		}
	}

	// Admin: can manage all mutations.
	adminH := newRunbooksHandler(auth.RoleAdmin, svc)
	for _, tc := range []struct {
		method string
		path   string
		body   string
		want   int
	}{
		{http.MethodPost, "/api/v1/runbooks", `{"name":"a","script":"echo 1","interpreter":"sh","defaultScopeType":"all"}`, http.StatusCreated},
		{http.MethodPatch, "/api/v1/runbooks/1", `{"name":"b"}`, http.StatusOK},
		{http.MethodDelete, "/api/v1/runbooks/1", "", http.StatusNoContent},
	} {
		r := doAuthReq(adminH, tc.method, tc.path, tc.body, "http://suar.example", true)
		if r.Code != tc.want {
			t.Fatalf("admin %s %s = %d, want %d", tc.method, tc.path, r.Code, tc.want)
		}
	}

	// Cross-origin CSRF rejection -> 403.
	rec = doAuthReq(adminH, http.MethodPost, "/api/v1/runbooks/1/execute", `{"scopeType":"all"}`, "https://evil.example", true)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("cross-origin POST execute = %d, want 403", rec.Code)
	}
}

func TestRunbookHandlersValidationErrorsAndPayloads(t *testing.T) {
	now := time.Date(2026, 12, 11, 1, 0, 0, 0, time.UTC)
	svc := &fakeRunbooksService{
		executeResult: runbooks.RunDetail{
			Run: runbooks.RunbookRun{
				ID:                  42,
				RunbookName:         "Restart",
				Status:              runbooks.RunStatusRunning,
				ParameterValues:     map[string]string{"KEY": "[REDACTED]"},
				TriggeredByUsername: "rb-actor",
				StartedAt:           now,
			},
			Targets: []runbooks.RunbookRunTarget{},
		},
		cancelRunResult: runbooks.RunDetail{
			Run: runbooks.RunbookRun{
				ID:     42,
				Status: runbooks.RunStatusCanceled,
			},
			Targets: []runbooks.RunbookRunTarget{},
		},
	}
	h := newRunbooksHandler(auth.RoleAdmin, svc)

	// Invalid IDs -> 400.
	for _, tc := range []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodGet, "/api/v1/runbooks/abc", ""},
		{http.MethodGet, "/api/v1/runbooks/0", ""},
		{http.MethodPatch, "/api/v1/runbooks/notanid", `{"name":"x"}`},
		{http.MethodDelete, "/api/v1/runbooks/0", ""},
		{http.MethodPost, "/api/v1/runbooks/abc/execute", `{"scopeType":"all"}`},
		{http.MethodGet, "/api/v1/runbooks/runs/abc", ""},
		{http.MethodPost, "/api/v1/runbooks/runs/0/cancel", ""},
	} {
		rec := doAuthReq(h, tc.method, tc.path, tc.body, "http://suar.example", true)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("%s %s = %d, want 400 (body=%s)", tc.method, tc.path, rec.Code, rec.Body.String())
		}
	}

	// Invalid JSON body / unknown field -> 400.
	for _, body := range []string{`{bad`, `{"unknownField": 1}`, `{"name":"ok"}{"extra":1}`} {
		rec := doAuthReq(h, http.MethodPost, "/api/v1/runbooks", body, "http://suar.example", true)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("POST /runbooks body %q = %d, want 400", body, rec.Code)
		}
	}

	// Invalid query params on runs -> 400.
	for _, path := range []string{
		"/api/v1/runbooks/runs?page=0",
		"/api/v1/runbooks/runs?pageSize=200",
		"/api/v1/runbooks/runs?status=bogus",
		"/api/v1/runbooks/runs?runbookId=abc",
	} {
		rec := doAuthReq(h, http.MethodGet, path, "", "", true)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("GET %s = %d, want 400", path, rec.Code)
		}
	}

	// 202 Accepted on execute.
	rec := doAuthReq(h, http.MethodPost, "/api/v1/runbooks/5/execute", `{"scopeType":"all","parameters":{"KEY":"val"}}`, "http://suar.example", true)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("POST execute = %d, want 202: %s", rec.Code, rec.Body.String())
	}
	var gotRun runbooks.RunDetail
	if err := json.Unmarshal(rec.Body.Bytes(), &gotRun); err != nil {
		t.Fatalf("decode execute response: %v", err)
	}
	if gotRun.Run.ID != 42 || gotRun.Run.Status != runbooks.RunStatusRunning {
		t.Fatalf("unexpected execute payload: %+v", gotRun)
	}

	// 200 on cancel, 409 on conflict.
	rec = doAuthReq(h, http.MethodPost, "/api/v1/runbooks/runs/42/cancel", "", "http://suar.example", true)
	if rec.Code != http.StatusOK {
		t.Fatalf("cancel = %d, want 200", rec.Code)
	}
	svc.cancelRunErr = runbooks.ErrConflict
	rec = doAuthReq(h, http.MethodPost, "/api/v1/runbooks/runs/42/cancel", "", "http://suar.example", true)
	if rec.Code != http.StatusConflict {
		t.Fatalf("cancel conflict = %d, want 409", rec.Code)
	}

	// 503 on fail-closed audit unavailability.
	svc.createErr = runbooks.ErrAuditUnavailable
	rec = doAuthReq(h, http.MethodPost, "/api/v1/runbooks", `{"name":"x","script":"echo 1","interpreter":"sh","defaultScopeType":"all"}`, "http://suar.example", true)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("audit unavailable = %d, want 503", rec.Code)
	}

	// 409 on duplicate runbook name.
	svc.createErr = runbooks.ErrAlreadyExists
	rec = doAuthReq(h, http.MethodPost, "/api/v1/runbooks", `{"name":"x","script":"echo 1","interpreter":"sh","defaultScopeType":"all"}`, "http://suar.example", true)
	if rec.Code != http.StatusConflict {
		t.Fatalf("duplicate name = %d, want 409", rec.Code)
	}
}
