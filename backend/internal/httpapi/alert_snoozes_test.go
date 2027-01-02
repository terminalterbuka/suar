package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"suar/internal/alerts"
	"suar/internal/auth"
)

type snoozeStubAlertsService struct {
	fakeAlertsService
	created   []alerts.AlertSnooze
	cleared   []int64
	listErr   error
	createErr error
	getErr    error
	clearErr  error
}

func (s *snoozeStubAlertsService) CreateSnooze(_ context.Context, in alerts.CreateSnoozeInput) (alerts.AlertSnooze, error) {
	if s.createErr != nil {
		return alerts.AlertSnooze{}, s.createErr
	}
	if in.ScopeType != alerts.SnoozeScopeServer && in.ScopeType != alerts.SnoozeScopeGroup {
		return alerts.AlertSnooze{}, alerts.ErrInvalidSnooze
	}
	if in.DurationMinutes != nil && *in.DurationMinutes <= 0 {
		return alerts.AlertSnooze{}, alerts.ErrInvalidSnooze
	}
	if in.TargetID == 999 {
		return alerts.AlertSnooze{}, alerts.ErrSnoozeNotFound
	}
	z := alerts.AlertSnooze{
		ID:         11,
		ScopeType:  in.ScopeType,
		TargetID:   in.TargetID,
		TargetName: "srv-11",
		Reason:     in.Reason,
	}
	s.created = append(s.created, z)
	return z, nil
}

func (s *snoozeStubAlertsService) GetSnooze(_ context.Context, id int64) (alerts.AlertSnooze, error) {
	if s.getErr != nil {
		return alerts.AlertSnooze{}, s.getErr
	}
	if id == 999 {
		return alerts.AlertSnooze{}, alerts.ErrSnoozeNotFound
	}
	return alerts.AlertSnooze{ID: id, ScopeType: alerts.SnoozeScopeServer, TargetID: 1}, nil
}

func (s *snoozeStubAlertsService) ClearSnooze(_ context.Context, id int64, _ *int64) (alerts.AlertSnooze, error) {
	if s.clearErr != nil {
		return alerts.AlertSnooze{}, s.clearErr
	}
	if id == 999 {
		return alerts.AlertSnooze{}, alerts.ErrSnoozeNotFound
	}
	s.cleared = append(s.cleared, id)
	return alerts.AlertSnooze{ID: id, ScopeType: alerts.SnoozeScopeServer, TargetID: 1}, nil
}

func (s *snoozeStubAlertsService) ListActiveSnoozes(_ context.Context, _ auth.AccessScopeFilter) ([]alerts.AlertSnooze, error) {
	if s.listErr != nil {
		return nil, s.listErr
	}
	return s.created, nil
}

func doAlertSnoozeReq(h http.Handler, method, target, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: "valid-token"})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestAlertSnoozeHTTPEndpoints(t *testing.T) {
	svc := &snoozeStubAlertsService{}
	h := newAlertsHandler(auth.RoleAdmin, svc)

	rec := doAlertSnoozeReq(h, http.MethodPost, "/api/v1/alerts/snoozes",
		`{"scopeType":"server","targetId":1,"durationMinutes":null,"reason":"maintenance"}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST snooze status = %d, body = %s", rec.Code, rec.Body.String())
	}

	listRec := doAlertSnoozeReq(h, http.MethodGet, "/api/v1/alerts/snoozes", "")
	if listRec.Code != http.StatusOK {
		t.Fatalf("GET snoozes status = %d, body = %s", listRec.Code, listRec.Body.String())
	}
	var listed struct {
		Snoozes []alerts.AlertSnooze `json:"snoozes"`
	}
	if err := json.Unmarshal(listRec.Body.Bytes(), &listed); err != nil {
		t.Fatalf("decode list: %v", err)
	}
	if len(listed.Snoozes) != 1 {
		t.Fatalf("listed snoozes = %d, want 1", len(listed.Snoozes))
	}

	badRec := doAlertSnoozeReq(h, http.MethodPost, "/api/v1/alerts/snoozes",
		`{"scopeType":"cluster","targetId":1,"durationMinutes":30}`)
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("bad scope status = %d, want 400", badRec.Code)
	}

	nfRec := doAlertSnoozeReq(h, http.MethodPost, "/api/v1/alerts/snoozes",
		`{"scopeType":"server","targetId":999,"durationMinutes":30}`)
	if nfRec.Code != http.StatusNotFound {
		t.Fatalf("not found target status = %d, want 404", nfRec.Code)
	}

	delRec := doAlertSnoozeReq(h, http.MethodDelete, "/api/v1/alerts/snoozes/11", "")
	if delRec.Code != http.StatusOK {
		t.Fatalf("DELETE snooze status = %d, body = %s", delRec.Code, delRec.Body.String())
	}

	delNF := doAlertSnoozeReq(h, http.MethodDelete, "/api/v1/alerts/snoozes/999", "")
	if delNF.Code != http.StatusNotFound {
		t.Fatalf("DELETE missing status = %d, want 404", delNF.Code)
	}

	vh := newAlertsHandler(auth.RoleViewer, svc)
	vPost := doAlertSnoozeReq(vh, http.MethodPost, "/api/v1/alerts/snoozes",
		`{"scopeType":"server","targetId":1,"durationMinutes":30}`)
	if vPost.Code != http.StatusForbidden {
		t.Fatalf("viewer POST status = %d, want 403", vPost.Code)
	}
	vDel := doAlertSnoozeReq(vh, http.MethodDelete, "/api/v1/alerts/snoozes/11", "")
	if vDel.Code != http.StatusForbidden {
		t.Fatalf("viewer DELETE status = %d, want 403", vDel.Code)
	}
}

type staticScopeChecker struct {
	allowedServer int64
}

func (s staticScopeChecker) CanAccessServer(_ context.Context, _ auth.AccessScopeFilter, serverID int64) (bool, error) {
	return serverID == s.allowedServer, nil
}

func TestAlertSnoozeRestrictedScopeFiltering(t *testing.T) {
	svc := &snoozeStubAlertsService{
		created: []alerts.AlertSnooze{
			{ID: 1, ScopeType: alerts.SnoozeScopeServer, TargetID: 10},
			{ID: 2, ScopeType: alerts.SnoozeScopeServer, TargetID: 20},
			{ID: 3, ScopeType: alerts.SnoozeScopeGroup, TargetID: 2},
			{ID: 4, ScopeType: alerts.SnoozeScopeGroup, TargetID: 99},
		},
	}
	req := httptest.NewRequest(http.MethodGet, "/api/v1/alerts/snoozes", nil)
	ctx := auth.WithScopeFilter(req.Context(), auth.AccessScopeFilter{
		Unrestricted: false,
		GroupIDs:     []int64{2},
	})
	rec := httptest.NewRecorder()
	handleListAlertSnoozes(Deps{
		Alerts:       svc,
		ScopeChecker: staticScopeChecker{allowedServer: 10},
	}).ServeHTTP(rec, req.WithContext(ctx))

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var resp struct {
		Snoozes []alerts.AlertSnooze `json:"snoozes"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if len(resp.Snoozes) != 2 || resp.Snoozes[0].ID != 1 || resp.Snoozes[1].ID != 3 {
		t.Fatalf("filtered snoozes = %+v, want IDs [1, 3]", resp.Snoozes)
	}

	// Out-of-scope DELETE returns 404 (anti-enumeration), not 403.
	delReq := httptest.NewRequest(http.MethodDelete, "/api/v1/alerts/snoozes/2", nil)
	delReq.SetPathValue("id", "2")
	delRec := httptest.NewRecorder()
	handleClearAlertSnooze(Deps{
		Alerts:       svc,
		ScopeChecker: staticScopeChecker{allowedServer: 10},
	}).ServeHTTP(delRec, delReq.WithContext(ctx))
	if delRec.Code != http.StatusNotFound {
		t.Fatalf("out-of-scope DELETE snooze status = %d, want 404 (body=%s)", delRec.Code, delRec.Body.String())
	}

	// HIGH-04: uppercase / padded scopeType ("SERVER", " GROUP ") cannot bypass ScopeFilter -> 404 out-of-scope.
	for _, body := range []string{
		`{"scopeType":"SERVER","targetId":20,"durationMinutes":30}`,
		`{"scopeType":" server ","targetId":20,"durationMinutes":30}`,
		`{"scopeType":" GROUP ","targetId":99,"durationMinutes":30}`,
	} {
		cReq := httptest.NewRequest(http.MethodPost, "/api/v1/alerts/snoozes", strings.NewReader(body)).WithContext(ctx)
		cReq.Header.Set("Content-Type", "application/json")
		cRec := httptest.NewRecorder()
		handleCreateAlertSnooze(Deps{
			Alerts:       svc,
			ScopeChecker: staticScopeChecker{allowedServer: 10},
		}).ServeHTTP(cRec, cReq)
		if cRec.Code != http.StatusNotFound {
			t.Fatalf("POST snooze %s out-of-scope = %d, want 404 (body=%s)", body, cRec.Code, cRec.Body.String())
		}
	}
	// In-scope uppercase "SERVER" and " GROUP " normalize and succeed (201).
	for _, body := range []string{
		`{"scopeType":"SERVER","targetId":10,"durationMinutes":30}`,
		`{"scopeType":" GROUP ","targetId":2,"durationMinutes":30}`,
	} {
		cReq := httptest.NewRequest(http.MethodPost, "/api/v1/alerts/snoozes", strings.NewReader(body)).WithContext(ctx)
		cReq.Header.Set("Content-Type", "application/json")
		cRec := httptest.NewRecorder()
		handleCreateAlertSnooze(Deps{
			Alerts:       svc,
			ScopeChecker: staticScopeChecker{allowedServer: 10},
		}).ServeHTTP(cRec, cReq)
		if cRec.Code != http.StatusCreated {
			t.Fatalf("POST snooze %s in-scope = %d, want 201 (body=%s)", body, cRec.Code, cRec.Body.String())
		}
	}
	// Global/all rejected for restricted caller (403) and unsupported for unrestricted (400).
	{
		cReq := httptest.NewRequest(http.MethodPost, "/api/v1/alerts/snoozes", strings.NewReader(`{"scopeType":"GLOBAL","targetId":1}`)).WithContext(ctx)
		cReq.Header.Set("Content-Type", "application/json")
		cRec := httptest.NewRecorder()
		handleCreateAlertSnooze(Deps{Alerts: svc, ScopeChecker: staticScopeChecker{allowedServer: 10}}).ServeHTTP(cRec, cReq)
		if cRec.Code != http.StatusForbidden {
			t.Fatalf("restricted GLOBAL snooze = %d, want 403", cRec.Code)
		}
	}

	// Cover error branches (invalid JSON, bad path ID, 500 from service).
	errSvc := &snoozeStubAlertsService{
		listErr:   errors.New("db down"),
		createErr: errors.New("db down"),
		getErr:    errors.New("db down"),
		clearErr:  errors.New("db down"),
	}
	eh := newAlertsHandler(auth.RoleAdmin, errSvc)
	if r := doAlertSnoozeReq(eh, http.MethodGet, "/api/v1/alerts/snoozes", ""); r.Code != http.StatusInternalServerError {
		t.Fatalf("GET 500 = %d", r.Code)
	}
	if r := doAlertSnoozeReq(eh, http.MethodPost, "/api/v1/alerts/snoozes", `{bad`); r.Code != http.StatusBadRequest {
		t.Fatalf("POST invalid json = %d", r.Code)
	}
	if r := doAlertSnoozeReq(eh, http.MethodPost, "/api/v1/alerts/snoozes", `{"scopeType":"server","targetId":1}`); r.Code != http.StatusInternalServerError {
		t.Fatalf("POST 500 = %d", r.Code)
	}
	if r := doAlertSnoozeReq(eh, http.MethodDelete, "/api/v1/alerts/snoozes/abc", ""); r.Code != http.StatusNotFound {
		t.Fatalf("DELETE invalid id = %d", r.Code)
	}
	if r := doAlertSnoozeReq(eh, http.MethodDelete, "/api/v1/alerts/snoozes/11", ""); r.Code != http.StatusInternalServerError {
		t.Fatalf("DELETE get 500 = %d", r.Code)
	}
	errSvc.getErr = nil
	if r := doAlertSnoozeReq(eh, http.MethodDelete, "/api/v1/alerts/snoozes/11", ""); r.Code != http.StatusInternalServerError {
		t.Fatalf("DELETE clear 500 = %d", r.Code)
	}
}
