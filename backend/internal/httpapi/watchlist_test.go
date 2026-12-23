package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"suar/internal/auth"
	"suar/internal/watchlist"
)

type fakeWatchlistService struct {
	serverWL watchlist.ServerWatchlist
	groupWL  watchlist.GroupWatchlist
	sums     map[int64]watchlist.ServiceSummary
}

func (f *fakeWatchlistService) GetServerWatchlist(_ context.Context, serverID int64) (watchlist.ServerWatchlist, error) {
	if serverID == 999 {
		return watchlist.ServerWatchlist{}, watchlist.ErrTargetNotFound
	}
	res := f.serverWL
	res.ServerID = serverID
	return res, nil
}

func (f *fakeWatchlistService) ReplaceServerWatchlist(_ context.Context, serverID int64, mode string, items []watchlist.WatchlistItem, _ *int64) (watchlist.ServerWatchlist, error) {
	if serverID == 999 {
		return watchlist.ServerWatchlist{}, watchlist.ErrTargetNotFound
	}
	if err := watchlist.ValidateMode(mode); err != nil {
		return watchlist.ServerWatchlist{}, err
	}
	valid, err := watchlist.ValidateItems(items)
	if err != nil {
		return watchlist.ServerWatchlist{}, err
	}
	f.serverWL = watchlist.ServerWatchlist{
		ServerID:       serverID,
		WatchlistMode:  mode,
		ServerItems:    valid,
		EffectiveItems: valid,
		Statuses:       []watchlist.ServiceStatus{},
	}
	return f.serverWL, nil
}

func (f *fakeWatchlistService) GetGroupWatchlist(_ context.Context, groupID int64) (watchlist.GroupWatchlist, error) {
	if groupID == 999 {
		return watchlist.GroupWatchlist{}, watchlist.ErrTargetNotFound
	}
	res := f.groupWL
	res.GroupID = groupID
	return res, nil
}

func (f *fakeWatchlistService) ReplaceGroupWatchlist(_ context.Context, groupID int64, items []watchlist.WatchlistItem, _ *int64) (watchlist.GroupWatchlist, error) {
	if groupID == 999 {
		return watchlist.GroupWatchlist{}, watchlist.ErrTargetNotFound
	}
	valid, err := watchlist.ValidateItems(items)
	if err != nil {
		return watchlist.GroupWatchlist{}, err
	}
	f.groupWL = watchlist.GroupWatchlist{GroupID: groupID, Items: valid}
	return f.groupWL, nil
}

func (f *fakeWatchlistService) LoadServiceSummaries(_ context.Context, _ []int64) (map[int64]watchlist.ServiceSummary, error) {
	return f.sums, nil
}

func newWatchlistHandler(role auth.Role, svc WatchlistService) http.Handler {
	var buf bytes.Buffer
	return NewHandler(Deps{
		Log:       slog.New(slog.NewTextHandler(&buf, nil)),
		Auth:      &fakeAuth{loginUser: auth.Identity{ID: 1, Username: "tester", Role: role}},
		Watchlist: svc,
	})
}

func doWLReq(h http.Handler, method, target, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: "valid-token"})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestWatchlistHTTPEndpoints(t *testing.T) {
	svc := &fakeWatchlistService{}
	admin := newWatchlistHandler(auth.RoleAdmin, svc)
	viewer := newWatchlistHandler(auth.RoleViewer, svc)

	// PUT valid server watchlist -> 200
	rec := doWLReq(admin, http.MethodPut, "/api/v1/servers/1/watchlist",
		`{"watchlistMode":"override","items":[{"runtime":"systemd","unitName":"nginx.service","displayName":"Nginx","enabled":true}]}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT server watchlist = %d, body = %s", rec.Code, rec.Body.String())
	}
	var gotServer watchlist.ServerWatchlist
	if err := json.Unmarshal(rec.Body.Bytes(), &gotServer); err != nil {
		t.Fatal(err)
	}
	if gotServer.WatchlistMode != watchlist.ModeOverride || len(gotServer.ServerItems) != 1 {
		t.Fatalf("unexpected server watchlist: %+v", gotServer)
	}

	// GET server watchlist -> 200
	getSrv := doWLReq(admin, http.MethodGet, "/api/v1/servers/1/watchlist", "")
	if getSrv.Code != http.StatusOK {
		t.Fatalf("GET server watchlist = %d", getSrv.Code)
	}

	// PUT dangerous unitName -> 400
	badUnit := doWLReq(admin, http.MethodPut, "/api/v1/servers/1/watchlist",
		`{"watchlistMode":"inherit","items":[{"runtime":"systemd","unitName":"nginx;id","enabled":true}]}`)
	if badUnit.Code != http.StatusBadRequest {
		t.Fatalf("dangerous unitName status = %d, want 400", badUnit.Code)
	}

	// PUT invalid mode -> 400
	badMode := doWLReq(admin, http.MethodPut, "/api/v1/servers/1/watchlist",
		`{"watchlistMode":"custom","items":[]}`)
	if badMode.Code != http.StatusBadRequest {
		t.Fatalf("invalid mode status = %d, want 400", badMode.Code)
	}

	// PUT missing server -> 404
	nfSrv := doWLReq(admin, http.MethodPut, "/api/v1/servers/999/watchlist",
		`{"watchlistMode":"inherit","items":[]}`)
	if nfSrv.Code != http.StatusNotFound {
		t.Fatalf("missing server status = %d, want 404", nfSrv.Code)
	}

	// Viewer cannot PUT server or group watchlist -> 403
	if v := doWLReq(viewer, http.MethodPut, "/api/v1/servers/1/watchlist", `{"watchlistMode":"inherit","items":[]}`); v.Code != http.StatusForbidden {
		t.Fatalf("viewer PUT server = %d, want 403", v.Code)
	}
	if v := doWLReq(viewer, http.MethodPut, "/api/v1/groups/1/watchlist", `{"items":[]}`); v.Code != http.StatusForbidden {
		t.Fatalf("viewer PUT group = %d, want 403", v.Code)
	}

	// PUT valid group watchlist -> 200
	gPut := doWLReq(admin, http.MethodPut, "/api/v1/groups/2/watchlist",
		`{"items":[{"runtime":"docker","unitName":"redis","displayName":"Redis","enabled":true}]}`)
	if gPut.Code != http.StatusOK {
		t.Fatalf("PUT group watchlist = %d, body = %s", gPut.Code, gPut.Body.String())
	}

	// GET group watchlist -> 200, missing -> 404
	if gGet := doWLReq(admin, http.MethodGet, "/api/v1/groups/2/watchlist", ""); gGet.Code != http.StatusOK {
		t.Fatalf("GET group watchlist = %d, want 200", gGet.Code)
	}
	if gNF := doWLReq(admin, http.MethodGet, "/api/v1/groups/999/watchlist", ""); gNF.Code != http.StatusNotFound {
		t.Fatalf("GET missing group = %d, want 404", gNF.Code)
	}

	// Invalid IDs, invalid JSON, and 500 error branch.
	if r := doWLReq(admin, http.MethodGet, "/api/v1/servers/abc/watchlist", ""); r.Code != http.StatusNotFound {
		t.Fatalf("GET invalid server id = %d, want 404", r.Code)
	}
	if r := doWLReq(admin, http.MethodPut, "/api/v1/servers/abc/watchlist", `{}`); r.Code != http.StatusNotFound {
		t.Fatalf("PUT invalid server id = %d, want 404", r.Code)
	}
	if r := doWLReq(admin, http.MethodPut, "/api/v1/servers/1/watchlist", `{bad`); r.Code != http.StatusBadRequest {
		t.Fatalf("PUT invalid json server = %d, want 400", r.Code)
	}
	if r := doWLReq(admin, http.MethodGet, "/api/v1/groups/abc/watchlist", ""); r.Code != http.StatusNotFound {
		t.Fatalf("GET invalid group id = %d, want 404", r.Code)
	}
	if r := doWLReq(admin, http.MethodPut, "/api/v1/groups/abc/watchlist", `{}`); r.Code != http.StatusNotFound {
		t.Fatalf("PUT invalid group id = %d, want 404", r.Code)
	}
	if r := doWLReq(admin, http.MethodPut, "/api/v1/groups/2/watchlist", `{bad`); r.Code != http.StatusBadRequest {
		t.Fatalf("PUT invalid json group = %d, want 400", r.Code)
	}
	if !writeWatchlistError(httptest.NewRecorder(), Deps{Log: slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil))}, "boom", errors.New("boom")) {
		t.Fatal("expected writeWatchlistError to return true for generic error")
	}
}
