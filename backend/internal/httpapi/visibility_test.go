package httpapi

import (
	"encoding/json"
	"net/http"
	"strconv"
	"testing"

	"suar/internal/auth"
)

func TestServerVisibilityEndpoint(t *testing.T) {
	f := newServersFixture(t, auth.RoleAdmin)

	rec := f.do(t, http.MethodPost, "/api/v1/servers",
		`{"name":"vis-api-01","hostname":"10.20.0.1","port":22,"username":"deploy","authMethod":"ssh_key"}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var created struct {
		ID              int64 `json:"id"`
		HiddenFromFleet bool  `json:"hiddenFromFleet"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatalf("decode create: %v", err)
	}
	if created.HiddenFromFleet {
		t.Fatal("expected default hiddenFromFleet=false")
	}

	path := "/api/v1/servers/" + strconv.FormatInt(created.ID, 10) + "/visibility"

	// Viewer without servers.update gets 403.
	f.auth.loginUser.Role = auth.RoleViewer
	forbidRec := f.do(t, http.MethodPatch, path, `{"hiddenFromFleet":true}`)
	if forbidRec.Code != http.StatusForbidden {
		t.Fatalf("viewer PATCH visibility status = %d, want 403", forbidRec.Code)
	}

	// Admin missing hiddenFromFleet field gets 400.
	f.auth.loginUser.Role = auth.RoleAdmin
	badRec := f.do(t, http.MethodPatch, path, `{}`)
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("missing field status = %d, want 400", badRec.Code)
	}

	// Admin toggles hiddenFromFleet true -> false.
	for _, want := range []bool{true, false} {
		payload, _ := json.Marshal(map[string]bool{"hiddenFromFleet": want})
		toggleRec := f.do(t, http.MethodPatch, path, string(payload))
		if toggleRec.Code != http.StatusOK {
			t.Fatalf("toggle(%v) status = %d, body = %s", want, toggleRec.Code, toggleRec.Body.String())
		}
		var resp struct {
			HiddenFromFleet bool `json:"hiddenFromFleet"`
		}
		if err := json.Unmarshal(toggleRec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("decode toggle: %v", err)
		}
		if resp.HiddenFromFleet != want {
			t.Fatalf("hiddenFromFleet = %v, want %v", resp.HiddenFromFleet, want)
		}
	}
}
