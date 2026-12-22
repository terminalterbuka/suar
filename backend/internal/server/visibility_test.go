package server

import (
	"context"
	"testing"
	"time"

	"suar/internal/audit"
	"suar/internal/database"
)

type spyAuditRecorder struct {
	events []audit.Event
}

func (s *spyAuditRecorder) Insert(_ context.Context, e audit.Event) error {
	s.events = append(s.events, e)
	return nil
}

func TestServerVisibilityServiceRadarAndPolling(t *testing.T) {
	ctx := context.Background()
	db := database.OpenTestDB(t)
	store := NewStore(db)
	svc := NewService(store, nil, nil, nil)
	spy := &spyAuditRecorder{}
	svc.SetAuditWriter(spy)

	// Create visible and hidden servers.
	visible, err := svc.Create(ctx, CreateInput{
		Name:       "vis-01",
		Hostname:   "10.10.0.1",
		Port:       22,
		Username:   "deploy",
		AuthMethod: AuthMethodSSHKey,
	})
	if err != nil {
		t.Fatalf("create visible: %v", err)
	}
	if visible.HiddenFromFleet {
		t.Fatal("expected default HiddenFromFleet=false")
	}

	hidden, err := svc.Create(ctx, CreateInput{
		Name:            "hid-01",
		Hostname:        "10.10.0.2",
		Port:            22,
		Username:        "deploy",
		AuthMethod:      AuthMethodSSHKey,
		HiddenFromFleet: true,
	})
	if err != nil {
		t.Fatalf("create hidden: %v", err)
	}
	if !hidden.HiddenFromFleet {
		t.Fatal("expected HiddenFromFleet=true")
	}

	// Radar snapshot excludes hidden server.
	snap, err := store.LoadRadarSnapshot(ctx, db, NormalizeRadarQuery(RadarQuery{}), time.Now().UTC())
	if err != nil {
		t.Fatalf("LoadRadarSnapshot: %v", err)
	}
	if len(snap.Nodes) != 1 || snap.Nodes[0].ID != visible.ID {
		t.Fatalf("radar nodes = %+v, want only visible server %d", snap.Nodes, visible.ID)
	}

	// Polling ListAfter MUST still return hidden server.
	polled, err := store.ListAfter(ctx, 0, 50)
	if err != nil {
		t.Fatalf("ListAfter: %v", err)
	}
	foundHidden := false
	for _, s := range polled {
		if s.ID == hidden.ID {
			foundHidden = true
		}
	}
	if !foundHidden {
		t.Fatalf("ListAfter did not return hidden server %d", hidden.ID)
	}

	// SetVisibility toggles true -> false and emits audit event.
	actor := int64(42)
	updated, err := svc.SetVisibility(ctx, hidden.ID, false, &actor)
	if err != nil {
		t.Fatalf("SetVisibility(false): %v", err)
	}
	if updated.HiddenFromFleet {
		t.Fatal("expected HiddenFromFleet=false after unhide")
	}
	if len(spy.events) != 1 || spy.events[0].Action != "server.visibility.updated" {
		t.Fatalf("audit events = %+v, want server.visibility.updated", spy.events)
	}

	// Update with HiddenFromFleet=true toggles back.
	wantHidden := true
	reHidden, err := svc.Update(ctx, hidden.ID, UpdateInput{HiddenFromFleet: &wantHidden})
	if err != nil {
		t.Fatalf("Update(hidden=true): %v", err)
	}
	if !reHidden.HiddenFromFleet {
		t.Fatal("expected HiddenFromFleet=true after Update")
	}
}
