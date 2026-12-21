package server

import (
	"context"
	"slices"
	"testing"

	"suar/internal/database"
)

func TestCompareNatural(t *testing.T) {
	ips := []string{
		"10.8.50.16",
		"10.8.50.2",
		"10.8.50.34",
		"10.8.50.35",
		"10.8.50.4",
		"10.8.50.42",
		"10.8.50.50",
		"10.8.50.51",
	}
	wantIPs := []string{
		"10.8.50.2",
		"10.8.50.4",
		"10.8.50.16",
		"10.8.50.34",
		"10.8.50.35",
		"10.8.50.42",
		"10.8.50.50",
		"10.8.50.51",
	}
	slices.SortFunc(ips, CompareNatural)
	if !slices.Equal(ips, wantIPs) {
		t.Fatalf("natural IP sort = %v, want %v", ips, wantIPs)
	}

	hosts := []string{"web-10", "web-2", "web-1", "app-02", "app-1"}
	wantHosts := []string{"app-1", "app-02", "web-1", "web-2", "web-10"}
	slices.SortFunc(hosts, CompareNatural)
	if !slices.Equal(hosts, wantHosts) {
		t.Fatalf("natural host sort = %v, want %v", hosts, wantHosts)
	}
}

func TestNaturalSortSQLInListAndFleet(t *testing.T) {
	db := database.OpenTestDB(t)
	store := NewStore(db)
	ctx := context.Background()

	names := []string{
		"10.8.50.16",
		"10.8.50.2",
		"10.8.50.34",
		"10.8.50.35",
		"10.8.50.4",
		"10.8.50.42",
		"10.8.50.50",
		"10.8.50.51",
		"web-10",
		"web-2",
		"web-1",
	}
	for _, n := range names {
		if _, err := store.Create(ctx, nil, Server{
			Name: n, Hostname: n, Port: 22,
			Username: "deploy", AuthMethod: AuthMethodPassword, Status: StatusUnknown,
		}); err != nil {
			t.Fatalf("create %s: %v", n, err)
		}
	}

	listed, err := store.List(ctx)
	if err != nil {
		t.Fatalf("store.List failed: %v", err)
	}
	got := make([]string, 0, len(listed))
	for _, s := range listed {
		got = append(got, s.Name)
	}
	wantAsc := []string{
		"10.8.50.2",
		"10.8.50.4",
		"10.8.50.16",
		"10.8.50.34",
		"10.8.50.35",
		"10.8.50.42",
		"10.8.50.50",
		"10.8.50.51",
		"web-1",
		"web-2",
		"web-10",
	}
	if !slices.Equal(got, wantAsc) {
		t.Fatalf("store.List order = %v, want %v", got, wantAsc)
	}

	fleetSvc := NewFleetService(store, nil, 2*60*1e9)
	pageDesc, err := fleetSvc.Overview(ctx, FleetQuery{Sort: SortName, Dir: DirDesc, Page: 1, PageSize: 50})
	if err != nil {
		t.Fatalf("fleetSvc.Overview DESC failed: %v", err)
	}
	gotDesc := make([]string, 0, len(pageDesc.Servers))
	for _, s := range pageDesc.Servers {
		gotDesc = append(gotDesc, s.Name)
	}
	wantDesc := slices.Clone(wantAsc)
	slices.Reverse(wantDesc)
	if !slices.Equal(gotDesc, wantDesc) {
		t.Fatalf("fleet DESC order = %v, want %v", gotDesc, wantDesc)
	}
}
