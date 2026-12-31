package updates

import (
	"strings"
	"testing"
)

func TestEmbeddedReleaseNotesCatalogIntegrity(t *testing.T) {
	cat, err := NewCatalog()
	if err != nil {
		t.Fatalf("NewCatalog: %v", err)
	}
	releases := cat.Releases()
	if len(releases) < 2 {
		t.Fatalf("expected at least 2 embedded releases, got %d", len(releases))
	}
	if releases[0].Version != "3.4.0" {
		t.Fatalf("latest embedded release = %q, want 3.4.0", releases[0].Version)
	}
	for _, r := range releases {
		if strings.TrimSpace(r.Version) == "" || strings.TrimSpace(r.Date) == "" || strings.TrimSpace(r.Title) == "" {
			t.Fatalf("release entry missing required metadata: %+v", r)
		}
		if len(r.Highlights) == 0 {
			t.Fatalf("release %s has no highlights", r.Version)
		}
		if strings.ContainsAny(r.Title, "<>") {
			t.Fatalf("HTML characters forbidden in title of %s: %q", r.Version, r.Title)
		}
		for _, h := range r.Highlights {
			if strings.TrimSpace(h.Category) == "" || strings.TrimSpace(h.Text) == "" {
				t.Fatalf("highlight missing category/text in %s: %+v", r.Version, h)
			}
			if strings.ContainsAny(h.Category+h.Text, "<>") {
				t.Fatalf("HTML characters forbidden in highlight of %s: %+v", r.Version, h)
			}
		}
	}

	if _, err := NewCatalogFromJSON([]byte("{invalid")); err == nil {
		t.Fatal("expected error for invalid JSON")
	}
	emptyCat, err := NewCatalogFromJSON([]byte("null"))
	if err != nil || len(emptyCat.Releases()) != 0 {
		t.Fatalf("null JSON catalog = len:%d err:%v, want 0/nil", len(emptyCat.Releases()), err)
	}
	var nilCat *Catalog
	if len(nilCat.Releases()) != 0 {
		t.Fatal("nil catalog Releases must be empty")
	}
}

func TestBuildReleaseNotesResponse(t *testing.T) {
	cat, err := NewCatalog()
	if err != nil {
		t.Fatalf("NewCatalog: %v", err)
	}

	// Empty lastSeenVersion (upgraded user without prefs row) -> hasUnseen = true.
	resp := cat.BuildReleaseNotesResponse("v2.8.1", "")
	if resp.CurrentVersion != "2.8.1" || resp.LastSeenVersion != "" || !resp.HasUnseen || resp.Current == nil {
		t.Fatalf("unseen empty lastSeen = %+v, want hasUnseen=true current!=nil", resp)
	}

	// Older lastSeenVersion -> hasUnseen = true.
	resp = cat.BuildReleaseNotesResponse("2.8.1", "2.8.0")
	if !resp.HasUnseen || resp.LastSeenVersion != "2.8.0" {
		t.Fatalf("older lastSeen = %+v, want hasUnseen=true", resp)
	}

	// Matching lastSeenVersion (fresh install or already acknowledged) -> hasUnseen = false.
	resp = cat.BuildReleaseNotesResponse("2.8.1", "v2.8.1")
	if resp.HasUnseen {
		t.Fatalf("matching lastSeen = %+v, want hasUnseen=false", resp)
	}

	// Unknown current version (e.g. "dev") -> current=nil, hasUnseen=false.
	resp = cat.BuildReleaseNotesResponse("dev", "")
	if resp.HasUnseen || resp.Current != nil {
		t.Fatalf("unknown current version = %+v, want hasUnseen=false current=nil", resp)
	}
}
