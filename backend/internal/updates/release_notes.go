// Package updates provides the embedded offline "What's New" release notes
// catalog, pure-Go semver comparison, and an admin-only cached GitHub release
// update checker.
package updates

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"strings"
)

//go:embed release_notes.json
var embeddedReleaseNotes []byte

// ReleaseHighlight describes a single plain-text highlight item in a release.
type ReleaseHighlight struct {
	Category string `json:"category"`
	Text     string `json:"text"`
}

// ReleaseEntry describes one shipped Suar version in the embedded catalog.
type ReleaseEntry struct {
	Version    string             `json:"version"`
	Date       string             `json:"date"`
	Title      string             `json:"title"`
	Highlights []ReleaseHighlight `json:"highlights"`
}

// ReleaseNotesResponse is the payload returned by GET /api/v1/system/release-notes.
type ReleaseNotesResponse struct {
	CurrentVersion  string         `json:"currentVersion"`
	LastSeenVersion string         `json:"lastSeenVersion"`
	HasUnseen       bool           `json:"hasUnseen"`
	Current         *ReleaseEntry  `json:"current,omitempty"`
	Releases        []ReleaseEntry `json:"releases"`
}

// Catalog holds the immutable, embedded offline release notes entries.
type Catalog struct {
	releases []ReleaseEntry
}

// NewCatalog parses the embedded release_notes.json catalog.
func NewCatalog() (*Catalog, error) {
	return NewCatalogFromJSON(embeddedReleaseNotes)
}

// NewCatalogFromJSON parses a release notes JSON payload into a Catalog.
func NewCatalogFromJSON(data []byte) (*Catalog, error) {
	var entries []ReleaseEntry
	if err := json.Unmarshal(data, &entries); err != nil {
		return nil, fmt.Errorf("parse release notes catalog: %w", err)
	}
	if entries == nil {
		entries = make([]ReleaseEntry, 0)
	}
	return &Catalog{releases: entries}, nil
}

// NormalizeVersion strips whitespace and an optional leading "v" prefix.
func NormalizeVersion(v string) string {
	return strings.TrimPrefix(strings.TrimSpace(v), "v")
}

// Releases returns a defensive copy of all embedded release entries.
func (c *Catalog) Releases() []ReleaseEntry {
	if c == nil || len(c.releases) == 0 {
		return make([]ReleaseEntry, 0)
	}
	out := make([]ReleaseEntry, len(c.releases))
	for i, r := range c.releases {
		cp := r
		if len(r.Highlights) > 0 {
			cp.Highlights = make([]ReleaseHighlight, len(r.Highlights))
			copy(cp.Highlights, r.Highlights)
		} else {
			cp.Highlights = make([]ReleaseHighlight, 0)
		}
		out[i] = cp
	}
	return out
}

// BuildReleaseNotesResponse builds the API payload for a user given the running
// application version and the user's persisted last_seen_version.
func (c *Catalog) BuildReleaseNotesResponse(currentVersion, lastSeenVersion string) ReleaseNotesResponse {
	normCurrent := NormalizeVersion(currentVersion)
	normLastSeen := NormalizeVersion(lastSeenVersion)

	releases := c.Releases()
	var current *ReleaseEntry
	for i := range releases {
		if NormalizeVersion(releases[i].Version) == normCurrent && normCurrent != "" {
			entry := releases[i]
			current = &entry
			break
		}
	}

	hasUnseen := current != nil && normLastSeen != normCurrent
	return ReleaseNotesResponse{
		CurrentVersion:  normCurrent,
		LastSeenVersion: normLastSeen,
		HasUnseen:       hasUnseen,
		Current:         current,
		Releases:        releases,
	}
}
