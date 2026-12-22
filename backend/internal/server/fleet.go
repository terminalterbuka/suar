// Fleet read-model contracts. These types are shared by the store, the
// service and the HTTP layer; no ciphertext or raw collector output crosses
// this boundary.
package server

import (
	"errors"
	"fmt"
	"math"
	"strings"
	"time"
	"unicode/utf8"
)

// Freshness is independent of operational health: a stale snapshot keeps the
// last stored status.
type Freshness string

const (
	FreshnessUnknown Freshness = "unknown"
	FreshnessFresh   Freshness = "fresh"
	FreshnessStale   Freshness = "stale"
)

const (
	HealthAll      = "all"
	HealthOnline   = "online"
	HealthDegraded = "degraded"
	HealthOffline  = "offline"
	HealthUnknown  = "unknown"

	FreshnessAll  = "all"
	SortName      = "name"
	SortID        = "id"
	SortHealth    = "health"
	SortCheckedAt = "checkedAt"
	DirAsc        = "asc"
	DirDesc       = "desc"

	DefaultPage         = 1
	DefaultPageSize     = 25
	MaxPageSize         = 100
	MaxPage             = 100000
	MaxQueryRunes       = 128
	FleetHeartbeatLimit = 24
)

var (
	ErrInvalidFleetQuery = errors.New("invalid fleet query")
	healthValues         = map[string]struct{}{HealthAll: {}, HealthOnline: {}, HealthDegraded: {}, HealthOffline: {}, HealthUnknown: {}}
	freshnessValues      = map[string]struct{}{FreshnessAll: {}, string(FreshnessFresh): {}, string(FreshnessStale): {}, string(FreshnessUnknown): {}}
	sortValues           = map[string]struct{}{SortName: {}, SortID: {}, SortHealth: {}, SortCheckedAt: {}}
	dirValues            = map[string]struct{}{DirAsc: {}, DirDesc: {}}
)

// StaleCutoff returns the inclusive timestamp at or before which a snapshot
// counts as stale. Both now and the result are truncated to UTC seconds so
// the Go classification and the SQL cutoff agree on stored RFC3339 seconds.
func StaleCutoff(now time.Time, staleAfter time.Duration) time.Time {
	return now.UTC().Truncate(time.Second).Add(-staleAfter).UTC().Truncate(time.Second)
}

// FreshnessOf classifies one snapshot. A future checkedAt is fresh, never
// stale, so clock skew cannot make a healthy server look stale.
func FreshnessOf(s *MonitoringSnapshot, now time.Time, staleAfter time.Duration) Freshness {
	if s == nil || s.CheckedAt == nil || *s.CheckedAt == (time.Time{}) {
		return FreshnessUnknown
	}
	checked := s.CheckedAt.UTC().Truncate(time.Second)
	base := now.UTC().Truncate(time.Second)
	age := base.Sub(checked)
	if age < 0 || age < staleAfter {
		return FreshnessFresh
	}
	return FreshnessStale
}

// FleetQuery is the validated, transport-independent fleet query.
type FleetQuery struct {
	Q         string
	GroupID   int64
	TagID     int64
	Health    string
	Freshness string
	Sort      string
	Dir       string
	Page      int
	PageSize  int
}

func ValidateFleetQuery(q FleetQuery) error {
	if utf8.RuneCountInString(q.Q) > MaxQueryRunes {
		return fmt.Errorf("%w: q too long", ErrInvalidFleetQuery)
	}
	if q.GroupID < 0 || q.TagID < 0 {
		return fmt.Errorf("%w: negative membership id", ErrInvalidFleetQuery)
	}
	if _, ok := healthValues[q.Health]; !ok {
		return fmt.Errorf("%w: invalid health", ErrInvalidFleetQuery)
	}
	if _, ok := freshnessValues[q.Freshness]; !ok {
		return fmt.Errorf("%w: invalid freshness", ErrInvalidFleetQuery)
	}
	if _, ok := sortValues[q.Sort]; !ok {
		return fmt.Errorf("%w: invalid sort", ErrInvalidFleetQuery)
	}
	if _, ok := dirValues[q.Dir]; !ok {
		return fmt.Errorf("%w: invalid dir", ErrInvalidFleetQuery)
	}
	if q.Page < 1 || q.Page > MaxPage {
		return fmt.Errorf("%w: invalid page", ErrInvalidFleetQuery)
	}
	if q.PageSize < 1 || q.PageSize > MaxPageSize {
		return fmt.Errorf("%w: invalid pageSize", ErrInvalidFleetQuery)
	}
	return nil
}

// NormalizeFleetQuery fills defaults and trims the search term. Validation
// runs afterwards so callers can supply partial queries in tests.
func NormalizeFleetQuery(q FleetQuery) FleetQuery {
	q.Q = strings.TrimSpace(q.Q)
	if q.Health == "" {
		q.Health = HealthAll
	}
	if q.Freshness == "" {
		q.Freshness = FreshnessAll
	}
	if q.Sort == "" {
		q.Sort = SortName
	}
	if q.Dir == "" {
		q.Dir = DirAsc
	}
	if q.Page == 0 {
		q.Page = DefaultPage
	}
	if q.PageSize == 0 {
		q.PageSize = DefaultPageSize
	}
	return q
}

// OrgRef is the safe projection of a group or tag.
type OrgRef struct {
	ID   int64
	Name string
}

// FleetHeartbeat is one recent polling sample for a fleet row's uptime strip.
type FleetHeartbeat struct {
	RecordedAt time.Time
	Status     string
}

// ComputeUptimePercent returns the percentage of online or degraded samples
// rounded to 1 decimal place, or nil when no samples exist.
func ComputeUptimePercent(samples []FleetHeartbeat) *float64 {
	if len(samples) == 0 {
		return nil
	}
	var up int
	for _, sample := range samples {
		if sample.Status == HealthOnline || sample.Status == HealthDegraded {
			up++
		}
	}
	pct := math.Round((float64(up)/float64(len(samples)))*1000) / 10
	return &pct
}

// FleetRow is the light fleet row. Collector summaries and credential status
// are deliberately absent.
type FleetRow struct {
	ID                int64
	Name              string
	Hostname          string
	Port              int
	Username          string
	AuthMethod        string
	Status            string
	HostKeyStatus     string
	JumpHostID        *int64
	JumpHostName      *string
	HiddenFromFleet   bool
	OS                *string
	Architecture      *string
	RemoteHostname    *string
	Groups            []OrgRef
	Tags              []OrgRef
	Health            string
	Freshness         Freshness
	CheckedAt         *time.Time
	LastSuccessAt     *time.Time
	LatencyMS         *int64
	CPUPercent        *float64
	MemoryUsedPercent *float64
	Load1             *float64
	DiskUsedPercent   *float64
	PendingUpdates    *int
	SecurityUpdates   *int
	RebootRequired    *bool
	PackageManager    *string
	PowerMode         string
	IdleWatts         *float64
	MaxWatts          *float64
	PowerWatts        *float64
	PowerSource       *string
	TempCPUC          *float64
	TempMaxC          *float64
	EnergyKWh24h      *float64
	EnergyKWh7d       *float64
	EnergyKWh30d      *float64
	ErrorCode         *string
	UptimePercent     *float64
	Heartbeats        []FleetHeartbeat
	// Snapshot carries the same-row monitoring values needed to compute
	// metric validity with the shared evaluator; it is not serialized.
	Snapshot *MonitoringSnapshot
}

type FleetSummary struct {
	Total             int64
	Online            int64
	Degraded          int64
	Offline           int64
	Unknown           int64
	Stale             int64
	TotalPowerWatts   *float64
	TotalEnergyKWh24h *float64
	TotalEnergyKWh7d  *float64
	TotalEnergyKWh30d *float64
}

type FleetPagination struct {
	Page       int
	PageSize   int
	Total      int64
	TotalPages int
}

type FleetPage struct {
	Summary    FleetSummary
	Servers    []FleetRow
	Pagination FleetPagination
}

// ServerOverview is the detail projection: it carries organization names and
// a compact monitoring summary without reusing the fleet row shape.
type ServerOverview struct {
	ID                int64
	Name              string
	Hostname          string
	Port              int
	Username          string
	AuthMethod        string
	CredentialStatus  string
	HostKeyStatus     string
	Status            string
	OS                *string
	Kernel            *string
	Architecture      *string
	RemoteHostname    *string
	LastTestedAt      *time.Time
	CreatedAt         time.Time
	UpdatedAt         time.Time
	Groups            []OrgRef
	Tags              []OrgRef
	Health            string
	Freshness         Freshness
	CheckedAt         *time.Time
	LastSuccessAt     *time.Time
	LatencyMS         *int64
	CPUPercent        *float64
	MemoryUsedPercent *float64
	PendingUpdates    *int
	SecurityUpdates   *int
	RebootRequired    *bool
	PackageManager    *string
	PowerMode         string
	IdleWatts         *float64
	MaxWatts          *float64
	PowerWatts        *float64
	PowerSource       *string
	TempCPUC          *float64
	TempMaxC          *float64
	EnergyKWh24h      *float64
	EnergyKWh7d       *float64
	EnergyKWh30d      *float64
	ErrorCode         *string
	StaleAfter        time.Duration
}

// MonitoringView is the full latest snapshot projection plus freshness.
type MonitoringView struct {
	ServerID   int64
	Freshness  Freshness
	StaleAfter time.Duration
	Snapshot   *MonitoringSnapshot
}
