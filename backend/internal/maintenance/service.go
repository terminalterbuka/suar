package maintenance

import (
	"context"
	"database/sql"
	"sort"
	"time"

	"suar/internal/auth"
)

// Service coordinates maintenance window CRUD, active status evaluation,
// alert suppression checks, and SLA exclusion interval expansion.
type Service struct {
	store *Store
	now   func() time.Time
}

// NewService creates a maintenance window Service with an optional injectable clock.
func NewService(db *sql.DB, a auditWriter, clock func() time.Time) *Service {
	if clock == nil {
		clock = func() time.Time { return time.Now().UTC() }
	}
	return &Service{
		store: NewStore(db, a, clock),
		now:   clock,
	}
}

// Now returns the current UTC time from the service clock.
func (s *Service) Now() time.Time {
	if s.now != nil {
		return s.now().UTC()
	}
	return time.Now().UTC()
}

// List returns all maintenance windows enriched with computed status metadata.
func (s *Service) List(ctx context.Context) ([]WindowView, error) {
	windows, err := s.store.List(ctx)
	if err != nil {
		return nil, err
	}
	at := s.Now()
	out := make([]WindowView, 0, len(windows))
	for _, w := range windows {
		out = append(out, ToWindowView(w, at))
	}
	return out, nil
}

// Get returns a single maintenance window enriched with computed status metadata.
func (s *Service) Get(ctx context.Context, id int64) (WindowView, error) {
	w, err := s.store.Get(ctx, id)
	if err != nil {
		return WindowView{}, err
	}
	return ToWindowView(w, s.Now()), nil
}

// Create validates, persists, and audits a new maintenance window.
func (s *Service) Create(ctx context.Context, actorID *int64, in UpsertInput) (WindowView, error) {
	w, err := s.store.Create(ctx, actorID, in)
	if err != nil {
		return WindowView{}, err
	}
	return ToWindowView(w, s.Now()), nil
}

// Update validates, updates, and audits an existing maintenance window.
func (s *Service) Update(ctx context.Context, actorID *int64, id int64, in UpsertInput) (WindowView, error) {
	w, err := s.store.Update(ctx, actorID, id, in)
	if err != nil {
		return WindowView{}, err
	}
	return ToWindowView(w, s.Now()), nil
}

// Delete removes a maintenance window and writes a fail-closed audit event.
func (s *Service) Delete(ctx context.Context, actorID *int64, id int64) error {
	return s.store.Delete(ctx, actorID, id)
}

// ActiveWindowsForServer returns currently active enabled windows targeting target at timestamp at.
func (s *Service) ActiveWindowsForServer(ctx context.Context, target ServerTarget, at time.Time, filter ActiveFilter) ([]WindowView, error) {
	windows, err := s.store.ListEnabled(ctx)
	if err != nil {
		return nil, err
	}
	atUTC := at.UTC()
	out := make([]WindowView, 0)
	for _, w := range windows {
		if filter.SuppressAlertsOnly && !w.SuppressAlerts {
			continue
		}
		if filter.ExcludeFromSLAOnly && !w.ExcludeFromSLA {
			continue
		}
		if !MatchesServer(w, target) {
			continue
		}
		active, _, err := IsActiveAt(w, atUTC)
		if err != nil || !active {
			continue
		}
		out = append(out, ToWindowView(w, atUTC))
	}
	return out, nil
}

// SuppressedServerIDs batch-checks which servers in targets are covered by an
// active enabled maintenance window with suppress_alerts = true at timestamp at.
func (s *Service) SuppressedServerIDs(ctx context.Context, targets []ServerTarget, at time.Time) (map[int64]bool, error) {
	res := make(map[int64]bool)
	if len(targets) == 0 {
		return res, nil
	}
	windows, err := s.store.ListEnabled(ctx)
	if err != nil {
		return nil, err
	}
	atUTC := at.UTC()
	var activeSuppress []Window
	for _, w := range windows {
		if !w.SuppressAlerts {
			continue
		}
		active, _, err := IsActiveAt(w, atUTC)
		if err == nil && active {
			activeSuppress = append(activeSuppress, w)
		}
	}
	if len(activeSuppress) == 0 {
		return res, nil
	}
	for _, t := range targets {
		for _, w := range activeSuppress {
			if MatchesServer(w, t) {
				res[t.ServerID] = true
				break
			}
		}
	}
	return res, nil
}

// InMaintenanceByServerIDs batch-checks which serverIDs are currently covered by
// any active enabled maintenance window at timestamp at.
func (s *Service) InMaintenanceByServerIDs(ctx context.Context, serverIDs []int64, at time.Time) (map[int64]bool, error) {
	res := make(map[int64]bool)
	if len(serverIDs) == 0 {
		return res, nil
	}
	windows, err := s.store.ListEnabled(ctx)
	if err != nil {
		return nil, err
	}
	atUTC := at.UTC()
	var activeWindows []Window
	for _, w := range windows {
		active, _, err := IsActiveAt(w, atUTC)
		if err == nil && active {
			activeWindows = append(activeWindows, w)
		}
	}
	if len(activeWindows) == 0 {
		return res, nil
	}
	targets, err := s.store.LoadServerTargets(ctx, serverIDs)
	if err != nil {
		return nil, err
	}
	for _, t := range targets {
		for _, w := range activeWindows {
			if MatchesServer(w, t) {
				res[t.ServerID] = true
				break
			}
		}
	}
	return res, nil
}

// ActiveSummary computes the currently active maintenance windows and the sorted
// deduplicated list of affected server IDs among the provided servers.
func (s *Service) ActiveSummary(ctx context.Context, servers []ServerTarget, at time.Time) (ActiveSummary, error) {
	windows, err := s.store.ListEnabled(ctx)
	if err != nil {
		return ActiveSummary{}, err
	}
	atUTC := at.UTC()
	activeViews := make([]WindowView, 0)
	affectedSet := make(map[int64]struct{})
	for _, w := range windows {
		active, _, err := IsActiveAt(w, atUTC)
		if err != nil || !active {
			continue
		}
		activeViews = append(activeViews, ToWindowView(w, atUTC))
		for _, srv := range servers {
			if MatchesServer(w, srv) {
				affectedSet[srv.ServerID] = struct{}{}
			}
		}
	}
	affectedIDs := make([]int64, 0, len(affectedSet))
	for id := range affectedSet {
		affectedIDs = append(affectedIDs, id)
	}
	sort.Slice(affectedIDs, func(i, j int) bool { return affectedIDs[i] < affectedIDs[j] })
	return ActiveSummary{
		Windows:           activeViews,
		AffectedServerIDs: affectedIDs,
	}, nil
}

// LoadServerTargets exposes batch server target loading for scoped HTTP handlers.
func (s *Service) LoadServerTargets(ctx context.Context, serverIDs []int64) ([]ServerTarget, error) {
	return s.store.LoadServerTargets(ctx, serverIDs)
}

// ListAllServerTargets exposes loading all server targets for unrestricted HTTP handlers.
func (s *Service) ListAllServerTargets(ctx context.Context) ([]ServerTarget, error) {
	return s.store.ListAllServerTargets(ctx)
}

// ListScopedServerTargets loads server targets visible under filter.
func (s *Service) ListScopedServerTargets(ctx context.Context, filter auth.AccessScopeFilter) ([]ServerTarget, error) {
	return s.store.ListScopedServerTargets(ctx, filter)
}

// SLAExclusionIntervals returns sorted, merged UTC intervals where an enabled
// window with exclude_from_sla = true matches target over [rangeStart, rangeEnd].
func (s *Service) SLAExclusionIntervals(ctx context.Context, target ServerTarget, rangeStart, rangeEnd time.Time) ([]Interval, error) {
	windows, err := s.store.ListEnabled(ctx)
	if err != nil {
		return nil, err
	}
	var matching []Window
	for _, w := range windows {
		if !w.ExcludeFromSLA {
			continue
		}
		if MatchesServer(w, target) {
			matching = append(matching, w)
		}
	}
	if len(matching) == 0 {
		return nil, nil
	}
	return ExpandWindows(matching, rangeStart, rangeEnd)
}

// SLAExclusionIntervalsForServer loads group/tag memberships for serverID and
// returns merged SLA exclusion intervals over [rangeStart, rangeEnd].
func (s *Service) SLAExclusionIntervalsForServer(ctx context.Context, serverID int64, rangeStart, rangeEnd time.Time) ([]Interval, error) {
	targets, err := s.store.LoadServerTargets(ctx, []int64{serverID})
	if err != nil {
		return nil, err
	}
	target := ServerTarget{ServerID: serverID}
	if len(targets) > 0 {
		target = targets[0]
	}
	return s.SLAExclusionIntervals(ctx, target, rangeStart, rangeEnd)
}

// IsProbeInMaintenance reports whether any enabled maintenance window with
// exclude_from_sla = true is active at timestamp at and covers a probe attached
// to serverID or groupID (or a global probe when both are nil).
func (s *Service) IsProbeInMaintenance(ctx context.Context, serverID, groupID *int64, at time.Time) (bool, error) {
	return s.isProbeCoveredByMaintenance(ctx, serverID, groupID, at, false)
}

// IsProbeAlertSuppressed reports whether any enabled maintenance window with
// suppress_alerts = true is active at timestamp at and covers a probe attached
// to serverID or groupID (or a global probe when both are nil).
func (s *Service) IsProbeAlertSuppressed(ctx context.Context, serverID, groupID *int64, at time.Time) (bool, error) {
	return s.isProbeCoveredByMaintenance(ctx, serverID, groupID, at, true)
}

func (s *Service) isProbeCoveredByMaintenance(ctx context.Context, serverID, groupID *int64, at time.Time, checkSuppressAlerts bool) (bool, error) {
	if s == nil || s.store == nil {
		return false, nil
	}
	windows, err := s.store.ListEnabled(ctx)
	if err != nil {
		return false, err
	}
	atUTC := at.UTC()
	var active []Window
	for _, w := range windows {
		if checkSuppressAlerts {
			if !w.SuppressAlerts {
				continue
			}
		} else if !w.ExcludeFromSLA {
			continue
		}
		ok, _, err := IsActiveAt(w, atUTC)
		if err != nil || !ok {
			continue
		}
		if w.TargetType == TargetTypeAll {
			return true, nil
		}
		active = append(active, w)
	}
	if len(active) == 0 {
		return false, nil
	}
	if serverID != nil {
		targets, err := s.store.LoadServerTargets(ctx, []int64{*serverID})
		if err != nil {
			return false, err
		}
		target := ServerTarget{ServerID: *serverID}
		if len(targets) > 0 {
			target = targets[0]
		}
		for _, w := range active {
			if MatchesServer(w, target) {
				return true, nil
			}
		}
		return false, nil
	}
	if groupID != nil {
		for _, w := range active {
			if w.TargetType == TargetTypeGroup && w.TargetID != nil && *w.TargetID == *groupID {
				return true, nil
			}
		}
	}
	return false, nil
}
