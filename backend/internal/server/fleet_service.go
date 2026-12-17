// FleetService orchestrates read-only fleet queries under one bounded read
// transaction. It never performs SSH work or writes audit events.
package server

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

type credentialStater interface {
	CredentialStatus(s Server) string
}

type FleetService struct {
	store       *Store
	credentials credentialStater
	staleAfter  time.Duration
	now         func() time.Time
}

func NewFleetService(store *Store, credentials credentialStater, staleAfter time.Duration) *FleetService {
	return &FleetService{
		store:       store,
		credentials: credentials,
		staleAfter:  staleAfter,
		now:         time.Now,
	}
}

// SetClock replaces the time source (tests only).
func (s *FleetService) SetClock(now func() time.Time) { s.now = now }

func (s *FleetService) withRead(ctx context.Context, fn func(dbExecer) error) error {
	tx, err := s.store.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return fmt.Errorf("begin fleet read: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := fn(tx); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit fleet read: %w", err)
	}
	return nil
}

func (s *FleetService) clock() time.Time {
	return s.now().UTC().Truncate(time.Second)
}

func getServerExec(ctx context.Context, exec dbExecer, id int64) (Server, error) {
	srv, err := scanServer(exec.QueryRowContext(ctx,
		`SELECT `+serverColumns+serverFrom+` WHERE s.id = $1`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return Server{}, ErrNoServer
	}
	return srv, err
}

func hostKeyStatus(srv Server) string {
	if srv.IsTrusted() {
		return HostKeyTrusted
	}
	return HostKeyUntrusted
}

func healthOf(snapshot *MonitoringSnapshot) string {
	if snapshot == nil || snapshot.OperationalStatus == "" {
		return HealthUnknown
	}
	return snapshot.OperationalStatus
}

func (s *FleetService) Overview(ctx context.Context, q FleetQuery) (FleetPage, error) {
	q = NormalizeFleetQuery(q)
	if err := ValidateFleetQuery(q); err != nil {
		return FleetPage{}, err
	}
	now := s.clock()
	cutoff := StaleCutoff(now, s.staleAfter).UTC()
	var page FleetPage
	err := s.withRead(ctx, func(exec dbExecer) error {
		total, err := s.store.CountFleet(ctx, exec, q, cutoff)
		if err != nil {
			return err
		}
		summary, err := s.store.SummarizeFleet(ctx, exec, q, cutoff)
		if err != nil {
			return err
		}
		if summary.Total != total {
			return fmt.Errorf("fleet count/summary mismatch: %d vs %d", total, summary.Total)
		}
		summary.TotalEnergyKWh24h, summary.TotalEnergyKWh7d, summary.TotalEnergyKWh30d, err = s.store.SummarizeFleetEnergy(ctx, exec, q, cutoff, now)
		if err != nil {
			return err
		}
		rows, err := s.store.ListFleet(ctx, exec, q, cutoff, now, s.staleAfter)
		if err != nil {
			return err
		}
		if err := s.store.LoadFleetMemberships(ctx, exec, rows); err != nil {
			return err
		}
		if err := s.store.LoadFleetHeartbeats(ctx, exec, rows); err != nil {
			return err
		}
		if err := s.store.LoadFleetEnergy(ctx, exec, rows, now); err != nil {
			return err
		}
		totalPages := 0
		if total > 0 {
			totalPages = int((total + int64(q.PageSize) - 1) / int64(q.PageSize))
		}
		page = FleetPage{
			Summary: summary,
			Servers: rows,
			Pagination: FleetPagination{
				Page: q.Page, PageSize: q.PageSize, Total: total, TotalPages: totalPages,
			},
		}
		return nil
	})
	return page, err
}

func (s *FleetService) ServerOverview(ctx context.Context, id int64) (ServerOverview, error) {
	if id <= 0 {
		return ServerOverview{}, fmt.Errorf("%w: invalid server id", ErrInvalid)
	}
	now := s.clock()
	var out ServerOverview
	var srv Server
	err := s.withRead(ctx, func(exec dbExecer) error {
		var err error
		srv, err = getServerExec(ctx, exec, id)
		if err != nil {
			return err
		}
		snap, err := s.store.getMonitoringSnapshotExec(ctx, exec, id)
		var snapshot *MonitoringSnapshot
		switch {
		case errors.Is(err, ErrNoSnapshot):
		case err != nil:
			return err
		default:
			snapshot = &snap
		}
		groups, tags, err := s.store.ServerOrgRefs(ctx, exec, id)
		if err != nil {
			return err
		}
		out = ServerOverview{
			ID: srv.ID, Name: srv.Name, Hostname: srv.Hostname, Port: srv.Port,
			Username: srv.Username, AuthMethod: srv.AuthMethod,
			PowerMode: srv.PowerMode, IdleWatts: srv.IdleWatts, MaxWatts: srv.MaxWatts,
			HostKeyStatus: hostKeyStatus(srv), Status: srv.Status,
			OS: stringOrNil(srv.OS), Kernel: stringOrNil(srv.Kernel),
			Architecture: stringOrNil(srv.Architecture), RemoteHostname: stringOrNil(srv.RemoteHostname),
			LastTestedAt: timeOrNilPtr(srv.LastTested), CreatedAt: srv.CreatedAt, UpdatedAt: srv.UpdatedAt,
			Groups: groups, Tags: tags,
			Health: healthOf(snapshot), Freshness: FreshnessOf(snapshot, now, s.staleAfter),
			StaleAfter: s.staleAfter,
		}
		if snapshot != nil {
			out.OS = preferNonEmpty(snapshot.OSName, out.OS)
			out.Kernel = preferNonEmpty(snapshot.KernelVersion, out.Kernel)
			out.Architecture = preferNonEmpty(snapshot.Architecture, out.Architecture)
			out.RemoteHostname = preferNonEmpty(snapshot.DetectedHostname, out.RemoteHostname)
			out.CheckedAt = snapshot.CheckedAt
			out.LastSuccessAt = snapshot.LastSuccessAt
			out.LatencyMS = snapshot.LatencyMS
			out.CPUPercent = snapshot.CPUPercent
			out.MemoryUsedPercent = snapshot.MemoryUsedPercent
			out.PendingUpdates = snapshot.PendingUpdates
			out.SecurityUpdates = snapshot.SecurityUpdates
			out.RebootRequired = snapshot.RebootRequired
			out.PackageManager = snapshot.PackageManager
			out.PowerWatts = snapshot.PowerWatts
			out.PowerSource = snapshot.PowerSource
			out.TempCPUC = snapshot.TempCPUC
			out.TempMaxC = snapshot.TempMaxC
			out.ErrorCode = snapshot.ErrorCode
		}
		energyMap, err := queryEnergySummariesExec(ctx, exec, []int64{id}, now)
		if err != nil {
			return err
		}
		if e, ok := energyMap[id]; ok {
			out.EnergyKWh24h = e.KWh24h
			out.EnergyKWh7d = e.KWh7d
			out.EnergyKWh30d = e.KWh30d
		}
		return nil
	})
	if err != nil {
		return ServerOverview{}, err
	}
	if s.credentials != nil {
		out.CredentialStatus = s.credentials.CredentialStatus(srv)
	} else {
		out.CredentialStatus = CredentialUnset
	}
	return out, nil
}

func (s *FleetService) Monitoring(ctx context.Context, id int64) (MonitoringView, error) {
	if id <= 0 {
		return MonitoringView{}, fmt.Errorf("%w: invalid server id", ErrInvalid)
	}
	now := s.clock()
	var view MonitoringView
	err := s.withRead(ctx, func(exec dbExecer) error {
		if _, err := getServerExec(ctx, exec, id); err != nil {
			return err
		}
		snap, err := s.store.getMonitoringSnapshotExec(ctx, exec, id)
		var snapshot *MonitoringSnapshot
		switch {
		case errors.Is(err, ErrNoSnapshot):
		case err != nil:
			return err
		default:
			snapshot = &snap
		}
		view = MonitoringView{
			ServerID:   id,
			Freshness:  FreshnessOf(snapshot, now, s.staleAfter),
			StaleAfter: s.staleAfter,
			Snapshot:   snapshot,
		}
		return nil
	})
	return view, err
}

// TelemetryHistory returns downsampled historical metrics and alert markers for one server.
func (s *FleetService) TelemetryHistory(ctx context.Context, serverID int64, rawRange string) (TelemetryHistory, error) {
	if serverID <= 0 {
		return TelemetryHistory{}, fmt.Errorf("%w: invalid server id", ErrInvalid)
	}
	tr, err := ParseTelemetryRange(rawRange)
	if err != nil {
		return TelemetryHistory{}, err
	}
	to := s.clock()
	from := to.Add(-tr.Window)
	var history TelemetryHistory
	err = s.withRead(ctx, func(exec dbExecer) error {
		if _, err := getServerExec(ctx, exec, serverID); err != nil {
			return err
		}
		var err error
		history, err = s.store.queryTelemetryHistoryExec(ctx, exec, serverID, tr, from, to)
		return err
	})
	return history, err
}

func stringOrNil(v string) *string {
	if v == "" {
		return nil
	}
	s := v
	return &s
}

func preferNonEmpty(primary, fallback *string) *string {
	if primary != nil && *primary != "" {
		v := *primary
		return &v
	}
	if fallback != nil && *fallback != "" {
		v := *fallback
		return &v
	}
	return nil
}

func timeOrNilPtr(v time.Time) *time.Time {
	if v.IsZero() {
		return nil
	}
	t := v.UTC()
	return &t
}
