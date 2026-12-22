package monitorsvc

import (
	"context"
	"strings"
	"time"

	"suar/internal/watchlist"
)

const (
	watchlistCommandTimeout = 7 * time.Second
	maxWatchlistDetailLen   = 200
)

// WatchlistStore abstracts batch item lookup and status persistence for the
// polling worker without coupling monitorsvc to concrete SQL queries.
type WatchlistStore interface {
	ResolveEffectiveItemsByServerIDs(ctx context.Context, serverIDs []int64) (map[int64][]watchlist.WatchlistItem, error)
	UpsertStatuses(ctx context.Context, serverID int64, statuses []watchlist.ServiceStatus) error
}

// WatchlistRunner executes a single read-only command over the existing SSH poll session.
type WatchlistRunner func(ctx context.Context, cmd string) (stdout string, err error)

func trimDetail(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > maxWatchlistDetailLen {
		return s[:maxWatchlistDetailLen]
	}
	return s
}

// CollectWatchlistStatuses executes grouped read-only commands for systemd,
// docker, and podman items. Returns nil with nil error when items is empty
// (zero overhead). Runtime failures map cleanly to StatusUnavailable without
// failing the caller's main telemetry poll.
func CollectWatchlistStatuses(
	ctx context.Context,
	items []watchlist.WatchlistItem,
	run WatchlistRunner,
	now time.Time,
) []watchlist.ServiceStatus {
	if len(items) == 0 || run == nil {
		return nil
	}

	byRuntime := map[string][]string{}
	for _, it := range items {
		if !it.Enabled {
			continue
		}
		byRuntime[it.Runtime] = append(byRuntime[it.Runtime], it.UnitName)
	}
	if len(byRuntime) == 0 {
		return nil
	}

	out := make([]watchlist.ServiceStatus, 0, len(items))

	if units := byRuntime[watchlist.RuntimeSystemd]; len(units) > 0 {
		cmd, err := watchlist.BuildSystemdCommand(units)
		if err != nil {
			out = append(out, watchlist.ParseSystemdShowOutput(units, "", false, now)...)
		} else {
			cctx, cancel := context.WithTimeout(ctx, watchlistCommandTimeout)
			stdout, runErr := run(cctx, cmd)
			cancel()
			if runErr != nil {
				statuses := watchlist.ParseSystemdShowOutput(units, "", false, now)
				detail := trimDetail(runErr.Error())
				for i := range statuses {
					if detail != "" {
						statuses[i].Detail = detail
					}
				}
				out = append(out, statuses...)
			} else {
				out = append(out, watchlist.ParseSystemdShowOutput(units, stdout, true, now)...)
			}
		}
	}

	for _, rt := range []string{watchlist.RuntimeDocker, watchlist.RuntimePodman} {
		units := byRuntime[rt]
		if len(units) == 0 {
			continue
		}
		cmd, err := watchlist.BuildContainerCommand(rt)
		if err != nil {
			out = append(out, watchlist.ParseContainerListOutput(rt, units, "", false, err.Error(), now)...)
			continue
		}
		cctx, cancel := context.WithTimeout(ctx, watchlistCommandTimeout)
		stdout, runErr := run(cctx, cmd)
		cancel()
		if runErr != nil {
			out = append(out, watchlist.ParseContainerListOutput(rt, units, "", false, trimDetail(runErr.Error()), now)...)
		} else {
			out = append(out, watchlist.ParseContainerListOutput(rt, units, stdout, true, "", now)...)
		}
	}

	return out
}
