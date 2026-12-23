package monitorsvc

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"suar/internal/watchlist"
)

func TestCollectWatchlistStatusesZeroItems(t *testing.T) {
	called := 0
	got := CollectWatchlistStatuses(context.Background(), nil, func(context.Context, string) (string, error) {
		called++
		return "", nil
	}, time.Now().UTC())
	if called != 0 || len(got) != 0 {
		t.Fatalf("expected zero commands and empty output, got called=%d len=%d", called, len(got))
	}
}

func TestCollectWatchlistStatusesMixedAndUnavailable(t *testing.T) {
	now := time.Date(2026, 12, 23, 4, 0, 0, 0, time.UTC)
	items := []watchlist.WatchlistItem{
		{Runtime: watchlist.RuntimeSystemd, UnitName: "nginx.service", Enabled: true},
		{Runtime: watchlist.RuntimeDocker, UnitName: "api", Enabled: true},
		{Runtime: watchlist.RuntimeDocker, UnitName: "missing-ctr", Enabled: true},
		{Runtime: watchlist.RuntimePodman, UnitName: "cache", Enabled: true},
	}

	var cmds []string
	got := CollectWatchlistStatuses(context.Background(), items, func(_ context.Context, cmd string) (string, error) {
		cmds = append(cmds, cmd)
		switch {
		case strings.HasPrefix(cmd, "systemctl show"):
			return "Id=nginx.service\nLoadState=loaded\nActiveState=active\nSubState=running", nil
		case strings.HasPrefix(cmd, "docker ps"):
			return "api\trunning\tUp 1h\n", nil
		case strings.HasPrefix(cmd, "podman ps"):
			return "", errors.New("podman: command not found")
		default:
			return "", errors.New("unexpected command: " + cmd)
		}
	}, now)

	if len(cmds) != 3 {
		t.Fatalf("commands executed = %d, want 3", len(cmds))
	}
	byKey := map[string]string{}
	for _, st := range got {
		byKey[st.Runtime+":"+st.UnitName] = st.Status
	}
	if byKey["systemd:nginx.service"] != watchlist.StatusActive {
		t.Fatalf("systemd status = %q, want active", byKey["systemd:nginx.service"])
	}
	if byKey["docker:api"] != watchlist.StatusActive {
		t.Fatalf("docker api status = %q, want active", byKey["docker:api"])
	}
	if byKey["docker:missing-ctr"] != watchlist.StatusNotFound {
		t.Fatalf("docker missing-ctr status = %q, want not_found", byKey["docker:missing-ctr"])
	}
	if byKey["podman:cache"] != watchlist.StatusUnavailable {
		t.Fatalf("podman cache status = %q, want unavailable", byKey["podman:cache"])
	}
}

type fakeWatchlistStore struct {
	items     map[int64][]watchlist.WatchlistItem
	upserted  []watchlist.ServiceStatus
	upsertErr error
}

func (f *fakeWatchlistStore) ResolveEffectiveItemsByServerIDs(_ context.Context, _ []int64) (map[int64][]watchlist.WatchlistItem, error) {
	return f.items, nil
}

func (f *fakeWatchlistStore) UpsertStatuses(_ context.Context, _ int64, statuses []watchlist.ServiceStatus) error {
	f.upserted = append(f.upserted, statuses...)
	return f.upsertErr
}

func TestWorkerCollectAndPersistWatchlistNonFatally(t *testing.T) {
	ws := &fakeWatchlistStore{
		items: map[int64][]watchlist.WatchlistItem{
			7: {{Runtime: watchlist.RuntimeSystemd, UnitName: "nginx.service", Enabled: true}},
		},
		upsertErr: errors.New("temporary db error"),
	}
	svc := NewService(Options{
		QueueSize:      4,
		WatchlistStore: ws,
		WatchlistRunnerFactory: func(context.Context, int64) WatchlistRunner {
			return func(context.Context, string) (string, error) {
				return "Id=nginx.service\nLoadState=loaded\nActiveState=failed\nSubState=failed", nil
			}
		},
	}, context.Background(), func() {})
	pool := NewWorkerPool(svc, nil, 1)

	pool.collectAndPersistWatchlist(context.Background(), 7)
	if len(ws.upserted) != 1 || ws.upserted[0].Status != watchlist.StatusFailed {
		t.Fatalf("upserted = %+v, want 1 failed nginx.service", ws.upserted)
	}

	// Cover trimDetail truncation and systemd runtime error fallback.
	longErr := strings.Repeat("x", 250)
	if len(trimDetail(longErr)) != 200 {
		t.Fatalf("trimDetail length = %d, want 200", len(trimDetail(longErr)))
	}
	unavail := CollectWatchlistStatuses(context.Background(), []watchlist.WatchlistItem{
		{Runtime: watchlist.RuntimeSystemd, UnitName: "nginx.service", Enabled: true},
		{Runtime: watchlist.RuntimeDocker, UnitName: "disabled", Enabled: false},
	}, func(context.Context, string) (string, error) {
		return "", errors.New(longErr)
	}, time.Now().UTC())
	if len(unavail) != 1 || unavail[0].Status != watchlist.StatusUnavailable || len(unavail[0].Detail) != 200 {
		t.Fatalf("unexpected systemd unavailable result: %+v", unavail)
	}

	// Cover nil store, empty items, resolve error, and nil runner factory branches.
	nilSvc := NewService(Options{QueueSize: 4}, context.Background(), func() {})
	NewWorkerPool(nilSvc, nil, 1).collectAndPersistWatchlist(context.Background(), 1)

	emptyStore := &fakeWatchlistStore{items: map[int64][]watchlist.WatchlistItem{}}
	emptySvc := NewService(Options{
		QueueSize:      4,
		WatchlistStore: emptyStore,
		WatchlistRunnerFactory: func(context.Context, int64) WatchlistRunner {
			return nil
		},
	}, context.Background(), func() {})
	NewWorkerPool(emptySvc, nil, 1).collectAndPersistWatchlist(context.Background(), 1)

	nilRunnerSvc := NewService(Options{
		QueueSize:      4,
		WatchlistStore: ws,
		WatchlistRunnerFactory: func(context.Context, int64) WatchlistRunner {
			return nil
		},
	}, context.Background(), func() {})
	NewWorkerPool(nilRunnerSvc, nil, 1).collectAndPersistWatchlist(context.Background(), 7)
}
