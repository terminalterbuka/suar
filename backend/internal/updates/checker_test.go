package updates

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestCheckerDisabledMakesZeroRequests(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)

	chk := NewChecker(CheckerConfig{
		Enabled:        false,
		CurrentVersion: "2.8.1",
		EndpointURL:    srv.URL,
	})
	st := chk.Check(context.Background())
	if st.Enabled || st.Status != StatusDisabled || st.CurrentVersion != "2.8.1" || st.UpdateAvailable {
		t.Fatalf("disabled status = %+v", st)
	}
	if hits.Load() != 0 {
		t.Fatalf("disabled checker made %d upstream requests, want 0", hits.Load())
	}

	var nilChk *Checker
	if s := nilChk.Check(context.Background()); s.Status != StatusDisabled {
		t.Fatalf("nil checker status = %+v, want disabled", s)
	}
}

func TestCheckerUpdateAvailableCacheHitAndExpiry(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.Header.Get("Accept") != "application/vnd.github+json" {
			t.Errorf("Accept header = %q", r.Header.Get("Accept"))
		}
		if r.Header.Get("User-Agent") != "Suar/2.8.1" {
			t.Errorf("User-Agent = %q", r.Header.Get("User-Agent"))
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"tag_name":"v2.9.0","html_url":"https://github.com/terminalterbuka/suar/releases/tag/v2.9.0","published_at":"2026-12-26T00:00:00Z"}`))
	}))
	t.Cleanup(srv.Close)

	var mu sync.Mutex
	now := time.Now().UTC()
	chk := NewChecker(CheckerConfig{
		Enabled:        true,
		CurrentVersion: "2.8.1",
		EndpointURL:    srv.URL,
		CacheTTL:       12 * time.Hour,
		Now: func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			return now
		},
	})

	st1 := chk.Check(context.Background())
	if !st1.Enabled || st1.Status != StatusUpdateAvailable || !st1.UpdateAvailable || st1.LatestVersion != "2.9.0" {
		t.Fatalf("st1 = %+v", st1)
	}
	if st1.ReleaseURL != "https://github.com/terminalterbuka/suar/releases/tag/v2.9.0" {
		t.Fatalf("ReleaseURL = %q", st1.ReleaseURL)
	}
	if hits.Load() != 1 {
		t.Fatalf("hits after first check = %d, want 1", hits.Load())
	}

	// Within 12h TTL: served from cache, 0 extra hits.
	mu.Lock()
	now = now.Add(6 * time.Hour)
	mu.Unlock()
	st2 := chk.Check(context.Background())
	if st2.LatestVersion != "2.9.0" || hits.Load() != 1 {
		t.Fatalf("cache hit failed: st2=%+v hits=%d", st2, hits.Load())
	}

	// Advance past 12h TTL: triggers second upstream fetch.
	mu.Lock()
	now = now.Add(6*time.Hour + time.Minute)
	mu.Unlock()
	st3 := chk.Check(context.Background())
	if st3.LatestVersion != "2.9.0" || hits.Load() != 2 {
		t.Fatalf("cache expiry refresh failed: st3=%+v hits=%d", st3, hits.Load())
	}
}

func TestCheckerSingleFlightCoalescing(t *testing.T) {
	var hits atomic.Int32
	started := make(chan struct{})
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		close(started)
		<-release
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"tag_name":"v2.8.1","html_url":"https://github.com/terminalterbuka/suar/releases/tag/v2.8.1"}`))
	}))
	t.Cleanup(srv.Close)

	joined := make(chan struct{}, 4)
	chk := NewChecker(CheckerConfig{
		Enabled:        true,
		CurrentVersion: "2.8.1",
		EndpointURL:    srv.URL,
	})
	chk.onSingleFlightJoin = func() {
		joined <- struct{}{}
	}

	const workers = 5
	results := make([]UpdateStatus, workers)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		results[0] = chk.Check(context.Background())
	}()

	// Wait until leader is in-flight at the upstream server.
	<-started

	// Launch 4 concurrent followers and wait until all 4 have joined single-flight.
	for i := 1; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			results[idx] = chk.Check(context.Background())
		}(i)
	}
	for i := 0; i < workers-1; i++ {
		<-joined
	}

	close(release)
	wg.Wait()

	if hits.Load() != 1 {
		t.Fatalf("single-flight hits = %d, want 1", hits.Load())
	}
	for i, r := range results {
		if r.Status != StatusUpToDate || r.UpdateAvailable || r.LatestVersion != "2.8.1" {
			t.Fatalf("worker[%d] result = %+v, want up_to_date 2.8.1", i, r)
		}
	}
}

func TestCheckerWaiterContextCanceled(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		close(started)
		<-release
		_, _ = w.Write([]byte(`{"tag_name":"v2.8.1"}`))
	}))
	t.Cleanup(srv.Close)

	joined := make(chan struct{}, 1)
	chk := NewChecker(CheckerConfig{
		Enabled:        true,
		CurrentVersion: "2.8.1",
		EndpointURL:    srv.URL,
	})
	chk.onSingleFlightJoin = func() { joined <- struct{}{} }

	var leaderRes UpdateStatus
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		leaderRes = chk.Check(context.Background())
	}()
	<-started

	waiterCtx, cancel := context.WithCancel(context.Background())
	waiterDone := make(chan UpdateStatus, 1)
	go func() {
		waiterDone <- chk.Check(waiterCtx)
	}()
	<-joined
	cancel()
	waiterRes := <-waiterDone
	if waiterRes.Status != StatusError || waiterRes.Error != "update check canceled" {
		t.Fatalf("canceled waiter = %+v", waiterRes)
	}

	close(release)
	wg.Wait()
	if leaderRes.Status != StatusUpToDate {
		t.Fatalf("leader must succeed despite waiter cancel: %+v", leaderRes)
	}
}

func TestCheckerErrorFallbackNegativeCacheAndURLSanitization(t *testing.T) {
	var hits atomic.Int32
	mode := atomic.Int32{} // 0=500, 1=bad json, 2=bad semver, 3=malicious url
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		switch mode.Load() {
		case 0:
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte("secret internal stack trace"))
		case 1:
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("{not-json"))
		case 2:
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"tag_name":"not-semver"}`))
		case 3:
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"tag_name":"v2.9.0","html_url":"https://evil.example.com/phish"}`))
		}
	}))
	t.Cleanup(srv.Close)

	var mu sync.Mutex
	now := time.Now().UTC()
	chk := NewChecker(CheckerConfig{
		Enabled:        true,
		CurrentVersion: "2.8.1",
		EndpointURL:    srv.URL,
		ErrorCacheTTL:  10 * time.Minute,
		Now: func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			return now
		},
	})

	// 1. Upstream 500 -> sanitized error, negative cached for 10m.
	st := chk.Check(context.Background())
	if st.Status != StatusError || st.UpdateAvailable || st.Error == "" {
		t.Fatalf("500 status = %+v", st)
	}
	if hits.Load() != 1 {
		t.Fatalf("hits = %d, want 1", hits.Load())
	}
	// Repeat within 10m -> served from negative cache.
	mu.Lock()
	now = now.Add(5 * time.Minute)
	mu.Unlock()
	_ = chk.Check(context.Background())
	if hits.Load() != 1 {
		t.Fatalf("negative cache missed: hits = %d, want 1", hits.Load())
	}

	// 2. Advance >10m, test bad JSON.
	mode.Store(1)
	mu.Lock()
	now = now.Add(6 * time.Minute)
	mu.Unlock()
	st = chk.Check(context.Background())
	if st.Status != StatusError || st.Error != "invalid release metadata response" {
		t.Fatalf("bad json status = %+v", st)
	}

	// 3. Advance >10m, test invalid semver.
	mode.Store(2)
	mu.Lock()
	now = now.Add(11 * time.Minute)
	mu.Unlock()
	st = chk.Check(context.Background())
	if st.Status != StatusError || st.Error != "invalid release version format" {
		t.Fatalf("bad semver status = %+v", st)
	}

	// 4. Advance >10m, test non-GitHub html_url is stripped.
	mode.Store(3)
	mu.Lock()
	now = now.Add(11 * time.Minute)
	mu.Unlock()
	st = chk.Check(context.Background())
	if st.Status != StatusUpdateAvailable || st.ReleaseURL != "" {
		t.Fatalf("non-github url must be stripped: %+v", st)
	}
}
