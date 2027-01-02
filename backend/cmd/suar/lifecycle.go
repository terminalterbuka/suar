package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"sync"
	"time"
)

// handlerTracker guarantees that no new request enters the application after
// shutdown begins, and lets the shutdown path wait for already-admitted
// handlers before the database is closed.
type handlerTracker struct {
	mu        sync.Mutex
	wg        sync.WaitGroup
	accepting bool
}

func newHandlerTracker() *handlerTracker {
	return &handlerTracker{accepting: true}
}

func (t *handlerTracker) begin() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.accepting {
		return false
	}
	t.wg.Add(1)
	return true
}

func (t *handlerTracker) end() { t.wg.Done() }

func (t *handlerTracker) wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !t.begin() {
			http.Error(w, "shutting down", http.StatusServiceUnavailable)
			return
		}
		defer t.end()
		next.ServeHTTP(w, r)
	})
}

func (t *handlerTracker) stopAccepting() {
	t.mu.Lock()
	t.accepting = false
	t.mu.Unlock()
}

func (t *handlerTracker) wait(ctx context.Context) error {
	done := make(chan struct{})
	go func() {
		t.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// httpLifecycle owns the HTTP server's context. It is deliberately independent
// from the OS signal context so a signal cannot cancel active handlers before
// graceful shutdown has had a chance to complete.
type httpLifecycle struct {
	Server  *http.Server
	Tracker *handlerTracker
	ctx     context.Context
	cancel  context.CancelFunc
}

func newHTTPLifecycle(addr string, handler http.Handler, readHeaderTimeout, idleTimeout time.Duration) *httpLifecycle {
	ctx, cancel := context.WithCancel(context.Background())
	tracker := newHandlerTracker()
	return &httpLifecycle{
		Server: &http.Server{
			Addr:              addr,
			Handler:           tracker.wrap(handler),
			ReadHeaderTimeout: readHeaderTimeout,
			ReadTimeout:       30 * time.Second,
			WriteTimeout:      60 * time.Second,
			IdleTimeout:       idleTimeout,
			MaxHeaderBytes:    1 << 20,
			BaseContext:       func(net.Listener) context.Context { return ctx },
		},
		Tracker: tracker,
		ctx:     ctx,
		cancel:  cancel,
	}
}

func (l *httpLifecycle) Context() context.Context { return l.ctx }
func (l *httpLifecycle) Cancel()                  { l.cancel() }

// shutdownHTTP stops admission, performs graceful shutdown, force-closes
// connections if graceful shutdown fails, and waits for admitted handlers.
// The boolean reports whether it is safe to close the database.
func shutdownHTTP(ctx context.Context, srv *http.Server, tracker *handlerTracker, forceTimeout time.Duration) (bool, error) {
	tracker.stopAccepting()
	var err error
	if e := srv.Shutdown(ctx); e != nil {
		err = errors.Join(err, fmt.Errorf("graceful shutdown: %w", e))
		// A failed Shutdown does NOT mean handlers are done. Close refuses
		// new connections and unblocks active requests before we wait.
		if e := srv.Close(); e != nil {
			err = errors.Join(err, fmt.Errorf("force close http: %w", e))
		}
	}
	waitCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), forceTimeout)
	defer cancel()
	if e := tracker.wait(waitCtx); e != nil {
		return false, errors.Join(err, fmt.Errorf("wait for http handlers: %w", e))
	}
	return true, err
}

type shutdownDeps struct {
	HTTP               *httpLifecycle
	Timeout            time.Duration
	BeginShutdown      func()
	CancelCleanup      func()
	StopScheduler      func(context.Context) (bool, error)
	CloseNotifications func()
	WaitReservations   func(context.Context) error
	CloseQueue         func()
	StopMonitoring     func(context.Context) (bool, error)
	StopCertificates   func(context.Context) error
	StopProbes         func(context.Context) error
	StopStorage        func(context.Context) error
	StopNetwork        func(context.Context) error
	StopHardening      func(context.Context) error
	StopAuthWatch      func(context.Context) error
	StopApprovals      func(context.Context) error
	StopTriage         func(context.Context) error
	StopAlerts         func(context.Context) error
	StopForensics      func(context.Context) error
	StopRunbooks       func(context.Context) error
	KillTerminal       func()
	KillLogs           func(context.Context) error
	CloseFiles         func()
	CloseDB            func() error
	SkipDBClose        func()
}

// runShutdown applies a single global shutdown deadline across 3 phases:
//  1. Stop admission, close SSE notifications, drain HTTP handlers, and stop
//     the monitoring scheduler producer.
//  2. Stop all independent background schedulers/workers concurrently under the
//     shared deadline so total shutdown stays <= d.Timeout.
//  3. Terminate remaining live terminal/log/SFTP streams, then close DB only if
//     every DB user stopped cleanly.
func runShutdown(d shutdownDeps) error {
	if d.BeginShutdown != nil {
		d.BeginShutdown()
	}
	if d.CancelCleanup != nil {
		d.CancelCleanup()
	}

	timeout := d.Timeout
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	shutdownCtx, cancelShutdown := context.WithTimeout(context.Background(), timeout)
	defer cancelShutdown()

	var (
		mu     sync.Mutex
		errs   []error
		unsafe bool
	)
	recordErr := func(e error, markUnsafe bool) {
		mu.Lock()
		if e != nil {
			errs = append(errs, e)
		}
		if markUnsafe {
			unsafe = true
		}
		mu.Unlock()
	}

	// Close SSE notification streams BEFORE httpServer.Shutdown so open
	// EventSource handlers unblock and exit cleanly without waiting for timeout.
	if d.CloseNotifications != nil {
		d.CloseNotifications()
	}

	// Phase 1: stop scheduler producer and drain HTTP handlers concurrently,
	// giving HTTP graceful shutdown half the budget (leaving budget for workers).
	var phase1WG sync.WaitGroup
	if d.StopScheduler != nil {
		phase1WG.Add(1)
		go func() {
			defer phase1WG.Done()
			ok, e := d.StopScheduler(shutdownCtx)
			if e != nil {
				recordErr(fmt.Errorf("stop scheduler producer: %w", e), !ok)
			} else if !ok {
				recordErr(nil, true)
			}
		}()
	}

	if d.HTTP != nil {
		httpGrace := timeout / 2
		if httpGrace < 25*time.Millisecond {
			httpGrace = timeout
		}
		httpCtx, cancelHTTP := context.WithTimeout(shutdownCtx, httpGrace)
		forceWait := timeout - httpGrace
		if forceWait < 25*time.Millisecond {
			forceWait = httpGrace
		}
		handlersDone, e := shutdownHTTP(httpCtx, d.HTTP.Server, d.HTTP.Tracker, forceWait)
		cancelHTTP()
		if e != nil {
			recordErr(e, !handlersDone)
		} else if !handlersDone {
			recordErr(nil, true)
		}
		// HTTP contexts may be canceled only after handlers are gone or force-closed.
		d.HTTP.Cancel()
	}
	phase1WG.Wait()

	// Phase 2: stop all background workers/schedulers in parallel under shutdownCtx.
	var phase2WG sync.WaitGroup

	// Monitoring pipeline has strict internal order: reservations -> queue -> workers.
	if d.WaitReservations != nil || d.CloseQueue != nil || d.StopMonitoring != nil {
		phase2WG.Add(1)
		go func() {
			defer phase2WG.Done()
			if d.WaitReservations != nil {
				if e := d.WaitReservations(shutdownCtx); e != nil {
					recordErr(fmt.Errorf("wait reservations: %w", e), true)
				}
			}
			if d.CloseQueue != nil {
				d.CloseQueue()
			}
			if d.StopMonitoring != nil {
				ok, e := d.StopMonitoring(shutdownCtx)
				if e != nil {
					recordErr(fmt.Errorf("stop monitoring workers: %w", e), !ok)
				} else if !ok {
					recordErr(nil, true)
				}
			}
		}()
	}

	stopParallel := func(label string, fn func(context.Context) error) {
		if fn == nil {
			return
		}
		phase2WG.Add(1)
		go func() {
			defer phase2WG.Done()
			if e := fn(shutdownCtx); e != nil {
				recordErr(fmt.Errorf("%s: %w", label, e), true)
			}
		}()
	}

	stopParallel("stop endpoint probes", d.StopProbes)
	stopParallel("stop storage scheduler", d.StopStorage)
	stopParallel("stop network scheduler", d.StopNetwork)
	stopParallel("stop hardening scheduler", d.StopHardening)
	stopParallel("stop auth watch scheduler", d.StopAuthWatch)
	stopParallel("stop approvals sweeper", d.StopApprovals)
	stopParallel("stop certificate poller", d.StopCertificates)
	stopParallel("stop triage scheduler", d.StopTriage)
	stopParallel("stop alerts dispatcher", d.StopAlerts)
	stopParallel("stop forensics collector", d.StopForensics)
	stopParallel("stop runbooks runner", d.StopRunbooks)
	phase2WG.Wait()

	// Phase 3: disconnect live interactive streams and SFTP pool in parallel.
	var phase3WG sync.WaitGroup
	if d.KillTerminal != nil {
		phase3WG.Add(1)
		go func() {
			defer phase3WG.Done()
			d.KillTerminal()
		}()
	}
	if d.KillLogs != nil {
		phase3WG.Add(1)
		go func() {
			defer phase3WG.Done()
			if e := d.KillLogs(shutdownCtx); e != nil {
				recordErr(fmt.Errorf("stop log streams: %w", e), true)
			}
		}()
	}
	if d.CloseFiles != nil {
		phase3WG.Add(1)
		go func() {
			defer phase3WG.Done()
			d.CloseFiles()
		}()
	}
	phase3WG.Wait()

	err := errors.Join(errs...)
	if unsafe {
		if d.SkipDBClose != nil {
			d.SkipDBClose()
		}
		return errors.Join(err, errors.New("database close skipped: active lifecycle users"))
	}
	if d.CloseDB != nil {
		if e := d.CloseDB(); e != nil {
			err = errors.Join(err, fmt.Errorf("close database: %w", e))
		}
	}
	return err
}
