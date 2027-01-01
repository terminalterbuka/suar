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
			IdleTimeout:       idleTimeout,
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
	CloseDB            func() error
	SkipDBClose        func()
}

// runShutdown applies the Gate 2 order. Every wait is bounded; if any DB user
// may still be active, the database is intentionally not closed explicitly.
func runShutdown(d shutdownDeps) error {
	d.BeginShutdown()
	d.CancelCleanup()

	var err error
	unsafe := false

	waitCtx, cancelWait := context.WithTimeout(context.Background(), d.Timeout)
	if d.StopScheduler != nil {
		ok, e := d.StopScheduler(waitCtx)
		if e != nil {
			err = errors.Join(err, fmt.Errorf("stop scheduler producer: %w", e))
		}
		if !ok {
			unsafe = true
		}
	}
	cancelWait()

	// Close SSE notification streams BEFORE httpServer.Shutdown so open
	// EventSource handlers unblock and exit cleanly without waiting for timeout.
	if d.CloseNotifications != nil {
		d.CloseNotifications()
	}

	httpCtx, cancelHTTP := context.WithTimeout(context.Background(), d.Timeout)
	handlersDone, e := shutdownHTTP(httpCtx, d.HTTP.Server, d.HTTP.Tracker, d.Timeout)
	cancelHTTP()
	if e != nil {
		err = errors.Join(err, e)
	}
	if !handlersDone {
		unsafe = true
	}
	// HTTP contexts may be canceled only after handlers are gone or the
	// process is exiting; never before DB close.
	d.HTTP.Cancel()

	if d.WaitReservations != nil {
		resCtx, cancelRes := context.WithTimeout(context.Background(), d.Timeout)
		if e := d.WaitReservations(resCtx); e != nil {
			err = errors.Join(err, fmt.Errorf("wait reservations: %w", e))
			unsafe = true
		}
		cancelRes()
	}

	// All producers are joined and admission is closed before queue close.
	if d.CloseQueue != nil {
		d.CloseQueue()
	}

	if d.StopMonitoring != nil {
		monCtx, cancelMon := context.WithTimeout(context.Background(), d.Timeout)
		ok, e := d.StopMonitoring(monCtx)
		cancelMon()
		if e != nil {
			err = errors.Join(err, fmt.Errorf("stop monitoring workers: %w", e))
		}
		if !ok {
			unsafe = true
		}
	}

	if d.StopProbes != nil {
		probeCtx, cancelProbe := context.WithTimeout(context.Background(), d.Timeout)
		if e := d.StopProbes(probeCtx); e != nil {
			err = errors.Join(err, fmt.Errorf("stop endpoint probes: %w", e))
			unsafe = true
		}
		cancelProbe()
	}
	if d.StopStorage != nil {
		storageCtx, cancelStorage := context.WithTimeout(context.Background(), d.Timeout)
		if e := d.StopStorage(storageCtx); e != nil {
			err = errors.Join(err, fmt.Errorf("stop storage scheduler: %w", e))
			unsafe = true
		}
		cancelStorage()
	}
	if d.StopNetwork != nil {
		networkCtx, cancelNetwork := context.WithTimeout(context.Background(), d.Timeout)
		if e := d.StopNetwork(networkCtx); e != nil {
			err = errors.Join(err, fmt.Errorf("stop network scheduler: %w", e))
			unsafe = true
		}
		cancelNetwork()
	}
	if d.StopHardening != nil {
		hardeningCtx, cancelHardening := context.WithTimeout(context.Background(), d.Timeout)
		if e := d.StopHardening(hardeningCtx); e != nil {
			err = errors.Join(err, fmt.Errorf("stop hardening scheduler: %w", e))
			unsafe = true
		}
		cancelHardening()
	}
	if d.StopAuthWatch != nil {
		authWatchCtx, cancelAuthWatch := context.WithTimeout(context.Background(), d.Timeout)
		if e := d.StopAuthWatch(authWatchCtx); e != nil {
			err = errors.Join(err, fmt.Errorf("stop auth watch scheduler: %w", e))
			unsafe = true
		}
		cancelAuthWatch()
	}
	if d.StopApprovals != nil {
		approvalsCtx, cancelApprovals := context.WithTimeout(context.Background(), d.Timeout)
		if e := d.StopApprovals(approvalsCtx); e != nil {
			err = errors.Join(err, fmt.Errorf("stop approvals sweeper: %w", e))
			unsafe = true
		}
		cancelApprovals()
	}
	if d.StopCertificates != nil {
		certCtx, cancelCert := context.WithTimeout(context.Background(), d.Timeout)
		if e := d.StopCertificates(certCtx); e != nil {
			err = errors.Join(err, fmt.Errorf("stop certificate poller: %w", e))
			unsafe = true
		}
		cancelCert()
	}

	if d.StopTriage != nil {
		triageCtx, cancelTriage := context.WithTimeout(context.Background(), d.Timeout)
		if e := d.StopTriage(triageCtx); e != nil {
			err = errors.Join(err, fmt.Errorf("stop triage scheduler: %w", e))
			unsafe = true
		}
		cancelTriage()
	}

	if d.StopAlerts != nil {
		alertCtx, cancelAlert := context.WithTimeout(context.Background(), d.Timeout)
		if e := d.StopAlerts(alertCtx); e != nil {
			err = errors.Join(err, fmt.Errorf("stop alerts dispatcher: %w", e))
			unsafe = true
		}
		cancelAlert()
	}

	if d.StopForensics != nil {
		forensicsCtx, cancelForensics := context.WithTimeout(context.Background(), d.Timeout)
		if e := d.StopForensics(forensicsCtx); e != nil {
			err = errors.Join(err, fmt.Errorf("stop forensics collector: %w", e))
			unsafe = true
		}
		cancelForensics()
	}

	if d.StopRunbooks != nil {
		rbCtx, cancelRB := context.WithTimeout(context.Background(), d.Timeout)
		if e := d.StopRunbooks(rbCtx); e != nil {
			err = errors.Join(err, fmt.Errorf("stop runbooks runner: %w", e))
			unsafe = true
		}
		cancelRB()
	}

	d.KillTerminal()
	if d.KillLogs != nil {
		logsCtx, cancelLogs := context.WithTimeout(context.Background(), d.Timeout)
		if e := d.KillLogs(logsCtx); e != nil {
			err = errors.Join(err, fmt.Errorf("stop log streams: %w", e))
			unsafe = true
		}
		cancelLogs()
	}

	if unsafe {
		d.SkipDBClose()
		return errors.Join(err, errors.New("database close skipped: active lifecycle users"))
	}
	if e := d.CloseDB(); e != nil {
		err = errors.Join(err, fmt.Errorf("close database: %w", e))
	}
	return err
}
