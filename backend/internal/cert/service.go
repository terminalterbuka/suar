package cert

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"suar/internal/alerts"
)

const defaultPollWorkers = 4

// AlertBroadcaster dispatches SSL certificate alert transitions to enabled alert channels.
type AlertBroadcaster interface {
	BroadcastNotification(ctx context.Context, payload alerts.NotificationPayload) error
}

// CertInspector probes a TLS endpoint and returns leaf metadata and verification status.
type CertInspector interface {
	Inspect(ctx context.Context, host string, port int, sni string, warningDays int) InspectionResult
}

// ServiceOptions configures the SSL certificate monitoring service and poller.
type ServiceOptions struct {
	DB            *sql.DB
	Audit         auditWriter
	Alerts        AlertBroadcaster
	Inspector     CertInspector
	Log           *slog.Logger
	CheckInterval time.Duration
	Workers       int
	Clock         func() time.Time
	DialContext   DialContextFunc
}

// Service coordinates certificate CRUD, agentless TLS inspection, periodic
// polling, and deduplicated expiry/error alerting.
type Service struct {
	store         *Store
	alerts        AlertBroadcaster
	inspector     CertInspector
	log           *slog.Logger
	checkInterval time.Duration
	workers       int

	bgMu     sync.Mutex
	started  bool
	stopped  bool
	bgCtx    context.Context
	bgCancel context.CancelFunc
	wg       sync.WaitGroup
}

// NewService constructs a certificate monitoring service. Call Start to enable
// periodic background polling.
func NewService(opts ServiceOptions) *Service {
	log := opts.Log
	if log == nil {
		log = slog.Default()
	}
	interval := opts.CheckInterval
	if interval <= 0 {
		interval = DefaultCheckInterval
	}
	workers := opts.Workers
	if workers <= 0 {
		workers = defaultPollWorkers
	}
	store := NewStore(opts.DB, opts.Audit)
	if opts.Clock != nil {
		store.now = opts.Clock
	}
	inspector := opts.Inspector
	if inspector == nil {
		insp := NewInspector(DefaultCheckTimeout)
		insp.DialContext = opts.DialContext
		if opts.Clock != nil {
			insp.Now = opts.Clock
		}
		inspector = insp
	}
	return &Service{
		store:         store,
		alerts:        opts.Alerts,
		inspector:     inspector,
		log:           log,
		checkInterval: interval,
		workers:       workers,
	}
}

// Start launches the periodic certificate polling loop once.
func (s *Service) Start() {
	s.bgMu.Lock()
	defer s.bgMu.Unlock()
	if s.started || s.stopped {
		return
	}
	s.bgCtx, s.bgCancel = context.WithCancel(context.Background())
	s.started = true
	s.wg.Add(1)
	go s.runLoop()
}

// Stop stops the periodic poller and waits for in-flight inspections to finish.
func (s *Service) Stop(ctx context.Context) error {
	s.bgMu.Lock()
	s.stopped = true
	cancel := s.bgCancel
	started := s.started
	s.bgMu.Unlock()

	if cancel != nil {
		cancel()
	}
	if !started {
		return nil
	}

	done := make(chan struct{})
	go func() {
		s.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *Service) runLoop() {
	defer s.wg.Done()
	ticker := time.NewTicker(s.checkInterval)
	defer ticker.Stop()

	for {
		select {
		case <-s.bgCtx.Done():
			return
		case <-ticker.C:
			if err := s.CheckAllEnabled(s.bgCtx); err != nil && !errors.Is(err, context.Canceled) {
				s.log.Warn("periodic certificate check failed", "error", err)
			}
		}
	}
}

// List returns all certificates visible to the caller along with status counts.
func (s *Service) List(ctx context.Context, serverID *int64) (ListResult, error) {
	return s.store.List(ctx, serverID)
}

// Get returns a single certificate visible to the caller.
func (s *Service) Get(ctx context.Context, id int64) (Certificate, error) {
	return s.store.Get(ctx, id)
}

// Create registers a new certificate target and triggers an initial background
// inspection when enabled.
func (s *Service) Create(ctx context.Context, actorID int64, in CreateInput) (Certificate, error) {
	created, err := s.store.Create(ctx, actorID, in)
	if err != nil {
		return Certificate{}, err
	}
	if created.Enabled {
		s.triggerAsyncCheck(created.ID)
	}
	return created, nil
}

// Update updates a certificate target's settings.
func (s *Service) Update(ctx context.Context, actorID, id int64, in UpdateInput) (Certificate, error) {
	return s.store.Update(ctx, actorID, id, in)
}

// Delete removes a certificate target.
func (s *Service) Delete(ctx context.Context, actorID, id int64) error {
	return s.store.Delete(ctx, actorID, id)
}

// Check runs an immediate on-demand TLS inspection for id and audits the check.
func (s *Service) Check(ctx context.Context, actorID, id int64) (Certificate, error) {
	target, err := s.store.Get(ctx, id)
	if err != nil {
		return Certificate{}, err
	}
	updated, err := s.inspectAndPersist(ctx, target)
	if err != nil {
		return Certificate{}, err
	}
	if err := s.store.RecordCheckAudit(ctx, actorID, id, updated); err != nil {
		return Certificate{}, err
	}
	return updated, nil
}

// CheckAllEnabled inspects every enabled certificate using a bounded worker pool.
func (s *Service) CheckAllEnabled(ctx context.Context) error {
	ids, err := s.store.ListEnabledIDs(ctx)
	if err != nil {
		return err
	}
	if len(ids) == 0 {
		return nil
	}

	workerCount := s.workers
	if len(ids) < workerCount {
		workerCount = len(ids)
	}
	if workerCount < 1 {
		workerCount = 1
	}

	ch := make(chan int64, len(ids))
	for _, id := range ids {
		ch <- id
	}
	close(ch)

	var wg sync.WaitGroup
	for i := 0; i < workerCount; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for id := range ch {
				if ctx.Err() != nil {
					return
				}
				target, err := s.store.getUnscoped(ctx, s.store.db, id)
				if err != nil {
					if !errors.Is(err, ErrNotFound) && !errors.Is(err, context.Canceled) {
						s.log.Warn("load certificate for check failed", "cert_id", id, "error", err)
					}
					continue
				}
				if _, err := s.inspectAndPersist(ctx, target); err != nil && !errors.Is(err, context.Canceled) {
					s.log.Warn("certificate inspection failed", "cert_id", id, "error", err)
				}
			}
		}()
	}
	wg.Wait()
	return ctx.Err()
}

func (s *Service) triggerAsyncCheck(id int64) {
	s.bgMu.Lock()
	if s.stopped {
		s.bgMu.Unlock()
		return
	}
	parentCtx := s.bgCtx
	if parentCtx == nil {
		parentCtx = context.Background()
	}
	s.wg.Add(1)
	s.bgMu.Unlock()

	go func() {
		defer s.wg.Done()
		ctx, cancel := context.WithTimeout(parentCtx, DefaultCheckTimeout+5*time.Second)
		defer cancel()
		target, err := s.store.getUnscoped(ctx, s.store.db, id)
		if err != nil {
			return
		}
		if _, err := s.inspectAndPersist(ctx, target); err != nil && !errors.Is(err, context.Canceled) {
			s.log.Warn("initial certificate inspection failed", "cert_id", id, "error", err)
		}
	}()
}

func (s *Service) inspectAndPersist(ctx context.Context, target Certificate) (Certificate, error) {
	sni := ""
	if target.SNI != nil {
		sni = *target.SNI
	}
	res := s.inspector.Inspect(ctx, target.Host, target.Port, sni, target.WarningDays)

	prevState := ""
	if target.LastAlertState != nil {
		prevState = *target.LastAlertState
	}
	nextState, payload := computeAlertTransition(prevState, target, res)

	var alertStatePtr *string
	var alertedAtPtr *time.Time
	if nextState != prevState {
		alertStatePtr = &nextState
		if payload != nil {
			now := s.store.clock()
			alertedAtPtr = &now
			if s.alerts != nil {
				if err := s.alerts.BroadcastNotification(ctx, *payload); err != nil {
					s.log.Warn("broadcast certificate alert failed", "cert_id", target.ID, "error", err)
				}
			}
		} else if target.LastAlertedAt != nil {
			alertedAtPtr = target.LastAlertedAt
		}
	}

	return s.store.SaveInspection(ctx, target.ID, res, alertStatePtr, alertedAtPtr)
}

func computeAlertTransition(prevState string, cert Certificate, res InspectionResult) (string, *alerts.NotificationPayload) {
	nextState := alertStateForResult(cert, res)
	if nextState == prevState {
		return nextState, nil
	}

	serverLabel := fmt.Sprintf("%s:%d", cert.Host, cert.Port)
	if cert.ServerName != nil && *cert.ServerName != "" {
		serverLabel = *cert.ServerName
	}
	var serverID int64
	if cert.ServerID != nil {
		serverID = *cert.ServerID
	}
	var valuePtr *float64
	if res.DaysRemaining != nil {
		v := float64(*res.DaysRemaining)
		valuePtr = &v
	}

	ts := res.CheckedAt.UTC()
	if ts.IsZero() {
		ts = time.Now().UTC()
	}

	switch nextState {
	case AlertStateValid:
		if prevState == "" {
			return nextState, nil
		}
		return nextState, &alerts.NotificationPayload{
			Event:     alerts.EventResolved,
			Severity:  alerts.SeverityInfo,
			RuleID:    0,
			RuleName:  "SSL Certificate: " + cert.Name,
			Condition: "ssl_certificate",
			ServerID:  serverID,
			Server:    serverLabel,
			Summary:   fmt.Sprintf("SSL certificate %s (%s:%d) is valid again", cert.Name, cert.Host, cert.Port),
			Value:     valuePtr,
			Timestamp: ts,
		}

	case AlertStateWarning:
		return nextState, &alerts.NotificationPayload{
			Event:     alerts.EventFiring,
			Severity:  alerts.SeverityWarning,
			RuleID:    0,
			RuleName:  "SSL Certificate: " + cert.Name,
			Condition: "ssl_certificate",
			ServerID:  serverID,
			Server:    serverLabel,
			Summary:   formatExpirySummary(cert, res.DaysRemaining),
			Value:     valuePtr,
			Timestamp: ts,
		}

	case AlertStateCritical:
		return nextState, &alerts.NotificationPayload{
			Event:     alerts.EventFiring,
			Severity:  alerts.SeverityCritical,
			RuleID:    0,
			RuleName:  "SSL Certificate: " + cert.Name,
			Condition: "ssl_certificate",
			ServerID:  serverID,
			Server:    serverLabel,
			Summary:   formatExpirySummary(cert, res.DaysRemaining),
			Value:     valuePtr,
			Timestamp: ts,
		}

	case AlertStateExpired:
		return nextState, &alerts.NotificationPayload{
			Event:     alerts.EventFiring,
			Severity:  alerts.SeverityCritical,
			RuleID:    0,
			RuleName:  "SSL Certificate: " + cert.Name,
			Condition: "ssl_certificate",
			ServerID:  serverID,
			Server:    serverLabel,
			Summary:   formatExpirySummary(cert, res.DaysRemaining),
			Value:     valuePtr,
			Timestamp: ts,
		}

	default:
		reason := "TLS check failed"
		if res.LastError != nil && *res.LastError != "" {
			reason = *res.LastError
		}
		return AlertStateError, &alerts.NotificationPayload{
			Event:     alerts.EventFiring,
			Severity:  alerts.SeverityCritical,
			RuleID:    0,
			RuleName:  "SSL Certificate: " + cert.Name,
			Condition: "ssl_certificate",
			ServerID:  serverID,
			Server:    serverLabel,
			Summary:   fmt.Sprintf("SSL certificate %s (%s:%d) error: %s", cert.Name, cert.Host, cert.Port, reason),
			Value:     valuePtr,
			Timestamp: ts,
		}
	}
}

func alertStateForResult(cert Certificate, res InspectionResult) string {
	switch res.Status {
	case StatusValid:
		return AlertStateValid
	case StatusExpiring:
		if res.DaysRemaining != nil && *res.DaysRemaining <= cert.CriticalDays {
			return AlertStateCritical
		}
		return AlertStateWarning
	case StatusExpired:
		return AlertStateExpired
	default:
		return AlertStateError
	}
}

func formatExpirySummary(cert Certificate, days *int) string {
	if days == nil {
		return fmt.Sprintf("SSL certificate %s (%s:%d) expiry check triggered", cert.Name, cert.Host, cert.Port)
	}
	if *days < 0 {
		return fmt.Sprintf("SSL certificate %s (%s:%d) expired %d day(s) ago", cert.Name, cert.Host, cert.Port, -*days)
	}
	return fmt.Sprintf("SSL certificate %s (%s:%d) expires in %d day(s)", cert.Name, cert.Host, cert.Port, *days)
}
