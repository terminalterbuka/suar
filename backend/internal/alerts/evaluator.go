package alerts

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"strings"
	"sync"
	"time"

	"suar/internal/audit"
	"suar/internal/maintenance"
	"suar/internal/server"
	"suar/internal/vault"
)

// MaintenanceSuppressor checks whether servers are covered by an active
// maintenance window with suppress_alerts enabled.
type MaintenanceSuppressor interface {
	SuppressedServerIDs(ctx context.Context, targets []maintenance.ServerTarget, at time.Time) (map[int64]bool, error)
}

// ForensicsTrigger records alert firing events and triggers async forensic capture.
type ForensicsTrigger interface {
	RecordEventAndTrigger(ctx context.Context, ruleID *int64, ruleName, condition, severity string, serverID int64, serverName, summary string, firedAt time.Time) (int64, error)
	ResolveOpenEvents(ctx context.Context, ruleID, serverID int64, resolvedAt time.Time) error
}

const (
	defaultWorkers   = 4
	defaultQueueSize = 128
)

// ServiceOptions configures the alerting service, notifier, and background evaluator.
type ServiceOptions struct {
	DB                    *sql.DB
	Vault                 *vault.Vault
	Audit                 auditWriter
	Log                   *slog.Logger
	TelegramAPIBaseURL    string
	AllowInsecureHTTP     bool
	HTTPTimeout           time.Duration
	Workers               int
	QueueSize             int
	Clock                 func() time.Time
	InApp                 InAppNotifier
	Maintenance           MaintenanceSuppressor
	Forensics             ForensicsTrigger
	ProcessCapturer       ProcessCapturer
	ProcessCaptureTimeout time.Duration
}

// Service coordinates alerting CRUD, state evaluation, notification dispatch,
// and background evaluation triggers from monitoring snapshot updates.
type Service struct {
	store                 *Store
	notifier              *Notifier
	inApp                 InAppNotifier
	maintenance           MaintenanceSuppressor
	forensics             ForensicsTrigger
	processCapturer       ProcessCapturer
	processCaptureTimeout time.Duration
	log                   *slog.Logger
	allowInsecureHTTP     bool
	workers               int
	queueSize             int

	evalMu sync.Mutex

	probeStatesMu sync.Mutex
	probeStates   map[probeAlertKey]string

	bgMu           sync.Mutex
	started        bool
	stopped        bool
	pendingServers map[int64]struct{}
	wakeCh         chan struct{}
	bgCtx          context.Context
	bgCancel       context.CancelFunc
	wg             sync.WaitGroup
}

// NewService constructs an alerting service. Call Start to enable background
// snapshot-triggered evaluations.
func NewService(opts ServiceOptions) *Service {
	log := opts.Log
	if log == nil {
		log = slog.Default()
	}
	workers := opts.Workers
	if workers <= 0 {
		workers = defaultWorkers
	}
	queueSize := opts.QueueSize
	if queueSize <= 0 {
		queueSize = defaultQueueSize
	}
	store := NewStore(opts.DB, opts.Vault, opts.Audit)
	if opts.Clock != nil {
		store.now = opts.Clock
	}
	notifier := NewNotifier(NotifierOptions{
		TelegramAPIBaseURL: opts.TelegramAPIBaseURL,
		AllowInsecureHTTP:  opts.AllowInsecureHTTP,
		HTTPTimeout:        opts.HTTPTimeout,
	})
	procTimeout := opts.ProcessCaptureTimeout
	if procTimeout <= 0 {
		procTimeout = DefaultTopProcessTimeout
	}
	return &Service{
		store:                 store,
		notifier:              notifier,
		inApp:                 opts.InApp,
		maintenance:           opts.Maintenance,
		forensics:             opts.Forensics,
		processCapturer:       opts.ProcessCapturer,
		processCaptureTimeout: procTimeout,
		log:                   log,
		allowInsecureHTTP:     opts.AllowInsecureHTTP,
		workers:               workers,
		queueSize:             queueSize,
		probeStates:           make(map[probeAlertKey]string),
		pendingServers:        make(map[int64]struct{}),
		wakeCh:                make(chan struct{}, 1),
	}
}

// Start launches the background evaluation coordinator once.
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

// Stop signals the background evaluator to stop and waits until in-flight
// evaluations and notifications drain or ctx expires.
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

// NotifySnapshotPersisted queues a non-blocking coalesced evaluation for serverID.
// Monitoring workers call this after committing a snapshot; it never blocks.
func (s *Service) NotifySnapshotPersisted(_ context.Context, serverID int64) {
	if serverID <= 0 {
		return
	}
	s.bgMu.Lock()
	if s.stopped || !s.started {
		s.bgMu.Unlock()
		return
	}
	s.pendingServers[serverID] = struct{}{}
	s.bgMu.Unlock()

	select {
	case s.wakeCh <- struct{}{}:
	default:
	}
}

func (s *Service) runLoop() {
	defer s.wg.Done()
	for {
		select {
		case <-s.bgCtx.Done():
			return
		case <-s.wakeCh:
			for {
				if s.bgCtx.Err() != nil {
					return
				}
				ids := s.drainPendingServers()
				if len(ids) == 0 {
					break
				}
				if err := s.evaluateServers(s.bgCtx, ids); err != nil && !errors.Is(err, context.Canceled) {
					s.log.Warn("alert evaluation failed", "error", err)
				}
			}
		}
	}
}

func (s *Service) drainPendingServers() []int64 {
	s.bgMu.Lock()
	defer s.bgMu.Unlock()
	if len(s.pendingServers) == 0 {
		return nil
	}
	ids := make([]int64, 0, len(s.pendingServers))
	for id := range s.pendingServers {
		ids = append(ids, id)
	}
	clear(s.pendingServers)
	return ids
}

// Overview returns alerting summary metrics and all currently firing alerts.
func (s *Service) Overview(ctx context.Context) (Overview, error) {
	return s.store.Overview(ctx)
}

// ListDeliveries queries paginated alert delivery history.
func (s *Service) ListDeliveries(ctx context.Context, q DeliveryQuery) (DeliveryPage, error) {
	return s.store.ListDeliveries(ctx, q)
}

// AcknowledgeState acknowledges a currently firing alert state.
func (s *Service) AcknowledgeState(ctx context.Context, actorID, ruleID, serverID int64) (AlertStateItem, error) {
	return s.store.AcknowledgeState(ctx, actorID, ruleID, serverID)
}

// ListChannels returns all configured alert channels without secrets.
func (s *Service) ListChannels(ctx context.Context) ([]Channel, error) {
	return s.store.ListChannels(ctx)
}

// CreateChannel validates, encrypts, persists, and audits a new alert channel.
func (s *Service) CreateChannel(ctx context.Context, actorID int64, in CreateChannelInput) (Channel, error) {
	return s.store.CreateChannel(ctx, actorID, in, s.allowInsecureHTTP)
}

// UpdateChannel validates, updates, re-encrypts, and audits an alert channel.
func (s *Service) UpdateChannel(ctx context.Context, actorID, id int64, in UpdateChannelInput) (Channel, error) {
	return s.store.UpdateChannel(ctx, actorID, id, in, s.allowInsecureHTTP)
}

// DeleteChannel deletes an alert channel and records a fail-closed audit event.
func (s *Service) DeleteChannel(ctx context.Context, actorID, id int64) error {
	return s.store.DeleteChannel(ctx, actorID, id)
}

// TestChannel dispatches an immediate test notification, records the delivery,
// and writes a fail-closed audit event.
func (s *Service) TestChannel(ctx context.Context, actorID, id int64) (TestChannelResult, error) {
	ch, cfg, err := s.store.loadChannelSecret(ctx, id)
	if err != nil {
		return TestChannelResult{}, err
	}

	now := s.store.clock()
	res := s.notifier.Send(ctx, ch.Kind, cfg, NotificationPayload{
		Event:     EventTest,
		Severity:  SeverityInfo,
		RuleID:    0,
		RuleName:  "Test notification",
		Condition: "test",
		ServerID:  0,
		Server:    "suar",
		Summary:   fmt.Sprintf("Test notification for channel %s", ch.Name),
		Timestamp: now,
	})

	cid := ch.ID
	if err := s.store.insertDelivery(ctx, deliveryInsert{
		RuleID:         nil,
		RuleName:       "Test notification",
		ServerID:       nil,
		ServerName:     "suar",
		ChannelID:      &cid,
		ChannelName:    ch.Name,
		ChannelKind:    ch.Kind,
		EventType:      EventTest,
		Severity:       SeverityInfo,
		Summary:        fmt.Sprintf("Test notification for channel %s", ch.Name),
		DeliveryStatus: res.Status,
		HTTPStatus:     res.HTTPStatus,
		ErrorMessage:   res.ErrorMessage,
		CreatedAt:      now,
	}); err != nil {
		return TestChannelResult{}, err
	}

	outcome := audit.OutcomeSuccess
	if !res.OK {
		outcome = audit.OutcomeFailed
	}
	meta := map[string]any{
		"channel_name":    ch.Name,
		"kind":            ch.Kind,
		"delivery_status": res.Status,
		"latency_ms":      res.LatencyMS,
	}
	if res.HTTPStatus != nil {
		meta["http_status"] = *res.HTTPStatus
	}
	if err := s.store.writeAudit(ctx, actorID, audit.ActionAlertChannelTested, audit.ResourceTypeAlertChannel, &cid, outcome, meta); err != nil {
		return TestChannelResult{}, err
	}

	return TestChannelResult{
		OK:         res.OK,
		Status:     res.Status,
		HTTPStatus: res.HTTPStatus,
		LatencyMS:  res.LatencyMS,
		Error:      res.ErrorMessage,
	}, nil
}

// ListRules returns all alert rules with hydrated channels.
func (s *Service) ListRules(ctx context.Context) ([]Rule, error) {
	return s.store.ListRules(ctx)
}

// CreateRule validates, persists, and audits a new alert rule.
func (s *Service) CreateRule(ctx context.Context, actorID int64, in CreateRuleInput) (Rule, error) {
	return s.store.CreateRule(ctx, actorID, in)
}

// UpdateRule validates, updates, and audits an alert rule.
func (s *Service) UpdateRule(ctx context.Context, actorID, id int64, in UpdateRuleInput) (Rule, error) {
	return s.store.UpdateRule(ctx, actorID, id, in)
}

// DeleteRule deletes an alert rule and writes a fail-closed audit event.
func (s *Service) DeleteRule(ctx context.Context, actorID, id int64) error {
	return s.store.DeleteRule(ctx, actorID, id)
}

// EvaluateCycle synchronously evaluates all enabled alert rules across all
// matching servers and waits for any triggered deliveries to complete.
func (s *Service) EvaluateCycle(ctx context.Context) error {
	return s.evaluateServers(ctx, nil)
}

// EvaluateServer synchronously evaluates all enabled alert rules matching
// serverID and waits for any triggered deliveries to complete.
func (s *Service) EvaluateServer(ctx context.Context, serverID int64) error {
	if serverID <= 0 {
		return nil
	}
	return s.evaluateServers(ctx, []int64{serverID})
}

type evalServer struct {
	ID       int64
	Name     string
	Snapshot *evalSnapshot
	Groups   map[int64]struct{}
	Tags     map[int64]struct{}
}

type evalSnapshot struct {
	OperationalStatus string
	CPUPercent        *float64
	MemoryUsedPercent *float64
	DiskData          *server.DiskData
	NetRXBps          *float64
	NetTXBps          *float64
	TempCPUC          *float64
	TempMaxC          *float64
	ErrorCode         *string
	DownServices      []string
}

type evalChannel struct {
	ID         int64
	Name       string
	Kind       string
	Config     ChannelSecretConfig
	DecryptErr error
}

type evalRule struct {
	Rule
	EnabledChannels []evalChannel
}

type dispatchTask struct {
	Rule    evalRule
	Server  evalServer
	Channel evalChannel
	Payload NotificationPayload
}

func (s *Service) evaluateServers(ctx context.Context, targetServerIDs []int64) error {
	s.evalMu.Lock()
	defer s.evalMu.Unlock()

	if err := ctx.Err(); err != nil {
		return err
	}

	rules, err := s.loadEnabledRulesForEval(ctx)
	if err != nil {
		return err
	}
	if len(rules) == 0 {
		return nil
	}

	servers, err := s.loadServersForEval(ctx, targetServerIDs)
	if err != nil {
		return err
	}

	serverSet := make(map[int64]evalServer, len(servers))
	for _, srv := range servers {
		serverSet[srv.ID] = srv
	}

	fullCycle := targetServerIDs == nil
	ruleIDs := make([]int64, len(rules))
	for i, r := range rules {
		ruleIDs[i] = r.ID
	}
	serverIDs := make([]int64, len(servers))
	for i, srv := range servers {
		serverIDs[i] = srv.ID
	}
	existingStates, err := s.preloadAlertStates(ctx, ruleIDs, serverIDs)
	if err != nil {
		return err
	}
	activeSnoozes, err := s.store.ActiveSnoozesByServerIDs(ctx, serverIDs)
	if err != nil {
		return err
	}
	var activeMaint map[int64]bool
	if s.maintenance != nil && len(servers) > 0 {
		targets := make([]maintenance.ServerTarget, 0, len(servers))
		for _, srv := range servers {
			gids := make([]int64, 0, len(srv.Groups))
			for gid := range srv.Groups {
				gids = append(gids, gid)
			}
			tids := make([]int64, 0, len(srv.Tags))
			for tid := range srv.Tags {
				tids = append(tids, tid)
			}
			targets = append(targets, maintenance.ServerTarget{
				ServerID: srv.ID,
				GroupIDs: gids,
				TagIDs:   tids,
			})
		}
		activeMaint, err = s.maintenance.SuppressedServerIDs(ctx, targets, s.store.clock())
		if err != nil {
			return err
		}
	}
	downServices, err := s.loadDownServicesByServerIDs(ctx, serverIDs)
	if err != nil {
		return err
	}
	enabledRoutingRules, err := s.store.ListEnabledRoutingRules(ctx)
	if err != nil {
		return err
	}
	var routedChannelsByID map[int64]evalChannel
	if len(enabledRoutingRules) > 0 {
		routedChannelsByID, err = s.loadEnabledEvalChannelsByID(ctx)
		if err != nil {
			return err
		}
	}

	var tasks []dispatchTask
	var suppressed []deliveryInsert
	type procCaptureKey struct {
		serverID  int64
		condition string
	}
	capturedProcs := make(map[procCaptureKey]TopProcessCaptureResult)

	for _, rule := range rules {
		if err := ctx.Err(); err != nil {
			return err
		}

		matched := matchServersForRule(rule.Rule, servers)
		if fullCycle {
			if err := s.cleanupOutOfScopeStates(ctx, rule.ID, matched); err != nil {
				return err
			}
		}

		for _, srv := range matched {
			snap := srv.Snapshot
			if down := downServices[srv.ID]; len(down) > 0 || rule.Condition == ConditionServiceDown {
				var copied evalSnapshot
				if snap != nil {
					copied = *snap
				}
				copied.DownServices = down
				snap = &copied
			}
			breaching, lastValue, summary := evaluateCondition(rule.Rule, srv.Name, snap)
			if !breaching && !existingStates[alertStateKey{ruleID: rule.ID, serverID: srv.ID}] {
				continue
			}
			action, eventType, transitionEvent, err := s.applyStateTransition(ctx, rule, srv, breaching, lastValue, summary)
			if err != nil {
				return err
			}
			now := s.store.clock()
			_, snoozed := activeSnoozes[srv.ID]
			maintSuppressed := activeMaint[srv.ID]

			var topProcsRes TopProcessCaptureResult
			if !snoozed && !maintSuppressed &&
				(rule.Condition == ConditionCPUHigh || rule.Condition == ConditionMemoryHigh) &&
				(transitionEvent == EventFiring || (action == evalActionNotify && eventType == EventFiring)) {
				key := procCaptureKey{serverID: srv.ID, condition: rule.Condition}
				if cached, ok := capturedProcs[key]; ok {
					topProcsRes = cached
				} else {
					topProcsRes = s.captureTopProcesses(ctx, srv.ID, rule.Condition)
					capturedProcs[key] = topProcsRes
				}
				if len(topProcsRes.Processes) > 0 || topProcsRes.Restricted {
					if pErr := s.store.setAlertStateTopProcesses(ctx, rule.ID, srv.ID, topProcsRes); pErr != nil && s.log != nil {
						s.log.Warn("persist alert state top processes failed", "rule_id", rule.ID, "server_id", srv.ID, "error", pErr)
					}
				}
			}

			if transitionEvent != "" && !snoozed && !(transitionEvent == EventFiring && maintSuppressed) {
				sid := srv.ID
				s.emitInAppAlert(ctx, transitionEvent, rule.Name, rule.Severity, rule.Condition, rule.ID, &sid, nil, srv.Name, summary)
			}
			if s.forensics != nil {
				if transitionEvent == EventFiring && !snoozed && !maintSuppressed {
					rid := rule.ID
					eventID, fErr := s.forensics.RecordEventAndTrigger(ctx, &rid, rule.Name, rule.Condition, rule.Severity, srv.ID, srv.Name, summary, now)
					if fErr != nil && s.log != nil {
						s.log.Warn("record alert event for forensics failed", "rule_id", rule.ID, "server_id", srv.ID, "error", fErr)
					} else if eventID > 0 && (len(topProcsRes.Processes) > 0 || topProcsRes.Restricted) {
						if pErr := s.store.setAlertEventTopProcesses(ctx, eventID, topProcsRes); pErr != nil && s.log != nil {
							s.log.Warn("persist alert event top processes failed", "event_id", eventID, "server_id", srv.ID, "error", pErr)
						}
					}
				} else if transitionEvent == EventResolved {
					if fErr := s.forensics.ResolveOpenEvents(ctx, rule.ID, srv.ID, now); fErr != nil && s.log != nil {
						s.log.Warn("resolve open alert events failed", "rule_id", rule.ID, "server_id", srv.ID, "error", fErr)
					}
				}
			}
			switch action {
			case evalActionNotify:
				if snoozed || (eventType == EventFiring && maintSuppressed) {
					continue
				}
				targetChannels := rule.EnabledChannels
				if len(enabledRoutingRules) > 0 {
					srvGroups := make([]int64, 0, len(srv.Groups))
					for gid := range srv.Groups {
						srvGroups = append(srvGroups, gid)
					}
					if routed, chIDs := ResolveRoutedChannelIDs(enabledRoutingRules, rule.Severity, srvGroups); routed {
						targetChannels = make([]evalChannel, 0, len(chIDs))
						for _, cid := range chIDs {
							if ch, ok := routedChannelsByID[cid]; ok {
								targetChannels = append(targetChannels, ch)
							}
						}
					}
				}
				if len(targetChannels) == 0 {
					continue
				}
				var payloadTopProcs []TopProcess
				var payloadRestricted bool
				if eventType == EventFiring {
					payloadTopProcs = topProcsRes.Processes
					payloadRestricted = topProcsRes.Restricted
				}
				payload := NotificationPayload{
					Event:                  eventType,
					Severity:               rule.Severity,
					RuleID:                 rule.ID,
					RuleName:               rule.Name,
					Condition:              rule.Condition,
					Threshold:              rule.Threshold,
					ServerID:               srv.ID,
					Server:                 srv.Name,
					Summary:                summary,
					Value:                  lastValue,
					TopProcesses:           payloadTopProcs,
					TopProcessesRestricted: payloadRestricted,
					Timestamp:              now,
				}
				for _, ch := range targetChannels {
					tasks = append(tasks, dispatchTask{
						Rule:    rule,
						Server:  srv,
						Channel: ch,
						Payload: payload,
					})
				}
			case evalActionSuppressedCooldown:
				for _, ch := range rule.EnabledChannels {
					rid := rule.ID
					sid := srv.ID
					cid := ch.ID
					suppressed = append(suppressed, deliveryInsert{
						RuleID:         &rid,
						RuleName:       rule.Name,
						ServerID:       &sid,
						ServerName:     srv.Name,
						ChannelID:      &cid,
						ChannelName:    ch.Name,
						ChannelKind:    ch.Kind,
						EventType:      EventFiring,
						Severity:       rule.Severity,
						Summary:        summary,
						DeliveryStatus: DeliverySuppressedCooldown,
						CreatedAt:      now,
					})
				}
			}
		}
	}

	for _, item := range suppressed {
		if err := s.store.insertDelivery(ctx, item); err != nil {
			s.log.Warn("insert suppressed alert delivery failed", "error", err)
		}
	}

	if len(tasks) > 0 {
		s.dispatchBatch(ctx, tasks)
	}
	return nil
}

type alertStateKey struct {
	ruleID   int64
	serverID int64
}

func (s *Service) loadEnabledEvalChannelsByID(ctx context.Context) (map[int64]evalChannel, error) {
	rows, err := s.store.db.QueryContext(ctx, `
		SELECT id, name, kind, encrypted_config
		FROM alert_channels
		WHERE enabled = TRUE
		ORDER BY id ASC`)
	if err != nil {
		return nil, classifyDBError(err)
	}
	defer rows.Close()

	out := make(map[int64]evalChannel)
	for rows.Next() {
		var ch evalChannel
		var enc []byte
		if err := rows.Scan(&ch.ID, &ch.Name, &ch.Kind, &enc); err != nil {
			return nil, classifyDBError(err)
		}
		cfg, err := s.store.decryptChannelConfig(ch.Kind, enc)
		if err != nil {
			if s.log != nil {
				s.log.Warn("decrypt routed alert channel failed", "channel_id", ch.ID, "error", err)
			}
			continue
		}
		ch.Config = cfg
		out[ch.ID] = ch
	}
	return out, classifyDBError(rows.Err())
}

func (s *Service) preloadAlertStates(ctx context.Context, ruleIDs, serverIDs []int64) (map[alertStateKey]bool, error) {
	out := make(map[alertStateKey]bool)
	if len(ruleIDs) == 0 || len(serverIDs) == 0 {
		return out, nil
	}
	rows, err := s.store.db.QueryContext(ctx, `
		SELECT rule_id, server_id
		FROM alert_states
		WHERE rule_id = ANY($1) AND server_id = ANY($2)`,
		ruleIDs, serverIDs,
	)
	if err != nil {
		return nil, classifyDBError(err)
	}
	defer rows.Close()
	for rows.Next() {
		var k alertStateKey
		if err := rows.Scan(&k.ruleID, &k.serverID); err != nil {
			return nil, classifyDBError(err)
		}
		out[k] = true
	}
	if err := rows.Err(); err != nil {
		return nil, classifyDBError(err)
	}
	return out, nil
}

type evalAction uint8

const (
	evalActionNone evalAction = iota
	evalActionNotify
	evalActionSuppressedCooldown
)

func (s *Service) applyStateTransition(
	ctx context.Context,
	rule evalRule,
	srv evalServer,
	breaching bool,
	lastValue *float64,
	summary string,
) (evalAction, string, string, error) {
	var action evalAction
	var eventType string
	var transitionEvent string

	err := s.store.runTx(ctx, func(tx *sql.Tx) error {
		var prevStatus string
		var prevBreachCount int
		var prevFiredAt, prevLastNotifiedAt, prevAckAt sql.NullTime
		rowExists := true

		err := tx.QueryRowContext(ctx, `
			SELECT status, breach_count, fired_at, last_notified_at, acknowledged_at
			FROM alert_states
			WHERE rule_id = $1 AND server_id = $2
			FOR UPDATE`, rule.ID, srv.ID,
		).Scan(&prevStatus, &prevBreachCount, &prevFiredAt, &prevLastNotifiedAt, &prevAckAt)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				rowExists = false
				prevStatus = StateOK
				prevBreachCount = 0
			} else {
				return err
			}
		}

		now := s.store.clock()
		cooldown := time.Duration(rule.CooldownMinutes) * time.Minute

		if breaching {
			nextBreach := prevBreachCount + 1
			if nextBreach >= rule.ConsecutiveSamples {
				firedAt := now
				if prevStatus == StateFiring && prevFiredAt.Valid {
					firedAt = prevFiredAt.Time.UTC()
				}

				var nextLastNotified *time.Time
				if prevLastNotifiedAt.Valid {
					t := prevLastNotifiedAt.Time.UTC()
					nextLastNotified = &t
				}

				transitionedToFiring := prevStatus != StateFiring
				cooldownElapsed := !prevLastNotifiedAt.Valid || now.Sub(prevLastNotifiedAt.Time.UTC()) >= cooldown

				if transitionedToFiring {
					action = evalActionNotify
					eventType = EventFiring
					transitionEvent = EventFiring
					if len(rule.EnabledChannels) > 0 {
						t := now
						nextLastNotified = &t
					}
				} else if !prevAckAt.Valid {
					if cooldownElapsed {
						action = evalActionNotify
						eventType = EventFiring
						if len(rule.EnabledChannels) > 0 {
							t := now
							nextLastNotified = &t
						}
					} else if len(rule.EnabledChannels) > 0 {
						action = evalActionSuppressedCooldown
					}
				}

				_, err := tx.ExecContext(ctx, `
					INSERT INTO alert_states (
						rule_id, server_id, status, breach_count, last_value,
						summary, fired_at, last_notified_at, acknowledged_at, acknowledged_by, updated_at
					)
					VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NULL, NULL, $9)
					ON CONFLICT (rule_id, server_id) DO UPDATE SET
						status = EXCLUDED.status,
						breach_count = EXCLUDED.breach_count,
						last_value = EXCLUDED.last_value,
						summary = EXCLUDED.summary,
						fired_at = COALESCE(alert_states.fired_at, EXCLUDED.fired_at),
						last_notified_at = COALESCE(EXCLUDED.last_notified_at, alert_states.last_notified_at),
						updated_at = EXCLUDED.updated_at`,
					rule.ID, srv.ID, StateFiring, nextBreach, lastValue,
					summary, firedAt, nextLastNotified, now,
				)
				return err
			}

			_, err := tx.ExecContext(ctx, `
				INSERT INTO alert_states (
					rule_id, server_id, status, breach_count, last_value,
					summary, fired_at, last_notified_at, acknowledged_at, acknowledged_by, updated_at
				)
				VALUES ($1, $2, $3, $4, $5, $6, NULL, NULL, NULL, NULL, $7)
				ON CONFLICT (rule_id, server_id) DO UPDATE SET
					status = EXCLUDED.status,
					breach_count = EXCLUDED.breach_count,
					last_value = EXCLUDED.last_value,
					summary = EXCLUDED.summary,
					updated_at = EXCLUDED.updated_at`,
				rule.ID, srv.ID, StateOK, nextBreach, lastValue, summary, now,
			)
			return err
		}

		// Not breaching.
		if !rowExists {
			return nil
		}
		if prevStatus == StateFiring {
			if _, err := tx.ExecContext(ctx, `
				UPDATE alert_states
				SET status = $1, breach_count = 0, last_value = $2, summary = $3,
				    fired_at = NULL, last_notified_at = NULL,
				    acknowledged_at = NULL, acknowledged_by = NULL,
				    top_processes = NULL, top_processes_restricted = FALSE, updated_at = $4
				WHERE rule_id = $5 AND server_id = $6`,
				StateOK, lastValue, summary, now, rule.ID, srv.ID,
			); err != nil {
				return err
			}
			if rule.NotifyOnResolve {
				transitionEvent = EventResolved
				if len(rule.EnabledChannels) > 0 {
					action = evalActionNotify
					eventType = EventResolved
				}
			}
			return nil
		}

		if prevBreachCount > 0 {
			_, err := tx.ExecContext(ctx, `
				UPDATE alert_states
				SET breach_count = 0, last_value = $1, summary = $2, updated_at = $3
				WHERE rule_id = $4 AND server_id = $5`,
				lastValue, summary, now, rule.ID, srv.ID,
			)
			return err
		}
		return nil
	})

	return action, eventType, transitionEvent, err
}

func (s *Service) captureTopProcesses(ctx context.Context, serverID int64, condition string) TopProcessCaptureResult {
	if s.processCapturer == nil || serverID <= 0 {
		return TopProcessCaptureResult{}
	}
	if condition != ConditionCPUHigh && condition != ConditionMemoryHigh {
		return TopProcessCaptureResult{}
	}
	capCtx, cancel := context.WithTimeout(ctx, s.processCaptureTimeout)
	defer cancel()

	res, err := s.processCapturer.CaptureTopProcesses(capCtx, serverID, condition)
	if err != nil {
		if s.log != nil {
			s.log.Warn("top process capture failed; dispatching alert without top processes",
				"server_id", serverID, "condition", condition, "error", err)
		}
		return TopProcessCaptureResult{}
	}
	res.Processes = SanitizeTopProcesses(res.Processes, condition)
	return res
}

func (s *Service) cleanupOutOfScopeStates(ctx context.Context, ruleID int64, matched []evalServer) error {
	if len(matched) == 0 {
		_, err := s.store.db.ExecContext(ctx, `
			UPDATE alert_states
			SET status = $1, breach_count = 0, fired_at = NULL, last_notified_at = NULL,
			    acknowledged_at = NULL, acknowledged_by = NULL,
			    top_processes = NULL, top_processes_restricted = FALSE, updated_at = $2
			WHERE rule_id = $3 AND (status = 'firing' OR breach_count > 0)`,
			StateOK, s.store.clock(), ruleID,
		)
		return classifyDBError(err)
	}
	ids := make([]int64, len(matched))
	for i, srv := range matched {
		ids[i] = srv.ID
	}
	_, err := s.store.db.ExecContext(ctx, `
		UPDATE alert_states
		SET status = $1, breach_count = 0, fired_at = NULL, last_notified_at = NULL,
		    acknowledged_at = NULL, acknowledged_by = NULL,
		    top_processes = NULL, top_processes_restricted = FALSE, updated_at = $2
		WHERE rule_id = $3 AND (status = 'firing' OR breach_count > 0) AND NOT (server_id = ANY($4))`,
		StateOK, s.store.clock(), ruleID, ids,
	)
	return classifyDBError(err)
}

func (s *Service) dispatchBatch(ctx context.Context, tasks []dispatchTask) {
	workerCount := s.workers
	if len(tasks) < workerCount {
		workerCount = len(tasks)
	}
	if workerCount < 1 {
		workerCount = 1
	}

	bufCap := s.queueSize
	if len(tasks) < bufCap {
		bufCap = len(tasks)
	}
	taskCh := make(chan dispatchTask, bufCap)

	var wg sync.WaitGroup
	for i := 0; i < workerCount; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for t := range taskCh {
				s.executeDispatchTask(ctx, t)
			}
		}()
	}

	for _, t := range tasks {
		select {
		case taskCh <- t:
		case <-ctx.Done():
			close(taskCh)
			wg.Wait()
			return
		}
	}
	close(taskCh)
	wg.Wait()
}

func (s *Service) executeDispatchTask(ctx context.Context, t dispatchTask) {
	rid := t.Rule.ID
	sid := t.Server.ID
	cid := t.Channel.ID
	now := s.store.clock()

	var res SendResult
	if t.Channel.DecryptErr != nil {
		res = SendResult{
			OK:           false,
			Status:       DeliveryFailed,
			ErrorMessage: "channel secret decryption unavailable",
		}
	} else {
		res = s.notifier.Send(ctx, t.Channel.Kind, t.Channel.Config, t.Payload)
	}

	if err := s.store.insertDelivery(ctx, deliveryInsert{
		RuleID:                 &rid,
		RuleName:               t.Rule.Name,
		ServerID:               &sid,
		ServerName:             t.Server.Name,
		ChannelID:              &cid,
		ChannelName:            t.Channel.Name,
		ChannelKind:            t.Channel.Kind,
		EventType:              t.Payload.Event,
		Severity:               t.Rule.Severity,
		Summary:                t.Payload.Summary,
		DeliveryStatus:         res.Status,
		HTTPStatus:             res.HTTPStatus,
		ErrorMessage:           res.ErrorMessage,
		TopProcesses:           t.Payload.TopProcesses,
		TopProcessesRestricted: t.Payload.TopProcessesRestricted,
		CreatedAt:              now,
	}); err != nil {
		s.log.Warn("insert alert delivery failed", "rule_id", rid, "server_id", sid, "channel_id", cid, "error", err)
	}
}

func (s *Service) loadEnabledRulesForEval(ctx context.Context) ([]evalRule, error) {
	rows, err := s.store.db.QueryContext(ctx, ruleSelectSQL+` WHERE r.enabled = TRUE ORDER BY r.id ASC`)
	if err != nil {
		return nil, classifyDBError(err)
	}
	defer rows.Close()

	var rules []evalRule
	byRule := make(map[int64]int)
	for rows.Next() {
		r, err := scanRuleBase(rows)
		if err != nil {
			return nil, classifyDBError(err)
		}
		byRule[r.ID] = len(rules)
		rules = append(rules, evalRule{Rule: r})
	}
	if err := rows.Err(); err != nil {
		return nil, classifyDBError(err)
	}
	if len(rules) == 0 {
		return nil, nil
	}

	chRows, err := s.store.db.QueryContext(ctx, `
		SELECT rc.rule_id, c.id, c.name, c.kind, c.encrypted_config
		FROM alert_rule_channels rc
		JOIN alert_channels c ON c.id = rc.channel_id
		JOIN alert_rules r ON r.id = rc.rule_id
		WHERE r.enabled = TRUE AND c.enabled = TRUE
		ORDER BY c.id ASC`)
	if err != nil {
		return nil, classifyDBError(err)
	}
	defer chRows.Close()

	for chRows.Next() {
		var ruleID, chID int64
		var chName, chKind string
		var encCfg []byte
		if err := chRows.Scan(&ruleID, &chID, &chName, &chKind, &encCfg); err != nil {
			return nil, classifyDBError(err)
		}
		idx, ok := byRule[ruleID]
		if !ok {
			continue
		}
		cfg, decErr := s.store.decryptChannelConfig(chKind, encCfg)
		rules[idx].EnabledChannels = append(rules[idx].EnabledChannels, evalChannel{
			ID:         chID,
			Name:       chName,
			Kind:       chKind,
			Config:     cfg,
			DecryptErr: decErr,
		})
	}
	if err := chRows.Err(); err != nil {
		return nil, classifyDBError(err)
	}
	return rules, nil
}

func (s *Service) loadServersForEval(ctx context.Context, targetServerIDs []int64) ([]evalServer, error) {
	query := `
		SELECT s.id, s.name, m.operational_status, m.cpu_percent, m.memory_used_percent, m.disk_data, m.net_rx_bps, m.net_tx_bps, m.temp_cpu_c, m.temp_max_c, m.error_code
		FROM servers s
		LEFT JOIN server_monitoring_snapshots m ON m.server_id = s.id`
	var args []any
	if targetServerIDs != nil {
		if len(targetServerIDs) == 0 {
			return nil, nil
		}
		query += ` WHERE s.id = ANY($1)`
		args = append(args, targetServerIDs)
	}
	query += ` ORDER BY s.id ASC`

	rows, err := s.store.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, classifyDBError(err)
	}
	defer rows.Close()

	servers := make([]evalServer, 0)
	byID := make(map[int64]int)
	for rows.Next() {
		var srv evalServer
		var opStatus, diskRaw, errCode sql.NullString
		var cpu, mem, netRXBps, netTXBps, tempCPUC, tempMaxC sql.NullFloat64
		if err := rows.Scan(&srv.ID, &srv.Name, &opStatus, &cpu, &mem, &diskRaw, &netRXBps, &netTXBps, &tempCPUC, &tempMaxC, &errCode); err != nil {
			return nil, classifyDBError(err)
		}
		srv.Groups = make(map[int64]struct{})
		srv.Tags = make(map[int64]struct{})
		if opStatus.Valid {
			snap := &evalSnapshot{
				OperationalStatus: opStatus.String,
			}
			if cpu.Valid {
				v := cpu.Float64
				snap.CPUPercent = &v
			}
			if mem.Valid {
				v := mem.Float64
				snap.MemoryUsedPercent = &v
			}
			if netRXBps.Valid {
				v := netRXBps.Float64
				snap.NetRXBps = &v
			}
			if netTXBps.Valid {
				v := netTXBps.Float64
				snap.NetTXBps = &v
			}
			if tempCPUC.Valid {
				v := tempCPUC.Float64
				snap.TempCPUC = &v
			}
			if tempMaxC.Valid {
				v := tempMaxC.Float64
				snap.TempMaxC = &v
			}
			if errCode.Valid && errCode.String != "" {
				v := errCode.String
				snap.ErrorCode = &v
			}
			if diskRaw.Valid && diskRaw.String != "" {
				var d server.DiskData
				if err := json.Unmarshal([]byte(diskRaw.String), &d); err == nil {
					snap.DiskData = &d
				}
			}
			srv.Snapshot = snap
		}
		byID[srv.ID] = len(servers)
		servers = append(servers, srv)
	}
	if err := rows.Err(); err != nil {
		return nil, classifyDBError(err)
	}
	if len(servers) == 0 {
		return servers, nil
	}

	groupQuery := `SELECT server_id, group_id FROM server_group_members`
	var groupArgs []any
	if targetServerIDs != nil {
		groupQuery += ` WHERE server_id = ANY($1)`
		groupArgs = append(groupArgs, targetServerIDs)
	}
	gRows, err := s.store.db.QueryContext(ctx, groupQuery, groupArgs...)
	if err != nil {
		return nil, classifyDBError(err)
	}
	defer gRows.Close()
	for gRows.Next() {
		var sid, gid int64
		if err := gRows.Scan(&sid, &gid); err != nil {
			return nil, classifyDBError(err)
		}
		if idx, ok := byID[sid]; ok {
			servers[idx].Groups[gid] = struct{}{}
		}
	}
	if err := gRows.Err(); err != nil {
		return nil, classifyDBError(err)
	}

	tagQuery := `SELECT server_id, tag_id FROM server_tag_members`
	var tagArgs []any
	if targetServerIDs != nil {
		tagQuery += ` WHERE server_id = ANY($1)`
		tagArgs = append(tagArgs, targetServerIDs)
	}
	tRows, err := s.store.db.QueryContext(ctx, tagQuery, tagArgs...)
	if err != nil {
		return nil, classifyDBError(err)
	}
	defer tRows.Close()
	for tRows.Next() {
		var sid, tid int64
		if err := tRows.Scan(&sid, &tid); err != nil {
			return nil, classifyDBError(err)
		}
		if idx, ok := byID[sid]; ok {
			servers[idx].Tags[tid] = struct{}{}
		}
	}
	if err := tRows.Err(); err != nil {
		return nil, classifyDBError(err)
	}

	return servers, nil
}

func matchServersForRule(rule Rule, servers []evalServer) []evalServer {
	var matched []evalServer
	for _, srv := range servers {
		switch rule.ScopeType {
		case ScopeAll:
			matched = append(matched, srv)
		case ScopeServer:
			if rule.ScopeID != nil && srv.ID == *rule.ScopeID {
				matched = append(matched, srv)
			}
		case ScopeGroup:
			if rule.ScopeID != nil {
				if _, ok := srv.Groups[*rule.ScopeID]; ok {
					matched = append(matched, srv)
				}
			}
		case ScopeTag:
			if rule.ScopeID != nil {
				if _, ok := srv.Tags[*rule.ScopeID]; ok {
					matched = append(matched, srv)
				}
			}
		}
	}
	return matched
}

func statusLabel(snap *evalSnapshot) string {
	if snap == nil || snap.OperationalStatus == "" {
		return "unknown"
	}
	return snap.OperationalStatus
}

func isFinite(v float64) bool {
	return !math.IsNaN(v) && !math.IsInf(v, 0)
}

func extractDiskPercent(d *server.DiskData) (float64, bool) {
	if d == nil {
		return 0, false
	}
	if d.Primary != nil && isFinite(d.Primary.UsedPercent) {
		return d.Primary.UsedPercent, true
	}
	if d.Root != nil && isFinite(d.Root.UsedPercent) {
		return d.Root.UsedPercent, true
	}
	var maxVal float64
	found := false
	for _, fs := range d.Filesystems {
		if !isFinite(fs.UsedPercent) {
			continue
		}
		if !found || fs.UsedPercent > maxVal {
			maxVal = fs.UsedPercent
			found = true
		}
	}
	return maxVal, found
}

// loadDownServicesByServerIDs batch-loads failing effective watchlist items
// (respecting servers.watchlist_mode inherit/override) in one SQL query.
func (s *Service) loadDownServicesByServerIDs(ctx context.Context, serverIDs []int64) (map[int64][]string, error) {
	out := make(map[int64][]string, len(serverIDs))
	if len(serverIDs) == 0 {
		return out, nil
	}
	rows, err := s.store.db.QueryContext(ctx, `
		WITH effective AS (
			SELECT s.id AS server_id, i.runtime, i.unit_name
			FROM servers s
			JOIN service_watchlist_items i
			  ON i.scope_type = 'server' AND i.target_id = s.id AND i.enabled = TRUE
			WHERE s.id = ANY($1)
			UNION
			SELECT s.id AS server_id, i.runtime, i.unit_name
			FROM servers s
			JOIN server_group_members gm ON gm.server_id = s.id
			JOIN service_watchlist_items i
			  ON i.scope_type = 'group' AND i.target_id = gm.group_id AND i.enabled = TRUE
			WHERE s.id = ANY($1) AND s.watchlist_mode = 'inherit'
		)
		SELECT e.server_id, e.unit_name, st.status
		FROM effective e
		JOIN server_service_statuses st
		  ON st.server_id = e.server_id AND st.runtime = e.runtime AND st.unit_name = e.unit_name
		WHERE st.status IN ('inactive', 'failed', 'not_found', 'unavailable')
		ORDER BY e.server_id, e.runtime, e.unit_name`, serverIDs)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	for rows.Next() {
		var sid int64
		var unitName, status string
		if err := rows.Scan(&sid, &unitName, &status); err != nil {
			return nil, err
		}
		out[sid] = append(out[sid], fmt.Sprintf("%s (%s)", unitName, status))
	}
	return out, rows.Err()
}

func evaluateCondition(rule Rule, serverName string, snap *evalSnapshot) (breaching bool, lastValue *float64, summary string) {
	switch rule.Condition {
	case ConditionServerOffline:
		if snap != nil && snap.OperationalStatus == "offline" {
			if snap.ErrorCode != nil && *snap.ErrorCode != "" {
				return true, nil, fmt.Sprintf("Server %s is offline (%s)", serverName, *snap.ErrorCode)
			}
			return true, nil, fmt.Sprintf("Server %s is offline", serverName)
		}
		return false, nil, fmt.Sprintf("Server %s recovered (status: %s)", serverName, statusLabel(snap))

	case ConditionServerDegraded:
		if snap != nil && snap.OperationalStatus == "degraded" {
			return true, nil, fmt.Sprintf("Server %s is degraded", serverName)
		}
		return false, nil, fmt.Sprintf("Server %s recovered (status: %s)", serverName, statusLabel(snap))

	case ConditionServiceDown:
		if snap != nil && len(snap.DownServices) > 0 {
			return true, nil, fmt.Sprintf("Service(s) down on %s: %s", serverName, strings.Join(snap.DownServices, ", "))
		}
		return false, nil, fmt.Sprintf("All watched services healthy on %s", serverName)

	case ConditionCPUHigh:
		if snap == nil || snap.OperationalStatus == "offline" || snap.CPUPercent == nil || !isFinite(*snap.CPUPercent) || rule.Threshold == nil {
			return false, nil, fmt.Sprintf("CPU usage unavailable (status: %s)", statusLabel(snap))
		}
		v := *snap.CPUPercent
		if v >= *rule.Threshold {
			return true, &v, fmt.Sprintf("CPU usage %.1f%% >= %.1f%%", v, *rule.Threshold)
		}
		return false, &v, fmt.Sprintf("CPU usage recovered (%.1f%% < %.1f%%)", v, *rule.Threshold)

	case ConditionMemoryHigh:
		if snap == nil || snap.OperationalStatus == "offline" || snap.MemoryUsedPercent == nil || !isFinite(*snap.MemoryUsedPercent) || rule.Threshold == nil {
			return false, nil, fmt.Sprintf("Memory usage unavailable (status: %s)", statusLabel(snap))
		}
		v := *snap.MemoryUsedPercent
		if v >= *rule.Threshold {
			return true, &v, fmt.Sprintf("Memory usage %.1f%% >= %.1f%%", v, *rule.Threshold)
		}
		return false, &v, fmt.Sprintf("Memory usage recovered (%.1f%% < %.1f%%)", v, *rule.Threshold)

	case ConditionDiskHigh:
		if snap == nil || snap.OperationalStatus == "offline" || rule.Threshold == nil {
			return false, nil, fmt.Sprintf("Disk usage unavailable (status: %s)", statusLabel(snap))
		}
		v, ok := extractDiskPercent(snap.DiskData)
		if !ok {
			return false, nil, fmt.Sprintf("Disk usage unavailable (status: %s)", statusLabel(snap))
		}
		if v >= *rule.Threshold {
			return true, &v, fmt.Sprintf("Disk usage %.1f%% >= %.1f%%", v, *rule.Threshold)
		}
		return false, &v, fmt.Sprintf("Disk usage recovered (%.1f%% < %.1f%%)", v, *rule.Threshold)

	case ConditionDiskInode:
		if snap == nil || snap.OperationalStatus == "offline" || rule.Threshold == nil {
			return false, nil, fmt.Sprintf("Disk inode usage unavailable (status: %s)", statusLabel(snap))
		}
		v, mount, ok := server.ExtractMaxInodePercent(snap.DiskData)
		if !ok {
			return false, nil, fmt.Sprintf("Disk inode usage unavailable (status: %s)", statusLabel(snap))
		}
		if v >= *rule.Threshold {
			return true, &v, fmt.Sprintf("Disk inode usage %.1f%% on %s >= %.1f%%", v, mount, *rule.Threshold)
		}
		return false, &v, fmt.Sprintf("Disk inode usage recovered on %s (%.1f%% < %.1f%%)", mount, v, *rule.Threshold)

	case ConditionNetRXHigh:
		if snap == nil || snap.OperationalStatus == "offline" || snap.NetRXBps == nil || !isFinite(*snap.NetRXBps) || rule.Threshold == nil {
			return false, nil, fmt.Sprintf("Network RX unavailable (status: %s)", statusLabel(snap))
		}
		v := *snap.NetRXBps / 1_000_000.0
		if v >= *rule.Threshold {
			return true, &v, fmt.Sprintf("Network RX %.2f MB/s >= %.2f MB/s", v, *rule.Threshold)
		}
		return false, &v, fmt.Sprintf("Network RX recovered (%.2f MB/s < %.2f MB/s)", v, *rule.Threshold)

	case ConditionNetTXHigh:
		if snap == nil || snap.OperationalStatus == "offline" || snap.NetTXBps == nil || !isFinite(*snap.NetTXBps) || rule.Threshold == nil {
			return false, nil, fmt.Sprintf("Network TX unavailable (status: %s)", statusLabel(snap))
		}
		v := *snap.NetTXBps / 1_000_000.0
		if v >= *rule.Threshold {
			return true, &v, fmt.Sprintf("Network TX %.2f MB/s >= %.2f MB/s", v, *rule.Threshold)
		}
		return false, &v, fmt.Sprintf("Network TX recovered (%.2f MB/s < %.2f MB/s)", v, *rule.Threshold)

	case ConditionTempHigh:
		if snap == nil || snap.OperationalStatus == "offline" || rule.Threshold == nil {
			return false, nil, ""
		}
		var val *float64
		if snap.TempMaxC != nil && isFinite(*snap.TempMaxC) {
			val = snap.TempMaxC
		} else if snap.TempCPUC != nil && isFinite(*snap.TempCPUC) {
			val = snap.TempCPUC
		}
		if val == nil {
			return false, nil, ""
		}
		v := *val
		if v >= *rule.Threshold {
			return true, &v, fmt.Sprintf("Temperature %.1f°C >= %.1f°C", v, *rule.Threshold)
		}
		return false, &v, fmt.Sprintf("Temperature recovered (%.1f°C < %.1f°C)", v, *rule.Threshold)

	default:
		return false, nil, "unknown condition"
	}
}

// BroadcastNotification dispatches a standalone alert notification across all
// currently enabled alert channels (Telegram & Webhook) and records deliveries.
func (s *Service) BroadcastNotification(ctx context.Context, payload NotificationPayload) error {
	rows, err := s.store.db.QueryContext(ctx, `
		SELECT id, name, kind, encrypted_config
		FROM alert_channels
		WHERE enabled = TRUE
		ORDER BY id ASC`)
	if err != nil {
		return classifyDBError(err)
	}
	defer rows.Close()

	var channels []evalChannel
	for rows.Next() {
		var chID int64
		var chName, chKind string
		var encCfg []byte
		if err := rows.Scan(&chID, &chName, &chKind, &encCfg); err != nil {
			return classifyDBError(err)
		}
		cfg, decErr := s.store.decryptChannelConfig(chKind, encCfg)
		channels = append(channels, evalChannel{
			ID:         chID,
			Name:       chName,
			Kind:       chKind,
			Config:     cfg,
			DecryptErr: decErr,
		})
	}
	if err := rows.Err(); err != nil {
		return classifyDBError(err)
	}
	if len(channels) == 0 {
		return nil
	}

	now := s.store.clock()
	if payload.Timestamp.IsZero() {
		payload.Timestamp = now
	}
	var serverID *int64
	if payload.ServerID > 0 {
		v := payload.ServerID
		serverID = &v
	}

	for _, ch := range channels {
		if err := ctx.Err(); err != nil {
			return err
		}
		cid := ch.ID
		var res SendResult
		if ch.DecryptErr != nil {
			res = SendResult{
				OK:           false,
				Status:       DeliveryFailed,
				ErrorMessage: "channel secret decryption unavailable",
			}
		} else {
			res = s.notifier.Send(ctx, ch.Kind, ch.Config, payload)
		}

		if err := s.store.insertDelivery(ctx, deliveryInsert{
			RuleID:         nil,
			RuleName:       payload.RuleName,
			ServerID:       serverID,
			ServerName:     payload.Server,
			ChannelID:      &cid,
			ChannelName:    ch.Name,
			ChannelKind:    ch.Kind,
			EventType:      payload.Event,
			Severity:       payload.Severity,
			Summary:        payload.Summary,
			DeliveryStatus: res.Status,
			HTTPStatus:     res.HTTPStatus,
			ErrorMessage:   res.ErrorMessage,
			CreatedAt:      now,
		}); err != nil {
			s.log.Warn("insert certificate alert delivery failed", "channel_id", cid, "error", err)
		}
	}
	return nil
}

// SendDigestToChannels dispatches a combined triage digest concurrently across
// the specified enabled alert channels using a bounded semaphore.
func (s *Service) SendDigestToChannels(ctx context.Context, channelIDs []int64, msg DigestMessage) (DigestSendReport, error) {
	seen := make(map[int64]struct{}, len(channelIDs))
	uniqueIDs := make([]int64, 0, len(channelIDs))
	for _, id := range channelIDs {
		if id <= 0 {
			continue
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		uniqueIDs = append(uniqueIDs, id)
	}
	if len(uniqueIDs) == 0 {
		return DigestSendReport{}, fmt.Errorf("%w: at least one valid channel id is required", ErrInvalidInput)
	}

	type digestTarget struct {
		channel Channel
		cfg     ChannelSecretConfig
	}
	targets := make([]digestTarget, 0, len(uniqueIDs))
	for _, id := range uniqueIDs {
		ch, cfg, err := s.store.loadChannelSecret(ctx, id)
		if err != nil {
			if errors.Is(err, ErrNotFound) {
				continue
			}
			return DigestSendReport{}, err
		}
		if !ch.Enabled {
			continue
		}
		targets = append(targets, digestTarget{channel: ch, cfg: cfg})
	}
	if len(targets) == 0 {
		return DigestSendReport{}, fmt.Errorf("%w: no enabled alert channels found", ErrNotFound)
	}

	if msg.Timestamp.IsZero() {
		msg.Timestamp = s.store.clock()
	}

	const maxDigestConcurrency = 4
	sem := make(chan struct{}, maxDigestConcurrency)
	var (
		mu     sync.Mutex
		wg     sync.WaitGroup
		report DigestSendReport
	)

	for _, target := range targets {
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			wg.Wait()
			return report, ctx.Err()
		}
		wg.Add(1)
		go func(t digestTarget) {
			defer wg.Done()
			defer func() { <-sem }()

			res := s.notifier.SendDigest(ctx, t.channel.Kind, t.cfg, msg)
			mu.Lock()
			defer mu.Unlock()
			if res.OK {
				report.Sent++
				return
			}
			report.Failed++
			errMsg := res.ErrorMessage
			if errMsg == "" {
				errMsg = "delivery failed"
			}
			report.Errors = append(report.Errors, fmt.Sprintf("%s (%s): %s", t.channel.Name, t.channel.Kind, errMsg))
		}(target)
	}
	wg.Wait()
	return report, nil
}
