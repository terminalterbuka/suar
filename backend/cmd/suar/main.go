// Command suar runs the Suar server.
//
// Usage:
//
//	suar [serve]     start the HTTP server (default)
//	suar healthcheck probe the local server's health endpoint (for container HEALTHCHECK)
//	suar version     print the build version
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"suar/internal/alerts"
	"suar/internal/approvals"
	"suar/internal/audit"
	"suar/internal/auth"
	"suar/internal/authwatch"
	"suar/internal/backup"
	"suar/internal/cert"
	"suar/internal/config"
	"suar/internal/database"
	"suar/internal/files"
	"suar/internal/forensics"
	"suar/internal/hardening"
	"suar/internal/health"
	"suar/internal/httpapi"
	"suar/internal/logs"
	"suar/internal/maintenance"
	"suar/internal/mcp"
	"suar/internal/monitorsvc"
	"suar/internal/network"
	"suar/internal/notifications"
	"suar/internal/oidc"
	"suar/internal/probes"
	"suar/internal/runbooks"
	"suar/internal/runtime"
	"suar/internal/server"
	"suar/internal/ssh"
	"suar/internal/storage"
	"suar/internal/terminal"
	"suar/internal/triage"
	"suar/internal/updates"
	"suar/internal/vault"
	"suar/internal/version"
	"suar/internal/watchlist"
)

func main() {
	cmd := "serve"
	if len(os.Args) > 1 {
		cmd = os.Args[1]
	}

	var err error
	switch cmd {
	case "serve":
		err = serve()
	case "healthcheck":
		err = healthcheck()
	case "version":
		fmt.Println(version.Get().Version)
	default:
		err = fmt.Errorf("unknown command %q (want serve, healthcheck or version)", cmd)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "suar:", err)
		os.Exit(1)
	}
}

func serve() error {
	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("invalid configuration: %w", err)
	}

	log := newLogger(cfg)
	slog.SetDefault(log)
	info := version.Get()
	log.Info("starting Suar", "version", info.Version, "commit", info.Commit, "config", cfg)

	// signalCtx only triggers shutdown orchestration. It must not be used as
	// the parent of HTTP request contexts or long-lived runtime contexts.
	signalCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	startupCtx, cancelStartup := context.WithCancel(context.Background())
	defer cancelStartup()

	db, err := database.Open(startupCtx, cfg.DatabaseURL, database.PoolConfig{
		MaxOpenConns:    cfg.DatabaseMaxOpenConns,
		MaxIdleConns:    cfg.DatabaseMaxIdleConns,
		ConnMaxLifetime: cfg.DatabaseConnMaxLifetime,
		ConnMaxIdleTime: cfg.DatabaseConnMaxIdleTime,
	})
	if err != nil {
		return err
	}
	// The database is closed explicitly after every DB user has stopped. The
	// defer is only a safety net for early returns before that point.
	dbClosed := false
	closeDB := func() error {
		if dbClosed {
			return nil
		}
		dbClosed = true
		return db.Close()
	}
	defer func() { _ = closeDB() }()
	// Used only when handlers are still active: mark the handle as dealt with
	// so the safety-net defer cannot close the DB prematurely. The process is
	// exiting anyway, so the OS reclaims the descriptor.
	skipDBClose := func() { dbClosed = true }

	applied, err := database.Migrate(startupCtx, db, database.Migrations())
	if err != nil {
		return fmt.Errorf("migrate database: %w", err)
	}
	schema, _ := database.CurrentVersion(startupCtx, db)
	log.Info("database ready", "schema_version", schema, "applied", applied)

	authStore := auth.NewStore(db)
	authSvc := auth.NewService(authStore, cfg.SessionTTL, log)
	authSvc.SetIdleTimeout(cfg.SessionIdleTimeout)
	notifStore := notifications.NewStore(db)
	notifHub := notifications.NewHub(notifications.HubOptions{})
	authSvc.SetOnBootstrapAdmin(func(ctx context.Context, userID int64) {
		if err := notifStore.SetLastSeenVersion(ctx, userID, info.Version); err != nil {
			log.WarnContext(ctx, "seed bootstrap admin last_seen_version failed", "user_id", userID, "error", err)
		}
	})
	// Bootstrap credentials come straight from the environment; they are
	// never logged, and repeated startups against an initialized database
	// are a no-op.
	if err := authSvc.Bootstrap(startupCtx, os.Getenv(auth.EnvBootstrapUsername), os.Getenv(auth.EnvBootstrapPassword)); err != nil {
		return fmt.Errorf("bootstrap administrator: %w", err)
	}

	// Periodically purge expired sessions so they do not accumulate.
	cleanupCtx, cancelCleanup := context.WithCancel(context.WithoutCancel(startupCtx))
	defer cancelCleanup()
	go cleanupExpiredSessions(cleanupCtx, log, authSvc)

	// Credential vault for AES-256-GCM server credentials.
	key, err := vault.LoadKey(os.LookupEnv, os.ReadFile)
	if err != nil {
		return fmt.Errorf("load credential key: %w", err)
	}
	v := vault.New(key)
	if !v.Available() {
		log.Warn("credential vault encryption key not configured; server credential operations disabled")
	}

	serverStore := server.NewStore(db)
	sshMgr := ssh.NewManager(cfg.SSHConnectTimeout, cfg.SSHCommandTimeout)
	serverSvc := server.NewService(serverStore, v, sshMgr, sshMgr)

	// Audit store for terminal session lifecycle events. Startup
	// recovery closes sessions whose backend died mid-session with a
	// synthetic "interrupted" close event.
	auditStore := audit.NewStore(db)
	maintenanceSvc := maintenance.NewService(db, auditStore, nil)
	serverStore.SetMaintenanceProvider(maintenanceSvc)
	serverSvc.SetAuditWriter(auditStore)
	authSvc.ConfigureTwoFactor(v, auditStore)
	recovered, err := auditStore.CloseInterruptedSessions(startupCtx, time.Now().UTC())
	if err != nil {
		return fmt.Errorf("audit startup recovery: %w", err)
	}
	if recovered > 0 {
		log.Info("audit startup recovery", "interrupted_sessions_closed", recovered)
	}
	recoveredLogs, err := auditStore.CloseInterruptedLogStreams(startupCtx, time.Now().UTC())
	if err != nil {
		return fmt.Errorf("audit log stream startup recovery: %w", err)
	}
	if recoveredLogs > 0 {
		log.Info("audit startup recovery", "interrupted_log_streams_closed", recoveredLogs)
	}

	approvalsStore := approvals.NewStore(db)

	// Interactive terminal registry (v0.4.0): atomic reservation,
	// bounded output queues, watchdogs and audit open/close pairs.
	registry := terminal.NewRegistry(terminal.Options{
		Limits:           cfg.TerminalLimits,
		IdentityResolver: authIdentityResolver{authSvc},
		ActivityRecorder: authSvc,
		Audit:            auditStore,
		Revalidator:      &terminalRevalidator{auth: authSvc, servers: serverSvc, approvals: approvalsStore},
		Log:              log,
	})
	terminalDialer := &sshTerminalDialer{servers: serverSvc, mgr: sshMgr}
	logsSvc := logs.NewService(logs.ServiceOptions{
		Resolver: logsDialResolver{servers: serverSvc},
		Runner:   logsSSHRunner{mgr: sshMgr},
		Audit:    auditStore,
	})
	logsRegistry := logs.NewRegistry(logs.RegistryOptions{
		IdentityResolver: logsIdentityResolver{authSvc},
		Audit:            auditStore,
		Revalidator:      &logsRevalidator{auth: authSvc, servers: serverSvc},
		Log:              log,
	})
	logsDialer := &sshLogsDialer{servers: serverSvc, mgr: sshMgr}
	filesSvc := files.NewService(files.ServiceOptions{
		Resolver: filesDialResolver{servers: serverSvc},
		Opener:   filesSFTPOpener{mgr: sshMgr},
		Audit:    auditStore,
	})
	defer filesSvc.Close()
	runtimeSvc := runtime.NewService(runtime.ServiceOptions{
		Resolver: runtimeServerResolver{servers: serverSvc},
		Opener:   runtimeSessionOpener{mgr: sshMgr},
		Audit:    auditStore,
	})
	runbooksSvc := runbooks.NewService(runbooks.ServiceOptions{
		DB:       db,
		Audit:    auditStore,
		Resolver: runbookServerResolver{servers: serverSvc},
		Runner:   sshMgr,
		Log:      log,
	})
	organizationSvc := server.NewOrganizationService(serverStore, auditStore)
	sshKeySvc := server.NewSSHKeyService(serverStore, v, auditStore)
	fleetSvc := server.NewFleetService(serverStore, serverSvc, cfg.MonitoringStaleAfter)
	userSvc := auth.NewUserService(authStore, auditStore)
	updatesCatalog, err := updates.NewCatalog()
	if err != nil {
		return fmt.Errorf("load release notes catalog: %w", err)
	}
	updatesChecker := updates.NewChecker(updates.CheckerConfig{
		Enabled:        cfg.UpdateCheck,
		CurrentVersion: info.Version,
	})
	forensicsCollector := forensics.NewCollector(forensics.CollectorOptions{
		DB:     db,
		Audit:  auditStore,
		Runner: sshForensicsRunner{servers: serverSvc, mgr: sshMgr},
		Log:    log,
	})
	forensicsCollector.Start()

	alertsSvc := alerts.NewService(alerts.ServiceOptions{
		DB:                 db,
		Vault:              v,
		Audit:              auditStore,
		Log:                log,
		TelegramAPIBaseURL: cfg.TelegramAPIBaseURL,
		AllowInsecureHTTP:  cfg.AlertAllowInsecureHTTP,
		HTTPTimeout:        cfg.AlertHTTPTimeout,
		InApp:              &inAppAlertBridge{store: notifStore, hub: notifHub},
		Maintenance:        maintenanceSvc,
		Forensics:          forensicsCollector,
		ProcessCapturer:    alerts.NewSSHProcessCapturer(sshProcessRunner{servers: serverSvc, mgr: sshMgr}),
	})
	alertsSvc.Start()
	probePolicy, err := probes.NewIPPolicy(cfg.ProbeAllowedCIDRs)
	if err != nil {
		return fmt.Errorf("build probe IP policy: %w", err)
	}
	probeDialer := probes.NewSafeDialer(probePolicy)
	oidcSvc := oidc.NewService(oidc.ServiceOptions{
		DB:     db,
		Vault:  v,
		Audit:  auditStore,
		Dialer: probeDialer,
		Log:    log,
	})
	authSvc.SetLocalLoginPolicy(oidcSvc.LocalLoginDisabled)
	probeExecutor := probes.NewExecutor(probeDialer)
	probeExecutor.Maintenance = maintenanceSvc
	probeExecutor.Log = log
	probeSecurityStore := probes.NewSecurityStore(db)
	probeLegacyProber := probes.NewLegacyTLSProber(probePolicy, false)
	probeObserver := func(ctx context.Context, probe database.EndpointProbe, result database.EndpointProbeResult) {
		err := alertsSvc.NotifyProbeResult(ctx, alerts.ProbeAlertEvent{
			ProbeID:          probe.ID,
			ProbeName:        probe.Name,
			ProbeType:        probe.ProbeType,
			Target:           probe.Target,
			ServerID:         probe.ServerID,
			GroupID:          probe.GroupID,
			Status:           result.Status,
			TLSDaysRemaining: result.TLSDaysRemaining,
			TLSWarnDays:      probe.TLSWarnDays,
			ErrorCode:        result.ErrorCode,
			ErrorMessage:     result.ErrorMessage,
		})
		if err != nil {
			log.WarnContext(ctx, "probe alert evaluation failed", "probe_id", probe.ID, "error", err)
		}
	}
	probeSecurityObserver := func(ctx context.Context, probe database.EndpointProbe, snap probes.ProbeSecuritySnapshot, inMaintenance bool) {
		driftItems := make([]string, 0, min(len(snap.DriftSummary), 3))
		for _, d := range snap.DriftSummary {
			driftItems = append(driftItems, fmt.Sprintf("%s: %s -> %s", d.Field, d.Previous, d.Current))
			if len(driftItems) >= 3 {
				break
			}
		}
		topFindings := make([]string, 0, min(len(snap.Findings), 3))
		negotiatedLegacy := snap.TLSSummary.NegotiatedVersion == "TLS 1.0" || snap.TLSSummary.NegotiatedVersion == "TLS 1.1"
		for _, f := range snap.Findings {
			if f.Code == probes.FindingTLSNegotiatedLegacy {
				negotiatedLegacy = true
			}
			if len(topFindings) < 3 {
				topFindings = append(topFindings, f.Title)
			}
		}
		if err := alertsSvc.NotifyProbeSecurityResult(ctx, alerts.ProbeSecurityAlertEvent{
			ProbeID:           probe.ID,
			ProbeName:         probe.Name,
			ProbeType:         probe.ProbeType,
			Target:            probe.Target,
			ServerID:          probe.ServerID,
			GroupID:           probe.GroupID,
			Enabled:           probe.Enabled,
			SecurityAuditMode: probe.SecurityAuditMode,
			Grade:             snap.Grade,
			Score:             snap.Score,
			DriftDetected:     snap.DriftDetected,
			DriftSummary:      driftItems,
			LegacyTLSAccepted: snap.TLSSummary.LegacyTLSAccepted,
			NegotiatedLegacy:  negotiatedLegacy,
			TopFindings:       topFindings,
			InMaintenance:     inMaintenance,
		}); err != nil {
			log.WarnContext(ctx, "probe security alert evaluation failed", "probe_id", probe.ID, "error", err)
		}
	}
	probeSecurityDisabledObserver := func(ctx context.Context, probe database.EndpointProbe) {
		if err := alertsSvc.NotifyProbeSecurityResult(ctx, alerts.ProbeSecurityAlertEvent{
			ProbeID:           probe.ID,
			ProbeName:         probe.Name,
			ProbeType:         probe.ProbeType,
			Target:            probe.Target,
			ServerID:          probe.ServerID,
			GroupID:           probe.GroupID,
			Enabled:           probe.Enabled,
			SecurityAuditMode: string(probes.SecurityAuditModeOff),
		}); err != nil {
			log.WarnContext(ctx, "probe security alert resolve on disable failed", "probe_id", probe.ID, "error", err)
		}
	}
	probeScheduler := probes.NewScheduler(probes.SchedulerOptions{
		Store:               probes.SQLProbeStore{DB: db},
		SecurityStore:       probeSecurityStore,
		LegacyProber:        probeLegacyProber,
		Executor:            probeExecutor,
		Log:                 log,
		Concurrency:         cfg.ProbeConcurrency,
		RetentionDays:       cfg.ProbeRetentionDays,
		RollupRetentionDays: cfg.ProbeRollupRetentionDays,
		OnResult:            probeObserver,
		OnSecurityResult:    probeSecurityObserver,
	})
	probeScheduler.Start(cleanupCtx)

	storageCollector := storage.NewCollector(storage.CollectorOptions{
		Open: func(ctx context.Context, serverID int64) (storage.Session, error) {
			dialReq, _, err := serverSvc.TerminalDialRequest(ctx, serverID)
			if err != nil {
				return nil, err
			}
			sess, err := sshMgr.OpenRuntimeSession(ctx, dialReq)
			if err != nil {
				return nil, err
			}
			return &runtimeStorageSession{sess: sess}, nil
		},
	})
	storageScheduler := storage.NewScheduler(storage.SchedulerOptions{
		Store:        storage.SQLStorageStore{DB: db},
		Collector:    storageCollector,
		Log:          log,
		PollInterval: cfg.StoragePollInterval,
		Concurrency:  cfg.StorageConcurrency,
		OnResult:     alertsSvc.NotifyStorageSnapshot,
	})
	storageScheduler.Start(cleanupCtx)

	networkStore := network.SQLStore{DB: db}
	networkCollector := network.NewCollector(network.CollectorOptions{
		Store: networkStore,
		Open: func(ctx context.Context, serverID int64) (network.Session, error) {
			dialReq, _, err := serverSvc.TerminalDialRequest(ctx, serverID)
			if err != nil {
				return nil, err
			}
			sess, err := sshMgr.OpenRuntimeSession(ctx, dialReq)
			if err != nil {
				return nil, err
			}
			return &runtimeNetworkSession{sess: sess}, nil
		},
	})
	networkScheduler := network.NewScheduler(network.SchedulerOptions{
		Store:        networkStore,
		Collector:    networkCollector,
		Log:          log,
		PollInterval: cfg.NetworkPollInterval,
		Concurrency:  cfg.NetworkConcurrency,
		OnResult:     alertsSvc.NotifyNetworkSnapshot,
	})
	networkScheduler.Start(cleanupCtx)

	hardeningStore := hardening.NewStore(db)
	hardeningRunner := hardening.NewRunner(hardening.RunnerOptions{
		Store:          hardeningStore,
		Exec:           sshHardeningRunner{servers: serverSvc, mgr: sshMgr},
		Fallback:       hardening.SQLMonitoringFallbackReader{DB: db},
		ListeningPorts: hardening.SQLListeningPortsReader{DB: db},
		OnResult:       alertsSvc.NotifyServerSecuritySnapshot,
		Log:            log,
	})
	hardeningScheduler := hardening.NewScheduler(hardening.SchedulerOptions{
		DueLister: hardening.SQLDueServerLister{DB: db},
		Runner:    hardeningRunner,
		Log:       log,
	})
	hardeningScheduler.Start(cleanupCtx)

	authWatchStore := authwatch.NewStore(db)
	authWatchRunner := authwatch.NewRunner(authwatch.RunnerOptions{
		Store:    authWatchStore,
		Exec:     sshAuthWatchRunner{servers: serverSvc, mgr: sshMgr},
		OnResult: alertsSvc.NotifyServerAuthWatchResult,
		Log:      log,
	})
	authWatchScheduler := authwatch.NewScheduler(authwatch.SchedulerOptions{
		DueLister: authwatch.SQLDueServerLister{DB: db},
		Runner:    authWatchRunner,
		Log:       log,
	})
	authWatchScheduler.Start(cleanupCtx)

	certSvc := cert.NewService(cert.ServiceOptions{
		DB:            db,
		Audit:         auditStore,
		Alerts:        alertsSvc,
		Log:           log,
		CheckInterval: cfg.CertCheckInterval,
		DialContext:   probeDialer.DialContext,
	})
	certSvc.Start()
	triageStore := triage.NewStore(db)
	triageSvc := triage.NewService(triage.ServiceOptions{
		Registry:      triage.NewDefaultRegistry(),
		Store:         triageStore,
		Dialer:        DialerAdapter{Servers: serverSvc, SSH: sshMgr},
		Audit:         auditStore,
		Alerts:        alertsSvc,
		PublicBaseURL: cfg.TrustedOrigin,
		Log:           log,
	})
	triageSvc.Start()
	runbooksSvc.StartScheduler()
	approvalsSessions := approvals.NewSessionRegistry()
	approvalsSweeper := approvals.NewSweeper(approvals.SweeperOptions{
		Store: approvalsStore,
		Log:   log,
	})
	approvalsSweeper.Start(cleanupCtx)
	approvalNotifDeps := &httpapi.NotificationsDeps{
		DB:    db,
		Store: notifStore,
		Hub:   notifHub,
	}
	mcpSvc := mcp.NewService(mcp.Options{
		DB:            db,
		AuthStore:     authStore,
		Audit:         auditStore,
		Enabled:       cfg.MCPEnabled,
		RateLimitRPM:  cfg.MCPRateLimitRPM,
		DisabledTools: cfg.MCPDisabledTools,
		Logs:          logsSvc,
		Triage:        triageSvc,
		Snoozes:       alertsSvc,
		Maintenance:   maintenanceSvc,
		Forensics:     forensicsCollector,
		Runbooks:      runbooksSvc,
		Uptime:        serverStore,
		Approvals:     approvalsStore,
		Cipher:        v,
		OnApprovalRequested: func(ctx context.Context, req approvals.ApprovalRequest) {
			httpapi.PublishApprovalNotification(ctx, httpapi.Deps{
				Log:           log,
				Notifications: approvalNotifDeps,
			}, req)
		},
	})
	// Build the monitoring runtime and activate it before the HTTP server
	// accepts requests. StartMonitoring starts workers first, then the
	// scheduler, so scheduled jobs can never be enqueued before a worker is
	// ready to consume them.
	watchlistStore := watchlist.NewStore(db, auditStore)
	monRuntime := newMonitoringRuntimeWith(cfg, serverSvc, serverStore, auditStore, runtimeOverrides{
		onSnapshotPersisted: alertsSvc.NotifySnapshotPersisted,
		watchlistStore:      watchlistStore,
		watchlistRunnerFactory: func(ctx context.Context, serverID int64) monitorsvc.WatchlistRunner {
			return func(cctx context.Context, cmd string) (string, error) {
				dialReq, _, err := serverSvc.TerminalDialRequest(cctx, serverID)
				if err != nil {
					return "", err
				}
				sess, err := sshMgr.OpenRuntimeSession(cctx, dialReq)
				if err != nil {
					return "", err
				}
				defer func() { _ = sess.Close() }()
				res, err := sess.Run(cctx, cmd, ssh.RuntimeCommandOptions{
					Timeout:  7 * time.Second,
					MaxBytes: 64 << 10,
				})
				if err != nil {
					return "", err
				}
				return string(res.Stdout), nil
			}
		},
	})
	monRuntime.StartMonitoring()

	backupStore := backup.NewStore(db, v, auditStore, info.Version)
	handler := httpapi.NewHandler(httpapi.Deps{
		Log:            log,
		Health:         health.NewService(log, map[string]health.Pinger{"database": db}),
		Auth:           authSvc,
		OIDC:           oidcSvc,
		TrustedOrigin:  cfg.TrustedOrigin,
		TrustedProxies: cfg.TrustedProxies,
		Servers:        serverSvc,
		Organization:   organizationSvc,
		Monitoring:     monRuntime.HTTPService(),
		PollerStatus:   monRuntime.PollerStatus,
		Fleet:          fleetSvc,
		Terminal:       &httpapi.TerminalDeps{Registry: registry, Dialer: terminalDialer, TrustedOrigin: cfg.TrustedOrigin, Development: cfg.IsDevelopment()},
		Logs:           &httpapi.LogsDeps{Service: logsSvc, Registry: logsRegistry, Dialer: logsDialer, TrustedOrigin: cfg.TrustedOrigin, Development: cfg.IsDevelopment()},
		Files:          filesSvc,
		Users:          userSvc,
		AuditQuery:     auditStore,
		Alerts:         alertsSvc,
		Maintenance:    maintenanceSvc,
		Forensics:      &httpapi.ForensicsDeps{Service: forensicsCollector, DB: db},
		Watchlist:      watchlistStore,
		Runtime:        runtimeSvc,
		Runbooks:       runbooksSvc,
		SSHKeys:        sshKeySvc,
		Certificates:   certSvc,
		Probes: &httpapi.ProbesDeps{
			DB:                 db,
			Executor:           probeExecutor,
			SecurityStore:      probeSecurityStore,
			LegacyProber:       probeLegacyProber,
			Audit:              auditStore,
			OnResult:           probeObserver,
			OnSecurityResult:   probeSecurityObserver,
			OnSecurityDisabled: probeSecurityDisabledObserver,
			OnDeleted:          alertsSvc.PruneProbeState,
		},
		Storage: &httpapi.StorageDeps{
			DB:        db,
			Refresher: storageScheduler,
		},
		Network: &httpapi.NetworkDeps{
			DB:             db,
			Refresher:      networkScheduler,
			AlertEvaluator: alertsSvc,
			Audit:          auditStore,
		},
		Security: &httpapi.SecurityDeps{
			DB:               db,
			Store:            hardeningStore,
			Runner:           hardeningRunner,
			Audit:            auditStore,
			OnSecurityResult: alertsSvc.NotifyServerSecuritySnapshot,
		},
		AuthWatch: &httpapi.AuthWatchDeps{
			DB:                db,
			Store:             authWatchStore,
			Runner:            authWatchRunner,
			Audit:             auditStore,
			OnAuthWatchResult: alertsSvc.NotifyServerAuthWatchResult,
		},
		Approvals: &httpapi.ApprovalsDeps{
			DB:       db,
			Store:    approvalsStore,
			Sessions: approvalsSessions,
			Audit:    auditStore,
			Cipher:   v,
		},
		ServerBulk: &httpapi.ServerBulkDeps{
			DB:    db,
			Audit: auditStore,
		},
		Triage:       triageSvc,
		ScopeChecker: serverStore,
		MCP:          mcpSvc,
		Backup:       backupStore,
		BackupStepUp: authSvc,
		Notifications: &httpapi.NotificationsDeps{
			DB:    db,
			Store: notifStore,
			Hub:   notifHub,
		},
		Updates: &httpapi.UpdatesDeps{
			Catalog:        updatesCatalog,
			Checker:        updatesChecker,
			CurrentVersion: info.Version,
		},
		SessionTTL:   cfg.SessionTTL,
		CookieSecure: cfg.CookieSecure,
		WebDir:       cfg.WebDir,
	})

	httpLife := newHTTPLifecycle(cfg.HTTPAddr, handler, 10*time.Second, 120*time.Second)
	srv := httpLife.Server

	errCh := make(chan error, 1)
	go func() {
		log.Info("http server listening", "addr", cfg.HTTPAddr)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	var serveErr error
	select {
	case err := <-errCh:
		serveErr = fmt.Errorf("http server: %w", err)
	case <-signalCtx.Done():
	}

	log.Info("shutting down")
	shutdownErr := runShutdown(shutdownDeps{
		HTTP:               httpLife,
		Timeout:            cfg.ShutdownTimeout,
		BeginShutdown:      monRuntime.BeginShutdown,
		CancelCleanup:      cancelCleanup,
		StopScheduler:      monRuntime.StopScheduler,
		CloseNotifications: notifHub.Close,
		WaitReservations:   monRuntime.WaitReservations,
		CloseQueue:         monRuntime.CloseQueue,
		StopMonitoring:     monRuntime.Stop,
		StopCertificates:   certSvc.Stop,
		StopProbes:         probeScheduler.Stop,
		StopStorage:        storageScheduler.Stop,
		StopNetwork:        networkScheduler.Stop,
		StopHardening:      hardeningScheduler.Stop,
		StopAuthWatch:      authWatchScheduler.Stop,
		StopApprovals:      approvalsSweeper.Stop,
		StopTriage:         triageSvc.Stop,
		StopAlerts:         alertsSvc.Stop,
		StopForensics:      forensicsCollector.Stop,
		StopRunbooks:       runbooksSvc.Shutdown,
		KillTerminal:       registry.KillAll,
		KillLogs:           logsRegistry.KillAll,
		CloseFiles:         filesSvc.Close,
		CloseDB:            closeDB,
		SkipDBClose:        skipDBClose,
	})
	if serveErr != nil {
		if shutdownErr != nil {
			return errors.Join(serveErr, shutdownErr)
		}
		return serveErr
	}
	if shutdownErr != nil {
		return shutdownErr
	}
	log.Info("shutdown complete")
	return nil
}

type sshProcessRunner struct {
	servers *server.Service
	mgr     *ssh.Manager
}

func (r sshProcessRunner) Run(ctx context.Context, serverID int64, command string, maxBytes int) (string, error) {
	dialReq, _, err := r.servers.TerminalDialRequest(ctx, serverID)
	if err != nil {
		return "", err
	}
	sess, err := r.mgr.OpenRuntimeSession(ctx, dialReq)
	if err != nil {
		return "", err
	}
	defer func() { _ = sess.Close() }()
	res, err := sess.Run(ctx, command, ssh.RuntimeCommandOptions{
		Timeout:  alerts.DefaultTopProcessTimeout,
		MaxBytes: maxBytes,
	})
	if err != nil {
		return string(res.Stdout), err
	}
	return string(res.Stdout), nil
}

type sshForensicsRunner struct {
	servers *server.Service
	mgr     *ssh.Manager
}

func (r sshForensicsRunner) Run(ctx context.Context, serverID int64, command string, maxBytes int) (string, error) {
	dialReq, _, err := r.servers.TerminalDialRequest(ctx, serverID)
	if err != nil {
		return "", err
	}
	sess, err := r.mgr.OpenRuntimeSession(ctx, dialReq)
	if err != nil {
		return "", err
	}
	defer func() { _ = sess.Close() }()
	res, err := sess.Run(ctx, command, ssh.RuntimeCommandOptions{
		Timeout:  forensics.DefaultCaptureTimeout,
		MaxBytes: maxBytes,
	})
	if err != nil {
		return string(res.Stdout), err
	}
	return string(res.Stdout), nil
}

type sshHardeningRunner struct {
	servers *server.Service
	mgr     *ssh.Manager
}

func (r sshHardeningRunner) Run(ctx context.Context, serverID int64, command string, maxBytes int) (string, error) {
	dialReq, _, err := r.servers.TerminalDialRequest(ctx, serverID)
	if err != nil {
		return "", err
	}
	sess, err := r.mgr.OpenRuntimeSession(ctx, dialReq)
	if err != nil {
		return "", err
	}
	defer func() { _ = sess.Close() }()
	res, err := sess.Run(ctx, command, ssh.RuntimeCommandOptions{
		Timeout:  hardening.DefaultAuditTimeout,
		MaxBytes: maxBytes,
	})
	if err != nil {
		return string(res.Stdout), err
	}
	return string(res.Stdout), nil
}

type sshAuthWatchRunner struct {
	servers *server.Service
	mgr     *ssh.Manager
}

func (r sshAuthWatchRunner) Run(ctx context.Context, serverID int64, command string, maxBytes int) (string, error) {
	dialReq, _, err := r.servers.TerminalDialRequest(ctx, serverID)
	if err != nil {
		return "", err
	}
	sess, err := r.mgr.OpenRuntimeSession(ctx, dialReq)
	if err != nil {
		return "", err
	}
	defer func() { _ = sess.Close() }()
	res, err := sess.Run(ctx, command, ssh.RuntimeCommandOptions{
		Timeout:  authwatch.DefaultScanTimeout,
		MaxBytes: maxBytes,
	})
	if err != nil {
		return string(res.Stdout), err
	}
	return string(res.Stdout), nil
}

func newLogger(cfg config.Config) *slog.Logger {
	opts := &slog.HandlerOptions{Level: cfg.LogLevel}
	if cfg.IsDevelopment() {
		return slog.New(slog.NewTextHandler(os.Stderr, opts))
	}
	return slog.New(slog.NewJSONHandler(os.Stderr, opts))
}

// cleanupExpiredSessions deletes expired sessions on an hourly timer until
// the context is cancelled.
func cleanupExpiredSessions(signalCtx context.Context, log *slog.Logger, svc *auth.Service) {
	ticker := time.NewTicker(time.Hour)
	defer ticker.Stop()
	for {
		select {
		case <-signalCtx.Done():
			return
		case <-ticker.C:
			deleted, err := svc.CleanupExpired(signalCtx)
			if err != nil {
				log.WarnContext(signalCtx, "expired session cleanup failed", "error", err)
				continue
			}
			if deleted > 0 {
				log.InfoContext(signalCtx, "expired sessions purged", "count", deleted)
			}
		}
	}
}

// healthcheck probes the local server. It exists because the runtime image
// ships no shell, curl or wget.
func healthcheck() error {
	addr := strings.TrimSpace(os.Getenv("SUAR_HTTP_ADDR"))
	if addr == "" {
		addr = ":8080"
	}
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get("http://" + net.JoinHostPort("127.0.0.1", port) + "/api/v1/health")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("unhealthy: HTTP %d", resp.StatusCode)
	}
	return nil
}

// runtimeStorageSession adapts *ssh.RuntimeSession to storage.Session so the
// storage health collector reuses Suar's central SSH dialer and jump-host chains.
type runtimeStorageSession struct {
	sess *ssh.RuntimeSession
}

func (r *runtimeStorageSession) Run(ctx context.Context, cmd string, timeout time.Duration, maxBytes int) (storage.CommandResult, error) {
	res, err := r.sess.Run(ctx, cmd, ssh.RuntimeCommandOptions{
		Timeout:  timeout,
		MaxBytes: maxBytes,
	})
	if err != nil {
		return storage.CommandResult{}, err
	}
	return storage.CommandResult{
		Stdout:   string(res.Stdout),
		Stderr:   res.StderrTail,
		ExitCode: res.ExitCode,
	}, nil
}

func (r *runtimeStorageSession) Close() error {
	return r.sess.Close()
}

// runtimeNetworkSession adapts *ssh.RuntimeSession to network.Session so the
// network exposure collector reuses Suar's central SSH dialer and jump-host chains.
type runtimeNetworkSession struct {
	sess *ssh.RuntimeSession
}

func (r *runtimeNetworkSession) Run(ctx context.Context, cmd string, timeout time.Duration, maxBytes int) (network.CommandResult, error) {
	res, err := r.sess.Run(ctx, cmd, ssh.RuntimeCommandOptions{
		Timeout:  timeout,
		MaxBytes: maxBytes,
	})
	if err != nil {
		return network.CommandResult{}, err
	}
	return network.CommandResult{
		Stdout:   string(res.Stdout),
		Stderr:   res.StderrTail,
		ExitCode: res.ExitCode,
	}, nil
}

func (r *runtimeNetworkSession) Close() error {
	return r.sess.Close()
}

type inAppAlertBridge struct {
	store *notifications.Store
	hub   *notifications.Hub
}

func (b *inAppAlertBridge) NotifyInApp(ctx context.Context, ev alerts.InAppEvent) error {
	if b == nil || b.store == nil {
		return nil
	}
	saved, err := b.store.Insert(ctx, notifications.Notification{
		Kind:     ev.Kind,
		Severity: ev.Severity,
		Title:    ev.Title,
		Body:     ev.Body,
		ServerID: ev.ServerID,
		ProbeID:  ev.ProbeID,
		RuleID:   ev.RuleID,
		LinkPath: ev.LinkPath,
	})
	if err != nil {
		return err
	}
	if b.hub != nil {
		b.hub.Publish(saved)
	}
	return nil
}
