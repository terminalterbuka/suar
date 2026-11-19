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
	"syscall"
	"time"

	"suar/internal/audit"
	"suar/internal/auth"
	"suar/internal/config"
	"suar/internal/database"
	"suar/internal/health"
	"suar/internal/httpapi"
	"suar/internal/server"
	"suar/internal/ssh"
	"suar/internal/terminal"
	"suar/internal/vault"
	"suar/internal/version"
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

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	db, err := database.Open(ctx, cfg.DatabasePath)
	if err != nil {
		return err
	}
	defer db.Close()

	applied, err := database.Migrate(ctx, db, database.Migrations())
	if err != nil {
		return fmt.Errorf("migrate database: %w", err)
	}
	schema, _ := database.CurrentVersion(ctx, db)
	log.Info("database ready", "schema_version", schema, "applied", applied)

	authSvc := auth.NewService(auth.NewStore(db), cfg.SessionTTL, log)
	// Bootstrap credentials come straight from the environment; they are
	// never logged, and repeated startups against an initialized database
	// are a no-op.
	if err := authSvc.Bootstrap(ctx, os.Getenv(auth.EnvBootstrapUsername), os.Getenv(auth.EnvBootstrapPassword)); err != nil {
		return fmt.Errorf("bootstrap administrator: %w", err)
	}

	// Periodically purge expired sessions so they do not accumulate.
	cleanupCtx, cancelCleanup := context.WithCancel(ctx)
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
	recovered, err := auditStore.CloseInterruptedSessions(ctx, time.Now().UTC())
	if err != nil {
		return fmt.Errorf("audit startup recovery: %w", err)
	}
	if recovered > 0 {
		log.Info("audit startup recovery", "interrupted_sessions_closed", recovered)
	}

	// Interactive terminal registry (v0.4.0): atomic reservation,
	// bounded output queues, watchdogs and audit open/close pairs.
	registry := terminal.NewRegistry(terminal.Options{
		Limits:           cfg.TerminalLimits,
		IdentityResolver: authIdentityResolver{authSvc},
		Audit:            auditStore,
		Revalidator:      &terminalRevalidator{auth: authSvc, servers: serverSvc},
		Log:              log,
	})
	terminalDialer := &sshTerminalDialer{servers: serverSvc, mgr: sshMgr}

	handler := httpapi.NewHandler(httpapi.Deps{
		Log:          log,
		Health:       health.NewService(log, map[string]health.Pinger{"database": db}),
		Auth:         authSvc,
		Servers:      serverSvc,
		Terminal:     &httpapi.TerminalDeps{Registry: registry, Dialer: terminalDialer, TrustedOrigin: cfg.TrustedOrigin, Development: cfg.IsDevelopment()},
		SessionTTL:   cfg.SessionTTL,
		CookieSecure: cfg.CookieSecure,
		WebDir:       cfg.WebDir,
	})

	srv := &http.Server{
		Addr:              cfg.HTTPAddr,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
		BaseContext:       func(net.Listener) context.Context { return ctx },
	}

	errCh := make(chan error, 1)
	go func() {
		log.Info("http server listening", "addr", cfg.HTTPAddr)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case err := <-errCh:
		return fmt.Errorf("http server: %w", err)
	case <-ctx.Done():
	}

	log.Info("shutting down")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), cfg.ShutdownTimeout)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		return fmt.Errorf("graceful shutdown: %w", err)
	}
	// Hijacked WebSocket terminal connections are not affected by
	// Shutdown; close them explicitly with the server_shutdown code.
	registry.KillAll()
	log.Info("shutdown complete")
	return nil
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
func cleanupExpiredSessions(ctx context.Context, log *slog.Logger, svc *auth.Service) {
	ticker := time.NewTicker(time.Hour)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			deleted, err := svc.CleanupExpired(ctx)
			if err != nil {
				log.WarnContext(ctx, "expired session cleanup failed", "error", err)
				continue
			}
			if deleted > 0 {
				log.InfoContext(ctx, "expired sessions purged", "count", deleted)
			}
		}
	}
}

// healthcheck probes the local server. It exists because the runtime image
// ships no shell, curl or wget.
func healthcheck() error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	_, port, err := net.SplitHostPort(cfg.HTTPAddr)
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
