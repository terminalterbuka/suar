package runbooks

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"suar/internal/audit"
	"suar/internal/database"
	"suar/internal/server"
	"suar/internal/ssh"
)

type failingAuditWriter struct {
	mu     sync.Mutex
	fail   bool
	events []audit.Event
}

func (a *failingAuditWriter) Insert(_ context.Context, e audit.Event) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.fail {
		return errors.New("audit insert failed")
	}
	a.events = append(a.events, e)
	return nil
}

func (a *failingAuditWriter) InsertTx(_ context.Context, _ *sql.Tx, e audit.Event) error {
	return a.Insert(context.Background(), e)
}

type fakeResolver struct {
	mu      sync.Mutex
	hostMap map[int64]string
	errMap  map[int64]error
}

func (r *fakeResolver) ResolveDialRequest(_ context.Context, serverID int64) (server.TestRequest, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err, ok := r.errMap[serverID]; ok {
		return server.TestRequest{}, err
	}
	host := r.hostMap[serverID]
	if host == "" {
		host = fmt.Sprintf("srv-%d.internal", serverID)
	}
	return server.TestRequest{Host: host, Port: 22, Username: "root"}, nil
}

type fakeRunner struct {
	fn func(ctx context.Context, req server.TestRequest, opts ssh.RunbookCommandOptions) (ssh.RunbookCommandResult, error)
}

func (r *fakeRunner) RunRunbookScript(ctx context.Context, req server.TestRequest, opts ssh.RunbookCommandOptions) (ssh.RunbookCommandResult, error) {
	return r.fn(ctx, req, opts)
}

func insertTestUser(t *testing.T, db *sql.DB, username string) int64 {
	t.Helper()
	var id int64
	if err := db.QueryRow(`
		INSERT INTO users (username, password_hash, role) VALUES ($1, 'hash', 'admin') RETURNING id`,
		username,
	).Scan(&id); err != nil {
		t.Fatalf("insert test user: %v", err)
	}
	return id
}

func insertTestServer(t *testing.T, db *sql.DB, name, host string) int64 {
	t.Helper()
	var id int64
	if err := db.QueryRow(`
		INSERT INTO servers (name, hostname, port, username, auth_method)
		VALUES ($1, $2, 22, 'root', 'ssh_key') RETURNING id`,
		name, host,
	).Scan(&id); err != nil {
		t.Fatalf("insert test server: %v", err)
	}
	return id
}

func TestValidateRunbookAndExecuteParams(t *testing.T) {
	posID := int64(10)
	zeroID := int64(0)

	// Valid create with defaults.
	clean, err := validateRunbookCreate(CreateRequest{
		Name:             "  Check Disk  ",
		Description:      "  Disk check  ",
		Script:           "df -h\n",
		Interpreter:      "sh",
		DefaultScopeType: "all",
		Parameters: []ParameterDef{
			{Name: "TARGET_DIR", Label: "Target Dir", DefaultValue: "/var", Required: false, Secret: false},
			{Name: "API_TOKEN", Label: "API Token", Required: true, Secret: true},
		},
	})
	if err != nil {
		t.Fatalf("valid create failed: %v", err)
	}
	if clean.Name != "Check Disk" || clean.TimeoutSeconds != 60 || clean.MaxConcurrency != 5 {
		t.Fatalf("unexpected defaults: %+v", clean)
	}

	// Invalid create cases.
	badCreates := []struct {
		name string
		req  CreateRequest
	}{
		{"empty name", CreateRequest{Name: "   ", Script: "echo 1", Interpreter: "sh", DefaultScopeType: "all"}},
		{"long name", CreateRequest{Name: strings.Repeat("a", 121), Script: "echo 1", Interpreter: "sh", DefaultScopeType: "all"}},
		{"whitespace script", CreateRequest{Name: "ok", Script: " \n\t ", Interpreter: "sh", DefaultScopeType: "all"}},
		{"oversized script", CreateRequest{Name: "ok", Script: strings.Repeat("x", MaxScriptBytes+1), Interpreter: "sh", DefaultScopeType: "all"}},
		{"bad interpreter", CreateRequest{Name: "ok", Script: "echo 1", Interpreter: "python3", DefaultScopeType: "all"}},
		{"timeout low", CreateRequest{Name: "ok", Script: "echo 1", Interpreter: "sh", TimeoutSeconds: 4, DefaultScopeType: "all"}},
		{"timeout high", CreateRequest{Name: "ok", Script: "echo 1", Interpreter: "sh", TimeoutSeconds: 3601, DefaultScopeType: "all"}},
		{"concurrency high", CreateRequest{Name: "ok", Script: "echo 1", Interpreter: "sh", MaxConcurrency: 21, DefaultScopeType: "all"}},
		{"all with scopeId", CreateRequest{Name: "ok", Script: "echo 1", Interpreter: "sh", DefaultScopeType: "all", DefaultScopeID: &posID}},
		{"group missing scopeId", CreateRequest{Name: "ok", Script: "echo 1", Interpreter: "sh", DefaultScopeType: "group"}},
		{"group zero scopeId", CreateRequest{Name: "ok", Script: "echo 1", Interpreter: "sh", DefaultScopeType: "group", DefaultScopeID: &zeroID}},
		{"custom defaultScope", CreateRequest{Name: "ok", Script: "echo 1", Interpreter: "sh", DefaultScopeType: "custom"}},
		{"lowercase param", CreateRequest{Name: "ok", Script: "echo 1", Interpreter: "sh", DefaultScopeType: "all", Parameters: []ParameterDef{{Name: "bad_name", Label: "Bad"}}}},
		{"reserved SUAR_", CreateRequest{Name: "ok", Script: "echo 1", Interpreter: "sh", DefaultScopeType: "all", Parameters: []ParameterDef{{Name: "SUAR_HOST", Label: "Reserved"}}}},
		{"reserved LD_", CreateRequest{Name: "ok", Script: "echo 1", Interpreter: "sh", DefaultScopeType: "all", Parameters: []ParameterDef{{Name: "LD_PRELOAD", Label: "Reserved"}}}},
		{"reserved PATH", CreateRequest{Name: "ok", Script: "echo 1", Interpreter: "sh", DefaultScopeType: "all", Parameters: []ParameterDef{{Name: "PATH", Label: "Reserved"}}}},
		{"reserved IFS", CreateRequest{Name: "ok", Script: "echo 1", Interpreter: "sh", DefaultScopeType: "all", Parameters: []ParameterDef{{Name: "IFS", Label: "Reserved"}}}},
		{"duplicate param", CreateRequest{Name: "ok", Script: "echo 1", Interpreter: "sh", DefaultScopeType: "all", Parameters: []ParameterDef{{Name: "FOO", Label: "A"}, {Name: "FOO", Label: "B"}}}},
		{"empty label", CreateRequest{Name: "ok", Script: "echo 1", Interpreter: "sh", DefaultScopeType: "all", Parameters: []ParameterDef{{Name: "FOO", Label: "  "}}}},
		{"long defaultValue", CreateRequest{Name: "ok", Script: "echo 1", Interpreter: "sh", DefaultScopeType: "all", Parameters: []ParameterDef{{Name: "FOO", Label: "Foo", DefaultValue: strings.Repeat("d", 1025)}}}},
	}
	for _, tc := range badCreates {
		if _, err := validateRunbookCreate(tc.req); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("%s: got err=%v, want ErrInvalidInput", tc.name, err)
		}
	}

	// Execute parameter validation.
	rb := Runbook{
		Parameters: []ParameterDef{
			{Name: "ENV", Label: "Env", DefaultValue: "prod", Required: true},
			{Name: "TOKEN", Label: "Token", Required: true, Secret: true},
			{Name: "OPT", Label: "Opt", Required: false},
		},
	}
	if _, err := validateExecuteRequest(rb, ExecuteRequest{
		ScopeType:       "all",
		ParameterValues: map[string]string{"TOKEN": "sec", "UNKNOWN": "1"},
	}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("unknown param: got %v, want ErrInvalidInput", err)
	}
	if _, err := validateExecuteRequest(rb, ExecuteRequest{
		ScopeType:       "all",
		ParameterValues: map[string]string{},
	}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("missing required TOKEN: got %v, want ErrInvalidInput", err)
	}
	if _, err := validateExecuteRequest(rb, ExecuteRequest{
		ScopeType:       "all",
		ParameterValues: map[string]string{"TOKEN": strings.Repeat("x", MaxParamValueBytes+1)},
	}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("oversized param: got %v, want ErrInvalidInput", err)
	}
	if _, err := validateExecuteRequest(rb, ExecuteRequest{
		ScopeType:       "custom",
		ServerIDs:       []int64{1, 1},
		ParameterValues: map[string]string{"TOKEN": "sec"},
	}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("duplicate custom serverIds: got %v, want ErrInvalidInput", err)
	}

	vExec, err := validateExecuteRequest(rb, ExecuteRequest{
		ScopeType:       "all",
		ParameterValues: map[string]string{"TOKEN": "$(whoami); rm -rf /"},
	})
	if err != nil {
		t.Fatalf("valid execute failed: %v", err)
	}
	if vExec.ExecEnv["ENV"] != "prod" || vExec.ExecEnv["TOKEN"] != "$(whoami); rm -rf /" {
		t.Fatalf("unexpected ExecEnv: %+v", vExec.ExecEnv)
	}
	if vExec.RedactedParams["ENV"] != "prod" || vExec.RedactedParams["TOKEN"] != RedactedParamValue {
		t.Fatalf("unexpected RedactedParams: %+v", vExec.RedactedParams)
	}
}

func TestRunbooksCRUDAndAuditPostgres(t *testing.T) {
	db := database.OpenTestDB(t)
	ctx := context.Background()
	userID := insertTestUser(t, db, "rb-admin")
	actor := Actor{ID: userID, Username: "rb-admin"}

	auditStore := audit.NewStore(db)
	svc := NewService(ServiceOptions{
		DB:    db,
		Audit: auditStore,
		Log:   slog.New(slog.NewTextHandler(io.Discard, nil)),
	})

	// 0 matching target servers on Execute.
	rb, err := svc.Create(ctx, actor, CreateRequest{
		Name:             "Restart Nginx",
		Description:      "Reload nginx safely",
		Script:           "systemctl reload nginx",
		Interpreter:      "bash",
		TimeoutSeconds:   30,
		MaxConcurrency:   3,
		DefaultScopeType: "all",
		Parameters: []ParameterDef{
			{Name: "API_SECRET", Label: "Secret", Required: true, Secret: true},
		},
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if len(rb.Parameters) != 1 || rb.Parameters[0].Name != "API_SECRET" {
		t.Fatalf("unexpected created runbook: %+v", rb)
	}

	// Duplicate name -> ErrAlreadyExists (409).
	if _, err := svc.Create(ctx, actor, CreateRequest{
		Name:             "Restart Nginx",
		Script:           "echo hi",
		Interpreter:      "sh",
		DefaultScopeType: "all",
	}); !errors.Is(err, ErrAlreadyExists) {
		t.Fatalf("duplicate name err = %v, want ErrAlreadyExists", err)
	}

	// Execute with 0 servers -> ErrInvalidInput ("no matching target servers").
	if _, err := svc.Execute(ctx, actor, rb.ID, ExecuteRequest{
		ScopeType:       "all",
		ParameterValues: map[string]string{"API_SECRET": "topsecret"},
	}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("execute 0 servers err = %v, want ErrInvalidInput", err)
	}

	// Update runbook.
	newDesc := "Updated description"
	newParams := []ParameterDef{}
	updated, err := svc.Update(ctx, actor, rb.ID, UpdateRequest{
		Description: &newDesc,
		Parameters:  &newParams,
	})
	if err != nil {
		t.Fatalf("Update: %v", err)
	}
	if updated.Description != newDesc || updated.Parameters == nil || len(updated.Parameters) != 0 {
		t.Fatalf("unexpected updated runbook: %+v", updated)
	}

	// List & Get.
	list, err := svc.List(ctx)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(list.Items) != 1 || list.Summary.TotalRunbooks != 1 {
		t.Fatalf("unexpected list: %+v", list)
	}
	got, err := svc.Get(ctx, rb.ID)
	if err != nil || got.ID != rb.ID {
		t.Fatalf("Get: %+v, err=%v", got, err)
	}

	// Fail-closed audit verification.
	failAudit := &failingAuditWriter{fail: true}
	failSvc := NewService(ServiceOptions{DB: db, Audit: failAudit, Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if _, err := failSvc.Create(ctx, actor, CreateRequest{
		Name: "Should Rollback", Script: "echo 1", Interpreter: "sh", DefaultScopeType: "all",
	}); !errors.Is(err, ErrAuditUnavailable) {
		t.Fatalf("fail-closed create err = %v, want ErrAuditUnavailable", err)
	}
	if err := failSvc.Delete(ctx, actor, rb.ID); !errors.Is(err, ErrAuditUnavailable) {
		t.Fatalf("fail-closed delete err = %v, want ErrAuditUnavailable", err)
	}
	// Runbook must still exist after rolled-back Delete.
	if _, err := svc.Get(ctx, rb.ID); err != nil {
		t.Fatalf("runbook vanished after failed audit delete: %v", err)
	}

	// Delete succeeds.
	if err := svc.Delete(ctx, actor, rb.ID); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, err := svc.Get(ctx, rb.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Get after delete = %v, want ErrNotFound", err)
	}
}

func waitRunFinished(t *testing.T, svc *Service, runID int64) RunDetail {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		det, err := svc.GetRun(context.Background(), runID)
		if err != nil {
			t.Fatalf("GetRun(%d): %v", runID, err)
		}
		if det.Run.Status != RunStatusRunning && det.Run.FinishedAt != nil {
			return det
		}
		time.Sleep(15 * time.Millisecond)
	}
	det, _ := svc.GetRun(context.Background(), runID)
	t.Fatalf("run %d did not finish in time; last state = %+v", runID, det.Run)
	return RunDetail{}
}

func TestRunbooksExecutionOutcomesSecretsTruncationCancelAndShutdownPostgres(t *testing.T) {
	db := database.OpenTestDB(t)
	ctx := context.Background()
	userID := insertTestUser(t, db, "rb-op")
	actor := Actor{ID: userID, Username: "rb-op"}

	s1 := insertTestServer(t, db, "web-1", "10.0.0.1")
	s2 := insertTestServer(t, db, "web-2", "10.0.0.2")
	s3 := insertTestServer(t, db, "web-3", "10.0.0.3")

	auditStore := audit.NewStore(db)
	resolver := &fakeResolver{
		hostMap: map[int64]string{
			s1: "h1",
			s2: "h2",
			s3: "h3",
		},
		errMap: map[int64]error{},
	}

	var (
		envMu        sync.Mutex
		capturedEnvs []map[string]string
		blockCh      chan struct{}
		startedCh    chan struct{}
	)

	runner := &fakeRunner{
		fn: func(ctx context.Context, req server.TestRequest, opts ssh.RunbookCommandOptions) (ssh.RunbookCommandResult, error) {
			envMu.Lock()
			envCopy := make(map[string]string, len(opts.Env))
			for k, v := range opts.Env {
				envCopy[k] = v
			}
			capturedEnvs = append(capturedEnvs, envCopy)
			bCh := blockCh
			stCh := startedCh
			envMu.Unlock()

			switch req.Host {
			case "h1":
				if bCh != nil {
					if stCh != nil {
						select {
						case stCh <- struct{}{}:
						default:
						}
					}
					select {
					case <-bCh:
					case <-ctx.Done():
						return ssh.RunbookCommandResult{
							Output:   []byte("partial"),
							Canceled: true,
						}, nil
					}
				}
				return ssh.RunbookCommandResult{
					Output:    []byte("ok-h1\x00with-nul"),
					Truncated: true,
					ExitCode:  0,
				}, nil
			case "h2":
				return ssh.RunbookCommandResult{
					Output:   []byte("bad-exit"),
					ExitCode: 2,
				}, nil
			case "h3":
				return ssh.RunbookCommandResult{
					Output:   []byte("slow"),
					TimedOut: true,
				}, nil
			default:
				return ssh.RunbookCommandResult{}, nil
			}
		},
	}

	svc := NewService(ServiceOptions{
		DB:       db,
		Audit:    auditStore,
		Resolver: resolver,
		Runner:   runner,
		Log:      slog.New(slog.NewTextHandler(io.Discard, nil)),
	})

	rb, err := svc.Create(ctx, actor, CreateRequest{
		Name:             "Deploy Check",
		Script:           "echo \"$SUAR_PARAM_ARG\" \"$SUAR_PARAM_SECRET_KEY\"",
		Interpreter:      "sh",
		TimeoutSeconds:   10,
		MaxConcurrency:   2,
		DefaultScopeType: "all",
		Parameters: []ParameterDef{
			{Name: "ARG", Label: "Argument", Required: true},
			{Name: "SECRET_KEY", Label: "Secret Key", Required: true, Secret: true},
		},
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}

	// 1. partial_failed (s1 succeeded + truncated, s2 failed exit 2, s3 timed_out) + secret redaction.
	secretVal := "ultra-secret-$(whoami); rm -rf /"
	run1, err := svc.Execute(ctx, actor, rb.ID, ExecuteRequest{
		ScopeType: "all",
		ParameterValues: map[string]string{
			"ARG":        "$(id)",
			"SECRET_KEY": secretVal,
		},
	})
	if err != nil {
		t.Fatalf("Execute 1: %v", err)
	}
	if run1.Run.ParameterValues["SECRET_KEY"] != RedactedParamValue || run1.Run.ParameterValues["ARG"] != "$(id)" {
		t.Fatalf("run1 parameterValues did not redact secret: %+v", run1.Run.ParameterValues)
	}

	det1 := waitRunFinished(t, svc, run1.Run.ID)
	if det1.Run.Status != RunStatusPartialFailed || det1.Run.SucceededCount != 1 || det1.Run.FailedCount != 2 || det1.Run.CanceledCount != 0 {
		t.Fatalf("det1 counts/status = %+v", det1.Run)
	}
	if len(det1.Targets) != 3 {
		t.Fatalf("det1 targets = %d, want 3", len(det1.Targets))
	}
	if det1.Targets[0].Status != TargetStatusSucceeded || !det1.Targets[0].OutputTruncated || det1.Targets[0].Output != "ok-h1with-nul" {
		t.Fatalf("target 0 = %+v", det1.Targets[0])
	}
	if det1.Targets[1].Status != TargetStatusFailed || det1.Targets[1].ExitCode == nil || *det1.Targets[1].ExitCode != 2 {
		t.Fatalf("target 1 = %+v", det1.Targets[1])
	}
	if det1.Targets[2].Status != TargetStatusTimedOut {
		t.Fatalf("target 2 = %+v", det1.Targets[2])
	}

	// Verify real secret was passed to runner in memory, but redacted in DB & audit_events!
	envMu.Lock()
	if len(capturedEnvs) == 0 || capturedEnvs[0]["SECRET_KEY"] != secretVal {
		t.Fatalf("runner did not receive real secret in memory: %+v", capturedEnvs)
	}
	envMu.Unlock()

	var auditCount int
	if err := db.QueryRow(`
		SELECT COUNT(*) FROM audit_events
		WHERE action = $1 AND metadata::text LIKE '%' || $2 || '%'`,
		audit.ActionRunbookExecuted, secretVal,
	).Scan(&auditCount); err != nil {
		t.Fatal(err)
	}
	if auditCount != 0 {
		t.Fatal("raw secret leaked into audit_events metadata")
	}

	// 2. completed run on single server.
	run2, err := svc.Execute(ctx, actor, rb.ID, ExecuteRequest{
		ScopeType: "server",
		ScopeID:   &s1,
		ParameterValues: map[string]string{
			"ARG":        "hello",
			"SECRET_KEY": "s2",
		},
	})
	if err != nil {
		t.Fatalf("Execute 2: %v", err)
	}
	det2 := waitRunFinished(t, svc, run2.Run.ID)
	if det2.Run.Status != RunStatusCompleted || det2.Run.SucceededCount != 1 {
		t.Fatalf("det2 = %+v", det2.Run)
	}

	// 3. failed run (resolver error + exit error).
	resolver.mu.Lock()
	resolver.errMap[s1] = server.ErrHostKeyUntrusted
	resolver.mu.Unlock()
	run3, err := svc.Execute(ctx, actor, rb.ID, ExecuteRequest{
		ScopeType: "custom",
		ServerIDs: []int64{s1, s2},
		ParameterValues: map[string]string{
			"ARG":        "hello",
			"SECRET_KEY": "s3",
		},
	})
	if err != nil {
		t.Fatalf("Execute 3: %v", err)
	}
	det3 := waitRunFinished(t, svc, run3.Run.ID)
	if det3.Run.Status != RunStatusFailed || det3.Run.FailedCount != 2 || det3.Run.SucceededCount != 0 {
		t.Fatalf("det3 = %+v", det3.Run)
	}
	delete(resolver.errMap, s1)

	// 4. Mid-flight cancel with maxConcurrency=1 so s2/s3 remain unstarted -> canceled.
	conc1 := 1
	rbSeq, err := svc.Update(ctx, actor, rb.ID, UpdateRequest{MaxConcurrency: &conc1})
	if err != nil || rbSeq.MaxConcurrency != 1 {
		t.Fatalf("Update concurrency: %v", err)
	}

	envMu.Lock()
	blockCh = make(chan struct{})
	startedCh = make(chan struct{}, 1)
	envMu.Unlock()

	run4, err := svc.Execute(ctx, actor, rb.ID, ExecuteRequest{
		ScopeType: "all",
		ParameterValues: map[string]string{
			"ARG":        "wait",
			"SECRET_KEY": "s4",
		},
	})
	if err != nil {
		t.Fatalf("Execute 4: %v", err)
	}
	<-startedCh
	canceledRun, err := svc.CancelRun(ctx, actor, run4.Run.ID)
	if err != nil {
		t.Fatalf("CancelRun: %v", err)
	}
	if canceledRun.Run.Status != RunStatusCanceled {
		t.Fatalf("CancelRun status = %q, want canceled", canceledRun.Run.Status)
	}
	if _, err := svc.CancelRun(ctx, actor, run4.Run.ID); !errors.Is(err, ErrConflict) {
		t.Fatalf("second CancelRun err = %v, want ErrConflict", err)
	}
	det4 := waitRunFinished(t, svc, run4.Run.ID)
	if det4.Run.Status != RunStatusCanceled || det4.Run.CanceledCount != 3 {
		t.Fatalf("det4 = %+v, targets=%+v", det4.Run, det4.Targets)
	}

	// Verify ListRuns filtering & pagination.
	page, err := svc.ListRuns(ctx, RunListFilter{Status: RunStatusPartialFailed, RunbookID: rb.ID, Page: 1, PageSize: 10})
	if err != nil || len(page.Items) != 1 || page.Pagination.Total != 1 {
		t.Fatalf("ListRuns filtered = %+v, err=%v", page, err)
	}

	// Verify Delete preserves runbook_runs with runbook_id = NULL.
	if err := svc.Delete(ctx, actor, rb.ID); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	var execAuditCount int
	if err := db.QueryRow(`
		SELECT COUNT(*) FROM audit_events
		WHERE action = $1`, audit.ActionRunbookExecuted).Scan(&execAuditCount); err != nil {
		t.Fatal(err)
	}
	if execAuditCount == 0 {
		t.Fatal("expected runbooks.executed audit events")
	}

	afterDel, err := svc.GetRun(ctx, run1.Run.ID)
	if err != nil || afterDel.Run.RunbookID != nil || afterDel.Run.RunbookName != "Deploy Check" {
		t.Fatalf("GetRun after runbook delete = %+v, err=%v", afterDel.Run, err)
	}

	// 5. Shutdown cancels active run and rejects new runs.
	rb2, err := svc.Create(ctx, actor, CreateRequest{
		Name: "Shutdown Test", Script: "sleep 10", Interpreter: "sh", DefaultScopeType: "all",
	})
	if err != nil {
		t.Fatalf("Create rb2: %v", err)
	}
	run5, err := svc.Execute(ctx, actor, rb2.ID, ExecuteRequest{ScopeType: "server", ScopeID: &s1})
	if err != nil {
		t.Fatalf("Execute 5: %v", err)
	}
	<-startedCh

	shutCtx, shutCancel := context.WithTimeout(ctx, 5*time.Second)
	defer shutCancel()
	if err := svc.Shutdown(shutCtx); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	det5, err := svc.GetRun(ctx, run5.Run.ID)
	if err != nil || det5.Run.Status != RunStatusCanceled {
		t.Fatalf("run5 after shutdown = %+v, err=%v", det5.Run, err)
	}
	if _, err := svc.Execute(ctx, actor, rb2.ID, ExecuteRequest{ScopeType: "all"}); !errors.Is(err, ErrShuttingDown) {
		t.Fatalf("Execute after shutdown = %v, want ErrShuttingDown", err)
	}
}
