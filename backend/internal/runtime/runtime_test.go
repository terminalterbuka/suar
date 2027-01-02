package runtime

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"suar/internal/audit"
	"suar/internal/server"
	"suar/internal/ssh"
)

type fakeResolver struct {
	req  server.TestRequest
	name string
	err  error
}

func (r *fakeResolver) ResolveServer(_ context.Context, _ int64) (server.TestRequest, string, error) {
	if r.err != nil {
		return server.TestRequest{}, "", r.err
	}
	return r.req, r.name, nil
}

type recordedCmd struct {
	cmd  string
	opts ssh.RuntimeCommandOptions
}

type fakeSession struct {
	mu      sync.Mutex
	replies map[string]func(opts ssh.RuntimeCommandOptions) (ssh.RuntimeCommandResult, error)
	calls   []recordedCmd
	closed  bool
}

func (s *fakeSession) Run(_ context.Context, cmd string, opts ssh.RuntimeCommandOptions) (ssh.RuntimeCommandResult, error) {
	s.mu.Lock()
	s.calls = append(s.calls, recordedCmd{cmd: cmd, opts: opts})
	fn := s.replies[cmd]
	s.mu.Unlock()
	if fn == nil {
		return ssh.RuntimeCommandResult{ExitCode: 1, StderrTail: "unexpected command: " + cmd}, nil
	}
	return fn(opts)
}

func (s *fakeSession) Close() error {
	s.mu.Lock()
	s.closed = true
	s.mu.Unlock()
	return nil
}

type fakeOpener struct {
	mu       sync.Mutex
	sessions []*fakeSession
	err      error
}

func (o *fakeOpener) OpenRuntimeSession(_ context.Context, _ server.TestRequest) (CommandRunner, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.err != nil {
		return nil, o.err
	}
	if len(o.sessions) == 0 {
		return nil, errors.New("no fake session configured")
	}
	s := o.sessions[0]
	o.sessions = o.sessions[1:]
	return s, nil
}

type fakeAudit struct {
	mu     sync.Mutex
	events []audit.Event
	err    error
}

func (a *fakeAudit) Insert(_ context.Context, e audit.Event) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.err != nil {
		return a.err
	}
	a.events = append(a.events, e)
	return nil
}

func TestValidationAndShellQuote(t *testing.T) {
	validUnits := []string{"nginx.service", "postgresql@16-main.service", "user_1:app.service", "a"}
	for _, u := range validUnits {
		if err := ValidateUnitName(u); err != nil {
			t.Fatalf("ValidateUnitName(%q) unexpected err: %v", u, err)
		}
	}
	invalidUnits := []string{"", "-flag", "foo..bar", "nginx;rm", "nginx\n", "a b", strings.Repeat("a", 201)}
	for _, u := range invalidUnits {
		if err := ValidateUnitName(u); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("ValidateUnitName(%q) = %v, want ErrInvalidInput", u, err)
		}
	}

	validRefs := []string{"web-1", "a1b2c3d4", "my_app.v2"}
	for _, ref := range validRefs {
		if err := ValidateContainerRef(ref); err != nil {
			t.Fatalf("ValidateContainerRef(%q) unexpected err: %v", ref, err)
		}
	}
	invalidRefs := []string{"", "-bad", ".hidden", "foo..bar", "web;id", "web\n", strings.Repeat("x", 201)}
	for _, ref := range invalidRefs {
		if err := ValidateContainerRef(ref); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("ValidateContainerRef(%q) = %v, want ErrInvalidInput", ref, err)
		}
	}

	for _, a := range []string{"start", "stop", "restart", "reload", "enable", "disable"} {
		if err := ValidateServiceAction(a); err != nil {
			t.Fatalf("ValidateServiceAction(%q): %v", a, err)
		}
	}
	if err := ValidateServiceAction("kill"); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("ValidateServiceAction(kill) = %v", err)
	}

	for _, a := range []string{"start", "stop", "restart"} {
		if err := ValidateContainerAction(a); err != nil {
			t.Fatalf("ValidateContainerAction(%q): %v", a, err)
		}
	}
	if err := ValidateContainerAction("rm"); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("ValidateContainerAction(rm) = %v", err)
	}

	for _, rt := range []string{"docker", "podman"} {
		if err := ValidateContainerRuntime(rt); err != nil {
			t.Fatalf("ValidateContainerRuntime(%q): %v", rt, err)
		}
	}
	if err := ValidateContainerRuntime("containerd"); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("ValidateContainerRuntime(containerd) = %v", err)
	}

	if got, err := ValidateTail(""); err != nil || got != 200 {
		t.Fatalf("ValidateTail('') = %d, %v", got, err)
	}
	if got, err := ValidateTail("500"); err != nil || got != 500 {
		t.Fatalf("ValidateTail(500) = %d, %v", got, err)
	}
	for _, raw := range []string{"0", "-1", "501", "abc"} {
		if _, err := ValidateTail(raw); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("ValidateTail(%q) = %v, want ErrInvalidInput", raw, err)
		}
	}

	if got := ShellQuote("a'b"); got != `'a'\''b'` {
		t.Fatalf("ShellQuote = %q", got)
	}
}

func TestParsers(t *testing.T) {
	services, err := ParseSystemdJSON([]byte(`[{"unit":"nginx.service","load":"loaded","active":"active","sub":"running","description":"A high performance web server\u0007"}]`))
	if err != nil || len(services) != 1 {
		t.Fatalf("ParseSystemdJSON = %+v, %v", services, err)
	}
	if services[0].Unit != "nginx.service" || services[0].ActiveState != "active" || services[0].Description != "A high performance web server" {
		t.Fatalf("service = %+v", services[0])
	}

	plain := ParseSystemdText([]byte("● ssh.service loaded active running OpenBSD Secure Shell server\n  cron.service loaded active running Regular background program\nbadline\n"))
	if len(plain) != 2 || plain[0].Unit != "ssh.service" || plain[1].Description != "Regular background program" {
		t.Fatalf("ParseSystemdText = %+v", plain)
	}

	dockerNDJSON := `{"ID":"1234567890abcdef1234","Names":"/web-1","Image":"nginx:alpine","State":"running","Status":"Up 2 hours","Ports":"0.0.0.0:80->80/tcp","CreatedAt":"2026-12-10 10:00:00 +0000 UTC"}` + "\n"
	dItems, err := ParseContainerList("docker", []byte(dockerNDJSON))
	if err != nil || len(dItems) != 1 {
		t.Fatalf("docker ParseContainerList = %+v, %v", dItems, err)
	}
	if dItems[0].ShortID != "1234567890ab" || dItems[0].Name != "web-1" || dItems[0].Runtime != "docker" || dItems[0].Ports != "0.0.0.0:80->80/tcp" {
		t.Fatalf("docker item = %+v", dItems[0])
	}

	podmanJSON := `[{"Id":"abcdef1234567890","Names":["/api"],"Image":"quay.io/app:1","State":"running","Status":"Up 5m","Ports":[{"host_ip":"127.0.0.1","host_port":8080,"container_port":80,"protocol":"tcp"}],"Created":1700000000}]`
	pItems, err := ParseContainerList("podman", []byte(podmanJSON))
	if err != nil || len(pItems) != 1 {
		t.Fatalf("podman ParseContainerList = %+v, %v", pItems, err)
	}
	if pItems[0].ID != "abcdef1234567890" || pItems[0].ShortID != "abcdef123456" || pItems[0].Name != "api" ||
		pItems[0].Ports != "127.0.0.1:8080->80/tcp" || pItems[0].CreatedAt != "2023-11-14T22:13:20Z" {
		t.Fatalf("podman item = %+v", pItems[0])
	}

	if lines := ParseLogLines(nil); lines == nil || len(lines) != 0 {
		t.Fatalf("ParseLogLines(nil) = %#v", lines)
	}
	if lines := ParseLogLines([]byte("a\x00\r\nb\n")); len(lines) != 2 || lines[0] != "a" || lines[1] != "b" {
		t.Fatalf("ParseLogLines = %#v", lines)
	}
}

func TestOverviewScenarios(t *testing.T) {
	fixedNow := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

	t.Run("systemd plain fallback and partial container daemon down", func(t *testing.T) {
		sess := &fakeSession{
			replies: map[string]func(ssh.RuntimeCommandOptions) (ssh.RuntimeCommandResult, error){
				cmdCheckSystemctl: func(ssh.RuntimeCommandOptions) (ssh.RuntimeCommandResult, error) {
					return ssh.RuntimeCommandResult{ExitCode: 0}, nil
				},
				cmdSystemdListJSON: func(opts ssh.RuntimeCommandOptions) (ssh.RuntimeCommandResult, error) {
					if opts.MaxBytes != MaxListOutputBytes || opts.Timeout != DefaultCommandTimeout {
						t.Fatalf("unexpected opts: %+v", opts)
					}
					return ssh.RuntimeCommandResult{ExitCode: 1, StderrTail: "unrecognized option '--output=json'"}, nil
				},
				cmdSystemdListPlain: func(ssh.RuntimeCommandOptions) (ssh.RuntimeCommandResult, error) {
					return ssh.RuntimeCommandResult{Stdout: []byte("sshd.service loaded active running OpenSSH daemon\n")}, nil
				},
				cmdCheckDocker: func(ssh.RuntimeCommandOptions) (ssh.RuntimeCommandResult, error) {
					return ssh.RuntimeCommandResult{ExitCode: 0}, nil
				},
				cmdDockerList: func(ssh.RuntimeCommandOptions) (ssh.RuntimeCommandResult, error) {
					return ssh.RuntimeCommandResult{ExitCode: 1, StderrTail: "Cannot connect to the Docker daemon"}, nil
				},
				cmdCheckPodman: func(ssh.RuntimeCommandOptions) (ssh.RuntimeCommandResult, error) {
					return ssh.RuntimeCommandResult{ExitCode: 0}, nil
				},
				cmdPodmanList: func(ssh.RuntimeCommandOptions) (ssh.RuntimeCommandResult, error) {
					return ssh.RuntimeCommandResult{Stdout: []byte(`[{"Id":"1111222233334444","Names":["/db"],"Image":"postgres:16","State":"running","Status":"Up","CreatedAt":"2026-12-10T11:00:00Z"}]`)}, nil
				},
			},
		}
		svc := NewService(ServiceOptions{
			Resolver: &fakeResolver{name: "prod-1"},
			Opener:   &fakeOpener{sessions: []*fakeSession{sess}},
			Audit:    &fakeAudit{},
			Now:      func() time.Time { return fixedNow },
		})

		ov, err := svc.Overview(context.Background(), 42)
		if err != nil {
			t.Fatalf("Overview: %v", err)
		}
		if !sess.closed {
			t.Fatal("expected single SSH session to be closed")
		}
		if ov.ServerID != 42 || !ov.CollectedAt.Equal(fixedNow) {
			t.Fatalf("overview header = %+v", ov)
		}
		if !ov.Systemd.Available || len(ov.Systemd.Services) != 1 || ov.Systemd.Services[0].Unit != "sshd.service" {
			t.Fatalf("systemd = %+v", ov.Systemd)
		}
		if len(ov.Containers.Runtimes) != 2 || len(ov.Containers.Items) != 1 || ov.Containers.Items[0].Runtime != "podman" {
			t.Fatalf("containers = %+v", ov.Containers)
		}
		if !strings.Contains(ov.Containers.Error, "docker:") {
			t.Fatalf("expected partial docker error, got %q", ov.Containers.Error)
		}
	})

	t.Run("systemd not booted", func(t *testing.T) {
		sess := &fakeSession{
			replies: map[string]func(ssh.RuntimeCommandOptions) (ssh.RuntimeCommandResult, error){
				cmdCheckSystemctl: func(ssh.RuntimeCommandOptions) (ssh.RuntimeCommandResult, error) {
					return ssh.RuntimeCommandResult{ExitCode: 0}, nil
				},
				cmdSystemdListJSON: func(ssh.RuntimeCommandOptions) (ssh.RuntimeCommandResult, error) {
					return ssh.RuntimeCommandResult{ExitCode: 1, StderrTail: "System has not been booted with systemd as init system (PID 1)."}, nil
				},
				cmdCheckDocker: func(ssh.RuntimeCommandOptions) (ssh.RuntimeCommandResult, error) {
					return ssh.RuntimeCommandResult{ExitCode: 1}, nil
				},
				cmdCheckPodman: func(ssh.RuntimeCommandOptions) (ssh.RuntimeCommandResult, error) {
					return ssh.RuntimeCommandResult{ExitCode: 1}, nil
				},
			},
		}
		svc := NewService(ServiceOptions{
			Resolver: &fakeResolver{name: "container-host"},
			Opener:   &fakeOpener{sessions: []*fakeSession{sess}},
			Audit:    &fakeAudit{},
		})

		ov, err := svc.Overview(context.Background(), 7)
		if err != nil {
			t.Fatalf("Overview: %v", err)
		}
		if ov.Systemd.Available || ov.Systemd.Services == nil || len(ov.Systemd.Services) != 0 {
			t.Fatalf("systemd = %+v", ov.Systemd)
		}
		if !strings.Contains(ov.Systemd.Error, "not been booted with systemd") {
			t.Fatalf("systemd.Error = %q", ov.Systemd.Error)
		}
		if ov.Containers.Runtimes == nil || ov.Containers.Items == nil {
			t.Fatal("expected non-nil slices")
		}
	})
}

func TestControlActionsAuditAndLogs(t *testing.T) {
	t.Run("service control success and fail-closed audit", func(t *testing.T) {
		sess1 := &fakeSession{
			replies: map[string]func(ssh.RuntimeCommandOptions) (ssh.RuntimeCommandResult, error){
				"systemctl restart 'nginx.service'": func(opts ssh.RuntimeCommandOptions) (ssh.RuntimeCommandResult, error) {
					if !opts.CombineStderr || opts.MaxBytes != MaxActionOutputBytes {
						t.Fatalf("unexpected opts: %+v", opts)
					}
					return ssh.RuntimeCommandResult{ExitCode: 0, Stdout: []byte("restarted\n")}, nil
				},
			},
		}
		aud := &fakeAudit{}
		svc := NewService(ServiceOptions{
			Resolver: &fakeResolver{name: "web-01"},
			Opener:   &fakeOpener{sessions: []*fakeSession{sess1}},
			Audit:    aud,
		})

		res, err := svc.ControlService(context.Background(), 9, 5, ServiceActionRequest{Unit: "nginx.service", Action: "restart"})
		if err != nil || !res.OK || res.Output != "restarted\n" {
			t.Fatalf("ControlService = %+v, %v", res, err)
		}
		if len(aud.events) != 2 ||
			aud.events[0].Action != audit.ActionRuntimeServiceAction || aud.events[0].Outcome != audit.OutcomeAttempted ||
			aud.events[1].Action != audit.ActionRuntimeServiceAction || aud.events[1].Outcome != audit.OutcomeSuccess ||
			aud.events[0].CorrelationID != aud.events[1].CorrelationID {
			t.Fatalf("2-phase audit events = %+v", aud.events)
		}
		meta := aud.events[1].Metadata
		if meta["server_id"] != int64(5) || meta["server_name"] != "web-01" || meta["unit"] != "nginx.service" || meta["action"] != "restart" || meta["exit_code"] != 0 {
			t.Fatalf("audit metadata = %+v", meta)
		}

		// Audit failure fails closed BEFORE executing remote command.
		var remoteExecuted bool
		sess2 := &fakeSession{
			replies: map[string]func(ssh.RuntimeCommandOptions) (ssh.RuntimeCommandResult, error){
				"systemctl stop 'nginx.service'": func(ssh.RuntimeCommandOptions) (ssh.RuntimeCommandResult, error) {
					remoteExecuted = true
					return ssh.RuntimeCommandResult{ExitCode: 0}, nil
				},
			},
		}
		audFail := &fakeAudit{err: errors.New("db down")}
		svcFail := NewService(ServiceOptions{
			Resolver: &fakeResolver{name: "web-01"},
			Opener:   &fakeOpener{sessions: []*fakeSession{sess2}},
			Audit:    audFail,
		})
		if _, err := svcFail.ControlService(context.Background(), 9, 5, ServiceActionRequest{Unit: "nginx.service", Action: "stop"}); !errors.Is(err, ErrAuditFailed) {
			t.Fatalf("expected ErrAuditFailed, got %v", err)
		}
		if remoteExecuted {
			t.Fatal("ControlService executed remote command despite pre-mutation audit failure")
		}
		// Nil audit fails closed BEFORE opening SSH session.
		nilAuditSvc := NewService(ServiceOptions{
			Resolver: &fakeResolver{name: "web-01"},
			Opener:   &fakeOpener{sessions: []*fakeSession{sess2}},
			Audit:    nil,
		})
		if _, err := nilAuditSvc.ControlService(context.Background(), 9, 5, ServiceActionRequest{Unit: "nginx.service", Action: "stop"}); !errors.Is(err, ErrAuditFailed) {
			t.Fatalf("nil audit ControlService = %v, want ErrAuditFailed", err)
		}
		if remoteExecuted {
			t.Fatal("ControlService executed remote command despite nil audit")
		}
	})

	t.Run("container control non-zero exit records failed audit and returns ActionError", func(t *testing.T) {
		sess := &fakeSession{
			replies: map[string]func(ssh.RuntimeCommandOptions) (ssh.RuntimeCommandResult, error){
				"docker restart 'api'": func(ssh.RuntimeCommandOptions) (ssh.RuntimeCommandResult, error) {
					return ssh.RuntimeCommandResult{ExitCode: 1, Stdout: []byte("Error response from daemon: No such container: api\n")}, nil
				},
			},
		}
		aud := &fakeAudit{}
		svc := NewService(ServiceOptions{
			Resolver: &fakeResolver{name: "app-01"},
			Opener:   &fakeOpener{sessions: []*fakeSession{sess}},
			Audit:    aud,
		})
		_, err := svc.ControlContainer(context.Background(), 3, 12, ContainerActionRequest{
			Runtime:   "docker",
			Container: "api",
			Action:    "restart",
		})
		var actErr *ActionError
		if !errors.Is(err, ErrActionFailed) || !errors.As(err, &actErr) {
			t.Fatalf("expected ActionError, got %v", err)
		}
		if !strings.Contains(actErr.Error(), "No such container") {
			t.Fatalf("ActionError.Message = %q", actErr.Error())
		}
		if len(aud.events) != 2 ||
			aud.events[0].Action != audit.ActionRuntimeContainerAction || aud.events[0].Outcome != audit.OutcomeAttempted ||
			aud.events[1].Action != audit.ActionRuntimeContainerAction || aud.events[1].Outcome != audit.OutcomeFailed ||
			aud.events[0].CorrelationID != aud.events[1].CorrelationID {
			t.Fatalf("2-phase audit = %+v", aud.events)
		}
		if aud.events[1].Metadata["runtime"] != "docker" || aud.events[1].Metadata["exit_code"] != 1 {
			t.Fatalf("metadata = %+v", aud.events[1].Metadata)
		}
		// Nil audit fails closed BEFORE opening SSH session.
		noAudSvc := NewService(ServiceOptions{
			Resolver: &fakeResolver{name: "app-01"},
			Opener:   &fakeOpener{sessions: []*fakeSession{sess}},
			Audit:    nil,
		})
		if _, err := noAudSvc.ControlContainer(context.Background(), 3, 12, ContainerActionRequest{Runtime: "docker", Container: "api", Action: "restart"}); !errors.Is(err, ErrAuditFailed) {
			t.Fatalf("nil audit ControlContainer = %v, want ErrAuditFailed", err)
		}
	})

	t.Run("container logs truncation at 512 KiB", func(t *testing.T) {
		payload := strings.Repeat("A", MaxContainerLogsBytes)
		sess := &fakeSession{
			replies: map[string]func(ssh.RuntimeCommandOptions) (ssh.RuntimeCommandResult, error){
				fmt.Sprintf("podman logs --tail 250 --timestamps 'worker'"): func(opts ssh.RuntimeCommandOptions) (ssh.RuntimeCommandResult, error) {
					if opts.MaxBytes != MaxContainerLogsBytes || !opts.CombineStderr {
						t.Fatalf("unexpected logs opts: %+v", opts)
					}
					return ssh.RuntimeCommandResult{
						Stdout:    []byte(payload),
						Truncated: true,
					}, nil
				},
			},
		}
		aud := &fakeAudit{}
		svc := NewService(ServiceOptions{
			Resolver: &fakeResolver{name: "worker-01"},
			Opener:   &fakeOpener{sessions: []*fakeSession{sess}},
			Audit:    aud,
		})

		res, err := svc.ContainerLogs(context.Background(), 7, 8, "podman", "worker", 250)
		if err != nil {
			t.Fatalf("ContainerLogs: %v", err)
		}
		if !res.Truncated || res.Tail != 250 || len(res.Lines) != 1 || len(res.Lines[0]) != MaxContainerLogsBytes {
			t.Fatalf("ContainerLogs = %+v", res)
		}
		if len(aud.events) != 1 || aud.events[0].Action != audit.ActionLogsSnapshotRead || aud.events[0].Outcome != audit.OutcomeSuccess {
			t.Fatalf("expected fail-closed logs.snapshot.read audit event, got %+v", aud.events)
		}
		if aud.events[0].UserID == nil || *aud.events[0].UserID != 7 {
			t.Fatalf("unexpected audit user id: %+v", aud.events[0].UserID)
		}

		// Fail-closed when audit writer is nil.
		noAuditSvc := NewService(ServiceOptions{
			Resolver: &fakeResolver{name: "worker-01"},
			Opener:   &fakeOpener{sessions: []*fakeSession{sess}},
			Audit:    nil,
		})
		if _, err := noAuditSvc.ContainerLogs(context.Background(), 7, 8, "podman", "worker", 50); !errors.Is(err, ErrAuditFailed) {
			t.Fatalf("ContainerLogs nil audit err = %v, want ErrAuditFailed", err)
		}
	})
}
