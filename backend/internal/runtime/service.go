package runtime

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"suar/internal/audit"
	"suar/internal/server"
	"suar/internal/ssh"
)

const (
	MaxListOutputBytes    = 1 << 20
	MaxContainerLogsBytes = 512 << 10
	MaxActionOutputBytes  = 64 << 10
	DefaultCommandTimeout = 10 * time.Second

	auditWriteTimeout = 5 * time.Second
)

const (
	cmdCheckSystemctl   = "command -v systemctl >/dev/null 2>&1"
	cmdSystemdListJSON  = "systemctl list-units --type=service --all --no-pager --plain --output=json"
	cmdSystemdListPlain = "systemctl list-units --type=service --all --no-legend --no-pager --plain"
	cmdCheckDocker      = "command -v docker >/dev/null 2>&1"
	cmdCheckPodman      = "command -v podman >/dev/null 2>&1"
	cmdDockerList       = `docker ps -a --no-trunc --format '{{json .}}'`
	cmdPodmanList       = `podman ps -a --format json`
)

// ServerResolver resolves a server ID into its strict SSH dial request and
// display name.
type ServerResolver interface {
	ResolveServer(ctx context.Context, serverID int64) (server.TestRequest, string, error)
}

// CommandRunner executes bounded commands over a single open SSH session.
type CommandRunner interface {
	Run(ctx context.Context, cmd string, opts ssh.RuntimeCommandOptions) (ssh.RuntimeCommandResult, error)
	Close() error
}

// SessionOpener opens a reusable SSH runtime session for a server.
type SessionOpener interface {
	OpenRuntimeSession(ctx context.Context, req server.TestRequest) (CommandRunner, error)
}

// AuditRecorder persists metadata-only audit events for runtime actions.
type AuditRecorder interface {
	Insert(ctx context.Context, e audit.Event) error
}

// ServiceOptions configures a runtime Service.
type ServiceOptions struct {
	Resolver ServerResolver
	Opener   SessionOpener
	Audit    AuditRecorder
	Timeout  time.Duration
	Now      func() time.Time
}

// Service provides bounded remote systemd and container inspection/control.
type Service struct {
	resolver ServerResolver
	opener   SessionOpener
	audit    AuditRecorder
	timeout  time.Duration
	now      func() time.Time
}

// NewService constructs a runtime Service with defaults applied.
func NewService(opts ServiceOptions) *Service {
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = DefaultCommandTimeout
	}
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	return &Service{
		resolver: opts.Resolver,
		opener:   opts.Opener,
		audit:    opts.Audit,
		timeout:  timeout,
		now:      now,
	}
}

// Overview collects systemd services and docker/podman containers for serverID
// over a single SSH connection.
func (s *Service) Overview(ctx context.Context, serverID int64) (Overview, error) {
	dialReq, _, err := s.resolver.ResolveServer(ctx, serverID)
	if err != nil {
		return Overview{}, err
	}
	sess, err := s.opener.OpenRuntimeSession(ctx, dialReq)
	if err != nil {
		return Overview{}, err
	}
	defer func() { _ = sess.Close() }()

	systemd, err := s.collectSystemd(ctx, sess)
	if err != nil {
		return Overview{}, err
	}
	containers, err := s.collectContainers(ctx, sess)
	if err != nil {
		return Overview{}, err
	}

	return Overview{
		ServerID:    serverID,
		CollectedAt: s.now().UTC(),
		Systemd:     systemd,
		Containers:  containers,
	}, nil
}

func (s *Service) collectSystemd(ctx context.Context, sess CommandRunner) (SystemdOverview, error) {
	out := SystemdOverview{
		Available: false,
		Services:  []ServiceInfo{},
	}

	checkRes, err := sess.Run(ctx, cmdCheckSystemctl, ssh.RuntimeCommandOptions{
		MaxBytes: MaxActionOutputBytes,
		Timeout:  s.timeout,
	})
	if err != nil {
		return SystemdOverview{}, err
	}
	if checkRes.ExitStatusMissing || checkRes.ExitCode != 0 {
		return out, nil
	}

	jsonRes, err := sess.Run(ctx, cmdSystemdListJSON, ssh.RuntimeCommandOptions{
		MaxBytes: MaxListOutputBytes,
		Timeout:  s.timeout,
	})
	if err != nil {
		return SystemdOverview{}, err
	}
	if !jsonRes.ExitStatusMissing && jsonRes.ExitCode == 0 {
		services, parseErr := ParseSystemdJSON(jsonRes.Stdout)
		if parseErr == nil {
			out.Available = true
			out.Services = services
			out.Truncated = jsonRes.Truncated
			return out, nil
		}
		// If --output=json was truncated mid-object or produced unexpected output,
		// fall back to plain line-oriented output below.
	} else if isSystemdNotActive(jsonRes.StderrTail) {
		out.Error = sanitizeField(jsonRes.StderrTail)
		return out, nil
	}

	plainRes, err := sess.Run(ctx, cmdSystemdListPlain, ssh.RuntimeCommandOptions{
		MaxBytes: MaxListOutputBytes,
		Timeout:  s.timeout,
	})
	if err != nil {
		return SystemdOverview{}, err
	}
	if plainRes.ExitStatusMissing || plainRes.ExitCode != 0 {
		if msg := sanitizeField(plainRes.StderrTail); msg != "" {
			out.Error = msg
		} else {
			out.Error = fmt.Sprintf("systemctl exited with code %d", plainRes.ExitCode)
		}
		return out, nil
	}

	out.Available = true
	out.Services = ParseSystemdText(plainRes.Stdout)
	out.Truncated = plainRes.Truncated
	return out, nil
}

func isSystemdNotActive(stderrTail string) bool {
	lower := strings.ToLower(stderrTail)
	return strings.Contains(lower, "not been booted with systemd") ||
		strings.Contains(lower, "failed to connect to bus") ||
		strings.Contains(lower, "failed to get d-bus connection") ||
		strings.Contains(lower, "system has not been booted")
}

func (s *Service) collectContainers(ctx context.Context, sess CommandRunner) (ContainersOverview, error) {
	out := ContainersOverview{
		Runtimes: []string{},
		Items:    []ContainerInfo{},
	}

	runtimes := []struct {
		name     string
		checkCmd string
		listCmd  string
	}{
		{name: "docker", checkCmd: cmdCheckDocker, listCmd: cmdDockerList},
		{name: "podman", checkCmd: cmdCheckPodman, listCmd: cmdPodmanList},
	}

	var errs []string
	for _, rt := range runtimes {
		checkRes, err := sess.Run(ctx, rt.checkCmd, ssh.RuntimeCommandOptions{
			MaxBytes: MaxActionOutputBytes,
			Timeout:  s.timeout,
		})
		if err != nil {
			return ContainersOverview{}, err
		}
		if checkRes.ExitStatusMissing || checkRes.ExitCode != 0 {
			continue
		}
		out.Runtimes = append(out.Runtimes, rt.name)

		listRes, err := sess.Run(ctx, rt.listCmd, ssh.RuntimeCommandOptions{
			MaxBytes: MaxListOutputBytes,
			Timeout:  s.timeout,
		})
		if err != nil {
			return ContainersOverview{}, err
		}
		if listRes.ExitStatusMissing || listRes.ExitCode != 0 {
			msg := sanitizeField(listRes.StderrTail)
			if msg == "" {
				msg = fmt.Sprintf("exited with code %d", listRes.ExitCode)
			}
			errs = append(errs, fmt.Sprintf("%s: %s", rt.name, msg))
			continue
		}

		payload := listRes.Stdout
		if listRes.Truncated {
			out.Truncated = true
			trimmed := bytes.TrimSpace(payload)
			if len(trimmed) > 0 && trimmed[0] != '[' {
				if idx := bytes.LastIndexByte(payload, '\n'); idx >= 0 {
					payload = payload[:idx]
				}
			}
		}

		items, parseErr := ParseContainerList(rt.name, payload)
		if parseErr != nil {
			errs = append(errs, fmt.Sprintf("%s: failed to parse container list", rt.name))
			continue
		}
		out.Items = append(out.Items, items...)
	}

	if len(errs) > 0 {
		out.Error = strings.Join(errs, "; ")
	}
	return out, nil
}

// ControlService validates and executes a bounded systemctl service action and
// records 2-phase fail-closed audit events (attempted before remote execution,
// final outcome afterwards).
func (s *Service) ControlService(ctx context.Context, userID, serverID int64, req ServiceActionRequest) (ServiceActionResult, error) {
	if err := ValidateUnitName(req.Unit); err != nil {
		return ServiceActionResult{}, err
	}
	if err := ValidateServiceAction(req.Action); err != nil {
		return ServiceActionResult{}, err
	}
	if s.audit == nil {
		return ServiceActionResult{}, ErrAuditFailed
	}

	dialReq, serverName, err := s.resolver.ResolveServer(ctx, serverID)
	if err != nil {
		return ServiceActionResult{}, err
	}
	corrID := newCorrelationID()
	if err := s.recordAuditWithCorr(userID, serverID, audit.ActionRuntimeServiceAction, audit.OutcomeAttempted, corrID, map[string]any{
		"server_id":   serverID,
		"server_name": serverName,
		"unit":        req.Unit,
		"action":      req.Action,
		"phase":       "attempted",
	}); err != nil {
		return ServiceActionResult{}, err
	}

	sess, err := s.opener.OpenRuntimeSession(ctx, dialReq)
	if err != nil {
		return ServiceActionResult{}, err
	}
	defer func() { _ = sess.Close() }()

	cmd := fmt.Sprintf("systemctl %s %s", req.Action, ShellQuote(req.Unit))
	res, err := sess.Run(ctx, cmd, ssh.RuntimeCommandOptions{
		MaxBytes:      MaxActionOutputBytes,
		Timeout:       s.timeout,
		CombineStderr: true,
	})
	if err != nil {
		return ServiceActionResult{}, err
	}

	outcome := audit.OutcomeSuccess
	if res.ExitStatusMissing || res.ExitCode != 0 {
		outcome = audit.OutcomeFailed
	}

	if err := s.recordAuditWithCorr(userID, serverID, audit.ActionRuntimeServiceAction, outcome, corrID, map[string]any{
		"server_id":   serverID,
		"server_name": serverName,
		"unit":        req.Unit,
		"action":      req.Action,
		"exit_code":   res.ExitCode,
		"phase":       "completed",
	}); err != nil {
		return ServiceActionResult{}, err
	}

	output := SanitizeOutput(string(res.Stdout))
	if res.ExitStatusMissing || res.ExitCode != 0 {
		return ServiceActionResult{}, &ActionError{
			Message: actionFailureMessage(output, res.ExitCode, res.ExitStatusMissing),
		}
	}

	return ServiceActionResult{
		Unit:   req.Unit,
		Action: req.Action,
		OK:     true,
		Output: output,
	}, nil
}

// ControlContainer validates and executes a bounded docker/podman container
// lifecycle action and records 2-phase fail-closed audit events.
func (s *Service) ControlContainer(ctx context.Context, userID, serverID int64, req ContainerActionRequest) (ContainerActionResult, error) {
	if err := ValidateContainerRuntime(req.Runtime); err != nil {
		return ContainerActionResult{}, err
	}
	if err := ValidateContainerRef(req.Container); err != nil {
		return ContainerActionResult{}, err
	}
	if err := ValidateContainerAction(req.Action); err != nil {
		return ContainerActionResult{}, err
	}
	if s.audit == nil {
		return ContainerActionResult{}, ErrAuditFailed
	}

	dialReq, serverName, err := s.resolver.ResolveServer(ctx, serverID)
	if err != nil {
		return ContainerActionResult{}, err
	}
	corrID := newCorrelationID()
	if err := s.recordAuditWithCorr(userID, serverID, audit.ActionRuntimeContainerAction, audit.OutcomeAttempted, corrID, map[string]any{
		"server_id":   serverID,
		"server_name": serverName,
		"runtime":     req.Runtime,
		"container":   req.Container,
		"action":      req.Action,
		"phase":       "attempted",
	}); err != nil {
		return ContainerActionResult{}, err
	}

	sess, err := s.opener.OpenRuntimeSession(ctx, dialReq)
	if err != nil {
		return ContainerActionResult{}, err
	}
	defer func() { _ = sess.Close() }()

	cmd := fmt.Sprintf("%s %s %s", req.Runtime, req.Action, ShellQuote(req.Container))
	res, err := sess.Run(ctx, cmd, ssh.RuntimeCommandOptions{
		MaxBytes:      MaxActionOutputBytes,
		Timeout:       s.timeout,
		CombineStderr: true,
	})
	if err != nil {
		return ContainerActionResult{}, err
	}

	outcome := audit.OutcomeSuccess
	if res.ExitStatusMissing || res.ExitCode != 0 {
		outcome = audit.OutcomeFailed
	}

	if err := s.recordAuditWithCorr(userID, serverID, audit.ActionRuntimeContainerAction, outcome, corrID, map[string]any{
		"server_id":   serverID,
		"server_name": serverName,
		"runtime":     req.Runtime,
		"container":   req.Container,
		"action":      req.Action,
		"exit_code":   res.ExitCode,
		"phase":       "completed",
	}); err != nil {
		return ContainerActionResult{}, err
	}

	output := SanitizeOutput(string(res.Stdout))
	if res.ExitStatusMissing || res.ExitCode != 0 {
		return ContainerActionResult{}, &ActionError{
			Message: actionFailureMessage(output, res.ExitCode, res.ExitStatusMissing),
		}
	}

	return ContainerActionResult{
		Runtime:   req.Runtime,
		Container: req.Container,
		Action:    req.Action,
		OK:        true,
		Output:    output,
	}, nil
}

// ContainerLogs fetches bounded logs for a single docker or podman container
// and records a fail-closed audit event.
func (s *Service) ContainerLogs(ctx context.Context, userID, serverID int64, rt, container string, tail int) (ContainerLogsResult, error) {
	if err := ValidateContainerRuntime(rt); err != nil {
		return ContainerLogsResult{}, err
	}
	if err := ValidateContainerRef(container); err != nil {
		return ContainerLogsResult{}, err
	}
	if tail == 0 {
		tail = DefaultTailLines
	}
	if tail < MinTailLines || tail > MaxTailLines {
		return ContainerLogsResult{}, fmt.Errorf("%w: tail must be between %d and %d", ErrInvalidInput, MinTailLines, MaxTailLines)
	}
	if s.audit == nil {
		return ContainerLogsResult{}, ErrAuditFailed
	}

	dialReq, serverName, err := s.resolver.ResolveServer(ctx, serverID)
	if err != nil {
		return ContainerLogsResult{}, err
	}
	sess, err := s.opener.OpenRuntimeSession(ctx, dialReq)
	if err != nil {
		return ContainerLogsResult{}, err
	}
	defer func() { _ = sess.Close() }()

	cmd := fmt.Sprintf("%s logs --tail %d --timestamps %s", rt, tail, ShellQuote(container))
	res, err := sess.Run(ctx, cmd, ssh.RuntimeCommandOptions{
		MaxBytes:      MaxContainerLogsBytes,
		Timeout:       s.timeout,
		CombineStderr: true,
	})
	if err != nil {
		return ContainerLogsResult{}, err
	}

	outcome := audit.OutcomeSuccess
	if res.ExitStatusMissing || res.ExitCode != 0 {
		outcome = audit.OutcomeFailed
	}
	if err := s.recordAudit(userID, serverID, audit.ActionLogsSnapshotRead, outcome, map[string]any{
		"server_id":   serverID,
		"server_name": serverName,
		"runtime":     rt,
		"container":   container,
		"tail":        tail,
		"exit_code":   res.ExitCode,
		"truncated":   res.Truncated,
	}); err != nil {
		return ContainerLogsResult{}, err
	}

	if res.ExitStatusMissing || res.ExitCode != 0 {
		output := SanitizeOutput(string(res.Stdout))
		return ContainerLogsResult{}, &ActionError{
			Message: actionFailureMessage(output, res.ExitCode, res.ExitStatusMissing),
		}
	}

	return ContainerLogsResult{
		Runtime:   rt,
		Container: container,
		Tail:      tail,
		Lines:     ParseLogLines(res.Stdout),
		Truncated: res.Truncated,
	}, nil
}

func (s *Service) recordAudit(userID, serverID int64, action, outcome string, metadata map[string]any) error {
	return s.recordAuditWithCorr(userID, serverID, action, outcome, newCorrelationID(), metadata)
}

func (s *Service) recordAuditWithCorr(userID, serverID int64, action, outcome, correlationID string, metadata map[string]any) error {
	if s.audit == nil {
		return ErrAuditFailed
	}
	auditCtx, cancel := context.WithTimeout(context.Background(), auditWriteTimeout)
	defer cancel()
	if err := s.audit.Insert(auditCtx, audit.Event{
		UserID:        &userID,
		Action:        action,
		ResourceType:  audit.ResourceTypeServer,
		ResourceID:    &serverID,
		Outcome:       outcome,
		CorrelationID: correlationID,
		Metadata:      metadata,
		CreatedAt:     s.now().UTC(),
	}); err != nil {
		return fmt.Errorf("%w: %v", ErrAuditFailed, err)
	}
	return nil
}

func actionFailureMessage(output string, exitCode int, missing bool) string {
	trimmed := strings.TrimSpace(output)
	if trimmed != "" {
		if len(trimmed) > 512 {
			trimmed = trimmed[:512]
		}
		return trimmed
	}
	if missing {
		return "command terminated without an exit status"
	}
	return fmt.Sprintf("command exited with status %d", exitCode)
}

func newCorrelationID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("runtime: correlation id entropy: " + err.Error())
	}
	return hex.EncodeToString(b[:])
}
