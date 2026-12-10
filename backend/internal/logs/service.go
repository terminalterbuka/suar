package logs

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"time"

	"suar/internal/audit"
)

const auditWriteTimeout = 5 * time.Second

// Service implements agentless log target discovery and bounded snapshot reads.
type Service struct {
	resolver DialRequestResolver
	runner   CommandRunner
	audit    AuditStore
	limits   Limits
	now      func() time.Time
}

// ServiceOptions configures a Service.
type ServiceOptions struct {
	Resolver DialRequestResolver
	Runner   CommandRunner
	Audit    AuditStore
	Limits   Limits
	Now      func() time.Time
}

// NewService builds a Service with defaults applied to zero limit fields.
func NewService(opts ServiceOptions) *Service {
	limits := applyDefaultLimits(opts.Limits)
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	return &Service{
		resolver: opts.Resolver,
		runner:   opts.Runner,
		audit:    opts.Audit,
		limits:   limits,
		now:      now,
	}
}

func applyDefaultLimits(l Limits) Limits {
	d := DefaultLimits()
	if l.MaxStreamsPerUser <= 0 {
		l.MaxStreamsPerUser = d.MaxStreamsPerUser
	}
	if l.MaxStreamsPerServer <= 0 {
		l.MaxStreamsPerServer = d.MaxStreamsPerServer
	}
	if l.MaxStreamsTotal <= 0 {
		l.MaxStreamsTotal = d.MaxStreamsTotal
	}
	if l.SnapshotTimeout <= 0 {
		l.SnapshotTimeout = d.SnapshotTimeout
	}
	if l.IdleTimeout <= 0 {
		l.IdleTimeout = d.IdleTimeout
	}
	if l.MaxDuration <= 0 {
		l.MaxDuration = d.MaxDuration
	}
	if l.RevalidationInterval <= 0 {
		l.RevalidationInterval = d.RevalidationInterval
	}
	if l.WriteTimeout <= 0 {
		l.WriteTimeout = d.WriteTimeout
	}
	if l.WSPingInterval <= 0 {
		l.WSPingInterval = d.WSPingInterval
	}
	if l.PingMaxMisses <= 0 {
		l.PingMaxMisses = d.PingMaxMisses
	}
	if l.ReadLimit <= 0 {
		l.ReadLimit = d.ReadLimit
	}
	if l.MaxLineBytes <= 0 {
		l.MaxLineBytes = d.MaxLineBytes
	}
	if l.MaxSnapshotBytes <= 0 {
		l.MaxSnapshotBytes = d.MaxSnapshotBytes
	}
	if l.MaxStderrTailBytes <= 0 {
		l.MaxStderrTailBytes = d.MaxStderrTailBytes
	}
	if l.MaxTargets <= 0 {
		l.MaxTargets = d.MaxTargets
	}
	if l.BatchMaxLines <= 0 {
		l.BatchMaxLines = d.BatchMaxLines
	}
	if l.BatchFlushInterval <= 0 {
		l.BatchFlushInterval = d.BatchFlushInterval
	}
	if l.QueueLimit <= 0 {
		l.QueueLimit = d.QueueLimit
	}
	return l
}

// ListTargets discovers systemd units or containers on serverID within the
// snapshot timeout. Host tool unavailability is returned as data (Available=false).
func (s *Service) ListTargets(ctx context.Context, serverID int64, req TargetsRequest) (TargetsResult, error) {
	source, err := ValidateSource(string(req.Source))
	if err != nil {
		return TargetsResult{}, err
	}
	cmd, err := BuildTargetsCommand(source)
	if err != nil {
		return TargetsResult{}, err
	}
	dialReq, _, err := s.resolver.ResolveDialRequest(ctx, serverID)
	if err != nil {
		return TargetsResult{}, err
	}

	opCtx, cancel := context.WithTimeout(ctx, s.limits.SnapshotTimeout)
	defer cancel()

	res, err := s.runner.RunLogCommand(opCtx, dialReq, cmd)
	if err != nil {
		return TargetsResult{}, err
	}

	if res.ExitStatusMissing || res.ExitCode != 0 {
		_, reason, msg := ClassifyCommandFailure(source, false, res.ExitCode, res.ExitStatusMissing, res.StderrTail)
		return TargetsResult{
			Source:            source,
			Available:         false,
			UnavailableReason: reason,
			Message:           msg,
			Targets:           []Target{},
			Truncated:         false,
		}, nil
	}

	targets, truncated := ParseTargets(source, res.Stdout, res.Truncated, s.limits.MaxTargets)
	return TargetsResult{
		Source:    source,
		Available: true,
		Targets:   targets,
		Truncated: truncated,
	}, nil
}

// GetSnapshot reads a bounded snapshot of logs from serverID within the
// snapshot timeout and persists a logs.snapshot.read audit record.
func (s *Service) GetSnapshot(ctx context.Context, userID, serverID int64, req SnapshotRequest) (SnapshotResult, error) {
	if req.Lines == 0 {
		req.Lines = DefaultLines
	}
	if err := req.Validate(); err != nil {
		return SnapshotResult{}, err
	}
	cmd, err := BuildLogsCommand(req, false)
	if err != nil {
		return SnapshotResult{}, err
	}
	dialReq, _, err := s.resolver.ResolveDialRequest(ctx, serverID)
	if err != nil {
		return SnapshotResult{}, err
	}

	opCtx, cancel := context.WithTimeout(ctx, s.limits.SnapshotTimeout)
	defer cancel()

	res, err := s.runner.RunLogCommand(opCtx, dialReq, cmd)
	if err != nil {
		return SnapshotResult{}, err
	}

	fetchedAt := s.now().UTC().Format(time.RFC3339)

	var out SnapshotResult
	outcome := audit.OutcomeSuccess
	if res.ExitStatusMissing || res.ExitCode != 0 {
		targetNotFound, reason, msg := ClassifyCommandFailure(req.Source, req.Target != "", res.ExitCode, res.ExitStatusMissing, res.StderrTail)
		if targetNotFound {
			return SnapshotResult{}, ErrTargetNotFound
		}
		outcome = audit.OutcomeFailed
		out = SnapshotResult{
			Source:            req.Source,
			Target:            req.Target,
			Available:         false,
			UnavailableReason: reason,
			Message:           msg,
			Lines:             []LogLine{},
			Truncated:         false,
			FetchedAt:         fetchedAt,
		}
	} else {
		lines := ParseSnapshotLines(res.Stdout, res.Truncated)
		out = SnapshotResult{
			Source:    req.Source,
			Target:    req.Target,
			Available: true,
			Lines:     lines,
			Truncated: res.Truncated,
			FetchedAt: fetchedAt,
		}
	}

	if err := s.writeSnapshotAudit(userID, serverID, req, len(out.Lines), outcome); err != nil {
		return SnapshotResult{}, err
	}
	return out, nil
}

func (s *Service) writeSnapshotAudit(userID, serverID int64, req SnapshotRequest, lineCount int, outcome string) error {
	if s.audit == nil {
		return nil
	}
	meta := map[string]any{
		"source": string(req.Source),
		"lines":  lineCount,
	}
	if req.Target != "" {
		meta["target"] = req.Target
	}
	auditCtx, cancel := context.WithTimeout(context.Background(), auditWriteTimeout)
	defer cancel()
	if err := s.audit.Insert(auditCtx, audit.Event{
		UserID:        &userID,
		Action:        audit.ActionLogsSnapshotRead,
		ResourceType:  audit.ResourceTypeServer,
		ResourceID:    &serverID,
		Outcome:       outcome,
		CorrelationID: newCorrelationID(),
		Metadata:      meta,
		CreatedAt:     s.now().UTC(),
	}); err != nil {
		return fmt.Errorf("logs snapshot audit: %w", err)
	}
	return nil
}

func newCorrelationID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("logs: correlation id entropy: " + err.Error())
	}
	return hex.EncodeToString(b[:])
}
