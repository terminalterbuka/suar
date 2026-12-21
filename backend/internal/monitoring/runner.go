package monitoring

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"time"

	"suar/internal/server"
)

// RequestBuilder is satisfied by *server.Service and provides pre-Dial
// prerequisite validation without exposing credentials to this package.
type RequestBuilder interface {
	MonitorRequest(ctx context.Context, id int64) (server.TestRequest, error)
}

// Runner orchestrates one bounded collection. It never imports the SSH
// implementation and never writes to the database.
type Runner struct {
	dialer  server.MonitorDialer
	builder RequestBuilder
	limits  Limits
	now     func() time.Time
}

func NewRunner(dialer server.MonitorDialer, builder RequestBuilder, limits Limits, now func() time.Time) *Runner {
	if now == nil {
		now = time.Now
	}
	return &Runner{dialer: dialer, builder: builder, limits: limits, now: now}
}

// Collect runs the selected collectors on one SSH connection under a single
// 20-second parent deadline.
func (r *Runner) Collect(ctx context.Context, id int64, selected []CollectorName) (EvaluationResult, error) {
	ordered, err := validateSelection(selected)
	if err != nil {
		return EvaluationResult{}, err
	}
	root, cancel := context.WithTimeout(ctx, r.limits.TotalPoll)
	defer cancel()

	started := r.now()
	res := newResult(id, started.UTC(), "offline")
	if root.Err() != nil {
		applySSHFailure(&res, server.ReasonConnectionTimeout)
		r.finish(&res, started)
		return res, nil
	}

	req, err := r.builder.MonitorRequest(root, id)
	if err != nil {
		var prereq *server.PrerequisiteFailure
		if errors.As(err, &prereq) {
			applySSHFailure(&res, prereq.Reason)
			r.finish(&res, started)
			return res, nil
		}
		return EvaluationResult{}, err
	}

	session, err := r.dialer.Dial(root, req)
	if err != nil {
		reason := server.ReasonSSHError
		var failure *server.SSHFailure
		if errors.As(err, &failure) && server.IsSSHErrorCode(string(failure.Reason)) {
			reason = failure.Reason
		}
		applySSHFailure(&res, reason)
		r.finish(&res, started)
		return res, nil
	}
	defer func() { _ = session.Close() }()

	for _, name := range ordered {
		if root.Err() != nil {
			break // remaining collectors stay not_run
		}
		collectorCtx, stop := context.WithTimeout(root, r.limits.Collector)
		duration, failure := r.runCollector(root, collectorCtx, name, session, req, &res)
		stop()

		switch failure.kind {
		case failureNone:
			// runCollector records failure states itself; only fill in OK
			// for collectors that have not recorded anything yet.
			if res.CollectorStatus[string(name)].State == StateNotRun {
				setResult(&res, name, StateOK, duration, "")
			}
		case failureInternal:
			return EvaluationResult{}, ErrInternalInvariant
		case failureLifecycle:
			reason := server.ReasonSSHError
			if errors.Is(root.Err(), context.DeadlineExceeded) {
				reason = server.ReasonSSHTimeout
			}
			applySSHFailure(&res, reason)
			r.finish(&res, started)
			return res, nil
		case failureCollectorTimeout:
			setResult(&res, name, StateTimeout, duration, "collector_timeout")
		case failureCollectorFailure:
			setResult(&res, name, StateFailed, duration, failure.code)
		case failureSSH:
			applySSHFailure(&res, failure.reason)
			r.finish(&res, started)
			return res, nil
		}
	}
	r.finish(&res, started)
	return res, nil
}

func (r *Runner) finish(res *EvaluationResult, started time.Time) {
	finished := r.now().UTC()
	latency := r.now().Sub(started).Milliseconds()
	if latency < 0 {
		latency = 0
	}
	res.CheckedAt = finished
	res.LatencyMS = latency
	if res.LogicalCPUCount != nil && res.CapabilityData != nil {
		res.CapabilityData.CPUCount = res.LogicalCPUCount
	}

	if res.ErrorStage == server.ErrorStageSSHFailure {
		return
	}
	if code, ok := summaryCode(res.CollectorStatus); ok {
		res.OperationalStatus = "degraded"
		res.ErrorStage = server.ErrorStageCollectorEvaluation
		res.ErrorCode = &code
		return
	}
	res.OperationalStatus = "online"
	res.ErrorStage = server.ErrorStageFullSuccess
	res.ErrorCode = nil
}

func (r *Runner) exec(ctx context.Context, session server.MonitorSession,
	cmd FixedCommand, budget *server.OutputBudget) (server.CommandResult, error) {
	result, err := session.Exec(ctx, cmd.Executable, cmd.Args, budget)
	if err != nil {
		return result, err
	}
	if budget.Truncated() {
		result.Stdout = nil
		result.Stderr = nil
		return result, ErrOutputLimit
	}
	return result, nil
}

func durationOf(now func() time.Time, start time.Time) int64 {
	d := now().Sub(start).Milliseconds()
	if d < 0 {
		return 0
	}
	return d
}

func (r *Runner) runCollector(root, ctx context.Context, name CollectorName,
	session server.MonitorSession, req server.TestRequest, res *EvaluationResult) (int64, classifiedFailure) {
	start := r.now()
	budget := server.NewOutputBudget(r.limits.Output)

	switch name {
	case CollectorCPU:
		return r.collectCPU(root, ctx, session, res, budget, start)
	case CollectorDisk:
		return r.collectDisk(root, ctx, session, res, budget, start)
	case CollectorCapabilities:
		return r.collectCapabilities(root, ctx, session, res, budget, start)
	case CollectorUpdates:
		return r.collectUpdates(root, ctx, session, res, start)
	case CollectorPower:
		return r.collectPower(root, ctx, session, req, res, start)
	case CollectorNetwork:
		return r.collectNetwork(root, ctx, session, res, start)
	case CollectorTemperature:
		return r.collectTemperature(root, ctx, session, res, start)
	}

	cmd, ok := fixedCommands[name]
	if !ok {
		return durationOf(r.now, start), classifiedFailure{kind: failureInternal}
	}
	result, err := r.exec(ctx, session, cmd, budget)
	if err != nil {
		return durationOf(r.now, start), classifyExecutionError(root, ctx, err)
	}
	if code, failed := commandExitFailure(result); failed {
		setResult(res, name, StateFailed, durationOf(r.now, start), code)
		return durationOf(r.now, start), classifiedFailure{kind: failureNone}
	}
	if err := r.applyParsed(name, result.Stdout, res); err != nil {
		setResult(res, name, StateFailed, durationOf(r.now, start), failureCode(err))
		return durationOf(r.now, start), classifiedFailure{kind: failureNone}
	}
	return durationOf(r.now, start), classifiedFailure{kind: failureNone}
}

func commandExitFailure(res server.CommandResult) (string, bool) {
	if res.ExitStatusMissing {
		return "exit_status_missing", true
	}
	if res.ExitCode != 0 {
		return "command_failed", true
	}
	return "", false
}

func (r *Runner) collectDisk(root, ctx context.Context, session server.MonitorSession,
	res *EvaluationResult, budget *server.OutputBudget, start time.Time) (int64, classifiedFailure) {
	result, err := r.exec(ctx, session, fixedCommands[CollectorDisk], budget)
	if err != nil {
		return durationOf(r.now, start), classifyExecutionError(root, ctx, err)
	}

	primaryCode, failed := commandExitFailure(result)
	if len(bytes.TrimSpace(result.Stdout)) > 0 {
		if disk, perr := parseDisk(result.Stdout); perr == nil {
			// Accept partial df warnings (exit 1 on inaccessible pseudo/FUSE mount)
			// as long as we parsed at least one usable filesystem (or root).
			if !failed || disk.Root != nil {
				r.collectDiskInodes(root, ctx, session, disk)
				res.DiskData = disk
				return durationOf(r.now, start), classifiedFailure{kind: failureNone}
			}
		} else if !failed {
			primaryCode = failureCode(perr)
			failed = true
		}
	} else if !failed {
		primaryCode = "parse_failed"
	}

	if ctx.Err() == nil {
		fbResult, fbErr := r.exec(ctx, session, FixedCommand{
			Executable: "df", Args: []string{"-Pk", "/"},
		}, server.NewOutputBudget(r.limits.Output))
		if fbErr != nil {
			if root.Err() != nil || errors.Is(fbErr, server.ErrExecConcurrent) || errors.Is(fbErr, context.DeadlineExceeded) {
				return durationOf(r.now, start), classifyExecutionError(root, ctx, fbErr)
			}
		} else if !fbResult.ExitStatusMissing && fbResult.ExitCode == 0 {
			if disk, perr := parseDisk(fbResult.Stdout); perr == nil {
				r.collectDiskInodes(root, ctx, session, disk)
				res.DiskData = disk
				return durationOf(r.now, start), classifiedFailure{kind: failureNone}
			}
		}
	}

	setResult(res, CollectorDisk, StateFailed, durationOf(r.now, start), primaryCode)
	return durationOf(r.now, start), classifiedFailure{kind: failureNone}
}

func (r *Runner) collectCPU(root, ctx context.Context, session server.MonitorSession,
	res *EvaluationResult, budget *server.OutputBudget, start time.Time) (int64, classifiedFailure) {
	cmd := fixedCommands[CollectorCPU]
	first, err := r.exec(ctx, session, cmd, budget)
	if err != nil {
		return durationOf(r.now, start), classifyExecutionError(root, ctx, err)
	}
	if code, failed := commandExitFailure(first); failed {
		setResult(res, CollectorCPU, StateFailed, durationOf(r.now, start), code)
		return durationOf(r.now, start), classifiedFailure{kind: failureNone}
	}
	a, err := parseStat(first.Stdout)
	if err != nil {
		setResult(res, CollectorCPU, StateFailed, durationOf(r.now, start), failureCode(err))
		return durationOf(r.now, start), classifiedFailure{kind: failureNone}
	}
	if a.cpus > 0 {
		res.LogicalCPUCount = &a.cpus
	}

	timer := time.NewTimer(r.limits.CPUSampleGap)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return durationOf(r.now, start), classifyExecutionError(root, ctx, ctx.Err())
	case <-timer.C:
	}

	second, err := r.exec(ctx, session, cmd, budget)
	if err != nil {
		return durationOf(r.now, start), classifyExecutionError(root, ctx, err)
	}
	if code, failed := commandExitFailure(second); failed {
		setResult(res, CollectorCPU, StateFailed, durationOf(r.now, start), code)
		return durationOf(r.now, start), classifiedFailure{kind: failureNone}
	}
	b, err := parseStat(second.Stdout)
	if err != nil {
		setResult(res, CollectorCPU, StateFailed, durationOf(r.now, start), failureCode(err))
		return durationOf(r.now, start), classifiedFailure{kind: failureNone}
	}
	if b.cpus > 0 && res.LogicalCPUCount == nil {
		res.LogicalCPUCount = &b.cpus
	}
	if b.procsBlocked != nil {
		res.ProcsBlocked = b.procsBlocked
	} else if a.procsBlocked != nil {
		res.ProcsBlocked = a.procsBlocked
	}
	percent, err := cpuPercent(a, b)
	if err != nil {
		setResult(res, CollectorCPU, StateFailed, durationOf(r.now, start), failureCode(err))
		return durationOf(r.now, start), classifiedFailure{kind: failureNone}
	}
	bd, err := cpuBreakdown(a, b)
	if err != nil {
		setResult(res, CollectorCPU, StateFailed, durationOf(r.now, start), failureCode(err))
		return durationOf(r.now, start), classifiedFailure{kind: failureNone}
	}
	res.CPUPercent = &percent
	res.CPUUserPct = &bd.UserPct
	res.CPUSystemPct = &bd.SystemPct
	res.CPUIowaitPct = &bd.IowaitPct
	res.CPUIRQPct = &bd.IRQPct
	res.CPUOtherPct = &bd.OtherPct
	res.CPUIdlePct = &bd.IdlePct
	return durationOf(r.now, start), classifiedFailure{kind: failureNone}
}

func (r *Runner) collectNetwork(root, ctx context.Context, session server.MonitorSession,
	res *EvaluationResult, start time.Time) (int64, classifiedFailure) {
	var routeOut []byte
	routeRes, err := r.exec(ctx, session, networkRouteCommand, server.NewOutputBudget(r.limits.Output))
	if err != nil {
		if !errors.Is(err, ErrOutputLimit) {
			return durationOf(r.now, start), classifyExecutionError(root, ctx, err)
		}
	} else if !routeRes.ExitStatusMissing && routeRes.ExitCode == 0 {
		routeOut = routeRes.Stdout
	}

	devRes, err := r.exec(ctx, session, networkDevCommand, server.NewOutputBudget(r.limits.Output))
	if err != nil {
		return durationOf(r.now, start), classifyExecutionError(root, ctx, err)
	}
	if devRes.ExitStatusMissing || devRes.ExitCode != 0 {
		setResult(res, CollectorNetwork, StateUnsupported, durationOf(r.now, start), "network_unavailable")
		return durationOf(r.now, start), classifiedFailure{kind: failureNone}
	}
	stats, ok := selectPrimaryNetStats(routeOut, devRes.Stdout)
	if !ok {
		setResult(res, CollectorNetwork, StateUnsupported, durationOf(r.now, start), "network_unavailable")
		return durationOf(r.now, start), classifiedFailure{kind: failureNone}
	}

	iface := stats.Interface
	rxBytes := stats.RXBytes
	txBytes := stats.TXBytes
	rxErrs := stats.RXErrors
	txErrs := stats.TXErrors
	sampledAt := r.now().UTC()
	res.NetInterface = &iface
	res.NetRXBytesRaw = &rxBytes
	res.NetTXBytesRaw = &txBytes
	res.NetRXErrorsRaw = &rxErrs
	res.NetTXErrorsRaw = &txErrs
	res.NetSampledAt = &sampledAt
	return durationOf(r.now, start), classifiedFailure{kind: failureNone}
}

func (r *Runner) collectCapabilities(root, ctx context.Context, session server.MonitorSession,
	res *EvaluationResult, budget *server.OutputBudget, start time.Time) (int64, classifiedFailure) {
	data := &server.CapabilityData{
		CollectedAt:  r.now().UTC().Format(time.RFC3339),
		Capabilities: []server.CapabilityEntry{},
		Errors:       []server.CapabilityError{},
	}
	for _, name := range capabilityNames {
		if err := ctx.Err(); err != nil {
			return durationOf(r.now, start), classifyExecutionError(root, ctx, err)
		}
		result, err := r.exec(ctx, session, FixedCommand{
			Executable: "command", Args: []string{"-v", name},
		}, budget)
		if err != nil {
			return durationOf(r.now, start), classifyExecutionError(root, ctx, err)
		}
		entry := server.CapabilityEntry{Capability: name, Available: false}
		switch {
		case result.ExitStatusMissing:
			data.Errors = append(data.Errors, capabilityError(name, "exit_status_missing"))
		case result.ExitCode == 0 && len(bytes.TrimSpace(result.Stdout)) > 0:
			entry.Available = true
			if name == "docker" || name == "podman" {
				version, ok, failure := r.collectVersion(root, ctx, session, budget, name)
				if failure.kind != failureNone {
					return durationOf(r.now, start), failure
				}
				entry.Version = version
				if !ok {
					data.Errors = append(data.Errors, capabilityError(name, "version_unavailable"))
				}
			}
		case (result.ExitCode == 1 || result.ExitCode == 127) && len(bytes.TrimSpace(result.Stdout)) == 0:
			// Expected "not installed" answer from command -v (1 on POSIX/bash, 127 on BusyBox ash).
		default:
			data.Errors = append(data.Errors, capabilityError(name, "capability_check_failed"))
		}
		data.Capabilities = append(data.Capabilities, entry)
	}
	res.CapabilityData = data
	return durationOf(r.now, start), classifiedFailure{kind: failureNone}
}

func (r *Runner) collectVersion(root, ctx context.Context, session server.MonitorSession,
	budget *server.OutputBudget, name string) (*string, bool, classifiedFailure) {
	result, err := r.exec(ctx, session, FixedCommand{
		Executable: name, Args: []string{"--version"},
	}, budget)
	if err != nil {
		return nil, false, classifyExecutionError(root, ctx, err)
	}
	version, err := parseVersion(result.Stdout)
	if err != nil {
		return nil, false, classifiedFailure{kind: failureNone}
	}
	return &version, true, classifiedFailure{kind: failureNone}
}

func capabilityError(name, code string) server.CapabilityError {
	return server.CapabilityError{Capability: name, Code: code}
}

func (r *Runner) collectUpdates(root, ctx context.Context, session server.MonitorSession,
	res *EvaluationResult, start time.Time) (int64, classifiedFailure) {
	pkgMgrTool, failure := r.detectPackageManager(root, ctx, session, res.OSID)
	if failure.kind != failureNone {
		return durationOf(r.now, start), failure
	}
	if pkgMgrTool == "" {
		setResult(res, CollectorUpdates, StateUnsupported, durationOf(r.now, start), "unsupported_package_manager")
		return durationOf(r.now, start), classifiedFailure{kind: failureNone}
	}

	switch pkgMgrTool {
	case "apt-get":
		pkgMgr := "apt"
		res.PackageManager = &pkgMgr
		result, err := r.exec(ctx, session, FixedCommand{
			Executable: "apt-get", Args: []string{"-s", "-o", "Debug::NoLocking=true", "upgrade"},
		}, server.NewOutputBudget(r.limits.Output))
		if err != nil {
			if !errors.Is(err, ErrOutputLimit) {
				return durationOf(r.now, start), classifyExecutionError(root, ctx, err)
			}
		} else if !result.ExitStatusMissing && result.ExitCode == 0 {
			if pending, security, ok := parseAptUpdates(result.Stdout); ok {
				res.PendingUpdates = &pending
				res.SecurityUpdates = &security
			}
		}

		rebootRes, err := r.exec(ctx, session, FixedCommand{
			Executable: "test", Args: []string{"-f", "/var/run/reboot-required"},
		}, server.NewOutputBudget(r.limits.Output))
		if err != nil {
			if !errors.Is(err, ErrOutputLimit) {
				return durationOf(r.now, start), classifyExecutionError(root, ctx, err)
			}
		} else if !rebootRes.ExitStatusMissing {
			if rebootRes.ExitCode == 0 {
				v := true
				res.RebootRequired = &v
			} else if rebootRes.ExitCode == 1 {
				v := false
				res.RebootRequired = &v
			}
		}

	case "dnf", "yum":
		pkgMgr := pkgMgrTool
		res.PackageManager = &pkgMgr
		result, err := r.exec(ctx, session, FixedCommand{
			Executable: pkgMgrTool, Args: []string{"-q", "check-update", "--cacheonly"},
		}, server.NewOutputBudget(r.limits.Output))
		if err != nil {
			if !errors.Is(err, ErrOutputLimit) {
				return durationOf(r.now, start), classifyExecutionError(root, ctx, err)
			}
		} else if !result.ExitStatusMissing {
			if pending, ok := parseDnfUpdates(result.Stdout, result.ExitCode); ok {
				res.PendingUpdates = &pending
			}
		}

		hasNeedsRestarting, err := r.hasRemoteCommand(root, ctx, session, "needs-restarting")
		if err != nil {
			return durationOf(r.now, start), classifyExecutionError(root, ctx, err)
		}
		if hasNeedsRestarting {
			nrRes, err := r.exec(ctx, session, FixedCommand{
				Executable: "needs-restarting", Args: []string{"-r"},
			}, server.NewOutputBudget(r.limits.Output))
			if err != nil {
				if !errors.Is(err, ErrOutputLimit) {
					return durationOf(r.now, start), classifyExecutionError(root, ctx, err)
				}
			} else if !nrRes.ExitStatusMissing {
				if nrRes.ExitCode == 0 {
					v := false
					res.RebootRequired = &v
				} else if nrRes.ExitCode == 1 {
					v := true
					res.RebootRequired = &v
				}
			}
		}

	case "apk":
		pkgMgr := "apk"
		res.PackageManager = &pkgMgr
		result, err := r.exec(ctx, session, FixedCommand{
			Executable: "apk", Args: []string{"version", "-l", "'<'"},
		}, server.NewOutputBudget(r.limits.Output))
		if err != nil {
			if !errors.Is(err, ErrOutputLimit) {
				return durationOf(r.now, start), classifyExecutionError(root, ctx, err)
			}
		} else if !result.ExitStatusMissing {
			if pending, ok := parseApkUpdates(result.Stdout, result.ExitCode); ok {
				res.PendingUpdates = &pending
			}
		}
	}

	if res.PendingUpdates == nil && res.RebootRequired == nil {
		setResult(res, CollectorUpdates, StateUnavailable, durationOf(r.now, start), "updates_unavailable")
	}
	return durationOf(r.now, start), classifiedFailure{kind: failureNone}
}

func (r *Runner) hasRemoteCommand(root, ctx context.Context, session server.MonitorSession, name string) (bool, error) {
	res, err := r.exec(ctx, session, FixedCommand{
		Executable: "command", Args: []string{"-v", name},
	}, server.NewOutputBudget(r.limits.Output))
	if err != nil {
		return false, err
	}
	return !res.ExitStatusMissing && res.ExitCode == 0 && len(bytes.TrimSpace(res.Stdout)) > 0, nil
}

func (r *Runner) detectPackageManager(root, ctx context.Context, session server.MonitorSession, osID *string) (string, classifiedFailure) {
	for _, tool := range probeOrderForOS(osID) {
		if err := ctx.Err(); err != nil {
			return "", classifyExecutionError(root, ctx, err)
		}
		found, err := r.hasRemoteCommand(root, ctx, session, tool)
		if err != nil {
			return "", classifyExecutionError(root, ctx, err)
		}
		if found {
			return tool, classifiedFailure{kind: failureNone}
		}
	}
	return "", classifiedFailure{kind: failureNone}
}

func probeOrderForOS(osID *string) []string {
	if osID != nil {
		switch strings.ToLower(strings.TrimSpace(*osID)) {
		case "debian", "ubuntu", "raspbian", "linuxmint", "pop":
			return []string{"apt-get", "dnf", "yum", "apk"}
		case "rhel", "centos", "rocky", "almalinux", "fedora", "ol", "amzn":
			return []string{"dnf", "yum", "apt-get", "apk"}
		case "alpine":
			return []string{"apk", "apt-get", "dnf", "yum"}
		}
	}
	return []string{"apt-get", "dnf", "yum", "apk"}
}

func (r *Runner) applyParsed(name CollectorName, out []byte, res *EvaluationResult) error {
	switch name {
	case CollectorUptime:
		v, err := parseUptime(out)
		if err != nil {
			return err
		}
		res.UptimeSeconds = &v
	case CollectorLoad:
		l1, l5, l15, runq, procs, err := parseLoadDetail(out)
		if err != nil {
			return err
		}
		res.Load1, res.Load5, res.Load15 = &l1, &l5, &l15
		res.RunqSize, res.ProcsTotal = runq, procs
	case CollectorMemory:
		total, available, used, err := parseMeminfo(out)
		if err != nil {
			return err
		}
		res.MemoryTotalBytes, res.MemoryAvailableBytes, res.MemoryUsedPercent = &total, &available, &used
	case CollectorDisk:
		disk, err := parseDisk(out)
		if err != nil {
			return err
		}
		res.DiskData = disk
	case CollectorOSRelease:
		res.OSID = nullable(osReleaseValue(out, "ID"))
		res.OSName = nullable(osReleaseValue(out, "PRETTY_NAME"))
		res.OSVersion = nullable(osReleaseValue(out, "VERSION_ID"))
	case CollectorUname:
		kernel, arch, err := parseUname(out)
		if err != nil {
			return err
		}
		res.Kernel = nullable(kernel)
		res.Architecture = nullable(arch)
	case CollectorHostname:
		h, err := parseHostname(out)
		if err != nil {
			return err
		}
		res.Hostname = nullable(h)
	}
	return nil
}

func nullable(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}
