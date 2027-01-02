package main

import (
	"context"
	"errors"

	"suar/internal/auth"
	"suar/internal/authz"
	"suar/internal/logs"
	"suar/internal/server"
	"suar/internal/ssh"
)

type logsIdentityResolver struct {
	svc *auth.Service
}

func (r logsIdentityResolver) BySessionHash(ctx context.Context, tokenHash string) (logs.Identity, error) {
	id, err := r.svc.IdentityBySessionHash(ctx, tokenHash)
	if err != nil {
		return logs.Identity{}, err
	}
	return logs.Identity{UserID: id.ID, Role: string(id.Role)}, nil
}

type logsRevalidator struct {
	auth    *auth.Service
	servers *server.Service
}

func (r *logsRevalidator) Revalidate(ctx context.Context, tokenHash string, serverID int64, dialFingerprint string) (logs.RevocationReason, error) {
	id, err := r.auth.IdentityBySessionHash(ctx, tokenHash)
	switch {
	case errors.Is(err, auth.ErrUnauthenticated):
		return logs.RevocationSession, nil
	case err != nil:
		return logs.RevocationNone, err
	}
	if !authz.HasPermission(id.Role, authz.LogsRead) {
		return logs.RevocationPermission, nil
	}
	scopedCtx := auth.WithScopeFilter(ctx, id.ScopeFilter())
	s, err := r.servers.Get(scopedCtx, serverID)
	switch {
	case errors.Is(err, server.ErrNoServer):
		return logs.RevocationServerGone, nil
	case err != nil:
		return logs.RevocationNone, err
	}
	if !s.IsTrusted() {
		return logs.RevocationKeyChanged, nil
	}
	fingerprint, err := r.servers.TerminalPrereqs(scopedCtx, serverID)
	if errors.Is(err, server.ErrHostKeyUntrusted) {
		return logs.RevocationKeyChanged, nil
	}
	if err != nil {
		return logs.RevocationNone, err
	}
	if fingerprint != dialFingerprint {
		return logs.RevocationKeyChanged, nil
	}
	return logs.RevocationNone, nil
}

type logsDialResolver struct {
	servers *server.Service
}

func (r logsDialResolver) ResolveDialRequest(ctx context.Context, serverID int64) (server.TestRequest, string, error) {
	return r.servers.TerminalDialRequest(ctx, serverID)
}

type logsSSHRunner struct {
	mgr *ssh.Manager
}

func (r logsSSHRunner) RunLogCommand(ctx context.Context, req server.TestRequest, cmd string) (logs.CommandResult, error) {
	res, err := r.mgr.RunLogCommand(ctx, req, cmd)
	if err != nil {
		return logs.CommandResult{}, err
	}
	return logs.CommandResult{
		Stdout:            res.Stdout,
		StderrTail:        res.StderrTail,
		ExitCode:          res.ExitCode,
		ExitStatusMissing: res.ExitStatusMissing,
		Truncated:         res.Truncated,
	}, nil
}

type sshLogsDialer struct {
	servers *server.Service
	mgr     *ssh.Manager
}

func (d *sshLogsDialer) OpenLogStream(ctx context.Context, serverID int64, req logs.SnapshotRequest) (logs.Stream, error) {
	cmd, err := logs.BuildLogsCommand(req, true)
	if err != nil {
		return nil, err
	}
	dialReq, _, err := d.servers.TerminalDialRequest(ctx, serverID)
	if err != nil {
		return nil, err
	}
	return d.mgr.OpenLogStream(ctx, dialReq, cmd)
}
