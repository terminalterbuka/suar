package main

import (
	"context"
	"errors"
	"fmt"

	"suar/internal/approvals"
	"suar/internal/auth"
	"suar/internal/authz"
	"suar/internal/server"
	"suar/internal/ssh"
	"suar/internal/terminal"
)

// authIdentityResolver adapts the auth service to the terminal
// IdentityResolver contract. Only the token hash travels here — the
// raw session token never reaches the terminal package.
type authIdentityResolver struct {
	svc *auth.Service
}

func (r authIdentityResolver) BySessionHash(ctx context.Context, tokenHash string) (terminal.Identity, error) {
	id, err := r.svc.IdentityBySessionHash(ctx, tokenHash)
	if err != nil {
		return terminal.Identity{}, err
	}
	return terminal.Identity{UserID: id.ID, Role: string(id.Role)}, nil
}

// terminalRevalidator implements terminal.Revalidator: it re-checks,
// on every cycle, that a live session is still authorized — the auth
// session is valid, the role still holds servers.connect, the server
// still exists and its trusted host key is still the one the session
// dialed with. Transient failures return an error, which the session
// treats as a denial (fail-closed).
type jitGrantChecker interface {
	HasActiveJITGrant(ctx context.Context, userID, serverID int64, capability string) (bool, *approvals.ApprovalRequest, error)
}

type terminalRevalidator struct {
	auth      *auth.Service
	servers   *server.Service
	approvals jitGrantChecker
}

func (r *terminalRevalidator) Revalidate(ctx context.Context, tokenHash string, serverID int64, dialFingerprint string) (terminal.RevocationReason, error) {
	id, err := r.auth.IdentityBySessionHash(ctx, tokenHash)
	switch {
	case errors.Is(err, auth.ErrUnauthenticated):
		return terminal.RevocationSession, nil
	case err != nil:
		return terminal.RevocationNone, err
	}
	if !authz.HasPermission(id.Role, authz.ServersConnect) {
		return terminal.RevocationPermission, nil
	}
	scopedCtx := auth.WithScopeFilter(ctx, id.ScopeFilter())
	s, err := r.servers.Get(scopedCtx, serverID)
	switch {
	case errors.Is(err, server.ErrNoServer):
		return terminal.RevocationServerGone, nil
	case err != nil:
		return terminal.RevocationNone, err
	}
	jitPol := approvals.ServerJITPolicy{
		JITApprovalRequired:   s.JITApprovalRequired,
		JITMaxDurationMinutes: s.JITMaxDurationMinutes,
		JITEnforceForAdmins:   s.JITEnforceForAdmins,
	}
	if approvals.RequiresJITForActor(jitPol, string(id.Role)) {
		if r.approvals == nil {
			return terminal.RevocationPermission, nil
		}
		hasGrant, _, gErr := r.approvals.HasActiveJITGrant(ctx, id.ID, serverID, approvals.CapabilityWebSSH)
		if gErr != nil {
			return terminal.RevocationNone, gErr
		}
		if !hasGrant {
			return terminal.RevocationPermission, nil
		}
	}
	if !s.IsTrusted() {
		return terminal.RevocationKeyChanged, nil
	}
	fingerprint, err := r.servers.TerminalPrereqs(scopedCtx, serverID)
	if errors.Is(err, server.ErrHostKeyUntrusted) {
		return terminal.RevocationKeyChanged, nil
	}
	if err != nil {
		// Credential or vault trouble: fail closed, the session cannot
		// be re-verified.
		return terminal.RevocationNone, err
	}
	if fingerprint != dialFingerprint {
		return terminal.RevocationKeyChanged, nil
	}
	return terminal.RevocationNone, nil
}

// terminalSSHClient adapts the concrete ssh.TerminalClient to the
// terminal.SSHClient contract (the PTY interfaces are structurally
// identical but distinct named types).
type terminalSSHClient struct {
	tc *ssh.TerminalClient
}

func (c *terminalSSHClient) OpenPTY(ctx context.Context, cols, rows int) (terminal.PTY, error) {
	p, err := c.tc.OpenPTY(ctx, cols, rows)
	if err != nil {
		return nil, err
	}
	return struct {
		terminal.PTY
	}{p}, nil
}

func (c *terminalSSHClient) Keepalive(ctx context.Context) error {
	return c.tc.Keepalive(ctx)
}

func (c *terminalSSHClient) Close() error { return c.tc.Close() }

// sshTerminalDialer connects a terminal session: it builds the dial
// request (inventory, trust, credential decryption) and opens the SSH
// connection under the single connect budget. The returned client
// carries the PTY allocation.
type sshTerminalDialer struct {
	servers *server.Service
	mgr     *ssh.Manager
}

func (d *sshTerminalDialer) DialSession(ctx context.Context, serverID int64) (terminal.SSHClient, error) {
	req, _, err := d.servers.TerminalDialRequest(ctx, serverID)
	if err != nil {
		return nil, err
	}
	client, err := d.mgr.DialSession(ctx, req)
	if err != nil {
		return nil, err
	}
	tc, ok := client.(*ssh.TerminalClient)
	if !ok {
		_ = client.Close()
		return nil, fmt.Errorf("terminal: unexpected ssh client type %T", client)
	}
	return &terminalSSHClient{tc: tc}, nil
}
