package main

import (
	"context"
	"time"

	"suar/internal/server"
	"suar/internal/ssh"
	"suar/internal/triage"
)

// DialerAdapter adapts server.Service and ssh.Manager to triage.SessionDialer.
type DialerAdapter struct {
	Servers *server.Service
	SSH     *ssh.Manager
}

// DialTriageSession resolves strict SSH dial parameters and opens one bounded
// runtime SSH session for serverID.
func (a DialerAdapter) DialTriageSession(ctx context.Context, serverID int64) (triage.TriageSession, string, error) {
	dialReq, _, err := a.Servers.TerminalDialRequest(ctx, serverID)
	if err != nil {
		return nil, "", err
	}
	srv, err := a.Servers.Get(ctx, serverID)
	if err != nil {
		return nil, "", err
	}
	sess, err := a.SSH.OpenRuntimeSession(ctx, dialReq)
	if err != nil {
		return nil, "", err
	}
	return triageSessionAdapter{sess: sess}, srv.Name, nil
}

type triageSessionAdapter struct {
	sess *ssh.RuntimeSession
}

func (a triageSessionAdapter) Run(ctx context.Context, cmd string, timeout time.Duration, maxBytes int) (triage.CommandResult, error) {
	res, err := a.sess.Run(ctx, cmd, ssh.RuntimeCommandOptions{
		Timeout:  timeout,
		MaxBytes: maxBytes,
	})
	if err != nil {
		return triage.CommandResult{}, err
	}
	return triage.CommandResult{
		Stdout:    string(res.Stdout),
		Stderr:    res.StderrTail,
		ExitCode:  res.ExitCode,
		Truncated: res.Truncated,
	}, nil
}

func (a triageSessionAdapter) Close() error {
	return a.sess.Close()
}
