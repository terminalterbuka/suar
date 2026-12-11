package main

import (
	"context"

	"suar/internal/runtime"
	"suar/internal/server"
	"suar/internal/ssh"
)

type runtimeServerResolver struct {
	servers *server.Service
}

func (r runtimeServerResolver) ResolveServer(ctx context.Context, serverID int64) (server.TestRequest, string, error) {
	dialReq, _, err := r.servers.TerminalDialRequest(ctx, serverID)
	if err != nil {
		return server.TestRequest{}, "", err
	}
	srv, err := r.servers.Get(ctx, serverID)
	if err != nil {
		return server.TestRequest{}, "", err
	}
	return dialReq, srv.Name, nil
}

type runtimeSessionOpener struct {
	mgr *ssh.Manager
}

func (o runtimeSessionOpener) OpenRuntimeSession(ctx context.Context, req server.TestRequest) (runtime.CommandRunner, error) {
	return o.mgr.OpenRuntimeSession(ctx, req)
}
