package main

import (
	"context"

	"suar/internal/server"
)

type runbookServerResolver struct {
	servers *server.Service
}

func (r runbookServerResolver) ResolveDialRequest(ctx context.Context, serverID int64) (server.TestRequest, error) {
	dialReq, _, err := r.servers.TerminalDialRequest(ctx, serverID)
	return dialReq, err
}
