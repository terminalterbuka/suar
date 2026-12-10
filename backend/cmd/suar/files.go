package main

import (
	"context"

	"github.com/pkg/sftp"

	"suar/internal/server"
	"suar/internal/ssh"
)

type filesDialResolver struct {
	servers *server.Service
}

func (r filesDialResolver) ResolveDialRequest(ctx context.Context, serverID int64) (server.TestRequest, string, error) {
	return r.servers.TerminalDialRequest(ctx, serverID)
}

type filesSFTPOpener struct {
	mgr *ssh.Manager
}

func (o filesSFTPOpener) OpenSFTP(ctx context.Context, req server.TestRequest) (*sftp.Client, func() error, error) {
	c, err := o.mgr.OpenSFTP(ctx, req)
	if err != nil {
		return nil, nil, err
	}
	return c.Client, c.Close, nil
}
