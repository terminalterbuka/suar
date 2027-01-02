package ssh

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"

	"github.com/pkg/sftp"
	cryptossh "golang.org/x/crypto/ssh"

	"suar/internal/server"
)

// ErrSFTPUnavailable indicates the remote SSH server rejected the sftp
// subsystem request (for example when openssh-sftp-server is not installed).
var ErrSFTPUnavailable = server.ErrSFTPUnavailable

// SFTPClient owns an authenticated SFTP session and its underlying SSH client.
// Callers must always call Close to release both resources.
type SFTPClient struct {
	*sftp.Client
	sshClient *cryptossh.Client

	once     sync.Once
	closeErr error
}

// Close closes both the SFTP client and the underlying SSH connection idempotently.
func (c *SFTPClient) Close() error {
	if c == nil {
		return nil
	}
	c.once.Do(func() {
		var sftpErr, sshErr error
		if c.Client != nil {
			sftpErr = c.Client.Close()
		}
		if c.sshClient != nil {
			sshErr = c.sshClient.Close()
		}
		c.closeErr = errors.Join(sftpErr, sshErr)
	})
	return c.closeErr
}

// OpenSFTP opens an authenticated SFTP subsystem session bound to ctx during
// the handshake using strict host-key verification and in-memory decrypted
// credentials. Once sftp.NewClient succeeds, the dial-time context watcher is
// stopped immediately so pooled connections outlive the originating request.
func (m *Manager) OpenSFTP(ctx context.Context, req server.TestRequest) (*SFTPClient, error) {
	sshClient, err := m.connectLogClient(ctx, req)
	if err != nil {
		return nil, err
	}

	dialDone := make(chan struct{})
	watcherDone := make(chan struct{})
	go func() {
		defer close(watcherDone)
		select {
		case <-ctx.Done():
			_ = sshClient.Close()
		case <-dialDone:
		}
	}()

	cli, err := sftp.NewClient(sshClient)
	close(dialDone)
	<-watcherDone

	if err != nil {
		_ = sshClient.Close()
		if ctxErr := ctx.Err(); ctxErr != nil {
			if errors.Is(ctxErr, context.Canceled) {
				return nil, context.Canceled
			}
			if errors.Is(ctxErr, context.DeadlineExceeded) {
				return nil, &server.SSHFailure{Category: server.ErrSSHTransport, Reason: server.ReasonSSHTimeout}
			}
		}
		if isSFTPSubsystemFailure(err) {
			return nil, fmt.Errorf("%w: %v", ErrSFTPUnavailable, err)
		}
		return nil, &server.SSHFailure{Category: server.ErrSSHSession, Reason: server.ReasonSSHError}
	}

	out := &SFTPClient{
		Client:    cli,
		sshClient: sshClient,
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		_ = out.Close()
		if errors.Is(ctxErr, context.Canceled) {
			return nil, context.Canceled
		}
		return nil, &server.SSHFailure{Category: server.ErrSSHTransport, Reason: server.ReasonSSHTimeout}
	}
	return out, nil
}

func isSFTPSubsystemFailure(err error) bool {
	return err != nil && strings.Contains(strings.ToLower(err.Error()), "subsystem request failed")
}
