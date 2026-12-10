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
// Callers must always call Close to release both resources and stop the context
// cancellation watcher.
type SFTPClient struct {
	*sftp.Client
	sshClient *cryptossh.Client

	stop     chan struct{}
	done     chan struct{}
	once     sync.Once
	closeErr error
}

// Close stops the context watcher and closes both the SFTP client and the
// underlying SSH connection idempotently.
func (c *SFTPClient) Close() error {
	if c == nil {
		return nil
	}
	c.once.Do(func() {
		close(c.stop)
		<-c.done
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

// OpenSFTP opens an authenticated SFTP subsystem session bound to ctx using
// strict host-key verification and in-memory decrypted credentials. Context
// cancellation closes both SFTP and SSH resources cleanly.
func (m *Manager) OpenSFTP(ctx context.Context, req server.TestRequest) (*SFTPClient, error) {
	sshClient, err := m.connectLogClient(ctx, req)
	if err != nil {
		return nil, err
	}

	stop := make(chan struct{})
	done := make(chan struct{})
	var mu sync.Mutex
	var sftpCli *sftp.Client

	go func() {
		defer close(done)
		select {
		case <-ctx.Done():
			mu.Lock()
			sc := sftpCli
			mu.Unlock()
			if sc != nil {
				_ = sc.Close()
			}
			_ = sshClient.Close()
		case <-stop:
		}
	}()

	cli, err := sftp.NewClient(sshClient)
	if err != nil {
		close(stop)
		<-done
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

	mu.Lock()
	sftpCli = cli
	mu.Unlock()

	out := &SFTPClient{
		Client:    cli,
		sshClient: sshClient,
		stop:      stop,
		done:      done,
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
