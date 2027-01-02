package ssh

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/pkg/sftp"
	cryptossh "golang.org/x/crypto/ssh"

	"suar/internal/server"
)

type fakeSFTPServer struct {
	addr       string
	hostKey    cryptossh.Signer
	passwordOK string
	workDir    string
	rejectSFTP bool
	hangSFTP   bool
}

func startFakeSFTPServer(t *testing.T, cfg func(*fakeSFTPServer)) *fakeSFTPServer {
	t.Helper()
	s := &fakeSFTPServer{
		hostKey:    newHostKey(t),
		passwordOK: "secret",
		workDir:    t.TempDir(),
	}
	if cfg != nil {
		cfg(s)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	s.addr = ln.Addr().String()

	srvCfg := &cryptossh.ServerConfig{
		PasswordCallback: func(_ cryptossh.ConnMetadata, password []byte) (*cryptossh.Permissions, error) {
			if string(password) != s.passwordOK {
				return nil, fmt.Errorf("bad password")
			}
			return &cryptossh.Permissions{}, nil
		},
	}
	srvCfg.AddHostKey(s.hostKey)

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go s.serveConn(conn, srvCfg)
		}
	}()
	return s
}

func (s *fakeSFTPServer) serveConn(conn net.Conn, cfg *cryptossh.ServerConfig) {
	defer conn.Close()
	_, chans, reqs, err := cryptossh.NewServerConn(conn, cfg)
	if err != nil {
		return
	}
	go cryptossh.DiscardRequests(reqs)
	for newChan := range chans {
		if newChan.ChannelType() != "session" {
			_ = newChan.Reject(cryptossh.UnknownChannelType, "unsupported")
			continue
		}
		ch, incoming, err := newChan.Accept()
		if err != nil {
			continue
		}
		go s.serveSession(ch, incoming)
	}
}

func (s *fakeSFTPServer) serveSession(ch cryptossh.Channel, reqs <-chan *cryptossh.Request) {
	for req := range reqs {
		if req.Type != "subsystem" {
			_ = req.Reply(false, nil)
			continue
		}
		if len(req.Payload) < 4 {
			_ = req.Reply(false, nil)
			continue
		}
		n := binary.BigEndian.Uint32(req.Payload[:4])
		if int(n) > len(req.Payload)-4 || string(req.Payload[4:4+n]) != "sftp" {
			_ = req.Reply(false, nil)
			continue
		}
		if s.hangSFTP {
			// Hold request unanswered to test context cancellation/timeout.
			<-make(chan struct{})
		}
		if s.rejectSFTP {
			_ = req.Reply(false, nil)
			_ = ch.Close()
			return
		}
		_ = req.Reply(true, nil)
		srv, err := sftp.NewServer(ch, sftp.WithServerWorkingDirectory(s.workDir))
		if err != nil {
			_ = ch.Close()
			return
		}
		_ = srv.Serve()
		_ = srv.Close()
		return
	}
}

func (s *fakeSFTPServer) authReq(password string) server.TestRequest {
	host, port, _ := net.SplitHostPort(s.addr)
	portNum := 0
	_, _ = fmt.Sscanf(port, "%d", &portNum)
	return server.TestRequest{
		Host:           host,
		Port:           portNum,
		Username:       "root",
		TrustedHostKey: publicKeyText(s.hostKey.PublicKey()),
		Credential: server.CredentialPayload{
			Version:  server.PayloadVersion,
			Type:     server.AuthMethodPassword,
			Password: password,
		},
	}
}

func TestOpenSFTP_SuccessAndClose(t *testing.T) {
	srv := startFakeSFTPServer(t, nil)
	if err := os.WriteFile(filepath.Join(srv.workDir, "hello.txt"), []byte("world"), 0o600); err != nil {
		t.Fatal(err)
	}
	m := newManager(t, 5*time.Second, 2*time.Second)

	cli, err := m.OpenSFTP(context.Background(), srv.authReq("secret"))
	if err != nil {
		t.Fatalf("OpenSFTP: %v", err)
	}
	defer cli.Close()

	wd, err := cli.Getwd()
	if err != nil {
		t.Fatalf("Getwd: %v", err)
	}
	if wd != srv.workDir {
		t.Fatalf("Getwd = %q, want %q", wd, srv.workDir)
	}
	f, err := cli.Open(filepath.Join(wd, "hello.txt"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	data, err := io.ReadAll(f)
	_ = f.Close()
	if err != nil || string(data) != "world" {
		t.Fatalf("read = %q (%v)", data, err)
	}
	if err := cli.Close(); err != nil {
		t.Fatalf("first Close: %v", err)
	}
	// Second Close must be safe / idempotent.
	_ = cli.Close()
}

func TestOpenSFTP_SurvivesOriginContextCancel(t *testing.T) {
	srv := startFakeSFTPServer(t, nil)
	if err := os.WriteFile(filepath.Join(srv.workDir, "pooled.txt"), []byte("still-alive"), 0o600); err != nil {
		t.Fatal(err)
	}
	m := newManager(t, 5*time.Second, 2*time.Second)

	dialCtx, cancel := context.WithCancel(context.Background())
	cli, err := m.OpenSFTP(dialCtx, srv.authReq("secret"))
	if err != nil {
		cancel()
		t.Fatalf("OpenSFTP: %v", err)
	}
	defer cli.Close()

	// Cancel the originating request context; pooled SFTP client MUST remain usable.
	cancel()

	f, err := cli.Open(filepath.Join(srv.workDir, "pooled.txt"))
	if err != nil {
		t.Fatalf("SFTP client closed after origin ctx cancel: %v", err)
	}
	data, err := io.ReadAll(f)
	_ = f.Close()
	if err != nil || string(data) != "still-alive" {
		t.Fatalf("read after cancel = %q (%v)", data, err)
	}
}

func TestOpenSFTP_SubsystemUnavailable(t *testing.T) {
	srv := startFakeSFTPServer(t, func(s *fakeSFTPServer) {
		s.rejectSFTP = true
	})
	m := newManager(t, 5*time.Second, 2*time.Second)

	cli, err := m.OpenSFTP(context.Background(), srv.authReq("secret"))
	if cli != nil {
		_ = cli.Close()
		t.Fatal("expected nil client")
	}
	if !errors.Is(err, ErrSFTPUnavailable) {
		t.Fatalf("err = %v, want ErrSFTPUnavailable", err)
	}
}

func TestOpenSFTP_HostKeyAndAuthFailures(t *testing.T) {
	srv := startFakeSFTPServer(t, nil)
	m := newManager(t, 5*time.Second, 2*time.Second)

	t.Run("untrusted host key", func(t *testing.T) {
		req := srv.authReq("secret")
		req.TrustedHostKey = ""
		_, err := m.OpenSFTP(context.Background(), req)
		var f *server.SSHFailure
		if !errors.As(err, &f) || f.Reason != server.ReasonHostKeyUntrusted {
			t.Fatalf("err = %v", err)
		}
	})

	t.Run("changed host key", func(t *testing.T) {
		req := srv.authReq("secret")
		req.TrustedHostKey = publicKeyText(newHostKey(t).PublicKey())
		_, err := m.OpenSFTP(context.Background(), req)
		var f *server.SSHFailure
		if !errors.As(err, &f) || f.Reason != server.ReasonHostKeyChanged {
			t.Fatalf("err = %v", err)
		}
	})

	t.Run("auth failed", func(t *testing.T) {
		_, err := m.OpenSFTP(context.Background(), srv.authReq("wrong"))
		var f *server.SSHFailure
		if !errors.As(err, &f) || f.Reason != server.ReasonAuthFailed {
			t.Fatalf("err = %v", err)
		}
	})
}

func TestOpenSFTP_ContextCancellationAndTimeout(t *testing.T) {
	srv := startFakeSFTPServer(t, func(s *fakeSFTPServer) {
		s.hangSFTP = true
	})
	m := newManager(t, 5*time.Second, 2*time.Second)

	t.Run("deadline exceeded", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
		defer cancel()
		_, err := m.OpenSFTP(ctx, srv.authReq("secret"))
		var f *server.SSHFailure
		if !errors.As(err, &f) || f.Reason != server.ReasonSSHTimeout {
			t.Fatalf("err = %v, want SSHFailure(ssh_timeout)", err)
		}
	})

	t.Run("canceled", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		go func() {
			time.Sleep(100 * time.Millisecond)
			cancel()
		}()
		_, err := m.OpenSFTP(ctx, srv.authReq("secret"))
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v, want context.Canceled", err)
		}
	})
}
