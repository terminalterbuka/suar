package ssh

import (
	"bytes"
	"context"
	"errors"
	"fmt"

	cryptossh "golang.org/x/crypto/ssh"

	"suar/internal/server"
)

// Output limit per command: stdout and stderr are each capped so a
// runaway remote command cannot grow memory without bound. Excess is
// discarded (and read to completion so the pipe never blocks); a
// truncated result fails the command.
const maxCommandOutput = 64 << 10 // 64 KiB

// authMethods converts a credential payload into SSH auth methods. A
// payload whose material cannot be parsed yields an error (reported
// upstream as a credential_rejected outcome).
func authMethods(cred server.CredentialPayload) ([]cryptossh.AuthMethod, error) {
	switch cred.Type {
	case server.AuthMethodPassword:
		return []cryptossh.AuthMethod{cryptossh.Password(cred.Password)}, nil
	case server.AuthMethodSSHKey:
		key, err := parsePrivateKey(cred.PrivateKeyPEM, cred.Passphrase)
		if err != nil {
			return nil, err
		}
		signer, err := cryptossh.NewSignerFromKey(key)
		if err != nil {
			return nil, fmt.Errorf("build signer: %w", err)
		}
		return []cryptossh.AuthMethod{cryptossh.PublicKeys(signer)}, nil
	default:
		return nil, fmt.Errorf("unknown credential type %q", cred.Type)
	}
}

// parsePrivateKey parses PEM/OpenSSH private keys, with an optional
// passphrase for encrypted keys. The error text stays generic.
func parsePrivateKey(pem, passphrase string) (any, error) {
	if passphrase == "" {
		key, err := cryptossh.ParseRawPrivateKey([]byte(pem))
		if err != nil {
			if isPassphraseError(err) {
				return nil, fmt.Errorf("private key requires a passphrase")
			}
			return nil, fmt.Errorf("parse private key")
		}
		return key, nil
	}
	key, err := cryptossh.ParseRawPrivateKeyWithPassphrase([]byte(pem), []byte(passphrase))
	if err != nil {
		return nil, fmt.Errorf("parse private key with passphrase")
	}
	return key, nil
}

// isPassphraseError reports whether the key parse failed because the key
// is encrypted (its agent keys expose PassphraseMissingError).
func isPassphraseError(err error) bool {
	var pe *cryptossh.PassphraseMissingError
	return errors.As(err, &pe)
}

// limitedBuffer captures at most cap bytes and discards the rest, keeping
// the pipe drained so the remote process never blocks on us.
type limitedBuffer struct {
	buf       bytes.Buffer
	capacity  int
	truncated bool
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	room := b.capacity - b.buf.Len()
	if room <= 0 {
		b.truncated = true
		return len(p), nil
	}
	if len(p) > room {
		b.buf.Write(p[:room])
		b.truncated = true
		return len(p), nil
	}
	b.buf.Write(p)
	return len(p), nil
}

// errOutputCap is returned when a command's output exceeded the buffer
// cap; it fails only that command (detection continues).
var errOutputCap = errors.New("command output exceeded the per-command cap")

// runCommand executes one command on an existing client under its own
// deadline. A context cancellation or deadline closes the session, which
// stops the local wait; remote process termination is best-effort.
func (m *Manager) runCommand(ctx context.Context, client *cryptossh.Client, cmd string) (string, error) {
	session, err := client.NewSession()
	if err != nil {
		return "", fmt.Errorf("open session: %w", err)
	}
	defer session.Close()

	deadline := m.now().Add(m.commandTimeout)
	if parent, ok := ctx.Deadline(); ok && parent.Before(deadline) {
		deadline = parent
	}
	cmdCtx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()

	out := &limitedBuffer{capacity: maxCommandOutput}
	errOut := &limitedBuffer{capacity: maxCommandOutput}
	session.Stdout = out
	session.Stderr = errOut

	// Watcher: cancellation or deadline closes the session so the
	// blocking Run below is freed; the goroutine exits when run returns.
	done := make(chan struct{})
	go func() {
		select {
		case <-cmdCtx.Done():
			_ = session.Close()
		case <-done:
		}
	}()

	runErr := session.Run(cmd)
	close(done)

	if err := cmdCtx.Err(); err != nil {
		return "", fmt.Errorf("command timeout")
	}
	if out.truncated || errOut.truncated {
		return "", errOutputCap
	}
	if runErr != nil {
		// Non-zero exit codes are a normal way for detection commands to
		// answer "not available"; return the stdout for the caller to
		// interpret.
		if _, ok := runErr.(*cryptossh.ExitError); ok {
			return out.buf.String(), nil
		}
		return "", fmt.Errorf("run command: %w", runErr)
	}
	return out.buf.String(), nil
}
