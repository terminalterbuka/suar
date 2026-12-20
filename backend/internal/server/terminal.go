package server

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"

	cryptossh "golang.org/x/crypto/ssh"
)

// Terminal precondition failures map to distinct HTTP statuses and
// WebSocket close codes in the transport layer.
var (
	// ErrHostKeyUntrusted: the server has no operator-approved host key.
	ErrHostKeyUntrusted = errors.New("server host key is not trusted")
	// ErrCredentialMissing: no credential is configured for the server.
	ErrCredentialMissing = errors.New("server credential is not configured")
	// ErrSFTPUnavailable: remote host rejected the sftp subsystem.
	ErrSFTPUnavailable = errors.New("sftp subsystem unavailable")
)

// TerminalPrereqs verifies every precondition of an interactive
// terminal session that does not require the SSH connection itself:
// the server exists, its host key is operator-approved and a credential
// is configured and decryptable. It returns the SHA256 fingerprint of
// the trusted host key so a session can later verify the key is still
// byte-identical (revalidation).
func (svc *Service) TerminalPrereqs(ctx context.Context, id int64) (fingerprint string, err error) {
	s, err := svc.store.GetByID(ctx, id)
	if err != nil {
		return "", err
	}
	if !s.IsTrusted() {
		return "", ErrHostKeyUntrusted
	}
	if !s.HasCredential() {
		return "", ErrCredentialMissing
	}
	if !svc.vaultAvailable() {
		return "", ErrVaultUnavailable
	}
	return fingerprintKeyText(s.HostKey)
}

// TerminalDialRequest builds the SSH dial request for the interactive
// terminal: it loads the server, verifies the same preconditions as
// TerminalPrereqs and decrypts the stored credential. The decrypted
// payload exists only in memory and is handed exclusively to the SSH
// dialer — it never reaches the HTTP layer.
func (svc *Service) TerminalDialRequest(ctx context.Context, id int64) (TestRequest, string, error) {
	s, err := svc.store.GetByID(ctx, id)
	if err != nil {
		return TestRequest{}, "", err
	}
	if !s.IsTrusted() {
		return TestRequest{}, "", ErrHostKeyUntrusted
	}
	if !s.HasCredential() {
		return TestRequest{}, "", ErrCredentialMissing
	}
	fingerprint, err := fingerprintKeyText(s.HostKey)
	if err != nil {
		return TestRequest{}, "", fmt.Errorf("%w: stored host key is unreadable", ErrVaultUnavailable)
	}
	payload, err := svc.resolveCredentialPayload(s)
	if err != nil {
		return TestRequest{}, "", err
	}
	jhs, err := svc.resolveJumpHosts(ctx, s)
	if err != nil {
		return TestRequest{}, "", fmt.Errorf("jump host: %w", err)
	}
	return TestRequest{
		Host: s.Hostname, Port: s.Port, Username: s.Username,
		TrustedHostKey: s.HostKey, Credential: payload, JumpHost: firstJump(jhs), JumpHosts: jhs,
	}, fingerprint, nil
}

// fingerprintKeyText returns the OpenSSH-style SHA256 fingerprint of an
// authorized_keys-format public key.
func fingerprintKeyText(keyText string) (string, error) {
	parsed, _, _, _, err := cryptossh.ParseAuthorizedKey([]byte(keyText))
	if err != nil {
		return "", fmt.Errorf("parse host key: %w", err)
	}
	sum := sha256.Sum256(parsed.Marshal())
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:]), nil
}
