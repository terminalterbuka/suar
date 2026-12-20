package server

import (
	"context"
	"errors"

	cryptossh "golang.org/x/crypto/ssh"
)

// MonitorRequest resolves a server into an authenticated SSH dial request for
// one collection. Every precondition is checked locally: no connection is
// opened here. The returned payload exists only in memory and is handed
// directly to the SSH layer. Unlike TerminalDialRequest, monitoring has no
// long-lived session to revalidate, so no fingerprint is returned.
func (svc *Service) MonitorRequest(ctx context.Context, id int64) (TestRequest, error) {
	s, err := svc.store.GetByID(ctx, id)
	if err != nil {
		return TestRequest{}, err
	}
	if !s.IsTrusted() {
		return TestRequest{}, &PrerequisiteFailure{Reason: ReasonHostKeyUntrusted}
	}
	if _, _, _, _, err := cryptossh.ParseAuthorizedKey([]byte(s.HostKey)); err != nil {
		return TestRequest{}, &PrerequisiteFailure{Reason: ReasonHostKeyInvalid}
	}
	if !s.HasCredential() {
		return TestRequest{}, &PrerequisiteFailure{Reason: ReasonCredentialMissing}
	}
	payload, err := svc.resolveCredentialPayload(s)
	if err != nil {
		return TestRequest{}, &PrerequisiteFailure{Reason: ReasonCredentialInvalid}
	}
	jhs, err := svc.resolveJumpHosts(ctx, s)
	if err != nil {
		switch {
		case errors.Is(err, ErrHostKeyUntrusted):
			return TestRequest{}, &PrerequisiteFailure{Reason: ReasonHostKeyUntrusted}
		case errors.Is(err, ErrCredentialMissing):
			return TestRequest{}, &PrerequisiteFailure{Reason: ReasonCredentialMissing}
		default:
			return TestRequest{}, &PrerequisiteFailure{Reason: ReasonCredentialInvalid}
		}
	}
	return TestRequest{
		Host:           s.Hostname,
		Port:           s.Port,
		Username:       s.Username,
		TrustedHostKey: s.HostKey,
		Credential:     payload,
		JumpHost:       firstJump(jhs),
		JumpHosts:      jhs,
		PowerMode:      s.PowerMode,
		IdleWatts:      s.IdleWatts,
		MaxWatts:       s.MaxWatts,
	}, nil
}
