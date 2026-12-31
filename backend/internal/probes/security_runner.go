package probes

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"strings"
	"time"

	"suar/internal/database"
)

// SecuritySnapshotStore is the persistence contract used by the probe security
// audit runner during scheduled and manual probe executions.
type SecuritySnapshotStore interface {
	GetProbeSecuritySnapshot(ctx context.Context, probeID int64) (ProbeSecuritySnapshot, error)
	UpsertProbeSecuritySnapshot(ctx context.Context, snap ProbeSecuritySnapshot, legacyTLSCheckedAt *time.Time) (ProbeSecuritySnapshot, error)
}

// SecurityResultObserver is invoked after a security audit snapshot is persisted.
type SecurityResultObserver func(ctx context.Context, probe database.EndpointProbe, snap ProbeSecuritySnapshot, inMaintenance bool)

// RunSecurityAuditFromObservation evaluates a passively captured probe
// observation (plus optional cooldown-gated active legacy TLS 1.0/1.1 probing
// in "full" mode), applies baseline/drift detection against the stored snapshot,
// and atomically persists the resulting snapshot and endpoint_probes summary.
//
// When obs.Captured is false (e.g. target unreachable or network timeout), no
// snapshot is written so the last valid security posture is preserved.
func RunSecurityAuditFromObservation(
	ctx context.Context,
	store SecuritySnapshotStore,
	prober *LegacyTLSProber,
	log *slog.Logger,
	probe database.EndpointProbe,
	obs ProbeSecurityObservation,
	manual bool,
	now time.Time,
) (*ProbeSecuritySnapshot, bool, error) {
	if store == nil {
		return nil, false, nil
	}
	mode := SecurityAuditMode(strings.ToLower(strings.TrimSpace(probe.SecurityAuditMode)))
	if mode == "" || mode == SecurityAuditModeOff {
		return nil, false, nil
	}
	if err := ValidateSecurityAuditMode(probe.ProbeType, mode); err != nil {
		return nil, false, nil
	}
	if !obs.Captured {
		// Unreachable/timeout probe: preserve last valid security snapshot.
		return nil, false, nil
	}

	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}

	var prev *ProbeSecuritySnapshot
	existing, err := store.GetProbeSecuritySnapshot(ctx, probe.ID)
	if err == nil {
		prev = &existing
	} else if !errors.Is(err, ErrProbeSecuritySnapshotNotFound) {
		return nil, false, err
	}

	var (
		legacyCheck     *LegacyTLSCheckResult
		legacyCheckedAt *time.Time
	)
	pt := strings.ToLower(strings.TrimSpace(probe.ProbeType))
	if mode == SecurityAuditModeFull && (pt == ProbeTypeHTTPS || pt == ProbeTypeTLS) {
		if ShouldRunLegacyTLSCheck(probe.SecurityLegacyTLSCheckedAt, now, manual) {
			addr, serverName, addrErr := resolveProbeTLSAddr(probe)
			if addrErr == nil && prober != nil {
				res, checkErr := prober.Check(ctx, addr, serverName)
				if checkErr == nil {
					legacyCheck = &res
					ts := now
					legacyCheckedAt = &ts
				} else {
					if log == nil {
						log = slog.Default()
					}
					log.WarnContext(ctx, "active legacy TLS check failed; preserving previous legacy state",
						"probe_id", probe.ID, "error", checkErr)
					legacyCheck = carriedOverLegacyResult(prev)
				}
			}
		} else {
			// Within cooldown window: retain previous legacy TLS status so findings do not flap.
			legacyCheck = carriedOverLegacyResult(prev)
		}
	}

	findings := make([]Finding, 0)
	var tlsSummary TLSSummary
	if pt == ProbeTypeHTTPS || pt == ProbeTypeTLS || obs.FinalIsHTTPS {
		var tlsFindings []Finding
		tlsSummary, tlsFindings = EvaluateTLS(TLSInspectionInput{
			State:               obs.TLSState,
			VerifyErr:           obs.TLSVerifyErr,
			VerificationSkipped: !probe.TLSVerify,
			Now:                 now,
			LegacyCheck:         legacyCheck,
		})
		findings = append(findings, tlsFindings...)
	}

	headerSummary := HeaderSummary{Applicable: false, Checks: []HeaderCheck{}}
	if (pt == ProbeTypeHTTP || pt == ProbeTypeHTTPS) && obs.Headers != nil {
		var headerFindings []Finding
		headerSummary, headerFindings = EvaluateHeaders(obs.Headers, HeaderEvaluationOptions{
			IsHTTPS:       obs.FinalIsHTTPS,
			HTTPProbe:     obs.HTTPProbe,
			HTTPSUpgraded: obs.HTTPSUpgraded,
		})
		findings = append(findings, headerFindings...)
	}

	SortFindings(findings)
	score, grade := ScoreFindings(findings)

	snap := ProbeSecuritySnapshot{
		ProbeID:       probe.ID,
		Grade:         grade,
		Score:         score,
		TLSSummary:    tlsSummary,
		HeaderSummary: headerSummary,
		Findings:      findings,
		AuditedAt:     now,
		UpdatedAt:     now,
	}
	if err := ApplyBaselineAndDrift(prev, &snap); err != nil {
		return nil, false, err
	}

	persisted, err := store.UpsertProbeSecuritySnapshot(ctx, snap, legacyCheckedAt)
	if err != nil {
		return nil, false, err
	}
	return &persisted, true, nil
}

func carriedOverLegacyResult(prev *ProbeSecuritySnapshot) *LegacyTLSCheckResult {
	if prev == nil || !prev.TLSSummary.LegacyTLSChecked {
		return nil
	}
	return &LegacyTLSCheckResult{
		Checked:  true,
		Accepted: prev.TLSSummary.LegacyTLSAccepted,
		Version:  prev.TLSSummary.LegacyTLSVersion,
		Cipher:   prev.TLSSummary.LegacyTLSCipher,
	}
}

func resolveProbeTLSAddr(probe database.EndpointProbe) (addr, serverName string, err error) {
	pt := strings.ToLower(strings.TrimSpace(probe.ProbeType))
	switch pt {
	case ProbeTypeTLS:
		host, port, err := ValidateHostPortTarget(probe.Target)
		if err != nil {
			return "", "", err
		}
		sn := strings.TrimSpace(probe.SNIServerName)
		if sn == "" {
			sn = host
		}
		return net.JoinHostPort(host, port), sn, nil
	case ProbeTypeHTTPS:
		u, err := ValidateHTTPTargetURL(probe.Target)
		if err != nil {
			return "", "", err
		}
		port := u.Port()
		if port == "" {
			port = "443"
		}
		sn := strings.TrimSpace(probe.SNIServerName)
		if sn == "" {
			sn = u.Hostname()
		}
		return net.JoinHostPort(u.Hostname(), port), sn, nil
	default:
		return "", "", ErrInvalidTarget
	}
}
