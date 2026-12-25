package network

import "sort"

const ephemeralUDPPortStart = 32768

// IsEphemeralUDP returns true for high-numbered UDP ports excluded from drift
// evaluation to prevent noise from ephemeral client sockets.
func IsEphemeralUDP(protocol string, port int) bool {
	return protocol == "udp" && port >= ephemeralUDPPortStart
}

type protoPortKey struct {
	protocol string
	port     int
}

func isExposedScope(scope BindScope) bool {
	return scope == BindScopeWildcard || scope == BindScopePublic
}

// BuildAutoBaseline extracts unique exposed (wildcard/public) non-ephemeral
// (protocol, port) pairs sorted deterministically by (port, protocol).
func BuildAutoBaseline(sockets []ListeningSocket) []BaselineEntry {
	seen := make(map[protoPortKey]struct{})
	out := make([]BaselineEntry, 0)
	for _, s := range sockets {
		if !isExposedScope(s.Scope) || IsEphemeralUDP(s.Protocol, s.Port) {
			continue
		}
		k := protoPortKey{protocol: s.Protocol, port: s.Port}
		if _, ok := seen[k]; ok {
			continue
		}
		seen[k] = struct{}{}
		out = append(out, BaselineEntry{Protocol: s.Protocol, Port: s.Port})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Port != out[j].Port {
			return out[i].Port < out[j].Port
		}
		return out[i].Protocol < out[j].Protocol
	})
	return out
}

// EvaluateSnapshot computes scope counters, baseline drift, sensitive-port
// exposure counts, auto-baseline capture (on uninitialized first scan), and the
// deterministic OverallStatus precedence.
func EvaluateSnapshot(
	sockets []ListeningSocket,
	socketsCap CapabilityState,
	processAttr bool,
	fw FirewallInfo,
	baseline []BaselineEntry,
	baselineInitialized bool,
	errSummary string,
) EvaluatedSnapshot {
	// Work on a copy so caller slices are never mutated.
	sockCopy := make([]ListeningSocket, len(sockets))
	copy(sockCopy, sockets)

	effectiveBaseline := baseline
	var autoBaseline []BaselineEntry
	if !baselineInitialized && socketsCap == CapabilityAvailable {
		effectiveBaseline = BuildAutoBaseline(sockCopy)
		autoBaseline = effectiveBaseline
	}

	baselineSet := make(map[protoPortKey]struct{}, len(effectiveBaseline))
	for _, b := range effectiveBaseline {
		baselineSet[protoPortKey{protocol: b.Protocol, port: b.Port}] = struct{}{}
	}

	driftSeen := make(map[protoPortKey]struct{})
	sensitiveSeen := make(map[protoPortKey]struct{})
	driftPorts := make([]DriftPort, 0)

	var wildcardCount, publicCount, privateCount, loopbackCount int
	for i := range sockCopy {
		s := &sockCopy[i]
		switch s.Scope {
		case BindScopeWildcard:
			wildcardCount++
		case BindScopePublic:
			publicCount++
		case BindScopePrivate:
			privateCount++
		case BindScopeLoopback:
			loopbackCount++
		}

		if !isExposedScope(s.Scope) {
			s.Unacknowledged = false
			continue
		}
		k := protoPortKey{protocol: s.Protocol, port: s.Port}
		if s.SensitiveLabel != "" {
			sensitiveSeen[k] = struct{}{}
		}
		if IsEphemeralUDP(s.Protocol, s.Port) {
			s.Unacknowledged = false
			continue
		}
		if _, ack := baselineSet[k]; !ack {
			s.Unacknowledged = true
			if _, dup := driftSeen[k]; !dup {
				driftSeen[k] = struct{}{}
				driftPorts = append(driftPorts, DriftPort{
					Protocol:       s.Protocol,
					Port:           s.Port,
					Scope:          s.Scope,
					Address:        s.Address,
					Process:        s.Process,
					SensitiveLabel: s.SensitiveLabel,
				})
			}
		} else {
			s.Unacknowledged = false
		}
	}

	sort.Slice(driftPorts, func(i, j int) bool {
		if driftPorts[i].Port != driftPorts[j].Port {
			return driftPorts[i].Port < driftPorts[j].Port
		}
		return driftPorts[i].Protocol < driftPorts[j].Protocol
	})

	fwBackend := fw.Backend
	if fwBackend == "" {
		fwBackend = FirewallBackendNone
	}
	fwStatus := fw.Status
	if fwStatus == "" {
		fwStatus = FirewallStatusUnknown
	}
	fwCap := fw.Capability
	if fwCap == "" {
		fwCap = CapabilityUnsupported
	}

	overall := resolveOverallStatus(socketsCap, fwCap, fwStatus, len(driftPorts))

	return EvaluatedSnapshot{
		OverallStatus:         overall,
		SocketsCapability:     socketsCap,
		FirewallCapability:    fwCap,
		FirewallBackend:       fwBackend,
		FirewallStatus:        fwStatus,
		TotalListeningCount:   len(sockCopy),
		WildcardPortCount:     wildcardCount,
		PublicPortCount:       publicCount,
		PrivatePortCount:      privateCount,
		LoopbackPortCount:     loopbackCount,
		DriftPortCount:        len(driftPorts),
		SensitiveExposedCount: len(sensitiveSeen),
		ErrorSummary:          errSummary,
		Payload: SnapshotPayload{
			SchemaVersion:               SchemaVersion,
			SocketsCapability:           socketsCap,
			ProcessAttributionAvailable: processAttr,
			Sockets:                     sockCopy,
			DriftPorts:                  driftPorts,
			Firewall: FirewallInfo{
				Capability:      fwCap,
				Backend:         fwBackend,
				Status:          fwStatus,
				DefaultIncoming: fw.DefaultIncoming,
				RuleCount:       fw.RuleCount,
				Detail:          fw.Detail,
			},
		},
		AutoBaselineToSave: autoBaseline,
	}
}

func resolveOverallStatus(socketsCap, fwCap CapabilityState, fwStatus FirewallStatus, driftCount int) OverallStatus {
	switch {
	case socketsCap == CapabilityError:
		return StatusError
	case driftCount > 0:
		return StatusDrift
	case fwStatus == FirewallStatusInactive:
		return StatusFirewallInactive
	case socketsCap == CapabilityPermissionDenied || fwCap == CapabilityPermissionDenied:
		return StatusPermissionDenied
	case socketsCap == CapabilityAvailable:
		return StatusHealthy
	case socketsCap == CapabilityUnsupported:
		return StatusUnsupported
	default:
		return StatusUnknown
	}
}
