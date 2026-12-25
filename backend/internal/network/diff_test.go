package network

import "testing"

func TestEvaluateSnapshotAutoBaselineAndDrift(t *testing.T) {
	sockets := []ListeningSocket{
		{Protocol: "tcp", Address: "0.0.0.0", Port: 22, Scope: BindScopeWildcard, Process: "sshd"},
		{Protocol: "udp", Address: "0.0.0.0", Port: 45000, Scope: BindScopeWildcard}, // ephemeral UDP ignored
		{Protocol: "tcp", Address: "127.0.0.1", Port: 5432, Scope: BindScopeLoopback},
	}
	activeFW := FirewallInfo{Capability: CapabilityAvailable, Backend: FirewallBackendUFW, Status: FirewallStatusActive, RuleCount: 2}

	// First scan (uninitialized): auto-baseline captures only tcp/22, driftCount=0, healthy.
	first := EvaluateSnapshot(sockets, CapabilityAvailable, true, activeFW, nil, false, "")
	if first.OverallStatus != StatusHealthy || first.DriftPortCount != 0 {
		t.Fatalf("first scan: status=%s drift=%d", first.OverallStatus, first.DriftPortCount)
	}
	if len(first.AutoBaselineToSave) != 1 || first.AutoBaselineToSave[0].Port != 22 || first.AutoBaselineToSave[0].Protocol != "tcp" {
		t.Fatalf("unexpected auto baseline: %+v", first.AutoBaselineToSave)
	}
	if first.TotalListeningCount != 3 || first.WildcardPortCount != 2 || first.LoopbackPortCount != 1 {
		t.Fatalf("unexpected counters: %+v", first)
	}

	// Second scan with new sensitive port tcp/6379 exposed on wildcard -> drift + sensitive count=1.
	sockets2 := append(append([]ListeningSocket{}, sockets...),
		ListeningSocket{Protocol: "tcp", Address: "0.0.0.0", Port: 6379, Scope: BindScopeWildcard, SensitiveLabel: "Redis"},
	)
	second := EvaluateSnapshot(sockets2, CapabilityAvailable, true, activeFW, first.AutoBaselineToSave, true, "")
	if second.OverallStatus != StatusDrift || second.DriftPortCount != 1 || second.SensitiveExposedCount != 1 {
		t.Fatalf("second scan: status=%s drift=%d sensitive=%d", second.OverallStatus, second.DriftPortCount, second.SensitiveExposedCount)
	}
	if second.Payload.DriftPorts[0].Port != 6379 || !second.Payload.Sockets[3].Unacknowledged {
		t.Fatalf("expected port 6379 marked unacknowledged: %+v", second.Payload)
	}

	// Server initialized with 0 public ports, then port 80 appears -> driftCount=1.
	zeroRes := EvaluateSnapshot(
		[]ListeningSocket{{Protocol: "tcp", Address: "0.0.0.0", Port: 80, Scope: BindScopeWildcard}},
		CapabilityAvailable, false, activeFW, nil, true, "",
	)
	if zeroRes.DriftPortCount != 1 || zeroRes.OverallStatus != StatusDrift {
		t.Fatalf("expected drift after zero-port initialized baseline, got %+v", zeroRes)
	}
}

func TestOverallStatusPrecedence(t *testing.T) {
	inactiveFW := FirewallInfo{Capability: CapabilityAvailable, Backend: FirewallBackendUFW, Status: FirewallStatusInactive}
	deniedFW := FirewallInfo{Capability: CapabilityPermissionDenied, Backend: FirewallBackendUFW, Status: FirewallStatusPermissionDenied}
	activeFW := FirewallInfo{Capability: CapabilityAvailable, Backend: FirewallBackendUFW, Status: FirewallStatusActive}

	if got := EvaluateSnapshot(nil, CapabilityError, false, inactiveFW, nil, true, "boom").OverallStatus; got != StatusError {
		t.Fatalf("expected error precedence, got %s", got)
	}
	if got := EvaluateSnapshot(
		[]ListeningSocket{{Protocol: "tcp", Address: "0.0.0.0", Port: 8080, Scope: BindScopeWildcard}},
		CapabilityAvailable, false, inactiveFW, nil, true, "",
	).OverallStatus; got != StatusDrift {
		t.Fatalf("expected drift over firewall_inactive, got %s", got)
	}
	if got := EvaluateSnapshot(nil, CapabilityAvailable, false, inactiveFW, nil, true, "").OverallStatus; got != StatusFirewallInactive {
		t.Fatalf("expected firewall_inactive, got %s", got)
	}
	if got := EvaluateSnapshot(nil, CapabilityAvailable, false, deniedFW, nil, true, "").OverallStatus; got != StatusPermissionDenied {
		t.Fatalf("expected permission_denied, got %s", got)
	}
	if got := EvaluateSnapshot(nil, CapabilityAvailable, false, activeFW, nil, true, "").OverallStatus; got != StatusHealthy {
		t.Fatalf("expected healthy, got %s", got)
	}
	if got := EvaluateSnapshot(nil, CapabilityUnsupported, false, FirewallInfo{}, nil, true, "").OverallStatus; got != StatusUnsupported {
		t.Fatalf("expected unsupported, got %s", got)
	}
	if got := EvaluateSnapshot(nil, CapabilityState("other"), false, FirewallInfo{}, nil, true, "").OverallStatus; got != StatusUnknown {
		t.Fatalf("expected unknown, got %s", got)
	}
}
