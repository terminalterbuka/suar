package alerts

import (
	"strings"
	"testing"

	"suar/internal/server"
)

func TestEvaluateConditionDiskInode(t *testing.T) {
	th := 85.0
	rule := Rule{Condition: ConditionDiskInode, Threshold: &th}

	// Nil inode data must not fire a false positive.
	snapNil := &evalSnapshot{
		OperationalStatus: "online",
		DiskData: &server.DiskData{
			Filesystems: []server.DiskEntry{{MountPoint: "/"}},
		},
	}
	if firing, _, _ := evaluateCondition(rule, "web-01", snapNil); firing {
		t.Fatal("expected nil inode data not to fire alert")
	}

	// Above threshold -> firing with mountpoint and percentage.
	high := 92.4
	snapHigh := &evalSnapshot{
		OperationalStatus: "online",
		DiskData: &server.DiskData{
			Filesystems: []server.DiskEntry{{MountPoint: "/var", InodesPercent: &high}},
		},
	}
	firing, val, summary := evaluateCondition(rule, "web-01", snapHigh)
	if !firing || val == nil || *val != high {
		t.Fatalf("expected firing with value %v, got firing=%v val=%v", high, firing, val)
	}
	if !strings.Contains(summary, "/var") || !strings.Contains(summary, "92.4%") {
		t.Fatalf("expected summary to include mountpoint and percentage, got %q", summary)
	}

	// Below threshold -> recovered.
	low := 40.0
	snapLow := &evalSnapshot{
		OperationalStatus: "online",
		DiskData: &server.DiskData{
			Filesystems: []server.DiskEntry{{MountPoint: "/var", InodesPercent: &low}},
		},
	}
	if firing, _, _ := evaluateCondition(rule, "web-01", snapLow); firing {
		t.Fatal("expected recovered below threshold")
	}
}
