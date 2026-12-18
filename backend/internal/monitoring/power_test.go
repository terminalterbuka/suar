package monitoring

import (
	"context"
	"testing"
	"time"

	"suar/internal/server"
)

func TestPowerParsers(t *testing.T) {
	t.Run("ipmitool dcmi power reading", func(t *testing.T) {
		out := []byte(`
    Instantaneous power reading:                   142 Watts
    Minimum during sampling period:                118 Watts
    Maximum during sampling period:                210 Watts
`)
		w, ok := parseIPMIDCMIPower(out)
		if !ok || w != 142 {
			t.Fatalf("got (%v, %v), want (142, true)", w, ok)
		}
	})

	t.Run("ipmitool sdr total and dual psu", func(t *testing.T) {
		totalOut := []byte("Pwr Consumption  | 135 Watts         | ok\nPS1 Power In     | 70 Watts          | ok\n")
		if w, ok := parseIPMISDRPower(totalOut); !ok || w != 135 {
			t.Fatalf("total: got (%v, %v), want (135, true)", w, ok)
		}
		dualOut := []byte("PS1 Power In     | 68 Watts          | ok\nPS2 Power In     | 72 Watts          | ok\nPS3 Power In     | no reading        | ns\n")
		if w, ok := parseIPMISDRPower(dualOut); !ok || w != 140 {
			t.Fatalf("dual: got (%v, %v), want (140, true)", w, ok)
		}
	})

	t.Run("upsc nut realpower and fallback", func(t *testing.T) {
		direct := []byte("ups.load: 25\nups.realpower: 185.5\nups.realpower.nominal: 800\n")
		if w, ok := parseUPSCNUTPower(direct); !ok || w != 185.5 {
			t.Fatalf("direct: got (%v, %v), want (185.5, true)", w, ok)
		}
		calc := []byte("ups.load: 25\nups.realpower.nominal: 800\n")
		if w, ok := parseUPSCNUTPower(calc); !ok || w != 200 {
			t.Fatalf("calc: got (%v, %v), want (200, true)", w, ok)
		}
	})

	t.Run("apcaccess", func(t *testing.T) {
		out := []byte("STATUS   : ONLINE\nLOADPCT  : 30.0 Percent\nNOMPOWER : 500 Watts\n")
		if w, ok := parseAPCAccessPower(out); !ok || w != 150 {
			t.Fatalf("got (%v, %v), want (150, true)", w, ok)
		}
	})

	t.Run("hwmon microwatts", func(t *testing.T) {
		if w, ok := parseHwmonPower([]byte("/sys/class/hwmon/hwmon0/power1_input:54200000\n")); !ok || w != 54.2 {
			t.Fatalf("path:value got (%v, %v), want (54.2, true)", w, ok)
		}
		if w, ok := parseHwmonPower([]byte("48000000\n")); !ok || w != 48 {
			t.Fatalf("raw got (%v, %v), want (48, true)", w, ok)
		}
	})

	t.Run("rapl energy_uj delta", func(t *testing.T) {
		u1, ok := parseRAPLEnergyUJ([]byte("100000000\n"))
		if !ok || u1 != 100000000 {
			t.Fatalf("parse u1 failed")
		}
		w, ok := computeRAPLWatts(100_000_000, 112_500_000, 250*time.Millisecond)
		if !ok || w != 50 {
			t.Fatalf("got (%v, %v), want (50, true)", w, ok)
		}
		if _, ok := computeRAPLWatts(200, 100, time.Second); ok {
			t.Fatal("expected wraparound/negative delta to return false")
		}
	})
}

type powerBuilder struct {
	req server.TestRequest
}

func (b *powerBuilder) MonitorRequest(context.Context, int64) (server.TestRequest, error) {
	return b.req, nil
}

func runPowerTest(t *testing.T, script map[string][]scriptStep, req server.TestRequest) EvaluationResult {
	t.Helper()
	limits := DefaultLimits()
	limits.CPUSampleGap = time.Millisecond
	r := NewRunner(&fakeDialer{session: newFakeSession(script)}, &powerBuilder{req: req}, limits, time.Now)
	res, err := r.Collect(context.Background(), 1, RoutineCollectors)
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}
	return res
}

func TestRunnerPowerCollectorModesAndPriority(t *testing.T) {
	t.Run("auto priority ipmi beats ups/hwmon/rapl", func(t *testing.T) {
		script := happyScript()
		script["command -v ipmitool"] = []scriptStep{{stdout: []byte("/usr/bin/ipmitool\n")}}
		script["ipmitool dcmi power reading"] = []scriptStep{{stdout: []byte("Instantaneous power reading: 165 Watts\n")}}
		idle, maxW := 50.0, 250.0
		res := runPowerTest(t, script, server.TestRequest{PowerMode: server.PowerModeAuto, IdleWatts: &idle, MaxWatts: &maxW})
		if res.PowerWatts == nil || *res.PowerWatts != 165 || res.PowerSource == nil || *res.PowerSource != server.PowerSourceIPMI {
			t.Fatalf("got (%v, %v), want (165, ipmi)", res.PowerWatts, res.PowerSource)
		}
	})

	t.Run("auto priority ups via apcaccess", func(t *testing.T) {
		script := happyScript()
		script["command -v apcaccess"] = []scriptStep{{stdout: []byte("/sbin/apcaccess\n")}}
		script["apcaccess status"] = []scriptStep{{stdout: []byte("LOADPCT : 40.0 Percent\nNOMPOWER : 500 Watts\n")}}
		res := runPowerTest(t, script, server.TestRequest{PowerMode: server.PowerModeAuto})
		if res.PowerWatts == nil || *res.PowerWatts != 200 || res.PowerSource == nil || *res.PowerSource != server.PowerSourceUPS {
			t.Fatalf("got (%v, %v), want (200, ups)", res.PowerWatts, res.PowerSource)
		}
	})

	t.Run("auto priority hwmon", func(t *testing.T) {
		script := happyScript()
		script["sh -c 'grep -H . /sys/class/hwmon/hwmon*/power*_input 2>/dev/null'"] = []scriptStep{{stdout: []byte("/sys/class/hwmon/hwmon0/power1_input:63500000\n")}}
		res := runPowerTest(t, script, server.TestRequest{PowerMode: server.PowerModeAuto})
		if res.PowerWatts == nil || *res.PowerWatts != 63.5 || res.PowerSource == nil || *res.PowerSource != server.PowerSourceHwmon {
			t.Fatalf("got (%v, %v), want (63.5, hwmon)", res.PowerWatts, res.PowerSource)
		}
	})

	t.Run("auto tdp fallback", func(t *testing.T) {
		script := happyScript()
		// happyScript cpu: delta busy = 15, delta total = 100 -> 15% CPU
		idle, maxW := 40.0, 240.0
		res := runPowerTest(t, script, server.TestRequest{PowerMode: server.PowerModeAuto, IdleWatts: &idle, MaxWatts: &maxW})
		if res.PowerWatts == nil || *res.PowerWatts != 70 || res.PowerSource == nil || *res.PowerSource != server.PowerSourceEstimated {
			t.Fatalf("got (%v, %v), want (70, estimated)", res.PowerWatts, res.PowerSource)
		}
	})

	t.Run("manual_estimate ignores hardware probes", func(t *testing.T) {
		script := happyScript()
		script["command -v ipmitool"] = []scriptStep{{stdout: []byte("/usr/bin/ipmitool\n")}}
		script["ipmitool dcmi power reading"] = []scriptStep{{stdout: []byte("Instantaneous power reading: 999 Watts\n")}}
		idle, maxW := 40.0, 240.0
		res := runPowerTest(t, script, server.TestRequest{PowerMode: server.PowerModeManualEstimate, IdleWatts: &idle, MaxWatts: &maxW})
		if res.PowerWatts == nil || *res.PowerWatts != 70 || res.PowerSource == nil || *res.PowerSource != server.PowerSourceEstimated {
			t.Fatalf("got (%v, %v), want (70, estimated)", res.PowerWatts, res.PowerSource)
		}
	})

	t.Run("disabled returns nil without error", func(t *testing.T) {
		script := happyScript()
		script["command -v ipmitool"] = []scriptStep{{stdout: []byte("/usr/bin/ipmitool\n")}}
		script["ipmitool dcmi power reading"] = []scriptStep{{stdout: []byte("Instantaneous power reading: 165 Watts\n")}}
		idle, maxW := 40.0, 240.0
		res := runPowerTest(t, script, server.TestRequest{PowerMode: server.PowerModeDisabled, IdleWatts: &idle, MaxWatts: &maxW})
		if res.OperationalStatus != "online" || res.PowerWatts != nil || res.PowerSource != nil {
			t.Fatalf("got status=%s watts=%v source=%v, want online nil nil", res.OperationalStatus, res.PowerWatts, res.PowerSource)
		}
	})

	t.Run("no sensor and no tdp returns nil cleanly", func(t *testing.T) {
		res := runPowerTest(t, happyScript(), server.TestRequest{PowerMode: server.PowerModeAuto})
		if res.OperationalStatus != "online" || res.PowerWatts != nil || res.PowerSource != nil {
			t.Fatalf("got status=%s watts=%v source=%v, want online nil nil", res.OperationalStatus, res.PowerWatts, res.PowerSource)
		}
	})
}

func TestCollectPowerRAPLPermissionDeniedFallback(t *testing.T) {
	// Non-root SSH user gets exit code 1 (permission denied) on RAPL energy_uj.
	script := happyScript()
	script["cat /sys/class/powercap/intel-rapl:0/energy_uj"] = []scriptStep{{code: 1}}

	idle := 30.0
	maxW := 130.0
	res := runPowerTest(t, script, server.TestRequest{
		PowerMode: server.PowerModeAuto,
		IdleWatts: &idle,
		MaxWatts:  &maxW,
	})
	if res.OperationalStatus != "online" {
		t.Fatalf("expected online status on RAPL permission denied, got %s", res.OperationalStatus)
	}
	if res.PowerWatts == nil || *res.PowerWatts <= 0 || res.PowerSource == nil || *res.PowerSource != server.PowerSourceEstimated {
		t.Fatalf("expected estimated fallback power, got watts=%v src=%v", res.PowerWatts, res.PowerSource)
	}

	// Without TDP configured, RAPL permission denied degrades gracefully to power_unavailable without failure.
	resNoTDP := runPowerTest(t, script, server.TestRequest{
		PowerMode: server.PowerModeAuto,
	})
	if resNoTDP.OperationalStatus != "online" || resNoTDP.PowerWatts != nil {
		t.Fatalf("expected online with nil watts without TDP, got status=%s watts=%v", resNoTDP.OperationalStatus, resNoTDP.PowerWatts)
	}
	if resNoTDP.CollectorStatus[string(CollectorPower)].State != StateUnsupported {
		t.Fatalf("expected unsupported power_unavailable, got %+v", resNoTDP.CollectorStatus[string(CollectorPower)])
	}
}
