package monitoring

import (
	"context"
	"strings"
	"testing"
)

func TestParseTemperatureProbe(t *testing.T) {
	t.Run("hwmon coretemp nvme drivetemp amdgpu with max and crit", func(t *testing.T) {
		out := []byte(`
/sys/class/hwmon/hwmon0/name:coretemp
/sys/class/hwmon/hwmon0/temp1_label:Package id 0
/sys/class/hwmon/hwmon0/temp1_input:58500
/sys/class/hwmon/hwmon0/temp1_max:80000
/sys/class/hwmon/hwmon0/temp1_crit:100000
/sys/class/hwmon/hwmon0/temp2_label:Core 0
/sys/class/hwmon/hwmon0/temp2_input:55000
/sys/class/hwmon/hwmon1/name:nvme
/sys/class/hwmon/hwmon1/temp1_label:Composite
/sys/class/hwmon/hwmon1/temp1_input:41200
/sys/class/hwmon/hwmon1/temp1_crit:84850
/sys/class/hwmon/hwmon2/name:drivetemp
/sys/class/hwmon/hwmon2/temp1_input:36000
/sys/class/hwmon/hwmon3/name:amdgpu
/sys/class/hwmon/hwmon3/temp1_label:edge
/sys/class/hwmon/hwmon3/temp1_input:64000
/sys/class/thermal/thermal_zone0/type:acpitz
/sys/class/thermal/thermal_zone0/temp:49000
`)
		cpuC, maxC, sensors := parseTemperatureProbe(out)
		if cpuC == nil || *cpuC != 58.5 {
			t.Fatalf("cpuC = %v, want 58.5", cpuC)
		}
		if maxC == nil || *maxC != 64.0 {
			t.Fatalf("maxC = %v, want 64.0", maxC)
		}
		if len(sensors) != 5 {
			t.Fatalf("len(sensors) = %d, want 5 (hwmon preferred over thermal_zone)", len(sensors))
		}
		if sensors[0].ID != "hwmon0:temp1" || sensors[0].Name != "coretemp" || sensors[0].Label != "Package id 0" || sensors[0].Source != "hwmon" {
			t.Fatalf("sensors[0] = %+v", sensors[0])
		}
		if sensors[0].MaxC == nil || *sensors[0].MaxC != 80.0 || sensors[0].CritC == nil || *sensors[0].CritC != 100.0 {
			t.Fatalf("sensors[0] thresholds = max:%v crit:%v", sensors[0].MaxC, sensors[0].CritC)
		}
		if sensors[3].ID != "hwmon2:temp1" || sensors[3].Name != "drivetemp" || sensors[3].Label != "temp1" {
			t.Fatalf("sensors[3] = %+v", sensors[3])
		}
	})

	t.Run("amd k10temp and zenpower", func(t *testing.T) {
		out := []byte(`
/sys/class/hwmon/hwmon0/name:k10temp
/sys/class/hwmon/hwmon0/temp1_label:Tctl
/sys/class/hwmon/hwmon0/temp1_input:67250
/sys/class/hwmon/hwmon0/temp2_label:Tccd1
/sys/class/hwmon/hwmon0/temp2_input:62000
`)
		cpuC, maxC, sensors := parseTemperatureProbe(out)
		if cpuC == nil || *cpuC != 67.3 {
			t.Fatalf("cpuC = %v, want 67.3", cpuC)
		}
		if maxC == nil || *maxC != 67.3 {
			t.Fatalf("maxC = %v, want 67.3", maxC)
		}
		if len(sensors) != 2 {
			t.Fatalf("len(sensors) = %d, want 2", len(sensors))
		}
	})

	t.Run("thermal_zone fallback when no valid hwmon sensors exist", func(t *testing.T) {
		out := []byte(`
/sys/class/hwmon/hwmon0/name:empty_chip
/sys/class/thermal/thermal_zone0/type:acpitz
/sys/class/thermal/thermal_zone0/temp:44000
/sys/class/thermal/thermal_zone1/type:x86_pkg_temp
/sys/class/thermal/thermal_zone1/temp:53000
`)
		cpuC, maxC, sensors := parseTemperatureProbe(out)
		if cpuC == nil || *cpuC != 53.0 {
			t.Fatalf("cpuC = %v, want 53.0 (x86_pkg_temp over acpitz)", cpuC)
		}
		if maxC == nil || *maxC != 53.0 {
			t.Fatalf("maxC = %v, want 53.0", maxC)
		}
		if len(sensors) != 2 || sensors[0].Source != "thermal_zone" || sensors[1].ID != "thermal_zone1" {
			t.Fatalf("sensors = %+v", sensors)
		}
	})

	t.Run("acpitz fallback for cpu temp when dedicated cpu chip absent", func(t *testing.T) {
		out := []byte(`
/sys/class/thermal/thermal_zone0/type:acpitz
/sys/class/thermal/thermal_zone0/temp:42500
`)
		cpuC, maxC, sensors := parseTemperatureProbe(out)
		if cpuC == nil || *cpuC != 42.5 || maxC == nil || *maxC != 42.5 || len(sensors) != 1 {
			t.Fatalf("got (%v, %v, %+v)", cpuC, maxC, sensors)
		}
	})

	t.Run("nvme only leaves cpuC nil while populating maxC and sensors", func(t *testing.T) {
		out := []byte(`
/sys/class/hwmon/hwmon0/name:nvme
/sys/class/hwmon/hwmon0/temp1_label:Composite
/sys/class/hwmon/hwmon0/temp1_input:39000
`)
		cpuC, maxC, sensors := parseTemperatureProbe(out)
		if cpuC != nil {
			t.Fatalf("cpuC = %v, want nil when only nvme sensor exists", *cpuC)
		}
		if maxC == nil || *maxC != 39.0 || len(sensors) != 1 {
			t.Fatalf("got (%v, %+v)", maxC, sensors)
		}
	})

	t.Run("filters out implausible values and bogus thresholds", func(t *testing.T) {
		out := []byte(`
/sys/class/hwmon/hwmon0/name:coretemp
/sys/class/hwmon/hwmon0/temp1_label:Bogus Cold
/sys/class/hwmon/hwmon0/temp1_input:-50000
/sys/class/hwmon/hwmon0/temp2_label:Bogus Hot
/sys/class/hwmon/hwmon0/temp2_input:200000
/sys/class/hwmon/hwmon0/temp3_label:Bogus NaN
/sys/class/hwmon/hwmon0/temp3_input:NaN
/sys/class/hwmon/hwmon0/temp4_label:Package id 0
/sys/class/hwmon/hwmon0/temp4_input:51000
/sys/class/hwmon/hwmon0/temp4_max:-273150
/sys/class/hwmon/hwmon0/temp4_crit:655350
`)
		cpuC, maxC, sensors := parseTemperatureProbe(out)
		if cpuC == nil || *cpuC != 51.0 || maxC == nil || *maxC != 51.0 || len(sensors) != 1 {
			t.Fatalf("got (%v, %v, %+v)", cpuC, maxC, sensors)
		}
		if sensors[0].MaxC != nil || sensors[0].CritC != nil {
			t.Fatalf("implausible max/crit must be omitted, got %+v", sensors[0])
		}
	})

	t.Run("filters out zero and implausible values", func(t *testing.T) {
		raw := strings.Join([]string{
			"/sys/class/hwmon/hwmon0/name:thinkpad",
			"/sys/class/hwmon/hwmon0/temp1_label:CPU",
			"/sys/class/hwmon/hwmon0/temp1_input:52000",
			"/sys/class/hwmon/hwmon0/temp2_label:Unused Channel 2",
			"/sys/class/hwmon/hwmon0/temp2_input:0",
			"/sys/class/hwmon/hwmon0/temp3_label:Unused Channel 3",
			"/sys/class/hwmon/hwmon0/temp3_input:-273000",
			"/sys/class/hwmon/hwmon0/temp4_label:Bogus High",
			"/sys/class/hwmon/hwmon0/temp4_input:250000",
			"/sys/class/thermal/thermal_zone0/type:acpitz",
			"/sys/class/thermal/thermal_zone0/temp:0",
		}, "\n")
		cpuC, maxC, sensors := parseTemperatureProbe([]byte(raw))
		if cpuC == nil || *cpuC != 52.0 || maxC == nil || *maxC != 52.0 {
			t.Fatalf("got (%v, %v), want (52.0, 52.0)", cpuC, maxC)
		}
		if len(sensors) != 1 || sensors[0].Label != "CPU" || sensors[0].TempC != 52.0 {
			t.Fatalf("sensors = %+v, want single 52.0C CPU sensor", sensors)
		}
	})

	t.Run("all zero sensors returns nil", func(t *testing.T) {
		raw := strings.Join([]string{
			"/sys/class/hwmon/hwmon0/name:thinkpad",
			"/sys/class/hwmon/hwmon0/temp1_input:0",
			"/sys/class/thermal/thermal_zone0/type:acpitz",
			"/sys/class/thermal/thermal_zone0/temp:0",
		}, "\n")
		cpuC, maxC, sensors := parseTemperatureProbe([]byte(raw))
		if cpuC != nil || maxC != nil || sensors != nil {
			t.Fatalf("got (%v, %v, %+v), want all nil", cpuC, maxC, sensors)
		}
	})

	t.Run("empty output returns nil", func(t *testing.T) {
		cpuC, maxC, sensors := parseTemperatureProbe(nil)
		if cpuC != nil || maxC != nil || sensors != nil {
			t.Fatalf("got (%v, %v, %+v), want all nil", cpuC, maxC, sensors)
		}
	})
}

func TestRunnerTemperatureCollector(t *testing.T) {
	t.Run("vps with no thermal sensors stays online and marks unsupported", func(t *testing.T) {
		script := happyScript()
		script["sh -c '"+temperatureProbeScript+"'"] = []scriptStep{{stdout: nil, code: 0}}
		r := testRunner(newFakeSession(script))
		res, err := r.Collect(context.Background(), 7, RoutineCollectors)
		if err != nil {
			t.Fatal(err)
		}
		if res.OperationalStatus != "online" || res.ErrorCode != nil {
			t.Fatalf("VPS missing sensors degraded status: %+v", res)
		}
		if res.TempCPUC != nil || res.TempMaxC != nil || res.TempSensors != nil {
			t.Fatalf("expected nil thermal fields on VPS, got cpu=%v max=%v sensors=%+v", res.TempCPUC, res.TempMaxC, res.TempSensors)
		}
		st := res.CollectorStatus[string(CollectorTemperature)]
		if st.State != StateUnsupported || st.Code == nil || *st.Code != "temperature_unavailable" {
			t.Fatalf("collector status = %+v, want unsupported/temperature_unavailable", st)
		}
	})

	t.Run("host with hwmon sensors succeeds with StateOK", func(t *testing.T) {
		script := happyScript()
		script["sh -c '"+temperatureProbeScript+"'"] = []scriptStep{{
			stdout: []byte("/sys/class/hwmon/hwmon0/name:coretemp\n/sys/class/hwmon/hwmon0/temp1_label:Package id 0\n/sys/class/hwmon/hwmon0/temp1_input:61200\n/sys/class/hwmon/hwmon1/name:nvme\n/sys/class/hwmon/hwmon1/temp1_input:45000\n"),
		}}
		r := testRunner(newFakeSession(script))
		res, err := r.Collect(context.Background(), 7, RoutineCollectors)
		if err != nil {
			t.Fatal(err)
		}
		if res.OperationalStatus != "online" || res.ErrorCode != nil {
			t.Fatalf("status = %+v", res)
		}
		st := res.CollectorStatus[string(CollectorTemperature)]
		if st.State != StateOK || st.Code != nil {
			t.Fatalf("collector status = %+v, want ok with nil code", st)
		}
		if res.TempCPUC == nil || *res.TempCPUC != 61.2 || res.TempMaxC == nil || *res.TempMaxC != 61.2 || len(res.TempSensors) != 2 {
			t.Fatalf("thermal result = cpu:%v max:%v sensors:%+v", res.TempCPUC, res.TempMaxC, res.TempSensors)
		}
	})
}
