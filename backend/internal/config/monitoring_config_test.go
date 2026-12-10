package config

import (
	"strings"
	"testing"
	"time"

	"suar/internal/monitoring"
)

func monitoringLookup(values map[string]string) func(string) (string, bool) {
	return func(key string) (string, bool) {
		if v, ok := values[key]; ok {
			return v, true
		}
		if key == "SUAR_DATABASE_URL" {
			return validTestDSN, true
		}
		return "", false
	}
}

func loadMonitoring(t *testing.T, values map[string]string) (Config, error) {
	t.Helper()
	return FromLookup(monitoringLookup(values))
}

func requireLoadOK(t *testing.T, values map[string]string) Config {
	t.Helper()
	cfg, err := loadMonitoring(t, values)
	if err != nil {
		t.Fatalf("unexpected config error: %v", err)
	}
	return cfg
}

func requireLoadErr(t *testing.T, values map[string]string, field string) {
	t.Helper()
	_, err := loadMonitoring(t, values)
	if err == nil {
		t.Fatalf("expected config error for %s", field)
	}
	if !strings.Contains(err.Error(), field) {
		t.Fatalf("error %q does not mention %s", err, field)
	}
}

func TestMonitoringDefaults(t *testing.T) {
	cfg := requireLoadOK(t, nil)
	want := monitoring.DefaultLimits()
	if cfg.Monitoring != want {
		t.Fatalf("monitoring = %+v, want %+v", cfg.Monitoring, want)
	}
}

func TestMonitoringOutputLimitBoundaries(t *testing.T) {
	accepted := []struct {
		name  string
		value string
		want  int
	}{
		{"minimum one byte", "1", 1},
		{"below default", "32768", 32768},
		{"exact default maximum", "65536", 64 << 10},
	}
	for _, tc := range accepted {
		t.Run(tc.name, func(t *testing.T) {
			cfg := requireLoadOK(t, map[string]string{"SUAR_MONITORING_OUTPUT_LIMIT": tc.value})
			if cfg.Monitoring.Output != tc.want {
				t.Fatalf("output = %d, want %d", cfg.Monitoring.Output, tc.want)
			}
		})
	}

	rejected := []struct {
		name  string
		value string
	}{
		{"zero", "0"},
		{"negative", "-1"},
		{"one byte above maximum", "65537"},
		{"one megabyte", "1048576"},
	}
	for _, tc := range rejected {
		t.Run(tc.name, func(t *testing.T) {
			requireLoadErr(t, map[string]string{"SUAR_MONITORING_OUTPUT_LIMIT": tc.value}, "SUAR_MONITORING_OUTPUT_LIMIT")
		})
	}
}

func TestMonitoringTimeoutMaximumBoundaries(t *testing.T) {
	accepted := map[string]string{
		"SUAR_MONITORING_CONNECT_TIMEOUT":   "10s",
		"SUAR_MONITORING_POLL_TIMEOUT":      "20s",
		"SUAR_MONITORING_COLLECTOR_TIMEOUT": "2s",
		"SUAR_MONITORING_CPU_SAMPLE_GAP":    "300ms",
	}
	cfg := requireLoadOK(t, accepted)
	if cfg.Monitoring.Connect != 10*time.Second || cfg.Monitoring.TotalPoll != 20*time.Second ||
		cfg.Monitoring.Collector != 2*time.Second || cfg.Monitoring.CPUSampleGap != 300*time.Millisecond {
		t.Fatalf("monitoring = %+v", cfg.Monitoring)
	}

	over := []struct {
		field string
		value string
	}{
		{"SUAR_MONITORING_CONNECT_TIMEOUT", "10.001s"},
		{"SUAR_MONITORING_POLL_TIMEOUT", "20.001s"},
		{"SUAR_MONITORING_COLLECTOR_TIMEOUT", "2.001s"},
		{"SUAR_MONITORING_CPU_SAMPLE_GAP", "301ms"},
	}
	for _, tc := range over {
		t.Run(tc.field+" above maximum", func(t *testing.T) {
			requireLoadErr(t, map[string]string{tc.field: tc.value}, tc.field)
		})
	}
}

func TestMonitoringTimeoutLowerBoundaries(t *testing.T) {
	positive := []string{"SUAR_MONITORING_CONNECT_TIMEOUT", "SUAR_MONITORING_POLL_TIMEOUT", "SUAR_MONITORING_COLLECTOR_TIMEOUT"}
	for _, field := range positive {
		t.Run(field+" minimum", func(t *testing.T) {
			values := map[string]string{
				"SUAR_MONITORING_CONNECT_TIMEOUT":   "1ms",
				"SUAR_MONITORING_POLL_TIMEOUT":      "2ms",
				"SUAR_MONITORING_COLLECTOR_TIMEOUT": "1ms",
				"SUAR_MONITORING_CPU_SAMPLE_GAP":    "0",
			}
			if field == "SUAR_MONITORING_POLL_TIMEOUT" {
				values = map[string]string{
					"SUAR_MONITORING_CONNECT_TIMEOUT":   "1ms",
					"SUAR_MONITORING_POLL_TIMEOUT":      "1ms",
					"SUAR_MONITORING_COLLECTOR_TIMEOUT": "1ms",
					"SUAR_MONITORING_CPU_SAMPLE_GAP":    "0",
				}
			}
			values[field] = "1ms"
			cfg := requireLoadOK(t, values)
			switch field {
			case "SUAR_MONITORING_CONNECT_TIMEOUT":
				if cfg.Monitoring.Connect != time.Millisecond {
					t.Fatalf("connect = %v", cfg.Monitoring.Connect)
				}
			case "SUAR_MONITORING_POLL_TIMEOUT":
				if cfg.Monitoring.TotalPoll != time.Millisecond {
					t.Fatalf("poll = %v", cfg.Monitoring.TotalPoll)
				}
			case "SUAR_MONITORING_COLLECTOR_TIMEOUT":
				if cfg.Monitoring.Collector != time.Millisecond {
					t.Fatalf("collector = %v", cfg.Monitoring.Collector)
				}
			}
		})
	}

	invalid := []struct {
		field string
		value string
	}{
		{"SUAR_MONITORING_CONNECT_TIMEOUT", "0"},
		{"SUAR_MONITORING_CONNECT_TIMEOUT", "-1ms"},
		{"SUAR_MONITORING_CONNECT_TIMEOUT", "999us"},
		{"SUAR_MONITORING_POLL_TIMEOUT", "0"},
		{"SUAR_MONITORING_POLL_TIMEOUT", "-1ms"},
		{"SUAR_MONITORING_COLLECTOR_TIMEOUT", "0"},
		{"SUAR_MONITORING_COLLECTOR_TIMEOUT", "-1ms"},
	}
	for _, tc := range invalid {
		t.Run(tc.field+" "+tc.value, func(t *testing.T) {
			requireLoadErr(t, map[string]string{tc.field: tc.value}, tc.field)
		})
	}

	cfg := requireLoadOK(t, map[string]string{"SUAR_MONITORING_CPU_SAMPLE_GAP": "0"})
	if cfg.Monitoring.CPUSampleGap != 0 {
		t.Fatalf("zero gap = %v", cfg.Monitoring.CPUSampleGap)
	}
	requireLoadErr(t, map[string]string{"SUAR_MONITORING_CPU_SAMPLE_GAP": "-1ms"}, "SUAR_MONITORING_CPU_SAMPLE_GAP")
}

func TestMonitoringScheduleDefaults(t *testing.T) {
	cfg := requireLoadOK(t, nil)
	if !cfg.MonitoringEnabled {
		t.Fatal("monitoring should be enabled by default")
	}
	if cfg.MonitoringInterval != time.Minute ||
		cfg.MonitoringJitterPercent != 10 ||
		cfg.MonitoringRefreshCooldown != 15*time.Second ||
		cfg.MonitoringStaleAfter != 2*time.Minute ||
		cfg.MonitoringWorkers != 4 ||
		cfg.MonitoringQueueSize != 64 {
		t.Fatalf("monitoring schedule = %+v", cfg)
	}
}

func TestMonitoringScheduleOverrideAndBounds(t *testing.T) {
	cfg := requireLoadOK(t, map[string]string{
		"SUAR_MONITORING_ENABLED":          "false",
		"SUAR_MONITORING_INTERVAL":         "30s",
		"SUAR_MONITORING_JITTER_PERCENT":   "25",
		"SUAR_MONITORING_REFRESH_COOLDOWN": "10s",
		"SUAR_MONITORING_STALE_AFTER":      "1m30s",
		"SUAR_MONITORING_WORKERS":          "16",
		"SUAR_MONITORING_QUEUE_SIZE":       "16",
	})
	if cfg.MonitoringEnabled || cfg.MonitoringInterval != 30*time.Second ||
		cfg.MonitoringJitterPercent != 25 || cfg.MonitoringRefreshCooldown != 10*time.Second ||
		cfg.MonitoringStaleAfter != 90*time.Second || cfg.MonitoringWorkers != 16 ||
		cfg.MonitoringQueueSize != 16 {
		t.Fatalf("monitoring schedule = %+v", cfg)
	}

	for _, tc := range []struct{ field, value string }{
		{"SUAR_MONITORING_ENABLED", "not-a-bool"},
		{"SUAR_MONITORING_INTERVAL", "61s"},
		{"SUAR_MONITORING_JITTER_PERCENT", "26"},
		{"SUAR_MONITORING_REFRESH_COOLDOWN", "0"},
		{"SUAR_MONITORING_STALE_AFTER", "0"},
		{"SUAR_MONITORING_WORKERS", "0"},
		{"SUAR_MONITORING_WORKERS", "17"},
		{"SUAR_MONITORING_QUEUE_SIZE", "0"},
		{"SUAR_MONITORING_QUEUE_SIZE", "1"},
	} {
		requireLoadErr(t, map[string]string{tc.field: tc.value}, tc.field)
	}
}

func TestMonitoringStaleAfterMillisecondAlignment(t *testing.T) {
	cfg := requireLoadOK(t, map[string]string{
		"SUAR_MONITORING_INTERVAL":    "60s",
		"SUAR_MONITORING_STALE_AFTER": "60.001s",
	})
	if cfg.MonitoringStaleAfter != 60001*time.Millisecond {
		t.Fatalf("staleAfter = %v, want 60.001s", cfg.MonitoringStaleAfter)
	}
	requireLoadErr(t, map[string]string{
		"SUAR_MONITORING_INTERVAL":    "60s",
		"SUAR_MONITORING_STALE_AFTER": "60.0005s",
	}, "SUAR_MONITORING_STALE_AFTER")
}

func TestMonitoringQueueMinimumTwo(t *testing.T) {
	cfg := requireLoadOK(t, map[string]string{
		"SUAR_MONITORING_WORKERS":    "2",
		"SUAR_MONITORING_QUEUE_SIZE": "2",
	})
	if cfg.MonitoringQueueSize != 2 || cfg.MonitoringWorkers != 2 {
		t.Fatalf("queue/workers = %d/%d", cfg.MonitoringQueueSize, cfg.MonitoringWorkers)
	}
}

func TestMonitoringScheduleCrossValidation(t *testing.T) {
	cases := []struct {
		name   string
		field  string
		values map[string]string
	}{
		{
			name:  "interval below poll timeout",
			field: "SUAR_MONITORING_INTERVAL",
			values: map[string]string{
				"SUAR_MONITORING_POLL_TIMEOUT": "20s",
				"SUAR_MONITORING_INTERVAL":     "10s",
			},
		},
		{
			name:  "cooldown above interval",
			field: "SUAR_MONITORING_REFRESH_COOLDOWN",
			values: map[string]string{
				"SUAR_MONITORING_INTERVAL":         "30s",
				"SUAR_MONITORING_REFRESH_COOLDOWN": "31s",
			},
		},
		{
			name:  "stale equal to interval",
			field: "SUAR_MONITORING_STALE_AFTER",
			values: map[string]string{
				"SUAR_MONITORING_INTERVAL":    "60s",
				"SUAR_MONITORING_STALE_AFTER": "1m",
			},
		},
		{
			name:  "stale below interval",
			field: "SUAR_MONITORING_STALE_AFTER",
			values: map[string]string{
				"SUAR_MONITORING_INTERVAL":    "60s",
				"SUAR_MONITORING_STALE_AFTER": "30s",
			},
		},
		{
			name:  "queue smaller than workers",
			field: "SUAR_MONITORING_QUEUE_SIZE",
			values: map[string]string{
				"SUAR_MONITORING_WORKERS":    "8",
				"SUAR_MONITORING_QUEUE_SIZE": "7",
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) { requireLoadErr(t, tc.values, tc.field) })
	}

	valid := requireLoadOK(t, map[string]string{
		"SUAR_MONITORING_INTERVAL":         "20s",
		"SUAR_MONITORING_REFRESH_COOLDOWN": "20s",
		"SUAR_MONITORING_STALE_AFTER":      "21s",
		"SUAR_MONITORING_WORKERS":          "4",
		"SUAR_MONITORING_QUEUE_SIZE":       "4",
	})
	if valid.MonitoringInterval != 20*time.Second || valid.MonitoringStaleAfter != 21*time.Second {
		t.Fatalf("valid combination = %+v", valid)
	}
}

func TestMonitoringCrossValidation(t *testing.T) {
	cases := []struct {
		name   string
		field  string
		values map[string]string
	}{
		{
			name:  "connect greater than poll",
			field: "SUAR_MONITORING_CONNECT_TIMEOUT",
			values: map[string]string{
				"SUAR_MONITORING_CONNECT_TIMEOUT":   "10s",
				"SUAR_MONITORING_POLL_TIMEOUT":      "1ms",
				"SUAR_MONITORING_COLLECTOR_TIMEOUT": "1ms",
				"SUAR_MONITORING_CPU_SAMPLE_GAP":    "0",
			},
		},
		{
			name:  "collector greater than poll",
			field: "SUAR_MONITORING_COLLECTOR_TIMEOUT",
			values: map[string]string{
				"SUAR_MONITORING_CONNECT_TIMEOUT":   "1ms",
				"SUAR_MONITORING_POLL_TIMEOUT":      "1ms",
				"SUAR_MONITORING_COLLECTOR_TIMEOUT": "2ms",
				"SUAR_MONITORING_CPU_SAMPLE_GAP":    "0",
			},
		},
		{
			name:  "gap equal to collector",
			field: "SUAR_MONITORING_CPU_SAMPLE_GAP",
			values: map[string]string{
				"SUAR_MONITORING_CONNECT_TIMEOUT":   "1ms",
				"SUAR_MONITORING_POLL_TIMEOUT":      "1ms",
				"SUAR_MONITORING_COLLECTOR_TIMEOUT": "1ms",
				"SUAR_MONITORING_CPU_SAMPLE_GAP":    "1ms",
			},
		},
		{
			name:  "gap greater than collector",
			field: "SUAR_MONITORING_CPU_SAMPLE_GAP",
			values: map[string]string{
				"SUAR_MONITORING_CONNECT_TIMEOUT":   "1ms",
				"SUAR_MONITORING_POLL_TIMEOUT":      "1ms",
				"SUAR_MONITORING_COLLECTOR_TIMEOUT": "1ms",
				"SUAR_MONITORING_CPU_SAMPLE_GAP":    "2ms",
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			requireLoadErr(t, tc.values, tc.field)
		})
	}

	valid := requireLoadOK(t, map[string]string{
		"SUAR_MONITORING_CONNECT_TIMEOUT":   "1ms",
		"SUAR_MONITORING_POLL_TIMEOUT":      "2ms",
		"SUAR_MONITORING_COLLECTOR_TIMEOUT": "1ms",
		"SUAR_MONITORING_CPU_SAMPLE_GAP":    "0",
		"SUAR_MONITORING_OUTPUT_LIMIT":      "1",
	})
	if valid.Monitoring.Connect != time.Millisecond ||
		valid.Monitoring.TotalPoll != 2*time.Millisecond ||
		valid.Monitoring.Collector != time.Millisecond ||
		valid.Monitoring.CPUSampleGap != 0 ||
		valid.Monitoring.Output != 1 {
		t.Fatalf("valid combination = %+v", valid.Monitoring)
	}
}
