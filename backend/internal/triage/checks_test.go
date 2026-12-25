package triage

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"

	"suar/internal/audit"
	"suar/internal/database"
)

type fakeRunner struct {
	fn func(ctx context.Context, cmd string, timeout time.Duration, maxBytes int) (CommandResult, error)
}

func (f fakeRunner) Run(ctx context.Context, cmd string, timeout time.Duration, maxBytes int) (CommandResult, error) {
	return f.fn(ctx, cmd, timeout, maxBytes)
}

func (f fakeRunner) Close() error { return nil }

type fakeDialer struct {
	sess TriageSession
	name string
	err  error
}

func (d fakeDialer) DialTriageSession(_ context.Context, _ int64) (TriageSession, string, error) {
	if d.err != nil {
		return nil, "", d.err
	}
	return d.sess, d.name, nil
}

type fakeAudit struct {
	events []audit.Event
}

func (a *fakeAudit) Insert(_ context.Context, e audit.Event) error {
	a.events = append(a.events, e)
	return nil
}

func TestDmesgCheck(t *testing.T) {
	now := time.Date(2026, 12, 16, 15, 0, 0, 0, time.UTC)
	chk := NewDmesgCheck()
	ctx := context.Background()

	t.Run("journalctl clean", func(t *testing.T) {
		runner := fakeRunner{fn: func(_ context.Context, cmd string, _ time.Duration, _ int) (CommandResult, error) {
			if !strings.Contains(cmd, "journalctl -k -p err") {
				t.Fatalf("unexpected cmd: %s", cmd)
			}
			return CommandResult{Stdout: "-- No entries --\n", ExitCode: 0}, nil
		}}
		res, err := chk.Run(ctx, runner, CheckInput{ServerID: 1, WindowHours: 24, Now: now})
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if res.Status != StatusClean || res.FindingsCount != 0 {
			t.Fatalf("got status=%s count=%d, want clean/0", res.Status, res.FindingsCount)
		}
	})

	t.Run("journalctl warning vs critical", func(t *testing.T) {
		warnRunner := fakeRunner{fn: func(_ context.Context, _ string, _ time.Duration, _ int) (CommandResult, error) {
			return CommandResult{
				Stdout:   "2026-12-16T14:00:00+0000 host kernel: usb 1-1: device descriptor read/64, error -71\n",
				ExitCode: 0,
			}, nil
		}}
		warnRes, err := chk.Run(ctx, warnRunner, CheckInput{ServerID: 1, WindowHours: 24, Now: now})
		if err != nil {
			t.Fatal(err)
		}
		if warnRes.Status != StatusWarning || warnRes.FindingsCount != 1 {
			t.Fatalf("got status=%s count=%d, want warning/1", warnRes.Status, warnRes.FindingsCount)
		}

		for _, line := range []string{
			"2026-12-16T14:10:00+0000 host kernel: Out of memory: Killed process 1234 (java)",
			"2026-12-16T14:10:00+0000 host kernel: Kernel panic - not syncing: VFS",
			"2026-12-16T14:10:00+0000 host kernel: BUG: unable to handle page fault",
			"2026-12-16T14:10:00+0000 host kernel: blk_update_request: I/O error, dev sda, sector 1024",
			"2026-12-16T14:10:00+0000 host kernel: EXT4-fs error (device nvme0n1p1): ext4_find_entry",
			"2026-12-16T14:10:00+0000 host kernel: nvme nvme0: I/O tag 12 timeout error",
			"2026-12-16T14:10:00+0000 host kernel: INFO: task postgres:441 blocked for more than 120 seconds (hung task)",
			"2026-12-16T14:10:00+0000 host kernel: app[991]: segfault at 0 ip 00007f sp 00007f error 4",
		} {
			critRunner := fakeRunner{fn: func(_ context.Context, _ string, _ time.Duration, _ int) (CommandResult, error) {
				return CommandResult{Stdout: line + "\n", ExitCode: 0}, nil
			}}
			critRes, err := chk.Run(ctx, critRunner, CheckInput{ServerID: 1, WindowHours: 24, Now: now})
			if err != nil {
				t.Fatal(err)
			}
			if critRes.Status != StatusCritical {
				t.Fatalf("line %q -> status=%s, want critical", line, critRes.Status)
			}
		}
	})

	t.Run("dmesg fallback filters old entries outside window", func(t *testing.T) {
		runner := fakeRunner{fn: func(_ context.Context, cmd string, _ time.Duration, _ int) (CommandResult, error) {
			if strings.HasPrefix(cmd, "journalctl") {
				return CommandResult{Stdout: "No journal files were found.\n", ExitCode: 0}, nil
			}
			if strings.HasPrefix(cmd, "dmesg -T") {
				return CommandResult{
					Stdout: strings.Join([]string{
						"[Dec 10 09:00:00 2026] Out of memory: Killed process 111 (old)",
						"[Dec 15 14:59:59 2026] Kernel panic - old by 1 second",
						"[Dec 16 14:30:00 2026] usb 1-1: device not accepting address 4, error -71",
					}, "\n"),
					ExitCode: 0,
				}, nil
			}
			t.Fatalf("unexpected cmd: %s", cmd)
			return CommandResult{}, nil
		}}
		res, err := chk.Run(ctx, runner, CheckInput{ServerID: 1, WindowHours: 24, Now: now})
		if err != nil {
			t.Fatal(err)
		}
		if res.Status != StatusWarning || res.FindingsCount != 1 {
			t.Fatalf("got status=%s count=%d, want warning/1 (old OOM/panic must be filtered out)", res.Status, res.FindingsCount)
		}
		if res.Details["filteredOutOldCount"] != 2 {
			t.Fatalf("filteredOutOldCount = %v, want 2", res.Details["filteredOutOldCount"])
		}
	})

	t.Run("dmesg restricted returns hint", func(t *testing.T) {
		runner := fakeRunner{fn: func(_ context.Context, cmd string, _ time.Duration, _ int) (CommandResult, error) {
			if strings.HasPrefix(cmd, "journalctl") {
				return CommandResult{Stdout: "Insufficient permissions to watch system journal\n", ExitCode: 1}, nil
			}
			return CommandResult{Stdout: "dmesg: read kernel buffer failed: Operation not permitted\n", ExitCode: 1}, nil
		}}
		res, err := chk.Run(ctx, runner, CheckInput{ServerID: 1, WindowHours: 24, Now: now})
		if err != nil {
			t.Fatal(err)
		}
		if res.Status != StatusRestricted {
			t.Fatalf("got status=%s, want restricted", res.Status)
		}
		if res.Hint != dmesgRestrictedHint {
			t.Fatalf("hint = %q, want %q", res.Hint, dmesgRestrictedHint)
		}
	})
}

func TestBruteforceCheck(t *testing.T) {
	now := time.Date(2026, 12, 16, 15, 0, 0, 0, time.UTC)
	chk := NewBruteforceCheck()
	ctx := context.Background()

	t.Run("journalctl warning with fail2ban skipped and ss parsed", func(t *testing.T) {
		var authLines []string
		for i := 0; i < 25; i++ {
			authLines = append(authLines, "2026-12-16T14:15:00+0000 host sshd[100]: Failed password for invalid user admin from 203.0.113.9 port 51234 ssh2")
		}
		runner := fakeRunner{fn: func(_ context.Context, cmd string, _ time.Duration, _ int) (CommandResult, error) {
			switch {
			case strings.HasPrefix(cmd, "journalctl -u ssh"):
				return CommandResult{Stdout: strings.Join(authLines, "\n"), ExitCode: 0}, nil
			case strings.HasPrefix(cmd, "fail2ban-client"):
				return CommandResult{Stdout: "sh: fail2ban-client: command not found\n", ExitCode: 127}, nil
			case strings.HasPrefix(cmd, "ss -Htan"):
				return CommandResult{
					Stdout:   "SYN-RECV 0 0 10.0.0.1:22 203.0.113.9:51234\nESTAB 0 0 10.0.0.1:22 198.51.100.2:40000\n",
					ExitCode: 0,
				}, nil
			default:
				t.Fatalf("unexpected cmd: %s", cmd)
				return CommandResult{}, nil
			}
		}}

		res, err := chk.Run(ctx, runner, CheckInput{ServerID: 1, WindowHours: 24, Now: now})
		if err != nil {
			t.Fatal(err)
		}
		if res.Status != StatusWarning {
			t.Fatalf("got status=%s, want warning", res.Status)
		}
		if res.FindingsCount != 26 {
			t.Fatalf("findingsCount=%d, want 26", res.FindingsCount)
		}
		f2b := res.Details["fail2ban"].(map[string]any)
		if f2b["available"] != false {
			t.Fatalf("fail2ban available = %v, want false", f2b["available"])
		}
	})

	t.Run("auth.log fallback filters timestamps and /proc/net/tcp counts syn_recv critical", func(t *testing.T) {
		var synLines []string
		// 55 SYN-RECV (state 03) sockets from 203.0.113.5 (057100CB in little-endian hex)
		for i := 0; i < 55; i++ {
			synLines = append(synLines, "   0: 0100000A:0016 057100CB:D431 03 00000000:00000000 00:00000000 00000000 0 0 1234 1 00000000")
		}
		authLog := strings.Join([]string{
			"Dec 10 10:00:00 host sshd[1]: Failed password for root from 198.51.100.5 port 1111 ssh2",
			"Dec 16 14:40:00 host sshd[2]: Failed password for root from 203.0.113.5 port 2222 ssh2",
		}, "\n")

		runner := fakeRunner{fn: func(_ context.Context, cmd string, _ time.Duration, _ int) (CommandResult, error) {
			switch {
			case strings.HasPrefix(cmd, "journalctl -u ssh"):
				return CommandResult{Stdout: "journalctl: command not found\n", ExitCode: 127}, nil
			case strings.Contains(cmd, "/var/log/auth.log"):
				return CommandResult{Stdout: authLog, ExitCode: 0}, nil
			case strings.HasPrefix(cmd, "fail2ban-client"):
				return CommandResult{
					Stdout:   "Status for the jail: sshd\n|- Filter\n|  |- Currently failed: 2\n`- Actions\n   |- Currently banned: 1\n   |- Total banned: 7\n   `- Banned IP list: 203.0.113.5\n",
					ExitCode: 0,
				}, nil
			case strings.HasPrefix(cmd, "ss -Htan"):
				return CommandResult{Stdout: strings.Join(synLines, "\n"), ExitCode: 0}, nil
			default:
				t.Fatalf("unexpected cmd: %s", cmd)
				return CommandResult{}, nil
			}
		}}

		res, err := chk.Run(ctx, runner, CheckInput{ServerID: 1, WindowHours: 24, Now: now})
		if err != nil {
			t.Fatal(err)
		}
		if res.Status != StatusCritical {
			t.Fatalf("got status=%s, want critical", res.Status)
		}
		authMap := res.Details["authLog"].(map[string]any)
		if authMap["failedAttempts"] != 1 {
			t.Fatalf("failedAttempts=%v, want 1 (old Dec 10 line should be filtered)", authMap["failedAttempts"])
		}
		f2b := res.Details["fail2ban"].(map[string]any)
		if f2b["available"] != true || f2b["currentlyBanned"] != 1 || f2b["totalBanned"] != 7 {
			t.Fatalf("unexpected fail2ban details: %+v", f2b)
		}
	})

	t.Run("restricted auth logs with clean sockets returns restricted + hint", func(t *testing.T) {
		runner := fakeRunner{fn: func(_ context.Context, cmd string, _ time.Duration, _ int) (CommandResult, error) {
			switch {
			case strings.HasPrefix(cmd, "journalctl -u ssh"):
				return CommandResult{Stdout: "Insufficient permissions\n", ExitCode: 1}, nil
			case strings.Contains(cmd, "/var/log/auth.log"):
				return CommandResult{Stdout: "Permission denied: /var/log/auth.log\n", ExitCode: 13}, nil
			case strings.HasPrefix(cmd, "fail2ban-client"):
				return CommandResult{Stdout: "Permission denied\n", ExitCode: 255}, nil
			case strings.HasPrefix(cmd, "ss -Htan"):
				return CommandResult{Stdout: "ESTAB 0 0 10.0.0.1:22 198.51.100.2:40000\n", ExitCode: 0}, nil
			default:
				t.Fatalf("unexpected cmd: %s", cmd)
				return CommandResult{}, nil
			}
		}}

		res, err := chk.Run(ctx, runner, CheckInput{ServerID: 1, WindowHours: 24, Now: now})
		if err != nil {
			t.Fatal(err)
		}
		if res.Status != StatusRestricted {
			t.Fatalf("got status=%s, want restricted", res.Status)
		}
		if res.Hint != bruteforceRestrictedHint {
			t.Fatalf("hint=%q, want %q", res.Hint, bruteforceRestrictedHint)
		}
	})
}

func TestFailedServicesCheck(t *testing.T) {
	now := time.Date(2026, 12, 16, 15, 0, 0, 0, time.UTC)
	chk := NewFailedServicesCheck()
	ctx := context.Background()

	cases := []struct {
		name      string
		res       CommandResult
		want      CheckStatus
		wantCount int
		supported *bool
	}{
		{
			name:      "clean",
			res:       CommandResult{Stdout: "", ExitCode: 0},
			want:      StatusClean,
			wantCount: 0,
		},
		{
			name: "warning 2 units",
			res: CommandResult{
				Stdout:   "nginx.service loaded failed failed A high performance web server\nredis.service loaded failed failed Redis key-value store\n",
				ExitCode: 0,
			},
			want:      StatusWarning,
			wantCount: 2,
		},
		{
			name: "critical 3 units",
			res: CommandResult{
				Stdout:   "a.service loaded failed failed A\nb.service loaded failed failed B\nc.service loaded failed failed C\n",
				ExitCode: 0,
			},
			want:      StatusCritical,
			wantCount: 3,
		},
		{
			name:      "alpine non-systemd exit 127",
			res:       CommandResult{Stdout: "", ExitCode: 127},
			want:      StatusClean,
			wantCount: 0,
			supported: boolPtr(false),
		},
		{
			name:      "container not booted with systemd",
			res:       CommandResult{Stdout: "System has not been booted with systemd as init system (PID 1). Can't operate.\n", ExitCode: 1},
			want:      StatusClean,
			wantCount: 0,
			supported: boolPtr(false),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			runner := fakeRunner{fn: func(_ context.Context, _ string, _ time.Duration, _ int) (CommandResult, error) {
				return tc.res, nil
			}}
			res, err := chk.Run(ctx, runner, CheckInput{ServerID: 1, WindowHours: 24, Now: now})
			if err != nil {
				t.Fatal(err)
			}
			if res.Status != tc.want || res.FindingsCount != tc.wantCount {
				t.Fatalf("got status=%s count=%d, want %s/%d", res.Status, res.FindingsCount, tc.want, tc.wantCount)
			}
			if tc.supported != nil {
				if got, ok := res.Details["supported"].(bool); !ok || got != *tc.supported {
					t.Fatalf("details.supported = %v, want %v", res.Details["supported"], *tc.supported)
				}
			}
		})
	}
}

type customCheck struct{ id CheckID }

func (c customCheck) Descriptor() CheckDescriptor {
	return CheckDescriptor{ID: c.id, Label: "Custom", Description: "Custom check"}
}

func (c customCheck) Run(_ context.Context, _ CommandRunner, in CheckInput) (CheckResult, error) {
	return CheckResult{CheckID: c.id, Label: "Custom", Status: StatusClean, WindowHours: in.WindowHours}, nil
}

func TestRegistryAndServicePluggability(t *testing.T) {
	reg := NewDefaultRegistry()
	list := reg.List()
	if len(list) != 3 {
		t.Fatalf("default registry len = %d, want 3", len(list))
	}
	if err := reg.Register(NewDmesgCheck()); !errors.Is(err, ErrDuplicateCheck) {
		t.Fatalf("duplicate register err = %v, want ErrDuplicateCheck", err)
	}
	if err := reg.Register(customCheck{id: "custom_probe"}); err != nil {
		t.Fatalf("custom register: %v", err)
	}

	resolved, err := reg.Resolve([]string{"dmesg", "custom_probe", "dmesg"})
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if len(resolved) != 2 || resolved[0].Descriptor().ID != CheckDmesg || resolved[1].Descriptor().ID != "custom_probe" {
		t.Fatalf("unexpected resolved checks: %+v", resolved)
	}
	if _, err := reg.Resolve([]string{"nonexistent"}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("unknown check err = %v, want ErrInvalidInput", err)
	}

	if got := ComputeOverallStatus([]CheckResult{
		{Status: StatusClean},
		{Status: StatusRestricted},
		{Status: StatusWarning},
	}); got != StatusWarning {
		t.Fatalf("overall = %s, want warning", got)
	}
	if got := ComputeOverallStatus([]CheckResult{
		{Status: StatusWarning},
		{Status: StatusCritical},
	}); got != StatusCritical {
		t.Fatalf("overall = %s, want critical", got)
	}

	// Service execution records started & completed audit events and resolves checks.
	aud := &fakeAudit{}
	now := time.Date(2026, 12, 16, 15, 0, 0, 0, time.UTC)
	svc := NewService(ServiceOptions{
		Registry: reg,
		Dialer: fakeDialer{
			name: "prod-01",
			sess: fakeRunner{fn: func(_ context.Context, _ string, _ time.Duration, _ int) (CommandResult, error) {
				return CommandResult{ExitCode: 0}, nil
			}},
		},
		Audit: aud,
		Now:   func() time.Time { return now },
	})

	actorID := int64(7)
	run, err := svc.RunServerTriage(context.Background(), &actorID, 42, TriggerManual, nil, RunServerRequest{
		Checks: []string{"custom_probe"},
	})
	if err != nil {
		t.Fatalf("RunServerTriage: %v", err)
	}
	if run.OverallStatus != StatusClean || len(run.Results) != 1 || run.ServerName != "prod-01" {
		t.Fatalf("unexpected run: %+v", run)
	}
	if len(aud.events) != 2 || aud.events[0].Action != audit.ActionTriageRunStarted || aud.events[1].Action != audit.ActionTriageRunCompleted {
		t.Fatalf("unexpected audit events: %+v", aud.events)
	}
}

type failingTriageAudit struct {
	insertErr   error
	insertTxErr error
}

func (f failingTriageAudit) Insert(_ context.Context, _ audit.Event) error {
	return f.insertErr
}

func (f failingTriageAudit) InsertTx(_ context.Context, _ *sql.Tx, _ audit.Event) error {
	return f.insertTxErr
}

func TestTriageRunFailClosedAudit(t *testing.T) {
	ctx := context.Background()
	reg := NewRegistry()
	_ = reg.Register(customCheck{id: "custom_probe"})
	dialer := fakeDialer{
		name: "prod-01",
		sess: fakeRunner{fn: func(_ context.Context, _ string, _ time.Duration, _ int) (CommandResult, error) {
			return CommandResult{ExitCode: 0}, nil
		}},
	}
	actorID := int64(7)

	t.Run("nil audit fails closed with ErrAuditUnavailable", func(t *testing.T) {
		svc := NewService(ServiceOptions{Registry: reg, Dialer: dialer, Audit: nil})
		_, err := svc.RunServerTriage(ctx, &actorID, 42, TriggerManual, nil, RunServerRequest{Checks: []string{"custom_probe"}})
		if !errors.Is(err, ErrAuditUnavailable) {
			t.Fatalf("expected ErrAuditUnavailable, got %v", err)
		}
	})

	t.Run("failing InsertTx rolls back triage_runs row", func(t *testing.T) {
		db := database.OpenTestDB(t)
		var srvID int64
		if err := db.QueryRowContext(ctx, `
			INSERT INTO servers (name, hostname, port, username, auth_method, status, created_at, updated_at)
			VALUES ('triage-fc', '10.0.0.99', 22, 'ops', 'password', 'reachable', NOW(), NOW())
			RETURNING id`,
		).Scan(&srvID); err != nil {
			t.Fatal(err)
		}
		svc := NewService(ServiceOptions{
			Registry: reg,
			Store:    NewStore(db),
			Dialer:   dialer,
			Audit:    failingTriageAudit{insertErr: nil, insertTxErr: errors.New("audit tx failed")},
		})
		_, err := svc.RunServerTriage(ctx, nil, srvID, TriggerManual, nil, RunServerRequest{Checks: []string{"custom_probe"}})
		if !errors.Is(err, ErrAuditUnavailable) {
			t.Fatalf("expected ErrAuditUnavailable on InsertTx failure, got %v", err)
		}
		var count int
		if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM triage_runs WHERE server_id = $1`, srvID).Scan(&count); err != nil {
			t.Fatal(err)
		}
		if count != 0 {
			t.Fatalf("expected triage_runs rolled back (0 rows), got %d", count)
		}
	})
}

func boolPtr(b bool) *bool { return &b }
