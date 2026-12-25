package network

import "testing"

func TestParseSSOutput(t *testing.T) {
	raw := `Netid State   Recv-Q Send-Q Local Address:Port  Peer Address:Port Process
tcp   LISTEN  0      4096   0.0.0.0:22          0.0.0.0:*         users:(("sshd",pid=812,fd=3))
tcp   LISTEN  0      4096   [::]:443            [::]:*            users:(("nginx",pid=1234,fd=6),("nginx",pid=1235,fd=6))
tcp   LISTEN  0      4096   0.0.0.0:5432        0.0.0.0:*
tcp   LISTEN  0      4096   127.0.0.1:6379      0.0.0.0:*         users:(("redis-server",pid=900,fd=6))
udp   UNCONN  0      0      127.0.0.53%lo:53    0.0.0.0:*         users:(("systemd-resolve",pid=412,fd=12))
udp   UNCONN  0      0      *:51820             *:*
tcp   ESTAB   0      0      10.0.0.1:22         10.0.0.2:55555
tcp   LISTEN  0      4096   0.0.0.0:22          0.0.0.0:*
`
	socks, hasProc := ParseSSOutput(raw)
	if !hasProc {
		t.Fatal("expected processAttributionAvailable=true")
	}
	if len(socks) != 6 {
		t.Fatalf("len(socks) = %d, want 6: %+v", len(socks), socks)
	}

	// Deterministic sort: wildcard (22, 443, 5432, 51820), then loopback (53, 6379).
	if socks[0].Port != 22 || socks[0].Scope != BindScopeWildcard || socks[0].Process != "sshd" || socks[0].PID != 812 {
		t.Fatalf("unexpected socks[0]: %+v", socks[0])
	}
	if socks[1].Port != 443 || socks[1].Address != "::" || socks[1].Process != "nginx" || socks[1].PID != 1234 {
		t.Fatalf("unexpected socks[1]: %+v", socks[1])
	}
	if socks[2].Port != 5432 || socks[2].SensitiveLabel != "PostgreSQL" {
		t.Fatalf("expected PostgreSQL sensitive label on wildcard 5432, got %+v", socks[2])
	}
	if socks[4].Port != 53 || socks[4].Interface != "lo" || socks[4].Scope != BindScopeLoopback {
		t.Fatalf("unexpected socks[4]: %+v", socks[4])
	}
	if socks[5].Port != 6379 || socks[5].SensitiveLabel != "" {
		t.Fatalf("loopback redis must NOT be flagged sensitive, got %+v", socks[5])
	}

	// Non-root output without users:(...)
	rawNoProc := `tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:*`
	socks2, hasProc2 := ParseSSOutput(rawNoProc)
	if hasProc2 || len(socks2) != 1 || socks2[0].Process != "" {
		t.Fatalf("unexpected non-root ss parse: hasProc=%v socks=%+v", hasProc2, socks2)
	}
}

func TestParseNetstatOutput(t *testing.T) {
	raw := `Active Internet connections (only servers)
Proto Recv-Q Send-Q Local Address           Foreign Address         State       PID/Program name
tcp        0      0 0.0.0.0:22              0.0.0.0:*               LISTEN      800/sshd:
tcp6       0      0 :::3306                 :::*                    LISTEN      -
tcp        0      0 10.0.0.5:9000           10.0.0.1:44444          ESTABLISHED 999/ignored
udp        0      0 0.0.0.0:5353            0.0.0.0:*                           412/avahi-daemon
udp6       0      0 ::1:123                 :::*                    UNCONN      500/chronyd
`
	socks, hasProc := ParseNetstatOutput(raw)
	if !hasProc {
		t.Fatal("expected processAttributionAvailable=true")
	}
	if len(socks) != 4 {
		t.Fatalf("len(socks) = %d, want 4: %+v", len(socks), socks)
	}
	if socks[0].Port != 22 || socks[0].Process != "sshd" || socks[0].PID != 800 {
		t.Fatalf("unexpected socks[0]: %+v", socks[0])
	}
	if socks[1].Port != 3306 || socks[1].SensitiveLabel != "MySQL/MariaDB" {
		t.Fatalf("unexpected socks[1]: %+v", socks[1])
	}
	if socks[2].Protocol != "udp" || socks[2].Port != 5353 {
		t.Fatalf("unexpected socks[2]: %+v", socks[2])
	}
	if socks[3].Protocol != "udp" || socks[3].Port != 123 || socks[3].Scope != BindScopeLoopback {
		t.Fatalf("unexpected socks[3]: %+v", socks[3])
	}
}
