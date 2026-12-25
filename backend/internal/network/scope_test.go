package network

import "testing"

func TestParseBindEndpoint(t *testing.T) {
	tests := []struct {
		raw      string
		wantAddr string
		wantIf   string
		wantPort int
		wantOK   bool
	}{
		{"0.0.0.0:22", "0.0.0.0", "", 22, true},
		{"127.0.0.53%lo:53", "127.0.0.53", "lo", 53, true},
		{"[::]:443", "::", "", 443, true},
		{"[::1]:8080", "::1", "", 8080, true},
		{"[fe80::1%eth0]:53", "fe80::1", "eth0", 53, true},
		{":::22", "::", "", 22, true},
		{"::1:5432", "::1", "", 5432, true},
		{"*:22", "*", "", 22, true},
		{"[::ffff:127.0.0.1]:80", "::ffff:127.0.0.1", "", 80, true},
		{"[::ffff:203.0.113.5]:443", "::ffff:203.0.113.5", "", 443, true},
		{"*:*", "", "", 0, false},
		{"", "", "", 0, false},
		{"0.0.0.0:0", "", "", 0, false},
		{"0.0.0.0:65536", "", "", 0, false},
		{"0.0.0.0:abc", "", "", 0, false},
		{"[::1", "", "", 0, false},
		{"[::1]80", "", "", 0, false},
		{"no-colon", "", "", 0, false},
		{"%lo:53", "", "", 0, false},
	}

	for _, tc := range tests {
		addr, iface, port, ok := ParseBindEndpoint(tc.raw)
		if ok != tc.wantOK || addr != tc.wantAddr || iface != tc.wantIf || port != tc.wantPort {
			t.Errorf("ParseBindEndpoint(%q) = (%q,%q,%d,%v), want (%q,%q,%d,%v)",
				tc.raw, addr, iface, port, ok, tc.wantAddr, tc.wantIf, tc.wantPort, tc.wantOK)
		}
	}
}

func TestClassifyBindAddress(t *testing.T) {
	tests := []struct {
		addr string
		want BindScope
	}{
		{"*", BindScopeWildcard},
		{"", BindScopeWildcard},
		{"0.0.0.0", BindScopeWildcard},
		{"::", BindScopeWildcard},
		{"::ffff:0.0.0.0", BindScopeWildcard},
		{"127.0.0.1", BindScopeLoopback},
		{"127.0.0.53%lo", BindScopeLoopback},
		{"::1", BindScopeLoopback},
		{"::ffff:127.0.0.1", BindScopeLoopback},
		{"10.0.0.5", BindScopePrivate},
		{"172.16.0.1", BindScopePrivate},
		{"192.168.1.10", BindScopePrivate},
		{"100.64.0.1", BindScopePrivate},
		{"::ffff:10.0.0.5", BindScopePrivate},
		{"fd00::1", BindScopePrivate},
		{"fe80::1%eth0", BindScopePrivate},
		{"203.0.113.10", BindScopePublic},
		{"::ffff:203.0.113.10", BindScopePublic},
		{"2001:db8::1", BindScopePublic},
		{"not-an-ip", BindScopePublic},
	}

	for _, tc := range tests {
		if got := ClassifyBindAddress(tc.addr); got != tc.want {
			t.Errorf("ClassifyBindAddress(%q) = %q, want %q", tc.addr, got, tc.want)
		}
	}
}

func TestIsSensitivePort(t *testing.T) {
	for port, wantLabel := range map[int]string{
		23:    "Telnet",
		445:   "SMB",
		2375:  "Docker API",
		2379:  "etcd",
		3306:  "MySQL/MariaDB",
		5432:  "PostgreSQL",
		6379:  "Redis",
		9200:  "Elasticsearch",
		11211: "Memcached",
		27017: "MongoDB",
	} {
		label, ok := IsSensitivePort("tcp", port)
		if !ok || label != wantLabel {
			t.Errorf("IsSensitivePort(%d) = (%q,%v), want (%q,true)", port, label, ok, wantLabel)
		}
	}
	if _, ok := IsSensitivePort("tcp", 443); ok {
		t.Error("expected port 443 not to be flagged sensitive")
	}
}
