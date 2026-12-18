package monitoring

import (
	"strings"
	"testing"
)

func TestIsVirtualNetInterface(t *testing.T) {
	for _, virt := range []string{"", "lo", "docker0", "docker_gwbridge", "veth1a2b3c", "br-1234abcd", "virbr0", "virbr0-nic"} {
		if !isVirtualNetInterface(virt) {
			t.Fatalf("isVirtualNetInterface(%q) = false, want true", virt)
		}
	}
	for _, real := range []string{"eth0", "ens3", "enp1s0f0", "eno1", "wlan0", "bond0", "tailscale0"} {
		if isVirtualNetInterface(real) {
			t.Fatalf("isVirtualNetInterface(%q) = true, want false", real)
		}
	}
}

func TestParseNetRouteDefaultInterface(t *testing.T) {
	routeOut := []byte(strings.Join([]string{
		"Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT",
		"docker0\t00000000\t010011AC\t0003\t0\t0\t10\t00000000\t0\t0\t0",
		"eth1\t00000000\t0100000A\t0003\t0\t0\t200\t00000000\t0\t0\t0",
		"ens3\t00000000\t0100000A\t0003\t0\t0\t100\t00000000\t0\t0\t0",
		"eth2\t00000000\t0100000A\t0003\t0\t0\t100\t00000000\t0\t0\t0",
		"eth0\t0000000A\t00000000\t0001\t0\t0\t50\t00FFFFFF\t0\t0\t0",
	}, "\n"))
	if got := parseNetRouteDefaultInterface(routeOut); got != "ens3" {
		t.Fatalf("parseNetRouteDefaultInterface = %q, want ens3 (lowest non-virtual metric, tie-break preserves order)", got)
	}
	if got := parseNetRouteDefaultInterface(nil); got != "" {
		t.Fatalf("empty route = %q, want empty", got)
	}
}

func TestParseNetDevAndSelectPrimary(t *testing.T) {
	devOut := []byte(strings.Join([]string{
		"Inter-|   Receive                                                |  Transmit",
		" face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed",
		"    lo: 123456 100 0 0 0 0 0 0 123456 100 0 0 0 0 0 0",
		"docker0: 999999 500 0 0 0 0 0 0 888888 400 0 0 0 0 0 0",
		"  eth0:1048576 900 2 3 0 0 0 0 524288 450 1 4 0 0 0 0",
		"  ens3: 2048 10 0 1 0 0 0 0 4096 20 2 0 0 0 0 0",
	}, "\n"))

	devs := parseNetDev(devOut)
	if len(devs) != 4 {
		t.Fatalf("parseNetDev len = %d, want 4: %+v", len(devs), devs)
	}
	// Verify no-space-after-colon eth0:1048576 and errs only (excluding drop).
	eth0 := devs[2]
	if eth0.Interface != "eth0" || eth0.RXBytes != 1048576 || eth0.TXBytes != 524288 || eth0.RXErrors != 2 || eth0.TXErrors != 1 {
		t.Fatalf("eth0 = %+v", eth0)
	}

	// Default route picks ens3 even though eth0 has more bytes.
	routeOut := []byte("Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\nens3\t00000000\t0100000A\t0003\t0\t0\t100\t00000000\t0\t0\t0\n")
	primary, ok := selectPrimaryNetStats(routeOut, devOut)
	if !ok || primary.Interface != "ens3" || primary.RXErrors != 0 || primary.TXErrors != 2 {
		t.Fatalf("selectPrimaryNetStats(with route) = %+v, ok=%v", primary, ok)
	}

	// Without route, picks first non-virtual active interface (eth0).
	fallback, ok := selectPrimaryNetStats(nil, devOut)
	if !ok || fallback.Interface != "eth0" {
		t.Fatalf("selectPrimaryNetStats(no route) = %+v, ok=%v", fallback, ok)
	}

	// All zero non-virtual falls back to first non-virtual.
	zeroDev := []byte("Inter-| Receive | Transmit\n face |bytes packets errs drop fifo frame compressed multicast|bytes packets errs drop fifo colls carrier compressed\n lo: 100 1 0 0 0 0 0 0 100 1 0 0 0 0 0 0\n eth0: 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n")
	zeroSel, ok := selectPrimaryNetStats(nil, zeroDev)
	if !ok || zeroSel.Interface != "eth0" {
		t.Fatalf("zero non-virtual = %+v, ok=%v", zeroSel, ok)
	}

	// Virtual-only returns ok=false.
	virtOnly := []byte("Inter-| Receive | Transmit\n face |bytes packets errs drop fifo frame compressed multicast|bytes packets errs drop fifo colls carrier compressed\n lo: 100 1 0 0 0 0 0 0 100 1 0 0 0 0 0 0\n veth1: 100 1 0 0 0 0 0 0 100 1 0 0 0 0 0 0\n")
	if _, ok := selectPrimaryNetStats(nil, virtOnly); ok {
		t.Fatal("virtual-only /proc/net/dev should return ok=false")
	}
}
