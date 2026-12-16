package monitoring

import (
	"math"
	"strconv"
	"strings"
)

type netDevCounters struct {
	Interface string
	RXBytes   int64
	TXBytes   int64
	RXErrors  int64
	TXErrors  int64
}

func isVirtualNetInterface(iface string) bool {
	if iface == "" || iface == "lo" {
		return true
	}
	for _, prefix := range []string{"docker", "veth", "br-", "virbr"} {
		if strings.HasPrefix(iface, prefix) {
			return true
		}
	}
	return false
}

// parseNetRouteDefaultInterface parses /proc/net/route and returns the
// non-virtual default-route interface (Destination == "00000000") with the
// lowest numeric metric (preserving file order on ties).
func parseNetRouteDefaultInterface(out []byte) string {
	var bestIface string
	var bestMetric int64
	found := false
	for _, line := range parseLines(out) {
		f := fields(line)
		if len(f) < 7 || f[0] == "Iface" {
			continue
		}
		iface := f[0]
		if f[1] != "00000000" || isVirtualNetInterface(iface) {
			continue
		}
		metric, err := parseCounterInt64(f[6])
		if err != nil {
			continue
		}
		if !found || metric < bestMetric {
			bestIface = iface
			bestMetric = metric
			found = true
		}
	}
	return bestIface
}

// parseNetDev parses /proc/net/dev interface counters, combining errs+drop into
// RXErrors and TXErrors and supporting both "eth0:123" and "eth0: 123".
func parseNetDev(out []byte) []netDevCounters {
	var entries []netDevCounters
	for _, line := range parseLines(out) {
		text := strings.TrimSpace(string(line))
		colon := strings.IndexByte(text, ':')
		if colon <= 0 {
			continue
		}
		iface := strings.TrimSpace(text[:colon])
		if iface == "" || len(iface) > 64 {
			continue
		}
		cols := strings.Fields(text[colon+1:])
		if len(cols) < 12 {
			continue
		}
		rxBytes, err1 := parseCounterInt64(cols[0])
		rxErrs, err2 := parseCounterInt64(cols[2])
		rxDrop, err3 := parseCounterInt64(cols[3])
		txBytes, err4 := parseCounterInt64(cols[8])
		txErrs, err5 := parseCounterInt64(cols[10])
		txDrop, err6 := parseCounterInt64(cols[11])
		if err1 != nil || err2 != nil || err3 != nil || err4 != nil || err5 != nil || err6 != nil {
			continue
		}
		entries = append(entries, netDevCounters{
			Interface: iface,
			RXBytes:   rxBytes,
			TXBytes:   txBytes,
			RXErrors:  safeAddInt64(rxErrs, rxDrop),
			TXErrors:  safeAddInt64(txErrs, txDrop),
		})
	}
	return entries
}

// selectPrimaryNetStats chooses the primary non-virtual interface from /proc/net/route
// and /proc/net/dev: default-route interface first, then first active interface
// (RXBytes+TXBytes > 0), then first non-virtual interface.
func selectPrimaryNetStats(routeOut, devOut []byte) (netDevCounters, bool) {
	devs := parseNetDev(devOut)
	nonVirtual := make([]netDevCounters, 0, len(devs))
	for _, d := range devs {
		if !isVirtualNetInterface(d.Interface) {
			nonVirtual = append(nonVirtual, d)
		}
	}
	if len(nonVirtual) == 0 {
		return netDevCounters{}, false
	}
	if defaultIface := parseNetRouteDefaultInterface(routeOut); defaultIface != "" {
		for _, d := range nonVirtual {
			if d.Interface == defaultIface {
				return d, true
			}
		}
	}
	for _, d := range nonVirtual {
		if d.RXBytes > 0 || d.TXBytes > 0 {
			return d, true
		}
	}
	return nonVirtual[0], true
}

func parseCounterInt64(s string) (int64, error) {
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil || v < 0 {
		return 0, ErrParse
	}
	return v, nil
}

func safeAddInt64(a, b int64) int64 {
	if a > math.MaxInt64-b {
		return math.MaxInt64
	}
	return a + b
}
