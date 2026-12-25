package network

import (
	"net/netip"
	"strconv"
	"strings"
)

var cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")

var sensitivePortCatalog = map[int]string{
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
}

// ParseBindEndpoint parses a local bind endpoint from ss or netstat output.
// It supports IPv4, bracketed/unbracketed IPv6, wildcard (*:22, :::22),
// interface suffixes (%lo, %eth0), and IPv4-mapped IPv6 addresses.
func ParseBindEndpoint(raw string) (address, iface string, port int, ok bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", "", 0, false
	}

	var hostPart, portPart string
	if strings.HasPrefix(s, "[") {
		closeIdx := strings.IndexByte(s, ']')
		if closeIdx < 0 || closeIdx+2 > len(s) || s[closeIdx+1] != ':' {
			return "", "", 0, false
		}
		hostPart = s[1:closeIdx]
		portPart = s[closeIdx+2:]
	} else {
		colonIdx := strings.LastIndexByte(s, ':')
		if colonIdx < 0 {
			return "", "", 0, false
		}
		hostPart = s[:colonIdx]
		portPart = s[colonIdx+1:]
	}

	if hostPart == "" || portPart == "" || portPart == "*" {
		return "", "", 0, false
	}
	p, err := strconv.Atoi(portPart)
	if err != nil || p <= 0 || p > 65535 {
		return "", "", 0, false
	}

	if pctIdx := strings.IndexByte(hostPart, '%'); pctIdx >= 0 {
		iface = hostPart[pctIdx+1:]
		hostPart = hostPart[:pctIdx]
	}
	if hostPart == "" {
		return "", "", 0, false
	}
	return hostPart, iface, p, true
}

// ClassifyBindAddress maps a bind address to wildcard, loopback, private, or public.
func ClassifyBindAddress(address string) BindScope {
	addrStr := strings.TrimSpace(address)
	if addrStr == "*" || addrStr == "" {
		return BindScopeWildcard
	}
	if pctIdx := strings.IndexByte(addrStr, '%'); pctIdx >= 0 {
		addrStr = addrStr[:pctIdx]
	}
	addr, err := netip.ParseAddr(addrStr)
	if err != nil {
		return BindScopePublic
	}
	addr = addr.Unmap()
	if addr.IsUnspecified() {
		return BindScopeWildcard
	}
	if addr.IsLoopback() {
		return BindScopeLoopback
	}
	if addr.IsPrivate() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || cgnatPrefix.Contains(addr) {
		return BindScopePrivate
	}
	return BindScopePublic
}

// IsSensitivePort reports whether (protocol, port) is in the high-risk exposure
// highlight catalog and returns its human-readable label.
func IsSensitivePort(_ string, port int) (string, bool) {
	label, ok := sensitivePortCatalog[port]
	return label, ok
}
