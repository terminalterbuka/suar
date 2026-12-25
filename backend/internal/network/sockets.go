package network

import (
	"regexp"
	"sort"
	"strconv"
	"strings"
)

var (
	ssUserRegex      = regexp.MustCompile(`users:\(\("([^"]+)"(?:,pid=(\d+))?`)
	netstatProgRegex = regexp.MustCompile(`^(\d+)/(.+)$`)
)

func scopeRank(scope BindScope) int {
	switch scope {
	case BindScopeWildcard:
		return 0
	case BindScopePublic:
		return 1
	case BindScopePrivate:
		return 2
	case BindScopeLoopback:
		return 3
	default:
		return 4
	}
}

type socketDedupKey struct {
	protocol string
	address  string
	iface    string
	port     int
}

func finalizeSockets(raw []ListeningSocket) []ListeningSocket {
	seen := make(map[socketDedupKey]int, len(raw))
	out := make([]ListeningSocket, 0, len(raw))
	for _, s := range raw {
		key := socketDedupKey{
			protocol: s.Protocol,
			address:  s.Address,
			iface:    s.Interface,
			port:     s.Port,
		}
		if idx, exists := seen[key]; exists {
			if out[idx].Process == "" && s.Process != "" {
				out[idx].Process = s.Process
				out[idx].PID = s.PID
			}
			continue
		}
		if s.Scope == BindScopeWildcard || s.Scope == BindScopePublic {
			if label, ok := IsSensitivePort(s.Protocol, s.Port); ok {
				s.SensitiveLabel = label
			}
		}
		seen[key] = len(out)
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool {
		ri, rj := scopeRank(out[i].Scope), scopeRank(out[j].Scope)
		if ri != rj {
			return ri < rj
		}
		if out[i].Port != out[j].Port {
			return out[i].Port < out[j].Port
		}
		if out[i].Protocol != out[j].Protocol {
			return out[i].Protocol < out[j].Protocol
		}
		if out[i].Address != out[j].Address {
			return out[i].Address < out[j].Address
		}
		return out[i].Interface < out[j].Interface
	})
	return out
}

func parseSSProcess(line string) (proc string, pid int, ok bool) {
	m := ssUserRegex.FindStringSubmatch(line)
	if m == nil {
		return "", 0, false
	}
	proc = m[1]
	if m[2] != "" {
		if v, err := strconv.Atoi(m[2]); err == nil && v > 0 {
			pid = v
		}
	}
	return proc, pid, true
}

// ParseSSOutput parses output from `ss -tulnpH`, `ss -tulnp`, or `ss -tuln`.
// It returns normalized, deduplicated, deterministically sorted listening sockets
// and whether process attribution (users:(("...",pid=...))) was present.
func ParseSSOutput(raw string) ([]ListeningSocket, bool) {
	var parsed []ListeningSocket
	processAttr := false

	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 5 {
			continue
		}
		netid := strings.ToLower(fields[0])
		if netid == "netid" {
			continue
		}
		if netid != "tcp" && netid != "udp" {
			continue
		}
		state := strings.ToUpper(fields[1])
		if netid == "tcp" && state != "LISTEN" {
			continue
		}
		if netid == "udp" && state != "UNCONN" {
			continue
		}

		addr, iface, port, ok := ParseBindEndpoint(fields[4])
		if !ok {
			continue
		}
		sock := ListeningSocket{
			Protocol:  netid,
			Address:   addr,
			Interface: iface,
			Port:      port,
			Scope:     ClassifyBindAddress(addr),
		}
		if proc, pid, hasProc := parseSSProcess(line); hasProc {
			sock.Process = proc
			sock.PID = pid
			processAttr = true
		}
		parsed = append(parsed, sock)
	}
	return finalizeSockets(parsed), processAttr
}

func parseNetstatProcess(field string) (proc string, pid int, ok bool) {
	s := strings.TrimSpace(field)
	if s == "" || s == "-" {
		return "", 0, false
	}
	m := netstatProgRegex.FindStringSubmatch(s)
	if m == nil {
		return "", 0, false
	}
	p, err := strconv.Atoi(m[1])
	if err != nil || p <= 0 {
		return "", 0, false
	}
	return strings.TrimSuffix(m[2], ":"), p, true
}

// ParseNetstatOutput parses output from `netstat -tulnp` or `netstat -tuln`.
func ParseNetstatOutput(raw string) ([]ListeningSocket, bool) {
	var parsed []ListeningSocket
	processAttr := false

	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 5 {
			continue
		}
		rawProto := strings.ToLower(fields[0])
		var proto string
		switch rawProto {
		case "tcp", "tcp6":
			proto = "tcp"
		case "udp", "udp6":
			proto = "udp"
		default:
			continue
		}

		localAddr := fields[3]
		var procField string
		if proto == "tcp" {
			if len(fields) < 6 || strings.ToUpper(fields[5]) != "LISTEN" {
				continue
			}
			if len(fields) >= 7 {
				procField = fields[6]
			}
		} else {
			// UDP rows may omit the State column (len == 6 with PID/Program at index 5)
			// or include a placeholder state at index 5 (PID/Program at index 6).
			if len(fields) >= 7 {
				procField = fields[6]
			} else if len(fields) == 6 {
				procField = fields[5]
			}
		}

		addr, iface, port, ok := ParseBindEndpoint(localAddr)
		if !ok {
			continue
		}
		sock := ListeningSocket{
			Protocol:  proto,
			Address:   addr,
			Interface: iface,
			Port:      port,
			Scope:     ClassifyBindAddress(addr),
		}
		if proc, pid, hasProc := parseNetstatProcess(procField); hasProc {
			sock.Process = proc
			sock.PID = pid
			processAttr = true
		}
		parsed = append(parsed, sock)
	}
	return finalizeSockets(parsed), processAttr
}
