package runtime

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// SanitizeText ensures valid UTF-8 and strips NUL and control characters
// (preserving tab and newline when requested, or stripping control chars).
// For single-line metadata fields, newlines are replaced with spaces.
func sanitizeField(s string) string {
	s = strings.ToValidUTF8(s, "\ufffd")
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case r == '\t' || r == '\n' || r == '\r':
			b.WriteByte(' ')
		case r >= 0x20 && r != 0x7f && !(r >= 0x80 && r <= 0x9f):
			b.WriteRune(r)
		}
	}
	return strings.TrimSpace(b.String())
}

// SanitizeOutput ensures valid UTF-8 and strips NUL and non-printable control
// characters while preserving tabs and newlines for multi-line command output.
func SanitizeOutput(s string) string {
	s = strings.ToValidUTF8(s, "\ufffd")
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r == '\t' || r == '\n' || (r >= 0x20 && r != 0x7f && !(r >= 0x80 && r <= 0x9f)) {
			b.WriteRune(r)
		}
	}
	return b.String()
}

type rawSystemdUnit struct {
	Unit        string `json:"unit"`
	Load        string `json:"load"`
	LoadState   string `json:"load_state"`
	Active      string `json:"active"`
	ActiveState string `json:"active_state"`
	Sub         string `json:"sub"`
	SubState    string `json:"sub_state"`
	Description string `json:"description"`
}

// ParseSystemdJSON parses JSON output from `systemctl list-units --output=json`.
func ParseSystemdJSON(data []byte) ([]ServiceInfo, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return []ServiceInfo{}, nil
	}
	var raw []rawSystemdUnit
	if err := json.Unmarshal(trimmed, &raw); err != nil {
		return nil, fmt.Errorf("parse systemd json: %w", err)
	}
	out := make([]ServiceInfo, 0, len(raw))
	for _, item := range raw {
		unit := sanitizeField(item.Unit)
		if unit == "" {
			continue
		}
		load := item.Load
		if load == "" {
			load = item.LoadState
		}
		active := item.Active
		if active == "" {
			active = item.ActiveState
		}
		sub := item.Sub
		if sub == "" {
			sub = item.SubState
		}
		out = append(out, ServiceInfo{
			Unit:        unit,
			LoadState:   sanitizeField(load),
			ActiveState: sanitizeField(active),
			SubState:    sanitizeField(sub),
			Description: sanitizeField(item.Description),
		})
	}
	return out, nil
}

// ParseSystemdText parses plain text output from
// `systemctl list-units --type=service --all --no-legend --no-pager --plain`.
func ParseSystemdText(data []byte) []ServiceInfo {
	if len(data) == 0 {
		return []ServiceInfo{}
	}
	lines := bytes.Split(data, []byte{'\n'})
	out := make([]ServiceInfo, 0, len(lines))
	for _, rawLine := range lines {
		line := strings.TrimSpace(strings.TrimRight(string(rawLine), "\r"))
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "●") {
			line = strings.TrimSpace(strings.TrimPrefix(line, "●"))
		}
		fields := splitNFields(line, 4)
		if len(fields) < 4 {
			continue
		}
		unit := sanitizeField(fields[0].val)
		if unit == "" {
			continue
		}
		desc := ""
		if fields[3].end < len(line) {
			desc = sanitizeField(line[fields[3].end:])
		}
		out = append(out, ServiceInfo{
			Unit:        unit,
			LoadState:   sanitizeField(fields[1].val),
			ActiveState: sanitizeField(fields[2].val),
			SubState:    sanitizeField(fields[3].val),
			Description: desc,
		})
	}
	return out
}

type fieldSpan struct {
	val string
	end int
}

func splitNFields(s string, n int) []fieldSpan {
	out := make([]fieldSpan, 0, n)
	i := 0
	for len(out) < n && i < len(s) {
		for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
			i++
		}
		if i >= len(s) {
			break
		}
		start := i
		for i < len(s) && s[i] != ' ' && s[i] != '\t' {
			i++
		}
		out = append(out, fieldSpan{val: s[start:i], end: i})
	}
	return out
}

type rawContainer struct {
	ID        string          `json:"ID"`
	LowerID   string          `json:"Id"`
	Names     json.RawMessage `json:"Names"`
	Image     string          `json:"Image"`
	State     string          `json:"State"`
	Status    string          `json:"Status"`
	Ports     json.RawMessage `json:"Ports"`
	CreatedAt json.RawMessage `json:"CreatedAt"`
	Created   json.RawMessage `json:"Created"`
}

type rawPodmanPort struct {
	HostIP        string `json:"host_ip"`
	HostIPCamel   string `json:"hostIP"`
	HostPort      int    `json:"host_port"`
	HostPortCamel int    `json:"hostPort"`
	ContainerPort int    `json:"container_port"`
	ContPortCamel int    `json:"containerPort"`
	Protocol      string `json:"protocol"`
	Range         int    `json:"range"`
}

// ParseContainerList parses NDJSON (e.g. `docker ps --format '{{json .}}'`) or
// a JSON array (e.g. `podman ps --format json`) into normalized ContainerInfo
// slices.
func ParseContainerList(runtime string, data []byte) ([]ContainerInfo, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return []ContainerInfo{}, nil
	}

	var rawItems []rawContainer
	if trimmed[0] == '[' {
		if err := json.Unmarshal(trimmed, &rawItems); err != nil {
			return nil, fmt.Errorf("parse %s container array: %w", runtime, err)
		}
	} else {
		lines := bytes.Split(trimmed, []byte{'\n'})
		rawItems = make([]rawContainer, 0, len(lines))
		for _, line := range lines {
			line = bytes.TrimSpace(line)
			if len(line) == 0 {
				continue
			}
			var item rawContainer
			if err := json.Unmarshal(line, &item); err != nil {
				return nil, fmt.Errorf("parse %s container ndjson: %w", runtime, err)
			}
			rawItems = append(rawItems, item)
		}
	}

	out := make([]ContainerInfo, 0, len(rawItems))
	for _, raw := range rawItems {
		id := sanitizeField(raw.ID)
		if id == "" {
			id = sanitizeField(raw.LowerID)
		}
		shortID := id
		if len(shortID) > 12 {
			shortID = shortID[:12]
		}
		name := parseContainerNames(raw.Names)
		ports := parseContainerPorts(raw.Ports)
		createdAt := parseContainerCreated(raw.CreatedAt, raw.Created)

		out = append(out, ContainerInfo{
			ID:        id,
			ShortID:   shortID,
			Name:      name,
			Image:     sanitizeField(raw.Image),
			Runtime:   runtime,
			State:     sanitizeField(raw.State),
			Status:    sanitizeField(raw.Status),
			Ports:     ports,
			CreatedAt: createdAt,
		})
	}
	return out, nil
}

func parseContainerNames(raw json.RawMessage) string {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || bytes.Equal(raw, []byte("null")) {
		return ""
	}
	if raw[0] == '"' {
		var s string
		if err := json.Unmarshal(raw, &s); err == nil {
			return cleanNameList(strings.Split(s, ","))
		}
	}
	if raw[0] == '[' {
		var list []string
		if err := json.Unmarshal(raw, &list); err == nil {
			return cleanNameList(list)
		}
	}
	return ""
}

func cleanNameList(names []string) string {
	cleaned := make([]string, 0, len(names))
	for _, n := range names {
		n = sanitizeField(n)
		n = strings.TrimPrefix(n, "/")
		if n != "" {
			cleaned = append(cleaned, n)
		}
	}
	return strings.Join(cleaned, ", ")
}

func parseContainerPorts(raw json.RawMessage) string {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || bytes.Equal(raw, []byte("null")) {
		return ""
	}
	if raw[0] == '"' {
		var s string
		if err := json.Unmarshal(raw, &s); err == nil {
			return sanitizeField(s)
		}
	}
	if raw[0] == '[' {
		var ports []rawPodmanPort
		if err := json.Unmarshal(raw, &ports); err == nil {
			parts := make([]string, 0, len(ports))
			for _, p := range ports {
				hostIP := sanitizeField(p.HostIP)
				if hostIP == "" {
					hostIP = sanitizeField(p.HostIPCamel)
				}
				hostPort := p.HostPort
				if hostPort == 0 {
					hostPort = p.HostPortCamel
				}
				contPort := p.ContainerPort
				if contPort == 0 {
					contPort = p.ContPortCamel
				}
				proto := sanitizeField(p.Protocol)
				if proto == "" {
					proto = "tcp"
				}
				if contPort <= 0 && hostPort <= 0 {
					continue
				}
				var entry string
				if hostPort > 0 {
					if hostIP != "" {
						entry = fmt.Sprintf("%s:%d->%d/%s", hostIP, hostPort, contPort, proto)
					} else {
						entry = fmt.Sprintf("%d->%d/%s", hostPort, contPort, proto)
					}
				} else {
					entry = fmt.Sprintf("%d/%s", contPort, proto)
				}
				parts = append(parts, entry)
			}
			return strings.Join(parts, ", ")
		}
	}
	return ""
}

func parseContainerCreated(primary, fallback json.RawMessage) string {
	if s := decodeCreatedField(primary); s != "" {
		return s
	}
	return decodeCreatedField(fallback)
}

func decodeCreatedField(raw json.RawMessage) string {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || bytes.Equal(raw, []byte("null")) {
		return ""
	}
	if raw[0] == '"' {
		var s string
		if err := json.Unmarshal(raw, &s); err == nil {
			return sanitizeField(s)
		}
		return ""
	}
	var unixSec int64
	if err := json.Unmarshal(raw, &unixSec); err == nil && unixSec > 0 {
		return time.Unix(unixSec, 0).UTC().Format(time.RFC3339)
	}
	var floatSec float64
	if err := json.Unmarshal(raw, &floatSec); err == nil && floatSec > 0 {
		return time.Unix(int64(floatSec), 0).UTC().Format(time.RFC3339)
	}
	// Fallback for unquoted scalar tokens.
	if n, err := strconv.ParseInt(string(raw), 10, 64); err == nil && n > 0 {
		return time.Unix(n, 0).UTC().Format(time.RFC3339)
	}
	return ""
}

// ParseLogLines splits bounded container log output into sanitized lines,
// always returning a non-nil slice.
func ParseLogLines(data []byte) []string {
	if len(data) == 0 {
		return []string{}
	}
	rawLines := bytes.Split(data, []byte{'\n'})
	if len(rawLines) > 0 && len(rawLines[len(rawLines)-1]) == 0 {
		rawLines = rawLines[:len(rawLines)-1]
	}
	out := make([]string, 0, len(rawLines))
	for _, line := range rawLines {
		clean := SanitizeOutput(strings.TrimRight(string(line), "\r"))
		out = append(out, clean)
	}
	return out
}
