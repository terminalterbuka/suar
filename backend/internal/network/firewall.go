package network

import (
	"regexp"
	"strings"
)

var (
	ufwDefaultIncomingRegex = regexp.MustCompile(`(?i)Default:\s*([a-z]+)\s*\(incoming\)`)
	iptablesInputPolicyRe   = regexp.MustCompile(`(?m)^-P\s+INPUT\s+(\S+)`)
)

func isPermissionDeniedOutput(raw string) bool {
	lower := strings.ToLower(raw)
	for _, needle := range []string{
		"permission denied",
		"must be root",
		"need to be root",
		"you need to be root",
		"sudo: a password is required",
		"operation not permitted",
		"not allowed to execute",
	} {
		if strings.Contains(lower, needle) {
			return true
		}
	}
	return false
}

// ParseUFWStatus parses `ufw status verbose` or `ufw status` output.
func ParseUFWStatus(raw string, exitErr bool) FirewallInfo {
	info := FirewallInfo{Backend: FirewallBackendUFW}
	if isPermissionDeniedOutput(raw) {
		info.Capability = CapabilityPermissionDenied
		info.Status = FirewallStatusPermissionDenied
		info.Detail = "insufficient privileges to read ufw status"
		return info
	}
	lower := strings.ToLower(raw)
	switch {
	case strings.Contains(lower, "status: active"):
		info.Capability = CapabilityAvailable
		info.Status = FirewallStatusActive
	case strings.Contains(lower, "status: inactive"):
		info.Capability = CapabilityAvailable
		info.Status = FirewallStatusInactive
	case exitErr:
		info.Capability = CapabilityError
		info.Status = FirewallStatusError
		info.Detail = "ufw status failed"
		return info
	default:
		info.Capability = CapabilityUnsupported
		info.Status = FirewallStatusUnsupported
		return info
	}

	if m := ufwDefaultIncomingRegex.FindStringSubmatch(raw); m != nil {
		info.DefaultIncoming = strings.ToLower(m[1])
	}
	afterSep := false
	for _, line := range strings.Split(raw, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if strings.HasPrefix(trimmed, "--") {
			afterSep = true
			continue
		}
		if afterSep {
			info.RuleCount++
		}
	}
	return info
}

// ParseFirewalldStatus parses `firewall-cmd --state` and optional `--list-all` output.
func ParseFirewalldStatus(stateOut, listAllOut string, exitErr bool) FirewallInfo {
	info := FirewallInfo{Backend: FirewallBackendFirewalld}
	combined := stateOut + "\n" + listAllOut
	if isPermissionDeniedOutput(combined) {
		info.Capability = CapabilityPermissionDenied
		info.Status = FirewallStatusPermissionDenied
		info.Detail = "insufficient privileges to read firewalld status"
		return info
	}
	state := strings.ToLower(strings.TrimSpace(stateOut))
	switch {
	case state == "running":
		info.Capability = CapabilityAvailable
		info.Status = FirewallStatusActive
	case state == "not running":
		info.Capability = CapabilityAvailable
		info.Status = FirewallStatusInactive
	case exitErr:
		info.Capability = CapabilityError
		info.Status = FirewallStatusError
		info.Detail = "firewall-cmd failed"
		return info
	default:
		info.Capability = CapabilityUnsupported
		info.Status = FirewallStatusUnsupported
		return info
	}

	inRichRules := false
	for _, line := range strings.Split(listAllOut, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			inRichRules = false
			continue
		}
		if inRichRules {
			if strings.HasPrefix(trimmed, "rule ") {
				info.RuleCount++
			}
			continue
		}
		if strings.HasPrefix(trimmed, "services:") {
			val := strings.TrimSpace(strings.TrimPrefix(trimmed, "services:"))
			if val != "" {
				info.RuleCount += len(strings.Fields(val))
			}
		} else if strings.HasPrefix(trimmed, "ports:") {
			val := strings.TrimSpace(strings.TrimPrefix(trimmed, "ports:"))
			if val != "" {
				info.RuleCount += len(strings.Fields(val))
			}
		} else if strings.HasPrefix(trimmed, "rich rules:") {
			inRichRules = true
		} else if strings.HasPrefix(trimmed, "target:") {
			info.DefaultIncoming = strings.ToLower(strings.TrimSpace(strings.TrimPrefix(trimmed, "target:")))
		}
	}
	return info
}

// ParseNftablesStatus parses `systemctl is-active nftables` and `nft list ruleset` output.
func ParseNftablesStatus(activeOut, rulesetOut string, exitErr bool) FirewallInfo {
	info := FirewallInfo{Backend: FirewallBackendNftables}
	combined := activeOut + "\n" + rulesetOut
	if isPermissionDeniedOutput(combined) {
		info.Capability = CapabilityPermissionDenied
		info.Status = FirewallStatusPermissionDenied
		info.Detail = "insufficient privileges to read nftables ruleset"
		return info
	}

	ruleLines := 0
	chainDepth := 0
	hasTable := false
	for _, line := range strings.Split(rulesetOut, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if strings.HasPrefix(trimmed, "table ") {
			hasTable = true
			continue
		}
		if strings.HasPrefix(trimmed, "chain ") {
			chainDepth++
			continue
		}
		if trimmed == "}" {
			if chainDepth > 0 {
				chainDepth--
			}
			continue
		}
		if chainDepth > 0 {
			if strings.HasPrefix(trimmed, "type ") {
				if strings.Contains(trimmed, "policy drop") {
					info.DefaultIncoming = "drop"
				} else if strings.Contains(trimmed, "policy accept") {
					info.DefaultIncoming = "accept"
				}
				continue
			}
			ruleLines++
		}
	}

	active := strings.ToLower(strings.TrimSpace(activeOut))
	if exitErr && active == "" && !hasTable {
		info.Capability = CapabilityError
		info.Status = FirewallStatusError
		info.Detail = "nftables status failed"
		return info
	}
	info.Capability = CapabilityAvailable
	info.RuleCount = ruleLines
	if ruleLines > 0 || (active == "active" && hasTable) {
		info.Status = FirewallStatusActive
	} else {
		info.Status = FirewallStatusInactive
	}
	return info
}

// ParseIptablesStatus parses `iptables -S` output.
func ParseIptablesStatus(rulesOut string, exitErr bool) FirewallInfo {
	info := FirewallInfo{Backend: FirewallBackendIptables}
	if isPermissionDeniedOutput(rulesOut) {
		info.Capability = CapabilityPermissionDenied
		info.Status = FirewallStatusPermissionDenied
		info.Detail = "insufficient privileges to read iptables rules"
		return info
	}
	if exitErr && strings.TrimSpace(rulesOut) == "" {
		info.Capability = CapabilityError
		info.Status = FirewallStatusError
		info.Detail = "iptables failed"
		return info
	}

	inputPolicy := ""
	if m := iptablesInputPolicyRe.FindStringSubmatch(rulesOut); m != nil {
		inputPolicy = strings.ToLower(m[1])
		info.DefaultIncoming = inputPolicy
	}

	inputRules := 0
	for _, line := range strings.Split(rulesOut, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "-A INPUT ") {
			inputRules++
		}
	}
	info.Capability = CapabilityAvailable
	info.RuleCount = inputRules
	if inputPolicy == "drop" || inputPolicy == "reject" || inputRules > 0 {
		info.Status = FirewallStatusActive
	} else {
		info.Status = FirewallStatusInactive
	}
	return info
}
