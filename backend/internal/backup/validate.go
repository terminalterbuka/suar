package backup

import (
	"fmt"
	"strings"

	"suar/internal/probes"
	"suar/internal/watchlist"
)

// ValidateSelection checks that at least one domain is selected and that
// Watchlists is only enabled when Servers is also included.
func ValidateSelection(s ExportSelection) error {
	if !s.Servers && !s.Watchlists && !s.Alerts && !s.Runbooks && !s.Probes {
		return fmt.Errorf("%w: at least one domain must be selected", ErrInvalidSelection)
	}
	if s.Watchlists && !s.Servers {
		return fmt.Errorf("%w: watchlists require servers to be selected", ErrInvalidSelection)
	}
	return nil
}

// ValidateConflictMode ensures mode is either "skip" or "overwrite".
func ValidateConflictMode(mode ConflictMode) error {
	switch mode {
	case ConflictModeSkip, ConflictModeOverwrite:
		return nil
	default:
		return fmt.Errorf("%w: unsupported conflict mode %q", ErrInvalidPayload, mode)
	}
}

// ValidatePayload performs full structural, referential, enum, and safety
// validation of a decrypted BundlePayload.
func ValidatePayload(p *BundlePayload) error {
	if p == nil {
		return fmt.Errorf("%w: payload is nil", ErrInvalidPayload)
	}
	if p.Format != BundleFormat {
		return fmt.Errorf("%w: unexpected format %q", ErrInvalidPayload, p.Format)
	}
	if p.Version != CurrentBundleVersion {
		return fmt.Errorf("%w: version %d", ErrUnsupportedVersion, p.Version)
	}
	if err := ValidateSelection(p.Selection); err != nil {
		return err
	}

	groupRefs, err := validateGroups(p.ServerGroups)
	if err != nil {
		return err
	}
	tagRefs, err := validateTags(p.ServerTags)
	if err != nil {
		return err
	}
	sshKeyRefs, err := validateSSHKeys(p.SSHKeys)
	if err != nil {
		return err
	}
	serverRefs, err := validateServers(p.Servers, groupRefs, tagRefs, sshKeyRefs)
	if err != nil {
		return err
	}
	if err := validateWatchlists(p.WatchlistItems, serverRefs, groupRefs); err != nil {
		return err
	}
	channelRefs, err := validateAlertChannels(p.AlertChannels)
	if err != nil {
		return err
	}
	if err := validateAlertRules(p.AlertRules, groupRefs, tagRefs, serverRefs, channelRefs); err != nil {
		return err
	}
	if err := validateAlertRoutingRules(p.AlertRoutingRules, groupRefs, channelRefs); err != nil {
		return err
	}
	runbookRefs, err := validateRunbooks(p.Runbooks, groupRefs, tagRefs, serverRefs)
	if err != nil {
		return err
	}
	if err := validateRunbookSchedules(p.RunbookSchedules, runbookRefs, groupRefs, tagRefs, serverRefs); err != nil {
		return err
	}
	if err := validateProbes(p.Probes, groupRefs, serverRefs); err != nil {
		return err
	}
	return nil
}

func validateProbes(entries []ProbeEntry, groupRefs, serverRefs map[string]struct{}) error {
	seen := make(map[string]struct{}, len(entries))
	for _, pr := range entries {
		if err := registerRef(seen, "probe", pr.Ref); err != nil {
			return err
		}
		if strings.TrimSpace(pr.Name) == "" {
			return fmt.Errorf("%w: probe %q name must not be empty", ErrInvalidPayload, pr.Ref)
		}
		switch pr.ProbeType {
		case "http", "https":
			u, err := probes.ValidateHTTPTargetURL(pr.Target)
			if err != nil {
				return fmt.Errorf("%w: probe %q invalid target: %v", ErrInvalidPayload, pr.Ref, err)
			}
			if pr.ProbeType == "https" && strings.ToLower(u.Scheme) != "https" {
				return fmt.Errorf("%w: probe %q https target must use https://", ErrInvalidPayload, pr.Ref)
			}
		case "tls", "tcp":
			if _, _, err := probes.ValidateHostPortTarget(pr.Target); err != nil {
				return fmt.Errorf("%w: probe %q invalid target: %v", ErrInvalidPayload, pr.Ref, err)
			}
		default:
			return fmt.Errorf("%w: probe %q invalid probeType %q", ErrInvalidPayload, pr.Ref, pr.ProbeType)
		}
		hasSrv := (pr.ServerRef != nil && strings.TrimSpace(*pr.ServerRef) != "") || (pr.ServerTargetName != nil && strings.TrimSpace(*pr.ServerTargetName) != "")
		hasGrp := (pr.GroupRef != nil && strings.TrimSpace(*pr.GroupRef) != "") || (pr.GroupTargetName != nil && strings.TrimSpace(*pr.GroupTargetName) != "")
		if hasSrv && hasGrp {
			return fmt.Errorf("%w: probe %q cannot set both server and group scope", ErrInvalidPayload, pr.Ref)
		}
		if pr.ServerRef != nil && strings.TrimSpace(*pr.ServerRef) != "" {
			if _, ok := serverRefs[*pr.ServerRef]; !ok {
				return fmt.Errorf("%w: probe %q references missing server %q", ErrInvalidPayload, pr.Ref, *pr.ServerRef)
			}
		}
		if pr.GroupRef != nil && strings.TrimSpace(*pr.GroupRef) != "" {
			if _, ok := groupRefs[*pr.GroupRef]; !ok {
				return fmt.Errorf("%w: probe %q references missing group %q", ErrInvalidPayload, pr.Ref, *pr.GroupRef)
			}
		}
		if pr.IntervalSec < 60 || pr.IntervalSec > 86400 {
			return fmt.Errorf("%w: probe %q intervalSec out of bounds", ErrInvalidPayload, pr.Ref)
		}
		if pr.TimeoutMS < 1000 || pr.TimeoutMS > 30000 {
			return fmt.Errorf("%w: probe %q timeoutMs out of bounds", ErrInvalidPayload, pr.Ref)
		}
		if pr.HTTPMethod != "GET" && pr.HTTPMethod != "HEAD" {
			return fmt.Errorf("%w: probe %q invalid httpMethod %q", ErrInvalidPayload, pr.Ref, pr.HTTPMethod)
		}
		if pr.ExpectedStatusMin < 100 || pr.ExpectedStatusMin > 599 || pr.ExpectedStatusMax < 100 || pr.ExpectedStatusMax > 599 || pr.ExpectedStatusMax < pr.ExpectedStatusMin {
			return fmt.Errorf("%w: probe %q invalid expected status range", ErrInvalidPayload, pr.Ref)
		}
		if pr.TLSWarnDays < 1 || pr.TLSWarnDays > 365 || pr.TLSCritDays < 0 || pr.TLSCritDays > 365 || pr.TLSCritDays > pr.TLSWarnDays {
			return fmt.Errorf("%w: probe %q invalid TLS threshold days", ErrInvalidPayload, pr.Ref)
		}
	}
	return nil
}

func registerRef(seen map[string]struct{}, kind, ref string) error {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return fmt.Errorf("%w: %s ref must not be empty", ErrInvalidPayload, kind)
	}
	if _, dup := seen[ref]; dup {
		return fmt.Errorf("%w: duplicate %s ref %q", ErrInvalidPayload, kind, ref)
	}
	seen[ref] = struct{}{}
	return nil
}

func validateGroups(groups []GroupEntry) (map[string]struct{}, error) {
	seen := make(map[string]struct{}, len(groups))
	for _, g := range groups {
		if err := registerRef(seen, "group", g.Ref); err != nil {
			return nil, err
		}
		if strings.TrimSpace(g.Name) == "" {
			return nil, fmt.Errorf("%w: group %q name must not be empty", ErrInvalidPayload, g.Ref)
		}
	}
	return seen, nil
}

func validateTags(tags []TagEntry) (map[string]struct{}, error) {
	seen := make(map[string]struct{}, len(tags))
	for _, t := range tags {
		if err := registerRef(seen, "tag", t.Ref); err != nil {
			return nil, err
		}
		if strings.TrimSpace(t.Name) == "" {
			return nil, fmt.Errorf("%w: tag %q name must not be empty", ErrInvalidPayload, t.Ref)
		}
	}
	return seen, nil
}

func validateSSHKeys(keys []SSHKeyEntry) (map[string]struct{}, error) {
	seen := make(map[string]struct{}, len(keys))
	for _, k := range keys {
		if err := registerRef(seen, "ssh key", k.Ref); err != nil {
			return nil, err
		}
		if strings.TrimSpace(k.Name) == "" || strings.TrimSpace(k.KeyType) == "" ||
			strings.TrimSpace(k.FingerprintSHA256) == "" || strings.TrimSpace(k.PublicKey) == "" ||
			strings.TrimSpace(k.PrivateKey) == "" {
			return nil, fmt.Errorf("%w: ssh key %q missing required field", ErrInvalidPayload, k.Ref)
		}
	}
	return seen, nil
}

func validateServers(servers []ServerEntry, groupRefs, tagRefs, sshKeyRefs map[string]struct{}) (map[string]struct{}, error) {
	seen := make(map[string]struct{}, len(servers))
	for _, s := range servers {
		if err := registerRef(seen, "server", s.Ref); err != nil {
			return nil, err
		}
		if strings.TrimSpace(s.Name) == "" || strings.TrimSpace(s.Hostname) == "" || strings.TrimSpace(s.Username) == "" {
			return nil, fmt.Errorf("%w: server %q missing name, hostname, or username", ErrInvalidPayload, s.Ref)
		}
		if s.Port < 1 || s.Port > 65535 {
			return nil, fmt.Errorf("%w: server %q invalid port %d", ErrInvalidPayload, s.Ref, s.Port)
		}
		switch s.AuthMethod {
		case "password", "ssh_key":
		case "vault_key":
			if strings.TrimSpace(s.SSHKeyRef) == "" {
				return nil, fmt.Errorf("%w: server %q vault_key requires sshKeyRef", ErrInvalidPayload, s.Ref)
			}
			if _, ok := sshKeyRefs[s.SSHKeyRef]; !ok {
				return nil, fmt.Errorf("%w: server %q references missing ssh key %q", ErrInvalidPayload, s.Ref, s.SSHKeyRef)
			}
		default:
			return nil, fmt.Errorf("%w: server %q invalid authMethod %q", ErrInvalidPayload, s.Ref, s.AuthMethod)
		}
		switch s.PowerMode {
		case "auto", "manual_estimate", "disabled":
		default:
			return nil, fmt.Errorf("%w: server %q invalid powerMode %q", ErrInvalidPayload, s.Ref, s.PowerMode)
		}
		if s.IdleWatts != nil && *s.IdleWatts < 0 {
			return nil, fmt.Errorf("%w: server %q negative idleWatts", ErrInvalidPayload, s.Ref)
		}
		if s.MaxWatts != nil && *s.MaxWatts < 0 {
			return nil, fmt.Errorf("%w: server %q negative maxWatts", ErrInvalidPayload, s.Ref)
		}
		if s.IdleWatts != nil && s.MaxWatts != nil && *s.MaxWatts < *s.IdleWatts {
			return nil, fmt.Errorf("%w: server %q maxWatts < idleWatts", ErrInvalidPayload, s.Ref)
		}
		if err := watchlist.ValidateMode(s.WatchlistMode); err != nil {
			return nil, fmt.Errorf("%w: server %q: %v", ErrInvalidPayload, s.Ref, err)
		}
	}

	// Second pass: validate cross-references and jump-host graph.
	jumpGraph := make(map[string][]string, len(servers))
	for _, s := range servers {
		for _, gRef := range s.GroupRefs {
			if _, ok := groupRefs[gRef]; !ok {
				return nil, fmt.Errorf("%w: server %q references missing group %q", ErrInvalidPayload, s.Ref, gRef)
			}
		}
		for _, tRef := range s.TagRefs {
			if _, ok := tagRefs[tRef]; !ok {
				return nil, fmt.Errorf("%w: server %q references missing tag %q", ErrInvalidPayload, s.Ref, tRef)
			}
		}
		if len(s.JumpHostRefs) > MaxJumpHostHops {
			return nil, fmt.Errorf("%w: server %q exceeds max %d jump hops", ErrInvalidPayload, s.Ref, MaxJumpHostHops)
		}
		seenHops := make(map[string]struct{}, len(s.JumpHostRefs))
		for _, hop := range s.JumpHostRefs {
			if hop == s.Ref {
				return nil, fmt.Errorf("%w: server %q cannot jump to itself", ErrInvalidPayload, s.Ref)
			}
			if _, ok := seen[hop]; !ok {
				return nil, fmt.Errorf("%w: server %q references missing jump host %q", ErrInvalidPayload, s.Ref, hop)
			}
			if _, dup := seenHops[hop]; dup {
				return nil, fmt.Errorf("%w: server %q has duplicate jump host %q", ErrInvalidPayload, s.Ref, hop)
			}
			seenHops[hop] = struct{}{}
		}
		if len(s.JumpHostRefs) > 0 {
			jumpGraph[s.Ref] = s.JumpHostRefs
		}
	}

	if err := detectJumpCycles(jumpGraph); err != nil {
		return nil, err
	}
	return seen, nil
}

func detectJumpCycles(graph map[string][]string) error {
	const (
		unvisited = 0
		visiting  = 1
		visited   = 2
	)
	state := make(map[string]int, len(graph))
	var visit func(node string) error
	visit = func(node string) error {
		state[node] = visiting
		for _, next := range graph[node] {
			switch state[next] {
			case visiting:
				return fmt.Errorf("%w: jump host cycle detected involving %q", ErrInvalidPayload, next)
			case unvisited:
				if err := visit(next); err != nil {
					return err
				}
			}
		}
		state[node] = visited
		return nil
	}
	for node := range graph {
		if state[node] == unvisited {
			if err := visit(node); err != nil {
				return err
			}
		}
	}
	return nil
}

func validateWatchlists(items []WatchlistEntry, serverRefs, groupRefs map[string]struct{}) error {
	type targetKey struct {
		scopeType string
		targetRef string
	}
	counts := make(map[targetKey]int)
	for _, it := range items {
		switch it.ScopeType {
		case watchlist.ScopeServer:
			if _, ok := serverRefs[it.TargetRef]; !ok {
				return fmt.Errorf("%w: watchlist references missing server %q", ErrInvalidPayload, it.TargetRef)
			}
		case watchlist.ScopeGroup:
			if _, ok := groupRefs[it.TargetRef]; !ok {
				return fmt.Errorf("%w: watchlist references missing group %q", ErrInvalidPayload, it.TargetRef)
			}
		default:
			return fmt.Errorf("%w: invalid watchlist scopeType %q", ErrInvalidPayload, it.ScopeType)
		}
		if err := watchlist.ValidateRuntime(it.Runtime); err != nil {
			return fmt.Errorf("%w: %v", ErrInvalidPayload, err)
		}
		if err := watchlist.ValidateUnitName(it.UnitName); err != nil {
			return fmt.Errorf("%w: %v", ErrInvalidPayload, err)
		}
		key := targetKey{scopeType: it.ScopeType, targetRef: it.TargetRef}
		counts[key]++
		if counts[key] > watchlist.MaxWatchlistItems {
			return fmt.Errorf("%w: watchlist target %s:%s exceeds max %d items", ErrInvalidPayload, it.ScopeType, it.TargetRef, watchlist.MaxWatchlistItems)
		}
	}
	return nil
}

func validateAlertChannels(channels []AlertChannelEntry) (map[string]struct{}, error) {
	seen := make(map[string]struct{}, len(channels))
	for _, ch := range channels {
		if err := registerRef(seen, "alert channel", ch.Ref); err != nil {
			return nil, err
		}
		if strings.TrimSpace(ch.Name) == "" {
			return nil, fmt.Errorf("%w: alert channel %q name must not be empty", ErrInvalidPayload, ch.Ref)
		}
		switch ch.Kind {
		case "telegram", "webhook", "ntfy", "smtp":
		default:
			return nil, fmt.Errorf("%w: alert channel %q invalid kind %q", ErrInvalidPayload, ch.Ref, ch.Kind)
		}
	}
	return seen, nil
}

func validateAlertRules(rules []AlertRuleEntry, groupRefs, tagRefs, serverRefs, channelRefs map[string]struct{}) error {
	seen := make(map[string]struct{}, len(rules))
	for _, r := range rules {
		if err := registerRef(seen, "alert rule", r.Ref); err != nil {
			return err
		}
		if strings.TrimSpace(r.Name) == "" {
			return fmt.Errorf("%w: alert rule %q name must not be empty", ErrInvalidPayload, r.Ref)
		}
		switch r.Severity {
		case "info", "warning", "critical":
		default:
			return fmt.Errorf("%w: alert rule %q invalid severity %q", ErrInvalidPayload, r.Ref, r.Severity)
		}
		switch r.Condition {
		case "server_offline", "server_degraded", "cpu_high", "memory_high",
			"disk_high", "disk_inode", "net_rx_high", "net_tx_high",
			"temp_high", "service_down", "probe_down", "tls_expiring",
			"zfs_degraded", "raid_degraded", "smart_failing",
			"public_port_drift", "firewall_inactive":
		default:
			return fmt.Errorf("%w: alert rule %q invalid condition %q", ErrInvalidPayload, r.Ref, r.Condition)
		}
		if r.ConsecutiveSamples < 1 || r.ConsecutiveSamples > 10 {
			return fmt.Errorf("%w: alert rule %q consecutiveSamples out of bounds", ErrInvalidPayload, r.Ref)
		}
		if r.CooldownMinutes < 1 || r.CooldownMinutes > 10080 {
			return fmt.Errorf("%w: alert rule %q cooldownMinutes out of bounds", ErrInvalidPayload, r.Ref)
		}
		if err := validateScopeRef("alert rule "+r.Ref, r.ScopeType, r.ScopeRef, r.ScopeTargetName, groupRefs, tagRefs, serverRefs); err != nil {
			return err
		}
		for _, chRef := range r.ChannelRefs {
			if _, ok := channelRefs[chRef]; !ok {
				return fmt.Errorf("%w: alert rule %q references missing channel %q", ErrInvalidPayload, r.Ref, chRef)
			}
		}
	}
	return nil
}

func validateRunbooks(runbooks []RunbookEntry, groupRefs, tagRefs, serverRefs map[string]struct{}) (map[string]struct{}, error) {
	seen := make(map[string]struct{}, len(runbooks))
	for _, rb := range runbooks {
		if err := registerRef(seen, "runbook", rb.Ref); err != nil {
			return nil, err
		}
		if strings.TrimSpace(rb.Name) == "" || strings.TrimSpace(rb.Script) == "" {
			return nil, fmt.Errorf("%w: runbook %q missing name or script", ErrInvalidPayload, rb.Ref)
		}
		switch rb.Interpreter {
		case "sh", "bash":
		default:
			return nil, fmt.Errorf("%w: runbook %q invalid interpreter %q", ErrInvalidPayload, rb.Ref, rb.Interpreter)
		}
		if rb.TimeoutSeconds < 5 || rb.TimeoutSeconds > 3600 {
			return nil, fmt.Errorf("%w: runbook %q timeoutSeconds out of bounds", ErrInvalidPayload, rb.Ref)
		}
		if rb.MaxConcurrency < 1 || rb.MaxConcurrency > 20 {
			return nil, fmt.Errorf("%w: runbook %q maxConcurrency out of bounds", ErrInvalidPayload, rb.Ref)
		}
		if err := validateScopeRef("runbook "+rb.Ref, rb.DefaultScopeType, rb.DefaultScopeRef, rb.ScopeTargetName, groupRefs, tagRefs, serverRefs); err != nil {
			return nil, err
		}
	}
	return seen, nil
}

func validateRunbookSchedules(schedules []RunbookScheduleEntry, runbookRefs, groupRefs, tagRefs, serverRefs map[string]struct{}) error {
	seen := make(map[string]struct{}, len(schedules))
	for _, sc := range schedules {
		if err := registerRef(seen, "runbook schedule", sc.Ref); err != nil {
			return err
		}
		if strings.TrimSpace(sc.Name) == "" {
			return fmt.Errorf("%w: runbook schedule %q name must not be empty", ErrInvalidPayload, sc.Ref)
		}
		if _, ok := runbookRefs[sc.RunbookRef]; !ok {
			return fmt.Errorf("%w: runbook schedule %q references missing runbook %q", ErrInvalidPayload, sc.Ref, sc.RunbookRef)
		}
		switch sc.ScheduleType {
		case "recurring":
			if sc.CronExpr == nil || strings.TrimSpace(*sc.CronExpr) == "" || sc.RunAt != nil {
				return fmt.Errorf("%w: runbook schedule %q recurring requires cronExpr only", ErrInvalidPayload, sc.Ref)
			}
		case "once":
			if sc.RunAt == nil || sc.CronExpr != nil {
				return fmt.Errorf("%w: runbook schedule %q once requires runAt only", ErrInvalidPayload, sc.Ref)
			}
		default:
			return fmt.Errorf("%w: runbook schedule %q invalid scheduleType %q", ErrInvalidPayload, sc.Ref, sc.ScheduleType)
		}
		switch sc.ScopeMode {
		case "inherit", "override":
		default:
			return fmt.Errorf("%w: runbook schedule %q invalid scopeMode %q", ErrInvalidPayload, sc.Ref, sc.ScopeMode)
		}
		if sc.ScopeType == "custom" {
			for _, sRef := range sc.ServerRefs {
				if _, ok := serverRefs[sRef]; !ok {
					return fmt.Errorf("%w: runbook schedule %q references missing server %q", ErrInvalidPayload, sc.Ref, sRef)
				}
			}
		} else {
			if err := validateScopeRef("runbook schedule "+sc.Ref, sc.ScopeType, sc.ScopeRef, sc.ScopeTargetName, groupRefs, tagRefs, serverRefs); err != nil {
				return err
			}
		}
		switch sc.OverlapPolicy {
		case "skip", "allow":
		default:
			return fmt.Errorf("%w: runbook schedule %q invalid overlapPolicy %q", ErrInvalidPayload, sc.Ref, sc.OverlapPolicy)
		}
		switch sc.MisfirePolicy {
		case "skip", "run_once":
		default:
			return fmt.Errorf("%w: runbook schedule %q invalid misfirePolicy %q", ErrInvalidPayload, sc.Ref, sc.MisfirePolicy)
		}
		if sc.TimeoutSeconds < 5 || sc.TimeoutSeconds > 3600 {
			return fmt.Errorf("%w: runbook schedule %q timeoutSeconds out of bounds", ErrInvalidPayload, sc.Ref)
		}
	}
	return nil
}

func validateScopeRef(owner, scopeType string, scopeRef, scopeTargetName *string, groupRefs, tagRefs, serverRefs map[string]struct{}) error {
	switch scopeType {
	case "all":
		if scopeRef != nil && strings.TrimSpace(*scopeRef) != "" {
			return fmt.Errorf("%w: %s scopeType all must not set scopeRef", ErrInvalidPayload, owner)
		}
		return nil
	case "group":
		return checkRefOrTarget(owner, "group", scopeRef, scopeTargetName, groupRefs)
	case "tag":
		return checkRefOrTarget(owner, "tag", scopeRef, scopeTargetName, tagRefs)
	case "server":
		return checkRefOrTarget(owner, "server", scopeRef, scopeTargetName, serverRefs)
	default:
		return fmt.Errorf("%w: %s invalid scopeType %q", ErrInvalidPayload, owner, scopeType)
	}
}

func checkRefOrTarget(owner, kind string, ref, targetName *string, allowed map[string]struct{}) error {
	if ref != nil && strings.TrimSpace(*ref) != "" {
		if _, ok := allowed[*ref]; !ok {
			return fmt.Errorf("%w: %s references missing %s %q", ErrInvalidPayload, owner, kind, *ref)
		}
		return nil
	}
	if targetName != nil && strings.TrimSpace(*targetName) != "" {
		return nil
	}
	return fmt.Errorf("%w: %s requires %s scopeRef", ErrInvalidPayload, owner, kind)
}

func validateAlertRoutingRules(rules []AlertRoutingRuleEntry, groupRefs, channelRefs map[string]struct{}) error {
	seen := make(map[string]struct{}, len(rules))
	for _, r := range rules {
		if err := registerRef(seen, "alert routing rule", r.Ref); err != nil {
			return err
		}
		if strings.TrimSpace(r.Name) == "" {
			return fmt.Errorf("%w: alert routing rule %q name must not be empty", ErrInvalidPayload, r.Ref)
		}
		if r.Priority < 0 || r.Priority > 10000 {
			return fmt.Errorf("%w: alert routing rule %q priority out of bounds", ErrInvalidPayload, r.Ref)
		}
		if _, ok := channelRefs[r.ChannelRef]; !ok {
			return fmt.Errorf("%w: alert routing rule %q references unknown channelRef %q", ErrInvalidPayload, r.Ref, r.ChannelRef)
		}
		if r.GroupRef != nil && *r.GroupRef != "" {
			if _, ok := groupRefs[*r.GroupRef]; !ok {
				return fmt.Errorf("%w: alert routing rule %q references unknown groupRef %q", ErrInvalidPayload, r.Ref, *r.GroupRef)
			}
		}
		for _, sev := range r.Severities {
			switch sev {
			case "info", "warning", "critical":
			default:
				return fmt.Errorf("%w: alert routing rule %q invalid severity %q", ErrInvalidPayload, r.Ref, sev)
			}
		}
	}
	return nil
}
