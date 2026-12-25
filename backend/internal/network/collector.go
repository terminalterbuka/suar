package network

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"suar/internal/database"
)

const (
	defaultCommandTimeout = 10 * time.Second
	defaultCommandMaxByte = 512 << 10
	maxErrorSummaryBytes  = 512

	networkSudoersHint = "permission denied; configure read-only /etc/sudoers.d/suar-network for non-root polling"

	cmdCheckSS         = "command -v ss"
	cmdSSNoHeader      = "ss -tulnpH 2>&1"
	cmdSSWithHeader    = "ss -tulnp 2>&1"
	cmdSSSudo          = "sudo -n ss -tulnp 2>&1"
	cmdCheckNetstat    = "command -v netstat"
	cmdNetstatProc     = "netstat -tulnp 2>&1"
	cmdNetstatNoProc   = "netstat -tuln 2>&1"
	cmdCheckUFW        = "command -v ufw"
	cmdUFWStatus       = "ufw status verbose 2>&1"
	cmdUFWStatusSudo   = "sudo -n ufw status verbose 2>&1"
	cmdCheckFirewalld  = "command -v firewall-cmd"
	cmdFirewalldState  = "firewall-cmd --state 2>&1"
	cmdFirewalldStateS = "sudo -n firewall-cmd --state 2>&1"
	cmdFirewalldList   = "firewall-cmd --list-all 2>&1"
	cmdFirewalldListS  = "sudo -n firewall-cmd --list-all 2>&1"
	cmdCheckNft        = "command -v nft"
	cmdCheckSystemctl  = "command -v systemctl"
	cmdNftActive       = "systemctl is-active nftables 2>&1"
	cmdNftRuleset      = "nft list ruleset 2>&1"
	cmdNftRulesetSudo  = "sudo -n nft list ruleset 2>&1"
	cmdCheckIptables   = "command -v iptables"
	cmdIptablesInput   = "iptables -S INPUT 2>&1"
	cmdIptablesInputS  = "sudo -n iptables -S INPUT 2>&1"
)

// CommandResult captures stdout, stderr tail, and exit status from one remote command.
type CommandResult struct {
	Stdout   string
	Stderr   string
	ExitCode int
}

// Session executes bounded read-only commands over an open SSH runtime session.
type Session interface {
	Run(ctx context.Context, cmd string, timeout time.Duration, maxBytes int) (CommandResult, error)
	Close() error
}

// SessionOpener opens a single authenticated SSH session (including any jump hosts).
type SessionOpener func(ctx context.Context, serverID int64) (Session, error)

// Store is the persistence contract required by Collector and Scheduler.
type Store interface {
	ListServerIDsDueForNetworkPoll(ctx context.Context, staleBefore time.Time, limit int) ([]int64, error)
	UpsertServerNetworkSnapshot(ctx context.Context, snap database.ServerNetworkSnapshotRecord) error
	GetServerNetworkBaseline(ctx context.Context, serverID int64) (*database.ServerNetworkBaselineRecord, error)
	InitializeServerNetworkBaselineIfUnset(ctx context.Context, serverID int64, entries []database.NetworkBaselineEntry) (bool, error)
}

// SQLStore adapts *sql.DB to Store using static SQL helpers from internal/database.
type SQLStore struct {
	DB *sql.DB
}

func (s SQLStore) ListServerIDsDueForNetworkPoll(ctx context.Context, staleBefore time.Time, limit int) ([]int64, error) {
	return database.ListServerIDsDueForNetworkPoll(ctx, s.DB, staleBefore, limit)
}

func (s SQLStore) UpsertServerNetworkSnapshot(ctx context.Context, snap database.ServerNetworkSnapshotRecord) error {
	return database.UpsertServerNetworkSnapshot(ctx, s.DB, snap)
}

func (s SQLStore) GetServerNetworkBaseline(ctx context.Context, serverID int64) (*database.ServerNetworkBaselineRecord, error) {
	return database.GetServerNetworkBaseline(ctx, s.DB, serverID)
}

func (s SQLStore) InitializeServerNetworkBaselineIfUnset(ctx context.Context, serverID int64, entries []database.NetworkBaselineEntry) (bool, error) {
	return database.InitializeServerNetworkBaselineIfUnset(ctx, s.DB, serverID, entries)
}

// CollectedResult carries the persisted snapshot record and decoded payload.
type CollectedResult struct {
	ServerID    int64
	Snapshot    database.ServerNetworkSnapshotRecord
	Payload     SnapshotPayload
	CollectedAt time.Time
}

// Collector gathers listening socket exposure and host firewall state over a
// single read-only SSH session per server.
type Collector struct {
	open    SessionOpener
	store   Store
	timeout time.Duration
	maxByte int
	now     func() time.Time
}

// CollectorOptions configures a Collector.
type CollectorOptions struct {
	Open     SessionOpener
	Store    Store
	Timeout  time.Duration
	MaxBytes int
	Now      func() time.Time
}

// NewCollector builds a Collector with safe timeout/output defaults.
func NewCollector(opts CollectorOptions) *Collector {
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = defaultCommandTimeout
	}
	maxByte := opts.MaxBytes
	if maxByte <= 0 {
		maxByte = defaultCommandMaxByte
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	return &Collector{
		open:    opts.Open,
		store:   opts.Store,
		timeout: timeout,
		maxByte: maxByte,
		now:     nowFn,
	}
}

// CollectServer opens one SSH session, collects listening sockets and firewall
// state, atomically initializes the baseline on the first valid scan (handling
// concurrent race re-reads), and persists the evaluated snapshot.
func (c *Collector) CollectServer(ctx context.Context, serverID int64) (*CollectedResult, error) {
	if c == nil || c.open == nil {
		return nil, errors.New("network collector session opener is nil")
	}
	if c.store == nil {
		return nil, errors.New("network collector store is nil")
	}

	baselineRec, err := c.store.GetServerNetworkBaseline(ctx, serverID)
	if err != nil {
		return nil, err
	}

	sess, err := c.open(ctx, serverID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = sess.Close() }()

	sockets, socketsCap, processAttr, sockErr := c.collectSockets(ctx, sess)
	fw := c.collectFirewall(ctx, sess)

	errSummary := sanitizeErrorSummary(sockErr)
	baseEntries := fromDBBaselineEntries(baselineRec.Entries)
	evaluated := EvaluateSnapshot(sockets, socketsCap, processAttr, fw, baseEntries, baselineRec.Initialized, errSummary)

	if !baselineRec.Initialized && evaluated.SocketsCapability == CapabilityAvailable {
		dbEntries := toDBBaselineEntries(evaluated.AutoBaselineToSave)
		initNow, initErr := c.store.InitializeServerNetworkBaselineIfUnset(ctx, serverID, dbEntries)
		if initErr != nil {
			return nil, initErr
		}
		if !initNow {
			// Another concurrent scan or manual update initialized the baseline first;
			// reload the winning baseline so drift and status match the persisted truth.
			winning, reloadErr := c.store.GetServerNetworkBaseline(ctx, serverID)
			if reloadErr != nil {
				return nil, reloadErr
			}
			evaluated = EvaluateSnapshot(sockets, socketsCap, processAttr, fw, fromDBBaselineEntries(winning.Entries), winning.Initialized, errSummary)
		}
	}

	rawPayload, err := json.Marshal(evaluated.Payload)
	if err != nil {
		return nil, fmt.Errorf("marshal network snapshot payload: %w", err)
	}

	collectedAt := c.now().UTC()
	record := database.ServerNetworkSnapshotRecord{
		ServerID:              serverID,
		OverallStatus:         string(evaluated.OverallStatus),
		SocketsCapability:     string(evaluated.SocketsCapability),
		FirewallCapability:    string(evaluated.FirewallCapability),
		FirewallBackend:       string(evaluated.FirewallBackend),
		FirewallStatus:        string(evaluated.FirewallStatus),
		TotalListeningCount:   evaluated.TotalListeningCount,
		WildcardPortCount:     evaluated.WildcardPortCount,
		PublicPortCount:       evaluated.PublicPortCount,
		PrivatePortCount:      evaluated.PrivatePortCount,
		LoopbackPortCount:     evaluated.LoopbackPortCount,
		DriftPortCount:        evaluated.DriftPortCount,
		SensitiveExposedCount: evaluated.SensitiveExposedCount,
		ErrorSummary:          evaluated.ErrorSummary,
		PayloadJSON:           rawPayload,
		CollectedAt:           collectedAt,
	}
	if err := c.store.UpsertServerNetworkSnapshot(ctx, record); err != nil {
		return nil, err
	}

	return &CollectedResult{
		ServerID:    serverID,
		Snapshot:    record,
		Payload:     evaluated.Payload,
		CollectedAt: collectedAt,
	}, nil
}

func (c *Collector) run(ctx context.Context, sess Session, cmd string) (CommandResult, error) {
	return sess.Run(ctx, cmd, c.timeout, c.maxByte)
}

func (c *Collector) commandExists(ctx context.Context, sess Session, cmd string) bool {
	res, err := c.run(ctx, sess, cmd)
	return err == nil && res.ExitCode == 0 && strings.TrimSpace(res.Stdout) != ""
}

func (c *Collector) collectSockets(ctx context.Context, sess Session) ([]ListeningSocket, CapabilityState, bool, string) {
	if c.commandExists(ctx, sess, cmdCheckSS) {
		res, err := c.run(ctx, sess, cmdSSNoHeader)
		if err != nil {
			return nil, CapabilityError, false, err.Error()
		}
		if res.ExitCode != 0 {
			res, err = c.run(ctx, sess, cmdSSWithHeader)
			if err != nil {
				return nil, CapabilityError, false, err.Error()
			}
		}
		if res.ExitCode != 0 {
			combined := res.Stdout + "\n" + res.Stderr
			if isPermissionDeniedOutput(combined) {
				return nil, CapabilityPermissionDenied, false, networkSudoersHint
			}
			return nil, CapabilityError, false, firstNonEmpty(res.Stderr, res.Stdout, "ss command failed")
		}
		sockets, processAttr := ParseSSOutput(res.Stdout)
		if !processAttr {
			// Single non-blocking sudo -n attempt for process attribution only;
			// failure never degrades non-root socket visibility.
			if sudoRes, sudoErr := c.run(ctx, sess, cmdSSSudo); sudoErr == nil && sudoRes.ExitCode == 0 && !isPermissionDeniedOutput(sudoRes.Stdout) {
				sudoSocks, sudoAttr := ParseSSOutput(sudoRes.Stdout)
				if sudoAttr && len(sudoSocks) > 0 {
					return sudoSocks, CapabilityAvailable, true, ""
				}
			}
		}
		return sockets, CapabilityAvailable, processAttr, ""
	}

	if c.commandExists(ctx, sess, cmdCheckNetstat) {
		res, err := c.run(ctx, sess, cmdNetstatProc)
		if err != nil {
			return nil, CapabilityError, false, err.Error()
		}
		if res.ExitCode != 0 {
			res, err = c.run(ctx, sess, cmdNetstatNoProc)
			if err != nil {
				return nil, CapabilityError, false, err.Error()
			}
		}
		if res.ExitCode != 0 {
			combined := res.Stdout + "\n" + res.Stderr
			if isPermissionDeniedOutput(combined) {
				return nil, CapabilityPermissionDenied, false, networkSudoersHint
			}
			return nil, CapabilityError, false, firstNonEmpty(res.Stderr, res.Stdout, "netstat command failed")
		}
		sockets, processAttr := ParseNetstatOutput(res.Stdout)
		return sockets, CapabilityAvailable, processAttr, ""
	}

	return nil, CapabilityUnsupported, false, ""
}

func (c *Collector) collectFirewall(ctx context.Context, sess Session) FirewallInfo {
	if c.commandExists(ctx, sess, cmdCheckUFW) {
		return c.collectUFW(ctx, sess)
	}
	if c.commandExists(ctx, sess, cmdCheckFirewalld) {
		return c.collectFirewalld(ctx, sess)
	}
	if c.commandExists(ctx, sess, cmdCheckNft) {
		return c.collectNftables(ctx, sess)
	}
	if c.commandExists(ctx, sess, cmdCheckIptables) {
		return c.collectIptables(ctx, sess)
	}
	return FirewallInfo{
		Capability: CapabilityUnsupported,
		Backend:    FirewallBackendNone,
		Status:     FirewallStatusUnsupported,
	}
}

func (c *Collector) collectUFW(ctx context.Context, sess Session) FirewallInfo {
	res, err := c.run(ctx, sess, cmdUFWStatus)
	if err != nil {
		return FirewallInfo{Capability: CapabilityError, Backend: FirewallBackendUFW, Status: FirewallStatusError, Detail: sanitizeErrorSummary(err.Error())}
	}
	info := ParseUFWStatus(res.Stdout+"\n"+res.Stderr, res.ExitCode != 0)
	if info.Capability == CapabilityPermissionDenied {
		sudoRes, sudoErr := c.run(ctx, sess, cmdUFWStatusSudo)
		if sudoErr == nil {
			info = ParseUFWStatus(sudoRes.Stdout+"\n"+sudoRes.Stderr, sudoRes.ExitCode != 0)
		}
		if info.Capability == CapabilityPermissionDenied {
			info.Detail = networkSudoersHint
		}
	}
	return info
}

func (c *Collector) collectFirewalld(ctx context.Context, sess Session) FirewallInfo {
	useSudo := false
	stateRes, err := c.run(ctx, sess, cmdFirewalldState)
	if err != nil {
		return FirewallInfo{Capability: CapabilityError, Backend: FirewallBackendFirewalld, Status: FirewallStatusError, Detail: sanitizeErrorSummary(err.Error())}
	}
	info := ParseFirewalldStatus(stateRes.Stdout, "", stateRes.ExitCode != 0)
	if isPermissionDeniedOutput(stateRes.Stdout + "\n" + stateRes.Stderr) {
		useSudo = true
		sudoState, sudoErr := c.run(ctx, sess, cmdFirewalldStateS)
		if sudoErr == nil {
			stateRes = sudoState
			info = ParseFirewalldStatus(stateRes.Stdout, "", stateRes.ExitCode != 0)
		}
		if isPermissionDeniedOutput(stateRes.Stdout + "\n" + stateRes.Stderr) {
			return FirewallInfo{Capability: CapabilityPermissionDenied, Backend: FirewallBackendFirewalld, Status: FirewallStatusPermissionDenied, Detail: networkSudoersHint}
		}
	}
	if info.Status == FirewallStatusActive {
		listCmd := cmdFirewalldList
		if useSudo {
			listCmd = cmdFirewalldListS
		}
		listRes, lErr := c.run(ctx, sess, listCmd)
		if lErr == nil && listRes.ExitCode == 0 {
			return ParseFirewalldStatus(stateRes.Stdout, listRes.Stdout, false)
		}
		if lErr == nil && !useSudo && isPermissionDeniedOutput(listRes.Stdout+"\n"+listRes.Stderr) {
			if sudoList, slErr := c.run(ctx, sess, cmdFirewalldListS); slErr == nil && sudoList.ExitCode == 0 {
				return ParseFirewalldStatus(stateRes.Stdout, sudoList.Stdout, false)
			}
		}
	}
	return info
}

func (c *Collector) collectNftables(ctx context.Context, sess Session) FirewallInfo {
	activeOut := ""
	if c.commandExists(ctx, sess, cmdCheckSystemctl) {
		if actRes, err := c.run(ctx, sess, cmdNftActive); err == nil {
			activeOut = actRes.Stdout
		}
	}
	res, err := c.run(ctx, sess, cmdNftRuleset)
	if err != nil {
		return FirewallInfo{Capability: CapabilityError, Backend: FirewallBackendNftables, Status: FirewallStatusError, Detail: sanitizeErrorSummary(err.Error())}
	}
	info := ParseNftablesStatus(activeOut, res.Stdout+"\n"+res.Stderr, res.ExitCode != 0)
	if info.Capability == CapabilityPermissionDenied {
		sudoRes, sudoErr := c.run(ctx, sess, cmdNftRulesetSudo)
		if sudoErr == nil {
			info = ParseNftablesStatus(activeOut, sudoRes.Stdout+"\n"+sudoRes.Stderr, sudoRes.ExitCode != 0)
		}
		if info.Capability == CapabilityPermissionDenied {
			info.Detail = networkSudoersHint
		}
	}
	return info
}

func (c *Collector) collectIptables(ctx context.Context, sess Session) FirewallInfo {
	res, err := c.run(ctx, sess, cmdIptablesInput)
	if err != nil {
		return FirewallInfo{Capability: CapabilityError, Backend: FirewallBackendIptables, Status: FirewallStatusError, Detail: sanitizeErrorSummary(err.Error())}
	}
	info := ParseIptablesStatus(res.Stdout+"\n"+res.Stderr, res.ExitCode != 0)
	if info.Capability == CapabilityPermissionDenied {
		sudoRes, sudoErr := c.run(ctx, sess, cmdIptablesInputS)
		if sudoErr == nil {
			info = ParseIptablesStatus(sudoRes.Stdout+"\n"+sudoRes.Stderr, sudoRes.ExitCode != 0)
		}
		if info.Capability == CapabilityPermissionDenied {
			info.Detail = networkSudoersHint
		}
	}
	return info
}

func toDBBaselineEntries(in []BaselineEntry) []database.NetworkBaselineEntry {
	if len(in) == 0 {
		return nil
	}
	out := make([]database.NetworkBaselineEntry, len(in))
	for i, e := range in {
		out[i] = database.NetworkBaselineEntry{Protocol: e.Protocol, Port: e.Port, Note: e.Note}
	}
	return out
}

func fromDBBaselineEntries(in []database.NetworkBaselineEntry) []BaselineEntry {
	if len(in) == 0 {
		return nil
	}
	out := make([]BaselineEntry, len(in))
	for i, e := range in {
		out[i] = BaselineEntry{Protocol: e.Protocol, Port: e.Port, Note: e.Note}
	}
	return out
}

func sanitizeErrorSummary(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	if len(s) > maxErrorSummaryBytes {
		return s[:maxErrorSummaryBytes]
	}
	return s
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if t := strings.TrimSpace(v); t != "" {
			return t
		}
	}
	return ""
}
