package storage

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"suar/internal/database"
)

const (
	defaultCommandTimeout = 10 * time.Second
	defaultCommandMaxByte = 256 << 10
	maxSMARTDevices       = 32

	sudoersHint = "permission denied; configure read-only /etc/sudoers.d/suar-storage for non-root polling"

	cmdReadMdstat   = "cat /proc/mdstat"
	cmdCheckZpool   = "command -v zpool"
	cmdZpoolList    = "zpool list -Hp -o name,size,alloc,free,cap,frag,health"
	cmdZpoolListSu  = "sudo -n zpool list -Hp -o name,size,alloc,free,cap,frag,health"
	cmdZpoolStatus  = "zpool status"
	cmdZpoolStatSu  = "sudo -n zpool status"
	cmdListBlock    = "lsblk -dn -o NAME,TYPE,TRAN"
	cmdListSysBlock = "ls /sys/block"
	cmdCheckSmart   = "command -v smartctl"
	cmdCheckNVMe    = "command -v nvme"
)

var allowedDevicePathRE = regexp.MustCompile(`^/dev/(sd[a-z]+|hd[a-z]+|nvme[0-9]+n[0-9]+|sg[0-9]+)$`)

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

// Collector gathers ZFS, mdadm, and SMART/NVMe telemetry over one SSH session per server.
type Collector struct {
	open    SessionOpener
	timeout time.Duration
	maxByte int
	now     func() time.Time
}

// CollectorOptions configures a Collector.
type CollectorOptions struct {
	Open     SessionOpener
	Timeout  time.Duration
	MaxBytes int
	Now      func() time.Time
}

// NewCollector constructs a Collector with safe defaults.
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
		timeout: timeout,
		maxByte: maxByte,
		now:     nowFn,
	}
}

// IsAllowedDevicePath validates a candidate block device path against the strict
// read-only allowlist to prevent command injection from untrusted host output.
func IsAllowedDevicePath(path string) bool {
	return allowedDevicePathRE.MatchString(path)
}

// CollectServer opens one SSH session to serverID and collects mdadm, ZFS, and
// SMART/NVMe snapshots. Subsystem errors are isolated and recorded inside the
// returned snapshot; SSH session open failures return an error so callers do
// not overwrite the last healthy snapshot.
func (c *Collector) CollectServer(ctx context.Context, serverID int64) (database.ServerStorageSnapshot, error) {
	if c == nil || c.open == nil {
		return database.ServerStorageSnapshot{}, errors.New("storage collector session opener is nil")
	}
	sess, err := c.open(ctx, serverID)
	if err != nil {
		return database.ServerStorageSnapshot{}, err
	}
	defer func() { _ = sess.Close() }()

	payload := SnapshotPayload{
		SchemaVersion: SchemaVersion,
		Mdadm:         c.collectMdadm(ctx, sess),
		ZFS:           c.collectZFS(ctx, sess),
		SMART:         c.collectSMART(ctx, sess),
	}

	summary := SummarizeSnapshot(payload)
	rawPayload, err := json.Marshal(payload)
	if err != nil {
		return database.ServerStorageSnapshot{}, fmt.Errorf("marshal storage snapshot payload: %w", err)
	}

	return database.ServerStorageSnapshot{
		ServerID:           serverID,
		OverallStatus:      string(summary.OverallStatus),
		ZFSCapability:      string(payload.ZFS.Capability),
		MdadmCapability:    string(payload.Mdadm.Capability),
		SMARTCapability:    string(payload.SMART.Capability),
		ZFSPoolCount:       summary.ZFSPoolCount,
		ZFSDegradedCount:   summary.ZFSDegradedCount,
		MdadmArrayCount:    summary.MdadmArrayCount,
		MdadmDegradedCount: summary.MdadmDegradedCount,
		SMARTDeviceCount:   summary.SMARTDeviceCount,
		SMARTFailingCount:  summary.SMARTFailingCount,
		SMARTStandbyCount:  summary.SMARTStandbyCount,
		Payload:            rawPayload,
		ErrorSummary:       buildErrorSummary(payload),
		CollectedAt:        c.now().UTC(),
	}, nil
}

func (c *Collector) run(ctx context.Context, sess Session, cmd string) (CommandResult, error) {
	return sess.Run(ctx, cmd, c.timeout, c.maxByte)
}

func (c *Collector) collectMdadm(ctx context.Context, sess Session) MdadmSection {
	res, err := c.run(ctx, sess, cmdReadMdstat)
	if err != nil {
		return MdadmSection{Capability: CapabilityError, Error: err.Error(), Arrays: []MdadmArray{}}
	}
	if res.ExitCode != 0 {
		capState := ClassifyCapabilityError(res.Stderr+"\n"+res.Stdout, res.ExitCode)
		if capState == CapabilityUnsupported {
			return MdadmSection{Capability: CapabilityUnsupported, Arrays: []MdadmArray{}}
		}
		return MdadmSection{Capability: capState, Error: firstNonEmpty(res.Stderr, res.Stdout), Arrays: []MdadmArray{}}
	}
	arrays, parseErr := ParseProcMdstat(res.Stdout)
	if parseErr != nil {
		return MdadmSection{Capability: CapabilityError, Error: parseErr.Error(), Arrays: []MdadmArray{}}
	}
	if len(arrays) == 0 {
		return MdadmSection{Capability: CapabilityUnsupported, Arrays: []MdadmArray{}}
	}
	return MdadmSection{Capability: CapabilityAvailable, Arrays: arrays}
}

func (c *Collector) collectZFS(ctx context.Context, sess Session) ZFSSection {
	chk, err := c.run(ctx, sess, cmdCheckZpool)
	if err != nil || chk.ExitCode != 0 || strings.TrimSpace(chk.Stdout) == "" {
		return ZFSSection{Capability: CapabilityUnsupported, Pools: []ZFSPool{}}
	}

	useSudo := false
	listRes, err := c.run(ctx, sess, cmdZpoolList)
	if err != nil {
		return ZFSSection{Capability: CapabilityError, Error: err.Error(), Pools: []ZFSPool{}}
	}
	if listRes.ExitCode != 0 {
		capState := ClassifyCapabilityError(listRes.Stderr+"\n"+listRes.Stdout, listRes.ExitCode)
		if capState == CapabilityUnsupported {
			return ZFSSection{Capability: CapabilityUnsupported, Pools: []ZFSPool{}}
		}
		if capState == CapabilityPermissionDenied {
			useSudo = true
			listRes, err = c.run(ctx, sess, cmdZpoolListSu)
			if err != nil {
				return ZFSSection{Capability: CapabilityError, Error: err.Error(), Pools: []ZFSPool{}}
			}
			if listRes.ExitCode != 0 {
				retryCap := ClassifyCapabilityError(listRes.Stderr+"\n"+listRes.Stdout, listRes.ExitCode)
				if retryCap == CapabilityUnsupported {
					return ZFSSection{Capability: CapabilityUnsupported, Pools: []ZFSPool{}}
				}
				if retryCap == CapabilityPermissionDenied {
					return ZFSSection{Capability: CapabilityPermissionDenied, Error: sudoersHint, Pools: []ZFSPool{}}
				}
				return ZFSSection{Capability: retryCap, Error: firstNonEmpty(listRes.Stderr, listRes.Stdout), Pools: []ZFSPool{}}
			}
		} else {
			return ZFSSection{Capability: capState, Error: firstNonEmpty(listRes.Stderr, listRes.Stdout), Pools: []ZFSPool{}}
		}
	}

	trimmedList := strings.TrimSpace(listRes.Stdout)
	if trimmedList == "" || strings.Contains(strings.ToLower(trimmedList), "no pools available") {
		return ZFSSection{Capability: CapabilityUnsupported, Pools: []ZFSPool{}}
	}

	statusCmd := cmdZpoolStatus
	if useSudo {
		statusCmd = cmdZpoolStatSu
	}
	statusOut := ""
	if statusRes, sErr := c.run(ctx, sess, statusCmd); sErr == nil && statusRes.ExitCode == 0 {
		statusOut = statusRes.Stdout
	}

	pools, parseErr := ParseZpoolListAndStatus(listRes.Stdout, statusOut)
	if parseErr != nil {
		return ZFSSection{Capability: CapabilityError, Error: parseErr.Error(), Pools: []ZFSPool{}}
	}
	if len(pools) == 0 {
		return ZFSSection{Capability: CapabilityUnsupported, Pools: []ZFSPool{}}
	}
	return ZFSSection{Capability: CapabilityAvailable, Pools: pools}
}

func (c *Collector) collectSMART(ctx context.Context, sess Session) SMARTSection {
	disks := c.discoverPhysicalDisks(ctx, sess)
	if len(disks) == 0 {
		return SMARTSection{Capability: CapabilityUnsupported, Devices: []SMARTDevice{}}
	}

	hasSmartctl := c.commandExists(ctx, sess, cmdCheckSmart)
	hasNVMe := c.commandExists(ctx, sess, cmdCheckNVMe)
	if !hasSmartctl && !hasNVMe {
		return SMARTSection{Capability: CapabilityUnsupported, Devices: []SMARTDevice{}}
	}

	devices := make([]SMARTDevice, 0, len(disks))
	legacyTextMode := false
	useSudo := false
	unavailableCount := 0
	errorMsg := ""

	for _, devPath := range disks {
		if hasSmartctl {
			dev, capState, newLegacy, newSudo, msg := c.probeSmartctl(ctx, sess, devPath, legacyTextMode, useSudo)
			legacyTextMode = newLegacy
			useSudo = newSudo
			switch capState {
			case CapabilityPermissionDenied:
				return SMARTSection{Capability: CapabilityPermissionDenied, Error: sudoersHint, Devices: devices}
			case CapabilityUnsupported:
				unavailableCount++
			case CapabilityAvailable:
				devices = append(devices, dev)
			default:
				if errorMsg == "" {
					errorMsg = msg
				}
			}
			continue
		}
		if hasNVMe && strings.HasPrefix(devPath, "/dev/nvme") {
			dev, capState, newSudo, msg := c.probeNVMe(ctx, sess, devPath, useSudo)
			useSudo = newSudo
			switch capState {
			case CapabilityPermissionDenied:
				return SMARTSection{Capability: CapabilityPermissionDenied, Error: sudoersHint, Devices: devices}
			case CapabilityUnsupported:
				unavailableCount++
			case CapabilityAvailable:
				devices = append(devices, dev)
			default:
				if errorMsg == "" {
					errorMsg = msg
				}
			}
		} else {
			unavailableCount++
		}
	}

	if len(devices) > 0 {
		return SMARTSection{Capability: CapabilityAvailable, Error: errorMsg, Devices: devices}
	}
	if unavailableCount == len(disks) {
		return SMARTSection{Capability: CapabilityUnsupported, Devices: []SMARTDevice{}}
	}
	return SMARTSection{Capability: CapabilityError, Error: errorMsg, Devices: []SMARTDevice{}}
}

func (c *Collector) commandExists(ctx context.Context, sess Session, cmd string) bool {
	res, err := c.run(ctx, sess, cmd)
	return err == nil && res.ExitCode == 0 && strings.TrimSpace(res.Stdout) != ""
}

func (c *Collector) discoverPhysicalDisks(ctx context.Context, sess Session) []string {
	var candidates []string
	res, err := c.run(ctx, sess, cmdListBlock)
	if err == nil && res.ExitCode == 0 && strings.TrimSpace(res.Stdout) != "" {
		for _, line := range strings.Split(strings.ReplaceAll(res.Stdout, "\r\n", "\n"), "\n") {
			fields := strings.Fields(line)
			if len(fields) < 2 {
				continue
			}
			name := fields[0]
			devType := strings.ToLower(fields[1])
			tran := ""
			if len(fields) >= 3 {
				tran = strings.ToLower(fields[2])
			}
			if devType != "disk" || tran == "virtio" || isVirtualDiskName(name) {
				continue
			}
			candidates = append(candidates, "/dev/"+name)
		}
	} else {
		fb, fbErr := c.run(ctx, sess, cmdListSysBlock)
		if fbErr != nil || fb.ExitCode != 0 {
			return nil
		}
		for _, tok := range strings.Fields(fb.Stdout) {
			if isVirtualDiskName(tok) {
				continue
			}
			candidates = append(candidates, "/dev/"+tok)
		}
	}

	seen := make(map[string]struct{}, len(candidates))
	out := make([]string, 0, len(candidates))
	for _, path := range candidates {
		if !IsAllowedDevicePath(path) {
			continue
		}
		if _, exists := seen[path]; exists {
			continue
		}
		seen[path] = struct{}{}
		out = append(out, path)
	}
	sort.Strings(out)
	if len(out) > maxSMARTDevices {
		out = out[:maxSMARTDevices]
	}
	return out
}

func isVirtualDiskName(name string) bool {
	n := strings.ToLower(strings.TrimSpace(name))
	for _, prefix := range []string{"vd", "xvd", "loop", "ram", "zram", "dm-", "md", "sr", "fd"} {
		if strings.HasPrefix(n, prefix) {
			return true
		}
	}
	return false
}

func smartctlCommand(devPath string, legacyText, useSudo bool) string {
	prefix := ""
	if useSudo {
		prefix = "sudo -n "
	}
	if legacyText {
		return prefix + "smartctl -n standby -H -A -i " + devPath
	}
	return prefix + "smartctl -j -n standby -H -A -i " + devPath
}

func (c *Collector) probeSmartctl(ctx context.Context, sess Session, devPath string, legacyText, useSudo bool) (SMARTDevice, CapabilityState, bool, bool, string) {
	res, err := c.run(ctx, sess, smartctlCommand(devPath, legacyText, useSudo))
	if err != nil {
		return SMARTDevice{}, CapabilityError, legacyText, useSudo, err.Error()
	}

	combined := res.Stderr + "\n" + res.Stdout
	lowerCombined := strings.ToLower(combined)

	if !legacyText && (strings.Contains(lowerCombined, "unrecognized option") || strings.Contains(lowerCombined, "invalid option")) {
		legacyText = true
		res, err = c.run(ctx, sess, smartctlCommand(devPath, legacyText, useSudo))
		if err != nil {
			return SMARTDevice{}, CapabilityError, legacyText, useSudo, err.Error()
		}
		combined = res.Stderr + "\n" + res.Stdout
	}

	if res.ExitCode != 0 {
		capState := ClassifyCapabilityError(combined, res.ExitCode)
		if capState == CapabilityPermissionDenied && !useSudo {
			useSudo = true
			res, err = c.run(ctx, sess, smartctlCommand(devPath, legacyText, useSudo))
			if err != nil {
				return SMARTDevice{}, CapabilityError, legacyText, useSudo, err.Error()
			}
			combined = res.Stderr + "\n" + res.Stdout
			if res.ExitCode != 0 {
				retryCap := ClassifyCapabilityError(combined, res.ExitCode)
				if retryCap == CapabilityPermissionDenied {
					return SMARTDevice{}, CapabilityPermissionDenied, legacyText, useSudo, sudoersHint
				}
				if retryCap == CapabilityUnsupported {
					return SMARTDevice{}, CapabilityUnsupported, legacyText, useSudo, ""
				}
			}
		} else if capState == CapabilityPermissionDenied {
			return SMARTDevice{}, CapabilityPermissionDenied, legacyText, useSudo, sudoersHint
		} else if capState == CapabilityUnsupported {
			return SMARTDevice{}, CapabilityUnsupported, legacyText, useSudo, ""
		}
	}

	dev, parseErr := ParseSmartctlAuto(devPath, []byte(res.Stdout), res.ExitCode)
	if parseErr != nil {
		return SMARTDevice{}, CapabilityError, legacyText, useSudo, parseErr.Error()
	}
	return dev, CapabilityAvailable, legacyText, useSudo, ""
}

func nvmeCommand(devPath string, useJSON, useSudo bool) string {
	prefix := ""
	if useSudo {
		prefix = "sudo -n "
	}
	if useJSON {
		return prefix + "nvme smart-log " + devPath + " -o json"
	}
	return prefix + "nvme smart-log " + devPath
}

func (c *Collector) probeNVMe(ctx context.Context, sess Session, devPath string, useSudo bool) (SMARTDevice, CapabilityState, bool, string) {
	useJSON := true
	res, err := c.run(ctx, sess, nvmeCommand(devPath, useJSON, useSudo))
	if err != nil {
		return SMARTDevice{}, CapabilityError, useSudo, err.Error()
	}
	combined := res.Stderr + "\n" + res.Stdout
	lowerCombined := strings.ToLower(combined)

	if strings.Contains(lowerCombined, "unrecognized option") || strings.Contains(lowerCombined, "invalid option") {
		useJSON = false
		res, err = c.run(ctx, sess, nvmeCommand(devPath, useJSON, useSudo))
		if err != nil {
			return SMARTDevice{}, CapabilityError, useSudo, err.Error()
		}
		combined = res.Stderr + "\n" + res.Stdout
	}

	if res.ExitCode != 0 {
		capState := ClassifyCapabilityError(combined, res.ExitCode)
		if capState == CapabilityPermissionDenied && !useSudo {
			useSudo = true
			res, err = c.run(ctx, sess, nvmeCommand(devPath, useJSON, useSudo))
			if err != nil {
				return SMARTDevice{}, CapabilityError, useSudo, err.Error()
			}
			combined = res.Stderr + "\n" + res.Stdout
			if res.ExitCode != 0 {
				retryCap := ClassifyCapabilityError(combined, res.ExitCode)
				if retryCap == CapabilityPermissionDenied {
					return SMARTDevice{}, CapabilityPermissionDenied, useSudo, sudoersHint
				}
				if retryCap == CapabilityUnsupported {
					return SMARTDevice{}, CapabilityUnsupported, useSudo, ""
				}
			}
		} else if capState == CapabilityPermissionDenied {
			return SMARTDevice{}, CapabilityPermissionDenied, useSudo, sudoersHint
		} else if capState == CapabilityUnsupported {
			return SMARTDevice{}, CapabilityUnsupported, useSudo, ""
		}
	}

	dev, parseErr := ParseNVMeSmartLog(devPath, []byte(res.Stdout))
	if parseErr != nil {
		return SMARTDevice{}, CapabilityError, useSudo, parseErr.Error()
	}
	return dev, CapabilityAvailable, useSudo, ""
}

func buildErrorSummary(p SnapshotPayload) string {
	parts := make([]string, 0, 3)
	if p.ZFS.Error != "" {
		parts = append(parts, "zfs: "+p.ZFS.Error)
	}
	if p.Mdadm.Error != "" {
		parts = append(parts, "mdadm: "+p.Mdadm.Error)
	}
	if p.SMART.Error != "" {
		parts = append(parts, "smart: "+p.SMART.Error)
	}
	return sanitizeStorageErrorSummary(strings.Join(parts, "; "))
}

func sanitizeStorageErrorSummary(raw string) string {
	s := strings.Join(strings.Fields(raw), " ")
	const maxBytes = 512
	if len(s) <= maxBytes {
		return s
	}
	cut := maxBytes - 3
	for cut > 0 && (s[cut]&0xC0) == 0x80 {
		cut--
	}
	return s[:cut] + "..."
}

func firstNonEmpty(a, b string) string {
	if s := strings.TrimSpace(a); s != "" {
		return s
	}
	return strings.TrimSpace(b)
}
