package monitoring

import (
	"bytes"
	"context"
	"errors"
	"strings"

	"suar/internal/server"
)

type inodeStats struct {
	Total   int64
	Used    int64
	Percent *float64
}

// parseDiskInodes parses `df -iP` or `df -i` output into a mountpoint-keyed map.
// Pseudo-filesystems are skipped. Filesystems with 0 total inodes or "-" usage
// (e.g., vfat/EFI) are omitted or kept with Percent == nil to avoid false positives.
func parseDiskInodes(out []byte) map[string]inodeStats {
	rawLines := parseLines(out)
	if len(rawLines) < 2 {
		return nil
	}
	lines := joinWrappedDFRows(rawLines[1:])
	stats := make(map[string]inodeStats, len(lines))

	for _, line := range lines {
		f := fields(line)
		if len(f) < 6 || !isNonNegativeInt(f[1]) {
			continue
		}
		fs := f[0]
		total, err := parseInt(f[1])
		if err != nil {
			continue
		}
		used, err := parseInt(f[2])
		if err != nil {
			continue
		}

		pctField := f[4]
		mountFieldIdx := 5
		if mountFieldIdx < len(f) && f[mountFieldIdx] == "%" {
			mountFieldIdx++
		}
		mount := extractFieldTail(line, mountFieldIdx)
		if mount == "" {
			continue
		}
		fsLower := strings.ToLower(fs)
		if isPseudoFilesystem(fsLower, fsLower, mount) ||
			fsLower == "overlay" || fsLower == "squashfs" ||
			fsLower == "proc" || fsLower == "sysfs" ||
			fsLower == "udev" || strings.HasPrefix(fsLower, "cgroup") {
			continue
		}

		// Filesystems with 0 inodes or "-" percentage (e.g., vfat/EFI) must not
		// produce false positive inode alerts.
		if total <= 0 || strings.TrimSpace(pctField) == "-" {
			stats[mount] = inodeStats{Total: total, Used: used, Percent: nil}
			continue
		}

		var pct float64
		if trimmed := strings.TrimSuffix(strings.TrimSpace(pctField), "%"); trimmed != "" {
			if parsed, perr := parseFloat(trimmed); perr == nil {
				pct = clampPercent(parsed)
			} else {
				pct = clampPercent(float64(used) / float64(total) * 100)
			}
		} else {
			pct = clampPercent(float64(used) / float64(total) * 100)
		}
		p := pct
		stats[mount] = inodeStats{Total: total, Used: used, Percent: &p}
	}
	if len(stats) == 0 {
		return nil
	}
	return stats
}

// mergeDiskInodes attaches parsed inode statistics onto matching disk entries by
// mountpoint and computes DiskData.MaxInodePercent from valid non-nil entries.
func mergeDiskInodes(disk *server.DiskData, inodes map[string]inodeStats) {
	if disk == nil || len(inodes) == 0 {
		return
	}
	var maxPct *float64
	for i := range disk.Filesystems {
		entry := &disk.Filesystems[i]
		st, ok := inodes[entry.MountPoint]
		if !ok {
			continue
		}
		t := st.Total
		u := st.Used
		entry.InodesTotal = &t
		entry.InodesUsed = &u
		if st.Percent != nil {
			p := *st.Percent
			entry.InodesPercent = &p
			if maxPct == nil || p > *maxPct {
				v := p
				maxPct = &v
			}
		} else {
			entry.InodesPercent = nil
		}
	}
	disk.MaxInodePercent = maxPct
}

// collectDiskInodes runs `df -iP` (with safe fallback to `df -i`) on the
// existing SSH session without opening a new connection. Failure to collect
// inodes never fails the disk collector itself.
func (r *Runner) collectDiskInodes(root, ctx context.Context, session server.MonitorSession, disk *server.DiskData) {
	if disk == nil || ctx.Err() != nil {
		return
	}
	cmds := []FixedCommand{
		{Executable: "df", Args: []string{"-iP"}},
		{Executable: "df", Args: []string{"-i"}},
	}
	for _, cmd := range cmds {
		if ctx.Err() != nil || root.Err() != nil {
			return
		}
		res, err := r.exec(ctx, session, cmd, server.NewOutputBudget(r.limits.Output))
		if err != nil {
			if root.Err() != nil || errors.Is(err, server.ErrExecConcurrent) || errors.Is(err, context.DeadlineExceeded) {
				return
			}
			continue
		}
		if len(bytes.TrimSpace(res.Stdout)) == 0 {
			continue
		}
		if inodes := parseDiskInodes(res.Stdout); len(inodes) > 0 {
			mergeDiskInodes(disk, inodes)
			return
		}
	}
}
