package logs

import (
	"bytes"
	"fmt"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// DefaultAllowedLogFiles is the compile-time allowlist of standard host log
// paths eligible for discovery and read-only inspection via SourceFile.
var DefaultAllowedLogFiles = []string{
	"/var/log/syslog",
	"/var/log/messages",
	"/var/log/auth.log",
	"/var/log/secure",
	"/var/log/kern.log",
	"/var/log/daemon.log",
	"/var/log/cron.log",
	"/var/log/nginx/access.log",
	"/var/log/nginx/error.log",
	"/var/log/apache2/access.log",
	"/var/log/apache2/error.log",
	"/var/log/httpd/access_log",
	"/var/log/httpd/error_log",
	"/var/log/caddy/access.log",
	"/var/log/dpkg.log",
	"/var/log/apt/history.log",
	"/var/log/dnf.log",
	"/var/log/yum.log",
	"/var/log/fail2ban.log",
	"/var/log/ufw.log",
	"/var/log/postgresql/postgresql.log",
	"/var/log/mysql/error.log",
	"/var/log/mariadb/mariadb.log",
	"/var/log/redis/redis-server.log",
	"/var/log/mail.log",
	"/var/log/mail.err",
	"/var/log/maillog",
	"/var/log/exim4/mainlog",
	"/var/log/exim/mainlog",
	"/var/log/exim_mainlog",
}

const maxFilterBytes = 256

var archiveSuffixPattern = regexp.MustCompile(`\A(?:(?:\.\d+|-\d{8}|[.-]\d{4}-\d{2}-\d{2}|\.old)(?:\.gz)?|\.gz)\z`)

func hasShellOrControlChars(s string, allowSpace bool) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
		if !allowSpace && (r == ' ' || r == '\t') {
			return true
		}
		if strings.ContainsRune(";|&$`'\"\\()<>!#*?[]{}", r) {
			return true
		}
	}
	return false
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// ValidateFilter verifies that a substring filter has no control characters,
// is valid UTF-8, and does not exceed 256 bytes.
func ValidateFilter(filter string) error {
	if filter == "" {
		return nil
	}
	if len(filter) > maxFilterBytes {
		return fmt.Errorf("%w: filter exceeds max length", ErrInvalidParams)
	}
	if !utf8.ValidString(filter) {
		return fmt.Errorf("%w: filter must be valid UTF-8", ErrInvalidParams)
	}
	for _, r := range filter {
		if r == '\x00' || r == '\n' || r == '\r' || (r < 0x20 && r != '\t') || r == 0x7f {
			return fmt.Errorf("%w: invalid control character in filter", ErrInvalidParams)
		}
	}
	return nil
}

// ValidateAllowedLogFile verifies that raw is a clean absolute path present
// in allowlist (defaulting to DefaultAllowedLogFiles when allowlist is empty).
func ValidateAllowedLogFile(raw string, allowlist []string) error {
	if raw == "" || !strings.HasPrefix(raw, "/") || strings.HasSuffix(raw, "/") {
		return fmt.Errorf("%w: invalid log file path", ErrInvalidParams)
	}
	if strings.Contains(raw, "..") || strings.Contains(raw, "\\") || hasShellOrControlChars(raw, false) {
		return fmt.Errorf("%w: invalid log file path", ErrInvalidParams)
	}
	if path.Clean(raw) != raw {
		return fmt.Errorf("%w: uncleaned log file path", ErrInvalidParams)
	}
	if len(allowlist) == 0 {
		allowlist = DefaultAllowedLogFiles
	}
	for _, allowed := range allowlist {
		if raw == allowed {
			return nil
		}
	}
	return fmt.Errorf("%w: log file is not allowlisted", ErrInvalidParams)
}

// ValidateArchiveFilename verifies that archive is a bare filename (no paths
// or traversal) matching either baseFile's basename or an allowed logrotate
// suffix (.N, .N.gz, -YYYYMMDD, -YYYYMMDD.gz, .YYYY-MM-DD, -YYYY-MM-DD,
// .old, .old.gz, .gz).
func ValidateArchiveFilename(baseFile, archive string) (isGzip bool, err error) {
	if baseFile == "" || !strings.HasPrefix(baseFile, "/") || strings.HasSuffix(baseFile, "/") || strings.Contains(baseFile, "..") {
		return false, fmt.Errorf("%w: invalid base log file", ErrInvalidParams)
	}
	if archive == "" || len(archive) > 255 {
		return false, fmt.Errorf("%w: invalid archive filename", ErrInvalidParams)
	}
	if strings.ContainsAny(archive, `/\`) || strings.Contains(archive, "..") || hasShellOrControlChars(archive, false) {
		return false, fmt.Errorf("%w: invalid archive filename", ErrInvalidParams)
	}
	base := path.Base(baseFile)
	if base == "" || base == "." || base == "/" {
		return false, fmt.Errorf("%w: invalid base log file", ErrInvalidParams)
	}
	if archive == base {
		return false, nil
	}
	if !strings.HasPrefix(archive, base) {
		return false, fmt.Errorf("%w: archive does not match target log file", ErrInvalidParams)
	}
	rest := strings.TrimPrefix(archive, base)
	if !archiveSuffixPattern.MatchString(rest) {
		return false, fmt.Errorf("%w: unsupported archive rotation suffix", ErrInvalidParams)
	}
	return strings.HasSuffix(rest, ".gz"), nil
}

// BuildListFileTargetsCommand emits a POSIX sh script that probes each
// single-quoted allowlisted path and prints TSV "<path>\t<size>\t<mtime_epoch>".
func BuildListFileTargetsCommand(allowlist []string) string {
	if len(allowlist) == 0 {
		allowlist = DefaultAllowedLogFiles
	}
	var quoted []string
	for _, p := range allowlist {
		if p == "" {
			continue
		}
		quoted = append(quoted, shellQuote(p))
	}
	return fmt.Sprintf(
		`for f in %s; do if test -f "$f"; then sz=$(wc -c < "$f" 2>/dev/null | tr -d ' \t\r\n'); [ -n "$sz" ] || sz=$(stat -c '%%s' "$f" 2>/dev/null || echo 0); [ -n "$sz" ] || sz=0; mt=$(stat -c '%%Y' "$f" 2>/dev/null || echo 0); [ -n "$mt" ] || mt=0; printf '%%s\t%%s\t%%s\n' "$f" "$sz" "$mt"; fi; done`,
		strings.Join(quoted, " "),
	)
}

// BuildListArchivesCommand emits a POSIX sh script that canonicalizes
// baseFile's directory and lists depth-1 matching active/rotated files whose
// resolved parent directory equals the canonical allowlist directory.
func BuildListArchivesCommand(baseFile string) (string, error) {
	if err := ValidateAllowedLogFile(baseFile, nil); err != nil {
		return "", err
	}
	dir := path.Dir(baseFile)
	base := path.Base(baseFile)
	qDir := shellQuote(dir)
	qBase := shellQuote(base)

	script := fmt.Sprintf(
		`dir=%s; base=%s; `+
			`if [ ! -d "$dir" ]; then exit 0; fi; `+
			`if [ ! -r "$dir" ]; then echo "permission denied" >&2; exit 44; fi; `+
			`dir_real=$(cd -P -- "$dir" 2>/dev/null && pwd -P); `+
			`if [ -z "$dir_real" ]; then exit 0; fi; `+
			`resolve_parent() { `+
			`_p="$1"; `+
			`if _rf=$(readlink -f -- "$_p" 2>/dev/null) && [ -n "$_rf" ]; then `+
			`_d=$(dirname -- "$_rf"); cd -P -- "$_d" 2>/dev/null && pwd -P; return; `+
			`fi; `+
			`if [ -L "$_p" ]; then `+
			`_lt=$(readlink -- "$_p" 2>/dev/null) || return 1; `+
			`case "$_lt" in /*) _d=$(dirname -- "$_lt") ;; *) _d="$dir_real/$(dirname -- "$_lt")" ;; esac; `+
			`cd -P -- "$_d" 2>/dev/null && pwd -P; return; `+
			`fi; `+
			`_d=$(dirname -- "$_p"); cd -P -- "$_d" 2>/dev/null && pwd -P; `+
			`}; `+
			`for p in "$dir_real/$base" "$dir_real/$base".* "$dir_real/$base"-*; do `+
			`[ -e "$p" ] || continue; `+
			`[ -f "$p" ] || continue; `+
			`p_dir=$(resolve_parent "$p") || continue; `+
			`[ "$p_dir" = "$dir_real" ] || continue; `+
			`name=$(basename -- "$p"); `+
			`sz=$(stat -c '%%s' -- "$p" 2>/dev/null || wc -c < "$p" 2>/dev/null | tr -d ' \t\r\n'); `+
			`[ -n "$sz" ] || sz=0; `+
			`mt=$(stat -c '%%Y' -- "$p" 2>/dev/null || echo 0); `+
			`[ -n "$mt" ] || mt=0; `+
			`is_gz=0; case "$name" in *.gz) is_gz=1;; esac; `+
			`is_active=0; [ "$name" = "$base" ] && is_active=1; `+
			`printf '%%s\t%%s\t%%s\t%%s\t%%s\n' "$name" "$sz" "$mt" "$is_gz" "$is_active"; `+
			`done`,
		qDir, qBase,
	)
	return script, nil
}

// ParseFileTargets parses TSV output from BuildListFileTargetsCommand,
// re-validating every path against DefaultAllowedLogFiles and capping at maxTargets.
func ParseFileTargets(stdout []byte, maxTargets int) ([]Target, bool) {
	if maxTargets <= 0 {
		maxTargets = 500
	}
	if len(stdout) == 0 {
		return []Target{}, false
	}

	targets := make([]Target, 0)
	seen := make(map[string]struct{})
	truncated := false
	for _, raw := range bytes.Split(stdout, []byte{'\n'}) {
		line := strings.TrimRight(string(raw), "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		parts := strings.SplitN(line, "\t", 3)
		if len(parts) < 1 {
			continue
		}
		p := SanitizeText(strings.TrimSpace(parts[0]))
		if err := ValidateAllowedLogFile(p, nil); err != nil {
			continue
		}
		if _, dup := seen[p]; dup {
			continue
		}
		seen[p] = struct{}{}

		var sizeBytes int64
		if len(parts) > 1 {
			if n, err := strconv.ParseInt(strings.TrimSpace(parts[1]), 10, 64); err == nil && n >= 0 {
				sizeBytes = n
			}
		}
		var detail string
		if len(parts) > 2 {
			if ep, err := strconv.ParseInt(strings.TrimSpace(parts[2]), 10, 64); err == nil && ep > 0 {
				detail = time.Unix(ep, 0).UTC().Format(time.RFC3339)
			}
		}

		if len(targets) >= maxTargets {
			truncated = true
			break
		}
		targets = append(targets, Target{
			ID:     p,
			Name:   p,
			State:  "available",
			Status: formatFileSize(sizeBytes),
			Detail: detail,
		})
	}
	return targets, truncated
}

func formatFileSize(n int64) string {
	switch {
	case n >= 1<<30:
		return fmt.Sprintf("%.1f GiB", float64(n)/float64(1<<30))
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MiB", float64(n)/float64(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1f KiB", float64(n)/float64(1<<10))
	default:
		return fmt.Sprintf("%d B", n)
	}
}

type parsedArchive struct {
	archive    LogArchive
	mtimeEpoch int64
}

// ParseFileArchives parses TSV output from BuildListArchivesCommand,
// re-validating every archive filename with ValidateArchiveFilename,
// sorting active-first then newest ModifiedAt, and capping at maxArchives.
func ParseFileArchives(baseFile string, stdout []byte, maxArchives int) ([]LogArchive, bool) {
	if maxArchives <= 0 {
		maxArchives = 500
	}
	if len(stdout) == 0 {
		return []LogArchive{}, false
	}
	base := path.Base(baseFile)
	items := make([]parsedArchive, 0)
	seen := make(map[string]struct{})
	for _, raw := range bytes.Split(stdout, []byte{'\n'}) {
		line := strings.TrimRight(string(raw), "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		parts := strings.SplitN(line, "\t", 5)
		if len(parts) < 5 {
			continue
		}
		name := SanitizeText(strings.TrimSpace(parts[0]))
		isGzip, err := ValidateArchiveFilename(baseFile, name)
		if err != nil {
			continue
		}
		if _, dup := seen[name]; dup {
			continue
		}
		seen[name] = struct{}{}

		var sizeBytes int64
		if n, err := strconv.ParseInt(strings.TrimSpace(parts[1]), 10, 64); err == nil && n >= 0 {
			sizeBytes = n
		}
		var mtimeEpoch int64
		var modifiedAt string
		if ep, err := strconv.ParseInt(strings.TrimSpace(parts[2]), 10, 64); err == nil && ep > 0 {
			mtimeEpoch = ep
			modifiedAt = time.Unix(ep, 0).UTC().Format(time.RFC3339)
		}
		items = append(items, parsedArchive{
			archive: LogArchive{
				Name:       name,
				SizeBytes:  sizeBytes,
				ModifiedAt: modifiedAt,
				IsGzip:     isGzip,
				IsActive:   name == base,
			},
			mtimeEpoch: mtimeEpoch,
		})
	}

	sort.Slice(items, func(i, j int) bool {
		if items[i].archive.IsActive != items[j].archive.IsActive {
			return items[i].archive.IsActive
		}
		if items[i].mtimeEpoch != items[j].mtimeEpoch {
			return items[i].mtimeEpoch > items[j].mtimeEpoch
		}
		return items[i].archive.Name < items[j].archive.Name
	})

	truncated := false
	if len(items) > maxArchives {
		items = items[:maxArchives]
		truncated = true
	}
	out := make([]LogArchive, len(items))
	for i, it := range items {
		out[i] = it.archive
	}
	return out, truncated
}

// BuildReadFileArchiveCommand validates baseFile, archive, filter, and lines,
// and emits a bounded POSIX sh command that enforces canonical parent directory
// equality (symlink escape guard: exit 44) and file presence/readability
// (exit 45) before streaming only the filtered/tailed lines.
func BuildReadFileArchiveCommand(baseFile, archive, filter string, lines, _ int) (string, error) {
	if err := ValidateAllowedLogFile(baseFile, nil); err != nil {
		return "", err
	}
	if archive == "" {
		archive = path.Base(baseFile)
	}
	isGzip, err := ValidateArchiveFilename(baseFile, archive)
	if err != nil {
		return "", err
	}
	if err := ValidateFilter(filter); err != nil {
		return "", err
	}
	if lines == 0 {
		lines = DefaultLines
	}
	if lines < MinLines || lines > MaxLines {
		return "", fmt.Errorf("%w: lines out of range", ErrInvalidParams)
	}

	dir := path.Dir(baseFile)
	targetPath := path.Join(dir, archive)
	qDir := shellQuote(dir)
	qTarget := shellQuote(targetPath)
	nStr := strconv.Itoa(lines)

	var preCheck string
	if isGzip {
		preCheck += `command -v gzip >/dev/null 2>&1 || command -v zcat >/dev/null 2>&1 || { echo "gzip: not found" >&2; exit 127; }; `
	}
	if filter != "" {
		preCheck += `command -v grep >/dev/null 2>&1 || { echo "grep: not found" >&2; exit 127; }; `
	}

	var readerCmd string
	switch {
	case isGzip && filter != "":
		readerCmd = fmt.Sprintf(
			`(gzip -dc -- "$real" 2>/dev/null || zcat -- "$real") | { grep -F -- %s; _rc=$?; [ "$_rc" -eq 0 ] || [ "$_rc" -eq 1 ]; } | tail -n %s`,
			shellQuote(filter), nStr,
		)
	case isGzip && filter == "":
		readerCmd = fmt.Sprintf(
			`(gzip -dc -- "$real" 2>/dev/null || zcat -- "$real") | tail -n %s`,
			nStr,
		)
	case !isGzip && filter != "":
		readerCmd = fmt.Sprintf(
			`cat -- "$real" | { grep -F -- %s; _rc=$?; [ "$_rc" -eq 0 ] || [ "$_rc" -eq 1 ]; } | tail -n %s`,
			shellQuote(filter), nStr,
		)
	default:
		readerCmd = fmt.Sprintf(`tail -n %s -- "$real"`, nStr)
	}

	script := fmt.Sprintf(
		`dir_real=$(cd -P -- %s 2>/dev/null && pwd -P) || exit 45; `+
			`p=%s; `+
			`if [ ! -e "$p" ] && [ ! -L "$p" ]; then exit 45; fi; `+
			`if real=$(readlink -f -- "$p" 2>/dev/null) && [ -n "$real" ]; then `+
			`parent=$(dirname -- "$real"); `+
			`real_dir=$(cd -P -- "$parent" 2>/dev/null && pwd -P) || exit 45; `+
			`elif [ -L "$p" ]; then `+
			`lt=$(readlink -- "$p" 2>/dev/null) || exit 44; `+
			`case "$lt" in /*) real="$lt" ;; *) real="$dir_real/$lt" ;; esac; `+
			`parent=$(dirname -- "$real"); `+
			`real_dir=$(cd -P -- "$parent" 2>/dev/null && pwd -P) || exit 45; `+
			`real="$real_dir/$(basename -- "$real")"; `+
			`else `+
			`real="$dir_real/$(basename -- "$p")"; `+
			`real_dir="$dir_real"; `+
			`fi; `+
			`[ "$real_dir" = "$dir_real" ] || exit 44; `+
			`[ -f "$real" ] || exit 45; `+
			`if [ ! -r "$real" ]; then echo "permission denied" >&2; exit 45; fi; `+
			`%s%s`,
		qDir, qTarget, preCheck, readerCmd,
	)
	return script, nil
}
