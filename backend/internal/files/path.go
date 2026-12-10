package files

import (
	"fmt"
	"path"
	"strings"
	"unicode/utf8"
)

const maxPathBytes = 4096

var protectedRecursiveRoots = map[string]struct{}{
	"/":      {},
	"/bin":   {},
	"/boot":  {},
	"/dev":   {},
	"/etc":   {},
	"/home":  {},
	"/lib":   {},
	"/lib64": {},
	"/opt":   {},
	"/proc":  {},
	"/root":  {},
	"/run":   {},
	"/sbin":  {},
	"/srv":   {},
	"/sys":   {},
	"/tmp":   {},
	"/usr":   {},
	"/var":   {},
}

// CleanAbsolutePath validates and canonicalizes a POSIX absolute path.
// It rejects empty paths, relative paths, '.', '..', backslashes, invalid UTF-8,
// and NUL/CR/LF or other control characters.
func CleanAbsolutePath(raw string) (string, error) {
	if raw == "" || raw[0] != '/' || len(raw) > maxPathBytes {
		return "", ErrInvalidPath
	}
	if !utf8.ValidString(raw) || hasForbiddenPathBytes(raw) {
		return "", ErrInvalidPath
	}
	for _, seg := range strings.Split(raw, "/") {
		if seg == "." || seg == ".." {
			return "", ErrInvalidPath
		}
		if len(seg) > 255 {
			return "", ErrInvalidPath
		}
	}
	cleaned := path.Clean(raw)
	if cleaned == "" || cleaned[0] != '/' {
		return "", ErrInvalidPath
	}
	return cleaned, nil
}

// ValidateFilename validates a single POSIX filename segment (<= 255 bytes,
// no '/', '\', '.', '..', NUL, CR, LF, or control characters).
func ValidateFilename(name string) (string, error) {
	if name == "" || len(name) > 255 || name == "." || name == ".." {
		return "", ErrInvalidPath
	}
	if !utf8.ValidString(name) || hasForbiddenPathBytes(name) {
		return "", ErrInvalidPath
	}
	if strings.ContainsRune(name, '/') {
		return "", ErrInvalidPath
	}
	return name, nil
}

// IsSystemRoot reports whether cleanPath is a protected system root directory
// that must never be recursively deleted.
func IsSystemRoot(cleanPath string) bool {
	_, ok := protectedRecursiveRoots[cleanPath]
	return ok
}

// SanitizeDownloadFilename produces an ASCII-safe filename for Content-Disposition.
func SanitizeDownloadFilename(p string) string {
	base := path.Base(p)
	if base == "" || base == "." || base == ".." || base == "/" {
		return "download"
	}
	var b strings.Builder
	b.Grow(len(base))
	for i := 0; i < len(base); i++ {
		c := base[i]
		if c < 0x20 || c >= 0x7f || c == '"' || c == '\\' || c == '/' || c == ';' {
			b.WriteByte('_')
			continue
		}
		b.WriteByte(c)
	}
	out := b.String()
	if out == "" || out == "." || out == ".." {
		return "download"
	}
	return out
}

func hasForbiddenPathBytes(s string) bool {
	for i := 0; i < len(s); i++ {
		b := s[i]
		if b < 0x20 || b == 0x7f || b == '\\' {
			return true
		}
	}
	return false
}

func formatMode(mode uint32) string {
	return fmt.Sprintf("%04o", mode&0o777)
}
