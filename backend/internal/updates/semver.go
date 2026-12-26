package updates

import (
	"strconv"
	"strings"
)

// Semver represents a parsed semantic version (MAJOR.MINOR.PATCH[-PRERELEASE][+BUILD]).
type Semver struct {
	Major      int
	Minor      int
	Patch      int
	PreRelease string
	Build      string
}

// ParseSemver parses a semantic version string with an optional leading "v".
func ParseSemver(raw string) (Semver, bool) {
	s := NormalizeVersion(raw)
	if s == "" {
		return Semver{}, false
	}

	var build string
	if idx := strings.IndexByte(s, '+'); idx >= 0 {
		build = s[idx+1:]
		if build == "" {
			return Semver{}, false
		}
		s = s[:idx]
	}

	var pre string
	if idx := strings.IndexByte(s, '-'); idx >= 0 {
		pre = s[idx+1:]
		if pre == "" {
			return Semver{}, false
		}
		s = s[:idx]
	}

	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return Semver{}, false
	}

	major, ok := parseSemverInt(parts[0])
	if !ok {
		return Semver{}, false
	}
	minor, ok := parseSemverInt(parts[1])
	if !ok {
		return Semver{}, false
	}
	patch, ok := parseSemverInt(parts[2])
	if !ok {
		return Semver{}, false
	}

	return Semver{
		Major:      major,
		Minor:      minor,
		Patch:      patch,
		PreRelease: pre,
		Build:      build,
	}, true
}

func parseSemverInt(part string) (int, bool) {
	if part == "" {
		return 0, false
	}
	if len(part) > 1 && part[0] == '0' {
		return 0, false
	}
	for i := 0; i < len(part); i++ {
		if part[i] < '0' || part[i] > '9' {
			return 0, false
		}
	}
	n, err := strconv.Atoi(part)
	if err != nil || n < 0 {
		return 0, false
	}
	return n, true
}

// CompareSemver compares two parsed semantic versions according to SemVer 2.0.0.
// It returns -1 if a < b, 0 if a == b, and +1 if a > b.
func CompareSemver(a, b Semver) int {
	if a.Major != b.Major {
		return cmpInt(a.Major, b.Major)
	}
	if a.Minor != b.Minor {
		return cmpInt(a.Minor, b.Minor)
	}
	if a.Patch != b.Patch {
		return cmpInt(a.Patch, b.Patch)
	}
	if a.PreRelease == b.PreRelease {
		return 0
	}
	if a.PreRelease == "" {
		return 1
	}
	if b.PreRelease == "" {
		return -1
	}
	return comparePreRelease(a.PreRelease, b.PreRelease)
}

func comparePreRelease(a, b string) int {
	aParts := strings.Split(a, ".")
	bParts := strings.Split(b, ".")
	limit := len(aParts)
	if len(bParts) < limit {
		limit = len(bParts)
	}
	for i := 0; i < limit; i++ {
		if aParts[i] == bParts[i] {
			continue
		}
		aNum, aIsNum := parseSemverInt(aParts[i])
		bNum, bIsNum := parseSemverInt(bParts[i])
		switch {
		case aIsNum && bIsNum:
			return cmpInt(aNum, bNum)
		case aIsNum:
			return -1
		case bIsNum:
			return 1
		default:
			if aParts[i] < bParts[i] {
				return -1
			}
			return 1
		}
	}
	return cmpInt(len(aParts), len(bParts))
}

func cmpInt(a, b int) int {
	if a < b {
		return -1
	}
	if a > b {
		return 1
	}
	return 0
}

// IsNewerVersion reports whether latest is strictly newer than current.
// Stable releases never treat a prerelease version as an available update.
func IsNewerVersion(current, latest string) bool {
	cur, okCur := ParseSemver(current)
	lat, okLat := ParseSemver(latest)
	if !okCur || !okLat {
		return false
	}
	if cur.PreRelease == "" && lat.PreRelease != "" {
		return false
	}
	return CompareSemver(cur, lat) < 0
}
