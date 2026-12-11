package runtime

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

const (
	DefaultTailLines = 200
	MinTailLines     = 1
	MaxTailLines     = 500
)

var (
	unitNamePattern     = regexp.MustCompile(`\A[a-zA-Z0-9@_.:-]{1,200}\z`)
	containerRefPattern = regexp.MustCompile(`\A[a-zA-Z0-9][a-zA-Z0-9_.-]{0,199}\z`)
)

// ValidateUnitName ensures unit is a safe systemd unit identifier (1..200
// chars, no leading dash, no "..", restricted character set).
func ValidateUnitName(unit string) error {
	if len(unit) < 1 || len(unit) > 200 {
		return fmt.Errorf("%w: unit name must be 1..200 characters", ErrInvalidInput)
	}
	if strings.HasPrefix(unit, "-") {
		return fmt.Errorf("%w: unit name cannot start with '-'", ErrInvalidInput)
	}
	if strings.Contains(unit, "..") {
		return fmt.Errorf("%w: unit name cannot contain '..'", ErrInvalidInput)
	}
	if !unitNamePattern.MatchString(unit) {
		return fmt.Errorf("%w: invalid unit name", ErrInvalidInput)
	}
	return nil
}

// ValidateContainerRef ensures ref is a safe container ID or name without path
// traversal or shell metacharacters.
func ValidateContainerRef(ref string) error {
	if strings.Contains(ref, "..") {
		return fmt.Errorf("%w: container reference cannot contain '..'", ErrInvalidInput)
	}
	if !containerRefPattern.MatchString(ref) {
		return fmt.Errorf("%w: invalid container reference", ErrInvalidInput)
	}
	return nil
}

// ValidateServiceAction validates allowed systemctl lifecycle actions.
func ValidateServiceAction(action string) error {
	switch action {
	case "start", "stop", "restart", "reload", "enable", "disable":
		return nil
	default:
		return fmt.Errorf("%w: unsupported service action", ErrInvalidInput)
	}
}

// ValidateContainerAction validates allowed container lifecycle actions.
func ValidateContainerAction(action string) error {
	switch action {
	case "start", "stop", "restart":
		return nil
	default:
		return fmt.Errorf("%w: unsupported container action", ErrInvalidInput)
	}
}

// ValidateContainerRuntime validates allowed container runtime identifiers.
func ValidateContainerRuntime(rt string) error {
	switch rt {
	case "docker", "podman":
		return nil
	default:
		return fmt.Errorf("%w: unsupported container runtime", ErrInvalidInput)
	}
}

// ValidateTail parses an optional tail query parameter (empty -> 200, else
// integer in 1..500).
func ValidateTail(raw string) (int, error) {
	if raw == "" {
		return DefaultTailLines, nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < MinTailLines || n > MaxTailLines {
		return 0, fmt.Errorf("%w: tail must be an integer between %d and %d", ErrInvalidInput, MinTailLines, MaxTailLines)
	}
	return n, nil
}

// ShellQuote wraps s in POSIX single quotes, escaping embedded single quotes.
func ShellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
