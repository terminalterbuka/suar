// Package server organization helpers describe operator-managed groups and
// tags. These are plain domain values: persistence lives in store files and
// HTTP mapping lives in the transport layer.
package server

import (
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"
)

const (
	// MaxOrganizationNameLen bounds group and tag names. This is separate
	// from MaxNameLen for servers and deliberately smaller.
	MaxOrganizationNameLen = 64
	// MaxDescriptionLen bounds the optional group description.
	MaxDescriptionLen = 255
)

var (
	// ErrNoGroup is returned when a group does not exist.
	ErrNoGroup = errors.New("group not found")
	// ErrNoTag is returned when a tag does not exist.
	ErrNoTag = errors.New("tag not found")
	// ErrInvalidName is returned for invalid group or tag names.
	ErrInvalidName = errors.New("invalid organization name")
	// ErrInvalidDescription is returned for an overlong description.
	ErrInvalidDescription = errors.New("invalid group description")
	// ErrDuplicateIDs is returned when a membership request repeats an ID.
	// It is a request validation error, distinct from unique name conflicts.
	ErrDuplicateIDs = errors.New("duplicate ids in membership request")
)

// Group is one operator-managed server group.
type Group struct {
	ID          int64
	Name        string
	NameKey     string
	Description *string
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

// Tag is one operator-managed tag.
type Tag struct {
	ID        int64
	Name      string
	NameKey   string
	CreatedAt time.Time
}

// NameKey returns the normalized lookup key for a group or tag name.
// It is a lowercase transformation, not full Unicode case folding.
func NameKey(name string) string {
	return strings.ToLower(strings.TrimSpace(name))
}

// ValidateOrganizationName trims and validates a group or tag name.
func ValidateOrganizationName(raw string) (string, error) {
	name := strings.TrimSpace(raw)
	if name == "" {
		return "", fmt.Errorf("%w: name must not be empty", ErrInvalidName)
	}
	if len(name) > MaxOrganizationNameLen {
		return "", fmt.Errorf("%w: name exceeds %d characters", ErrInvalidName, MaxOrganizationNameLen)
	}
	for _, r := range name {
		if unicode.IsControl(r) {
			return "", fmt.Errorf("%w: name contains a control character", ErrInvalidName)
		}
	}
	return name, nil
}

// ValidateDescription validates an optional group description. A nil or
// empty description is stored as SQL NULL.
func ValidateDescription(raw *string) (*string, error) {
	if raw == nil {
		return nil, nil
	}
	value := strings.TrimSpace(*raw)
	if value == "" {
		return nil, nil
	}
	if len(value) > MaxDescriptionLen {
		return nil, fmt.Errorf("%w: description exceeds %d characters", ErrInvalidDescription, MaxDescriptionLen)
	}
	for _, r := range value {
		if unicode.IsControl(r) {
			return nil, fmt.Errorf("%w: description contains a control character", ErrInvalidDescription)
		}
	}
	return &value, nil
}

// GroupPatch carries optional group updates. Nil fields keep the stored
// value; a non-nil empty description clears it.
type GroupPatch struct {
	Name        *string
	Description *string
}
