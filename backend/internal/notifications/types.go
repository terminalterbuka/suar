// Package notifications provides persistent in-app notifications, per-user read
// preferences, and an instance-scoped Server-Sent Events (SSE) broadcast hub.
package notifications

import (
	"slices"
	"time"
)

const (
	KindAlertFiring   = "alert.firing"
	KindAlertResolved = "alert.resolved"
	KindSystemInfo    = "system.info"

	SeverityCritical = "critical"
	SeverityWarning  = "warning"
	SeverityResolved = "resolved"
	SeverityInfo     = "info"

	MaxTitleRunes = 200
	MaxBodyRunes  = 500
	MaxLinkRunes  = 512

	DefaultListLimit        = 30
	MaxListLimit            = 100
	DefaultReplayLimit      = 50
	MaxReplayLimit          = 50
	DefaultRetentionDays    = 30
	DefaultRetentionMaxRows = 500
)

// Notification represents a single persisted in-app notification event.
type Notification struct {
	ID        int64     `json:"id"`
	Kind      string    `json:"kind"`
	Severity  string    `json:"severity"`
	Title     string    `json:"title"`
	Body      string    `json:"body"`
	ServerID  *int64    `json:"serverId,omitempty"`
	ProbeID   *int64    `json:"probeId,omitempty"`
	RuleID    *int64    `json:"ruleId,omitempty"`
	LinkPath  string    `json:"linkPath"`
	CreatedAt time.Time `json:"createdAt"`
}

// UserPrefs stores per-user notification read cursor and release announcement state.
type UserPrefs struct {
	UserID                 int64     `json:"userId"`
	LastReadNotificationID int64     `json:"lastReadNotificationId"`
	LastSeenVersion        string    `json:"lastSeenVersion"`
	UpdatedAt              time.Time `json:"updatedAt"`
}

// ScopeIDs defines the resolved server and probe IDs visible to a user.
type ScopeIDs struct {
	Unrestricted bool
	ServerIDs    []int64
	ProbeIDs     []int64
}

// Allows reports whether notification n is visible within this scope.
func (s ScopeIDs) Allows(n Notification) bool {
	if s.Unrestricted {
		return true
	}
	if n.ServerID != nil {
		return slices.Contains(s.ServerIDs, *n.ServerID)
	}
	if n.ProbeID != nil {
		return slices.Contains(s.ProbeIDs, *n.ProbeID)
	}
	return n.Kind == KindSystemInfo
}

// ListFilter controls pagination for ListForScope.
type ListFilter struct {
	Limit    int
	BeforeID int64
}

// ListPage is the paginated response returned by ListForScope.
type ListPage struct {
	Items       []Notification `json:"items"`
	UnreadCount int64          `json:"unreadCount"`
	LastReadID  int64          `json:"lastReadId"`
	HasMore     bool           `json:"hasMore"`
}
