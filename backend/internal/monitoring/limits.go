// Package monitoring implements bounded, fixed-command collector execution.
// It consumes contracts from internal/server and never imports internal/ssh.
package monitoring

import "time"

// Limits are the agreed Phase 4 budgets. All are bounded by the single parent
// collection context.
type Limits struct {
	TotalPoll    time.Duration
	Connect      time.Duration
	Collector    time.Duration
	Output       int
	CPUSampleGap time.Duration
}

func DefaultLimits() Limits {
	return Limits{
		TotalPoll:    20 * time.Second,
		Connect:      10 * time.Second,
		Collector:    2 * time.Second,
		Output:       64 << 10,
		CPUSampleGap: 300 * time.Millisecond,
	}
}
