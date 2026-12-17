package triage

import (
	"fmt"
	"math"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"suar/internal/alerts"
)

const (
	maxDigestRunes       = 3950
	maxFindingSummaryLen = 160
	maxRebootNamesShown  = 8
)

type digestFinding struct {
	rank       int
	status     string
	serverID   int64
	serverName string
	checkID    string
	summary    string
}

// BuildDigestMessage constructs one combined DigestMessage summarizing a
// schedule's execution across all target servers, peak bare-metal temperature,
// pending reboots, and prioritized findings, truncated safely below 4096 runes.
func BuildDigestMessage(
	sched TriageSchedule,
	targets []ScheduleTargetServer,
	result ScheduleExecutionResult,
	now time.Time,
	publicBaseURL string,
) alerts.DigestMessage {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	loc, err := time.LoadLocation(sched.Timezone)
	if err != nil {
		loc = time.UTC
	}
	localTS := now.In(loc).Format("2006-01-02 15:04 MST")
	baseURL := strings.TrimRight(strings.TrimSpace(publicBaseURL), "/")

	title := fmt.Sprintf("[Suar] Triage Digest: %s (%s)", sched.Name, strings.ToUpper(result.OverallStatus))

	var headerLines []string
	headerLines = append(headerLines, title)
	headerLines = append(headerLines, fmt.Sprintf("Time: %s | Window: %dh", localTS, sched.WindowHours))

	countsLine := fmt.Sprintf(
		"Servers: Total=%d | Clean=%d | Warning=%d | Critical=%d | Restricted=%d",
		result.TotalTargets, result.CleanCount, result.WarningCount, result.CriticalCount, result.RestrictedCount,
	)
	if result.FailedCount > 0 {
		countsLine += fmt.Sprintf(" | Failed=%d", result.FailedCount)
	}
	headerLines = append(headerLines, countsLine)

	peakTemp, peakServer := findPeakTemperature(targets)
	if peakTemp != nil {
		headerLines = append(headerLines, fmt.Sprintf("Peak Temp: %.1f°C (%s)", *peakTemp, peakServer))
	}

	rebootServers := findPendingReboots(targets)
	if len(rebootServers) > 0 {
		shown := rebootServers
		suffix := ""
		if len(shown) > maxRebootNamesShown {
			extra := len(shown) - maxRebootNamesShown
			shown = shown[:maxRebootNamesShown]
			suffix = fmt.Sprintf(" (+%d more)", extra)
		}
		headerLines = append(headerLines, fmt.Sprintf("Pending Reboots (%d): %s%s", len(rebootServers), strings.Join(shown, ", "), suffix))
	}

	findings := collectDigestFindings(result.Outcomes)
	var findingLines []string
	for _, f := range findings {
		line := fmt.Sprintf("- [%s] %s / %s: %s", strings.ToUpper(f.status), f.serverName, f.checkID, f.summary)
		if baseURL != "" && f.serverID > 0 {
			line += fmt.Sprintf(" (%s/servers/%d)", baseURL, f.serverID)
		}
		findingLines = append(findingLines, line)
	}

	var b strings.Builder
	for i, line := range headerLines {
		if i > 0 {
			b.WriteByte('\n')
		}
		b.WriteString(line)
	}

	if len(findingLines) > 0 {
		b.WriteString("\nFindings:")
		for idx, line := range findingLines {
			remaining := len(findingLines) - idx - 1
			footer := ""
			if remaining > 0 {
				footer = fmt.Sprintf("\n... (+%d more findings in Suar UI)", remaining)
			}
			candidateLen := utf8.RuneCountInString(b.String()) + 1 + utf8.RuneCountInString(line) + utf8.RuneCountInString(footer)
			if candidateLen > maxDigestRunes {
				omitted := len(findingLines) - idx
				omittedFooter := fmt.Sprintf("\n... (+%d more findings in Suar UI)", omitted)
				if utf8.RuneCountInString(b.String())+utf8.RuneCountInString(omittedFooter) <= maxDigestRunes {
					b.WriteString(omittedFooter)
				}
				break
			}
			b.WriteByte('\n')
			b.WriteString(line)
		}
	}

	text := trimDigestToMaxRunes(b.String(), maxDigestRunes)
	meta := map[string]any{
		"totalServers":    result.TotalTargets,
		"cleanCount":      result.CleanCount,
		"warningCount":    result.WarningCount,
		"criticalCount":   result.CriticalCount,
		"restrictedCount": result.RestrictedCount,
		"failedCount":     result.FailedCount,
		"pendingReboots":  len(rebootServers),
		"windowHours":     sched.WindowHours,
		"deliveryMode":    sched.DeliveryMode,
	}
	if peakTemp != nil {
		meta["peakTempC"] = *peakTemp
		meta["peakTempServer"] = peakServer
	}

	return alerts.DigestMessage{
		Title:         title,
		Text:          text,
		ScheduleID:    sched.ID,
		ScheduleName:  sched.Name,
		OverallStatus: result.OverallStatus,
		Timestamp:     now.UTC(),
		Metadata:      meta,
	}
}

func findPeakTemperature(targets []ScheduleTargetServer) (*float64, string) {
	var (
		bestVal    float64
		bestServer string
		found      bool
	)
	for _, srv := range targets {
		var temp *float64
		if srv.TempMaxC != nil && !math.IsNaN(*srv.TempMaxC) && !math.IsInf(*srv.TempMaxC, 0) {
			temp = srv.TempMaxC
		} else if srv.TempCPUC != nil && !math.IsNaN(*srv.TempCPUC) && !math.IsInf(*srv.TempCPUC, 0) {
			temp = srv.TempCPUC
		}
		if temp == nil {
			continue
		}
		if !found || *temp > bestVal {
			bestVal = *temp
			bestServer = srv.Name
			found = true
		}
	}
	if !found {
		return nil, ""
	}
	return &bestVal, bestServer
}

func findPendingReboots(targets []ScheduleTargetServer) []string {
	var names []string
	for _, srv := range targets {
		if srv.RebootRequired != nil && *srv.RebootRequired {
			names = append(names, srv.Name)
		}
	}
	sort.Strings(names)
	return names
}

func collectDigestFindings(outcomes []ScheduleRunOutcome) []digestFinding {
	var findings []digestFinding
	for _, o := range outcomes {
		if o.Error != "" {
			findings = append(findings, digestFinding{
				rank:       3,
				status:     ScheduleStatusFailed,
				serverID:   o.ServerID,
				serverName: o.ServerName,
				checkID:    "ssh",
				summary:    sanitizeDigestLine(o.Error, maxFindingSummaryLen),
			})
		}
		if o.Run == nil {
			continue
		}
		for _, res := range o.Run.Results {
			if res.Status != StatusCritical && res.Status != StatusWarning && res.Status != StatusRestricted {
				continue
			}
			rank := statusRank(res.Status)
			if res.Status == StatusCritical {
				rank = 4
			}
			findings = append(findings, digestFinding{
				rank:       rank,
				status:     string(res.Status),
				serverID:   o.ServerID,
				serverName: o.ServerName,
				checkID:    string(res.CheckID),
				summary:    sanitizeDigestLine(res.Summary, maxFindingSummaryLen),
			})
		}
	}

	sort.SliceStable(findings, func(i, j int) bool {
		if findings[i].rank != findings[j].rank {
			return findings[i].rank > findings[j].rank
		}
		if findings[i].serverName != findings[j].serverName {
			return findings[i].serverName < findings[j].serverName
		}
		return findings[i].checkID < findings[j].checkID
	})
	return findings
}

func sanitizeDigestLine(raw string, maxRunes int) string {
	cleaned := strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r == '\t' {
			return ' '
		}
		return r
	}, strings.TrimSpace(raw))
	if maxRunes <= 0 || utf8.RuneCountInString(cleaned) <= maxRunes {
		return cleaned
	}
	runes := []rune(cleaned)
	if maxRunes <= 3 {
		return string(runes[:maxRunes])
	}
	return string(runes[:maxRunes-3]) + "..."
}

func trimDigestToMaxRunes(s string, limit int) string {
	if limit <= 0 || utf8.RuneCountInString(s) <= limit {
		return s
	}
	lines := strings.Split(s, "\n")
	for len(lines) > 1 {
		lines = lines[:len(lines)-1]
		joined := strings.Join(lines, "\n")
		if utf8.RuneCountInString(joined) <= limit {
			return joined
		}
	}
	runes := []rune(s)
	return string(runes[:limit])
}
