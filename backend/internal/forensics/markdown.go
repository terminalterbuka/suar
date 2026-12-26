package forensics

import (
	"fmt"
	"strings"
	"time"
)

// safeFence returns a backtick fence strictly longer than any contiguous run of
// backticks in content (minimum 3), preventing captured output from breaking Markdown.
func safeFence(content string) string {
	maxRun := 0
	cur := 0
	for i := 0; i < len(content); i++ {
		if content[i] == '`' {
			cur++
			if cur > maxRun {
				maxRun = cur
			}
		} else {
			cur = 0
		}
	}
	fenceLen := 3
	if maxRun >= fenceLen {
		fenceLen = maxRun + 1
	}
	return strings.Repeat("`", fenceLen)
}

func formatDuration(d time.Duration) string {
	if d < 0 {
		d = 0
	}
	d = d.Round(time.Second)
	hours := int(d / time.Hour)
	mins := int((d % time.Hour) / time.Minute)
	secs := int((d % time.Minute) / time.Second)
	if hours > 0 {
		return fmt.Sprintf("%dh %dm %ds", hours, mins, secs)
	}
	if mins > 0 {
		return fmt.Sprintf("%dm %ds", mins, secs)
	}
	return fmt.Sprintf("%ds", secs)
}

// RenderPostmortemMarkdown produces a deterministic, sanitized Markdown incident
// postmortem report including metadata, operator notes, and auto-forensics sections.
func RenderPostmortemMarkdown(event AlertEvent, pm *Postmortem, snap *Snapshot) string {
	var b strings.Builder

	fmt.Fprintf(&b, "# Incident Postmortem — Event #%d\n\n", event.ID)

	b.WriteString("## Incident Metadata\n\n")
	b.WriteString("| Field | Value |\n")
	b.WriteString("| --- | --- |\n")
	fmt.Fprintf(&b, "| Event ID | %d |\n", event.ID)
	serverLabel := event.ServerName
	if event.ServerHostname != "" {
		serverLabel = fmt.Sprintf("%s (%s)", event.ServerName, event.ServerHostname)
	}
	fmt.Fprintf(&b, "| Server | %s |\n", serverLabel)
	fmt.Fprintf(&b, "| Alert Rule | %s |\n", event.RuleName)
	if event.Condition != "" {
		fmt.Fprintf(&b, "| Condition | `%s` |\n", event.Condition)
	}
	fmt.Fprintf(&b, "| Severity | %s |\n", event.Severity)
	fmt.Fprintf(&b, "| Triggered At | %s |\n", event.FiredAt.UTC().Format(time.RFC3339))
	if event.ResolvedAt != nil {
		fmt.Fprintf(&b, "| Resolved At | %s |\n", event.ResolvedAt.UTC().Format(time.RFC3339))
		fmt.Fprintf(&b, "| Duration | %s |\n", formatDuration(event.ResolvedAt.Sub(event.FiredAt)))
	} else {
		b.WriteString("| Resolved At | Ongoing |\n")
	}
	if event.Summary != "" {
		fmt.Fprintf(&b, "| Trigger Summary | %s |\n", strings.ReplaceAll(event.Summary, "\n", " "))
	}
	b.WriteString("\n")

	b.WriteString("## Operator Postmortem\n\n")
	if pm == nil {
		b.WriteString("_No operator postmortem has been recorded yet._\n\n")
	} else {
		fmt.Fprintf(&b, "**Status:** %s  \n", pm.Status)
		fmt.Fprintf(&b, "**Last Updated:** %s\n\n", pm.UpdatedAt.UTC().Format(time.RFC3339))

		writeMDBlock(&b, "Summary", pm.Summary)
		writeMDBlock(&b, "Root Cause", pm.RootCause)
		writeMDBlock(&b, "Impact", pm.Impact)
		writeMDBlock(&b, "Remediation", pm.Remediation)
		writeMDBlock(&b, "Operator Notes & Timeline", pm.Notes)
	}

	b.WriteString("## Auto-Forensics Snapshot\n\n")
	if snap == nil {
		b.WriteString("_No forensic snapshot was captured for this incident._\n")
		return b.String()
	}

	fmt.Fprintf(&b, "- **Status:** %s\n", snap.Status)
	fmt.Fprintf(&b, "- **Captured At:** %s\n", snap.CapturedAt.UTC().Format(time.RFC3339))
	fmt.Fprintf(&b, "- **Capture Duration:** %d ms\n", snap.DurationMS)
	fmt.Fprintf(&b, "- **Payload Size:** %d bytes\n", snap.ByteSize)
	if snap.Truncated {
		b.WriteString("- **Notice:** Output was truncated to the 32 KiB safety cap.\n")
	}
	if snap.Summary != "" {
		fmt.Fprintf(&b, "- **Summary:** %s\n", snap.Summary)
	}
	b.WriteString("\n")

	if len(snap.Sections) == 0 {
		b.WriteString("_No diagnostic sections captured._\n")
		return b.String()
	}

	for _, sec := range snap.Sections {
		title := sec.Title
		if title == "" {
			title = sec.Key
		}
		fmt.Fprintf(&b, "### %s\n\n", title)
		if sec.Truncated {
			b.WriteString("_Section truncated due to 32 KiB snapshot limit._\n\n")
		}
		output := sec.Output
		if output == "" {
			output = "(no output)"
		}
		fence := safeFence(output)
		fmt.Fprintf(&b, "%stext\n%s\n%s\n\n", fence, output, fence)
	}

	return b.String()
}

func writeMDBlock(b *strings.Builder, heading, content string) {
	fmt.Fprintf(b, "### %s\n\n", heading)
	if strings.TrimSpace(content) == "" {
		b.WriteString("_Not provided._\n\n")
		return
	}
	b.WriteString(strings.TrimSpace(content))
	b.WriteString("\n\n")
}
