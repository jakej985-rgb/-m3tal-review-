package cli

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/jakej985-rgb/m3tal-review/internal/repair"
	"github.com/jakej985-rgb/m3tal-review/internal/review"
)

// formatFindingsGitHubPR generates a GitHub PR review markdown report from a slice of findings.
func formatFindingsGitHubPR(findings []review.Finding, repoRoot string) (string, error) {
	grade := review.ComputeGrade(findings)
	report := review.Report{
		Scope:     "staged",
		Timestamp: time.Now().UTC(),
		Findings:  findings,
		Grade:     &grade,
	}
	passed := true
	for _, f := range findings {
		if f.Severity == "critical" || f.Severity == "high" {
			passed = false
			break
		}
	}
	report.Passed = passed
	return formatReportGitHubPR(report, repoRoot)
}

// formatReportGitHubPR produces a Devin-style GitHub PR review markdown report
// including summary tables, deterministic rationales, and inline ```suggestion``` blocks.
func formatReportGitHubPR(report review.Report, repoRoot string) (string, error) {
	var b strings.Builder

	sevCounts := map[string]int{"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
	for _, f := range report.Findings {
		sevCounts[strings.ToLower(f.Severity)]++
	}

	verdictEmoji := "✅"
	verdictText := "Passed"
	if !report.Passed || sevCounts["critical"] > 0 || sevCounts["high"] > 0 {
		verdictEmoji = "❌"
		verdictText = "Changes Requested"
	} else if sevCounts["medium"] > 0 {
		verdictEmoji = "⚠️"
		verdictText = "Warnings Detected"
	}

	gradeLetter := "A+"
	gradeScore := 100
	if report.Grade != nil {
		gradeLetter = report.Grade.Grade
		gradeScore = report.Grade.Score
	}

	// Pre-generate proposals and suggestions for all findings
	type findingItem struct {
		finding    review.Finding
		suggestion string
		fixerName  string
	}
	items := make([]findingItem, 0, len(report.Findings))
	suggestionCount := 0

	for _, f := range report.Findings {
		item := findingItem{finding: f}
		fixer := repair.FindFixerForFinding(f)
		if fixer != nil {
			item.fixerName = fixer.Name()
			var content []byte
			if repoRoot != "" {
				content, _ = repair.ReadContainedFile(repoRoot, f.File)
			}
			if len(content) > 0 {
				ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				prop, err := fixer.GenerateProposal(ctx, repoRoot, f, content)
				cancel()
				if err == nil && prop != nil {
					sug := extractSuggestionFromPatch(prop.Patch, f.Line)
					if sug != "" {
						item.suggestion = sug
						suggestionCount++
					}
				}
			}
		}
		items = append(items, item)
	}

	// 1. Header & Summary Verdict Table
	b.WriteString("# 🛡️ m3tal-review PR Report\n\n")
	b.WriteString("| Verdict | Grade | Total Findings | Critical | High | Medium | Low | Suggestions |\n")
	b.WriteString("| :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |\n")
	fmt.Fprintf(&b, "| %s **%s** | **%s** (%d/100) | %d | %d | %d | %d | %d | %d |\n\n",
		verdictEmoji, verdictText, gradeLetter, gradeScore,
		len(report.Findings),
		sevCounts["critical"], sevCounts["high"], sevCounts["medium"], sevCounts["low"]+sevCounts["info"],
		suggestionCount,
	)

	if len(report.Findings) == 0 {
		b.WriteString("No quality, security, or lifecycle issues detected in reviewed files.\n")
		return b.String(), nil
	}

	// 2. Overview Table
	b.WriteString("## 📋 Findings Overview\n\n")
	b.WriteString("| Severity | Rule | Location | Message | Suggestion |\n")
	b.WriteString("| :--- | :--- | :--- | :--- | :---: |\n")
	for _, it := range items {
		f := it.finding
		loc := f.File
		if f.Line > 0 {
			loc = fmt.Sprintf("%s:%d", f.File, f.Line)
		}
		msg := strings.ReplaceAll(f.Message, "|", "\\|")
		if len(msg) > 90 {
			msg = msg[:87] + "..."
		}
		sugStatus := "—"
		if it.suggestion != "" {
			sugStatus = "💡 Available"
		} else if it.fixerName != "" {
			sugStatus = "🔧 Fixable"
		}
		fmt.Fprintf(&b, "| `%s` | `%s` | `%s` | %s | %s |\n",
			strings.ToUpper(f.Severity), f.Rule, loc, msg, sugStatus)
	}
	b.WriteString("\n")

	// 3. Detailed Findings & Inline Suggestions
	b.WriteString("## 🔍 Detailed Review & Suggestions\n\n")
	for i, it := range items {
		f := it.finding
		loc := f.File
		if f.Line > 0 {
			loc = fmt.Sprintf("%s:%d", f.File, f.Line)
		}
		fmt.Fprintf(&b, "### %d. [%s] `%s` at `%s`\n\n", i+1, strings.ToUpper(f.Severity), f.Rule, loc)
		fmt.Fprintf(&b, "- **Message:** %s\n", f.Message)
		if f.Category != "" {
			fmt.Fprintf(&b, "- **Category:** `%s`\n", f.Category)
		}
		if f.Confidence != "" {
			fmt.Fprintf(&b, "- **Confidence:** `%s`\n", f.Confidence)
		}

		// Rationale
		rationale := ""
		if f.Explanation != nil && f.Explanation.RuleRationale != "" {
			rationale = f.Explanation.RuleRationale
		} else if f.Remediation != "" {
			rationale = f.Remediation
		}
		if rationale != "" {
			fmt.Fprintf(&b, "\n> **Deterministic Rationale:**\n> %s\n\n", rationale)
		}

		// Inline Suggestion Block or Remediation
		if it.suggestion != "" {
			b.WriteString("#### 💡 Proposed Suggestion\n")
			b.WriteString("```suggestion\n")
			b.WriteString(it.suggestion)
			if !strings.HasSuffix(it.suggestion, "\n") {
				b.WriteString("\n")
			}
			b.WriteString("```\n\n")
		} else if f.Remediation != "" {
			fmt.Fprintf(&b, "**Remediation:** %s\n\n", f.Remediation)
		}
	}

	if len(report.AcknowledgedFindings) > 0 {
		fmt.Fprintf(&b, "<details>\n<summary>Acknowledged Findings (%d)</summary>\n\n", len(report.AcknowledgedFindings))
		b.WriteString("| Location | Rule | Status | Reason | Actor | Expiry |\n")
		b.WriteString("| --- | --- | --- | --- | --- | --- |\n")
		for _, af := range report.AcknowledgedFindings {
			loc := af.Finding.File
			if af.Finding.Line > 0 {
				loc = fmt.Sprintf("%s:%d", af.Finding.File, af.Finding.Line)
			}
			expiry := "—"
			if af.Acknowledgement.ExpiresAt != nil && !af.Acknowledgement.ExpiresAt.IsZero() {
				expiry = af.Acknowledgement.ExpiresAt.Format("2006-01-02")
			}
			reason := strings.ReplaceAll(af.Acknowledgement.Reason, "|", "\\|")
			fmt.Fprintf(&b, "| `%s` | `%s` | `%s` | %s | `%s` | %s |\n",
				loc, af.Finding.Rule, af.Acknowledgement.Status, reason, af.Acknowledgement.Actor, expiry)
		}
		b.WriteString("\n</details>\n\n")
	}

	b.WriteString("---\n<sub>Generated by m3tal-review deterministic offline engine. Zero external AI calls.</sub>\n")
	return b.String(), nil
}

// extractSuggestionFromPatch parses a unified diff patch and extracts a valid
// single-line GitHub suggestion replacement for targetLine. It refuses hunks
// that edit multiple non-target lines or do not touch targetLine, preventing
// 1-click suggestions from corrupting surrounding code.
func extractSuggestionFromPatch(patch string, targetLine int) string {
	if targetLine < 1 || strings.TrimSpace(patch) == "" {
		return ""
	}
	type hunkEdit struct {
		origLine  int
		deleted   []string
		additions []string
	}
	var edits []hunkEdit
	var targetContextLine string
	hasTargetContext := false

	lines := strings.Split(patch, "\n")
	origLine := 0
	inHunk := false
	var pending *hunkEdit
	flushPending := func() {
		if pending != nil {
			edits = append(edits, *pending)
			pending = nil
		}
	}

	for _, l := range lines {
		if strings.HasPrefix(l, "@@ ") {
			flushPending()
			inHunk = false
			parts := strings.Split(l, " ")
			if len(parts) >= 3 && strings.HasPrefix(parts[1], "-") {
				sub := strings.TrimPrefix(parts[1], "-")
				nums := strings.Split(sub, ",")
				if origStart, err := strconv.Atoi(nums[0]); err == nil {
					origLine = origStart
					inHunk = true
				}
			}
			continue
		}
		if !inHunk || strings.HasPrefix(l, "\\") {
			continue
		}
		switch {
		case strings.HasPrefix(l, "-") && !strings.HasPrefix(l, "---"):
			if pending == nil {
				pending = &hunkEdit{origLine: origLine}
			}
			pending.deleted = append(pending.deleted, strings.TrimPrefix(l, "-"))
			origLine++
		case strings.HasPrefix(l, "+") && !strings.HasPrefix(l, "+++"):
			if pending == nil {
				pending = &hunkEdit{origLine: origLine}
			}
			pending.additions = append(pending.additions, strings.TrimPrefix(l, "+"))
		case strings.HasPrefix(l, " "):
			flushPending()
			if origLine == targetLine {
				targetContextLine = strings.TrimPrefix(l, " ")
				hasTargetContext = true
			}
			origLine++
		}
	}
	flushPending()

	if len(edits) != 1 {
		return ""
	}
	ed := edits[0]
	// Case 1: Single-line replacement of targetLine.
	if len(ed.deleted) == 1 && ed.origLine == targetLine && len(ed.additions) > 0 {
		return strings.Join(ed.additions, "\n")
	}
	// Case 2: Pure insertion immediately before targetLine (e.g. "if (!mounted) return;"):
	// include targetLine's own text so GitHub's single-line replacement preserves targetLine.
	if len(ed.deleted) == 0 && ed.origLine == targetLine && len(ed.additions) > 0 && hasTargetContext {
		withTarget := append(append([]string(nil), ed.additions...), targetContextLine)
		return strings.Join(withTarget, "\n")
	}
	return ""
}
