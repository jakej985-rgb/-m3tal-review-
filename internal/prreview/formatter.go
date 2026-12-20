package prreview

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/jakej985-rgb/m3tal-review/internal/repair"
	"github.com/jakej985-rgb/m3tal-review/internal/review"
)

// ReviewVerdict represents GitHub PR review decision.
type ReviewVerdict string

const (
	VerdictApprove        ReviewVerdict = "APPROVE"
	VerdictRequestChanges ReviewVerdict = "REQUEST_CHANGES"
	VerdictComment        ReviewVerdict = "COMMENT"
)

// InlineComment represents an individual line-level review comment for a PR diff.
type InlineComment struct {
	Path        string `json:"path"`
	Line        int    `json:"line"`
	Side        string `json:"side"` // "RIGHT" for new file lines
	Position    int    `json:"position,omitempty"`
	Body        string `json:"body"`
	Severity    string `json:"severity"`
	Rule        string `json:"rule"`
	HasFixPatch bool   `json:"has_fix_patch"`
}

// PRReviewReport packages the synthesized overview, inline comments, and decision metrics.
type PRReviewReport struct {
	SummaryMarkdown string             `json:"summary_markdown"`
	InlineComments  []InlineComment    `json:"inline_comments"`
	Verdict         ReviewVerdict      `json:"verdict"`
	Grade           review.GradeResult `json:"grade"`
	GateGrade       review.GradeResult `json:"gate_grade"`
	TotalFindings   int                `json:"total_findings"`
	CriticalCount   int                `json:"critical_count"`
	HighCount       int                `json:"high_count"`
	MediumCount     int                `json:"medium_count"`
	LowCount        int                `json:"low_count"`
	SuggestionCount int                `json:"suggestion_count"`
	Synthesis       *PRSynthesis       `json:"synthesis,omitempty"`
	AppsUsed        []string           `json:"apps_used,omitempty"`
	FailedApps      []string           `json:"failed_apps,omitempty"`
	SemanticRan     bool               `json:"semantic_ran,omitempty"`
	Incomplete      bool               `json:"incomplete,omitempty"`
}

// FormatOptions configures report generation.
type FormatOptions struct {
	CommentOnly  bool
	RepoRoot     string
	FileContents map[string][]byte
	AppsUsed     []string
	FailedApps   []string
	SemanticRan  bool
	Incomplete   bool
}

const SummaryMarkerTag = "<!-- m3tal-review:summary -->"

// GeneratePRReview processes findings and git diffs to generate a comprehensive AI-like review.
func GeneratePRReview(findings []review.Finding, fileDiffs []*FileDiff, opts FormatOptions) (*PRReviewReport, error) {
	grade := review.ComputeGrade(findings)
	diffMap := make(map[string]*FileDiff)
	for _, fd := range fileDiffs {
		if fd.NewPath != "" {
			diffMap[fd.NewPath] = fd
		}
		if fd.OldPath != "" {
			diffMap[fd.OldPath] = fd
		}
	}

	readFile := func(path string) ([]byte, error) {
		if opts.FileContents != nil {
			if data, ok := opts.FileContents[path]; ok {
				return data, nil
			}
			if data, ok := opts.FileContents[filepath.ToSlash(path)]; ok {
				return data, nil
			}
			return nil, os.ErrNotExist
		}
		return repair.ReadContainedFile(opts.RepoRoot, path)
	}

	synthesis := SynthesizeChanges(fileDiffs, readFile)

	var gateFindings []review.Finding
	for _, f := range findings {
		sev := strings.ToLower(f.Severity)
		isSlop := strings.EqualFold(f.Category, "slop") || strings.Contains(f.Rule, "/slop/") || f.Rule == "code-slop"
		if !isSlop && sev != "low" && sev != "info" {
			gateFindings = append(gateFindings, f)
		}
	}
	gateGrade := review.ComputeGrade(gateFindings)

	report := &PRReviewReport{
		Grade:         grade,
		GateGrade:     gateGrade,
		TotalFindings: len(findings),
		Synthesis:     synthesis,
		AppsUsed:      opts.AppsUsed,
		FailedApps:    opts.FailedApps,
		SemanticRan:   opts.SemanticRan,
		Incomplete:    opts.Incomplete || len(opts.FailedApps) > 0,
	}

	for _, f := range findings {
		switch strings.ToLower(f.Severity) {
		case "critical":
			report.CriticalCount++
		case "high":
			report.HighCount++
		case "medium":
			report.MediumCount++
		case "low", "info":
			report.LowCount++
		}
	}

	// Compute Review Verdict
	if opts.CommentOnly {
		report.Verdict = VerdictComment
	} else if report.CriticalCount > 0 || report.HighCount > 0 {
		report.Verdict = VerdictRequestChanges
	} else if report.MediumCount > 0 || report.Incomplete {
		report.Verdict = VerdictComment
	} else {
		report.Verdict = VerdictApprove
	}

	// Separate findings:
	// Critical & High -> inline comments on PR diff lines (if mapped)
	// Medium, Low, Nits -> collapsible summary in top-level overview
	var inlineComments []InlineComment
	var summaryFindings []review.Finding

	for _, f := range findings {
		isHighSeverity := strings.ToLower(f.Severity) == "critical" || strings.ToLower(f.Severity) == "high"
		cleanPath := filepath.Clean(f.File)
		fd := diffMap[f.File]
		if fd == nil {
			fd = diffMap[cleanPath]
		}

		pos := 0
		if fd != nil && f.Line > 0 {
			pos = fd.FindPositionForLine(f.Line)
		}

		// Check if finding maps to a diff line in this PR (pos > 0 guarantees it is within a diff hunk)
		if isHighSeverity && pos > 0 {
			// Generate inline comment body with suggestion if possible
			commentBody, hasSuggestion := buildInlineCommentBody(f, opts.RepoRoot, opts.FileContents)
			if hasSuggestion {
				report.SuggestionCount++
			}
			inlineComments = append(inlineComments, InlineComment{
				Path:        f.File,
				Line:        f.Line,
				Side:        "RIGHT",
				Position:    pos,
				Body:        commentBody,
				Severity:    f.Severity,
				Rule:        f.Rule,
				HasFixPatch: hasSuggestion,
			})
		} else {
			summaryFindings = append(summaryFindings, f)
		}
	}
	report.InlineComments = inlineComments

	// Build top-level summary markdown
	report.SummaryMarkdown = buildSummaryMarkdown(report, synthesis, summaryFindings)
	return report, nil
}

func buildInlineCommentBody(f review.Finding, repoRoot string, fileContents map[string][]byte) (string, bool) {
	var b strings.Builder

	fmt.Fprintf(&b, "### ⚠️ Finding: `%s`\n", f.Rule)
	fmt.Fprintf(&b, "**Severity:** `%s` | **Confidence:** `%s`\n\n",
		strings.ToUpper(f.Severity), strings.ToUpper(f.Confidence))
	fmt.Fprintf(&b, "%s\n\n", f.Message)

	// Rationale
	rationale := ""
	if f.Explanation != nil && f.Explanation.RuleRationale != "" {
		rationale = f.Explanation.RuleRationale
	} else if f.Remediation != "" {
		rationale = f.Remediation
	}
	if rationale != "" {
		fmt.Fprintf(&b, "> **Deterministic Rationale:**\n> %s\n\n", rationale)
	}

	// Suggestion generation
	fixer := repair.FindFixerForFinding(f)
	if fixer != nil {
		var content []byte
		if fileContents != nil {
			if data, ok := fileContents[f.File]; ok {
				content = data
			} else if data, ok := fileContents[filepath.ToSlash(f.File)]; ok {
				content = data
			} else {
				return b.String(), false
			}
		} else if repoRoot != "" {
			content, _ = repair.ReadContainedFile(repoRoot, f.File)
		}
		if len(content) > 0 {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			prop, err := fixer.GenerateProposal(ctx, repoRoot, f, content)
			cancel()
			if err == nil && prop != nil {
				sug := extractSuggestionFromPatch(prop.Patch, f.Line)
				if sug != "" {
					b.WriteString("#### 💡 Suggested Fix\n")
					b.WriteString("```suggestion\n")
					b.WriteString(sug)
					if !strings.HasSuffix(sug, "\n") {
						b.WriteString("\n")
					}
					b.WriteString("```\n")
					return b.String(), true
				}
			}
		}
	}

	if f.Remediation != "" {
		fmt.Fprintf(&b, "**Remediation Guidance:**\n```\n%s\n```\n", f.Remediation)
	}

	return b.String(), false
}

func buildSummaryMarkdown(report *PRReviewReport, synthesis *PRSynthesis, remainingFindings []review.Finding) string {
	var b strings.Builder

	// Hidden marker tag for in-place comment updates
	b.WriteString(SummaryMarkerTag + "\n")

	// Header
	verdictEmoji := "✅"
	verdictText := "Approved"
	switch report.Verdict {
	case VerdictRequestChanges:
		verdictEmoji = "❌"
		verdictText = "Changes Requested"
	case VerdictComment:
		verdictEmoji = "⚠️"
		verdictText = "Review Comments"
	}

	b.WriteString("# 🛡️ m3tal-review PR Assessment\n\n")

	// Key Metrics Table
	b.WriteString("| Verdict | Security/Bug Gate | Overall (incl. Slop) | Critical | High | Medium | Low/Style | Suggestions |\n")
	b.WriteString("| :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |\n")
	fmt.Fprintf(&b, "| %s **%s** | **%s** (%d/100) | **%s** (%d/100) | %d | %d | %d | %d | %d |\n\n",
		verdictEmoji, verdictText,
		report.GateGrade.Grade, report.GateGrade.Score,
		report.Grade.Grade, report.Grade.Score,
		report.CriticalCount, report.HighCount, report.MediumCount, report.LowCount,
		report.SuggestionCount,
	)

	if len(report.AppsUsed) > 0 || report.SemanticRan || len(report.FailedApps) > 0 {
		var parts []string
		if len(report.AppsUsed) > 0 {
			parts = append(parts, "apps: `"+strings.Join(report.AppsUsed, "`, `")+"`")
		}
		if report.SemanticRan {
			parts = append(parts, "Go SSA `--semantic`")
		}
		if len(report.FailedApps) > 0 {
			parts = append(parts, "⚠️ failed/incomplete: `"+strings.Join(report.FailedApps, "`, `")+"`")
		}
		fmt.Fprintf(&b, "**Engines:** %s\n\n", strings.Join(parts, " | "))
	}

	// Executive Walkthrough & Summary
	b.WriteString("## 🔎 Walkthrough & Impact\n\n")
	if synthesis != nil && synthesis.Overview != "" {
		b.WriteString(synthesis.Overview + "\n")
	}

	// Architectural Taxonomy Breakdown Table
	b.WriteString("### 📐 Component Walkthrough\n\n")
	b.WriteString("| Component | File | Modifications & Symbols | Risk |\n")
	b.WriteString("| :--- | :--- | :--- | :--- |\n")

	categories := []TaxonomyCategory{
		TaxonomyArchAndAPI,
		TaxonomyCoreLogic,
		TaxonomySecurityAndAuth,
		TaxonomyDepsAndConfig,
		TaxonomyDocs,
		TaxonomyTestsAndTooling,
	}

	for _, cat := range categories {
		files := synthesis.TaxonomyGroups[cat]
		if len(files) == 0 {
			continue
		}
		for _, f := range files {
			riskBadge := fmt.Sprintf("`%s`", f.Risk)
			if f.Risk == "High" {
				riskBadge = "🚨 **High**"
			} else if f.Risk == "Moderate" {
				riskBadge = "⚡ **Moderate**"
			}
			fmt.Fprintf(&b, "| **%s** | `%s` | %s (+%d/-%d) | %s |\n",
				cat, f.Path, f.SummaryText, f.Additions, f.Deletions, riskBadge)
		}
	}
	b.WriteString("\n")

	// Actionable Review Checklist
	b.WriteString("## 📋 Review Checklist\n\n")
	if report.CriticalCount == 0 && report.HighCount == 0 {
		b.WriteString("- [x] **Zero Critical/High Defects:** No blocking security or correctness vulnerabilities.\n")
	} else {
		fmt.Fprintf(&b, "- [ ] **Remediate High-Severity Issues:** %d critical/high issue(s) require resolution.\n",
			report.CriticalCount+report.HighCount)
	}
	if report.SuggestionCount > 0 {
		fmt.Fprintf(&b, "- [ ] **Apply 1-Click Suggestions:** %d automated inline suggestion(s) ready to commit.\n",
			report.SuggestionCount)
	}
	b.WriteString("- [x] **Deterministic Static Gate:** Evaluated without non-deterministic AI hallucinations.\n\n")

	// Collapsible Lower Severity Findings (to prevent notification spam)
	if len(remainingFindings) > 0 {
		hasHigh := false
		for _, rf := range remainingFindings {
			s := strings.ToLower(rf.Severity)
			if s == "critical" || s == "high" {
				hasHigh = true
				break
			}
		}
		summaryTitle := fmt.Sprintf("Code Quality, Style & Minor Findings (%d)", len(remainingFindings))
		if hasHigh {
			summaryTitle = fmt.Sprintf("Additional Findings & Non-Diff Issues (%d)", len(remainingFindings))
		}
		fmt.Fprintf(&b, "<details>\n<summary><b>%s</b></summary>\n\n", summaryTitle)
		b.WriteString("| Severity | Rule | Location | Message |\n")
		b.WriteString("| :--- | :--- | :--- | :--- |\n")
		for _, rf := range remainingFindings {
			loc := rf.File
			if rf.Line > 0 {
				loc = fmt.Sprintf("%s:%d", rf.File, rf.Line)
			}
			msg := strings.ReplaceAll(rf.Message, "|", "\\|")
			if len(msg) > 90 {
				msg = msg[:87] + "..."
			}
			fmt.Fprintf(&b, "| `%s` | `%s` | `%s` | %s |\n",
				strings.ToUpper(rf.Severity), rf.Rule, loc, msg)
		}
		b.WriteString("\n</details>\n\n")
	}

	b.WriteString("---\n<sub>Generated by m3tal-review deterministic offline engine. Zero external AI calls.</sub>\n")
	return b.String()
}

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
	if len(ed.deleted) == 1 && ed.origLine == targetLine && len(ed.additions) > 0 {
		return strings.Join(ed.additions, "\n")
	}
	if len(ed.deleted) == 0 && ed.origLine == targetLine && len(ed.additions) > 0 && hasTargetContext {
		withTarget := append(append([]string(nil), ed.additions...), targetContextLine)
		return strings.Join(withTarget, "\n")
	}
	return ""
}

// FormatFixProposalsComment synthesizes deterministic repair patches for all auto-fixable findings.
func FormatFixProposalsComment(findings []review.Finding, repoRoot string) string {
	return FormatFixProposalsCommentWithContents(findings, repoRoot, nil)
}

// FormatFixProposalsCommentWithContents synthesizes deterministic repair patches using explicit
// PR-head fileContents when provided (preventing wrong-revision checkout reads on remote diffs).
func FormatFixProposalsCommentWithContents(findings []review.Finding, repoRoot string, fileContents map[string][]byte) string {
	var b strings.Builder
	b.WriteString("### 🔧 Deterministic Repair Proposals (`@m3tal-review fix`)\n\n")

	count := 0
	seen := make(map[string]bool)
	for _, f := range findings {
		fixer := repair.FindFixerForFinding(f)
		if fixer == nil {
			continue
		}
		key := fmt.Sprintf("%s:%d:%s", f.File, f.Line, fixer.Name())
		if seen[key] {
			continue
		}
		seen[key] = true

		var content []byte
		if fileContents != nil {
			content = fileContents[f.File]
		} else {
			if repoRoot != "" {
				content, _ = repair.ReadContainedFile(repoRoot, f.File)
			}
			if len(content) == 0 && f.Snippet != "" {
				content = []byte(f.Snippet)
			}
		}
		if len(content) == 0 {
			continue
		}

		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		prop, err := fixer.GenerateProposal(ctx, repoRoot, f, content)
		cancel()
		if err != nil || prop == nil || strings.TrimSpace(prop.Patch) == "" {
			continue
		}

		count++
		fmt.Fprintf(&b, "#### %d. `%s` — `%s:%d` (`%s`)\n\n", count, f.Rule, f.File, f.Line, fixer.Name())
		fmt.Fprintf(&b, "```diff\n%s\n```\n\n", strings.TrimSpace(prop.Patch))
		if count >= 15 {
			break
		}
	}

	if count == 0 {
		b.WriteString("No auto-fixable findings were detected in this PR diff.\n")
	} else {
		fmt.Fprintf(&b, "Run `m3tal-review repair --apply` locally to apply allowlisted fixes in a verified sandbox.\n")
	}
	b.WriteString("\n<sub>Pure deterministic repair synthesis — no AI models invoked.</sub>")
	return b.String()
}
