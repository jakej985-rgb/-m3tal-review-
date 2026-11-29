package bug

import (
	"regexp"
	"strings"

	"github.com/jakej985-rgb/m3tal-review/protocol"
)

var (
	reCD          = regexp.MustCompile(`^\s*cd\s+\S+`)
	reUnquotedArg = regexp.MustCompile(`(?:^|\s)(?:\[\s+-[a-z]\s+|\b(?:cp|mv|cat|source|\.)\s+)\$[A-Za-z_][A-Za-z0-9_]*\b`)
)

// Rules returns all Shell bug detector metadata.
func Rules() []protocol.RuleInfo {
	return []protocol.RuleInfo{
		{ID: "shell/bug/cd-without-exit", Category: protocol.CategoryBug, Severity: protocol.SeverityMedium, Summary: "cd without error handling can execute subsequent commands in wrong directory"},
		{ID: "shell/bug/unquoted-var-expansion", Category: protocol.CategoryBug, Severity: protocol.SeverityMedium, Summary: "Unquoted variable expansion in conditional or file command"},
	}
}

// Analyze runs Shell bug detectors.
func Analyze(filePath string, lines []string, allowed func(int) bool, isWorkflow bool) []protocol.Finding {
	if isWorkflow {
		return nil
	}
	var out []protocol.Finding
	for i, raw := range lines {
		lineNum := i + 1
		if !allowed(lineNum) {
			continue
		}
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if reCD.MatchString(raw) && !strings.Contains(raw, "||") && !strings.Contains(raw, "&&") {
			out = append(out, protocol.Finding{
				Rule: "shell/bug/cd-without-exit", Category: protocol.CategoryBug, Severity: protocol.SeverityMedium, Confidence: protocol.ConfidenceHigh,
				File: filePath, Line: lineNum, Message: "cd without '|| exit' or '&&' can run later commands in the wrong directory",
				Evidence: trimmed, Remediation: "Use 'cd <dir> || exit 1' or a subshell.",
			})
		}
		if reUnquotedArg.MatchString(raw) {
			out = append(out, protocol.Finding{
				Rule: "shell/bug/unquoted-var-expansion", Category: protocol.CategoryBug, Severity: protocol.SeverityMedium, Confidence: protocol.ConfidenceMedium,
				File: filePath, Line: lineNum, Message: "Unquoted variable expansion can break on spaces or glob characters",
				Evidence: trimmed, Remediation: "Double-quote variable expansions (e.g., \"$VAR\").",
			})
		}
	}
	return out
}
