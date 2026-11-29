package bug

import (
	"regexp"
	"strings"

	"github.com/jakej985-rgb/m3tal-review/protocol"
)

var (
	reAwaitLine       = regexp.MustCompile(`\bawait\b`)
	reContextUse      = regexp.MustCompile(`\b(?:Navigator|ScaffoldMessenger|Theme|MediaQuery|FocusScope|showDialog)\.of\s*\(\s*context\b`)
	reMountedGuard    = regexp.MustCompile(`\bmounted\b`)
	reEmptyCatchBlock = regexp.MustCompile(`\bcatch\s*\([^)]*\)\s*\{\s*\}`)
)

// Rules returns all Dart/Flutter bug detector metadata.
func Rules() []protocol.RuleInfo {
	return []protocol.RuleInfo{
		{ID: "dart/bug/async-build-context", Category: protocol.CategoryBug, Severity: protocol.SeverityHigh, Summary: "BuildContext used across an async gap without a mounted check"},
		{ID: "dart/bug/empty-catch", Category: protocol.CategoryBug, Severity: protocol.SeverityMedium, Summary: "Empty catch block silently swallows exceptions"},
	}
}

// Analyze runs Dart/Flutter bug detectors.
func Analyze(filePath string, lines []string, allowed func(int) bool) []protocol.Finding {
	var out []protocol.Finding
	sawAwait := false
	sawMounted := false

	for i, raw := range lines {
		lineNum := i + 1
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "//") {
			continue
		}
		if reMountedGuard.MatchString(raw) {
			sawMounted = true
		}
		if reAwaitLine.MatchString(raw) {
			sawAwait = true
			sawMounted = false
		}
		if strings.HasPrefix(trimmed, "}") {
			sawAwait = false
			sawMounted = false
		}
		if !allowed(lineNum) {
			continue
		}
		if sawAwait && !sawMounted && reContextUse.MatchString(raw) {
			out = append(out, protocol.Finding{
				Rule: "dart/bug/async-build-context", Category: protocol.CategoryBug, Severity: protocol.SeverityHigh, Confidence: protocol.ConfidenceMedium,
				File: filePath, Line: lineNum, Message: "BuildContext used after await without checking context.mounted",
				Evidence: trimmed, Remediation: "Guard with 'if (!context.mounted) return;' before using BuildContext after await.",
			})
		}
		if reEmptyCatchBlock.MatchString(raw) {
			out = append(out, protocol.Finding{
				Rule: "dart/bug/empty-catch", Category: protocol.CategoryBug, Severity: protocol.SeverityMedium, Confidence: protocol.ConfidenceHigh,
				File: filePath, Line: lineNum, Message: "Empty catch block silently swallows errors",
				Evidence: trimmed, Remediation: "Log, handle, or rethrow the caught exception.",
			})
		}
	}
	return out
}
