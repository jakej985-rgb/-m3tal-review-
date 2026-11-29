package slop

import (
	"regexp"
	"strings"

	"github.com/jakej985-rgb/m3tal-review/protocol"
)

var (
	reIconButton           = regexp.MustCompile(`\bIconButton\s*\(`)
	reTooltipOrSem         = regexp.MustCompile(`\b(?:tooltip|semanticLabel)\s*:`)
	rePrintCall            = regexp.MustCompile(`\bprint\s*\(`)
	reNonNullableBoolDecl  = regexp.MustCompile(`\bbool\s+([A-Za-z_][A-Za-z0-9_]*)\b`)
	reNullableBoolDecl     = regexp.MustCompile(`\bbool\?\s+([A-Za-z_][A-Za-z0-9_]*)\b`)
	reIdentBoolCompare     = regexp.MustCompile(`\b([A-Za-z_][A-Za-z0-9_]*)\s*[!=]=\s*(?:true|false)\b`)
	reKnownNonNullBoolExpr = regexp.MustCompile(`(?:\b[A-Za-z_][A-Za-z0-9_]*|\))\.(?:isEmpty|isNotEmpty|contains|startsWith|endsWith|any|every)\b(?:\([^)]*\))?\s*[!=]=\s*(?:true|false)\b`)
)

// Rules returns all Dart/Flutter slop detector metadata.
func Rules() []protocol.RuleInfo {
	return []protocol.RuleInfo{
		{ID: "dart/slop/missing-semantics-label", Category: protocol.CategorySlop, Severity: protocol.SeverityLow, Summary: "IconButton lacks tooltip or semanticLabel for screen readers"},
		{ID: "dart/slop/print-in-prod", Category: protocol.CategorySlop, Severity: protocol.SeverityLow, Summary: "Debug print() call left in non-test Dart code"},
		{ID: "dart/slop/redundant-bool-compare", Category: protocol.CategorySlop, Severity: protocol.SeverityLow, Summary: "Redundant comparison to boolean literal"},
	}
}

func isKnownNonNullableBoolCompare(raw string, nonNullBools, nullableBools map[string]bool) bool {
	if reKnownNonNullBoolExpr.MatchString(raw) {
		return true
	}
	for _, m := range reIdentBoolCompare.FindAllStringSubmatch(raw, -1) {
		if len(m) == 2 {
			ident := m[1]
			if nonNullBools[ident] && !nullableBools[ident] {
				return true
			}
		}
	}
	return false
}

// Analyze runs Dart/Flutter slop detectors.
func Analyze(filePath string, lines []string, allowed func(int) bool, isTest bool) []protocol.Finding {
	nonNullBools := make(map[string]bool)
	nullableBools := make(map[string]bool)
	for _, raw := range lines {
		for _, m := range reNonNullableBoolDecl.FindAllStringSubmatch(raw, -1) {
			if len(m) == 2 {
				nonNullBools[m[1]] = true
			}
		}
		for _, m := range reNullableBoolDecl.FindAllStringSubmatch(raw, -1) {
			if len(m) == 2 {
				nullableBools[m[1]] = true
			}
		}
	}

	var out []protocol.Finding
	for i, raw := range lines {
		lineNum := i + 1
		if !allowed(lineNum) {
			continue
		}
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "//") {
			continue
		}
		if reIconButton.MatchString(raw) {
			end := i + 5
			if end > len(lines) {
				end = len(lines)
			}
			window := strings.Join(lines[i:end], "\n")
			if !reTooltipOrSem.MatchString(window) {
				out = append(out, protocol.Finding{
					Rule: "dart/slop/missing-semantics-label", Category: protocol.CategorySlop, Severity: protocol.SeverityLow, Confidence: protocol.ConfidenceMedium,
					File: filePath, Line: lineNum, Message: "IconButton is missing tooltip or semanticLabel for accessibility",
					Evidence: trimmed, Remediation: "Add tooltip: '...' so screen readers announce the button action.",
				})
			}
		}
		if !isTest && rePrintCall.MatchString(raw) {
			out = append(out, protocol.Finding{
				Rule: "dart/slop/print-in-prod", Category: protocol.CategorySlop, Severity: protocol.SeverityLow, Confidence: protocol.ConfidenceHigh,
				File: filePath, Line: lineNum, Message: "Avoid print() in production Dart/Flutter code",
				Evidence: trimmed, Remediation: "Use a structured logger or debugPrint() guarded by kDebugMode.",
			})
		}
		if isKnownNonNullableBoolCompare(raw, nonNullBools, nullableBools) {
			out = append(out, protocol.Finding{
				Rule: "dart/slop/redundant-bool-compare", Category: protocol.CategorySlop, Severity: protocol.SeverityLow, Confidence: protocol.ConfidenceHigh,
				File: filePath, Line: lineNum, Message: "Redundant boolean literal comparison",
				Evidence: trimmed, Remediation: "Use the boolean expression directly or negate with !.",
			})
		}
	}
	return out
}
