package slop

import (
	"regexp"
	"strings"

	"github.com/jakej985-rgb/m3tal-review/protocol"
)

var (
	reIconButton           = regexp.MustCompile(`\bIconButton\s*\(`)
	reTooltipOrSem         = regexp.MustCompile(`\b(?:tooltip|semanticLabel)\s*:`)
	rePrintCall            = regexp.MustCompile(`(?:^|[^A-Za-z0-9_.])print\s*\(`)
	reNonNullableBoolDecl  = regexp.MustCompile(`\bbool\s+([A-Za-z_][A-Za-z0-9_]*)\b`)
	reNullableBoolDecl     = regexp.MustCompile(`\bbool\?\s+([A-Za-z_][A-Za-z0-9_]*)\b`)
	reIdentBoolCompare     = regexp.MustCompile(`(?:^|[^A-Za-z0-9_.?])([A-Za-z_][A-Za-z0-9_]*)\s*[!=]=\s*(?:true|false)\b`)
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

func isKnownNonNullableBoolCompare(code string, nonNullBools, nullableBools map[string]bool) bool {
	if !strings.Contains(code, "?..") && !strings.Contains(code, "?.") && reKnownNonNullBoolExpr.MatchString(code) {
		return true
	}
	for _, m := range reIdentBoolCompare.FindAllStringSubmatch(code, -1) {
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
	maskedLines := make([]string, len(lines))
	inBlock := false
	for i, raw := range lines {
		maskedLines[i], inBlock = maskDartSlopLine(raw, inBlock)
	}

	nonNullBools := make(map[string]bool)
	nullableBools := make(map[string]bool)
	for _, code := range maskedLines {
		for _, m := range reNonNullableBoolDecl.FindAllStringSubmatch(code, -1) {
			if len(m) == 2 {
				nonNullBools[m[1]] = true
			}
		}
		for _, m := range reNullableBoolDecl.FindAllStringSubmatch(code, -1) {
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
		code := maskedLines[i]
		trimmed := strings.TrimSpace(raw)
		if strings.TrimSpace(code) == "" {
			continue
		}
		if !isTest && reIconButton.MatchString(code) {
			window := extractIconButtonCall(maskedLines, i)
			if !reTooltipOrSem.MatchString(window) {
				out = append(out, protocol.Finding{
					Rule: "dart/slop/missing-semantics-label", Category: protocol.CategorySlop, Severity: protocol.SeverityLow, Confidence: protocol.ConfidenceMedium,
					File: filePath, Line: lineNum, Message: "IconButton is missing tooltip or semanticLabel for accessibility",
					Evidence: trimmed, Remediation: "Add tooltip: '...' so screen readers announce the button action.",
				})
			}
		}
		if !isTest && rePrintCall.MatchString(code) {
			out = append(out, protocol.Finding{
				Rule: "dart/slop/print-in-prod", Category: protocol.CategorySlop, Severity: protocol.SeverityLow, Confidence: protocol.ConfidenceHigh,
				File: filePath, Line: lineNum, Message: "Avoid print() in production Dart/Flutter code",
				Evidence: trimmed, Remediation: "Use a structured logger or debugPrint() guarded by kDebugMode.",
			})
		}
		if isKnownNonNullableBoolCompare(code, nonNullBools, nullableBools) {
			out = append(out, protocol.Finding{
				Rule: "dart/slop/redundant-bool-compare", Category: protocol.CategorySlop, Severity: protocol.SeverityLow, Confidence: protocol.ConfidenceHigh,
				File: filePath, Line: lineNum, Message: "Redundant boolean literal comparison",
				Evidence: trimmed, Remediation: "Use the boolean expression directly or negate with !.",
			})
		}
	}
	return out
}

func extractIconButtonCall(maskedLines []string, startIdx int) string {
	loc := reIconButton.FindStringIndex(maskedLines[startIdx])
	if loc == nil {
		return maskedLines[startIdx]
	}
	depth := 0
	started := false
	maxEnd := startIdx + 25
	if maxEnd > len(maskedLines) {
		maxEnd = len(maskedLines)
	}
	var sb strings.Builder
	for i := startIdx; i < maxEnd; i++ {
		line := maskedLines[i]
		startCol := 0
		if i == startIdx {
			startCol = loc[0]
		}
		for j := startCol; j < len(line); j++ {
			sb.WriteByte(line[j])
			if line[j] == '(' {
				depth++
				started = true
			} else if line[j] == ')' {
				depth--
				if started && depth <= 0 {
					return sb.String()
				}
			}
		}
		sb.WriteByte('\n')
	}
	return sb.String()
}

func maskDartSlopLine(raw string, inBlock bool) (string, bool) {
	b := []byte(raw)
	var quote byte
	for i := 0; i < len(b); i++ {
		if inBlock {
			if i+1 < len(b) && b[i] == '*' && b[i+1] == '/' {
				b[i], b[i+1] = ' ', ' '
				i++
				inBlock = false
			} else {
				b[i] = ' '
			}
			continue
		}
		if quote != 0 {
			if b[i] == '\\' && i+1 < len(b) {
				b[i], b[i+1] = ' ', ' '
				i++
				continue
			}
			if b[i] == quote {
				quote = 0
			} else {
				b[i] = ' '
			}
			continue
		}
		if i+1 < len(b) && b[i] == '/' && b[i+1] == '/' {
			for j := i; j < len(b); j++ {
				b[j] = ' '
			}
			break
		}
		if i+1 < len(b) && b[i] == '/' && b[i+1] == '*' {
			b[i], b[i+1] = ' ', ' '
			i++
			inBlock = true
			continue
		}
		if b[i] == '"' || b[i] == '\'' {
			quote = b[i]
		}
	}
	return string(b), inBlock
}
