package security

import (
	"regexp"
	"strings"

	"github.com/jakej985-rgb/m3tal-review/internal/review/rulekit"
	"github.com/jakej985-rgb/m3tal-review/protocol"
)

var (
	reEval           = regexp.MustCompile(`(?:^|[^A-Za-z0-9_$.])eval\s*\(`)
	reChildProcExec  = regexp.MustCompile(`(?:^|[^A-Za-z0-9_$.])exec\s*\(|\b(?:cp|childProcess|child_process)\.exec\s*\(`)
	reChildProcRef   = regexp.MustCompile(`['"](?:node:)?child_process['"]`)
	reDOMXSS         = regexp.MustCompile(`(\.innerHTML\s*=|\.outerHTML\s*=|dangerouslySetInnerHTML)`)
	reSafeEmptyHTML  = regexp.MustCompile(`\.(?:innerHTML|outerHTML)\s*=\s*(?:""|''|\x60\x60)\s*;?\s*$`)
	reDOMPurifyClean = regexp.MustCompile(`\bDOMPurify\.sanitize\s*\(`)
)

// Rules returns all TS/JS security detector metadata.
func Rules() []protocol.RuleInfo {
	return []protocol.RuleInfo{
		{ID: "ts/security/eval-call", Category: protocol.CategorySecurity, Severity: protocol.SeverityHigh, Summary: "Dynamic code execution via eval()"},
		{ID: "ts/security/child-process-exec", Category: protocol.CategorySecurity, Severity: protocol.SeverityHigh, Summary: "Shell command execution via child_process.exec()"},
		{ID: "ts/security/dom-xss", Category: protocol.CategorySecurity, Severity: protocol.SeverityHigh, Summary: "DOM XSS sink (innerHTML/outerHTML/dangerouslySetInnerHTML)"},
	}
}

func hasChildProcessImport(maskedLines, rawLines []string) bool {
	for i, raw := range rawLines {
		if i < len(maskedLines) && strings.TrimSpace(maskedLines[i]) == "" {
			continue
		}
		if reChildProcRef.MatchString(raw) {
			return true
		}
	}
	return false
}

// Analyze runs TS/JS security detectors over masked and raw lines.
func Analyze(filePath, _ string, maskedLines, rawLines []string, allowed func(int) bool) []protocol.Finding {
	var out []protocol.Finding
	hasChildProc := hasChildProcessImport(maskedLines, rawLines)
	for i, mLine := range maskedLines {
		lineNum := i + 1
		if !allowed(lineNum) {
			continue
		}
		trimmed := strings.TrimSpace(mLine)
		if trimmed == "" {
			continue
		}
		rawTrimmed := strings.TrimSpace(rawLines[i])
		if reEval.MatchString(trimmed) && !strings.HasPrefix(trimmed, "function eval") {
			out = append(out, protocol.Finding{
				Rule: "ts/security/eval-call", Category: protocol.CategorySecurity, Severity: protocol.SeverityHigh, Confidence: protocol.ConfidenceHigh,
				File: filePath, Line: lineNum, Message: "eval() executes arbitrary strings as code",
				Evidence: rawTrimmed, Remediation: "Replace eval() with safe parsing (e.g., JSON.parse) or explicit dispatch.",
			})
		}
		if hasChildProc && reChildProcExec.MatchString(trimmed) && !strings.HasPrefix(trimmed, "function exec") {
			out = append(out, protocol.Finding{
				Rule: "ts/security/child-process-exec", Category: protocol.CategorySecurity, Severity: protocol.SeverityHigh, Confidence: protocol.ConfidenceMedium,
				File: filePath, Line: lineNum, Message: "child_process.exec() invokes a shell and risks command injection",
				Evidence: rawTrimmed, Remediation: "Use execFile() or spawn() with an explicit argument array.",
			})
		}
		if loc := reDOMXSS.FindStringIndex(mLine); loc != nil && !reSafeEmptyHTML.MatchString(rawTrimmed) && !reDOMPurifyClean.MatchString(rawTrimmed) {
			matched := mLine[loc[0]:loc[1]]
			staticAssignment := strings.Contains(matched, "=") &&
				(strings.HasPrefix(matched, ".innerHTML") || strings.HasPrefix(matched, ".outerHTML"))
			if !(staticAssignment && i < len(rawLines) && rulekit.StaticStringRHSAt(strings.Join(rawLines[i:], "\n"), loc[1])) {
				out = append(out, protocol.Finding{
					Rule: "ts/security/dom-xss", Category: protocol.CategorySecurity, Severity: protocol.SeverityHigh, Confidence: protocol.ConfidenceHigh,
					File: filePath, Line: lineNum, Message: "Potential DOM XSS via HTML sink assignment",
					Evidence: rawTrimmed, Remediation: "Use textContent or sanitize HTML with DOMPurify before rendering.",
				})
			}
		}
	}
	return out
}
