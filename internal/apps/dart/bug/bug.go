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
func Analyze(filePath string, lines []string, allowed func(int) bool, isTest bool) []protocol.Finding {
	var out []protocol.Finding
	sawAwait := false
	sawMounted := false
	awaitDepth := 0
	braceDepth := 0
	inBlockComment := false

	for i, raw := range lines {
		lineNum := i + 1
		trimmed := strings.TrimSpace(raw)
		code := ""
		code, inBlockComment = maskDartCode(raw, inBlockComment)
		if strings.TrimSpace(code) == "" {
			continue
		}
		if reMountedGuard.MatchString(code) {
			sawMounted = true
		}
		if !isTest && sawAwait && !sawMounted && allowed(lineNum) && reContextUse.MatchString(code) {
			out = append(out, protocol.Finding{
				Rule: "dart/bug/async-build-context", Category: protocol.CategoryBug, Severity: protocol.SeverityHigh, Confidence: protocol.ConfidenceMedium,
				File: filePath, Line: lineNum, Message: "BuildContext used after await without checking context.mounted",
				Evidence: trimmed, Remediation: "Guard with 'if (!context.mounted) return;' before using BuildContext after await.",
			})
		}
		if reAwaitLine.MatchString(code) {
			sawAwait = true
			sawMounted = false
			if awaitDepth == 0 {
				awaitDepth = braceDepth
				if awaitDepth < 1 {
					awaitDepth = 1
				}
			}
		}
		for j := 0; j < len(code); j++ {
			switch code[j] {
			case '{':
				braceDepth++
			case '}':
				braceDepth--
				if braceDepth < 0 {
					braceDepth = 0
				}
				if sawAwait && braceDepth < awaitDepth {
					sawAwait = false
					sawMounted = false
					awaitDepth = 0
				}
			}
		}
		if strings.HasPrefix(trimmed, "}") && braceDepth == 0 {
			sawAwait = false
			sawMounted = false
			awaitDepth = 0
		}
		if allowed(lineNum) && reEmptyCatchBlock.MatchString(code) {
			out = append(out, protocol.Finding{
				Rule: "dart/bug/empty-catch", Category: protocol.CategoryBug, Severity: protocol.SeverityMedium, Confidence: protocol.ConfidenceHigh,
				File: filePath, Line: lineNum, Message: "Empty catch block silently swallows errors",
				Evidence: trimmed, Remediation: "Log, handle, or rethrow the caught exception.",
			})
		}
	}
	return out
}

func maskDartCode(raw string, inBlock bool) (string, bool) {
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
