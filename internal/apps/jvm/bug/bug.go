package bug

import (
	"regexp"
	"strings"

	"github.com/jakej985-rgb/m3tal-review/protocol"
)

var reGlobalScope = regexp.MustCompile(`\bGlobalScope\s*\.\s*(launch|async)\b`)

// Rules returns all JVM bug detector metadata.
func Rules() []protocol.RuleInfo {
	return []protocol.RuleInfo{
		{ID: "jvm/bug/coroutine-global-scope", Category: protocol.CategoryBug, Severity: protocol.SeverityMedium, Summary: "GlobalScope.launch/async leaks coroutines beyond structured concurrency"},
	}
}

// Analyze runs JVM bug detectors.
func Analyze(filePath string, lines []string, allowed func(int) bool) []protocol.Finding {
	var out []protocol.Finding
	inBlock := false
	for i, raw := range lines {
		lineNum := i + 1
		code, nextBlock := maskJVMLine(raw, inBlock)
		inBlock = nextBlock
		if !allowed(lineNum) {
			continue
		}
		trimmed := strings.TrimSpace(raw)
		if strings.TrimSpace(code) == "" {
			continue
		}
		if reGlobalScope.MatchString(code) {
			out = append(out, protocol.Finding{
				Rule: "jvm/bug/coroutine-global-scope", Category: protocol.CategoryBug, Severity: protocol.SeverityMedium, Confidence: protocol.ConfidenceHigh,
				File: filePath, Line: lineNum, Message: "GlobalScope.launch/async bypasses structured concurrency",
				Evidence: trimmed, Remediation: "Use a lifecycle-bound CoroutineScope (viewModelScope, lifecycleScope, or injected scope).",
			})
		}
	}
	return out
}

func maskJVMLine(raw string, inBlock bool) (string, bool) {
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
