package slop

import (
	"regexp"
	"strings"

	"github.com/jakej985-rgb/m3tal-review/protocol"
)

var reUsingNS = regexp.MustCompile(`^\s*using\s+namespace\s+[A-Za-z_][A-Za-z0-9_:]*\s*;`)

// Rules returns all C/C++ slop detector metadata.
func Rules() []protocol.RuleInfo {
	return []protocol.RuleInfo{
		{ID: "cpp/slop/using-namespace-header", Category: protocol.CategorySlop, Severity: protocol.SeverityLow, Summary: "using namespace directive in header file pollutes includers"},
	}
}

// Analyze runs C/C++ slop detectors.
func Analyze(filePath string, lines []string, allowed func(int) bool, isHeader bool) []protocol.Finding {
	if !isHeader {
		return nil
	}
	var out []protocol.Finding
	inBlock := false
	for i, raw := range lines {
		lineNum := i + 1
		code, nextBlock := stripBlockComments(raw, inBlock)
		inBlock = nextBlock
		if !allowed(lineNum) {
			continue
		}
		trimmed := strings.TrimSpace(raw)
		if strings.TrimSpace(code) == "" {
			continue
		}
		if reUsingNS.MatchString(code) {
			out = append(out, protocol.Finding{
				Rule: "cpp/slop/using-namespace-header", Category: protocol.CategorySlop, Severity: protocol.SeverityLow, Confidence: protocol.ConfidenceHigh,
				File: filePath, Line: lineNum, Message: "using namespace in header file pollutes all translation units",
				Evidence: trimmed, Remediation: "Use explicit namespace qualification in header files.",
			})
		}
	}
	return out
}

func stripBlockComments(raw string, inBlock bool) (string, bool) {
	b := []byte(raw)
	inStr := false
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
		if inStr {
			if b[i] == '\\' && i+1 < len(b) {
				i++
				continue
			}
			if b[i] == '"' {
				inStr = false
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
		if b[i] == '"' {
			inStr = true
		}
	}
	return string(b), inBlock
}
