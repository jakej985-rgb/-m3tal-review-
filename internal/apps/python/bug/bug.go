package bug

import (
	"regexp"
	"strings"

	"github.com/jakej985-rgb/m3tal-review/protocol"
)

var (
	reBareExcept = regexp.MustCompile(`^\s*except\s*:\s*(#.*)?$`)
	reMutableDef = regexp.MustCompile(`^\s*(?:async\s+)?def\s+\w+\s*\([^)]*=\s*(?:\[\]|\{\}|set\(\)|list\(\)|dict\(\))`)
)

// Rules returns all Python bug detector metadata.
func Rules() []protocol.RuleInfo {
	return []protocol.RuleInfo{
		{ID: "py/bug/bare-except", Category: protocol.CategoryBug, Severity: protocol.SeverityMedium, Summary: "Bare except catches SystemExit and KeyboardInterrupt"},
		{ID: "py/bug/mutable-default-arg", Category: protocol.CategoryBug, Severity: protocol.SeverityMedium, Summary: "Mutable default argument is shared across calls"},
	}
}

func maskPythonCodeLines(lines []string) []string {
	src := strings.Join(lines, "\n")
	var out strings.Builder
	out.Grow(len(src))
	i := 0
	n := len(src)
	for i < n {
		c := src[i]
		if c == '#' {
			for i < n && src[i] != '\n' {
				out.WriteByte(' ')
				i++
			}
			continue
		}
		if (c == '"' || c == '\'') && i+2 < n && src[i+1] == c && src[i+2] == c {
			q := c
			out.WriteString("   ")
			i += 3
			for i < n {
				if i+2 < n && src[i] == q && src[i+1] == q && src[i+2] == q {
					out.WriteString("   ")
					i += 3
					break
				}
				if src[i] == '\n' {
					out.WriteByte('\n')
				} else {
					out.WriteByte(' ')
				}
				i++
			}
			continue
		}
		if c == '"' || c == '\'' {
			q := c
			out.WriteByte(q)
			i++
			for i < n && src[i] != q && src[i] != '\n' {
				if src[i] == '\\' && i+1 < n && src[i+1] != '\n' {
					out.WriteString("  ")
					i += 2
					continue
				}
				out.WriteByte(' ')
				i++
			}
			if i < n && src[i] == q {
				out.WriteByte(q)
				i++
			}
			continue
		}
		out.WriteByte(c)
		i++
	}
	return strings.Split(out.String(), "\n")
}

// Analyze runs Python bug detectors.
func Analyze(filePath string, lines []string, allowed func(int) bool) []protocol.Finding {
	var out []protocol.Finding
	isStub := strings.HasSuffix(strings.ToLower(filePath), ".pyi")
	masked := maskPythonCodeLines(lines)
	for i, raw := range lines {
		lineNum := i + 1
		if !allowed(lineNum) {
			continue
		}
		code := masked[i]
		if strings.TrimSpace(code) == "" {
			continue
		}
		trimmed := strings.TrimSpace(raw)
		if reBareExcept.MatchString(code) {
			out = append(out, protocol.Finding{
				Rule: "py/bug/bare-except", Category: protocol.CategoryBug, Severity: protocol.SeverityMedium, Confidence: protocol.ConfidenceHigh,
				File: filePath, Line: lineNum, Message: "Bare except: catches BaseException including KeyboardInterrupt",
				Evidence: trimmed, Remediation: "Catch Exception or a specific exception type.",
			})
		}
		if !isStub && reMutableDef.MatchString(code) {
			out = append(out, protocol.Finding{
				Rule: "py/bug/mutable-default-arg", Category: protocol.CategoryBug, Severity: protocol.SeverityMedium, Confidence: protocol.ConfidenceHigh,
				File: filePath, Line: lineNum, Message: "Mutable default argument is shared across function calls",
				Evidence: trimmed, Remediation: "Default to None and initialize inside the function body.",
			})
		}
	}
	return out
}
