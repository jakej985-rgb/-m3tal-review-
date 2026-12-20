package slop

import (
	"regexp"
	"strings"

	"github.com/jakej985-rgb/m3tal-review/protocol"
)

var (
	reBoolCmp = regexp.MustCompile(`(?:==|!=)\s*(?:True|False)\b`)
	reNoneEq  = regexp.MustCompile(`(?:==|!=)\s*None\b`)
)

// Rules returns all Python slop detector metadata.
func Rules() []protocol.RuleInfo {
	return []protocol.RuleInfo{
		{ID: "py/slop/redundant-bool-compare", Category: protocol.CategorySlop, Severity: protocol.SeverityLow, Summary: "Redundant comparison to True/False"},
		{ID: "py/slop/none-equality", Category: protocol.CategorySlop, Severity: protocol.SeverityLow, Summary: "Use 'is None' / 'is not None' instead of == / !="},
	}
}

func maskPythonSlopLines(lines []string) []string {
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
			out.WriteByte(' ')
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
				out.WriteByte(' ')
				i++
			}
			continue
		}
		out.WriteByte(c)
		i++
	}
	return strings.Split(out.String(), "\n")
}

// Analyze runs Python slop detectors.
func Analyze(filePath string, lines []string, allowed func(int) bool) []protocol.Finding {
	var out []protocol.Finding
	masked := maskPythonSlopLines(lines)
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
		if reBoolCmp.MatchString(code) {
			out = append(out, protocol.Finding{
				Rule: "py/slop/redundant-bool-compare", Category: protocol.CategorySlop, Severity: protocol.SeverityLow, Confidence: protocol.ConfidenceHigh,
				File: filePath, Line: lineNum, Message: "Redundant comparison to True/False",
				Evidence: trimmed, Remediation: "Use the boolean expression directly or 'not expr'.",
			})
		}
		if reNoneEq.MatchString(code) {
			out = append(out, protocol.Finding{
				Rule: "py/slop/none-equality", Category: protocol.CategorySlop, Severity: protocol.SeverityLow, Confidence: protocol.ConfidenceHigh,
				File: filePath, Line: lineNum, Message: "Comparison to None using ==/!= instead of 'is'/'is not'",
				Evidence: trimmed, Remediation: "Use 'is None' or 'is not None'.",
			})
		}
	}
	return out
}
