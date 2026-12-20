package security

import (
	"regexp"
	"strings"

	"github.com/jakej985-rgb/m3tal-review/protocol"
)

var (
	reEvalExec   = regexp.MustCompile(`(?:^|[^A-Za-z0-9_.])(?:eval|exec)\s*\(`)
	reDefEval    = regexp.MustCompile(`\bdef\s+(?:eval|exec)\s*\(`)
	reShellTrue  = regexp.MustCompile(`\bsubprocess\.(?:run|Popen|call|check_call|check_output)\s*\([^)]*shell\s*=\s*True`)
	reDeser      = regexp.MustCompile(`\b(?:pickle|cPickle|marshal)\.loads?\s*\(`)
	reSQLFString = regexp.MustCompile(`\.(?:execute|executemany|executescript)\s*\(\s*[fF]["']`)
)

// maskPythonNonCode blanks Python # comments and string/docstring contents,
// keeping quote delimiters and f-string prefixes so f-string SQL checks still work.
func maskPythonLines(lines []string) []string {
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
			out.WriteByte(q)
			out.WriteByte(' ')
			out.WriteByte(' ')
			i += 3
			for i < n {
				if i+2 < n && src[i] == q && src[i+1] == q && src[i+2] == q {
					out.WriteByte(' ')
					out.WriteByte(' ')
					out.WriteByte(q)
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

// Rules returns all Python security detector metadata.
func Rules() []protocol.RuleInfo {
	return []protocol.RuleInfo{
		{ID: "py/security/eval-exec", Category: protocol.CategorySecurity, Severity: protocol.SeverityHigh, Summary: "Dynamic code execution via eval/exec"},
		{ID: "py/security/subprocess-shell-true", Category: protocol.CategorySecurity, Severity: protocol.SeverityHigh, Summary: "subprocess invoked with shell=True"},
		{ID: "py/security/unsafe-deserialization", Category: protocol.CategorySecurity, Severity: protocol.SeverityHigh, Summary: "Unsafe deserialization via pickle/marshal"},
		{ID: "py/security/sql-fstring", Category: protocol.CategorySecurity, Severity: protocol.SeverityHigh, Summary: "SQL execute() called with interpolated f-string"},
	}
}

// Analyze runs Python security detectors.
func Analyze(filePath string, lines []string, allowed func(int) bool) []protocol.Finding {
	var out []protocol.Finding
	masked := maskPythonLines(lines)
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
		if reEvalExec.MatchString(code) && !reDefEval.MatchString(code) {
			out = append(out, protocol.Finding{
				Rule: "py/security/eval-exec", Category: protocol.CategorySecurity, Severity: protocol.SeverityHigh, Confidence: protocol.ConfidenceHigh,
				File: filePath, Line: lineNum, Message: "eval()/exec() executes arbitrary Python code",
				Evidence: trimmed, Remediation: "Use ast.literal_eval() or explicit dispatch.",
			})
		}
		if reShellTrue.MatchString(code) {
			out = append(out, protocol.Finding{
				Rule: "py/security/subprocess-shell-true", Category: protocol.CategorySecurity, Severity: protocol.SeverityHigh, Confidence: protocol.ConfidenceHigh,
				File: filePath, Line: lineNum, Message: "subprocess called with shell=True risks command injection",
				Evidence: trimmed, Remediation: "Pass an argument list with shell=False.",
			})
		}
		if reDeser.MatchString(code) {
			out = append(out, protocol.Finding{
				Rule: "py/security/unsafe-deserialization", Category: protocol.CategorySecurity, Severity: protocol.SeverityHigh, Confidence: protocol.ConfidenceHigh,
				File: filePath, Line: lineNum, Message: "Unsafe deserialization via pickle/marshal",
				Evidence: trimmed, Remediation: "Use json or a schema-validated format instead of pickle/marshal.",
			})
		}
		if reSQLFString.MatchString(code) {
			out = append(out, protocol.Finding{
				Rule: "py/security/sql-fstring", Category: protocol.CategorySecurity, Severity: protocol.SeverityHigh, Confidence: protocol.ConfidenceHigh,
				File: filePath, Line: lineNum, Message: "SQL query built with f-string interpolation risks SQL injection",
				Evidence: trimmed, Remediation: "Use parameterized queries instead of f-strings.",
			})
		}
	}
	return out
}
