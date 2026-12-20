package bug

import (
	"regexp"
	"strings"

	"github.com/jakej985-rgb/m3tal-review/protocol"
)

var (
	reUnwrap  = regexp.MustCompile(`\.unwrap\s*\(\s*\)`)
	reCfgTest = regexp.MustCompile(`#\[\s*(?:cfg\s*\(\s*test\s*\)|(?:tokio::)?test\b)`)
)

func maskRustLines(lines []string) []string {
	src := strings.Join(lines, "\n")
	var out strings.Builder
	out.Grow(len(src))
	i, n := 0, len(src)
	blockDepth := 0
	for i < n {
		c := src[i]
		if blockDepth > 0 {
			if c == '/' && i+1 < n && src[i+1] == '*' {
				blockDepth++
				out.WriteString("  ")
				i += 2
				continue
			}
			if c == '*' && i+1 < n && src[i+1] == '/' {
				blockDepth--
				out.WriteString("  ")
				i += 2
				continue
			}
			if c == '\n' {
				out.WriteByte('\n')
			} else {
				out.WriteByte(' ')
			}
			i++
			continue
		}
		if c == '/' && i+1 < n && src[i+1] == '/' {
			for i < n && src[i] != '\n' {
				out.WriteByte(' ')
				i++
			}
			continue
		}
		if c == '/' && i+1 < n && src[i+1] == '*' {
			blockDepth = 1
			out.WriteString("  ")
			i += 2
			continue
		}
		if c == '\'' {
			if i+2 < n && src[i+1] != '\\' && src[i+1] != '\n' && src[i+2] == '\'' {
				out.WriteString("   ")
				i += 3
				continue
			}
			if i+3 < n && src[i+1] == '\\' {
				end := i + 2
				for end < n && end <= i+10 && src[end] != '\'' && src[end] != '\n' {
					end++
				}
				if end < n && src[end] == '\'' {
					out.WriteString(strings.Repeat(" ", end-i+1))
					i = end + 1
					continue
				}
			}
		}
		if c == '"' {
			out.WriteByte('"')
			i++
			for i < n && src[i] != '"' {
				if src[i] == '\\' && i+1 < n {
					out.WriteByte(' ')
					if src[i+1] == '\n' {
						out.WriteByte('\n')
					} else {
						out.WriteByte(' ')
					}
					i += 2
					continue
				}
				if src[i] == '\n' {
					out.WriteByte('\n')
				} else {
					out.WriteByte(' ')
				}
				i++
			}
			if i < n {
				out.WriteByte('"')
				i++
			}
			continue
		}
		out.WriteByte(c)
		i++
	}
	return strings.Split(out.String(), "\n")
}

// Rules returns all Rust bug detector metadata.
func Rules() []protocol.RuleInfo {
	return []protocol.RuleInfo{
		{ID: "rust/bug/unwrap-in-prod", Category: protocol.CategoryBug, Severity: protocol.SeverityMedium, Summary: ".unwrap() in non-test Rust code can panic at runtime"},
	}
}

// Analyze runs Rust bug detectors.
func Analyze(filePath string, lines []string, allowed func(int) bool, isTest bool) []protocol.Finding {
	if isTest {
		return nil
	}
	masked := maskRustLines(lines)
	var out []protocol.Finding
	braceDepth := 0
	pendingTestAttr := false
	inTestScope := false
	testScopeBaseDepth := 0

	for i, raw := range lines {
		lineNum := i + 1
		code := masked[i]
		trimmedCode := strings.TrimSpace(code)

		if !inTestScope && reCfgTest.MatchString(trimmedCode) {
			pendingTestAttr = true
		}

		if allowed(lineNum) && !inTestScope && !pendingTestAttr && trimmedCode != "" && reUnwrap.MatchString(code) {
			out = append(out, protocol.Finding{
				Rule: "rust/bug/unwrap-in-prod", Category: protocol.CategoryBug, Severity: protocol.SeverityMedium, Confidence: protocol.ConfidenceMedium,
				File: filePath, Line: lineNum, Message: ".unwrap() in non-test code can panic at runtime",
				Evidence: strings.TrimSpace(raw), Remediation: "Propagate the error with ? or handle None/Err explicitly.",
			})
		}

		for j := 0; j < len(code); j++ {
			switch code[j] {
			case '{':
				if pendingTestAttr && !inTestScope {
					inTestScope = true
					testScopeBaseDepth = braceDepth
					pendingTestAttr = false
				}
				braceDepth++
			case '}':
				if braceDepth > 0 {
					braceDepth--
				}
				if inTestScope && braceDepth <= testScopeBaseDepth {
					inTestScope = false
				}
			case ';':
				if pendingTestAttr && !strings.HasPrefix(trimmedCode, "#[") {
					pendingTestAttr = false
				}
			}
		}
	}
	return out
}
