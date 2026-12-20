package security

import (
	"regexp"
	"strings"

	"github.com/jakej985-rgb/m3tal-review/protocol"
)

var (
	reUnsafe      = regexp.MustCompile(`\bunsafe\s*(?:\{|fn\b|trait\b|impl\b)`)
	reSafety      = regexp.MustCompile(`(?i)(?://[/!*]?\s*(?:#+\s*)?SAFETY\b|/\*\s*SAFETY\b)`)
	reInsecureTLS = regexp.MustCompile(`\.danger_accept_invalid_(?:certs|hostnames)\s*\(\s*true\s*\)`)
)

func stripRustLineNonCode(raw string, inBlockComment *bool) string {
	var b strings.Builder
	b.Grow(len(raw))
	for i := 0; i < len(raw); i++ {
		if *inBlockComment {
			if raw[i] == '*' && i+1 < len(raw) && raw[i+1] == '/' {
				*inBlockComment = false
				b.WriteString("  ")
				i++
			} else {
				b.WriteByte(' ')
			}
			continue
		}
		if raw[i] == '/' && i+1 < len(raw) && raw[i+1] == '/' {
			break
		}
		if raw[i] == '/' && i+1 < len(raw) && raw[i+1] == '*' {
			*inBlockComment = true
			b.WriteString("  ")
			i++
			continue
		}
		if raw[i] == '"' {
			b.WriteByte('"')
			i++
			for i < len(raw) && raw[i] != '"' {
				if raw[i] == '\\' && i+1 < len(raw) {
					b.WriteString("  ")
					i += 2
					continue
				}
				b.WriteByte(' ')
				i++
			}
			if i < len(raw) {
				b.WriteByte('"')
			}
			continue
		}
		b.WriteByte(raw[i])
	}
	return b.String()
}

// Rules returns all Rust security detector metadata.
func Rules() []protocol.RuleInfo {
	return []protocol.RuleInfo{
		{ID: "rust/security/unsafe-without-safety", Category: protocol.CategorySecurity, Severity: protocol.SeverityMedium, Summary: "unsafe block or item lacks a // SAFETY: comment"},
		{ID: "rust/security/insecure-tls", Category: protocol.CategorySecurity, Severity: protocol.SeverityHigh, Summary: "TLS certificate or hostname verification disabled"},
	}
}

// Analyze runs Rust security detectors.
func Analyze(filePath string, lines []string, allowed func(int) bool, isTest bool) []protocol.Finding {
	if isTest {
		return nil
	}
	var out []protocol.Finding
	inBlock := false
	for i, raw := range lines {
		lineNum := i + 1
		code := stripRustLineNonCode(raw, &inBlock)
		if !allowed(lineNum) {
			continue
		}
		trimmed := strings.TrimSpace(raw)
		if strings.TrimSpace(code) == "" {
			continue
		}
		if reUnsafe.MatchString(code) {
			start := i - 15
			if start < 0 {
				start = 0
			}
			window := strings.Join(lines[start:i+1], "\n")
			if !reSafety.MatchString(window) {
				out = append(out, protocol.Finding{
					Rule: "rust/security/unsafe-without-safety", Category: protocol.CategorySecurity, Severity: protocol.SeverityMedium, Confidence: protocol.ConfidenceHigh,
					File: filePath, Line: lineNum, Message: "unsafe block or declaration lacks a // SAFETY: rationale comment",
					Evidence: trimmed, Remediation: "Add a // SAFETY: comment explaining the invariants upheld.",
				})
			}
		}
		if reInsecureTLS.MatchString(code) {
			out = append(out, protocol.Finding{
				Rule: "rust/security/insecure-tls", Category: protocol.CategorySecurity, Severity: protocol.SeverityHigh, Confidence: protocol.ConfidenceHigh,
				File: filePath, Line: lineNum, Message: "TLS certificate or hostname verification is disabled",
				Evidence: trimmed, Remediation: "Remove danger_accept_invalid_certs/hostnames(true).",
			})
		}
	}
	return out
}
