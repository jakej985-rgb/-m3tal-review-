package security

import (
	"context"
	"github.com/jakej985-rgb/m3tal-review/internal/review/rulekit"
	"regexp"
	"strings"
)

// ClientTimeoutRule flags http.Client composite literals that do not set a
// Timeout field. It extracts the balanced-brace literal body so Timeout
// fields are seen regardless of nesting depth (transport configs, TLS
// configs, and func literals inside the literal).
type ClientTimeoutRule struct {
	RepositoryRoot string
	WorkingTree    bool
}

func (ClientTimeoutRule) Name() string { return "client-timeouts" }

// Matches the start of an http.Client composite literal. The prefix
// alternatives exclude function signatures like `func f() *http.Client {`,
// where the brace opens the function body rather than a literal.
var httpClientLiteralRe = regexp.MustCompile(`(?:=|:=|return\b|\(|,|\[|:)\s*&?\*?http\.Client\s*\{`)
var timeoutFieldRe = regexp.MustCompile(`\bTimeout\s*:`)

func (r ClientTimeoutRule) Check(diff string) []rulekit.Finding {
	return r.CheckContext(context.Background(), diff)
}

func (r ClientTimeoutRule) CheckContext(ctx context.Context, diff string) []rulekit.Finding {
	var findings []rulekit.Finding
	for _, block := range rulekit.SourceBlocks(diff, r.RepositoryRoot, r.WorkingTree) {
		if err := ctx.Err(); err != nil {
			return findings
		}
		if !strings.HasSuffix(block.File, ".go") || strings.HasSuffix(block.File, "_test.go") {
			continue
		}
		code := string(rulekit.MaskNonCode(block.File, block.Text))
		for _, m := range httpClientLiteralRe.FindAllStringIndex(code, -1) {
			open := strings.IndexByte(code[m[0]:m[1]], '{')
			if open < 0 {
				continue
			}
			body := braceBody(code, m[0]+open)
			if body == "" || timeoutFieldRe.MatchString(topLevelText(body)) {
				continue
			}
			line := rulekit.LineAtOffset(block.FirstLine, code, m[0])
			if !block.AddedLines[line] {
				continue
			}
			findings = append(findings, rulekit.Finding{
				Rule:        "client-timeouts",
				Severity:    "low",
				File:        block.File,
				Line:        line,
				Message:     "HTTP client literal; verify Timeout is configured",
				Remediation: "Set Timeout on http.Client to avoid hanging on unresponsive servers.",
			})
		}
	}
	return findings
}

// topLevelText returns only the depth-zero text of a literal body, so fields
// of nested literals (e.g. net.Dialer{Timeout: ...}) are not mistaken for the
// client's own Timeout field.
func topLevelText(body string) string {
	var b strings.Builder
	depth := 0
	for i := 0; i < len(body); i++ {
		switch body[i] {
		case '{', '(', '[':
			depth++
			continue
		case '}', ')', ']':
			depth--
			continue
		}
		if depth == 0 {
			b.WriteByte(body[i])
		}
	}
	return b.String()
}

// braceBody returns the text inside the balanced braces starting at the '{'
// at offset, or "" if unbalanced within the bound.
func braceBody(code string, openOffset int) string {
	depth := 0
	for i := openOffset; i < len(code) && i < openOffset+8000; i++ {
		switch code[i] {
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return code[openOffset+1 : i]
			}
		}
	}
	return ""
}
