package security

import (
	"context"
	"github.com/jakej985-rgb/m3tal-review/internal/review/rulekit"
	"path"
	"regexp"
	"strconv"
	"strings"

	"github.com/jakej985-rgb/m3tal-review/internal/review/language"
)

// XSSRule flags DOM sinks that inject strings as HTML/script without
// sanitization.
type XSSRule struct {
	RepositoryRoot string
	WorkingTree    bool
}

func (XSSRule) Name() string {
	return "cross-site-scripting"
}

var xssPatterns = []struct {
	language language.CodeLanguage
	pattern  *regexp.Regexp
	message  string
}{
	{
		language: language.LanguageJavaScript,
		pattern:  regexp.MustCompile(`\.innerHTML\s*=|\.outerHTML\s*=|\.insertAdjacentHTML\s*\(|document\.write(?:ln)?s?\s*\(`),
		message:  "HTML assigned to a DOM sink without sanitization; use textContent or sanitize",
	},
	{
		language: language.LanguageTypeScript,
		pattern:  regexp.MustCompile(`\.innerHTML\s*=|\.outerHTML\s*=|\.insertAdjacentHTML\s*\(|document\.write(?:ln)?s?\s*\(|dangerouslySetInnerHTML`),
		message:  "HTML assigned to a DOM sink without sanitization; use textContent or sanitize",
	},
	{
		language: language.LanguageJavaScript,
		pattern:  regexp.MustCompile(`\bdangerouslySetInnerHTML\b`),
		message:  "dangerouslySetInnerHTML bypasses React escaping; ensure the value is sanitized",
	},
}

// xssTemplatePattern covers template syntaxes in Vue/Svelte/Angular files,
// which have no dedicated CodeLanguage.
var xssTemplatePattern = regexp.MustCompile(`\bv-html\s*=|\[innerHTML\]\s*=|\(innerHTML\)\s*=`)

func (r XSSRule) Check(diff string) []rulekit.Finding {
	return r.CheckContext(context.Background(), diff)
}

func (r XSSRule) CheckContext(ctx context.Context, diff string) []rulekit.Finding {
	var findings []rulekit.Finding
	seen := make(map[string]bool)
	for _, block := range rulekit.SourceBlocks(diff, r.RepositoryRoot, r.WorkingTree) {
		if err := ctx.Err(); err != nil {
			return findings
		}
		fileLanguage := (language.CodeChecker{}).Language(block.File)
		ext := strings.ToLower(path.Ext(block.File))
		templateFile := ext == ".vue" || ext == ".svelte" || ext == ".html"
		code := string(rulekit.MaskNonCode(block.File, block.Text))
		report := func(offset int, message string) {
			line := rulekit.LineAtOffset(block.FirstLine, code, offset)
			key := block.File + ":" + strconv.Itoa(line)
			if seen[key] {
				return
			}
			seen[key] = true
			findings = append(findings, xssFinding(block, code, offset, message))
		}
		for _, xssPattern := range xssPatterns {
			if xssPattern.language != fileLanguage {
				continue
			}
			for _, match := range xssPattern.pattern.FindAllStringIndex(code, -1) {
				if !rulekit.MatchTouchesAdded(block, code, match[0], match[1]) {
					continue
				}
				matched := code[match[0]:match[1]]
				staticAssignment := strings.Contains(matched, "=") &&
					(strings.HasPrefix(matched, ".innerHTML") || strings.HasPrefix(matched, ".outerHTML"))
				if staticAssignment && rulekit.StaticStringRHSAt(block.Text, match[1]) {
					continue
				}
				report(match[0], xssPattern.message)
			}
		}
		if !templateFile {
			continue
		}
		for _, match := range xssTemplatePattern.FindAllStringIndex(code, -1) {
			if rulekit.MatchTouchesAdded(block, code, match[0], match[1]) {
				report(match[0], "Template renders raw HTML; ensure the bound value is sanitized")
			}
		}
	}
	return findings
}

func xssFinding(block rulekit.SourceBlock, code string, offset int, message string) rulekit.Finding {
	return rulekit.Finding{
		Rule:        "cross-site-scripting",
		Severity:    "high",
		File:        block.File,
		Line:        rulekit.LineAtOffset(block.FirstLine, code, offset),
		Message:     message,
		Remediation: "Sanitize HTML with a vetted library (e.g. DOMPurify) or render as text.",
	}
}
