package rulekit

import (
	"context"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/jakej985-rgb/m3tal-review/internal/review/language"
)

// LangPattern binds a regex to a code language for pattern-based rules.
type LangPattern struct {
	Language language.CodeLanguage
	Pattern  *regexp.Regexp
	Message  string
}

// PatternRule is a generic added-line pattern detector shared by the
// injection, secrets/transport and supply-chain rules.
type PatternRule struct {
	Runtime
	RuleName            string
	Severity            string
	Remediation         string
	Patterns            []LangPattern
	FilePattern         *regexp.Regexp
	SkipLine            *regexp.Regexp
	SkipMatch           func(file, line, match string) bool
	Raw                 bool
	RawPatterns         []LangPattern
	AnyLanguage         bool
	Suppress            *regexp.Regexp
	ExcludePattern      *regexp.Regexp
	MatchAbsent         *regexp.Regexp
	InspectCallArgs     bool
	IncludeTests        bool
	LineSeverityPattern *regexp.Regexp
	LineSeverity        string
	SignatureFromMatch  bool
}

func (r *PatternRule) Name() string { return r.RuleName }

func (r *PatternRule) Check(diff string) []Finding {
	return r.CheckContext(context.Background(), diff)
}

func (r *PatternRule) CheckContext(ctx context.Context, diff string) []Finding {
	var findings []Finding
	seen := make(map[string]bool)
	for _, block := range SourceBlocks(diff, r.RepositoryRoot, r.WorkingTree) {
		if err := ctx.Err(); err != nil {
			return findings
		}
		if !r.IncludeTests && IsTestOrFixtureFile(block.File) {
			continue
		}
		if r.FilePattern != nil && !r.FilePattern.MatchString(block.File) {
			continue
		}
		if r.ExcludePattern != nil && r.ExcludePattern.MatchString(block.File) {
			continue
		}
		if r.Suppress != nil && r.Suppress.MatchString(block.Text) {
			continue
		}
		fileLanguage := (language.CodeChecker{}).Language(block.File)
		var code string
		if r.Raw {
			code = string(MaskComments(block.File, block.Text))
		} else {
			code = string(MaskNonCode(block.File, block.Text))
		}
		for _, p := range r.Patterns {
			if p.Language != fileLanguage && !(r.AnyLanguage && p.Language == language.LanguageUnknown) {
				continue
			}
			for _, match := range p.Pattern.FindAllStringIndex(code, -1) {
				if r.InspectCallArgs && r.MatchAbsent != nil {
					callArgs := ExtractBalancedCallArgs(block.Text, match[0])
					if callArgs != "" && r.MatchAbsent.MatchString(callArgs) {
						continue
					}
				} else if r.MatchAbsent != nil && r.MatchAbsent.MatchString(code[match[0]:match[1]]) {
					continue
				}
				if !MatchTouchesAdded(block, code, match[0], match[1]) {
					continue
				}
				line := LineAtOffset(block.FirstLine, code, match[0])
				lineText := LineContentAt(block.Text, match[0])
				if IsScannerPatternDefinition(lineText) {
					continue
				}
				if r.SkipMatch != nil && r.SkipMatch(block.File, lineText, code[match[0]:match[1]]) {
					continue
				}
				if r.SkipLine != nil && (r.SkipLine.MatchString(LineContentAt(code, match[0])) ||
					r.SkipLine.MatchString(lineText)) {
					continue
				}
				key := block.File + ":" + strconv.Itoa(line)
				if seen[key] {
					continue
				}
				seen[key] = true
				severity := r.Severity
				if r.LineSeverityPattern != nil && r.LineSeverity != "" &&
					(r.LineSeverityPattern.MatchString(LineContentAt(code, match[0])) ||
						r.LineSeverityPattern.MatchString(LineContentAt(block.Text, match[0]))) {
					severity = r.LineSeverity
				}
				var signature string
				if r.SignatureFromMatch {
					signature = strings.Join(strings.Fields(code[match[0]:match[1]]), " ")
				}
				findings = append(findings, Finding{
					Rule:        r.RuleName,
					Severity:    severity,
					File:        block.File,
					Line:        line,
					Message:     p.Message,
					Remediation: r.Remediation,
					Signature:   signature,
				})
			}
		}
		if !r.Raw && len(r.RawPatterns) > 0 {
			commentFree := string(MaskComments(block.File, block.Text))
			for _, p := range r.RawPatterns {
				if p.Language != fileLanguage && !(r.AnyLanguage && p.Language == language.LanguageUnknown) {
					continue
				}
				for _, match := range p.Pattern.FindAllStringIndex(commentFree, -1) {
					if r.InspectCallArgs && r.MatchAbsent != nil {
						callArgs := ExtractBalancedCallArgs(commentFree, match[0])
						if callArgs != "" && r.MatchAbsent.MatchString(callArgs) {
							continue
						}
					} else if r.MatchAbsent != nil && r.MatchAbsent.MatchString(commentFree[match[0]:match[1]]) {
						continue
					}
					if !MatchTouchesAdded(block, commentFree, match[0], match[1]) {
						continue
					}
					line := LineAtOffset(block.FirstLine, commentFree, match[0])
					lineText := LineContentAt(block.Text, match[0])
					if IsScannerPatternDefinition(lineText) {
						continue
					}
					if r.SkipMatch != nil && r.SkipMatch(block.File, lineText, commentFree[match[0]:match[1]]) {
						continue
					}
					if r.SkipLine != nil && (r.SkipLine.MatchString(LineContentAt(commentFree, match[0])) || r.SkipLine.MatchString(lineText)) {
						continue
					}
					key := block.File + ":" + strconv.Itoa(line)
					if seen[key] {
						continue
					}
					seen[key] = true
					findings = append(findings, Finding{
						Rule:        r.RuleName,
						Severity:    r.Severity,
						File:        block.File,
						Line:        line,
						Message:     p.Message,
						Remediation: r.Remediation,
					})
				}
			}
		}
	}
	return findings
}

// FilenameRule flags files by path alone (e.g. committed secret material).
type FilenameRule struct {
	Runtime
	RuleName     string
	Severity     string
	Message      string
	Remediation  string
	Pattern      *regexp.Regexp
	AllowPattern *regexp.Regexp
}

func (r *FilenameRule) Name() string { return r.RuleName }

func (r *FilenameRule) Check(diff string) []Finding {
	return r.CheckContext(context.Background(), diff)
}

func (r *FilenameRule) CheckContext(ctx context.Context, diff string) []Finding {
	var findings []Finding
	for _, fileDiff := range ParseDiff(diff) {
		if err := ctx.Err(); err != nil {
			return findings
		}
		path := filepath.ToSlash(fileDiff.Path)
		if !r.Pattern.MatchString(path) {
			continue
		}
		if r.AllowPattern != nil && r.AllowPattern.MatchString(path) {
			continue
		}
		if len(fileDiff.AddedLines) == 0 {
			continue
		}
		line := fileDiff.AddedLines[0]
		findings = append(findings, Finding{
			Rule:        r.RuleName,
			Severity:    r.Severity,
			File:        fileDiff.Path,
			Line:        line,
			Message:     r.Message,
			Remediation: r.Remediation,
		})
	}
	return findings
}

// LineContentAt returns the single line of source containing offset.
func LineContentAt(source string, offset int) string {
	if offset < 0 {
		offset = 0
	}
	if offset > len(source) {
		offset = len(source)
	}
	start := strings.LastIndexByte(source[:offset], '\n') + 1
	end := strings.IndexByte(source[offset:], '\n')
	if end < 0 {
		return source[start:]
	}
	return source[start : offset+end]
}

// ExtractBalancedCallArgs scans forward from offset to find the opening '('
// of a call expression, and tracks matching parentheses (respecting quotes)
// to return the balanced call slice e.g. "(...)".
func ExtractBalancedCallArgs(s string, offset int) string {
	if offset < 0 || offset >= len(s) {
		return ""
	}
	parenIdx := strings.IndexByte(s[offset:], '(')
	if parenIdx < 0 {
		return ""
	}
	start := offset + parenIdx
	depth := 0
	var inQuote byte
	isEscaped := false

	for i := start; i < len(s); i++ {
		b := s[i]
		if isEscaped {
			isEscaped = false
			continue
		}
		if b == '\\' {
			isEscaped = true
			continue
		}
		if inQuote != 0 {
			if b == inQuote {
				inQuote = 0
			}
			continue
		}
		if b == '"' || b == '\'' || b == '`' {
			inQuote = b
			continue
		}
		if b == '(' {
			depth++
		} else if b == ')' {
			depth--
			if depth == 0 {
				return s[start : i+1]
			}
		}
	}
	return s[start:]
}

// IsScannerPatternDefinition returns true if the line defines a regex pattern or rule entry,
// avoiding self-matching where scanner rules flag their own pattern definitions.
func IsScannerPatternDefinition(line string) bool {
	return strings.Contains(line, "regexp.MustCompile") ||
		strings.Contains(line, "langPattern{") ||
		strings.Contains(line, "langPattern {") ||
		strings.Contains(line, "LangPattern{") ||
		strings.Contains(line, "LangPattern {") ||
		strings.Contains(line, "remediation:") ||
		strings.Contains(line, "remediation :") ||
		strings.Contains(line, "Remediation:") ||
		strings.Contains(line, "Remediation :")
}
