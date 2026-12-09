package ci

import (
	"context"
	"github.com/jakej985-rgb/m3tal-review/internal/review/rulekit"
	"path"
	"regexp"
	"strings"

	"github.com/jakej985-rgb/m3tal-review/internal/review/language"
)

type TodoRule struct {
	RepositoryRoot string
	WorkingTree    bool
}

var todoMarkdown = regexp.MustCompile(`(?i)^\s*(?:#{1,6}\s+|[-*]\s+\[ \]\s+)(TODO|FIXME|XXX)\b`)
var todoMarker = regexp.MustCompile(`(?i)\b(TODO|FIXME|XXX)\b`)

func (TodoRule) Name() string {
	return "todo-marker"
}

func (r TodoRule) Check(diff string) []rulekit.Finding {
	return r.CheckContext(context.Background(), diff)
}

func (r TodoRule) CheckContext(ctx context.Context, diff string) []rulekit.Finding {
	var findings []rulekit.Finding
	for _, fileDiff := range rulekit.ParseDiff(diff) {
		if err := ctx.Err(); err != nil {
			return findings
		}
		if !isTodoFile(fileDiff.Path) {
			continue
		}
		source, sourceErr := rulekit.ReadRuleSource(r.RepositoryRoot, fileDiff.Path, r.WorkingTree)
		sourceText := string(source)
		var sourceLines []string
		if sourceErr == nil {
			sourceLines = strings.Split(sourceText, "\n")
		}
		for _, line := range fileDiff.AddedLines {
			if finding := findTodo(fileDiff, line, sourceText, sourceLines, sourceErr); finding != nil {
				findings = append(findings, *finding)
			}
		}
	}

	return findings
}

func findTodo(fileDiff rulekit.FileDiff, line int, sourceText string, sourceLines []string, sourceErr error) *rulekit.Finding {
	text := fileDiff.AddedText[line]
	useSource := sourceErr == nil && line >= 1 && line <= len(sourceLines)
	if useSource {
		text = sourceLines[line-1]
	}
	markers := todoMarker.FindAllStringIndex(text, -1)
	if len(markers) == 0 {
		return nil
	}
	if isMarkdownFile(fileDiff.Path) {
		if !todoMarkdown.MatchString(text) {
			return nil
		}
	} else {
		matched := false
		for _, marker := range markers {
			if isGoTestRunPlaceholder(text, marker) {
				continue
			}
			var inComment bool
			if useSource {
				offset := lineStartOffset(sourceLines, line) + marker[0]
				inComment = rulekit.OffsetInComment(fileDiff.Path, sourceText, offset)
			} else {
				// The file could not be read, so only the added line is available.
				// rulekit.OffsetInComment on the single line still distinguishes comments
				// from comment-like text inside string literals.
				inComment = rulekit.OffsetInComment(fileDiff.Path, text, marker[0])
			}
			if inComment {
				matched = true
				break
			}
		}
		if !matched {
			return nil
		}
	}
	return &rulekit.Finding{
		Rule:        "todo-marker",
		Severity:    "low",
		File:        fileDiff.Path,
		Line:        line,
		Message:     "Added comment contains a TODO/FIXME marker",
		Remediation: "Resolve the TODO or create a tracked issue with an owner and follow-up plan.",
	}
}

func lineStartOffset(lines []string, line int) int {
	offset := 0
	for priorLine := 0; priorLine < line-1 && priorLine < len(lines); priorLine++ {
		offset += len(lines[priorLine]) + 1
	}
	return offset
}

func isTodoFile(file string) bool {
	if (language.CodeChecker{}).Language(file) != language.LanguageUnknown || language.IsLikelySourceFile(file) {
		return true
	}
	return isMarkdownFile(file)
}

func isMarkdownFile(file string) bool {
	return rulekit.ExtIs(strings.ToLower(path.Ext(file)), ".md", ".markdown", ".mdown", ".rst")
}

func isGoTestRunPlaceholder(lineText string, marker []int) bool {
	if len(marker) < 2 || !strings.EqualFold(lineText[marker[0]:marker[1]], "XXX") {
		return false
	}
	prefix := strings.TrimSpace(lineText[:marker[0]])
	return strings.HasSuffix(prefix, "-run") || strings.HasSuffix(prefix, "-run=")
}
