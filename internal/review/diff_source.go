package review

import (
	"context"
	"strings"

	"github.com/jakej985-rgb/m3tal-review/internal/review/rulekit"
)

type deletedDiffLine struct {
	content string
	newLine int
}

type diffSourceBlock struct {
	file         string
	firstLine    int
	text         string
	addedLines   map[int]bool
	deletedLines []deletedDiffLine
	lineCount    int
	sourceLoaded bool
	fullSource   bool
}

func fromRulekitBlock(b rulekit.SourceBlock) diffSourceBlock {
	var deleted []deletedDiffLine
	if len(b.DeletedLines) > 0 {
		deleted = make([]deletedDiffLine, len(b.DeletedLines))
		for i, d := range b.DeletedLines {
			deleted[i] = deletedDiffLine{content: d.Content, newLine: d.NewLine}
		}
	}
	return diffSourceBlock{
		file:         b.File,
		firstLine:    b.FirstLine,
		text:         b.Text,
		addedLines:   b.AddedLines,
		deletedLines: deleted,
		lineCount:    b.LineCount,
		sourceLoaded: b.SourceLoaded,
		fullSource:   b.FullSource,
	}
}

func (b diffSourceBlock) toRulekitBlock() rulekit.SourceBlock {
	var deleted []rulekit.DeletedDiffLine
	if len(b.deletedLines) > 0 {
		deleted = make([]rulekit.DeletedDiffLine, len(b.deletedLines))
		for i, d := range b.deletedLines {
			deleted[i] = rulekit.DeletedDiffLine{Content: d.content, NewLine: d.newLine}
		}
	}
	return rulekit.SourceBlock{
		File:         b.file,
		FirstLine:    b.firstLine,
		Text:         b.text,
		AddedLines:   b.addedLines,
		DeletedLines: deleted,
		LineCount:    b.lineCount,
		SourceLoaded: b.sourceLoaded,
		FullSource:   b.fullSource,
	}
}

func extractDeletedLines(fileDiff FileDiff) []deletedDiffLine {
	rk := rulekit.ExtractDeletedLines(fileDiff)
	out := make([]deletedDiffLine, len(rk))
	for i, d := range rk {
		out[i] = deletedDiffLine{content: d.Content, newLine: d.NewLine}
	}
	return out
}

func deletedLinesForBlock(deleted []deletedDiffLine, firstLine, lineCount int) []deletedDiffLine {
	var blockDeleted []deletedDiffLine
	last := firstLine + lineCount - 1
	for _, d := range deleted {
		if d.newLine >= firstLine && d.newLine <= last+1 {
			blockDeleted = append(blockDeleted, d)
		}
	}
	return blockDeleted
}

func fileDiffSourceBlocks(fileDiff FileDiff) []diffSourceBlock {
	rk := rulekit.FileDiffSourceBlocks(fileDiff)
	out := make([]diffSourceBlock, len(rk))
	for i, b := range rk {
		out[i] = fromRulekitBlock(b)
	}
	return out
}

func sourceCodeMask(file, source string) []bool {
	return rulekit.SourceCodeMask(file, source)
}

func maskNonCode(file, source string) []byte {
	return rulekit.MaskNonCode(file, source)
}

func offsetInComment(file, source string, offset int) bool {
	return rulekit.OffsetInComment(file, source, offset)
}

func sourceBlocks(diff, repositoryRoot string, workingTree bool) []diffSourceBlock {
	rk := rulekit.SourceBlocks(diff, repositoryRoot, workingTree)
	out := make([]diffSourceBlock, len(rk))
	for i, b := range rk {
		out[i] = fromRulekitBlock(b)
	}
	return out
}

func sourceBlocksUncached(diff, repositoryRoot string, workingTree bool) []diffSourceBlock {
	rk := rulekit.SourceBlocksUncached(diff, repositoryRoot, workingTree)
	out := make([]diffSourceBlock, len(rk))
	for i, b := range rk {
		out[i] = fromRulekitBlock(b)
	}
	return out
}

func resolveBlockSource(block diffSourceBlock, root string, workingTree bool) (string, int) {
	return rulekit.ResolveBlockSource(block.toRulekitBlock(), root, workingTree)
}

func iterateRuleBlocks(
	ctx context.Context,
	diff, root string,
	workingTree bool,
	fileFilter func(string) bool,
	fn func(block diffSourceBlock, scanText string, startLine int),
) error {
	return rulekit.IterateRuleBlocks(ctx, diff, root, workingTree, fileFilter, func(b rulekit.SourceBlock, scanText string, startLine int) {
		fn(fromRulekitBlock(b), scanText, startLine)
	})
}

func dedupeFinding(seen map[string]bool, file string, lineNum int) bool {
	return rulekit.DedupeFinding(seen, file, lineNum)
}

func decrementDepth(depth *int) bool {
	return rulekit.DecrementDepth(depth)
}

func isCommentPrefix(trimmed string) bool {
	return rulekit.IsCommentPrefix(trimmed)
}

func maskLineComment(src string, i int, b *strings.Builder) int {
	return rulekit.MaskLineComment(src, i, b)
}

func maskBytePreservingNewline(ch byte, b *strings.Builder) {
	rulekit.MaskBytePreservingNewline(ch, b)
}

func maskStringSpan(src string, start, end int, b *strings.Builder) {
	rulekit.MaskStringSpan(src, start, end, b)
}

func maskBlockComment(src string, i int, b *strings.Builder) int {
	return rulekit.MaskBlockComment(src, i, b)
}

func maskDartSlashComment(src string, i int, b *strings.Builder) (int, bool) {
	return rulekit.MaskDartSlashComment(src, i, b)
}

func shouldReportFinding(b diffSourceBlock, lineNum int, wt bool, seen map[string]bool) bool {
	return rulekit.ShouldReportFinding(b.toRulekitBlock(), lineNum, wt, seen)
}

func shouldReportAddedFinding(b diffSourceBlock, lineNum int, wt bool, seen map[string]bool) bool {
	return rulekit.ShouldReportAddedFinding(b.toRulekitBlock(), lineNum, wt, seen)
}

type ruleCheckFn func(b diffSourceBlock, text string, start int, seen map[string]bool) []Finding

func executeBlockRule(
	ctx context.Context,
	diff, root string,
	wt bool,
	filter func(string) bool,
	fn ruleCheckFn,
) []Finding {
	return rulekit.ExecuteBlockRule(ctx, diff, root, wt, filter, func(b rulekit.SourceBlock, text string, start int, seen map[string]bool) []Finding {
		return fn(fromRulekitBlock(b), text, start, seen)
	})
}

func scanStringLiteral(s string, i int, inString *bool, stringChar *byte) (int, bool) {
	return rulekit.ScanStringLiteral(s, i, inString, stringChar)
}

func extIs(ext string, values ...string) bool {
	return rulekit.ExtIs(ext, values...)
}

func lineAtOffset(firstLine int, source string, offset int) int {
	return rulekit.LineAtOffset(firstLine, source, offset)
}

func matchTouchesAdded(block diffSourceBlock, source string, start, end int) bool {
	return rulekit.MatchTouchesAdded(block.toRulekitBlock(), source, start, end)
}
