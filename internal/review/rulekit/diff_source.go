package rulekit

import (
	"context"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"sync"
)

type DeletedDiffLine struct {
	Content string
	NewLine int
}

type SourceBlock struct {
	File         string
	FirstLine    int
	Text         string
	AddedLines   map[int]bool
	DeletedLines []DeletedDiffLine
	LineCount    int
	SourceLoaded bool
	FullSource   bool
}

func ExtractDeletedLines(fileDiff FileDiff) []DeletedDiffLine {
	var deleted []DeletedDiffLine
	for _, l := range fileDiff.Lines {
		if l.Type == "-" {
			deleted = append(deleted, DeletedDiffLine{Content: l.Content, NewLine: l.NewLineNumber})
		}
	}
	return deleted
}

func DeletedLinesForBlock(deleted []DeletedDiffLine, firstLine, lineCount int) []DeletedDiffLine {
	var blockDeleted []DeletedDiffLine
	last := firstLine + lineCount - 1
	for _, d := range deleted {
		if d.NewLine >= firstLine && d.NewLine <= last+1 {
			blockDeleted = append(blockDeleted, d)
		}
	}
	return blockDeleted
}

// FileDiffSourceBlocks constructs contiguous source blocks directly for a single FileDiff.
func FileDiffSourceBlocks(fileDiff FileDiff) []SourceBlock {
	lineText := make(map[int]string, len(fileDiff.ContextText)+len(fileDiff.AddedText))
	for line, text := range fileDiff.ContextText {
		lineText[line] = text
	}
	for line, text := range fileDiff.AddedText {
		lineText[line] = text
	}
	lineNumbers := make([]int, 0, len(lineText))
	for line := range lineText {
		if line > 0 {
			lineNumbers = append(lineNumbers, line)
		}
	}
	sort.Ints(lineNumbers)
	deleted := ExtractDeletedLines(fileDiff)
	var blocks []SourceBlock
	for _, line := range lineNumbers {
		if len(blocks) == 0 || line != blocks[len(blocks)-1].FirstLine+blocks[len(blocks)-1].LineCount {
			blocks = append(blocks, SourceBlock{
				File:       fileDiff.Path,
				FirstLine:  line,
				AddedLines: make(map[int]bool),
			})
		}
		block := &blocks[len(blocks)-1]
		if block.LineCount > 0 {
			block.Text += "\n"
		}
		block.Text += lineText[line]
		block.LineCount++
		if _, added := fileDiff.AddedText[line]; added {
			block.AddedLines[line] = true
		}
	}
	for idx := range blocks {
		blocks[idx].DeletedLines = DeletedLinesForBlock(deleted, blocks[idx].FirstLine, blocks[idx].LineCount)
	}
	return blocks
}

var sourceBlockCache sync.Map // string -> sourceBlockEntry

type sourceBlockEntry struct {
	blocks []SourceBlock
	stamps map[string]string
}

func sourceContentStamp(repositoryRoot, file string, workingTree bool) string {
	if repositoryRoot == "" {
		return ""
	}
	if workingTree {
		if info, err := os.Stat(filepath.Join(repositoryRoot, file)); err == nil {
			modTime := info.ModTime().UTC().Format("2006-01-02T15:04:05.999999999Z")
			return "wt:" + modTime + ":" + strconv.FormatInt(info.Size(), 10)
		}
		return "wt:missing"
	}
	return "idx:" + IndexStamp(repositoryRoot)
}

func (e sourceBlockEntry) stampsValid(repositoryRoot string, workingTree bool) bool {
	for file, stamp := range e.stamps {
		if sourceContentStamp(repositoryRoot, file, workingTree) != stamp {
			return false
		}
	}
	return true
}

// SourceBlocks returns the diff hunks for every file in diff, preferring full
// repository source when readable so rules see complete context.
func SourceBlocks(diff, repositoryRoot string, workingTree bool) []SourceBlock {
	wt := "0"
	if workingTree {
		wt = "1"
	}
	key := diff + "\x00" + repositoryRoot + "\x00" + wt
	if cached, ok := sourceBlockCache.Load(key); ok {
		entry := cached.(sourceBlockEntry)
		if entry.stampsValid(repositoryRoot, workingTree) {
			return entry.blocks
		}
	}
	blocks := SourceBlocksUncached(diff, repositoryRoot, workingTree)
	stamps := make(map[string]string)
	for _, b := range blocks {
		if _, ok := stamps[b.File]; !ok {
			stamps[b.File] = sourceContentStamp(repositoryRoot, b.File, workingTree)
		}
	}
	sourceBlockCache.Store(key, sourceBlockEntry{blocks: blocks, stamps: stamps})
	return blocks
}

func SourceBlocksUncached(diff, repositoryRoot string, workingTree bool) []SourceBlock {
	var blocks []SourceBlock
	for _, fileDiff := range ParseDiff(diff) {
		fileBlocks := FileDiffSourceBlocks(fileDiff)
		if source, err := ReadRuleSource(repositoryRoot, fileDiff.Path, workingTree); err == nil {
			fb := FullSourceBlock(fileDiff.Path, source, fileDiff.AddedLines)
			fb.DeletedLines = ExtractDeletedLines(fileDiff)
			fileBlocks = []SourceBlock{fb}
		}
		for idx := range fileBlocks {
			fileBlocks[idx].SourceLoaded = true
		}
		blocks = append(blocks, fileBlocks...)
	}
	return blocks
}

func ResolveBlockSource(block SourceBlock, root string, workingTree bool) (string, int) {
	if block.SourceLoaded || block.Text != "" {
		return block.Text, block.FirstLine
	}
	if fullData, err := ReadRuleSource(root, block.File, workingTree); err == nil && len(fullData) > 0 {
		return string(fullData), 1
	}
	return block.Text, block.FirstLine
}

func IterateRuleBlocks(
	ctx context.Context,
	diff, root string,
	workingTree bool,
	fileFilter func(string) bool,
	fn func(block SourceBlock, scanText string, startLine int),
) error {
	for _, block := range SourceBlocks(diff, root, workingTree) {
		if err := ctx.Err(); err != nil {
			return err
		}
		if fileFilter != nil && !fileFilter(block.File) {
			continue
		}
		scanText, startLine := ResolveBlockSource(block, root, workingTree)
		fn(block, scanText, startLine)
	}
	return nil
}

func DedupeFinding(seen map[string]bool, file string, lineNum int) bool {
	key := file + ":" + strconv.Itoa(lineNum)
	if seen[key] {
		return true
	}
	seen[key] = true
	return false
}

// LineReportableInDiff reports whether lineNum should be reported for block b.
// In diff reviews (whenever AddedLines or DeletedLines exist, or wt is false),
// only added lines are reportable so unchanged/deleted-only diffs never leak
// pre-existing issues. Header-only synthetic working-tree diffs (wt && no hunks)
// remain reportable for full-file unit tests.
func LineReportableInDiff(b SourceBlock, lineNum int, wt bool) bool {
	if b.AddedLines[lineNum] {
		return true
	}
	if wt && len(b.AddedLines) == 0 && len(b.DeletedLines) == 0 {
		return true
	}
	return false
}

func checkReportCondition(allowUnchanged bool, b SourceBlock, lineNum int, wt bool, seen map[string]bool) bool {
	if len(b.AddedLines) > 0 {
		if !b.AddedLines[lineNum] {
			return false
		}
	} else if !allowUnchanged && !wt {
		return false
	}
	return !DedupeFinding(seen, b.File, lineNum)
}

func ShouldReportFinding(b SourceBlock, lineNum int, wt bool, seen map[string]bool) bool {
	return checkReportCondition(true, b, lineNum, wt, seen)
}

func ShouldReportAddedFinding(b SourceBlock, lineNum int, wt bool, seen map[string]bool) bool {
	return checkReportCondition(false, b, lineNum, wt, seen)
}

type RuleCheckFn func(b SourceBlock, text string, start int, seen map[string]bool) []Finding

func ExecuteBlockRule(
	ctx context.Context,
	diff, root string,
	wt bool,
	filter func(string) bool,
	fn RuleCheckFn,
) []Finding {
	var result []Finding
	seen := make(map[string]bool)
	if err := IterateRuleBlocks(ctx, diff, root, wt, filter, func(b SourceBlock, text string, start int) {
		result = append(result, fn(b, text, start, seen)...)
	}); err != nil {
		return result
	}
	return result
}
