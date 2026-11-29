package review

import "github.com/jakej985-rgb/m3tal-review/internal/review/rulekit"

type FileChangeType = rulekit.FileChangeType

const (
	FileAdded    = rulekit.FileAdded
	FileModified = rulekit.FileModified
	FileDeleted  = rulekit.FileDeleted
	FileRenamed  = rulekit.FileRenamed
)

type DiffLine = rulekit.DiffLine
type FileDiff = rulekit.FileDiff
type AddedDiffLine = rulekit.AddedDiffLine

// ParseDiff parses a unified git diff into individual file diffs with classifications
// (added, modified, deleted, renamed) and their corresponding added line numbers.
func ParseDiff(diff string) []FileDiff {
	return rulekit.ParseDiff(diff)
}

// AddedDiffLines returns added source lines with normalized paths and line numbers.
func AddedDiffLines(diff string) []AddedDiffLine {
	return rulekit.AddedDiffLines(diff)
}
