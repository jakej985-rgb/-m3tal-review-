package rulekit

import (
	"regexp"
	"strconv"
	"strings"
	"sync"
)

type FileChangeType string

const (
	FileAdded    FileChangeType = "added"
	FileModified FileChangeType = "modified"
	FileDeleted  FileChangeType = "deleted"
	FileRenamed  FileChangeType = "renamed"
)

type DiffLine struct {
	Type          string `json:"type"` // "+", "-", " "
	OldLineNumber int    `json:"old_line_number,omitempty"`
	NewLineNumber int    `json:"new_line_number,omitempty"`
	Content       string `json:"content"`
}

type FileDiff struct {
	OldPath     string
	NewPath     string
	Path        string
	ChangeType  FileChangeType
	AddedLines  []int
	AddedText   map[int]string
	ContextText map[int]string
	Lines       []DiffLine
}

// AddedDiffLine is a normalized source line from the new side of a Git diff.
type AddedDiffLine struct {
	File string
	Line int
	Text string
}

// hunkCounts captures old count, new start and new count from a hunk header.
// Omitted counts mean 1 (see hunkCount).
var hunkCounts = regexp.MustCompile(`^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@`)

func hunkCount(s string) int {
	if s == "" {
		return 1
	}
	n, err := strconv.Atoi(s)
	if err != nil {
		return 1
	}
	return n
}

func unquoteDiffPath(s string) string {
	trimmed := strings.TrimRight(s, "\t\r\n ")
	trimmed = strings.TrimSpace(trimmed)
	if strings.HasPrefix(trimmed, "\"") {
		if unquoted, err := strconv.Unquote(trimmed); err == nil {
			return unquoted
		}
		// Handle quoted header followed by a tab-separated timestamp: `"b/foo.go"\t2026-...`
		if tab := strings.IndexByte(trimmed, '\t'); tab > 0 {
			if unquoted, err := strconv.Unquote(strings.TrimSpace(trimmed[:tab])); err == nil {
				return unquoted
			}
		}
		return strings.Trim(trimmed, "\"")
	}
	if tab := strings.IndexByte(trimmed, '\t'); tab >= 0 {
		trimmed = strings.TrimSpace(trimmed[:tab])
	}
	return trimmed
}

func parseGitDiffHeaderPaths(line string) (string, string) {
	rest := strings.TrimRight(strings.TrimPrefix(line, "diff --git "), "\r\n")
	var oldPart, newPart string

	if strings.HasPrefix(rest, "\"") {
		if idx := strings.Index(rest, "\" \"b/"); idx != -1 {
			oldPart = rest[:idx+1]
			newPart = rest[idx+2:]
		} else if idx := strings.Index(rest, "\" b/"); idx != -1 {
			oldPart = rest[:idx+1]
			newPart = rest[idx+2:]
		}
	} else if idx := strings.Index(rest, " \"b/"); idx != -1 {
		oldPart = rest[:idx]
		newPart = rest[idx+1:]
	}
	if oldPart == "" && newPart == "" {
		searchFrom := 0
		for {
			idx := strings.Index(rest[searchFrom:], " b/")
			if idx == -1 {
				break
			}
			idx += searchFrom
			candOld := rest[:idx]
			candNew := rest[idx+1:]
			if strings.TrimPrefix(candOld, "a/") == strings.TrimPrefix(candNew, "b/") {
				oldPart, newPart = candOld, candNew
				break
			}
			searchFrom = idx + 1
		}
		if oldPart == "" {
			if idx := strings.Index(rest, " b/"); idx != -1 {
				oldPart = rest[:idx]
				newPart = rest[idx+1:]
			}
		}
	}

	cleanOld := strings.TrimPrefix(unquoteDiffPath(oldPart), "a/")
	cleanNew := strings.TrimPrefix(unquoteDiffPath(newPart), "b/")
	return cleanOld, cleanNew
}

// diffParseCache memoizes ParseDiff results: every rule re-parses the same
// diff string, so caching avoids O(rules × diff-size) parsing work. The CLI
// is one-shot, so entries never go stale.
var diffParseCache sync.Map // string -> []FileDiff

// ParseDiff parses a unified git diff into individual file diffs with classifications
// (added, modified, deleted, renamed) and their corresponding added line numbers.
func ParseDiff(diff string) []FileDiff {
	if cached, ok := diffParseCache.Load(diff); ok {
		return cached.([]FileDiff)
	}
	parsed := parseDiff(diff)
	diffParseCache.Store(diff, parsed)
	return parsed
}

func parseDiff(diff string) []FileDiff {
	var fileDiffs []FileDiff
	var current *FileDiff

	finish := func() {
		if current == nil {
			return
		}
		if current.ChangeType == "" {
			if current.OldPath != "" && current.NewPath != "" && current.OldPath != current.NewPath {
				current.ChangeType = FileRenamed
			} else {
				current.ChangeType = FileModified
			}
		}
		if current.ChangeType == FileDeleted {
			if current.OldPath != "" {
				current.Path = current.OldPath
			}
			current.NewPath = ""
		} else {
			if current.NewPath != "" {
				current.Path = current.NewPath
			} else if current.OldPath != "" {
				current.Path = current.OldPath
			}
		}
		fileDiffs = append(fileDiffs, *current)
		current = nil
	}

	inHunk := false
	currentLine := 0
	oldLine := 0
	oldRemaining, newRemaining := 0, 0

	lineStart := 0
	diffLen := len(diff)
	for lineStart < diffLen {
		newlineIdx := strings.IndexByte(diff[lineStart:], '\n')
		var line string
		if newlineIdx == -1 {
			line = diff[lineStart:]
			lineStart = diffLen
		} else {
			line = diff[lineStart : lineStart+newlineIdx]
			lineStart += newlineIdx + 1
		}
		line = strings.TrimSuffix(line, "\r")

		if strings.HasPrefix(line, "diff --git ") {
			finish()
			inHunk = false
			oldPath, newPath := parseGitDiffHeaderPaths(line)
			current = &FileDiff{
				OldPath: oldPath,
				NewPath: newPath,
			}
			continue
		}

		if current == nil && (strings.HasPrefix(line, "--- ") || strings.HasPrefix(line, "+++ ")) {
			current = &FileDiff{}
			inHunk = false
		}

		if current != nil && !inHunk {
			if strings.HasPrefix(line, "deleted file mode") {
				current.ChangeType = FileDeleted
			} else if strings.HasPrefix(line, "new file mode") {
				current.ChangeType = FileAdded
			} else if strings.HasPrefix(line, "rename from ") {
				current.ChangeType = FileRenamed
				current.OldPath = unquoteDiffPath(strings.TrimPrefix(line, "rename from "))
			} else if strings.HasPrefix(line, "rename to ") {
				current.ChangeType = FileRenamed
				current.NewPath = unquoteDiffPath(strings.TrimPrefix(line, "rename to "))
			} else if strings.HasPrefix(line, "--- ") {
				p := unquoteDiffPath(strings.TrimPrefix(line, "--- "))
				if p == "/dev/null" {
					current.ChangeType = FileAdded
				} else if strings.HasPrefix(p, "a/") {
					current.OldPath = strings.TrimPrefix(p, "a/")
				}
			} else if strings.HasPrefix(line, "+++ ") {
				p := unquoteDiffPath(strings.TrimPrefix(line, "+++ "))
				if p == "/dev/null" {
					current.ChangeType = FileDeleted
				} else if strings.HasPrefix(p, "b/") {
					current.NewPath = strings.TrimPrefix(p, "b/")
				}
			}
		}

		if matches := hunkCounts.FindStringSubmatch(line); matches != nil {
			inHunk = true
			oldLine, _ = strconv.Atoi(matches[1])
			oldRemaining = hunkCount(matches[2])
			currentLine, _ = strconv.Atoi(matches[3])
			newRemaining = hunkCount(matches[4])
			if oldRemaining == 0 && newRemaining == 0 {
				inHunk = false
			}
			continue
		}

		if inHunk && current != nil {
			switch {
			case strings.HasPrefix(line, "+"):
				current.AddedLines = append(current.AddedLines, currentLine)
				if current.AddedText == nil {
					current.AddedText = make(map[int]string)
				}
				content := strings.TrimPrefix(line, "+")
				current.AddedText[currentLine] = content
				current.Lines = append(current.Lines, DiffLine{
					Type:          "+",
					OldLineNumber: 0,
					NewLineNumber: currentLine,
					Content:       content,
				})
				currentLine++
				newRemaining--
			case strings.HasPrefix(line, "-"):
				content := strings.TrimPrefix(line, "-")
				current.Lines = append(current.Lines, DiffLine{
					Type:          "-",
					OldLineNumber: oldLine,
					NewLineNumber: currentLine,
					Content:       content,
				})
				oldLine++
				oldRemaining--
			case strings.HasPrefix(line, "\\"):
				// e.g. \ No newline at end of file; do not count
			case strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t"):
				if current.ContextText == nil {
					current.ContextText = make(map[int]string)
				}
				content := line[1:]
				current.ContextText[currentLine] = content
				current.Lines = append(current.Lines, DiffLine{
					Type:          " ",
					OldLineNumber: oldLine,
					NewLineNumber: currentLine,
					Content:       content,
				})
				oldLine++
				currentLine++
				oldRemaining--
				newRemaining--
			case line == "" && oldRemaining > 0 && newRemaining > 0:
				// Space-stripped blank context line inside an active hunk.
				if current.ContextText == nil {
					current.ContextText = make(map[int]string)
				}
				current.ContextText[currentLine] = ""
				current.Lines = append(current.Lines, DiffLine{
					Type:          " ",
					OldLineNumber: oldLine,
					NewLineNumber: currentLine,
					Content:       "",
				})
				oldLine++
				currentLine++
				oldRemaining--
				newRemaining--
			}
			if oldRemaining <= 0 && newRemaining <= 0 {
				inHunk = false
			}
		}
	}

	finish()
	return fileDiffs
}

// AddedDiffLines returns added source lines with normalized paths and line numbers.
func AddedDiffLines(diff string) []AddedDiffLine {
	var lines []AddedDiffLine
	for _, fileDiff := range ParseDiff(diff) {
		for _, lineNumber := range fileDiff.AddedLines {
			lines = append(lines, AddedDiffLine{
				File: fileDiff.Path,
				Line: lineNumber,
				Text: fileDiff.AddedText[lineNumber],
			})
		}
	}
	return lines
}
