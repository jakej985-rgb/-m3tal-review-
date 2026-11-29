package security

import (
	"context"
	"github.com/jakej985-rgb/m3tal-review/internal/review/rulekit"
	"regexp"
	"strconv"
)

type PermissionsRule struct {
	RepositoryRoot string
	WorkingTree    bool
}

func (PermissionsRule) Name() string {
	return "world-writable-file-mode"
}

var worldWritablePattern = regexp.MustCompile(
	`\b(?:(?:os\.)?(?:WriteFile|Mkdir|MkdirAll|OpenFile|Chmod)|[A-Za-z_]\w*\.Chmod)\s*\((?:[^()]|\([^()]*\))*?\b(0[0-7]{3,4}|0o[0-7]{3,4}|os\.ModePerm)\b`,
)

func (r PermissionsRule) Check(diff string) []rulekit.Finding {
	return r.CheckContext(context.Background(), diff)
}

func (r PermissionsRule) CheckContext(ctx context.Context, diff string) []rulekit.Finding {
	var findings []rulekit.Finding
	for _, fileDiff := range rulekit.ParseDiff(diff) {
		if err := ctx.Err(); err != nil {
			return findings
		}
		// Performance optimization: Generate diff source blocks directly from fileDiff
		// instead of re-parsing the entire diff and scanning for fileDiff.Path.
		blocks := rulekit.FileDiffSourceBlocks(fileDiff)
		if source, err := rulekit.ReadRuleSource(r.RepositoryRoot, fileDiff.Path, r.WorkingTree); err == nil {
			blocks = []rulekit.SourceBlock{rulekit.FullSourceBlock(fileDiff.Path, source, fileDiff.AddedLines)}
		}
		for _, block := range blocks {
			code := string(rulekit.MaskNonCode(block.File, block.Text))
			for _, match := range worldWritablePattern.FindAllStringSubmatchIndex(code, -1) {
				mode := code[match[2]:match[3]]
				if !isWorldWritableMode(mode) || !rulekit.MatchTouchesAdded(block, code, match[0], match[1]) {
					continue
				}
				findings = append(findings, rulekit.Finding{
					Rule:        "world-writable-file-mode",
					Severity:    "high",
					File:        block.File,
					Line:        rulekit.LineAtOffset(block.FirstLine, code, match[2]),
					Message:     "File operation grants world-write permission",
					Remediation: "Use more restrictive permissions (e.g., 0644 for files, 0755 for directories).",
				})
			}
		}
	}
	return findings
}

func isWorldWritableMode(mode string) bool {
	if mode == "os.ModePerm" {
		return true
	}
	if len(mode) < 2 || mode[0] != '0' {
		return false
	}
	digits := mode[1:]
	if len(mode) > 1 && mode[1] == 'o' {
		digits = mode[2:]
	} else if len(digits) < 3 {
		return false
	}
	value, err := strconv.ParseUint(digits, 8, 32)
	return err == nil && value&0o002 != 0
}
