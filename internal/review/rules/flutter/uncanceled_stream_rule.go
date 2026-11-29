package flutter

import (
	"context"
	"github.com/jakej985-rgb/m3tal-review/internal/review/rulekit"
	"regexp"
	"strconv"
	"strings"
)

// UncanceledStreamRule detects when a StreamSubscription is assigned to null,
// overwritten, or discarded without invoking `.cancel()`. Dropping a subscription reference
// without cancellation leaves the underlying event listener active in the background,
// causing dangling callbacks and memory leaks.
type UncanceledStreamRule struct {
	rulekit.Runtime
}

func (UncanceledStreamRule) Name() string { return "uncanceled-stream-subscription" }

var (
	// nullAssignmentRe detects assigning a subscription variable to null
	nullSubAssignmentRe = regexp.MustCompile(`\b(_?\w*Subscription[<>\w]*)\s*=\s*null\s*;`)

	// cancelCallRe detects calling cancel on the subscription
	cancelCallRe = regexp.MustCompile(`\b(_?\w*Subscription[<>\w]*)\??\s*\.\s*cancel\s*\(`)
)

func (r UncanceledStreamRule) Check(diff string) []rulekit.Finding {
	return r.CheckContext(context.Background(), diff)
}

func (r UncanceledStreamRule) CheckContext(ctx context.Context, diff string) []rulekit.Finding {
	var findings []rulekit.Finding
	seen := make(map[string]bool)

	for _, block := range rulekit.SourceBlocks(diff, r.RepositoryRoot, r.WorkingTree) {
		if err := ctx.Err(); err != nil {
			return findings
		}
		if !rulekit.DartSourceFileRe.MatchString(block.File) {
			continue
		}

		scanText := block.Text
		startLine := block.FirstLine
		if fullData, err := rulekit.ReadRuleSource(r.RepositoryRoot, block.File, r.WorkingTree); err == nil && len(fullData) > 0 {
			scanText = string(fullData)
			startLine = 1
		}

		lines := strings.Split(scanText, "\n")
		for i, line := range lines {
			lineNum := startLine + i
			trimmed := strings.TrimSpace(line)

			if strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "/*") {
				continue
			}

			if matches := nullSubAssignmentRe.FindStringSubmatch(trimmed); len(matches) > 1 {
				varName := matches[1]

				// Check if varName.cancel() was called within the previous ~10 lines
				hasCanceled := false
				for j := 1; j <= 12 && i-j >= 0; j++ {
					prevLine := lines[i-j]
					if strings.Contains(prevLine, varName) && strings.Contains(prevLine, "cancel") {
						hasCanceled = true
						break
					}
				}

				if !hasCanceled {
					if block.AddedLines[lineNum] || r.WorkingTree || len(block.AddedLines) > 0 {
						key := block.File + ":" + strconv.Itoa(lineNum)
						if !seen[key] {
							seen[key] = true
							findings = append(findings, rulekit.Finding{
								Rule:        "uncanceled-stream-subscription",
								Severity:    "high",
								File:        block.File,
								Line:        lineNum,
								Message:     "StreamSubscription '" + varName + "' is assigned to null without calling cancel()",
								Remediation: "Always await or invoke '" + varName + "?.cancel()' before setting subscription references to null.",
							})
						}
					}
				}
			}
		}
	}

	return findings
}
