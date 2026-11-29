package flutter

import (
	"context"
	"github.com/jakej985-rgb/m3tal-review/internal/review/rulekit"
	"regexp"
	"strconv"
	"strings"
)

// EventLoopStarvationRule detects batch workers and loops that yield using microtasks
// (such as scheduleMicrotask or Future.microtask) instead of top-level event loop macrotasks.
// In Flutter and Dart, the microtask queue has absolute priority over the event loop, so
// yielding to microtasks continuously starves frame rendering and incoming UI/I/O events.
type EventLoopStarvationRule struct {
	rulekit.Runtime
}

func (EventLoopStarvationRule) Name() string {
	return "dart-microtask-frame-starvation"
}

var (
	// microtaskYieldRe detects yielding using microtasks
	microtaskYieldRe = regexp.MustCompile(`\b(?:scheduleMicrotask\s*\(|Future(?:\s*<[^>]+>)?\.microtask\s*\()`)

	// loopOrBatchContextRe detects loops or batch processing methods
	loopOrBatchContextRe = regexp.MustCompile(`(?i)(?:for\s*\(|while\s*\(|batch|chunk|yield|stream|process|pipeline)`)
)

func (r EventLoopStarvationRule) Check(diff string) []rulekit.Finding {
	return r.CheckContext(context.Background(), diff)
}

func (r EventLoopStarvationRule) CheckContext(ctx context.Context, diff string) []rulekit.Finding {
	var findings []rulekit.Finding
	seen := make(map[string]bool)

	for _, block := range rulekit.SourceBlocks(diff, r.RepositoryRoot, r.WorkingTree) {
		if err := ctx.Err(); err != nil {
			return findings
		}
		if !rulekit.DartSourceFileRe.MatchString(block.File) || rulekit.IsTestFile(block.File) {
			continue
		}

		scanText := block.Text
		startLine := block.FirstLine
		if fullData, err := rulekit.ReadRuleSource(r.RepositoryRoot, block.File, r.WorkingTree); err == nil && len(fullData) > 0 {
			scanText = string(fullData)
			startLine = 1
		}

		if !microtaskYieldRe.MatchString(scanText) {
			continue
		}

		lines := strings.Split(scanText, "\n")
		for i, line := range lines {
			if microtaskYieldRe.MatchString(line) {
				// Check surrounding context (previous 15 lines and next 15 lines) for loop or batch context
				startIdx := i - 15
				if startIdx < 0 {
					startIdx = 0
				}
				endIdx := i + 15
				if endIdx > len(lines) {
					endIdx = len(lines)
				}
				contextSnippet := strings.Join(lines[startIdx:endIdx], "\n")

				if loopOrBatchContextRe.MatchString(contextSnippet) {
					lineNum := startLine + i
					if len(block.AddedLines) > 0 {
						touchesAdded := false
						firstAdded := -1
						for l := startLine + startIdx; l < startLine+endIdx; l++ {
							if block.AddedLines[l] {
								touchesAdded = true
								if firstAdded == -1 {
									firstAdded = l
								}
							}
						}
						if !touchesAdded {
							continue
						}
						if !block.AddedLines[lineNum] && firstAdded != -1 {
							lineNum = firstAdded
						}
					}
					key := block.File + ":" + strconv.Itoa(lineNum)
					if !seen[key] {
						seen[key] = true
						findings = append(findings, rulekit.Finding{
							Rule:        "dart-microtask-frame-starvation",
							Severity:    "high",
							File:        block.File,
							Line:        lineNum,
							Message:     "Loop or batch processor yields execution via microtasks instead of top-level event loop macrotasks",
							Remediation: "Yield using 'await Future<void>.delayed(Duration.zero)' rather than microtasks so frame rendering and UI events are serviced between batches.",
						})
					}
				}
			}
		}
	}

	return findings
}
