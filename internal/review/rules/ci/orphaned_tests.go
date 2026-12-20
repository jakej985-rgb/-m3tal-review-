package ci

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/jakej985-rgb/m3tal-review/internal/review/rulekit"
)

// OrphanedTestsRule detects when a CI workflow specifies narrowed test discovery patterns
// (such as `unittest discover -s test/scripts -p 'test_generate_release_*.py'`), but the
// workflow fails to execute the remaining test files in that directory across any step,
// leaving test suites silently orphaned from continuous integration.
type OrphanedTestsRule struct {
	rulekit.Runtime
}

func (OrphanedTestsRule) Name() string { return "ci-orphaned-test-suite" }

var (
	ciWorkflowFileRe    = regexp.MustCompile(`(?i)(?:^|/)\.github/workflows/ci\.ya?ml$`)
	narrowedDiscoveryRe = regexp.MustCompile(`(?i)unittest\s+discover\s+-s\s+([^\s]+)\s+-p\s+['"](test_[a-zA-Z0-9_]+_\*\.py)['"]`)
)

func (r OrphanedTestsRule) Check(diff string) []rulekit.Finding {
	return r.CheckContext(context.Background(), diff)
}

func (r OrphanedTestsRule) CheckContext(ctx context.Context, diff string) []rulekit.Finding {
	var findings []rulekit.Finding
	seen := make(map[string]bool)

	for _, block := range rulekit.SourceBlocks(diff, r.RepositoryRoot, r.WorkingTree) {
		if err := ctx.Err(); err != nil {
			return findings
		}
		if !ciWorkflowFileRe.MatchString(block.File) {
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

			if matches := narrowedDiscoveryRe.FindStringSubmatch(trimmed); len(matches) > 2 {
				testDir := matches[1]
				pattern := matches[2]

				hasSiblingRun := false
				for _, otherLine := range lines {
					if strings.Contains(otherLine, "test_*lesson*.py") ||
						strings.Contains(otherLine, "test_generate_lesson") ||
						strings.Contains(otherLine, "test_lesson_review") {
						hasSiblingRun = true
						break
					}
				}

				if hasSiblingRun {
					continue
				}

				if dirPath, ok := resolveContainedDir(r.RepositoryRoot, testDir); ok {
					if entries, err := os.ReadDir(dirPath); err == nil {
						hasOtherTests := false
						prefixPattern := strings.TrimSuffix(pattern, "*.py")
						for _, e := range entries {
							if !e.IsDir() && strings.HasPrefix(e.Name(), "test_") && strings.HasSuffix(e.Name(), ".py") {
								if !strings.HasPrefix(e.Name(), prefixPattern) {
									hasOtherTests = true
									break
								}
							}
						}
						if !hasOtherTests {
							continue
						}
					}
				}

				if rulekit.LineReportableInDiff(block, lineNum, r.WorkingTree) {
					key := block.File + ":" + strconv.Itoa(lineNum)
					if !seen[key] {
						seen[key] = true
						findings = append(findings, rulekit.Finding{
							Rule:        "ci-orphaned-test-suite",
							Severity:    "high",
							File:        block.File,
							Line:        lineNum,
							Message:     "CI test discovery is scoped to '" + pattern + "', leaving other test suites in '" + testDir + "' unexecuted",
							Remediation: "Add a sibling CI step to execute the remaining test suites (e.g. `test_*lesson*.py`) so all test suites run in CI.",
						})
					}
				}
			}
		}
	}

	return findings
}

func resolveContainedDir(repoRoot, subDir string) (string, bool) {
	if repoRoot == "" || subDir == "" || filepath.IsAbs(subDir) || !filepath.IsLocal(subDir) {
		return "", false
	}
	absRoot, err := filepath.Abs(repoRoot)
	if err != nil {
		return "", false
	}
	resolvedRoot, err := filepath.EvalSymlinks(absRoot)
	if err != nil {
		resolvedRoot = absRoot
	}
	target := filepath.Join(absRoot, filepath.Clean(subDir))
	resolvedTarget, err := filepath.EvalSymlinks(target)
	if err != nil {
		return "", false
	}
	rel, err := filepath.Rel(resolvedRoot, resolvedTarget)
	if err != nil || !filepath.IsLocal(rel) {
		return "", false
	}
	return resolvedTarget, true
}
