package ci

import (
	"context"
	"regexp"
	"strconv"
	"strings"

	"github.com/jakej985-rgb/m3tal-review/internal/review/rulekit"
)

// GhCliAssetRule flags incorrect asset property queries against GitHub CLI (gh).
// `gh release view --json assets` outputs asset objects with a `.url` property,
// NOT `.browser_download_url` (which exists only in raw GitHub REST API responses).
// Querying `.browser_download_url` via jq or python against `gh release view` returns null.
type GhCliAssetRule struct {
	rulekit.Runtime
}

func (GhCliAssetRule) Name() string { return "gh-cli-asset-url" }

var (
	shellOrWorkflowFileRe = regexp.MustCompile(`(?:^|/)(?:.*\.sh|.*\.bash|\.github/workflows/.*\.ya?ml)$`)
	ghReleaseViewAssetsRe = regexp.MustCompile(`gh\s+release\s+view\b[^\n]*--json\s+assets\b`)
	browserDownloadUrlRe  = regexp.MustCompile(`\.browser_download_url\b`)
)

func (r GhCliAssetRule) Check(diff string) []rulekit.Finding {
	return r.CheckContext(context.Background(), diff)
}

func (r GhCliAssetRule) CheckContext(ctx context.Context, diff string) []rulekit.Finding {
	var findings []rulekit.Finding
	seen := make(map[string]bool)

	for _, block := range rulekit.SourceBlocks(diff, r.RepositoryRoot, r.WorkingTree) {
		if err := ctx.Err(); err != nil {
			return findings
		}
		if !shellOrWorkflowFileRe.MatchString(block.File) {
			continue
		}

		lines := strings.Split(block.Text, "\n")
		for i, line := range lines {
			lineNum := block.FirstLine + i
			if !block.AddedLines[lineNum] {
				continue
			}

			if browserDownloadUrlRe.MatchString(line) && (ghReleaseViewAssetsRe.MatchString(line) || ghReleaseViewAssetsRe.MatchString(block.Text)) {
				key := block.File + ":" + strconv.Itoa(lineNum)
				if !seen[key] {
					seen[key] = true
					findings = append(findings, rulekit.Finding{
						Rule:        "gh-cli-asset-url",
						Severity:    "medium",
						File:        block.File,
						Line:        lineNum,
						Message:     "GitHub CLI (`gh release view --json assets`) models asset download URLs as `.url`, not `.browser_download_url`",
						Remediation: "Replace `.browser_download_url` with `.url` when parsing JSON output from `gh release view`.",
					})
				}
			}
		}
	}

	return findings
}
