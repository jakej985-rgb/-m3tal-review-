package ci

import (
	"context"
	"regexp"
	"strconv"
	"strings"

	"github.com/jakej985-rgb/m3tal-review/internal/review/rulekit"
)

// SLSAProvenanceRule flags malformed SLSA provenance generators.
// Specifically, in-toto statements declaring SLSA predicateType must enclose
// builder, recipe, and metadata inside a top-level `predicate: { ... }` object.
type SLSAProvenanceRule struct {
	rulekit.Runtime
}

func (SLSAProvenanceRule) Name() string { return "slsa-provenance-schema" }

var (
	provenanceFileRe = regexp.MustCompile(`(?:^|/)(?:.*provenance.*|.*slsa.*)\.(?:py|go|js|ts|json)$`)
	slsaPredicateRe  = regexp.MustCompile(`["']predicateType["']\s*:\s*["']https://slsa\.dev/provenance/`)
	topLevelBuilder  = regexp.MustCompile(`["']builder["']\s*:\s*\{`)
	predicateKeyRe   = regexp.MustCompile(`["']predicate["']\s*:\s*\{`)
)

func (r SLSAProvenanceRule) Check(diff string) []rulekit.Finding {
	return r.CheckContext(context.Background(), diff)
}

func (r SLSAProvenanceRule) CheckContext(ctx context.Context, diff string) []rulekit.Finding {
	var findings []rulekit.Finding
	seen := make(map[string]bool)

	for _, block := range rulekit.SourceBlocks(diff, r.RepositoryRoot, r.WorkingTree) {
		if err := ctx.Err(); err != nil {
			return findings
		}
		if !provenanceFileRe.MatchString(block.File) {
			continue
		}

		scanText := block.Text
		startLine := block.FirstLine
		if fullData, err := rulekit.ReadRuleSource(r.RepositoryRoot, block.File, r.WorkingTree); err == nil && len(fullData) > 0 {
			scanText = string(fullData)
			startLine = 1
		}

		if !slsaPredicateRe.MatchString(scanText) {
			continue
		}

		if topLevelBuilder.MatchString(scanText) && !predicateKeyRe.MatchString(scanText) {
			lines := strings.Split(scanText, "\n")
			for i, line := range lines {
				lineNum := startLine + i

				if slsaPredicateRe.MatchString(line) || topLevelBuilder.MatchString(line) {
					key := block.File + ":" + strconv.Itoa(lineNum)
					if !seen[key] {
						seen[key] = true
						findings = append(findings, rulekit.Finding{
							Rule:        "slsa-provenance-schema",
							Severity:    "high",
							File:        block.File,
							Line:        lineNum,
							Message:     "SLSA provenance in-toto Statement declares predicateType but omits required top-level 'predicate' wrapper object",
							Remediation: "Enclose builder, recipe, and metadata objects inside a top-level 'predicate: { ... }' field per SLSA provenance specification.",
						})
					}
				}
			}
		}
	}

	return findings
}
