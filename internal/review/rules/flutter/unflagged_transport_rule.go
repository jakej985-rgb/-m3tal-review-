package flutter

import (
	"context"
	"github.com/jakej985-rgb/m3tal-review/internal/review/rulekit"
	"regexp"
	"strconv"
	"strings"
)

// UnflaggedTransportRule detects when physical or experimental hardware transports are
// instantiated unconditionally as the default application bridge without feature flags,
// environment toggles, or runtime preferences. When project architecture specifies
// virtual simulation as the default safe baseline, unconditionally activating physical
// USB transports exposes unverified experimental peripherals to production learners.
type UnflaggedTransportRule struct {
	rulekit.Runtime
}

func (UnflaggedTransportRule) Name() string { return "unflagged-experimental-transport" }

var (
	bridgeServiceFileRe = regexp.MustCompile(`(?i)(?:hardware_bridge_service|bridge_factory|hardware_provider).*\.(?:dart|ts|js)$`)

	// unflaggedCompositeBridgeRe detects returning CompositeHardwareBridge or PhysicalSerialBridge directly
	unflaggedCompositeBridgeRe = regexp.MustCompile(`(?i)createDefaultBridge\s*\([^)]*\)\s*\{[\s\S]{0,100}?return\s+(?:CompositeHardwareBridge|PhysicalSerialBridge)\s*\(\s*\);`)

	// featureFlagCheckRe detects checking feature flags or preferences
	featureFlagCheckRe = regexp.MustCompile(`(?i)(?:featureFlag|enablePhysical|allowPhysical|kReleaseMode|config\.isPhysicalEnabled)`)
)

func (r UnflaggedTransportRule) Check(diff string) []rulekit.Finding {
	return r.CheckContext(context.Background(), diff)
}

func (r UnflaggedTransportRule) CheckContext(ctx context.Context, diff string) []rulekit.Finding {
	var findings []rulekit.Finding
	seen := make(map[string]bool)

	for _, block := range rulekit.SourceBlocks(diff, r.RepositoryRoot, r.WorkingTree) {
		if err := ctx.Err(); err != nil {
			return findings
		}
		if !bridgeServiceFileRe.MatchString(block.File) {
			continue
		}

		scanText := block.Text
		startLine := block.FirstLine
		if fullData, err := rulekit.ReadRuleSource(r.RepositoryRoot, block.File, r.WorkingTree); err == nil && len(fullData) > 0 {
			scanText = string(fullData)
			startLine = 1
		}

		if featureFlagCheckRe.MatchString(scanText) {
			continue
		}

		if loc := unflaggedCompositeBridgeRe.FindStringIndex(scanText); loc != nil {
			lineNum := startLine + strings.Count(scanText[:loc[0]], "\n")
			touches := rulekit.MatchTouchesAdded(block, scanText, loc[0], loc[1]) ||
				(r.WorkingTree && len(block.AddedLines) == 0 && len(block.DeletedLines) == 0)
			if touches {
				if len(block.AddedLines) > 0 && !block.AddedLines[lineNum] {
					endLine := rulekit.LineAtOffset(startLine, scanText, loc[1])
					for l := lineNum; l <= endLine; l++ {
						if block.AddedLines[l] {
							lineNum = l
							break
						}
					}
				}
				key := block.File + ":" + strconv.Itoa(lineNum)
				if !seen[key] {
					seen[key] = true
					findings = append(findings, rulekit.Finding{
						Rule:        "unflagged-experimental-transport",
						Severity:    "medium",
						File:        block.File,
						Line:        lineNum,
						Message:     "Hardware bridge factory instantiates real physical USB transport unconditionally by default",
						Remediation: "Gate physical hardware transport instantiation behind a feature flag, runtime setting, or preserve virtual simulation as the default bridge.",
					})
				}
			}
		}
	}

	return findings
}
