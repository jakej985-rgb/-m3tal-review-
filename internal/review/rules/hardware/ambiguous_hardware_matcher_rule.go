package hardware

import (
	"context"
	"github.com/jakej985-rgb/m3tal-review/internal/review/rulekit"
	"regexp"
	"strconv"
	"strings"
)

// AmbiguousHardwareMatcherRule detects device matchers that return the first matching
// board when multiple distinct hardware targets share generic USB-to-UART bridge
// identifiers (such as CH340 0x1A86:0x7523 or CP2102 0x10C4:0xEA60). This causes
// 3.3V devices (e.g. ESP32) to inherit 5.0V board profiles and incorrect default baud rates.
type AmbiguousHardwareMatcherRule struct {
	rulekit.Runtime
}

func (AmbiguousHardwareMatcherRule) Name() string { return "ambiguous-hardware-matcher" }

var (
	hardwareRegistryFileRe = regexp.MustCompile(`(?i)(?:board|device|hardware|registry).*\.(?:dart|ts|js|go|py|kt|java)$`)

	// genericBridgeVidPidRe detects definitions of shared USB-to-UART bridge chips
	genericBridgeVidPidRe = regexp.MustCompile(`(?i)(?:0x1a86[,\s]+0x7523|0x10c4[,\s]+0xea60|0x0403[,\s]+0x6001|CH340|CP2102|FT232R)`)

	// firstMatchUsbLoopRe detects loops returning the first matching board by VID/PID
	firstMatchUsbLoopRe = regexp.MustCompile(`(?i)for\s*\(\s*(?:final|var|\w+)\s+\w+\s+in\s+\w+\s*\)\s*\{[\s\S]{0,150}?(?:vendorId|supportedVidsPids|vid)[\s\S]{0,150}?return\s+\w+;\s*}`)

	// ambiguityCheckRe detects whether the method handles ambiguous multi-matches
	ambiguityCheckRe = regexp.MustCompile(`(?i)(?:matches\.length\s*>\s*1|candidates\.length\s*>\s*1|return\s+unknownUsbSerial)`)
)

func (r AmbiguousHardwareMatcherRule) Check(diff string) []rulekit.Finding {
	return r.CheckContext(context.Background(), diff)
}

func (r AmbiguousHardwareMatcherRule) CheckContext(ctx context.Context, diff string) []rulekit.Finding {
	var findings []rulekit.Finding
	seen := make(map[string]bool)

	for _, block := range rulekit.SourceBlocks(diff, r.RepositoryRoot, r.WorkingTree) {
		if err := ctx.Err(); err != nil {
			return findings
		}
		if !hardwareRegistryFileRe.MatchString(block.File) {
			continue
		}

		scanText := block.Text
		startLine := block.FirstLine
		if fullData, err := rulekit.ReadRuleSource(r.RepositoryRoot, block.File, r.WorkingTree); err == nil && len(fullData) > 0 {
			scanText = string(fullData)
			startLine = 1
		}

		// Only inspect files containing shared USB-to-UART bridges
		if !genericBridgeVidPidRe.MatchString(scanText) {
			continue
		}

		// If the file already handles ambiguous multi-match, skip
		if ambiguityCheckRe.MatchString(scanText) {
			continue
		}

		if loc := firstMatchUsbLoopRe.FindStringIndex(scanText); loc != nil {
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
						Rule:        "ambiguous-hardware-matcher",
						Severity:    "medium",
						File:        block.File,
						Line:        lineNum,
						Message:     "USB board matcher returns the first match for shared USB bridge VID/PIDs without ambiguity handling",
						Remediation: "Treat shared USB-to-UART identifiers (e.g. CH340, CP2102) as ambiguous and fall back to a conservative unknown profile or require explicit board selection.",
					})
				}
			}
		}
	}

	return findings
}
