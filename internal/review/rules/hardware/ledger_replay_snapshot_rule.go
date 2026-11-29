package hardware

import (
	"context"
	"github.com/jakej985-rgb/m3tal-review/internal/review/rulekit"
	"regexp"
	"strings"
)

// LedgerReplaySnapshotRule detects event-sourced models with bounded/trimmed event ledgers
// whose replay methods reconstruct state starting strictly from empty without accepting
// a base snapshot parameter.
// When event ledgers are trimmed to prevent unbounded memory growth, replaying surviving
// events from empty silently drops earlier progress and state.
type LedgerReplaySnapshotRule struct {
	rulekit.Runtime
}

func (LedgerReplaySnapshotRule) Name() string {
	return "event-ledger-snapshot-truncation"
}

var (
	replayMethodDeclRe = regexp.MustCompile(
		`(?m)^\s*(?:@\w+\s+)*(?:(?:static|final)\s+)?(?:(?:void|Future<[^>]*>|[A-Za-z0-9_<>?]+)\s+)?` +
			`(replayFromEvents|reconstructFromLedger|replayLedger)\s*\(`,
	)
	ledgerBoundaryRe = regexp.MustCompile(
		`(?i)\b(?:maxLedgerEvents|trimToSize|evictOldEvents|maxEvents|ledgerCapacity)\b`,
	)
	baseSnapshotRe = regexp.MustCompile(`(?i)\bbaseSnapshot\b`)
)

func (r LedgerReplaySnapshotRule) Check(diff string) []rulekit.Finding {
	return r.CheckContext(context.Background(), diff)
}

func findCloseParen(s string, openParen int) int {
	parenDepth := 1
	for idx := openParen + 1; idx < len(s); idx++ {
		if s[idx] == '(' {
			parenDepth++
		} else if s[idx] == ')' {
			parenDepth--
			if parenDepth == 0 {
				return idx
			}
		}
	}
	return -1
}

func isMethodDeclarationAfter(s string, closeParen int) bool {
	afterParams := strings.TrimSpace(s[closeParen+1:])
	return strings.HasPrefix(afterParams, "{") ||
		strings.HasPrefix(afterParams, "=>") ||
		strings.HasPrefix(afterParams, "async")
}

func findBoundaryAddedLine(block rulekit.SourceBlock, scanText string, startLine int) int {
	for _, bLoc := range ledgerBoundaryRe.FindAllStringIndex(scanText, -1) {
		bLine := startLine + strings.Count(scanText[:bLoc[0]], "\n")
		if block.AddedLines[bLine] {
			return bLine
		}
	}
	return 0
}

func checkReplayDecl(
	block rulekit.SourceBlock,
	scanText string,
	startLine, firstBoundaryLine int,
	m []int,
	seen map[string]bool,
) (rulekit.Finding, bool) {
	declStart := m[0]
	openParen := m[1] - 1
	closeParen := findCloseParen(scanText, openParen)
	if closeParen == -1 || !isMethodDeclarationAfter(scanText, closeParen) {
		return rulekit.Finding{}, false
	}

	params := scanText[openParen+1 : closeParen]
	if baseSnapshotRe.MatchString(params) {
		return rulekit.Finding{}, false
	}

	declStartLine := startLine + strings.Count(scanText[:declStart], "\n")
	declEndLine := startLine + strings.Count(scanText[:closeParen], "\n")
	lineNum := declStartLine

	if len(block.AddedLines) > 0 {
		declTouchesAdded := false
		for l := declStartLine; l <= declEndLine; l++ {
			if block.AddedLines[l] {
				declTouchesAdded = true
				lineNum = l
				break
			}
		}
		if !declTouchesAdded {
			if firstBoundaryLine > 0 {
				lineNum = firstBoundaryLine
			} else {
				return rulekit.Finding{}, false
			}
		}
	}

	if rulekit.DedupeFinding(seen, block.File, lineNum) {
		return rulekit.Finding{}, false
	}
	return rulekit.Finding{
		Rule:     "event-ledger-snapshot-truncation",
		Severity: "high",
		File:     block.File,
		Line:     lineNum,
		Message:  "Trimmed event ledger replay method reconstructs state from empty without base snapshot support",
		Remediation: "Accept a 'baseSnapshot' parameter in replayFromEvents so trimmed ledgers " +
			"can accurately reconstruct state across eviction boundaries.",
	}, true
}

func checkLedgerReplayBlock(b rulekit.SourceBlock, text string, start int, seen map[string]bool) []rulekit.Finding {
	if !ledgerBoundaryRe.MatchString(text) {
		return nil
	}
	declMatches := replayMethodDeclRe.FindAllStringIndex(text, -1)
	if len(declMatches) == 0 {
		return nil
	}
	var findings []rulekit.Finding
	firstAddedBoundaryLine := findBoundaryAddedLine(b, text, start)
	for _, m := range declMatches {
		if f, ok := checkReplayDecl(b, text, start, firstAddedBoundaryLine, m, seen); ok {
			findings = append(findings, f)
		}
	}
	return findings
}

func (r LedgerReplaySnapshotRule) CheckContext(ctx context.Context, diff string) []rulekit.Finding {
	return rulekit.ExecuteBlockRule(ctx, diff, r.RepositoryRoot, r.WorkingTree, func(f string) bool {
		return rulekit.DartSourceFileRe.MatchString(f) && !rulekit.IsTestFile(f)
	}, checkLedgerReplayBlock)
}
