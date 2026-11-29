package hardware

import (
	"context"
	"github.com/jakej985-rgb/m3tal-review/internal/review/rulekit"
	"regexp"
	"strings"
)

// UnverifiedHardwareActuationRule detects physical hardware actuation (pin writes,
// LED toggles, relay triggers) or stop status confirmations that occur without a
// verified protocol handshake, or that treat output status as confirmed simply
// because bytes were transmitted over the wire.
type UnverifiedHardwareActuationRule struct {
	rulekit.Runtime
}

func (UnverifiedHardwareActuationRule) Name() string {
	return "unverified-hardware-actuation"
}

var (
	hardwareServiceFileRe = regexp.MustCompile(
		`(?i)(?:bridge|serial|hardware|companion|actuator).*\.(?:dart|ts|js|go|py|kt|java|cpp)$`,
	)
	hardwareExcludePattern = regexp.MustCompile(
		`(?i)(?:_test\.[a-z0-9]+|(?:^|/)(?:tests?|testdata|fixtures?)/|(?:^|/)internal/review/)`,
	)

	// stopAssumedConfirmedRe detects setting stopConfirmed to true or assuming output is off on write
	stopAssumedConfirmedRe = regexp.MustCompile(
		`(?i)(?:stopConfirmed\s*:\s*(?:true|_protocolNegotiated|confirmed)|pin13Led\s*:\s*confirmed\s*\?\s*false\s*:)`,
	)

	negativeAckPredRe = regexp.MustCompile(
		`(?i)(?:!\s*(?:[a-zA-Z0-9_]+\.)?(?:issuccess|success|isack|ok)\b|` +
			`\b(?:[a-zA-Z0-9_]+\.)?(?:issuccess|success|isack|ok)\s*(?:==\s*false|!=\s*true)|` +
			`^!\s*(?:ack|reply|packet|stopack)\b|` +
			`\b(?:ack|reply|packet|stopack)\s*(?:==\s*false|!=\s*true|==\s*null|==\s*nil)\b|` +
			`\bis!\s+(?:ack|stopack)\b|` +
			`!=\s*(?:packettype\.(?:ack|pong|stopack)|ackstatus\.(?:success|confirmed)|['"](?:ack|pong)['"]|stopack|ack)\b)`,
	)

	affirmativeAckPredRe = regexp.MustCompile(
		`(?i)(?:\b(?:[a-zA-Z0-9_]+\.)?(?:issuccess|success|isack)\b|` +
			`\b(?:ack|stopack)\.ok(?:\s*==\s*true|\s*\?\?\s*false)?\b|` +
			`\b(?:ack|stopack)\?\.ok\s*(?:==\s*true|\?\?\s*false)\b|` +
			`\b(?:ack|reply|packet|stopack)\s*(?:==\s*true|!=\s*null|!=\s*nil)\b|` +
			`^(?:ack|reply|stopack)$|` +
			`\bis\s+(?:ack|stopack)\b|` +
			`==\s*(?:packettype\.(?:ack|pong|stopack)|ackstatus\.(?:success|confirmed)|['"](?:ack|pong)['"]|stopack)\b|` +
			`\b(?:packettype\.ack|packettype\.pong|ackstatus\.success|ackstatus\.confirmed)\b|` +
			`\b(?:ack:|pong:|pin13:low|led:0|firstmatch)\b)`,
	)

	fallbackTrueRe = regexp.MustCompile(`\?\?\s*true\b`)

	goAffirmativeAckPredRe = regexp.MustCompile(`(?i)\b([a-zA-Z0-9_]+)\s*!=\s*false\b`)

	ackRelatedNameRe = regexp.MustCompile(`(?i)(?:ack|reply|pong|stop|confirm|resp)`)
)

type ackCheckCtx struct {
	isGo  bool
	lines []string
	k     int
}

func (r UnverifiedHardwareActuationRule) Check(diff string) []rulekit.Finding {
	return r.CheckContext(context.Background(), diff)
}

func stripLineComment(line string) string {
	if idx := strings.Index(line, "//"); idx != -1 {
		return line[:idx]
	}
	return line
}

func adjustTopLevelDepth(ch byte, depth *int) {
	switch ch {
	case '(', '[', '{':
		*depth = *depth + 1
	case ')', ']', '}':
		rulekit.DecrementDepth(depth)
	}
}

func splitTopLevel(s string, op string) []string {
	var parts []string
	parenDepth := 0
	inString := false
	var stringChar byte
	start := 0
	opLen := len(op)

	for i := 0; i < len(s); i++ {
		if nextI, ok := rulekit.ScanStringLiteral(s, i, &inString, &stringChar); ok {
			i = nextI
			continue
		}
		adjustTopLevelDepth(s[i], &parenDepth)
		if parenDepth == 0 && i+opLen <= len(s) && s[i:i+opLen] == op {
			parts = append(parts, s[start:i])
			start = i + opLen
			i = start - 1
		}
	}
	if start == 0 {
		return nil
	}
	return append(parts, s[start:])
}

func guaranteesAffirmativeLeaf(cond string, ackCtx ackCheckCtx) bool {
	if strings.HasPrefix(cond, "!") {
		inner := unwrapOuterParens(strings.TrimSpace(cond[1:]))
		if negativeAckPredRe.MatchString(inner) ||
			affirmativeAckPredRe.MatchString(inner) ||
			guaranteesAffirmativeAck(inner, ackCtx) {
			return false
		}
	}
	leaf := strings.TrimSpace(cond)
	if fallbackTrueRe.MatchString(leaf) || negativeAckPredRe.MatchString(leaf) {
		return false
	}
	if affirmativeAckPredRe.MatchString(leaf) {
		return true
	}
	if !ackCtx.isGo || ackCtx.lines == nil || strings.HasPrefix(leaf, "!") {
		return false
	}
	m := goAffirmativeAckPredRe.FindStringSubmatch(leaf)
	return len(m) > 1 && isProvenGoBool(ackCtx.lines, ackCtx.k, m[1])
}

func guaranteesAffirmativeAck(cond string, ackCtx ackCheckCtx) bool {
	cond = unwrapOuterParens(strings.TrimSpace(cond))
	if branches := splitTopLevel(cond, "||"); len(branches) > 0 {
		for _, b := range branches {
			if !guaranteesAffirmativeAck(b, ackCtx) {
				return false
			}
		}
		return true
	}
	if terms := splitTopLevel(cond, "&&"); len(terms) > 0 {
		hasAffirmative := false
		for _, t := range terms {
			trimmed := strings.TrimSpace(t)
			if negativeAckPredRe.MatchString(trimmed) {
				return false
			}
			if guaranteesAffirmativeAck(trimmed, ackCtx) {
				hasAffirmative = true
			}
		}
		return hasAffirmative
	}
	return guaranteesAffirmativeLeaf(cond, ackCtx)
}

func isVarChecked(cond string, varName string) (bool, bool) {
	varLen := len(varName)
	for i := 0; i+varLen <= len(cond); i++ {
		if cond[i:i+varLen] != varName {
			continue
		}
		if i > 0 && rulekit.IsIdentOrDot(cond[i-1]) {
			continue
		}
		if i+varLen < len(cond) && rulekit.IsIdentOrDot(cond[i+varLen]) {
			continue
		}
		prefix := strings.TrimRight(cond[:i], " \t")
		if strings.HasSuffix(prefix, "!") {
			return false, true
		}
		rest := strings.TrimLeft(cond[i+varLen:], " \t")
		if strings.HasPrefix(rest, "== false") || strings.HasPrefix(rest, "==false") ||
			strings.HasPrefix(rest, "!= true") || strings.HasPrefix(rest, "!=true") {
			return false, true
		}
		if strings.HasPrefix(rest, "== true") || strings.HasPrefix(rest, "==true") ||
			strings.HasPrefix(rest, "!= false") || strings.HasPrefix(rest, "!=false") {
			return true, false
		}
		return true, false
	}
	return false, false
}

func extractGoAssignStmt(stmt string) (string, string, bool) {
	if idx := strings.Index(stmt, ":="); idx != -1 {
		return strings.TrimSpace(stmt[:idx]), strings.TrimSpace(stmt[idx+2:]), true
	}
	for i := 0; i < len(stmt); i++ {
		if stmt[i] == '=' {
			if i > 0 && (stmt[i-1] == '=' || stmt[i-1] == '!' || stmt[i-1] == '<' ||
				stmt[i-1] == '>' || stmt[i-1] == ':') {
				continue
			}
			if i+1 < len(stmt) && stmt[i+1] == '=' {
				i++
				continue
			}
			return strings.TrimSpace(stmt[:i]), strings.TrimSpace(stmt[i+1:]), true
		}
	}
	return "", "", false
}

func checkGoInitializer(cond string, ackCtx ackCheckCtx) (bool, bool) {
	semiParts := splitTopLevel(cond, ";")
	if len(semiParts) <= 1 {
		return false, false
	}
	initStmt := strings.TrimSpace(semiParts[0])
	controllingCond := strings.TrimSpace(semiParts[len(semiParts)-1])
	if varName, expr, ok := extractGoAssignStmt(initStmt); ok {
		if guaranteesAffirmativeAck(expr, ackCtx) {
			isPos, isNeg := isVarChecked(controllingCond, varName)
			if isNeg {
				return true, false
			}
			if isPos {
				return true, true
			}
		}
	}
	return true, guaranteesAffirmativeAck(controllingCond, ackCtx)
}

func isLikelyAckHeader(lowerHeader string) (hasIf bool, isDirect bool) {
	if strings.Contains(lowerHeader, "onack") || strings.Contains(lowerHeader, "onstopack") {
		return true, true
	}
	hasIf = strings.HasPrefix(lowerHeader, "if") || strings.Contains(lowerHeader, "if ") ||
		strings.Contains(lowerHeader, "if (") || strings.Contains(lowerHeader, "if(")
	return hasIf, false
}

func normalizeGuardCondition(rawHeader string) (string, bool) {
	lower := strings.ToLower(rawHeader)
	if strings.Contains(lower, "else") {
		idx := strings.Index(lower, "else if")
		if idx == -1 {
			return "", false
		}
		rawHeader = strings.TrimSpace(rawHeader[idx+4:])
		lower = strings.ToLower(rawHeader)
	}
	if strings.Contains(lower, "send") && !strings.Contains(lower, ".issuccess") &&
		!strings.Contains(lower, ".isack") {
		return "", false
	}
	cond := rawHeader
	if idx := strings.Index(lower, "if "); idx != -1 {
		cond = rawHeader[idx+2:]
	} else if idx := strings.Index(lower, "if("); idx != -1 {
		cond = rawHeader[idx+2:]
	}
	cond = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(cond), "{"))
	return unwrapOuterParens(cond), true
}

func isAckGuardHeader(rawHeader string, isGo bool, lines []string, k int) bool {
	hasIf, isDirect := isLikelyAckHeader(strings.ToLower(rawHeader))
	if isDirect {
		return true
	}
	if !hasIf {
		return false
	}
	cond, ok := normalizeGuardCondition(rawHeader)
	if !ok {
		return false
	}
	ackCtx := ackCheckCtx{isGo: isGo, lines: lines, k: k}
	if hasInit, ackOk := checkGoInitializer(cond, ackCtx); hasInit {
		return ackOk
	}
	return guaranteesAffirmativeAck(cond, ackCtx)
}

func isProvenGoBool(lines []string, index int, varName string) (proven bool) {
	limit := max(0, index-40)
	depth := 0
	for k := index - 1; k >= limit; k-- {
		trimmed := strings.TrimSpace(stripLineComment(lines[k]))
		if trimmed == "" {
			continue
		}
		rulekit.UpdateBraceDepth(rulekit.StripStringsAndComments(lines[k]), &depth)
		if depth < 0 {
			if strings.HasPrefix(trimmed, "func ") {
				return matchGoBoolDecl(trimmed, varName)
			}
			depth = 0
		} else if depth > 0 {
			continue
		}
		if matchGoBoolDecl(trimmed, varName) {
			return true
		}
		if strings.HasPrefix(trimmed, "func ") {
			break
		}
	}
	return proven
}

func isBoolWordBoundary(s string, idx int) bool {
	if idx < 0 || idx+len("bool") > len(s) {
		return false
	}
	end := idx + len("bool")
	return end == len(s) || !rulekit.IsIdentOrDot(s[end])
}

func matchGoBoolDecl(line, varName string) (matched bool) {
	hasAckName := ackRelatedNameRe.MatchString(varName)
	if strings.HasPrefix(line, "var "+varName+" bool") && isBoolWordBoundary(line, len("var "+varName+" ")) {
		return hasAckName
	}
	if idx := strings.Index(line, varName+" bool"); idx != -1 && isBoolWordBoundary(line, idx+len(varName+" ")) {
		return hasAckName
	}
	isAssign := strings.Contains(line, varName+",") || strings.Contains(line, varName+" :=") ||
		strings.Contains(line, varName+" =")
	if !isAssign {
		return false
	}
	if strings.Contains(line, ".(bool)") {
		return hasAckName || ackRelatedNameRe.MatchString(line)
	}
	return strings.Contains(line, "ack.IsSuccess()") || strings.Contains(line, ".IsAck()")
}

func isAckSwitchCaseLabel(lowerCase string) bool {
	return (strings.Contains(lowerCase, "packettype.ack") ||
		strings.Contains(lowerCase, "packettype.pong") ||
		strings.Contains(lowerCase, "ackstatus.success") ||
		strings.Contains(lowerCase, "ackstatus.confirmed") ||
		strings.Contains(lowerCase, "case 'ack':") ||
		strings.Contains(lowerCase, "case \"ack\":") ||
		strings.Contains(lowerCase, "case 'pong':") ||
		strings.Contains(lowerCase, "case \"pong\":")) &&
		!strings.Contains(lowerCase, "error") &&
		!strings.Contains(lowerCase, "fail") &&
		!strings.Contains(lowerCase, "timeout")
}

func collectOpeningBraceHeader(lines []string, k int, trimmed string) string {
	if strings.HasPrefix(trimmed, "if") || strings.Contains(trimmed, "if ") ||
		strings.Contains(trimmed, "if(") || strings.HasPrefix(trimmed, "else") {
		return trimmed
	}
	header := trimmed
	for h := k - 1; h >= 0 && k-h <= 10; h-- {
		prev := strings.TrimSpace(stripLineComment(lines[h]))
		if strings.HasSuffix(prev, ";") || strings.HasSuffix(prev, "}") {
			break
		}
		header = prev + " " + header
		if strings.HasPrefix(prev, "if") || strings.Contains(prev, "if (") ||
			strings.Contains(prev, "if(") || strings.HasPrefix(prev, "else") {
			break
		}
	}
	return header
}

func isCaseLabel(s string) bool {
	return strings.HasPrefix(s, "case ") || strings.HasPrefix(s, "case:") || strings.HasPrefix(s, "default:")
}

func checkCaseAck(trimmed string, inNonAckCase *bool) bool {
	if *inNonAckCase {
		return false
	}
	if isAckSwitchCaseLabel(strings.ToLower(trimmed)) {
		return true
	}
	*inNonAckCase = true
	return false
}

func handleEnclosingBrace(lines []string, k int, trimmed string, isGo bool) (bool, bool) {
	header := collectOpeningBraceHeader(lines, k, trimmed)
	if isAckGuardHeader(header, isGo, lines, k) {
		return true, false
	}
	lowerHeader := strings.ToLower(header)
	stop := strings.Contains(lowerHeader, "void ") ||
		strings.Contains(lowerHeader, "class ") ||
		strings.Contains(lowerHeader, "=>") ||
		(strings.HasPrefix(lowerHeader, "()") && strings.Contains(lowerHeader, "{"))
	return false, stop
}

func scanLineForAckBrace(
	lines []string,
	k int,
	trimmed string,
	depth *int,
	inNonAckCase *bool,
	isGo bool,
) (foundAck bool, stopScan bool) {
	for c := len(trimmed) - 1; c >= 0; c-- {
		if trimmed[c] == '}' {
			*depth = *depth + 1
		} else if trimmed[c] == '{' {
			if rulekit.DecrementDepth(depth) {
				continue
			}
			*inNonAckCase = false
			if a, s := handleEnclosingBrace(lines, k, trimmed, isGo); a || s {
				return a, s
			}
		}
	}
	return foundAck, stopScan
}

func isGuardedByAck(lines []string, index int, isGo bool) bool {
	depth := 0
	inNonAckCase := false
	guarded := false

	for k := index - 1; k >= 0 && index-k <= 50; k-- {
		line := stripLineComment(lines[k])
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}

		if depth == 0 && isCaseLabel(trimmed) {
			if checkCaseAck(trimmed, &inNonAckCase) {
				return true
			}
			continue
		}

		if isAck, stop := scanLineForAckBrace(lines, k, trimmed, &depth, &inNonAckCase, isGo); isAck || stop {
			guarded = isAck
			break
		}
	}
	return guarded
}

func isHardwareActuationCommand(line string) bool {
	clean := stripLineComment(line)
	return strings.Contains(clean, "LED:ON") ||
		strings.Contains(clean, "LED:OFF") ||
		strings.Contains(clean, "PIN:HIGH") ||
		strings.Contains(clean, "PIN:LOW") ||
		strings.Contains(clean, "ACTUATE") ||
		strings.Contains(clean, "RELAY") ||
		strings.Contains(clean, "setPin") ||
		strings.Contains(clean, "writeCommand")
}

func findTernaryQ(line string) int {
	pos := -1
	for i := 0; i < len(line); i++ {
		if line[i] == '?' {
			if i > 0 && line[i-1] == '?' {
				continue
			}
			if i+1 < len(line) && (line[i+1] == '.' || line[i+1] == '?') {
				continue
			}
			pos = i
			break
		}
	}
	return pos
}

func scanLineBraces(lineScan string, braceDepth *int, inBlock *bool) {
	inString := false
	var stringChar byte
	for c := 0; c < len(lineScan); c++ {
		if nextC, ok := rulekit.ScanStringLiteral(lineScan, c, &inString, &stringChar); ok {
			c = nextC
			continue
		}
		ch := lineScan[c]
		if ch == '{' {
			*braceDepth++
			*inBlock = true
		} else if ch == '}' {
			*braceDepth--
		}
	}
}

func isVerificationMandatory(cond string) bool {
	cond = unwrapOuterParens(strings.TrimSpace(cond))
	if branches := splitTopLevel(cond, "||"); len(branches) > 0 {
		allValid := true
		for _, b := range branches {
			if !isVerificationMandatory(b) {
				allValid = false
				break
			}
		}
		return allValid
	}
	if terms := splitTopLevel(cond, "&&"); len(terms) > 0 {
		anyValid := false
		for _, t := range terms {
			if isVerificationMandatory(t) {
				anyValid = true
				break
			}
		}
		return anyValid
	}
	leaf := strings.TrimSpace(cond)
	if strings.HasPrefix(leaf, "!") || strings.Contains(leaf, "== false") || strings.Contains(leaf, "!= true") {
		return false
	}
	lower := strings.ToLower(leaf)
	return strings.Contains(lower, "protocol") ||
		strings.Contains(lower, "verified") ||
		strings.Contains(lower, "handshake") ||
		strings.Contains(lower, "authorized") ||
		strings.Contains(lower, "ready")
}

func extractTernaryCondition(lines []string, index int) (string, int, int, bool) {
	var conditionBuilder strings.Builder
	for k := 0; k <= 5 && index+k < len(lines); k++ {
		cur := stripLineComment(lines[index+k])
		if qPos := findTernaryQ(cur); qPos != -1 {
			conditionBuilder.WriteString(" ")
			conditionBuilder.WriteString(cur[:qPos])
			return conditionBuilder.String(), k, qPos, true
		}
		conditionBuilder.WriteString(" ")
		conditionBuilder.WriteString(cur)
	}
	return "", 0, 0, false
}

func collectActionLines(
	lines []string,
	index, startLine, qLineOffset int,
	afterQ string,
) []int {
	var actionLines []int
	braceDepth := 0
	inBlock := false

	for k := qLineOffset; k <= 20 && index+k < len(lines); k++ {
		curLine := stripLineComment(lines[index+k])
		lineScan := curLine
		if k == qLineOffset {
			lineScan = afterQ
		}

		scanLineBraces(lineScan, &braceDepth, &inBlock)
		if isHardwareActuationCommand(curLine) {
			actionLines = append(actionLines, startLine+index+k)
		}
		if inBlock && braceDepth <= 0 {
			break
		}
		trimmed := strings.TrimSpace(curLine)
		if !inBlock && (strings.Contains(lineScan, " :") || strings.HasSuffix(trimmed, ",")) {
			break
		}
	}
	return actionLines
}

func checkUnverifiedOutputControl(
	lines []string,
	index int,
	startLine int,
) (matched bool, guardLine int, actionLines []int) {
	line := stripLineComment(lines[index])
	if !strings.Contains(line, "onPressed:") || !strings.Contains(line, "isConnected") {
		return false, 0, nil
	}

	guardLine = startLine + index
	condStr, qLineOffset, qIndex, ok := extractTernaryCondition(lines, index)
	if !ok {
		return false, 0, nil
	}

	if colonIdx := strings.Index(condStr, "onPressed:"); colonIdx != -1 {
		condStr = condStr[colonIdx+len("onPressed:"):]
	}

	if isVerificationMandatory(condStr) {
		return false, 0, nil
	}

	callbackStartLine := index + qLineOffset
	afterQ := lines[callbackStartLine][qIndex+1:]
	trimmedAfterQ := strings.TrimSpace(stripLineComment(afterQ))
	if !strings.Contains(trimmedAfterQ, "{") && !strings.Contains(trimmedAfterQ, "=>") {
		return false, 0, nil
	}

	actionLines = collectActionLines(lines, index, startLine, qLineOffset, afterQ)
	if len(actionLines) > 0 {
		return true, guardLine, actionLines
	}
	return false, 0, nil
}

func (r UnverifiedHardwareActuationRule) checkHardwareBlock(
	b rulekit.SourceBlock, text string, start int, seen map[string]bool,
) []rulekit.Finding {
	var hardwareFindings []rulekit.Finding
	lines := strings.Split(text, "\n")
	isGo := strings.HasSuffix(b.File, ".go")
	for i, line := range lines {
		lineNum := start + i
		trimmedLine := strings.TrimSpace(line)
		if rulekit.IsCommentPrefix(trimmedLine) {
			continue
		}
		if stopAssumedConfirmedRe.MatchString(trimmedLine) && !isGuardedByAck(lines, i, isGo) {
			if (b.AddedLines[lineNum] || r.WorkingTree) && !rulekit.DedupeFinding(seen, b.File+":stop", lineNum) {
				hardwareFindings = append(hardwareFindings, rulekit.Finding{
					Rule:     "unverified-hardware-actuation",
					Severity: "high",
					File:     b.File,
					Line:     lineNum,
					Message: "Hardware stop status or output state is assumed confirmed upon transmission " +
						"without device acknowledgment",
					Remediation: "Keep physical stop status unconfirmed (stopConfirmed: false) until " +
						"the firmware returns an ACK or output state report.",
				})
			}
		}

		if matched, guardLine, actionLines := checkUnverifiedOutputControl(lines, i, start); matched {
			r.reportUnverifiedControl(b, guardLine, actionLines, seen, &hardwareFindings)
		}
	}
	return hardwareFindings
}

func (r UnverifiedHardwareActuationRule) CheckContext(ctx context.Context, diff string) []rulekit.Finding {
	return rulekit.ExecuteBlockRule(ctx, diff, r.RepositoryRoot, r.WorkingTree, func(f string) bool {
		return hardwareServiceFileRe.MatchString(f) && !hardwareExcludePattern.MatchString(f)
	}, r.checkHardwareBlock)
}

func (r UnverifiedHardwareActuationRule) reportUnverifiedControl(
	block rulekit.SourceBlock,
	guardLine int,
	actionLines []int,
	seen map[string]bool,
	findings *[]rulekit.Finding,
) {
	actionLine := actionLines[0]
	for _, aLine := range actionLines {
		if block.AddedLines[aLine] {
			actionLine = aLine
			break
		}
	}
	reportLine := guardLine
	if block.AddedLines[actionLine] && !block.AddedLines[guardLine] {
		reportLine = actionLine
	}
	if (block.AddedLines[guardLine] || block.AddedLines[actionLine] || r.WorkingTree) &&
		!rulekit.DedupeFinding(seen, block.File+":control", reportLine) {
		*findings = append(*findings, rulekit.Finding{
			Rule:     "unverified-hardware-actuation",
			Severity: "high",
			File:     block.File,
			Line:     reportLine,
			Message: "Hardware output control is gated only on transport connection status " +
				"without protocol verification",
			Remediation: "Gate hardware controls on verified protocol state " +
				"(e.g. isConnected && isProtocolVerified) to prevent actuation before protocol negotiation.",
		})
	}
}
