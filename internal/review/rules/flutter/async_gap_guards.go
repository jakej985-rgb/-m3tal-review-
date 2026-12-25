package flutter

import (
	"regexp"
	"strings"
)

var ifKeywordRe = regexp.MustCompile(`\bif\s*\(`)

func extractIfCondition(line string) (cond, afterParen string, ok bool) {
	loc := ifKeywordRe.FindStringIndex(line)
	if loc == nil {
		return "", "", false
	}
	parenStart := strings.IndexByte(line[loc[0]:], '(')
	if parenStart < 0 {
		return "", "", false
	}
	parenStart += loc[0]

	parenDepth := 0
	parenEnd := -1
	inQuote := false
	var quoteChar byte
	for idx := parenStart; idx < len(line); idx++ {
		ch := line[idx]
		if inQuote {
			if ch == '\\' {
				idx++
				continue
			}
			if ch == quoteChar {
				inQuote = false
			}
			continue
		}
		if ch == '"' || ch == '\'' {
			inQuote = true
			quoteChar = ch
			continue
		}
		if ch == '/' && idx+1 < len(line) && line[idx+1] == '/' {
			break
		}
		if ch == '(' {
			parenDepth++
		} else if ch == ')' {
			parenDepth--
			if parenDepth == 0 {
				parenEnd = idx
				break
			}
		}
	}
	if parenEnd == -1 {
		return "", "", false
	}
	return line[parenStart+1 : parenEnd], line[parenEnd+1:], true
}

func parsePositiveMountedGuard(line string) (bool, map[string]bool, string) {
	cond, afterParen, ok := extractIfCondition(line)
	if !ok {
		return false, nil, ""
	}
	safe, recs := impliesMounted(cond)
	if !safe {
		return false, nil, ""
	}
	return true, recs, afterParen
}

func isSafePositiveMountedGuard(line string) (bool, map[string]bool) {
	safe, recs, _ := parsePositiveMountedGuard(line)
	return safe, recs
}

func stripEnclosingParens(expr string) string {
	expr = strings.TrimSpace(expr)
	for strings.HasPrefix(expr, "(") && strings.HasSuffix(expr, ")") {
		depth := 0
		enclosesAll := true
		for i := 0; i < len(expr)-1; i++ {
			if expr[i] == '(' {
				depth++
			} else if expr[i] == ')' {
				depth--
				if depth == 0 {
					enclosesAll = false
					break
				}
			}
		}
		if enclosesAll {
			expr = strings.TrimSpace(expr[1 : len(expr)-1])
		} else {
			break
		}
	}
	return expr
}

func impliesMounted(expr string) (bool, map[string]bool) {
	expr = stripEnclosingParens(expr)
	if expr == "" {
		return false, nil
	}

	// In Dart, conditional operator (? :) has lower precedence than ??, &&, ||.
	// Conservatively reject unsupported top-level conditional expressions before splitting at logical operators.
	if hasTopLevelTernary(expr) {
		return false, nil
	}

	// In Dart, null-coalescing (??) has lower precedence than && and ||.
	// Both alternatives must guarantee mountedness for the whole expression to imply mountedness.
	coalesceTerms := splitTopLevelOp(expr, "??")
	if len(coalesceTerms) > 1 {
		var commonReceivers map[string]bool
		for i, term := range coalesceTerms {
			safe, recs := impliesMounted(term)
			if !safe || len(recs) == 0 {
				return false, nil
			}
			if i == 0 {
				commonReceivers = make(map[string]bool, len(recs))
				for k, v := range recs {
					commonReceivers[k] = v
				}
			} else {
				for k := range commonReceivers {
					if !recs[k] {
						delete(commonReceivers, k)
					}
				}
				if len(commonReceivers) == 0 {
					return false, nil
				}
			}
		}
		return true, commonReceivers
	}

	// 1. Top-level disjunction (||): every term must guarantee mountedness.
	// Only receivers guaranteed across ALL branches are safely mounted.
	orTerms := splitTopLevelOp(expr, "||")
	if len(orTerms) > 1 {
		var commonReceivers map[string]bool
		for i, term := range orTerms {
			safe, recs := impliesMounted(term)
			if !safe || len(recs) == 0 {
				return false, nil
			}
			if i == 0 {
				commonReceivers = make(map[string]bool, len(recs))
				for k, v := range recs {
					commonReceivers[k] = v
				}
			} else {
				for k := range commonReceivers {
					if !recs[k] {
						delete(commonReceivers, k)
					}
				}
				if len(commonReceivers) == 0 {
					return false, nil
				}
			}
		}
		return true, commonReceivers
	}

	// 2. Top-level conjunction (&&): at least one term must guarantee mountedness.
	// Union the receivers guaranteed by any conjunct.
	andTerms := splitTopLevelOp(expr, "&&")
	if len(andTerms) > 1 {
		anySafe := false
		unionReceivers := make(map[string]bool)
		for _, term := range andTerms {
			safe, recs := impliesMounted(term)
			if safe {
				anySafe = true
				for k, v := range recs {
					if v {
						unionReceivers[k] = true
					}
				}
			}
		}
		if anySafe && len(unionReceivers) > 0 {
			return true, unionReceivers
		}
		return false, nil
	}

	// 3. Atomic positive condition
	atomic := strings.TrimSpace(expr)
	if atomicNotDisposedRe.MatchString(atomic) {
		return true, map[string]bool{"this": true, "ref": true}
	}
	if strings.HasPrefix(atomic, "!") {
		return false, nil
	}
	if mountedFalseRe.MatchString(atomic) {
		return false, nil
	}
	m := atomicMountedRe.FindStringSubmatch(atomic)
	if len(m) > 0 {
		rec := m[1]
		if rec == "" || rec == "this" {
			// Bare mounted or this.mounted: State instance mounted check.
			// Guards setState() and State-level context.
			return true, map[string]bool{"this": true, "context": true}
		}
		// Qualified context guard like context.mounted or ctx.mounted
		return true, map[string]bool{rec: true}
	}
	return false, nil
}

// impliesUnmountedOrDisposed returns true when expr being TRUE guarantees the
// returned receivers are unmounted/disposed — meaning after an unconditional
// early exit (`if (expr) return;`), those receivers are proven alive.
func impliesUnmountedOrDisposed(expr string) (bool, map[string]bool) {
	expr = stripEnclosingParens(expr)
	if expr == "" {
		return false, nil
	}
	if hasTopLevelTernary(expr) {
		return false, nil
	}

	// Disjunction (||): if ANY branch guarantees unmounted/disposed, then when
	// the entire `if (expr) return;` falls through, ALL branches were false,
	// so the union of receivers is proven alive.
	orTerms := splitTopLevelOp(expr, "||")
	if len(orTerms) > 1 {
		anySafe := false
		union := make(map[string]bool)
		for _, term := range orTerms {
			safe, recs := impliesUnmountedOrDisposed(term)
			if safe {
				anySafe = true
				for k, v := range recs {
					if v {
						union[k] = true
					}
				}
			}
		}
		if anySafe && len(union) > 0 {
			return true, union
		}
		return false, nil
	}

	// Conjunction (&&): falling through means at least one conjunct was false,
	// so EVERY conjunct must guarantee unmounted/disposed and only the common
	// receivers are proven alive.
	andTerms := splitTopLevelOp(expr, "&&")
	if len(andTerms) > 1 {
		var common map[string]bool
		for i, term := range andTerms {
			safe, recs := impliesUnmountedOrDisposed(term)
			if !safe || len(recs) == 0 {
				return false, nil
			}
			if i == 0 {
				common = make(map[string]bool, len(recs))
				for k, v := range recs {
					common[k] = v
				}
			} else {
				for k := range common {
					if !recs[k] {
						delete(common, k)
					}
				}
				if len(common) == 0 {
					return false, nil
				}
			}
		}
		return true, common
	}

	atomic := strings.TrimSpace(expr)
	if atomicDisposedRe.MatchString(atomic) {
		return true, map[string]bool{"this": true, "ref": true}
	}
	if m := atomicNegMountedRe.FindStringSubmatch(atomic); len(m) > 0 {
		rec := m[1]
		if rec == "" {
			rec = m[2]
		}
		if rec == "" || rec == "this" {
			return true, map[string]bool{"this": true, "context": true}
		}
		return true, map[string]bool{rec: true}
	}
	return false, nil
}

func splitTopLevelOp(expr string, op string) []string {
	var parts []string
	parenDepth := 0
	lastIdx := 0
	opLen := len(op)
	inQuote := false
	var quoteChar byte

	for i := 0; i <= len(expr)-opLen; i++ {
		ch := expr[i]
		if inQuote {
			if ch == '\\' {
				i++
				continue
			}
			if ch == quoteChar {
				inQuote = false
			}
			continue
		}
		if ch == '"' || ch == '\'' {
			inQuote = true
			quoteChar = ch
			continue
		}
		if ch == '(' || ch == '[' || ch == '{' {
			parenDepth++
		} else if ch == ')' || ch == ']' || ch == '}' {
			parenDepth--
		} else if parenDepth == 0 && expr[i:i+opLen] == op {
			if op == "??" && i+opLen < len(expr) && expr[i+opLen] == '=' {
				continue
			}
			parts = append(parts, expr[lastIdx:i])
			lastIdx = i + opLen
			i += opLen - 1
		}
	}
	if lastIdx < len(expr) {
		parts = append(parts, expr[lastIdx:])
	}
	return parts
}

var (
	atomicMountedRe          = regexp.MustCompile(`^(?:(this|context|[a-zA-Z0-9_]+)\.)?mounted(?:\s*==\s*true|\s*!=\s*false)?$`)
	atomicNegMountedRe       = regexp.MustCompile(`^(?:!(?:(this|context|[a-zA-Z0-9_]+)\.)?mounted|(?:(this|context|[a-zA-Z0-9_]+)\.)?mounted\s*(?:==\s*false|!=\s*true))$`)
	atomicDisposedRe         = regexp.MustCompile(`^(?:this\.)?(?:_?isDisposed|_?disposed)(?:\s*==\s*true|\s*!=\s*false)?$`)
	atomicNotDisposedRe      = regexp.MustCompile(`^(?:!(?:this\.)?(?:_?isDisposed|_?disposed)|(?:this\.)?(?:_?isDisposed|_?disposed)\s*(?:==\s*false|!=\s*true))$`)
	bracelessControlHeaderRe = regexp.MustCompile(`^\s*(?:if\s*\(|else\s+if\s*\(|else\b|for\s*\(|while\s*\()`)
	staticNavigatorRe        = regexp.MustCompile(`\bNavigator\.(?:pop|push|maybePop|pushNamed|pushReplacement|popUntil|pushAndRemoveUntil|replace|removeRoute)\s*\(\s*([a-zA-Z0-9_]+)`)
)

func isPrevLineBracelessControlHeader(lines []string, j int) bool {
	for k := j - 1; k >= 0; k-- {
		t := stripTrailingComment(lines[k])
		if t == "" {
			continue
		}
		if strings.HasSuffix(t, "{") || strings.HasSuffix(t, ";") {
			return false
		}
		return bracelessControlHeaderRe.MatchString(t)
	}
	return false
}

func isCallProtectedByReceivers(line string, activeReceivers map[string]bool) bool {
	if activeReceivers == nil {
		return false
	}
	hasStateMounted := activeReceivers["this"]

	if setStateRe.MatchString(line) {
		return hasStateMounted
	}
	if controllerRe.MatchString(line) {
		return hasStateMounted
	}

	if m := staticNavigatorRe.FindStringSubmatch(line); len(m) > 1 {
		arg := m[1]
		if (arg == "context" || arg == "this") && hasStateMounted {
			return true
		}
		return activeReceivers[arg]
	}

	if m := regexp.MustCompile(`\b([a-zA-Z0-9_]+)\.(?:go|push|pop|read|watch|select)\b`).FindStringSubmatch(line); len(m) > 1 {
		recv := m[1]
		if recv == "ref" {
			return hasStateMounted || activeReceivers["ref"] || activeReceivers["this"]
		}
		if (recv == "context" || recv == "this") && (hasStateMounted || activeReceivers["context"]) {
			return true
		}
		return activeReceivers[recv]
	}

	if m := regexp.MustCompile(`\b(?:of|Of)\s*\(\s*([a-zA-Z0-9_]+)`).FindStringSubmatch(line); len(m) > 1 {
		arg := m[1]
		if (arg == "context" || arg == "this") && hasStateMounted {
			return true
		}
		return activeReceivers[arg]
	}
	if m := regexp.MustCompile(`\bcontext\s*:\s*([a-zA-Z0-9_]+)`).FindStringSubmatch(line); len(m) > 1 {
		arg := m[1]
		if (arg == "context" || arg == "this") && hasStateMounted {
			return true
		}
		return activeReceivers[arg]
	}

	if contextUseRe.MatchString(line) {
		if hasStateMounted || activeReceivers["context"] {
			return true
		}
		return false
	}

	return hasStateMounted
}

func hasTopLevelTernary(expr string) bool {
	parenDepth := 0
	hasQuestion := false
	for i := 0; i < len(expr); i++ {
		ch := expr[i]
		if ch == '(' {
			parenDepth++
			continue
		}
		if ch == ')' {
			parenDepth--
			continue
		}
		if parenDepth == 0 {
			if ch == '?' {
				// Ignore Dart null-aware ?. and null-coalescing ?? or ??=
				if i+1 < len(expr) && (expr[i+1] == '.' || expr[i+1] == '?') {
					continue
				}
				if i > 0 && expr[i-1] == '?' {
					continue
				}
				hasQuestion = true
			} else if ch == ':' && hasQuestion {
				return true
			}
		}
	}
	return false
}

func stripTrailingComment(s string) string {
	inQuote := false
	var quoteChar byte
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if inQuote {
			if ch == '\\' {
				i++
				continue
			}
			if ch == quoteChar {
				inQuote = false
			}
			continue
		}
		if ch == '"' || ch == '\'' {
			inQuote = true
			quoteChar = ch
			continue
		}
		if ch == '/' && i+1 < len(s) && s[i+1] == '/' {
			return strings.TrimSpace(s[:i])
		}
		if ch == '/' && i+1 < len(s) && s[i+1] == '*' {
			if end := strings.Index(s[i+2:], "*/"); end >= 0 {
				s = s[:i] + " " + s[i+2+end+2:]
				i--
				continue
			}
			return strings.TrimSpace(s[:i])
		}
	}
	return strings.TrimSpace(s)
}

func getUnconditionalEarlyExitReceivers(lines []string, j int) (bool, map[string]bool) {
	line := lines[j]
	cond, afterParen, ok := extractIfCondition(line)
	if !ok {
		return false, nil
	}
	safe, proven := impliesUnmountedOrDisposed(cond)
	if !safe || len(proven) == 0 {
		return false, nil
	}

	trimmedAfter := stripTrailingComment(afterParen)
	isExit := false
	if unconditionalExitRe.MatchString(trimmedAfter) {
		isExit = true
	} else if strings.HasPrefix(trimmedAfter, "{") {
		sameLineBody := strings.TrimSpace(trimmedAfter[1:])
		if closeIdx := strings.IndexByte(sameLineBody, '}'); closeIdx >= 0 {
			sameLineBody = strings.TrimSpace(sameLineBody[:closeIdx])
		}
		if sameLineBody != "" {
			if unconditionalExitRe.MatchString(sameLineBody) {
				isExit = true
			}
		} else {
			maxK := j + 12
			if maxK > len(lines) {
				maxK = len(lines)
			}
			innerDepth := 0
			for k := j + 1; k < maxK; k++ {
				trimmed := stripTrailingComment(lines[k])
				if trimmed == "" {
					continue
				}
				if innerDepth == 0 && unconditionalExitRe.MatchString(trimmed) {
					isExit = true
					break
				}
				if innerDepth == 0 && bracelessControlHeaderRe.MatchString(trimmed) {
					break
				}
				for _, ch := range trimmed {
					if ch == '{' {
						innerDepth++
					} else if ch == '}' {
						innerDepth--
						if innerDepth < 0 {
							goto doneBlockScan
						}
					}
				}
			}
		doneBlockScan:
		}
	} else if trimmedAfter == "" {
		maxK := j + 4
		if maxK > len(lines) {
			maxK = len(lines)
		}
		for k := j + 1; k < maxK; k++ {
			trimmed := strings.TrimSpace(lines[k])
			if trimmed == "" || strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "/*") || strings.HasPrefix(trimmed, "*") {
				continue
			}
			if unconditionalExitRe.MatchString(trimmed) {
				isExit = true
			}
			break
		}
	}
	if !isExit {
		return false, nil
	}
	return true, proven
}
