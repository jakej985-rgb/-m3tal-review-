package flutter

import (
	"regexp"
	"strings"
)

func isSafePositiveMountedGuard(line string) (bool, map[string]bool) {
	openIdx := strings.Index(line, "if")
	if openIdx < 0 {
		return false, nil
	}
	parenStart := strings.Index(line[openIdx:], "(")
	if parenStart < 0 {
		return false, nil
	}
	parenStart += openIdx

	parenDepth := 0
	parenEnd := -1
	for idx := parenStart; idx < len(line); idx++ {
		if line[idx] == '(' {
			parenDepth++
		} else if line[idx] == ')' {
			parenDepth--
			if parenDepth == 0 {
				parenEnd = idx
				break
			}
		}
	}
	if parenEnd == -1 {
		return false, nil
	}
	cond := line[parenStart+1 : parenEnd]
	return impliesMounted(cond)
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
	atomicMountedRe   = regexp.MustCompile(`^(?:(this|context|[a-zA-Z0-9_]+)\.)?mounted(?:\s*==\s*true|\s*!=\s*false)?$`)
	staticNavigatorRe = regexp.MustCompile(`\bNavigator\.(?:pop|push|maybePop|pushNamed|pushReplacement|popUntil|pushAndRemoveUntil|replace|removeRoute)\s*\(\s*([a-zA-Z0-9_]+)`)
)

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

var mountedExitExtractRe = regexp.MustCompile(`\bif\s*\([^)]*!(?:((?:this|context|[a-zA-Z0-9_]+))\.)?mounted[^)]*\)`)

func getUnconditionalEarlyExitReceivers(lines []string, j int) (bool, map[string]bool) {
	line := lines[j]
	isExit := false
	if mountedEarlyExitRe.MatchString(line) {
		isExit = true
	} else if mountedIfNegativeBlockRe.MatchString(line) {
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
				break
			}
			if strings.HasPrefix(trimmed, "if") || strings.Contains(trimmed, "}") {
				break
			}
		}
	}
	if !isExit {
		return false, nil
	}
	m := mountedExitExtractRe.FindStringSubmatch(line)
	if len(m) > 1 {
		rec := m[1]
		if rec == "" || rec == "this" {
			return true, map[string]bool{"this": true, "context": true}
		}
		return true, map[string]bool{rec: true}
	}
	return true, map[string]bool{"this": true, "context": true}
}
