package security

import (
	"regexp"
	"strings"
)

// isSafeJSTSSQLMatch reports whether every dynamic expression interpolated or
// concatenated into the JS/TS SQL query call starting at matchStart is
// provably constrained to safe SQL identifiers or static literals (via strict
// anchored regex validation, static literal allowlists/unions, local safe
// constants, or proven file-local validator helpers). Fail-closed: any
// unparseable construct or unvalidated expression returns false.
func isSafeJSTSSQLMatch(source string, matchStart int) bool {
	if matchStart < 0 || matchStart >= len(source) {
		return false
	}
	firstArg, ok := extractFirstCallArg(source, matchStart)
	if !ok {
		return false
	}
	dynExprs, ok := extractDynamicSQLExprs(firstArg)
	if !ok || len(dynExprs) == 0 {
		return false
	}

	proofs := collectJSFileProofs(source)
	scopeStart, params, scopeDepth := enclosingJSScope(source, matchStart)
	provenVars := make(map[string]int) // var/path -> earliest proof offset (-1 = param/file const)

	for k := range proofs.safeConsts {
		provenVars[k] = -1
	}
	for pName, pType := range params {
		if isSafeTypeAnnotation(pType, proofs.safeTypes) {
			provenVars[pName] = -1
		}
	}

	if scopeStart >= 0 && scopeStart <= matchStart {
		collectScopeProofs(source, scopeStart, matchStart, scopeDepth, proofs, provenVars)
	}

	for _, rawExpr := range dynExprs {
		if !isSafeSQLDynamicExpr(rawExpr, proofs, provenVars) {
			return false
		}
	}
	return true
}

func extractFirstCallArg(source string, from int) (string, bool) {
	openIdx := -1
	for i := from; i < len(source); i++ {
		if source[i] == '(' {
			openIdx = i
			break
		}
		if source[i] == '\n' || source[i] == ';' {
			return "", false
		}
	}
	if openIdx < 0 {
		return "", false
	}
	paren, brace, bracket := 1, 0, 0
	for i := openIdx + 1; i < len(source); i++ {
		ch := source[i]
		if ch == '/' && i+1 < len(source) && source[i+1] == '/' {
			for i < len(source) && source[i] != '\n' {
				i++
			}
			continue
		}
		if ch == '/' && i+1 < len(source) && source[i+1] == '*' {
			if end := strings.Index(source[i+2:], "*/"); end >= 0 {
				i = i + 2 + end + 1
				continue
			}
			return "", false
		}
		if ch == '\'' || ch == '"' {
			end := skipJSString(source, i)
			if end <= i {
				return "", false
			}
			i = end - 1
			continue
		}
		if ch == '`' {
			end := skipJSTemplate(source, i)
			if end <= i {
				return "", false
			}
			i = end - 1
			continue
		}
		switch ch {
		case '(':
			paren++
		case ')':
			paren--
			if paren == 0 {
				return strings.TrimSpace(source[openIdx+1 : i]), true
			}
		case '{':
			brace++
		case '}':
			if brace > 0 {
				brace--
			}
		case '[':
			bracket++
		case ']':
			if bracket > 0 {
				bracket--
			}
		case ',':
			if paren == 1 && brace == 0 && bracket == 0 {
				return strings.TrimSpace(source[openIdx+1 : i]), true
			}
		}
	}
	return "", false
}

func skipJSString(s string, start int) int {
	quote := s[start]
	for i := start + 1; i < len(s); i++ {
		if s[i] == '\\' {
			i++
			continue
		}
		if s[i] == quote {
			return i + 1
		}
		if s[i] == '\n' {
			return start
		}
	}
	return start
}

func skipJSTemplate(s string, start int) int {
	for i := start + 1; i < len(s); i++ {
		if s[i] == '\\' {
			i++
			continue
		}
		if s[i] == '`' {
			return i + 1
		}
		if s[i] == '$' && i+1 < len(s) && s[i+1] == '{' {
			end := skipJSTemplateInterp(s, i+2)
			if end <= i+1 {
				return start
			}
			i = end - 1
		}
	}
	return start
}

func skipJSTemplateInterp(s string, start int) int {
	depth := 1
	for i := start; i < len(s); i++ {
		ch := s[i]
		if ch == '\'' || ch == '"' {
			end := skipJSString(s, i)
			if end <= i {
				return start - 1
			}
			i = end - 1
			continue
		}
		if ch == '`' {
			end := skipJSTemplate(s, i)
			if end <= i {
				return start - 1
			}
			i = end - 1
			continue
		}
		if ch == '{' {
			depth++
		} else if ch == '}' {
			depth--
			if depth == 0 {
				return i + 1
			}
		}
	}
	return start - 1
}

// extractDynamicSQLExprs splits a JS/TS expression on top-level '+' and extracts
// every non-literal operand and every `${...}` interpolation inside template literals.
func extractDynamicSQLExprs(expr string) ([]string, bool) {
	expr = stripOuterBalancedParens(strings.TrimSpace(expr))
	if expr == "" {
		return nil, false
	}
	terms, ok := splitTopLevelPlus(expr)
	if !ok {
		return nil, false
	}
	var out []string
	for _, term := range terms {
		t := stripOuterBalancedParens(strings.TrimSpace(term))
		if t == "" {
			return nil, false
		}
		if isQuotedStaticLiteral(t) {
			continue
		}
		if len(t) >= 2 && t[0] == '`' && t[len(t)-1] == '`' && skipJSTemplate(t, 0) == len(t) {
			interps, ok := extractTemplateInterpolations(t)
			if !ok {
				return nil, false
			}
			out = append(out, interps...)
			continue
		}
		out = append(out, t)
	}
	return out, true
}

func extractTemplateInterpolations(tpl string) ([]string, bool) {
	var out []string
	for i := 1; i < len(tpl)-1; i++ {
		if tpl[i] == '\\' {
			i++
			continue
		}
		if tpl[i] == '$' && i+1 < len(tpl)-1 && tpl[i+1] == '{' {
			end := skipJSTemplateInterp(tpl, i+2)
			if end <= i+1 {
				return nil, false
			}
			inner := strings.TrimSpace(tpl[i+2 : end-1])
			if inner == "" {
				return nil, false
			}
			out = append(out, inner)
			i = end - 1
		}
	}
	return out, true
}

func splitTopLevelPlus(expr string) ([]string, bool) {
	var parts []string
	paren, brace, bracket := 0, 0, 0
	last := 0
	for i := 0; i < len(expr); i++ {
		ch := expr[i]
		if ch == '\'' || ch == '"' {
			end := skipJSString(expr, i)
			if end <= i {
				return nil, false
			}
			i = end - 1
			continue
		}
		if ch == '`' {
			end := skipJSTemplate(expr, i)
			if end <= i {
				return nil, false
			}
			i = end - 1
			continue
		}
		switch ch {
		case '(':
			paren++
		case ')':
			if paren > 0 {
				paren--
			}
		case '{':
			brace++
		case '}':
			if brace > 0 {
				brace--
			}
		case '[':
			bracket++
		case ']':
			if bracket > 0 {
				bracket--
			}
		case '+':
			if paren == 0 && brace == 0 && bracket == 0 {
				parts = append(parts, expr[last:i])
				last = i + 1
			}
		}
	}
	parts = append(parts, expr[last:])
	return parts, true
}

func stripOuterBalancedParens(s string) string {
	s = strings.TrimSpace(s)
	for strings.HasPrefix(s, "(") && strings.HasSuffix(s, ")") {
		depth := 0
		encloses := true
		for i := 0; i < len(s)-1; i++ {
			ch := s[i]
			if ch == '\'' || ch == '"' {
				end := skipJSString(s, i)
				if end <= i {
					return s
				}
				i = end - 1
				continue
			}
			if ch == '`' {
				end := skipJSTemplate(s, i)
				if end <= i {
					return s
				}
				i = end - 1
				continue
			}
			if ch == '(' {
				depth++
			} else if ch == ')' {
				depth--
				if depth == 0 {
					encloses = false
					break
				}
			}
		}
		if !encloses {
			break
		}
		s = strings.TrimSpace(s[1 : len(s)-1])
	}
	return s
}

func isQuotedStaticLiteral(s string) bool {
	if len(s) < 2 {
		return false
	}
	if s[0] != '\'' && s[0] != '"' {
		return false
	}
	return skipJSString(s, 0) == len(s)
}

func unquoteJSString(s string) (string, bool) {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && (s[0] == '\'' || s[0] == '"') && skipJSString(s, 0) == len(s) {
		var b strings.Builder
		for i := 1; i < len(s)-1; i++ {
			if s[i] == '\\' && i+1 < len(s)-1 {
				i++
				switch s[i] {
				case 'n', 'r', 't':
					return "", false
				default:
					b.WriteByte(s[i])
				}
				continue
			}
			b.WriteByte(s[i])
		}
		return b.String(), true
	}
	if len(s) >= 2 && s[0] == '`' && s[len(s)-1] == '`' && skipJSTemplate(s, 0) == len(s) && !strings.Contains(s, "${") {
		return s[1 : len(s)-1], true
	}
	return "", false
}

var safeSQLLiteralRe = regexp.MustCompile(`^[A-Za-z0-9_](?:[A-Za-z0-9_-]*[A-Za-z0-9_])?$`)

func isSafeSQLLiteral(s string) bool {
	return s != "" && !strings.Contains(s, "--") && safeSQLLiteralRe.MatchString(s)
}

// isStrictSafeSQLRegex validates that pattern is anchored (^...$), non-multiline,
// and can only match SQL-safe identifier characters (A-Za-z0-9_-).
func isStrictSafeSQLRegex(pattern, flags string) bool {
	if strings.ContainsRune(flags, 'm') {
		return false
	}
	if len(pattern) < 3 || pattern[0] != '^' || pattern[len(pattern)-1] != '$' {
		return false
	}
	// Ensure trailing '$' is not escaped by an odd number of backslashes.
	bs := 0
	for i := len(pattern) - 2; i >= 0 && pattern[i] == '\\'; i-- {
		bs++
	}
	if bs%2 == 1 {
		return false
	}
	body := pattern[1 : len(pattern)-1]
	end, ok := parseSafeRegexSeq(body, 0, false)
	return ok && end == len(body)
}

func parseSafeRegexSeq(s string, pos int, allowAlt bool) (int, bool) {
	hasAtom := false
	for pos < len(s) {
		ch := s[pos]
		if ch == ')' {
			if !hasAtom {
				return pos, false
			}
			return pos, true
		}
		if ch == '|' {
			if !allowAlt || !hasAtom {
				return pos, false
			}
			hasAtom = false
			pos++
			continue
		}
		next, ok := parseSafeRegexAtom(s, pos)
		if !ok {
			return pos, false
		}
		pos = next
		// Optional quantifier
		if pos < len(s) {
			switch s[pos] {
			case '*', '+', '?':
				pos++
				if pos < len(s) && s[pos] == '?' {
					pos++
				}
			case '{':
				qEnd, qOK := parseQuantifier(s, pos)
				if !qOK {
					return pos, false
				}
				pos = qEnd
				if pos < len(s) && s[pos] == '?' {
					pos++
				}
			}
		}
		hasAtom = true
	}
	if !hasAtom {
		return pos, false
	}
	return pos, true
}

func parseSafeRegexAtom(s string, pos int) (int, bool) {
	ch := s[pos]
	if ch == '(' {
		pos++
		if pos+1 < len(s) && s[pos] == '?' && s[pos+1] == ':' {
			pos += 2
		} else if pos < len(s) && s[pos] == '?' {
			return pos, false
		}
		end, ok := parseSafeRegexSeq(s, pos, true)
		if !ok || end >= len(s) || s[end] != ')' {
			return pos, false
		}
		return end + 1, true
	}
	if ch == '[' {
		return parseSafeCharClass(s, pos)
	}
	if ch == '\\' {
		if pos+1 >= len(s) {
			return pos, false
		}
		switch s[pos+1] {
		case 'w', 'd', '_', '-':
			return pos + 2, true
		default:
			return pos, false
		}
	}
	if isSafeRegexLitChar(ch) {
		// Reject literal "--" SQL comment sequence
		if ch == '-' && pos+1 < len(s) && s[pos+1] == '-' {
			return pos, false
		}
		return pos + 1, true
	}
	return pos, false
}

func parseSafeCharClass(s string, pos int) (int, bool) {
	if pos+1 >= len(s) || s[pos+1] == '^' {
		return pos, false
	}
	pos++
	hasItem := false
	for pos < len(s) && s[pos] != ']' {
		startCh, next, ok := readSafeClassChar(s, pos)
		if !ok {
			return pos, false
		}
		pos = next
		// Check range a-b
		if pos+1 < len(s) && s[pos] == '-' && s[pos+1] != ']' {
			endCh, afterEnd, ok := readSafeClassChar(s, pos+1)
			if !ok || !isSafeCharRange(startCh, endCh) {
				return pos, false
			}
			pos = afterEnd
		}
		hasItem = true
	}
	if !hasItem || pos >= len(s) || s[pos] != ']' {
		return pos, false
	}
	return pos + 1, true
}

func readSafeClassChar(s string, pos int) (byte, int, bool) {
	if pos >= len(s) {
		return 0, pos, false
	}
	if s[pos] == '\\' {
		if pos+1 >= len(s) {
			return 0, pos, false
		}
		switch s[pos+1] {
		case '_', '-':
			return s[pos+1], pos + 2, true
		case 'w', 'd':
			return 'a', pos + 2, true
		default:
			return 0, pos, false
		}
	}
	if isSafeRegexLitChar(s[pos]) {
		return s[pos], pos + 1, true
	}
	return 0, pos, false
}

func isSafeRegexLitChar(ch byte) bool {
	return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
		(ch >= '0' && ch <= '9') || ch == '_' || ch == '-'
}

func isSafeCharRange(a, b byte) bool {
	if a > b {
		return false
	}
	if a >= 'a' && b <= 'z' {
		return true
	}
	if a >= 'A' && b <= 'Z' {
		return true
	}
	if a >= '0' && b <= '9' {
		return true
	}
	return false
}

func parseQuantifier(s string, pos int) (int, bool) {
	i := pos + 1
	digits1 := 0
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		digits1++
		i++
	}
	if digits1 == 0 {
		return pos, false
	}
	if i < len(s) && s[i] == '}' {
		return i + 1, true
	}
	if i < len(s) && s[i] == ',' {
		i++
		for i < len(s) && s[i] >= '0' && s[i] <= '9' {
			i++
		}
		if i < len(s) && s[i] == '}' {
			return i + 1, true
		}
	}
	return pos, false
}

type jsFileProofs struct {
	safeTypes           map[string]bool
	safeRegexes         map[string]bool
	safeArrays          map[string]bool
	safeSets            map[string]bool
	safeConsts          map[string]bool
	assertValidators    map[string]bool
	returningValidators map[string]bool
}

var (
	tsTypeAliasRe      = regexp.MustCompile(`\btype\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*([^;\n]+)`)
	tsConstRegexLitRe  = regexp.MustCompile(`\bconst\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*(?::\s*RegExp\s*)?=\s*/((?:\\.|[^/\\\n])+)/([a-z]*)(?:[^A-Za-z0-9_$]|$)`)
	tsConstNewRegExpRe = regexp.MustCompile(`\bconst\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*(?::\s*RegExp\s*)?=\s*new\s+RegExp\s*\(\s*("(?:\\.|[^"\\])+"|'(?:\\.|[^'\\])+')\s*(?:,\s*("[a-z]*"|'[a-z]*'))?\s*\)`)
	tsConstSetRe       = regexp.MustCompile(`\bconst\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*(?::[^=\n]+)?=\s*new\s+Set(?:\s*<[^>]+>)?\s*\(\s*(\[[^\]]*\]|[A-Za-z_$][A-Za-z0-9_$]*)\s*\)`)
	tsConstArrayRe     = regexp.MustCompile(`\bconst\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*(?::[^=\n]+)?=\s*(?:Object\.freeze\s*\(\s*)?(\[[^\]]*\])(?:\s*\))?(?:\s+as\s+const)?`)
	tsConstStringRe    = regexp.MustCompile(`\bconst\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*(?::\s*string\s*)?=\s*("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')`)
	tsTypeOfArrRe      = regexp.MustCompile(`^\(?\s*typeof\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\)?\s*\[\s*number\s*\]$`)
	tsValidatorFnRe    = regexp.MustCompile(`\bfunction\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\(\s*([A-Za-z_$][A-Za-z0-9_$]*)(?:\s*:\s*[^,)]+)?(?:\s*,[^)]*)?\)\s*(?::[^{]+)?\{`)
	tsValidatorArrowRe = regexp.MustCompile(`\bconst\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*\(\s*([A-Za-z_$][A-Za-z0-9_$]*)(?:\s*:\s*[^,)]+)?(?:\s*,[^)]*)?\)\s*(?::[^=>{]+)?=>\s*\{`)
)

func collectJSFileProofs(source string) jsFileProofs {
	p := jsFileProofs{
		safeTypes:           make(map[string]bool),
		safeRegexes:         make(map[string]bool),
		safeArrays:          make(map[string]bool),
		safeSets:            make(map[string]bool),
		safeConsts:          make(map[string]bool),
		assertValidators:    make(map[string]bool),
		returningValidators: make(map[string]bool),
	}

	for _, m := range tsConstRegexLitRe.FindAllStringSubmatch(source, -1) {
		if isStrictSafeSQLRegex(m[2], m[3]) {
			p.safeRegexes[m[1]] = true
		}
	}
	for _, m := range tsConstNewRegExpRe.FindAllStringSubmatch(source, -1) {
		pat, ok := unquoteJSString(m[2])
		if !ok {
			continue
		}
		flags := ""
		if m[3] != "" {
			flags, _ = unquoteJSString(m[3])
		}
		if isStrictSafeSQLRegex(pat, flags) {
			p.safeRegexes[m[1]] = true
		}
	}
	for _, m := range tsConstArrayRe.FindAllStringSubmatch(source, -1) {
		if isSafeLiteralArray(m[2]) {
			p.safeArrays[m[1]] = true
		}
	}
	for _, m := range tsConstSetRe.FindAllStringSubmatch(source, -1) {
		arg := strings.TrimSpace(m[2])
		if strings.HasPrefix(arg, "[") {
			if isSafeLiteralArray(arg) {
				p.safeSets[m[1]] = true
			}
		} else if p.safeArrays[arg] {
			p.safeSets[m[1]] = true
		}
	}
	for _, m := range tsConstStringRe.FindAllStringSubmatch(source, -1) {
		if val, ok := unquoteJSString(m[2]); ok && isSafeSQLLiteral(val) {
			p.safeConsts[m[1]] = true
		}
	}
	for _, m := range tsTypeAliasRe.FindAllStringSubmatch(source, -1) {
		rhs := strings.TrimSpace(m[2])
		if isSafeTypeAnnotation(rhs, p.safeTypes) {
			p.safeTypes[m[1]] = true
			continue
		}
		if tm := tsTypeOfArrRe.FindStringSubmatch(rhs); len(tm) > 1 && p.safeArrays[tm[1]] {
			p.safeTypes[m[1]] = true
		}
	}

	// File-local validator helper functions
	collectValidator := func(name, param string, openBrace int) {
		closeBrace := findMatchingBraceJS(source, openBrace)
		if closeBrace <= openBrace {
			return
		}
		body := source[openBrace+1 : closeBrace]
		if !bodyValidatesParamWithThrow(body, param, p) {
			return
		}
		p.assertValidators[name] = true
		retRe := regexp.MustCompile(`\breturn\s+` + regexp.QuoteMeta(param) + `\s*;`)
		if retRe.MatchString(body) {
			p.returningValidators[name] = true
		}
	}
	for _, loc := range tsValidatorFnRe.FindAllStringSubmatchIndex(source, -1) {
		name := source[loc[2]:loc[3]]
		param := source[loc[4]:loc[5]]
		collectValidator(name, param, loc[1]-1)
	}
	for _, loc := range tsValidatorArrowRe.FindAllStringSubmatchIndex(source, -1) {
		name := source[loc[2]:loc[3]]
		param := source[loc[4]:loc[5]]
		collectValidator(name, param, loc[1]-1)
	}

	return p
}

func bodyValidatesParamWithThrow(body, param string, proofs jsFileProofs) bool {
	ifConds := extractEarlyExitIfConds(body)
	for _, cond := range ifConds {
		vars := provenVarsFromNegativeGuard(cond, proofs)
		if vars[param] {
			return true
		}
	}
	return false
}

func findMatchingBraceJS(s string, openIdx int) int {
	if openIdx < 0 || openIdx >= len(s) || s[openIdx] != '{' {
		return -1
	}
	depth := 1
	for i := openIdx + 1; i < len(s); i++ {
		ch := s[i]
		if ch == '/' && i+1 < len(s) && s[i+1] == '/' {
			for i < len(s) && s[i] != '\n' {
				i++
			}
			continue
		}
		if ch == '/' && i+1 < len(s) && s[i+1] == '*' {
			if end := strings.Index(s[i+2:], "*/"); end >= 0 {
				i = i + 2 + end + 1
				continue
			}
			return -1
		}
		if ch == '\'' || ch == '"' {
			end := skipJSString(s, i)
			if end <= i {
				return -1
			}
			i = end - 1
			continue
		}
		if ch == '`' {
			end := skipJSTemplate(s, i)
			if end <= i {
				return -1
			}
			i = end - 1
			continue
		}
		if ch == '{' {
			depth++
		} else if ch == '}' {
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

func isSafeLiteralArray(arr string) bool {
	arr = strings.TrimSpace(arr)
	if !strings.HasPrefix(arr, "[") || !strings.HasSuffix(arr, "]") {
		return false
	}
	inner := strings.TrimSpace(arr[1 : len(arr)-1])
	if inner == "" {
		return false
	}
	items := strings.Split(inner, ",")
	count := 0
	for _, item := range items {
		it := strings.TrimSpace(item)
		if it == "" {
			continue
		}
		val, ok := unquoteJSString(it)
		if !ok || !isSafeSQLLiteral(val) {
			return false
		}
		count++
	}
	return count > 0
}

func isSafeTypeAnnotation(t string, safeTypes map[string]bool) bool {
	t = strings.TrimSpace(t)
	if t == "" {
		return false
	}
	if safeTypes[t] {
		return true
	}
	parts := strings.Split(t, "|")
	count := 0
	for _, part := range parts {
		pt := strings.TrimSpace(part)
		if pt == "" {
			continue
		}
		val, ok := unquoteJSString(pt)
		if !ok || !isSafeSQLLiteral(val) {
			return false
		}
		count++
	}
	return count > 0
}

var (
	tsFuncSigRe = regexp.MustCompile(`(?:function\s+[A-Za-z_$][A-Za-z0-9_$]*\s*\(([^)]*)\)|\(\s*([^)]*)\s*\)\s*(?::[^{]+)?=>)\s*(?::[^{]+)?\{`)
	tsParamRe   = regexp.MustCompile(`^\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*\??\s*:\s*(.+)$`)
)

func enclosingJSScope(source string, matchStart int) (scopeStart int, params map[string]string, depth int) {
	params = make(map[string]string)
	// Find the innermost enclosing function whose body contains matchStart.
	bestStart := -1
	bestLen := len(source) + 1
	for _, loc := range tsFuncSigRe.FindAllStringSubmatchIndex(source, -1) {
		openBrace := loc[1] - 1
		if openBrace >= matchStart {
			continue
		}
		closeBrace := findMatchingBraceJS(source, openBrace)
		if closeBrace < matchStart {
			continue
		}
		if closeBrace-openBrace < bestLen {
			bestLen = closeBrace - openBrace
			bestStart = openBrace + 1
			paramStr := ""
			if loc[2] >= 0 && loc[3] > loc[2] {
				paramStr = source[loc[2]:loc[3]]
			} else if loc[4] >= 0 && loc[5] > loc[4] {
				paramStr = source[loc[4]:loc[5]]
			}
			params = parseTSParams(paramStr)
		}
	}
	if bestStart >= 0 {
		return bestStart, params, 0
	}
	return 0, params, 0
}

func parseTSParams(paramStr string) map[string]string {
	out := make(map[string]string)
	for _, raw := range strings.Split(paramStr, ",") {
		if m := tsParamRe.FindStringSubmatch(raw); len(m) == 3 {
			out[m[1]] = strings.TrimSpace(m[2])
		}
	}
	return out
}

var (
	jsRegexTestRe     = regexp.MustCompile(`^!\s*/((?:\\.|[^/\\\n])+)/([a-z]*)\s*\.\s*test\s*\(\s*([A-Za-z_$][A-Za-z0-9_$.]*)\s*\)$`)
	jsPosRegexTestRe  = regexp.MustCompile(`^/((?:\\.|[^/\\\n])+)/([a-z]*)\s*\.\s*test\s*\(\s*([A-Za-z_$][A-Za-z0-9_$.]*)\s*\)$`)
	jsVarReTestRe     = regexp.MustCompile(`^!\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*\.\s*test\s*\(\s*([A-Za-z_$][A-Za-z0-9_$.]*)\s*\)$`)
	jsPosVarReTestRe  = regexp.MustCompile(`^([A-Za-z_$][A-Za-z0-9_$]*)\s*\.\s*test\s*\(\s*([A-Za-z_$][A-Za-z0-9_$.]*)\s*\)$`)
	jsMatchRe         = regexp.MustCompile(`^!\s*([A-Za-z_$][A-Za-z0-9_$.]*)\s*\.\s*match\s*\(\s*/((?:\\.|[^/\\\n])+)/([a-z]*)\s*\)$`)
	jsPosMatchRe      = regexp.MustCompile(`^([A-Za-z_$][A-Za-z0-9_$.]*)\s*\.\s*match\s*\(\s*/((?:\\.|[^/\\\n])+)/([a-z]*)\s*\)$`)
	jsMatchVarRe      = regexp.MustCompile(`^!\s*([A-Za-z_$][A-Za-z0-9_$.]*)\s*\.\s*match\s*\(\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*\)$`)
	jsSetHasNegRe     = regexp.MustCompile(`^!\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*\.\s*has\s*\(\s*([A-Za-z_$][A-Za-z0-9_$.]*)\s*\)$`)
	jsSetHasPosRe     = regexp.MustCompile(`^([A-Za-z_$][A-Za-z0-9_$]*)\s*\.\s*has\s*\(\s*([A-Za-z_$][A-Za-z0-9_$.]*)\s*\)$`)
	jsArrInclNegRe    = regexp.MustCompile(`^!\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*\.\s*includes\s*\(\s*([A-Za-z_$][A-Za-z0-9_$.]*)\s*\)$`)
	jsArrInclPosRe    = regexp.MustCompile(`^([A-Za-z_$][A-Za-z0-9_$]*)\s*\.\s*includes\s*\(\s*([A-Za-z_$][A-Za-z0-9_$.]*)\s*\)$`)
	jsLitArrInclNegRe = regexp.MustCompile(`^!\s*(\[[^\]]*\])\s*\.\s*includes\s*\(\s*([A-Za-z_$][A-Za-z0-9_$.]*)\s*\)$`)
	jsLitArrInclPosRe = regexp.MustCompile(`^(\[[^\]]*\])\s*\.\s*includes\s*\(\s*([A-Za-z_$][A-Za-z0-9_$.]*)\s*\)$`)
	jsNotEqLitRe      = regexp.MustCompile(`^([A-Za-z_$][A-Za-z0-9_$.]*)\s*!==?\s*("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')$`)
	jsEqLitRe         = regexp.MustCompile(`^([A-Za-z_$][A-Za-z0-9_$.]*)\s*===?\s*("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')$`)
	jsExitStmtRe      = regexp.MustCompile(`^\s*(?:throw\b|return\b|process\.exit\s*\(|Deno\.exit\s*\()`)
	jsForOfLitRe      = regexp.MustCompile(`\bfor\s*\(\s*(?:const|let)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s+of\s+(\[[^\]]*\]|[A-Za-z_$][A-Za-z0-9_$]*)(?:\s+as\s+const)?\s*\)\s*\{`)
	jsAssertCallRe    = regexp.MustCompile(`\bassert\s*\((.+)\)\s*;?\s*$`)
	jsAssertMatchRe   = regexp.MustCompile(`\bassertMatch\s*\(\s*([A-Za-z_$][A-Za-z0-9_$.]*)\s*,\s*(?:/((?:\\.|[^/\\\n])+)/([a-z]*)|([A-Za-z_$][A-Za-z0-9_$]*))`)
	jsValidatorCallRe = regexp.MustCompile(`^([A-Za-z_$][A-Za-z0-9_$]*)\s*\(\s*([A-Za-z_$][A-Za-z0-9_$.]*)\s*\)\s*;?$`)
	jsSQLAssignRe     = regexp.MustCompile(`\b([A-Za-z_$][A-Za-z0-9_$.]*)\s*(?:=|\+=|-=|\*=|/=)`)
	jsLocalConstLitRe = regexp.MustCompile(`^\s*const\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*(?::\s*string\s*)?=\s*(.+?)\s*;?\s*$`)
)

func provenVarsFromNegativeGuard(cond string, proofs jsFileProofs) map[string]bool {
	cond = stripOuterBalancedParens(strings.TrimSpace(cond))
	if cond == "" {
		return nil
	}
	// Disjunction (||): if any branch throws when true, falling through proves all branches false.
	if orParts := splitTopLevelLogic(cond, "||"); len(orParts) > 1 {
		out := make(map[string]bool)
		for _, p := range orParts {
			for k := range provenVarsFromNegativeGuard(p, proofs) {
				out[k] = true
			}
		}
		return out
	}
	// Conjunction (&&): e.g. x !== "anon" && x !== "authenticated"
	if andParts := splitTopLevelLogic(cond, "&&"); len(andParts) > 1 {
		target := ""
		allEqSafe := true
		for _, p := range andParts {
			m := jsNotEqLitRe.FindStringSubmatch(stripOuterBalancedParens(strings.TrimSpace(p)))
			if len(m) != 3 {
				allEqSafe = false
				break
			}
			val, ok := unquoteJSString(m[2])
			if !ok || !isSafeSQLLiteral(val) {
				allEqSafe = false
				break
			}
			if target == "" {
				target = m[1]
			} else if target != m[1] {
				allEqSafe = false
				break
			}
		}
		if allEqSafe && target != "" {
			return map[string]bool{target: true}
		}
		return nil
	}

	if m := jsRegexTestRe.FindStringSubmatch(cond); len(m) == 4 && isStrictSafeSQLRegex(m[1], m[2]) {
		return map[string]bool{m[3]: true}
	}
	if m := jsVarReTestRe.FindStringSubmatch(cond); len(m) == 3 && proofs.safeRegexes[m[1]] {
		return map[string]bool{m[2]: true}
	}
	if m := jsMatchRe.FindStringSubmatch(cond); len(m) == 4 && isStrictSafeSQLRegex(m[2], m[3]) {
		return map[string]bool{m[1]: true}
	}
	if m := jsMatchVarRe.FindStringSubmatch(cond); len(m) == 3 && proofs.safeRegexes[m[2]] {
		return map[string]bool{m[1]: true}
	}
	if m := jsSetHasNegRe.FindStringSubmatch(cond); len(m) == 3 && proofs.safeSets[m[1]] {
		return map[string]bool{m[2]: true}
	}
	if m := jsArrInclNegRe.FindStringSubmatch(cond); len(m) == 3 && proofs.safeArrays[m[1]] {
		return map[string]bool{m[2]: true}
	}
	if m := jsLitArrInclNegRe.FindStringSubmatch(cond); len(m) == 3 && isSafeLiteralArray(m[1]) {
		return map[string]bool{m[2]: true}
	}
	if m := jsNotEqLitRe.FindStringSubmatch(cond); len(m) == 3 {
		if val, ok := unquoteJSString(m[2]); ok && isSafeSQLLiteral(val) {
			return map[string]bool{m[1]: true}
		}
	}
	return nil
}

func provenVarsFromPositiveGuard(cond string, proofs jsFileProofs) map[string]bool {
	cond = stripOuterBalancedParens(strings.TrimSpace(cond))
	if cond == "" {
		return nil
	}
	if andParts := splitTopLevelLogic(cond, "&&"); len(andParts) > 1 {
		out := make(map[string]bool)
		for _, p := range andParts {
			for k := range provenVarsFromPositiveGuard(p, proofs) {
				out[k] = true
			}
		}
		return out
	}
	if orParts := splitTopLevelLogic(cond, "||"); len(orParts) > 1 {
		target := ""
		allEqSafe := true
		for _, p := range orParts {
			m := jsEqLitRe.FindStringSubmatch(stripOuterBalancedParens(strings.TrimSpace(p)))
			if len(m) != 3 {
				allEqSafe = false
				break
			}
			val, ok := unquoteJSString(m[2])
			if !ok || !isSafeSQLLiteral(val) {
				allEqSafe = false
				break
			}
			if target == "" {
				target = m[1]
			} else if target != m[1] {
				allEqSafe = false
				break
			}
		}
		if allEqSafe && target != "" {
			return map[string]bool{target: true}
		}
		return nil
	}
	if m := jsPosRegexTestRe.FindStringSubmatch(cond); len(m) == 4 && isStrictSafeSQLRegex(m[1], m[2]) {
		return map[string]bool{m[3]: true}
	}
	if m := jsPosVarReTestRe.FindStringSubmatch(cond); len(m) == 3 && proofs.safeRegexes[m[1]] {
		return map[string]bool{m[2]: true}
	}
	if m := jsPosMatchRe.FindStringSubmatch(cond); len(m) == 4 && isStrictSafeSQLRegex(m[2], m[3]) {
		return map[string]bool{m[1]: true}
	}
	if m := jsSetHasPosRe.FindStringSubmatch(cond); len(m) == 3 && proofs.safeSets[m[1]] {
		return map[string]bool{m[2]: true}
	}
	if m := jsArrInclPosRe.FindStringSubmatch(cond); len(m) == 3 && proofs.safeArrays[m[1]] {
		return map[string]bool{m[2]: true}
	}
	if m := jsLitArrInclPosRe.FindStringSubmatch(cond); len(m) == 3 && isSafeLiteralArray(m[1]) {
		return map[string]bool{m[2]: true}
	}
	if m := jsEqLitRe.FindStringSubmatch(cond); len(m) == 3 {
		if val, ok := unquoteJSString(m[2]); ok && isSafeSQLLiteral(val) {
			return map[string]bool{m[1]: true}
		}
	}
	return nil
}

func splitTopLevelLogic(s, op string) []string {
	var parts []string
	paren, brace, bracket := 0, 0, 0
	last := 0
	for i := 0; i <= len(s)-len(op); i++ {
		ch := s[i]
		if ch == '\'' || ch == '"' {
			end := skipJSString(s, i)
			if end <= i {
				return []string{s}
			}
			i = end - 1
			continue
		}
		if ch == '(' {
			paren++
		} else if ch == ')' && paren > 0 {
			paren--
		} else if ch == '[' {
			bracket++
		} else if ch == ']' && bracket > 0 {
			bracket--
		} else if ch == '{' {
			brace++
		} else if ch == '}' && brace > 0 {
			brace--
		} else if paren == 0 && bracket == 0 && brace == 0 && s[i:i+len(op)] == op {
			parts = append(parts, s[last:i])
			last = i + len(op)
			i += len(op) - 1
		}
	}
	parts = append(parts, s[last:])
	return parts
}

func extractEarlyExitIfConds(body string) []string {
	var conds []string
	lines := strings.Split(body, "\n")
	for i := 0; i < len(lines); i++ {
		trimmed := strings.TrimSpace(lines[i])
		if !strings.HasPrefix(trimmed, "if") {
			continue
		}
		cond, after, ok := extractJSIfCond(trimmed)
		if !ok {
			continue
		}
		afterTrim := strings.TrimSpace(after)
		if jsExitStmtRe.MatchString(afterTrim) {
			conds = append(conds, cond)
			continue
		}
		if strings.HasPrefix(afterTrim, "{") {
			inner := strings.TrimSpace(afterTrim[1:])
			if closeIdx := strings.IndexByte(inner, '}'); closeIdx >= 0 {
				if jsExitStmtRe.MatchString(strings.TrimSpace(inner[:closeIdx])) {
					conds = append(conds, cond)
				}
				continue
			}
			for k := i + 1; k < len(lines) && k <= i+4; k++ {
				t := strings.TrimSpace(lines[k])
				if t == "" || strings.HasPrefix(t, "//") {
					continue
				}
				if jsExitStmtRe.MatchString(t) {
					conds = append(conds, cond)
				}
				break
			}
		} else if afterTrim == "" && i+1 < len(lines) {
			if jsExitStmtRe.MatchString(strings.TrimSpace(lines[i+1])) {
				conds = append(conds, cond)
			}
		}
	}
	return conds
}

func extractJSIfCond(s string) (cond, after string, ok bool) {
	re := regexp.MustCompile(`^\s*if\s*\(`)
	loc := re.FindStringIndex(s)
	if loc == nil {
		return "", "", false
	}
	parenStart := loc[1] - 1
	depth := 0
	for i := parenStart; i < len(s); i++ {
		ch := s[i]
		if ch == '\'' || ch == '"' {
			end := skipJSString(s, i)
			if end <= i {
				return "", "", false
			}
			i = end - 1
			continue
		}
		if ch == '(' {
			depth++
		} else if ch == ')' {
			depth--
			if depth == 0 {
				return s[parenStart+1 : i], s[i+1:], true
			}
		}
	}
	return "", "", false
}

func collectScopeProofs(source string, scopeStart, matchStart, _ int, proofs jsFileProofs, provenVars map[string]int) {
	region := source[scopeStart:matchStart]
	lines := strings.Split(region, "\n")

	// Track enclosing braces: positive `if (...) {` and `for (const x of [...]) {`
	// that are STILL open at matchStart prove their variables.
	type braceEntry struct {
		isEnclosingIf bool
		ifCond        string
		forVar        string
	}
	var stack []braceEntry

	for i := 0; i < len(lines); i++ {
		line := lines[i]
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "//") {
			continue
		}
		atTopScope := len(stack) == 0

		// Check reassignment of previously proven vars (at any depth before matchStart)
		for _, loc := range jsSQLAssignRe.FindAllStringSubmatchIndex(trimmed, -1) {
			name := trimmed[loc[2]:loc[3]]
			matchEnd := loc[1]
			// Exclude ==, ===, => (only bare '=' or compound assignment)
			if trimmed[matchEnd-1] == '=' && matchEnd < len(trimmed) && (trimmed[matchEnd] == '=' || trimmed[matchEnd] == '>') {
				continue
			}
			// Exclude !=, !==, <=, >=
			if trimmed[matchEnd-1] == '=' {
				prev := matchEnd - 2
				if prev >= 0 && (trimmed[prev] == '!' || trimmed[prev] == '<' || trimmed[prev] == '>') {
					continue
				}
			}
			// Do not invalidate on `const x = ...` declarations
			if strings.HasPrefix(trimmed, "const ") && strings.Contains(trimmed, "const "+name) {
				continue
			}
			delete(provenVars, name)
			// Also invalidate any dotted path rooted at name (e.g. cfg -> cfg.schema)
			for k := range provenVars {
				if strings.HasPrefix(k, name+".") {
					delete(provenVars, k)
				}
			}
		}

		// Local `const x = "literal"` or ternary of safe literals
		if atTopScope {
			if m := jsLocalConstLitRe.FindStringSubmatch(trimmed); len(m) == 3 {
				if isSafeSQLDynamicExpr(m[2], proofs, provenVars) {
					provenVars[m[1]] = i
				}
			}
		}

		// Assert calls
		if atTopScope {
			if m := jsAssertMatchRe.FindStringSubmatch(trimmed); len(m) == 5 {
				if (m[2] != "" && isStrictSafeSQLRegex(m[2], m[3])) || (m[4] != "" && proofs.safeRegexes[m[4]]) {
					provenVars[m[1]] = i
				}
			} else if m := jsAssertCallRe.FindStringSubmatch(trimmed); len(m) == 2 {
				for k := range provenVarsFromPositiveGuard(m[1], proofs) {
					provenVars[k] = i
				}
			} else if m := jsValidatorCallRe.FindStringSubmatch(trimmed); len(m) == 3 && proofs.assertValidators[m[1]] {
				provenVars[m[2]] = i
			}
		}

		// Early-exit guards at enclosing scope depth
		if atTopScope && strings.HasPrefix(trimmed, "if") {
			if cond, after, ok := extractJSIfCond(trimmed); ok {
				afterTrim := strings.TrimSpace(after)
				isExit := jsExitStmtRe.MatchString(afterTrim)
				if !isExit && strings.HasPrefix(afterTrim, "{") {
					inner := strings.TrimSpace(afterTrim[1:])
					if closeIdx := strings.IndexByte(inner, '}'); closeIdx >= 0 {
						isExit = jsExitStmtRe.MatchString(strings.TrimSpace(inner[:closeIdx]))
					} else {
						for k := i + 1; k < len(lines) && k <= i+4; k++ {
							t := strings.TrimSpace(lines[k])
							if t == "" || strings.HasPrefix(t, "//") {
								continue
							}
							isExit = jsExitStmtRe.MatchString(t)
							break
						}
					}
				} else if !isExit && afterTrim == "" && i+1 < len(lines) {
					isExit = jsExitStmtRe.MatchString(strings.TrimSpace(lines[i+1]))
				}
				if isExit {
					for k := range provenVarsFromNegativeGuard(cond, proofs) {
						provenVars[k] = i
					}
				}
			}
		}

		// Track brace stack for enclosing if / for-of blocks
		var pendingIfCond string
		var pendingForVar string
		if cond, after, ok := extractJSIfCond(trimmed); ok && strings.Contains(after, "{") {
			pendingIfCond = cond
		}
		if m := jsForOfLitRe.FindStringSubmatch(trimmed); len(m) == 3 {
			src := strings.TrimSpace(m[2])
			if (strings.HasPrefix(src, "[") && isSafeLiteralArray(src)) || proofs.safeArrays[src] || proofs.safeSets[src] {
				pendingForVar = m[1]
			}
		}

		for j := 0; j < len(line); j++ {
			ch := line[j]
			if ch == '/' && j+1 < len(line) && line[j+1] == '/' {
				break
			}
			if ch == '\'' || ch == '"' {
				end := skipJSString(line, j)
				if end <= j {
					break
				}
				j = end - 1
				continue
			}
			if ch == '{' {
				entry := braceEntry{}
				if pendingIfCond != "" {
					entry.isEnclosingIf = true
					entry.ifCond = pendingIfCond
					pendingIfCond = ""
				} else if pendingForVar != "" {
					entry.forVar = pendingForVar
					pendingForVar = ""
				}
				stack = append(stack, entry)
			} else if ch == '}' {
				if len(stack) > 0 {
					stack = stack[:len(stack)-1]
				}
			}
		}
	}

	// Any `if (...) {` or `for (const x of [...]) {` still open at matchStart protects its vars.
	for _, entry := range stack {
		if entry.isEnclosingIf {
			for k := range provenVarsFromPositiveGuard(entry.ifCond, proofs) {
				provenVars[k] = -1
			}
		}
		if entry.forVar != "" {
			provenVars[entry.forVar] = -1
		}
	}
}

var jsIdentOrDottedRe = regexp.MustCompile(`^[A-Za-z_$][A-Za-z0-9_$.]*$`)

func isSafeSQLDynamicExpr(expr string, proofs jsFileProofs, provenVars map[string]int) bool {
	expr = stripOuterBalancedParens(strings.TrimSpace(expr))
	if expr == "" {
		return false
	}
	if val, ok := unquoteJSString(expr); ok && isSafeSQLLiteral(val) {
		return true
	}
	// Ternary expression: both branches must be safe
	if q := findTopLevelQuestionJS(expr); q >= 0 {
		rest := expr[q+1:]
		if colon := findTopLevelColonJS(rest); colon >= 0 {
			return isSafeSQLDynamicExpr(expr[:q+1][:0]+rest[:colon], proofs, provenVars) &&
				isSafeSQLDynamicExpr(rest[colon+1:], proofs, provenVars)
		}
		return false
	}
	// Call to proven returning validator helper
	if m := jsValidatorCallRe.FindStringSubmatch(expr); len(m) == 3 && proofs.returningValidators[m[1]] {
		return true
	}
	// Bare or dotted identifier proven in scope
	if jsIdentOrDottedRe.MatchString(expr) {
		if _, ok := provenVars[expr]; ok {
			return true
		}
	}
	return false
}

func findTopLevelQuestionJS(s string) int {
	paren, brace, bracket := 0, 0, 0
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if ch == '\'' || ch == '"' {
			end := skipJSString(s, i)
			if end <= i {
				return -1
			}
			i = end - 1
			continue
		}
		switch ch {
		case '(':
			paren++
		case ')':
			if paren > 0 {
				paren--
			}
		case '{':
			brace++
		case '}':
			if brace > 0 {
				brace--
			}
		case '[':
			bracket++
		case ']':
			if bracket > 0 {
				bracket--
			}
		case '?':
			if paren == 0 && brace == 0 && bracket == 0 {
				if i+1 < len(s) && (s[i+1] == '.' || s[i+1] == '?') {
					i++
					continue
				}
				return i
			}
		}
	}
	return -1
}

func findTopLevelColonJS(s string) int {
	paren, brace, bracket, nested := 0, 0, 0, 0
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if ch == '\'' || ch == '"' {
			end := skipJSString(s, i)
			if end <= i {
				return -1
			}
			i = end - 1
			continue
		}
		switch ch {
		case '(':
			paren++
		case ')':
			if paren > 0 {
				paren--
			}
		case '{':
			brace++
		case '}':
			if brace > 0 {
				brace--
			}
		case '[':
			bracket++
		case ']':
			if bracket > 0 {
				bracket--
			}
		case '?':
			if paren == 0 && brace == 0 && bracket == 0 {
				nested++
			}
		case ':':
			if paren == 0 && brace == 0 && bracket == 0 {
				if nested == 0 {
					return i
				}
				nested--
			}
		}
	}
	return -1
}
