package security

import (
	"regexp"
	"strings"
)

// isSafeJSTSSQLMatch reports whether every dynamic expression interpolated or
// concatenated into the JS/TS SQL query call starting at matchStart is
// provably constrained to safe SQL identifiers or static literals (via strict
// anchored regex validation, static literal allowlists/unions, local safe
// constants, closed-world file-private helper call sites, or proven file-local
// validator helpers). Fail-closed: any unparseable construct or unvalidated
// expression returns false.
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

	masked := maskJSNonCode(source)
	proofs := collectJSFileProofs(source, masked)
	scopes := enclosingJSScopes(source, masked, matchStart)

	activeVars := make(map[string]bool)
	for k := range proofs.safeConsts {
		activeVars[k] = true
	}

	for idx, sc := range scopes {
		// Inner function parameters shadow outer variables of the same name
		// unless the parameter itself is proven safe.
		if idx > 0 {
			for _, p := range sc.paramNames {
				delete(activeVars, p)
			}
		}
		for pName, pType := range sc.typedParams {
			if isSafeTypeAnnotation(pType, proofs.safeTypes) {
				activeVars[pName] = true
			}
		}
		if sc.name != "" {
			for pName := range provenPrivateHelperParams(source, masked, sc, proofs) {
				activeVars[pName] = true
			}
		}
		endOffset := matchStart
		if sc.bodyEnd < endOffset {
			endOffset = sc.bodyEnd
		}
		if sc.bodyStart >= 0 && sc.bodyStart <= endOffset {
			activeVars = collectBlockScopedProofs(source, masked, sc.bodyStart, endOffset, proofs, activeVars)
		}
	}

	for _, rawExpr := range dynExprs {
		if !isSafeSQLDynamicExpr(rawExpr, proofs, activeVars) {
			return false
		}
	}
	return true
}

// maskJSNonCode returns a byte-identical-length copy of src with comments,
// string literals, regex literals, and template literal static text blanked
// to spaces (preserving '\n' and all '${...}' interpolation code bytes).
func maskJSNonCode(src string) string {
	out := []byte(src)
	n := len(src)
	var tplBraceStack []int // >0 means we're inside a ${...} interpolation at that brace depth

	blank := func(from, to int) {
		for k := from; k < to && k < n; k++ {
			if out[k] != '\n' {
				out[k] = ' '
			}
		}
	}

	i := 0
	for i < n {
		ch := src[i]
		if ch == '/' && i+1 < n && src[i+1] == '/' {
			start := i
			for i < n && src[i] != '\n' {
				i++
			}
			blank(start, i)
			continue
		}
		if ch == '/' && i+1 < n && src[i+1] == '*' {
			start := i
			i += 2
			for i+1 < n && !(src[i] == '*' && src[i+1] == '/') {
				i++
			}
			if i+1 < n {
				i += 2
			} else {
				i = n
			}
			blank(start, i)
			continue
		}
		if ch == '\'' || ch == '"' {
			start := i
			i++
			for i < n {
				if src[i] == '\\' && i+1 < n {
					i += 2
					continue
				}
				if src[i] == ch {
					i++
					break
				}
				if src[i] == '\n' {
					break
				}
				i++
			}
			blank(start, i)
			continue
		}
		if ch == '`' {
			blank(i, i+1)
			i++
			i = maskTemplateBody(src, out, i, &tplBraceStack)
			continue
		}
		if ch == '/' && isRegexStartContext(src, i) {
			if end := skipJSRegex(src, i); end > i {
				blank(i, end)
				i = end
				continue
			}
		}
		if ch == '{' && len(tplBraceStack) > 0 {
			tplBraceStack[len(tplBraceStack)-1]++
		} else if ch == '}' && len(tplBraceStack) > 0 {
			tplBraceStack[len(tplBraceStack)-1]--
			if tplBraceStack[len(tplBraceStack)-1] == 0 {
				tplBraceStack = tplBraceStack[:len(tplBraceStack)-1]
				blank(i, i+1)
				i++
				i = maskTemplateBody(src, out, i, &tplBraceStack)
				continue
			}
		}
		i++
	}
	return string(out)
}

func maskTemplateBody(src string, out []byte, i int, tplBraceStack *[]int) int {
	n := len(src)
	for i < n {
		c := src[i]
		if c == '\\' && i+1 < n {
			if out[i] != '\n' {
				out[i] = ' '
			}
			if out[i+1] != '\n' {
				out[i+1] = ' '
			}
			i += 2
			continue
		}
		if c == '`' {
			out[i] = ' '
			return i + 1
		}
		if c == '$' && i+1 < n && src[i+1] == '{' {
			out[i] = ' '
			out[i+1] = ' '
			*tplBraceStack = append(*tplBraceStack, 1)
			return i + 2
		}
		if out[i] != '\n' {
			out[i] = ' '
		}
		i++
	}
	return n
}

func isRegexStartContext(src string, pos int) bool {
	j := pos - 1
	for j >= 0 && (src[j] == ' ' || src[j] == '\t' || src[j] == '\n' || src[j] == '\r') {
		j--
	}
	if j < 0 {
		return true
	}
	ch := src[j]
	switch ch {
	case '(', '[', '{', ',', ';', ':', '=', '!', '?', '&', '|', '~', '^', '+', '-', '*', '%', '<', '>':
		return true
	case ')', ']', '}':
		return false
	}
	// Check preceding keyword (return, throw, case, typeof, in, of, new, void, delete)
	end := j + 1
	for j >= 0 && isJSIdentChar(src[j]) {
		j--
	}
	word := src[j+1 : end]
	switch word {
	case "return", "throw", "case", "typeof", "in", "of", "new", "void", "delete", "yield", "await", "else", "do":
		return true
	}
	return false
}

func isJSIdentChar(ch byte) bool {
	return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
		(ch >= '0' && ch <= '9') || ch == '_' || ch == '$'
}

func skipJSRegex(s string, start int) int {
	if start >= len(s) || s[start] != '/' {
		return start
	}
	if start+1 < len(s) && (s[start+1] == '/' || s[start+1] == '*') {
		return start
	}
	inClass := false
	for i := start + 1; i < len(s); i++ {
		ch := s[i]
		if ch == '\n' {
			return start
		}
		if ch == '\\' {
			i++
			continue
		}
		if ch == '[' {
			inClass = true
			continue
		}
		if ch == ']' {
			inClass = false
			continue
		}
		if ch == '/' && !inClass {
			end := i + 1
			for end < len(s) && s[end] >= 'a' && s[end] <= 'z' {
				end++
			}
			return end
		}
	}
	return start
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

// findMatchingDelimiterJS finds the matching closing delimiter using the
// code-masked string (so comments, strings, templates, and regexes never interfere).
func findMatchingDelimiterJS(masked string, openIdx int, openCh, closeCh byte) int {
	if openIdx < 0 || openIdx >= len(masked) || masked[openIdx] != openCh {
		return -1
	}
	depth := 1
	for i := openIdx + 1; i < len(masked); i++ {
		c := masked[i]
		if c == openCh {
			depth++
		} else if c == closeCh {
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

func findMatchingBraceJS(masked string, openIdx int) int {
	return findMatchingDelimiterJS(masked, openIdx, '{', '}')
}

func findMatchingParenJS(masked string, openIdx int) int {
	return findMatchingDelimiterJS(masked, openIdx, '(', ')')
}

func findMatchingAngleJS(masked string, openIdx int) int {
	if openIdx < 0 || openIdx >= len(masked) || masked[openIdx] != '<' {
		return -1
	}
	depth := 1
	for i := openIdx + 1; i < len(masked); i++ {
		c := masked[i]
		if c == '<' {
			depth++
		} else if c == '>' {
			// Skip arrow '=>'
			if i > 0 && masked[i-1] == '=' {
				continue
			}
			depth--
			if depth == 0 {
				return i
			}
		} else if c == ';' || c == '{' {
			return -1
		}
	}
	return -1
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

func splitTopLevelComma(s string) []string {
	var parts []string
	paren, brace, bracket, angle := 0, 0, 0, 0
	last := 0
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if ch == '\'' || ch == '"' {
			end := skipJSString(s, i)
			if end > i {
				i = end - 1
				continue
			}
		}
		if ch == '`' {
			end := skipJSTemplate(s, i)
			if end > i {
				i = end - 1
				continue
			}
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
		case '<':
			angle++
		case '>':
			if angle > 0 && (i == 0 || s[i-1] != '=') {
				angle--
			}
		case ',':
			if paren == 0 && brace == 0 && bracket == 0 && angle == 0 {
				parts = append(parts, s[last:i])
				last = i + 1
			}
		}
	}
	if last <= len(s) {
		parts = append(parts, s[last:])
	}
	return parts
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

func stripJSCommentsOnly(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if ch == '\'' || ch == '"' {
			end := skipJSString(s, i)
			if end > i {
				b.WriteString(s[i:end])
				i = end - 1
				continue
			}
		}
		if ch == '/' && i+1 < len(s) && s[i+1] == '/' {
			for i < len(s) && s[i] != '\n' {
				i++
			}
			if i < len(s) {
				b.WriteByte('\n')
			}
			continue
		}
		if ch == '/' && i+1 < len(s) && s[i+1] == '*' {
			if end := strings.Index(s[i+2:], "*/"); end >= 0 {
				i = i + 2 + end + 1
				b.WriteByte(' ')
				continue
			}
			break
		}
		b.WriteByte(ch)
	}
	return b.String()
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
	safeMaps            map[string]bool
	safeConsts          map[string]bool
	safeNumConsts       map[string]bool
	assertValidators    map[string]int // fn name -> validated param index
	returningValidators map[string]bool
	safeBuilders        map[string]int // fn name -> arity (safe iff all args are safe)
}

var (
	tsTypeDeclStartRe  = regexp.MustCompile(`\btype\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=`)
	tsEnumDeclStartRe  = regexp.MustCompile(`\benum\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\{`)
	tsConstRegexLitRe  = regexp.MustCompile(`\bconst\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*(?::\s*RegExp\s*)?=\s*/((?:\\.|[^/\\\n])+)/([a-z]*)(?:[^A-Za-z0-9_$]|$)`)
	tsConstNewRegExpRe = regexp.MustCompile(`\bconst\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*(?::\s*RegExp\s*)?=\s*new\s+RegExp\s*\(\s*("(?:\\.|[^"\\])+"|'(?:\\.|[^'\\])+')\s*(?:,\s*("[a-z]*"|'[a-z]*'))?\s*\)`)
	tsConstSetRe       = regexp.MustCompile(`\bconst\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*(?::[^=\n]+)?=\s*new\s+Set(?:\s*<[^>]+>)?\s*\(\s*(\[[\s\S]*?\]|[A-Za-z_$][A-Za-z0-9_$]*)\s*\)`)
	tsConstMapRe       = regexp.MustCompile(`\bconst\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*(?::[^=\n]+)?=\s*new\s+Map(?:\s*<[^>]+>)?\s*\(\s*(\[[\s\S]*?\])\s*\)`)
	tsConstArrayRe     = regexp.MustCompile(`\bconst\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*(?::[^=\n]+)?=\s*(?:Object\.freeze\s*\(\s*)?(\[[\s\S]*?\])(?:\s*\))?(?:\s+as\s+const)?`)
	tsConstStringRe    = regexp.MustCompile(`\bconst\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*(?::\s*string\s*)?=\s*("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')`)
	tsConstNumRe       = regexp.MustCompile(`\bconst\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*(?::\s*(?:number|bigint)\s*)?=\s*([^;\n]+)`)
	tsNumericLitRe     = regexp.MustCompile(`^[+-]?(?:[0-9][0-9_]*(?:\.[0-9][0-9_]*)?|\.[0-9][0-9_]*)n?$`)
	tsTypeOfArrRe      = regexp.MustCompile(`^\(?\s*typeof\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\)?\s*\[\s*number\s*\]$`)
	tsEnumMemberRe     = regexp.MustCompile(`^\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')\s*$`)
)

func collectJSFileProofs(source, masked string) jsFileProofs {
	p := jsFileProofs{
		safeTypes:           make(map[string]bool),
		safeRegexes:         make(map[string]bool),
		safeArrays:          make(map[string]bool),
		safeSets:            make(map[string]bool),
		safeMaps:            make(map[string]bool),
		safeConsts:          make(map[string]bool),
		safeNumConsts:       make(map[string]bool),
		assertValidators:    make(map[string]int),
		returningValidators: make(map[string]bool),
		safeBuilders:        make(map[string]int),
	}

	// Regex literal & new RegExp constants (run on raw source but verify offset is in code)
	for _, loc := range tsConstRegexLitRe.FindAllStringSubmatchIndex(source, -1) {
		if loc[0] >= len(masked) || masked[loc[0]] == ' ' {
			continue
		}
		name := source[loc[2]:loc[3]]
		pat := source[loc[4]:loc[5]]
		flags := source[loc[6]:loc[7]]
		if isStrictSafeSQLRegex(pat, flags) {
			p.safeRegexes[name] = true
		}
	}
	for _, loc := range tsConstNewRegExpRe.FindAllStringSubmatchIndex(source, -1) {
		if loc[0] >= len(masked) || masked[loc[0]] == ' ' {
			continue
		}
		name := source[loc[2]:loc[3]]
		pat, ok := unquoteJSString(source[loc[4]:loc[5]])
		if !ok {
			continue
		}
		flags := ""
		if loc[6] >= 0 && loc[7] > loc[6] {
			flags, _ = unquoteJSString(source[loc[6]:loc[7]])
		}
		if isStrictSafeSQLRegex(pat, flags) {
			p.safeRegexes[name] = true
		}
	}

	// Arrays, Sets, Maps (comments stripped inside brackets)
	for _, loc := range tsConstArrayRe.FindAllStringSubmatchIndex(source, -1) {
		if loc[0] >= len(masked) || masked[loc[0]] == ' ' {
			continue
		}
		name := source[loc[2]:loc[3]]
		arr := stripJSCommentsOnly(source[loc[4]:loc[5]])
		if isSafeLiteralArray(arr) {
			p.safeArrays[name] = true
		}
	}
	for _, loc := range tsConstSetRe.FindAllStringSubmatchIndex(source, -1) {
		if loc[0] >= len(masked) || masked[loc[0]] == ' ' {
			continue
		}
		name := source[loc[2]:loc[3]]
		arg := strings.TrimSpace(stripJSCommentsOnly(source[loc[4]:loc[5]]))
		if strings.HasPrefix(arg, "[") {
			if isSafeLiteralArray(arg) {
				p.safeSets[name] = true
			}
		} else if p.safeArrays[arg] {
			p.safeSets[name] = true
		}
	}
	for _, loc := range tsConstMapRe.FindAllStringSubmatchIndex(source, -1) {
		if loc[0] >= len(masked) || masked[loc[0]] == ' ' {
			continue
		}
		name := source[loc[2]:loc[3]]
		entries := stripJSCommentsOnly(source[loc[4]:loc[5]])
		if isSafeLiteralMapEntries(entries) {
			p.safeMaps[name] = true
		}
	}

	// Static string constants
	for _, loc := range tsConstStringRe.FindAllStringSubmatchIndex(source, -1) {
		if loc[0] >= len(masked) || masked[loc[0]] == ' ' {
			continue
		}
		name := source[loc[2]:loc[3]]
		if val, ok := unquoteJSString(source[loc[4]:loc[5]]); ok && isSafeSQLLiteral(val) {
			p.safeConsts[name] = true
		}
	}

	// Compile-time numeric constants and arithmetic expressions (e.g. const QUOTA_5G = 5368709120;)
	for pass := 0; pass < 3; pass++ {
		added := false
		for _, loc := range tsConstNumRe.FindAllStringSubmatchIndex(source, -1) {
			if loc[0] >= len(masked) || masked[loc[0]] == ' ' {
				continue
			}
			name := source[loc[2]:loc[3]]
			if p.safeNumConsts[name] {
				continue
			}
			rhs := strings.TrimSpace(stripJSCommentsOnly(source[loc[4]:loc[5]]))
			if isSafeNumericConstExpr(rhs, p.safeNumConsts) {
				p.safeNumConsts[name] = true
				p.safeConsts[name] = true
				added = true
			}
		}
		if !added {
			break
		}
	}

	// Multi-line type aliases (`type PgRole =\n  | "anon"\n  | "authenticated";`)
	for _, loc := range tsTypeDeclStartRe.FindAllStringSubmatchIndex(masked, -1) {
		name := source[loc[2]:loc[3]]
		rhs := extractTypeAliasRHS(source, loc[1])
		rhs = strings.TrimSpace(stripJSCommentsOnly(rhs))
		if rhs == "" {
			continue
		}
		if isSafeTypeAnnotation(rhs, p.safeTypes) {
			p.safeTypes[name] = true
			continue
		}
		if tm := tsTypeOfArrRe.FindStringSubmatch(rhs); len(tm) > 1 && p.safeArrays[tm[1]] {
			p.safeTypes[name] = true
		}
	}

	// Safe string enums
	for _, loc := range tsEnumDeclStartRe.FindAllStringSubmatchIndex(masked, -1) {
		name := source[loc[2]:loc[3]]
		openBrace := loc[1] - 1
		closeBrace := findMatchingBraceJS(masked, openBrace)
		if closeBrace <= openBrace {
			continue
		}
		body := stripJSCommentsOnly(source[openBrace+1 : closeBrace])
		members := collectSafeEnumMembers(body)
		if len(members) > 0 {
			p.safeTypes[name] = true
			for _, m := range members {
				p.safeConsts[name+"."+m] = true
			}
		}
	}

	// File-local helper validators (assertion helpers + safe-returning helpers + pure safe-token builders)
	decls := collectJSFunctionDecls(source, masked)
	for _, fn := range decls {
		if fn.name == "" || fn.bodyStart < 0 || fn.bodyEnd <= fn.bodyStart {
			continue
		}
		body := source[fn.bodyStart:fn.bodyEnd]
		bodyMasked := masked[fn.bodyStart:fn.bodyEnd]
		if paramIdx, ok := findValidatedParamIndex(body, bodyMasked, fn.paramNames, p); ok {
			p.assertValidators[fn.name] = paramIdx
		}
		if allReturnsProvenSafe(source, masked, fn, p) {
			p.returningValidators[fn.name] = true
		}
	}
	for _, fn := range decls {
		if fn.name == "" || len(fn.paramNames) == 0 || p.returningValidators[fn.name] {
			continue
		}
		if allReturnsSafeBuilder(source, masked, fn, p) {
			p.safeBuilders[fn.name] = len(fn.paramNames)
		}
	}
	collectSingleExprArrowBuilders(source, masked, &p)
	collectTopLevelSafeConsts(source, masked, &p)

	return p
}

func extractTypeAliasRHS(source string, start int) string {
	end := start
	for end < len(source) {
		ch := source[end]
		if ch == ';' {
			break
		}
		if ch == '\n' {
			// Check if next non-blank/comment line continues the union with '|'
			next := end + 1
			for next < len(source) && (source[next] == ' ' || source[next] == '\t' || source[next] == '\r' || source[next] == '\n') {
				next++
			}
			prevTrim := strings.TrimSpace(source[start:end])
			if strings.HasSuffix(prevTrim, "|") || prevTrim == "" || (next < len(source) && source[next] == '|') {
				end++
				continue
			}
			break
		}
		end++
	}
	return source[start:end]
}

func collectSafeEnumMembers(body string) []string {
	var members []string
	for _, raw := range strings.Split(body, ",") {
		item := strings.TrimSpace(raw)
		if item == "" {
			continue
		}
		m := tsEnumMemberRe.FindStringSubmatch(item)
		if len(m) != 3 {
			return nil
		}
		val, ok := unquoteJSString(m[2])
		if !ok || !isSafeSQLLiteral(val) {
			return nil
		}
		members = append(members, m[1])
	}
	return members
}

func isSafeLiteralMapEntries(entries string) bool {
	entries = strings.TrimSpace(entries)
	if !strings.HasPrefix(entries, "[") || !strings.HasSuffix(entries, "]") {
		return false
	}
	inner := strings.TrimSpace(entries[1 : len(entries)-1])
	if inner == "" {
		return false
	}
	count := 0
	i := 0
	for i < len(inner) {
		for i < len(inner) && (inner[i] == ' ' || inner[i] == '\t' || inner[i] == '\n' || inner[i] == '\r' || inner[i] == ',') {
			i++
		}
		if i >= len(inner) {
			break
		}
		if inner[i] != '[' {
			return false
		}
		end := strings.IndexByte(inner[i:], ']')
		if end < 0 {
			return false
		}
		pair := splitTopLevelComma(inner[i+1 : i+end])
		if len(pair) < 2 {
			return false
		}
		val, ok := unquoteJSString(pair[1])
		if !ok || !isSafeSQLLiteral(val) {
			return false
		}
		count++
		i += end + 1
	}
	return count > 0
}

func findValidatedParamIndex(body, bodyMasked string, paramNames []string, proofs jsFileProofs) (int, bool) {
	if len(paramNames) == 0 {
		return -1, false
	}
	// Collect top-level early-exit guard conditions inside the validator body
	proven := make(map[string]bool)
	lines := strings.Split(body, "\n")
	maskedLines := strings.Split(bodyMasked, "\n")
	offset := 0
	depth := 0
	for i := 0; i < len(lines); i++ {
		if depth == 0 {
			if cond, _, isExit := parseEarlyExitIfAt(body, bodyMasked, offset); isExit {
				for k := range provenVarsFromNegativeGuard(cond, proofs) {
					proven[k] = true
				}
			}
		}
		ml := maskedLines[i]
		for j := 0; j < len(ml); j++ {
			if ml[j] == '{' {
				depth++
			} else if ml[j] == '}' && depth > 0 {
				depth--
			}
		}
		offset += len(lines[i]) + 1
	}
	for idx, p := range paramNames {
		if proven[p] {
			return idx, true
		}
	}
	return -1, false
}

// allReturnsProvenSafe checks whether fn has at least one `return <expr>`
// statement and every return path returns a value provably SQL-safe inside fn.
func allReturnsProvenSafe(source, masked string, fn jsFuncDecl, proofs jsFileProofs) bool {
	if fn.bodyStart < 0 || fn.bodyEnd <= fn.bodyStart {
		return false
	}
	retRe := regexp.MustCompile(`\breturn\b`)
	matches := retRe.FindAllStringIndex(masked[fn.bodyStart:fn.bodyEnd], -1)
	if len(matches) == 0 {
		return false
	}
	baseVars := make(map[string]bool)
	for k := range proofs.safeConsts {
		baseVars[k] = true
	}
	for pName, pType := range fn.typedParams {
		if isSafeTypeAnnotation(pType, proofs.safeTypes) {
			baseVars[pName] = true
		}
	}
	for _, m := range matches {
		retStart := fn.bodyStart + m[1]
		// Skip whitespace
		for retStart < fn.bodyEnd && (source[retStart] == ' ' || source[retStart] == '\t' || source[retStart] == '\r') {
			retStart++
		}
		// Bare `return;` or `return\n` disqualifies
		if retStart >= fn.bodyEnd || source[retStart] == ';' || source[retStart] == '\n' || source[retStart] == '}' {
			return false
		}
		exprEnd := retStart
		paren, brace, bracket := 0, 0, 0
		for exprEnd < fn.bodyEnd {
			ch := masked[exprEnd]
			if ch == '(' {
				paren++
			} else if ch == ')' && paren > 0 {
				paren--
			} else if ch == '{' {
				brace++
			} else if ch == '}' {
				if brace == 0 {
					break
				}
				brace--
			} else if ch == '[' {
				bracket++
			} else if ch == ']' && bracket > 0 {
				bracket--
			} else if (ch == ';' || ch == '\n') && paren == 0 && brace == 0 && bracket == 0 {
				break
			}
			exprEnd++
		}
		retExpr := strings.TrimSpace(source[retStart:exprEnd])
		if retExpr == "" {
			return false
		}
		varsAtRet := collectBlockScopedProofs(source, masked, fn.bodyStart, fn.bodyStart+m[0], proofs, copyBoolMap(baseVars))
		if !isSafeSQLReturnExpr(retExpr, proofs, varsAtRet) {
			return false
		}
	}
	return true
}

// allReturnsSafeBuilder checks whether fn is a pure token builder whose output
// is provably SQL-safe whenever every parameter argument passed by a caller is
// itself provably SQL-safe.
func allReturnsSafeBuilder(source, masked string, fn jsFuncDecl, proofs jsFileProofs) bool {
	if fn.name == "" || len(fn.paramNames) == 0 || proofs.returningValidators[fn.name] {
		return false
	}
	if fn.bodyStart < 0 || fn.bodyEnd <= fn.bodyStart {
		return false
	}
	retRe := regexp.MustCompile(`\breturn\b`)
	matches := retRe.FindAllStringIndex(masked[fn.bodyStart:fn.bodyEnd], -1)
	if len(matches) == 0 {
		return false
	}
	assumedVars := make(map[string]bool, len(proofs.safeConsts)+len(fn.paramNames))
	for k := range proofs.safeConsts {
		assumedVars[k] = true
	}
	for _, pName := range fn.paramNames {
		if pName != "" {
			assumedVars[pName] = true
		}
	}
	for _, m := range matches {
		retStart := fn.bodyStart + m[1]
		for retStart < fn.bodyEnd && (source[retStart] == ' ' || source[retStart] == '\t' || source[retStart] == '\r') {
			retStart++
		}
		// Bare `return;` or `return\n` disqualifies
		if retStart >= fn.bodyEnd || source[retStart] == ';' || source[retStart] == '\n' || source[retStart] == '}' {
			return false
		}
		exprEnd := retStart
		paren, brace, bracket := 0, 0, 0
		for exprEnd < fn.bodyEnd {
			ch := masked[exprEnd]
			if ch == '(' {
				paren++
			} else if ch == ')' && paren > 0 {
				paren--
			} else if ch == '{' {
				brace++
			} else if ch == '}' {
				if brace == 0 {
					break
				}
				brace--
			} else if ch == '[' {
				bracket++
			} else if ch == ']' && bracket > 0 {
				bracket--
			} else if (ch == ';' || ch == '\n') && paren == 0 && brace == 0 && bracket == 0 {
				break
			}
			exprEnd++
		}
		retExpr := strings.TrimSpace(source[retStart:exprEnd])
		if retExpr == "" {
			return false
		}
		varsAtRet := collectBlockScopedProofs(source, masked, fn.bodyStart, fn.bodyStart+m[0], proofs, copyBoolMap(assumedVars))
		if !isSafeTokenBuilderExpr(retExpr, proofs, varsAtRet, 0) {
			return false
		}
	}
	return true
}

func collectSingleExprArrowBuilders(source, masked string, p *jsFileProofs) {
	for _, loc := range tsArrowAssignRe.FindAllStringSubmatchIndex(masked, -1) {
		name := source[loc[4]:loc[5]]
		if p.returningValidators[name] {
			continue
		}
		if _, exists := p.safeBuilders[name]; exists {
			continue
		}
		pos := loc[1]
		if pos < len(masked) && masked[pos] == '<' {
			end := findMatchingAngleJS(masked, pos)
			if end < 0 {
				continue
			}
			pos = skipWS(masked, end+1)
		}
		if pos >= len(masked) || masked[pos] != '(' {
			continue
		}
		parenEnd := findMatchingParenJS(masked, pos)
		if parenEnd < 0 {
			continue
		}
		arrowIdx := findArrowToken(masked, parenEnd+1)
		if arrowIdx < 0 {
			continue
		}
		bodyStart := skipWS(source, arrowIdx+2)
		if bodyStart >= len(source) || source[bodyStart] == '{' {
			continue
		}
		bodyEnd := scanJSExprEnd(source, bodyStart)
		expr := strings.TrimSpace(stripJSCommentsOnly(source[bodyStart:bodyEnd]))
		if expr == "" {
			continue
		}
		pNames, _ := parseTSParamList(source[pos+1 : parenEnd])
		if len(pNames) == 0 {
			continue
		}
		assumedVars := make(map[string]bool, len(p.safeConsts)+len(pNames))
		for k := range p.safeConsts {
			assumedVars[k] = true
		}
		for _, pName := range pNames {
			if pName != "" {
				assumedVars[pName] = true
			}
		}
		if isSafeTokenBuilderExpr(expr, *p, assumedVars, 0) {
			p.safeBuilders[name] = len(pNames)
		}
	}
}

func findArrowToken(masked string, from int) int {
	paren, brace, bracket, angle := 0, 0, 0, 0
	for i := from; i < len(masked); i++ {
		c := masked[i]
		if c == '=' && i+1 < len(masked) && masked[i+1] == '>' && paren == 0 && bracket == 0 && angle == 0 && brace == 0 {
			return i
		}
		switch c {
		case '(':
			paren++
		case ')':
			if paren > 0 {
				paren--
			}
		case '[':
			bracket++
		case ']':
			if bracket > 0 {
				bracket--
			}
		case '<':
			angle++
		case '>':
			if angle > 0 && (i == 0 || masked[i-1] != '=') {
				angle--
			}
		case '{':
			brace++
		case '}':
			if brace > 0 {
				brace--
			}
		case ';':
			if paren == 0 && bracket == 0 && angle == 0 && brace == 0 {
				return -1
			}
		}
	}
	return -1
}

func scanJSExprEnd(source string, start int) int {
	paren, brace, bracket := 0, 0, 0
	for i := start; i < len(source); i++ {
		ch := source[i]
		if ch == '\'' || ch == '"' {
			end := skipJSString(source, i)
			if end <= i {
				return i
			}
			i = end - 1
			continue
		}
		if ch == '`' {
			end := skipJSTemplate(source, i)
			if end <= i {
				return i
			}
			i = end - 1
			continue
		}
		if ch == '/' && i+1 < len(source) && source[i+1] == '/' {
			if paren == 0 && brace == 0 && bracket == 0 {
				return i
			}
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
		case ';', '\n':
			if paren == 0 && brace == 0 && bracket == 0 {
				return i
			}
		}
	}
	return len(source)
}

var tsTopLevelConstAssignRe = regexp.MustCompile(`\bconst\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*(?::[^=\n]+)?=`)

// collectTopLevelSafeConsts records module-level const declarations initialized
// via a proven returning validator or safe-token builder with safe arguments
// (handles forward references / function hoisting).
func collectTopLevelSafeConsts(source, masked string, p *jsFileProofs) {
	if len(p.safeBuilders) == 0 && len(p.returningValidators) == 0 {
		return
	}
	depth := 0
	lineStart := 0
	for i := 0; i <= len(masked); i++ {
		if i < len(masked) && masked[i] != '\n' {
			continue
		}
		if depth == 0 {
			line := masked[lineStart:i]
			if loc := tsTopLevelConstAssignRe.FindStringSubmatchIndex(line); len(loc) == 4 {
				name := source[lineStart+loc[2] : lineStart+loc[3]]
				if !p.safeConsts[name] {
					rhsStart := lineStart + loc[1]
					// Skip '==' / '=>'
					if rhsStart < len(masked) && (masked[rhsStart] == '=' || masked[rhsStart] == '>') {
						rhsStart = -1
					}
					if rhsStart >= 0 {
						rhsEnd := scanJSExprEnd(source, rhsStart)
						rhs := strings.TrimSpace(stripJSCommentsOnly(source[rhsStart:rhsEnd]))
						if rhs != "" && isSafeSQLDynamicExprDepth(rhs, *p, p.safeConsts, 0) {
							p.safeConsts[name] = true
						}
					}
				}
			}
		}
		for j := lineStart; j < i; j++ {
			switch masked[j] {
			case '{':
				depth++
			case '}':
				if depth > 0 {
					depth--
				}
			}
		}
		lineStart = i + 1
	}
}

func isSafeSQLReturnExpr(expr string, proofs jsFileProofs, provenVars map[string]bool) bool {
	if isSafeSQLDynamicExpr(expr, proofs, provenVars) {
		return true
	}
	// Allow returning a double-quoted validated identifier: `"${ident}"` or '"' + ident + '"'
	dyn, ok := extractDynamicSQLExprs(expr)
	if !ok || len(dyn) == 0 {
		return false
	}
	for _, d := range dyn {
		if !isSafeSQLDynamicExpr(d, proofs, provenVars) {
			return false
		}
	}
	return true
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

type jsFuncDecl struct {
	name        string
	declStart   int
	bodyStart   int
	bodyEnd     int
	paramNames  []string
	typedParams map[string]string
	exported    bool
}

var (
	tsNamedFnStartRe = regexp.MustCompile(`\b(?:(export)\s+(?:default\s+)?)?(?:async\s+)?function\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*`)
	tsArrowAssignRe  = regexp.MustCompile(`\b(?:(export)\s+)?const\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*(?::[^=]+)?=\s*(?:async\s+)?`)
	tsAnonFnOrArrow  = regexp.MustCompile(`(?:async\s+)?(?:function\s*)?\(`)
)

func collectJSFunctionDecls(source, masked string) []jsFuncDecl {
	var decls []jsFuncDecl
	seenBodies := make(map[int]bool)

	addDecl := func(d jsFuncDecl) {
		if d.bodyStart < 0 || d.bodyEnd <= d.bodyStart || seenBodies[d.bodyStart] {
			return
		}
		seenBodies[d.bodyStart] = true
		decls = append(decls, d)
	}

	// 1. Named function declarations (handles generics <T>, multi-line params, complex return types)
	for _, loc := range tsNamedFnStartRe.FindAllStringSubmatchIndex(masked, -1) {
		exported := loc[2] >= 0
		name := source[loc[4]:loc[5]]
		pos := loc[1]
		if pos < len(masked) && masked[pos] == '<' {
			end := findMatchingAngleJS(masked, pos)
			if end < 0 {
				continue
			}
			pos = skipWS(masked, end+1)
		}
		if pos >= len(masked) || masked[pos] != '(' {
			continue
		}
		parenEnd := findMatchingParenJS(masked, pos)
		if parenEnd < 0 {
			continue
		}
		openBrace := findFuncBodyBrace(masked, parenEnd+1)
		if openBrace < 0 {
			continue
		}
		closeBrace := findMatchingBraceJS(masked, openBrace)
		if closeBrace < 0 {
			continue
		}
		pNames, pTypes := parseTSParamList(source[pos+1 : parenEnd])
		addDecl(jsFuncDecl{
			name:        name,
			declStart:   loc[0],
			bodyStart:   openBrace + 1,
			bodyEnd:     closeBrace,
			paramNames:  pNames,
			typedParams: pTypes,
			exported:    exported,
		})
	}

	// 2. const fn = (...) => { ... }
	for _, loc := range tsArrowAssignRe.FindAllStringSubmatchIndex(masked, -1) {
		exported := loc[2] >= 0
		name := source[loc[4]:loc[5]]
		pos := loc[1]
		if pos < len(masked) && masked[pos] == '<' {
			end := findMatchingAngleJS(masked, pos)
			if end < 0 {
				continue
			}
			pos = skipWS(masked, end+1)
		}
		if pos >= len(masked) || masked[pos] != '(' {
			continue
		}
		parenEnd := findMatchingParenJS(masked, pos)
		if parenEnd < 0 {
			continue
		}
		openBrace := findArrowBodyBrace(masked, parenEnd+1)
		if openBrace < 0 {
			continue
		}
		closeBrace := findMatchingBraceJS(masked, openBrace)
		if closeBrace < 0 {
			continue
		}
		pNames, pTypes := parseTSParamList(source[pos+1 : parenEnd])
		addDecl(jsFuncDecl{
			name:        name,
			declStart:   loc[0],
			bodyStart:   openBrace + 1,
			bodyEnd:     closeBrace,
			paramNames:  pNames,
			typedParams: pTypes,
			exported:    exported,
		})
	}

	// 3. Anonymous callbacks / arrow functions (`async (c) => { ... }`, `function (c) { ... }`)
	for _, loc := range tsAnonFnOrArrow.FindAllStringIndex(masked, -1) {
		parenStart := loc[1] - 1
		parenEnd := findMatchingParenJS(masked, parenStart)
		if parenEnd < 0 {
			continue
		}
		openBrace := findArrowBodyBrace(masked, parenEnd+1)
		if openBrace < 0 {
			// Check anonymous `function(...) {`
			if strings.Contains(masked[loc[0]:parenStart], "function") {
				openBrace = findFuncBodyBrace(masked, parenEnd+1)
			}
		}
		if openBrace < 0 {
			continue
		}
		closeBrace := findMatchingBraceJS(masked, openBrace)
		if closeBrace < 0 {
			continue
		}
		pNames, pTypes := parseTSParamList(source[parenStart+1 : parenEnd])
		addDecl(jsFuncDecl{
			name:        "",
			declStart:   loc[0],
			bodyStart:   openBrace + 1,
			bodyEnd:     closeBrace,
			paramNames:  pNames,
			typedParams: pTypes,
		})
	}

	return decls
}

func skipWS(s string, pos int) int {
	for pos < len(s) && (s[pos] == ' ' || s[pos] == '\t' || s[pos] == '\n' || s[pos] == '\r') {
		pos++
	}
	return pos
}

func findFuncBodyBrace(masked string, from int) int {
	paren, brace, bracket, angle := 0, 0, 0, 0
	for i := from; i < len(masked); i++ {
		c := masked[i]
		switch c {
		case '(':
			paren++
		case ')':
			if paren > 0 {
				paren--
			}
		case '[':
			bracket++
		case ']':
			if bracket > 0 {
				bracket--
			}
		case '<':
			angle++
		case '>':
			if angle > 0 && (i == 0 || masked[i-1] != '=') {
				angle--
			}
		case '{':
			if paren == 0 && bracket == 0 && angle == 0 && brace == 0 {
				return i
			}
			brace++
		case '}':
			if brace > 0 {
				brace--
			}
		case ';':
			if paren == 0 && bracket == 0 && angle == 0 && brace == 0 {
				return -1
			}
		}
	}
	return -1
}

func findArrowBodyBrace(masked string, from int) int {
	paren, brace, bracket, angle := 0, 0, 0, 0
	for i := from; i < len(masked); i++ {
		c := masked[i]
		if c == '=' && i+1 < len(masked) && masked[i+1] == '>' && paren == 0 && bracket == 0 && angle == 0 && brace == 0 {
			after := skipWS(masked, i+2)
			if after < len(masked) && masked[after] == '{' {
				return after
			}
			return -1
		}
		switch c {
		case '(':
			paren++
		case ')':
			if paren > 0 {
				paren--
			}
		case '[':
			bracket++
		case ']':
			if bracket > 0 {
				bracket--
			}
		case '<':
			angle++
		case '>':
			if angle > 0 && (i == 0 || masked[i-1] != '=') {
				angle--
			}
		case '{':
			brace++
		case '}':
			if brace > 0 {
				brace--
			}
		case ';':
			if paren == 0 && bracket == 0 && angle == 0 && brace == 0 {
				return -1
			}
		}
	}
	return -1
}

func parseTSParamList(paramStr string) (names []string, typed map[string]string) {
	typed = make(map[string]string)
	for _, raw := range splitTopLevelComma(paramStr) {
		p := strings.TrimSpace(raw)
		if p == "" {
			continue
		}
		// Destructured object parameter: `{ role, client }: { role: PgRole; client: Client }`
		if strings.HasPrefix(p, "{") {
			closeIdx := strings.IndexByte(p, '}')
			if closeIdx > 0 {
				innerFields := p[1:closeIdx]
				for _, f := range strings.Split(innerFields, ",") {
					fname := strings.TrimSpace(f)
					if eq := strings.IndexByte(fname, '='); eq >= 0 {
						fname = strings.TrimSpace(fname[:eq])
					}
					if col := strings.IndexByte(fname, ':'); col >= 0 {
						fname = strings.TrimSpace(fname[col+1:])
					}
					if fname != "" {
						names = append(names, fname)
					}
				}
				rest := strings.TrimSpace(p[closeIdx+1:])
				if strings.HasPrefix(rest, ":") {
					objType := strings.TrimSpace(rest[1:])
					for k, v := range parseInlineObjectTypeFields(objType) {
						typed[k] = v
					}
				}
			}
			continue
		}
		// Strip default value at top level (`= ...`)
		eqIdx := findTopLevelAssign(p)
		if eqIdx >= 0 {
			p = strings.TrimSpace(p[:eqIdx])
		}
		// Normal param: `name?: Type`
		colIdx := findTopLevelColonInParam(p)
		if colIdx >= 0 {
			name := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(p[:colIdx]), "?"))
			ptype := strings.TrimSpace(p[colIdx+1:])
			if name != "" {
				names = append(names, name)
				typed[name] = ptype
				if strings.HasPrefix(ptype, "{") {
					for k, v := range parseInlineObjectTypeFields(ptype) {
						typed[name+"."+k] = v
					}
				}
			}
		} else {
			name := strings.TrimSpace(strings.TrimSuffix(p, "?"))
			if name != "" {
				names = append(names, name)
			}
		}
	}
	return names, typed
}

func findTopLevelAssign(s string) int {
	paren, brace, bracket, angle := 0, 0, 0, 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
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
		case '<':
			angle++
		case '>':
			if angle > 0 && (i == 0 || s[i-1] != '=') {
				angle--
			}
		case '=':
			if paren == 0 && brace == 0 && bracket == 0 && angle == 0 {
				if i+1 < len(s) && (s[i+1] == '>' || s[i+1] == '=') {
					i++
					continue
				}
				return i
			}
		}
	}
	return -1
}

func findTopLevelColonInParam(s string) int {
	paren, brace, bracket, angle := 0, 0, 0, 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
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
		case '<':
			angle++
		case '>':
			if angle > 0 && (i == 0 || s[i-1] != '=') {
				angle--
			}
		case ':':
			if paren == 0 && brace == 0 && bracket == 0 && angle == 0 {
				return i
			}
		}
	}
	return -1
}

func parseInlineObjectTypeFields(objType string) map[string]string {
	out := make(map[string]string)
	objType = strings.TrimSpace(objType)
	if !strings.HasPrefix(objType, "{") || !strings.HasSuffix(objType, "}") {
		return out
	}
	inner := objType[1 : len(objType)-1]
	for _, field := range strings.FieldsFunc(inner, func(r rune) bool { return r == ';' || r == '\n' }) {
		f := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(field), ","))
		if col := strings.IndexByte(f, ':'); col > 0 {
			k := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(f[:col]), "?"))
			v := strings.TrimSpace(f[col+1:])
			if k != "" && v != "" {
				out[k] = v
			}
		}
	}
	return out
}

func enclosingJSScopes(source, masked string, matchStart int) []jsFuncDecl {
	var chain []jsFuncDecl
	// Always start with module top-level scope
	chain = append(chain, jsFuncDecl{
		name:      "",
		bodyStart: 0,
		bodyEnd:   len(source),
	})
	var enclosing []jsFuncDecl
	for _, d := range collectJSFunctionDecls(source, masked) {
		if d.bodyStart <= matchStart && matchStart <= d.bodyEnd {
			enclosing = append(enclosing, d)
		}
	}
	// Sort outermost to innermost (descending body size)
	for i := 0; i < len(enclosing); i++ {
		for j := i + 1; j < len(enclosing); j++ {
			lenI := enclosing[i].bodyEnd - enclosing[i].bodyStart
			lenJ := enclosing[j].bodyEnd - enclosing[j].bodyStart
			if lenJ > lenI {
				enclosing[i], enclosing[j] = enclosing[j], enclosing[i]
			}
		}
	}
	return append(chain, enclosing...)
}

// provenPrivateHelperParams performs closed-world proof for a strictly
// file-private helper function: if it is never exported or escaped as a value,
// has >= 1 direct call site, and every call site passes a safe SQL literal (or
// file-level safe constant / safe ternary) at parameter index idx, that param
// is proven safe inside fn.
func provenPrivateHelperParams(source, masked string, fn jsFuncDecl, proofs jsFileProofs) map[string]bool {
	if fn.name == "" || fn.exported || len(fn.paramNames) == 0 {
		return nil
	}
	// Check for export { fn } / module.exports / exports.fn
	qName := regexp.QuoteMeta(fn.name)
	exportRe := regexp.MustCompile(`(?:export\s*\{[^}]*\b` + qName + `\b|module\.exports\b[^;\n]*\b` + qName + `\b|exports\.` + qName + `\b)`)
	if exportRe.MatchString(masked) {
		return nil
	}

	identRe := regexp.MustCompile(`\b` + qName + `\b`)
	matches := identRe.FindAllStringIndex(masked, -1)
	var callSites [][]string
	for _, m := range matches {
		// Skip the function's own declaration occurrence
		if m[0] >= fn.declStart && m[1] <= fn.bodyStart {
			continue
		}
		// Reject property access like obj.setRole(...)
		if m[0] > 0 && masked[m[0]-1] == '.' {
			return nil
		}
		// Must be a direct call `fnName(...)` (reject escaping as a value)
		after := skipWS(masked, m[1])
		if after >= len(masked) || masked[after] != '(' {
			return nil
		}
		parenEnd := findMatchingParenJS(masked, after)
		if parenEnd < 0 {
			return nil
		}
		args := splitTopLevelComma(source[after+1 : parenEnd])
		callSites = append(callSites, args)
	}
	if len(callSites) == 0 {
		return nil
	}

	safeConstMap := make(map[string]bool, len(proofs.safeConsts))
	for k := range proofs.safeConsts {
		safeConstMap[k] = true
	}

	proven := make(map[string]bool)
	for idx, pName := range fn.paramNames {
		allSafe := true
		for _, args := range callSites {
			if idx >= len(args) {
				allSafe = false
				break
			}
			arg := strings.TrimSpace(args[idx])
			if !isSafeSQLDynamicExpr(arg, proofs, safeConstMap) {
				allSafe = false
				break
			}
		}
		if allSafe {
			proven[pName] = true
		}
	}
	return proven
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
	jsNotIntRe        = regexp.MustCompile(`^!\s*Number\.isInteger\s*\(\s*([A-Za-z_$][A-Za-z0-9_$.]*)\s*\)$`)
	jsPosIntRe        = regexp.MustCompile(`^Number\.isInteger\s*\(\s*([A-Za-z_$][A-Za-z0-9_$.]*)\s*\)$`)
	jsNegIdentRe      = regexp.MustCompile(`^!\s*([A-Za-z_$][A-Za-z0-9_$.]*)$`)
	jsPosIdentRe      = regexp.MustCompile(`^([A-Za-z_$][A-Za-z0-9_$.]*)$`)
	jsNotEqLitRe      = regexp.MustCompile(`^([A-Za-z_$][A-Za-z0-9_$.]*)\s*!==?\s*("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')$`)
	jsEqLitRe         = regexp.MustCompile(`^([A-Za-z_$][A-Za-z0-9_$.]*)\s*===?\s*("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')$`)
	jsExitStmtRe      = regexp.MustCompile(`^\s*(?:throw\b|return\b|process\.exit\s*\(|Deno\.exit\s*\()`)
	jsForOfLitRe      = regexp.MustCompile(`\bfor\s*\(\s*(?:const|let)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s+of\s+(\[[\s\S]*?\]|[A-Za-z_$][A-Za-z0-9_$]*)(?:\s+as\s+const)?\s*\)\s*\{`)
	jsAssertCallRe    = regexp.MustCompile(`\bassert\s*\((.+)\)\s*;?\s*$`)
	jsAssertMatchRe   = regexp.MustCompile(`\bassertMatch\s*\(\s*([A-Za-z_$][A-Za-z0-9_$.]*)\s*,\s*(?:/((?:\\.|[^/\\\n])+)/([a-z]*)|([A-Za-z_$][A-Za-z0-9_$]*))`)
	jsCallExprRe      = regexp.MustCompile(`^([A-Za-z_$][A-Za-z0-9_$]*)\s*\((.*)\)\s*;?$`)
	jsSQLAssignRe     = regexp.MustCompile(`\b([A-Za-z_$][A-Za-z0-9_$.]*)\s*(?:=|\+=|-=|\*=|/=)`)
	jsLocalConstRe    = regexp.MustCompile(`^\s*(?:export\s+)?(?:const|let)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*(?::[^=\n]+)?=\s*(.+?)\s*;?\s*$`)
	jsRandomUUIDRe    = regexp.MustCompile(`^crypto\.randomUUID\s*\(\s*\)$`)
	jsMapGetRe        = regexp.MustCompile(`^([A-Za-z_$][A-Za-z0-9_$]*)\s*\.\s*get\s*\(`)
	jsPlaceholderRe   = regexp.MustCompile(`\.map\s*\(\s*\(\s*_?\s*,\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*\)\s*=>\s*` + "`" + `\$\{\s*[A-Za-z_$][A-Za-z0-9_$]*\s*\+\s*1\s*\}` + "`" + `\s*\)\s*\.join\s*\(\s*["'],\s*["']\s*\)`)
)

func provenVarsFromNegativeGuard(cond string, proofs jsFileProofs) map[string]bool {
	return provenVarsFromNegativeGuardWithMaps(cond, proofs, nil)
}

func provenVarsFromNegativeGuardWithMaps(cond string, proofs jsFileProofs, mapLookupVars map[string]bool) map[string]bool {
	cond = stripOuterBalancedParens(strings.TrimSpace(cond))
	if cond == "" {
		return nil
	}
	if orParts := splitTopLevelLogic(cond, "||"); len(orParts) > 1 {
		out := make(map[string]bool)
		for _, p := range orParts {
			for k := range provenVarsFromNegativeGuardWithMaps(p, proofs, mapLookupVars) {
				out[k] = true
			}
		}
		return out
	}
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
	if m := jsNotIntRe.FindStringSubmatch(cond); len(m) == 2 {
		return map[string]bool{m[1]: true}
	}
	if m := jsNegIdentRe.FindStringSubmatch(cond); len(m) == 2 && mapLookupVars[m[1]] {
		return map[string]bool{m[1]: true}
	}
	if m := jsNotEqLitRe.FindStringSubmatch(cond); len(m) == 3 {
		if val, ok := unquoteJSString(m[2]); ok && isSafeSQLLiteral(val) {
			return map[string]bool{m[1]: true}
		}
	}
	return nil
}

func provenVarsFromPositiveGuardWithMaps(cond string, proofs jsFileProofs, mapLookupVars map[string]bool) map[string]bool {
	cond = stripOuterBalancedParens(strings.TrimSpace(cond))
	if cond == "" {
		return nil
	}
	if andParts := splitTopLevelLogic(cond, "&&"); len(andParts) > 1 {
		out := make(map[string]bool)
		for _, p := range andParts {
			for k := range provenVarsFromPositiveGuardWithMaps(p, proofs, mapLookupVars) {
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
	if m := jsPosIntRe.FindStringSubmatch(cond); len(m) == 2 {
		return map[string]bool{m[1]: true}
	}
	if m := jsPosIdentRe.FindStringSubmatch(cond); len(m) == 2 && mapLookupVars[m[1]] {
		return map[string]bool{m[1]: true}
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

// blockUnconditionallyExits reports whether the block body (openBrace+1..closeBrace)
// unconditionally exits via throw/return/process.exit/Deno.exit at block top level
// (allowing logging/setup statements beforehand, but rejecting conditional exits
// whether braced or braceless).
func blockUnconditionallyExits(masked string, openBrace, closeBrace int) bool {
	if openBrace < 0 || closeBrace <= openBrace {
		return false
	}
	depth := 0
	i := openBrace + 1
	for i < closeBrace {
		i = skipWS(masked, i)
		if i >= closeBrace {
			break
		}
		if depth == 0 {
			if jsExitStmtRe.MatchString(masked[i:closeBrace]) {
				return true
			}
			// Skip braceless `if (...) <stmt>;`, `while (...) <stmt>;`, `for (...) <stmt>;`
			// so a conditional `if (strict) throw new Error();` is never treated as unconditional.
			if isControlKeywordAt(masked, i, closeBrace) {
				kwEnd := i
				for kwEnd < closeBrace && isJSIdentChar(masked[kwEnd]) {
					kwEnd++
				}
				afterKW := skipWS(masked, kwEnd)
				if afterKW < closeBrace && masked[afterKW] == '(' {
					pEnd := findMatchingParenJS(masked, afterKW)
					if pEnd > afterKW && pEnd < closeBrace {
						afterCond := skipWS(masked, pEnd+1)
						if afterCond < closeBrace && masked[afterCond] == '{' {
							cb := findMatchingBraceJS(masked, afterCond)
							if cb > afterCond && cb <= closeBrace {
								i = cb + 1
								continue
							}
							return false
						}
						// Braceless conditional statement: skip to its terminating ';'
						semi := findStmtEndJS(masked, afterCond, closeBrace)
						i = semi + 1
						continue
					}
				}
			}
		}
		ch := masked[i]
		if ch == '{' {
			depth++
			i++
			continue
		}
		if ch == '}' {
			if depth > 0 {
				depth--
			}
			i++
			continue
		}
		i++
	}
	return false
}

func isControlKeywordAt(s string, pos, limit int) bool {
	if pos > 0 && isJSIdentChar(s[pos-1]) {
		return false
	}
	end := pos
	for end < limit && isJSIdentChar(s[end]) {
		end++
	}
	switch s[pos:end] {
	case "if", "for", "while", "switch":
		return true
	}
	return false
}

func findStmtEndJS(masked string, from, limit int) int {
	paren, brace, bracket := 0, 0, 0
	for i := from; i < limit; i++ {
		switch masked[i] {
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
			} else {
				return i
			}
		case '[':
			bracket++
		case ']':
			if bracket > 0 {
				bracket--
			}
		case ';':
			if paren == 0 && brace == 0 && bracket == 0 {
				return i
			}
		}
	}
	return limit
}

// parseEarlyExitIfAt checks whether masked[pos:] starts an `if (...)` whose
// consequent unconditionally exits. Returns (cond, afterOffset, true) if so.
func parseEarlyExitIfAt(source, masked string, pos int) (cond string, afterOffset int, isExit bool) {
	pos = skipWS(masked, pos)
	if pos+2 >= len(masked) || masked[pos:pos+2] != "if" {
		return "", pos, false
	}
	if pos+2 < len(masked) && isJSIdentChar(masked[pos+2]) {
		return "", pos, false
	}
	if pos > 0 && isJSIdentChar(masked[pos-1]) {
		return "", pos, false
	}
	pStart := skipWS(masked, pos+2)
	if pStart >= len(masked) || masked[pStart] != '(' {
		return "", pos, false
	}
	pEnd := findMatchingParenJS(masked, pStart)
	if pEnd < 0 {
		return "", pos, false
	}
	cond = strings.TrimSpace(source[pStart+1 : pEnd])
	after := skipWS(masked, pEnd+1)
	if after >= len(masked) {
		return "", pos, false
	}
	if masked[after] == '{' {
		closeBrace := findMatchingBraceJS(masked, after)
		if closeBrace < 0 {
			return "", pos, false
		}
		if blockUnconditionallyExits(masked, after, closeBrace) {
			return cond, closeBrace + 1, true
		}
		return "", pos, false
	}
	if jsExitStmtRe.MatchString(masked[after:]) {
		return cond, after, true
	}
	return "", pos, false
}

func copyBoolMap(m map[string]bool) map[string]bool {
	out := make(map[string]bool, len(m))
	for k, v := range m {
		if v {
			out[k] = true
		}
	}
	return out
}

// collectBlockScopedProofs walks source[scopeStart:endOffset] using a
// per-frame brace stack so early-exit guards inside open blocks (like `try {`
// or `if (reset) {`) apply to the rest of that block, while guards inside
// closed blocks are discarded on `}` and never leak out.
func collectBlockScopedProofs(source, masked string, scopeStart, endOffset int, proofs jsFileProofs, initialVars map[string]bool) map[string]bool {
	type scopeFrame struct {
		proven        map[string]bool
		mapLookupVars map[string]bool
		enclosingIf   string
		forVar        string
	}
	stack := []scopeFrame{{
		proven:        copyBoolMap(initialVars),
		mapLookupVars: make(map[string]bool),
	}}

	allProven := func() map[string]bool {
		out := make(map[string]bool)
		for _, f := range stack {
			for k, v := range f.proven {
				if v {
					out[k] = true
				}
			}
		}
		return out
	}
	allMapLookups := func() map[string]bool {
		out := make(map[string]bool)
		for _, f := range stack {
			for k, v := range f.mapLookupVars {
				if v {
					out[k] = true
				}
			}
		}
		return out
	}
	invalidate := func(name string) {
		for _, f := range stack {
			delete(f.proven, name)
			delete(f.mapLookupVars, name)
			for k := range f.proven {
				if strings.HasPrefix(k, name+".") {
					delete(f.proven, k)
				}
			}
		}
	}

	i := scopeStart
	var pendingIfCond string
	var pendingForVar string

	for i < endOffset {
		// Check statements starting at i (after whitespace)
		wsEnd := skipWS(masked, i)
		if wsEnd >= endOffset {
			break
		}
		if wsEnd > i {
			i = wsEnd
		}

		// Reassignment invalidation runs strictly on masked code (strings/templates/comments blanked)
		if mEnd := lineEndOffset(masked, i, endOffset); mEnd > i {
			// Check if this is an `if (...)` header (handles multi-line conditions)
			if i+2 < endOffset && masked[i:i+2] == "if" && (i == scopeStart || !isJSIdentChar(masked[i-1])) && !isJSIdentChar(masked[i+2]) {
				pStart := skipWS(masked, i+2)
				if pStart < endOffset && masked[pStart] == '(' {
					pEnd := findMatchingParenJS(masked, pStart)
					if pEnd > pStart && pEnd < endOffset {
						cond := strings.TrimSpace(source[pStart+1 : pEnd])
						if _, _, isExit := parseEarlyExitIfAt(source, masked, i); isExit {
							for k := range provenVarsFromNegativeGuardWithMaps(cond, proofs, allMapLookups()) {
								stack[len(stack)-1].proven[k] = true
							}
						} else {
							after := skipWS(masked, pEnd+1)
							if after < endOffset && masked[after] == '{' {
								pendingIfCond = cond
							}
						}
						i = pEnd + 1
						continue
					}
				}
			}

			// Check for-of static array/Set loop header (supports multi-line arrays and tuple destructuring)
			if strings.HasPrefix(masked[i:mEnd], "for") {
				if varName, ok := parseSafeForOfLoopVar(source[i:endOffset], proofs); ok {
					pendingForVar = varName
				}
			}

			// Single-line statement analysis for const decls, asserts, validator calls, reassignments
			rawLine := strings.TrimSpace(source[i:mEnd])
			maskedLine := strings.TrimSpace(masked[i:mEnd])

			if maskedLine != "" {
				// Reassignments on masked code only
				for _, loc := range jsSQLAssignRe.FindAllStringSubmatchIndex(maskedLine, -1) {
					name := maskedLine[loc[2]:loc[3]]
					matchEnd := loc[1]
					if maskedLine[matchEnd-1] == '=' && matchEnd < len(maskedLine) && (maskedLine[matchEnd] == '=' || maskedLine[matchEnd] == '>') {
						continue
					}
					if maskedLine[matchEnd-1] == '=' {
						prev := matchEnd - 2
						if prev >= 0 && (maskedLine[prev] == '!' || maskedLine[prev] == '<' || maskedLine[prev] == '>') {
							continue
						}
					}
					if (strings.HasPrefix(maskedLine, "const ") || strings.HasPrefix(maskedLine, "export const ")) && strings.Contains(maskedLine, "const "+name) {
						continue
					}
					invalidate(name)
				}

				// Local `const x = ...`
				if cm := jsLocalConstRe.FindStringSubmatch(rawLine); len(cm) == 3 {
					cName := cm[1]
					cRHS := strings.TrimSpace(stripJSCommentsOnly(cm[2]))
					if isSafeSQLDynamicExpr(cRHS, proofs, allProven()) ||
						isSafeNumericConstExpr(cRHS, mergeBoolMaps(proofs.safeNumConsts, allProven())) ||
						jsRandomUUIDRe.MatchString(cRHS) ||
						jsPlaceholderRe.MatchString(cRHS) {
						stack[len(stack)-1].proven[cName] = true
					} else if mm := jsMapGetRe.FindStringSubmatch(cRHS); len(mm) == 2 && proofs.safeMaps[mm[1]] {
						stack[len(stack)-1].mapLookupVars[cName] = true
					}
				}

				// Assertions and validator calls
				if am := jsAssertMatchRe.FindStringSubmatch(rawLine); len(am) == 5 {
					if (am[2] != "" && isStrictSafeSQLRegex(am[2], am[3])) || (am[4] != "" && proofs.safeRegexes[am[4]]) {
						stack[len(stack)-1].proven[am[1]] = true
					}
				} else if ac := jsAssertCallRe.FindStringSubmatch(rawLine); len(ac) == 2 {
					for k := range provenVarsFromPositiveGuardWithMaps(ac[1], proofs, allMapLookups()) {
						stack[len(stack)-1].proven[k] = true
					}
				} else if vc := jsCallExprRe.FindStringSubmatch(rawLine); len(vc) == 3 {
					if pIdx, ok := proofs.assertValidators[vc[1]]; ok {
						args := splitTopLevelComma(vc[2])
						if pIdx < len(args) {
							arg := strings.TrimSpace(args[pIdx])
							if jsIdentOrDottedRe.MatchString(arg) {
								stack[len(stack)-1].proven[arg] = true
							}
						}
					}
				}
			}

			// Update brace stack across masked[i:mEnd]
			for k := i; k < mEnd; k++ {
				if masked[k] == '{' {
					frame := scopeFrame{
						proven:        make(map[string]bool),
						mapLookupVars: make(map[string]bool),
					}
					if pendingIfCond != "" {
						frame.enclosingIf = pendingIfCond
						for pk := range provenVarsFromPositiveGuardWithMaps(pendingIfCond, proofs, allMapLookups()) {
							frame.proven[pk] = true
						}
						pendingIfCond = ""
					}
					if pendingForVar != "" {
						frame.forVar = pendingForVar
						frame.proven[pendingForVar] = true
						pendingForVar = ""
					}
					stack = append(stack, frame)
				} else if masked[k] == '}' {
					if len(stack) > 1 {
						stack = stack[:len(stack)-1]
					}
				}
			}
			i = mEnd
			if i < endOffset && masked[i] == '\n' {
				i++
			}
			continue
		}
		i++
	}

	return allProven()
}

// parseSafeForOfLoopVar extracts the loop variable name when s starts with a
// `for (const|let x of ...)` over a proven-safe literal array/Set, or a
// tuple-destructured `for (const|let [x, ...] of [[...], ...] as const)` whose
// first element in every tuple is a safe SQL literal string.
func parseSafeForOfLoopVar(s string, proofs jsFileProofs) (string, bool) {
	if fm := jsForOfLitRe.FindStringSubmatchIndex(s); len(fm) == 6 && fm[0] == 0 {
		varName := s[fm[2]:fm[3]]
		src := strings.TrimSpace(stripJSCommentsOnly(s[fm[4]:fm[5]]))
		if (strings.HasPrefix(src, "[") && isSafeLiteralArray(src)) || proofs.safeArrays[src] || proofs.safeSets[src] {
			return varName, true
		}
		return "", false
	}
	// Handle tuple destructuring using balanced bracket matching (outer array may contain nested [...]).
	if !strings.HasPrefix(s, "for") || (len(s) > 3 && isJSIdentChar(s[3])) {
		return "", false
	}
	pStart := skipWS(s, 3)
	if pStart >= len(s) || s[pStart] != '(' {
		return "", false
	}
	masked := maskJSNonCode(s)
	pEnd := findMatchingParenJS(masked, pStart)
	if pEnd <= pStart {
		return "", false
	}
	afterParen := skipWS(masked, pEnd+1)
	if afterParen >= len(masked) || masked[afterParen] != '{' {
		return "", false
	}
	header := strings.TrimSpace(s[pStart+1 : pEnd])
	header = strings.TrimSpace(strings.TrimSuffix(header, "as const"))
	var rest string
	if strings.HasPrefix(header, "const") && len(header) > 5 && !isJSIdentChar(header[5]) {
		rest = strings.TrimSpace(header[5:])
	} else if strings.HasPrefix(header, "let") && len(header) > 3 && !isJSIdentChar(header[3]) {
		rest = strings.TrimSpace(header[3:])
	} else {
		return "", false
	}
	if !strings.HasPrefix(rest, "[") {
		return "", false
	}
	closeLHS := findMatchingBracketJS(maskJSNonCode(rest), 0)
	if closeLHS <= 1 {
		return "", false
	}
	lhsParts := splitTopLevelComma(rest[1:closeLHS])
	if len(lhsParts) == 0 {
		return "", false
	}
	firstVar := strings.TrimSpace(lhsParts[0])
	if !jsIdentOrDottedRe.MatchString(firstVar) || strings.Contains(firstVar, ".") {
		return "", false
	}
	afterLHS := strings.TrimSpace(rest[closeLHS+1:])
	if !strings.HasPrefix(afterLHS, "of") || len(afterLHS) < 3 || isJSIdentChar(afterLHS[2]) {
		return "", false
	}
	rhs := strings.TrimSpace(stripJSCommentsOnly(afterLHS[2:]))
	if !strings.HasPrefix(rhs, "[") {
		return "", false
	}
	closeRHS := findMatchingBracketJS(maskJSNonCode(rhs), 0)
	if closeRHS != len(rhs)-1 {
		return "", false
	}
	if isSafeTupleFirstElements(rhs[1 : len(rhs)-1]) {
		return firstVar, true
	}
	return "", false
}

func findMatchingBracketJS(masked string, openIdx int) int {
	if openIdx < 0 || openIdx >= len(masked) || masked[openIdx] != '[' {
		return -1
	}
	depth := 0
	for i := openIdx; i < len(masked); i++ {
		if masked[i] == '[' {
			depth++
		} else if masked[i] == ']' {
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

func isSafeTupleFirstElements(inner string) bool {
	count := 0
	i := 0
	for i < len(inner) {
		for i < len(inner) && (inner[i] == ' ' || inner[i] == '\t' || inner[i] == '\n' || inner[i] == '\r' || inner[i] == ',') {
			i++
		}
		if i >= len(inner) {
			break
		}
		if inner[i] != '[' {
			return false
		}
		end := findMatchingBracketJS(maskJSNonCode(inner), i)
		if end <= i {
			return false
		}
		elems := splitTopLevelComma(inner[i+1 : end])
		if len(elems) == 0 {
			return false
		}
		val, ok := unquoteJSString(strings.TrimSpace(elems[0]))
		if !ok || !isSafeSQLLiteral(val) {
			return false
		}
		count++
		i = end + 1
	}
	return count > 0
}

func lineEndOffset(s string, from, limit int) int {
	for i := from; i < limit; i++ {
		if s[i] == '\n' {
			return i
		}
	}
	return limit
}

var jsIdentOrDottedRe = regexp.MustCompile(`^[A-Za-z_$][A-Za-z0-9_$.]*$`)

func mergeBoolMaps(a, b map[string]bool) map[string]bool {
	out := make(map[string]bool, len(a)+len(b))
	for k, v := range a {
		if v {
			out[k] = true
		}
	}
	for k, v := range b {
		if v {
			out[k] = true
		}
	}
	return out
}

func isSafeNumericLiteral(s string) bool {
	s = strings.TrimSpace(s)
	return s != "" && tsNumericLitRe.MatchString(s)
}

// isSafeNumericConstExpr reports whether expr is a compile-time numeric
// expression composed exclusively of numeric literals (never NaN/Infinity),
// proven numeric constant identifiers, parentheses, unary +/-, and numeric
// operators (+, -, *, /, %, **, <<, >>). Fail-closed on any other token.
func isSafeNumericConstExpr(expr string, safeNumConsts map[string]bool) bool {
	expr = strings.TrimSpace(expr)
	if expr == "" {
		return false
	}
	p := numExprParser{src: expr, safeNumConsts: safeNumConsts}
	if !p.parseExpr() {
		return false
	}
	p.skipSpace()
	return p.pos == len(p.src)
}

type numExprParser struct {
	src           string
	pos           int
	safeNumConsts map[string]bool
}

func (p *numExprParser) skipSpace() {
	for p.pos < len(p.src) && (p.src[p.pos] == ' ' || p.src[p.pos] == '\t' || p.src[p.pos] == '\r' || p.src[p.pos] == '\n') {
		p.pos++
	}
}

func (p *numExprParser) parseExpr() bool {
	if !p.parseUnary() {
		return false
	}
	for {
		p.skipSpace()
		if !p.consumeBinaryOp() {
			break
		}
		if !p.parseUnary() {
			return false
		}
	}
	return true
}

func (p *numExprParser) consumeBinaryOp() bool {
	if p.pos >= len(p.src) {
		return false
	}
	if p.pos+1 < len(p.src) {
		two := p.src[p.pos : p.pos+2]
		if two == "**" || two == "<<" || two == ">>" {
			p.pos += 2
			return true
		}
	}
	switch p.src[p.pos] {
	case '+', '-', '*', '/', '%':
		p.pos++
		return true
	}
	return false
}

func (p *numExprParser) parseUnary() bool {
	p.skipSpace()
	for p.pos < len(p.src) && (p.src[p.pos] == '+' || p.src[p.pos] == '-') {
		p.pos++
		p.skipSpace()
	}
	if p.pos >= len(p.src) {
		return false
	}
	if p.src[p.pos] == '(' {
		p.pos++
		if !p.parseExpr() {
			return false
		}
		p.skipSpace()
		if p.pos >= len(p.src) || p.src[p.pos] != ')' {
			return false
		}
		p.pos++
		return true
	}
	ch := p.src[p.pos]
	if (ch >= '0' && ch <= '9') || ch == '.' {
		start := p.pos
		for p.pos < len(p.src) {
			c := p.src[p.pos]
			if (c >= '0' && c <= '9') || c == '_' || c == '.' || c == 'n' {
				p.pos++
			} else {
				break
			}
		}
		lit := p.src[start:p.pos]
		return isSafeNumericLiteral(lit)
	}
	if (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || ch == '_' || ch == '$' {
		start := p.pos
		for p.pos < len(p.src) && isJSIdentChar(p.src[p.pos]) {
			p.pos++
		}
		ident := p.src[start:p.pos]
		if ident == "NaN" || ident == "Infinity" {
			return false
		}
		return p.safeNumConsts[ident]
	}
	return false
}

var jsExactCallHeadRe = regexp.MustCompile(`^([A-Za-z_$][A-Za-z0-9_$]*)\s*\(`)

// parseExactCallExpr verifies expr is a single balanced function call with no
// trailing tokens (rejecting e.g. `foo(1) + evil()`).
func parseExactCallExpr(expr string) (fnName string, args []string, ok bool) {
	expr = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(expr), ";"))
	m := jsExactCallHeadRe.FindStringSubmatchIndex(expr)
	if len(m) != 4 {
		return "", nil, false
	}
	fnName = expr[m[2]:m[3]]
	openIdx := m[1] - 1
	maskedExpr := maskJSNonCode(expr)
	closeIdx := findMatchingParenJS(maskedExpr, openIdx)
	if closeIdx != len(expr)-1 {
		return "", nil, false
	}
	inner := strings.TrimSpace(expr[openIdx+1 : closeIdx])
	if inner == "" {
		return fnName, nil, true
	}
	return fnName, splitTopLevelComma(inner), true
}

func isSafeStaticTokenText(s string) bool {
	if strings.Contains(s, "--") {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-' {
			continue
		}
		return false
	}
	return true
}

// unwrapSafeFormatTransform unwraps pure formatting helpers that cannot
// introduce SQL metacharacters from a safe base value.
func unwrapSafeFormatTransform(expr string, proofs jsFileProofs) (base string, ok bool) {
	if fnName, args, isCall := parseExactCallExpr(expr); isCall && fnName == "String" && len(args) == 1 {
		return strings.TrimSpace(args[0]), true
	}
	// Find the last top-level '.' outside strings, templates, and brackets.
	lastDot := -1
	paren, brace, bracket := 0, 0, 0
	for i := 0; i < len(expr); i++ {
		ch := expr[i]
		if ch == '\'' || ch == '"' {
			end := skipJSString(expr, i)
			if end <= i {
				return "", false
			}
			i = end - 1
			continue
		}
		if ch == '`' {
			end := skipJSTemplate(expr, i)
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
		case '.':
			if paren == 0 && brace == 0 && bracket == 0 {
				if i > 0 && expr[i-1] == '?' {
					continue
				}
				if i+1 < len(expr) && expr[i+1] == '.' {
					continue
				}
				lastDot = i
			}
		}
	}
	if lastDot <= 0 || lastDot >= len(expr)-1 {
		return "", false
	}
	receiver := strings.TrimSpace(expr[:lastDot])
	if receiver == "" {
		return "", false
	}
	method, args, isCall := parseExactCallExpr(expr[lastDot+1:])
	if !isCall {
		return "", false
	}
	switch method {
	case "toLowerCase", "toUpperCase", "trim", "trimStart", "trimEnd":
		if len(args) == 0 {
			return receiver, true
		}
	case "toString":
		if len(args) == 0 || (len(args) == 1 && isSafeNumericConstExpr(args[0], proofs.safeNumConsts)) {
			return receiver, true
		}
	case "padStart", "padEnd":
		// Strictly require explicit fill arg; 1-arg form defaults to space padding.
		if len(args) == 2 && isSafeNumericConstExpr(args[0], proofs.safeNumConsts) {
			if fill, ok := unquoteJSString(args[1]); ok && isSafeSQLLiteral(fill) {
				return receiver, true
			}
		}
	case "slice", "substring":
		if len(args) >= 1 && len(args) <= 2 {
			allNum := true
			for _, a := range args {
				if !isSafeNumericConstExpr(a, proofs.safeNumConsts) {
					allNum = false
					break
				}
			}
			if allNum {
				return receiver, true
			}
		}
	}
	return "", false
}

func isSafeTokenBuilderExpr(expr string, proofs jsFileProofs, provenVars map[string]bool, depth int) bool {
	if depth > 8 {
		return false
	}
	expr = stripOuterBalancedParens(strings.TrimSpace(expr))
	if expr == "" {
		return false
	}
	if isSafeSQLDynamicExprDepth(expr, proofs, provenVars, depth) {
		return true
	}
	parts, ok := splitTopLevelPlus(expr)
	if !ok || len(parts) == 0 {
		return false
	}
	for _, rawPart := range parts {
		op := stripOuterBalancedParens(strings.TrimSpace(rawPart))
		if op == "" {
			return false
		}
		if val, isStr := unquoteJSString(op); isStr {
			if !isSafeStaticTokenText(val) {
				return false
			}
			continue
		}
		if strings.HasPrefix(op, "`") && skipJSTemplate(op, 0) == len(op) {
			if !isSafeTokenTemplateLiteral(op, proofs, provenVars, depth+1) {
				return false
			}
			continue
		}
		if !isSafeSQLDynamicExprDepth(op, proofs, provenVars, depth+1) {
			return false
		}
	}
	return true
}

func isSafeTokenTemplateLiteral(tpl string, proofs jsFileProofs, provenVars map[string]bool, depth int) bool {
	if depth > 8 || len(tpl) < 2 || tpl[0] != '`' || tpl[len(tpl)-1] != '`' {
		return false
	}
	chunkStart := 1
	end := len(tpl) - 1
	for i := 1; i < end; i++ {
		if tpl[i] == '\\' {
			// Fail closed on escapes inside static token chunks.
			return false
		}
		if tpl[i] == '$' && i+1 < end && tpl[i+1] == '{' {
			if !isSafeStaticTokenText(tpl[chunkStart:i]) {
				return false
			}
			interpEnd := skipJSTemplateInterp(tpl, i+2)
			if interpEnd <= i+2 {
				return false
			}
			inner := strings.TrimSpace(tpl[i+2 : interpEnd-1])
			if !isSafeSQLDynamicExprDepth(inner, proofs, provenVars, depth) {
				return false
			}
			i = interpEnd - 1
			chunkStart = interpEnd
		}
	}
	return isSafeStaticTokenText(tpl[chunkStart:end])
}

func isSafeSQLDynamicExpr(expr string, proofs jsFileProofs, provenVars map[string]bool) bool {
	return isSafeSQLDynamicExprDepth(expr, proofs, provenVars, 0)
}

func isSafeSQLDynamicExprDepth(expr string, proofs jsFileProofs, provenVars map[string]bool, depth int) bool {
	if depth > 8 {
		return false
	}
	expr = stripOuterBalancedParens(strings.TrimSpace(expr))
	if expr == "" {
		return false
	}
	if val, ok := unquoteJSString(expr); ok && isSafeSQLLiteral(val) {
		return true
	}
	if isSafeNumericConstExpr(expr, proofs.safeNumConsts) {
		return true
	}
	if jsRandomUUIDRe.MatchString(expr) {
		return true
	}
	// Ternary expression: both branches must be safe
	if q := findTopLevelQuestionJS(expr); q >= 0 {
		rest := expr[q+1:]
		if colon := findTopLevelColonJS(rest); colon >= 0 {
			return isSafeSQLDynamicExprDepth(rest[:colon], proofs, provenVars, depth+1) &&
				isSafeSQLDynamicExprDepth(rest[colon+1:], proofs, provenVars, depth+1)
		}
		return false
	}
	// Pure format transforms over a safe base expression (e.g. String(tag).padStart(12, "0"))
	if base, ok := unwrapSafeFormatTransform(expr, proofs); ok {
		return isSafeSQLDynamicExprDepth(base, proofs, provenVars, depth+1)
	}
	// Call to proven returning validator or pure safe-token builder helper
	if fnName, args, ok := parseExactCallExpr(expr); ok {
		if proofs.returningValidators[fnName] {
			return true
		}
		if arity, isBuilder := proofs.safeBuilders[fnName]; isBuilder {
			if len(args) != arity {
				return false
			}
			for _, arg := range args {
				if !isSafeSQLDynamicExprDepth(arg, proofs, provenVars, depth+1) {
					return false
				}
			}
			return true
		}
	}
	// Bare or dotted identifier proven in scope
	if jsIdentOrDottedRe.MatchString(expr) {
		if provenVars[expr] {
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
