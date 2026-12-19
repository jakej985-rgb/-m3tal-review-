package rulekit

import "strings"

// StaticStringRHSAt reports whether the right-hand side of an HTML sink
// assignment at offset is a compile-time static JavaScript string expression.
// Static single-line expressions and multiline static ternaries are accepted.
func StaticStringRHSAt(raw string, offset int) bool {
	if offset < 0 || offset >= len(raw) {
		return false
	}
	rest := raw[offset:]
	if nl := strings.IndexByte(rest, '\n'); nl >= 0 {
		if IsStaticStringExpression(rest[:nl]) {
			return true
		}
		if end := findJSStatementEnd(rest); end > 0 && end <= 4096 {
			return IsStaticStringExpression(rest[:end+1])
		}
		return false
	}
	return IsStaticStringExpression(rest)
}

// findJSStatementEnd locates a semicolon outside quoted literals. It is used
// only to keep multiline static ternaries together; callers reject anything
// that is not a fully static expression.
func findJSStatementEnd(s string) int {
	if len(s) > 4096 {
		s = s[:4096]
	}
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\'', '"', '`':
			i = skipJSQuoted(s, i) - 1
		case ';':
			return i
		}
	}
	return -1
}

// IsStaticStringExpression reports whether expr is a JavaScript/TypeScript
// expression whose rendered value is a compile-time string literal with no
// interpolation. A conditional expression is accepted only when both result
// branches are fixed string literals.
func IsStaticStringExpression(expr string) bool {
	expr = strings.TrimSpace(expr)
	if expr == "" {
		return false
	}
	if end, ok := parseStaticStringLiteral(expr, 0); ok {
		return onlyStatementTrailing(expr[end:])
	}
	question := findTopLevelQuestion(expr)
	if question < 0 {
		return false
	}
	if strings.TrimSpace(expr[:question]) == "" {
		return false
	}
	rest := expr[question+1:]
	colon := findTernaryColon(rest)
	if colon < 0 {
		return false
	}
	if !isStaticLiteralOnly(rest[:colon]) {
		return false
	}
	return isStaticLiteralWithTrailing(rest[colon+1:])
}

func isStaticLiteralOnly(expr string) bool {
	expr = strings.TrimSpace(expr)
	if expr == "" {
		return false
	}
	end, ok := parseStaticStringLiteral(expr, 0)
	return ok && strings.TrimSpace(expr[end:]) == ""
}

func isStaticLiteralWithTrailing(expr string) bool {
	expr = strings.TrimSpace(expr)
	if expr == "" {
		return false
	}
	end, ok := parseStaticStringLiteral(expr, 0)
	return ok && onlyStatementTrailing(expr[end:])
}

func onlyStatementTrailing(rest string) bool {
	rest = strings.TrimSpace(rest)
	if rest == "" || rest[0] == '\r' || rest == ";" {
		return true
	}
	if strings.HasPrefix(rest, "//") {
		return true
	}
	if rest[0] == ';' {
		rest = strings.TrimSpace(rest[1:])
		return rest == "" || strings.HasPrefix(rest, "//")
	}
	return false
}

func parseStaticStringLiteral(s string, start int) (int, bool) {
	if start < 0 || start >= len(s) {
		return start, false
	}
	quote := s[start]
	if quote != '\'' && quote != '"' && quote != '`' {
		return start, false
	}
	for i := start + 1; i < len(s); i++ {
		ch := s[i]
		if ch == '\\' {
			if i+1 >= len(s) {
				return i, false
			}
			i++
			continue
		}
		if quote == '`' && ch == '$' && i+1 < len(s) && s[i+1] == '{' {
			return i, false
		}
		if ch == quote {
			return i + 1, true
		}
		if quote != '`' && (ch == '\n' || ch == '\r') {
			return i, false
		}
	}
	return len(s), false
}

func skipJSQuoted(s string, start int) int {
	if start >= len(s) {
		return start
	}
	quote := s[start]
	for i := start + 1; i < len(s); i++ {
		if s[i] == '\\' {
			i++
			continue
		}
		if s[i] == quote {
			return i + 1
		}
	}
	return len(s)
}

func findTopLevelQuestion(s string) int {
	parens, brackets, braces := 0, 0, 0
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if ch == '\'' || ch == '"' || ch == '`' {
			i = skipJSQuoted(s, i) - 1
			continue
		}
		switch ch {
		case '(':
			parens++
		case ')':
			if parens > 0 {
				parens--
			}
		case '[':
			brackets++
		case ']':
			if brackets > 0 {
				brackets--
			}
		case '{':
			braces++
		case '}':
			if braces > 0 {
				braces--
			}
		case '?':
			if parens == 0 && brackets == 0 && braces == 0 {
				return i
			}
		}
	}
	return -1
}

func findTernaryColon(s string) int {
	parens, brackets, braces, nested := 0, 0, 0, 0
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if ch == '\'' || ch == '"' || ch == '`' {
			i = skipJSQuoted(s, i) - 1
			continue
		}
		switch ch {
		case '(':
			parens++
		case ')':
			if parens > 0 {
				parens--
			}
		case '[':
			brackets++
		case ']':
			if brackets > 0 {
				brackets--
			}
		case '{':
			braces++
		case '}':
			if braces > 0 {
				braces--
			}
		case '?':
			if parens == 0 && brackets == 0 && braces == 0 {
				nested++
			}
		case ':':
			if parens == 0 && brackets == 0 && braces == 0 {
				if nested == 0 {
					return i
				}
				nested--
			}
		}
	}
	return -1
}
