package languages

import (
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/jakej985-rgb/m3tal-review/internal/review/rulekit"
)

func isIdentOrDot(ch byte) bool {
	return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
		(ch >= '0' && ch <= '9') || ch == '_' || ch == '.'
}

var assignOpPrefixes = []string{
	"??=", "||=", "&&=", ":=", "+=", "-=", "*=", "/=", "%=", "|=", "&=", "^=",
}

func isAssignmentOperator(s string) bool {
	for _, p := range assignOpPrefixes {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return len(s) > 0 && s[0] == '=' && (len(s) == 1 || (s[1] != '=' && s[1] != '>'))
}

// stripLineForRule keeps JavaScript template interpolations visible while
// masking literal text. A JavaScript-aware scanner is required because regex
// literals can contain quotes (for example /\"/), which are not string starts.
func stripLineForRule(file, line string) string {
	switch strings.ToLower(filepath.Ext(file)) {
	case ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs":
		return stripJSStringsAndComments(line)
	default:
		return stripStringsAndComments(line)
	}
}

func jsRegexCanStart(prev byte) bool {
	return prev == 0 || strings.ContainsRune("([{,;:=!?&|+-*%^~<>", rune(prev))
}

// jsRegexAllowed also recognizes expression-position keywords, where a slash
// starts a regex rather than division.
func jsRegexAllowed(line string, i int, prev byte) bool {
	if jsRegexCanStart(prev) {
		return true
	}
	j := i - 1
	for j >= 0 && (line[j] == ' ' || line[j] == '\t') {
		j--
	}
	end := j + 1
	for j >= 0 && ((line[j] >= 'a' && line[j] <= 'z') || (line[j] >= 'A' && line[j] <= 'Z')) {
		j--
	}
	switch line[j+1 : end] {
	case "return", "typeof", "case", "delete", "void", "new", "in", "of", "yield", "instanceof", "throw", "else", "do":
		return true
	default:
		return false
	}
}

func skipJSQuoted(line string, start int, quote byte) int {
	for i := start + 1; i < len(line); i++ {
		if line[i] == '\\' {
			i++
			continue
		}
		if line[i] == quote {
			return i + 1
		}
	}
	return len(line)
}

func scanJSRegexLiteral(line string, start int) (int, bool) {
	inClass := false
	for i := start + 1; i < len(line); i++ {
		switch line[i] {
		case '\\':
			i++
		case '[':
			inClass = true
		case ']':
			inClass = false
		case '/':
			if !inClass {
				return i + 1, true
			}
		case '\n':
			return 0, false
		}
	}
	return 0, false
}

func scanJSTemplate(line string, start int) (int, string) {
	var exprs strings.Builder
	for i := start + 1; i < len(line); {
		switch line[i] {
		case '\\':
			i += 2
		case '`':
			return i + 1, exprs.String()
		case '$':
			if i+1 < len(line) && line[i+1] == '{' {
				next, expr := scanJSInterpolation(line, i+1)
				exprs.WriteString(expr)
				exprs.WriteByte(' ')
				i = next
			} else {
				i++
			}
		default:
			i++
		}
	}
	return len(line), exprs.String()
}

func scanJSInterpolation(line string, open int) (int, string) {
	var out strings.Builder
	depth, i := 1, open+1
	prev := byte(0)
	for i < len(line) {
		c := line[i]
		if c == '}' {
			depth--
			if depth == 0 {
				return i + 1, out.String()
			}
			out.WriteByte(c)
			prev = c
			i++
			continue
		}
		if c == '{' {
			depth++
			out.WriteByte(c)
			prev = c
			i++
			continue
		}
		if c == '/' && i+1 < len(line) {
			if line[i+1] == '/' {
				break
			}
			if line[i+1] == '*' {
				if end := strings.Index(line[i+2:], "*/"); end >= 0 {
					i += 2 + end + 2
					out.WriteByte(' ')
					continue
				}
				return len(line), out.String()
			}
			if jsRegexAllowed(line, i, prev) {
				if next, ok := scanJSRegexLiteral(line, i); ok {
					out.WriteByte(' ')
					prev = 'r'
					i = next
					continue
				}
			}
		}
		if c == '"' || c == '\'' {
			i = skipJSQuoted(line, i, c)
			out.WriteByte(' ')
			prev = 's'
			continue
		}
		if c == '`' {
			next, nested := scanJSTemplate(line, i)
			out.WriteString(nested)
			out.WriteByte(' ')
			i = next
			prev = 's'
			continue
		}
		out.WriteByte(c)
		if c != ' ' && c != '\t' && c != '\r' && c != '\n' {
			prev = c
		}
		i++
	}
	return len(line), out.String()
}

func stripJSStringsAndComments(line string) string {
	var b strings.Builder
	b.Grow(len(line))
	prev := byte(0)
	for i := 0; i < len(line); {
		c := line[i]
		if c == '/' && i+1 < len(line) {
			if line[i+1] == '/' {
				break
			}
			if line[i+1] == '*' {
				if end := strings.Index(line[i+2:], "*/"); end >= 0 {
					i += 2 + end + 2
					b.WriteByte(' ')
					continue
				}
				break
			}
			if jsRegexAllowed(line, i, prev) {
				if next, ok := scanJSRegexLiteral(line, i); ok {
					b.WriteByte(' ')
					prev = 'r'
					i = next
					continue
				}
			}
		}
		switch c {
		case '"', '\'':
			i = skipJSQuoted(line, i, c)
			b.WriteByte(' ')
			prev = 's'
		case '`':
			next, exprs := scanJSTemplate(line, i)
			b.WriteString(exprs)
			b.WriteByte(' ')
			i = next
			prev = 's'
		default:
			b.WriteByte(c)
			if c != ' ' && c != '\t' && c != '\r' && c != '\n' {
				prev = c
			}
			i++
		}
	}
	return b.String()
}

func stripStringsAndComments(line string) string {
	var b strings.Builder
	b.Grow(len(line))
	inString := false
	var stringChar byte

	for i := 0; i < len(line); i++ {
		if !inString && line[i] == '`' {
			i = keepTemplateInterpolations(line, i, &b)
			continue
		}
		if nextI, ok := rulekit.ScanStringLiteral(line, i, &inString, &stringChar); ok {
			i = nextI
			continue
		}
		ch := line[i]
		if ch == '/' && i+1 < len(line) && line[i+1] == '/' {
			break
		}
		if ch == '/' && i+1 < len(line) && line[i+1] == '*' {
			end := strings.Index(line[i+2:], "*/")
			if end != -1 {
				i = i + 2 + end + 1
				continue
			}
			break
		}
		b.WriteByte(ch)
	}
	return b.String()
}

// keepTemplateInterpolations masks the literal text of a JS/TS template string starting at
// the opening backtick in line[open], but writes executable `${...}` expressions to b
// (separated by spaces). It returns the index of the closing backtick (or end of line).
func keepTemplateInterpolations(line string, open int, b *strings.Builder) int {
	i := open + 1
	for i < len(line) {
		switch {
		case line[i] == '\\':
			i += 2
			continue
		case line[i] == '`':
			b.WriteByte(' ')
			return i
		case line[i] == '$' && i+1 < len(line) && line[i+1] == '{':
			end := findInterpolationEnd(line, i+2)
			b.WriteByte(' ')
			// Re-sanitize the expression so strings/comments inside it stay masked.
			b.WriteString(stripStringsAndComments(line[i+2 : end]))
			b.WriteByte(' ')
			i = end + 1
			continue
		}
		i++
	}
	return len(line)
}

// findInterpolationEnd returns the index of the `}` closing a `${` expression whose body
// starts at from, counting only structural braces (not those in strings or comments).
func findInterpolationEnd(line string, from int) int {
	depth := 1
	inString := false
	var stringChar byte
	for j := from; j < len(line); j++ {
		if nextJ, ok := rulekit.ScanStringLiteral(line, j, &inString, &stringChar); ok {
			j = nextJ
			continue
		}
		if line[j] == '/' && j+1 < len(line) && line[j+1] == '*' {
			if end := strings.Index(line[j+2:], "*/"); end != -1 {
				j = j + 2 + end + 1
				continue
			}
			return len(line)
		}
		switch line[j] {
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return j
			}
		}
	}
	return len(line)
}

func containsBareIdent(s string, ident string) bool {
	fields := strings.FieldsFunc(s, func(r rune) bool {
		return !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_')
	})
	return slices.Contains(fields, ident)
}

func matchExtractedIdent(re *regexp.Regexp, line string, arg string) bool {
	m := re.FindStringSubmatch(line)
	return len(m) > 1 && m[1] == arg
}

func isMethodOrFuncHeader(line string) (string, bool) {
	trimmed := strings.TrimSpace(line)
	for _, kw := range []string{
		"if ", "if(", "for ", "for(", "while ", "while(", "switch ", "switch(", "catch ", "catch(",
		"with ", "with(",
	} {
		if strings.HasPrefix(trimmed, kw) {
			return "", false
		}
	}
	if m := methodHeaderRe.FindStringSubmatch(line); len(m) > 2 {
		return m[2], true
	}
	if m := constructorHeaderRe.FindStringSubmatch(line); len(m) > 1 {
		return m[1], true
	}
	if m := jsMethodHeaderRe.FindStringSubmatch(trimmed); len(m) > 2 {
		name := m[1]
		if name != "if" && name != "for" && name != "while" && name != "switch" &&
			name != "catch" && name != "with" && name != "function" && name != "return" {
			return m[2], true
		}
	}
	return "", false
}

func methodDeclaresParam(line, arg string) (declared bool) {
	if params, isHeader := isMethodOrFuncHeader(line); isHeader {
		return containsBareIdent(params, arg) || matchExtractedIdent(paramDeclExtractRe, line, arg)
	}
	return declared
}

func updateBraceDepth(clean string, depth *int) {
	for c := len(clean) - 1; c >= 0; c-- {
		if clean[c] == '}' {
			*depth++
		} else if clean[c] == '{' {
			*depth--
		}
	}
}
