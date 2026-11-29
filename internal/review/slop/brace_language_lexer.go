package slop

import (
	"fmt"
	"strings"
)

func lexBraceLanguage(source string, cfg braceLanguageConfig) []braceLanguageToken {
	var tokens []braceLanguageToken
	line := 1
	for i := 0; i < len(source); {
		c := source[i]
		if c == '\n' {
			line++
			i++
			continue
		}
		if cfg.rustRawStrings {
			if end, ok, closed := skipRustRawString(source, i); ok {
				if !closed {
					tokens = append(tokens, braceLanguageToken{text: "<unterminated-string>", line: line, start: i, end: end})
				}
				line += strings.Count(source[i:end], "\n")
				i = end
				continue
			}
		}
		if cfg.cppRawStrings {
			if end, ok, closed := skipCppRawString(source, i); ok {
				if !closed {
					tokens = append(tokens, braceLanguageToken{text: "<unterminated-string>", line: line, start: i, end: end})
				}
				line += strings.Count(source[i:end], "\n")
				i = end
				continue
			}
		}
		if cfg.csharpVerbatimStrings && !(cfg.csharpInterpolation && (i > 0 && source[i-1] == '$' || i+1 < len(source) && source[i+1] == '$')) {
			if end, ok, closed := skipCSharpVerbatimString(source, i); ok {
				if !closed {
					tokens = append(tokens, braceLanguageToken{text: "<unterminated-string>", line: line, start: i, end: end})
				}
				line += strings.Count(source[i:end], "\n")
				i = end
				continue
			}
		}
		if cfg.csharpRawStrings {
			if end, ok, closed := skipCSharpRawString(source, i); ok {
				if !closed {
					tokens = append(tokens, braceLanguageToken{text: "<unterminated-string>", line: line, start: i, end: end})
				}
				if cfg.csharpInterpolation {
					appendCSharpRawInterpolations(&tokens, source, i, end, line, cfg)
				}
				line += strings.Count(source[i:end], "\n")
				i = end
				continue
			}
		}
		if cfg.swiftRawStrings {
			if end, ok, closed := skipSwiftRawString(source, i); ok {
				if !closed {
					tokens = append(tokens, braceLanguageToken{text: "<unterminated-string>", line: line, start: i, end: end})
				}
				if cfg.swiftInterpolation {
					appendSwiftRawInterpolations(&tokens, source, i, end, line, cfg)
				}
				line += strings.Count(source[i:end], "\n")
				i = end
				continue
			}
		}
		if cfg.phpHeredoc {
			if end, ok, closed := skipPHPLiteral(source, i); ok {
				if !closed {
					tokens = append(tokens, braceLanguageToken{text: "<unterminated-string>", line: line, start: i, end: end})
				}
				line += strings.Count(source[i:end], "\n")
				i = end
				continue
			}
		}
		if cfg.preprocessor && c == '#' && isPreprocessorLine(source, i) {
			end := skipPreprocessorLines(source, i)
			line += strings.Count(source[i:end], "\n")
			i = end
			continue
		}
		if c == '/' && i+1 < len(source) && source[i+1] == '/' {
			for i < len(source) && source[i] != '\n' {
				i++
			}
			continue
		}
		if c == '/' && i+1 < len(source) && source[i+1] == '*' {
			i += 2
			depth := 1
			startLine := line
			for i < len(source) {
				if cfg.nestedBlockComments && source[i] == '/' && i+1 < len(source) && source[i+1] == '*' {
					depth++
					i += 2
					continue
				}
				if source[i] == '*' && i+1 < len(source) && source[i+1] == '/' {
					depth--
					if depth == 0 {
						i += 2
						break
					}
					i += 2
					continue
				}
				if source[i] == '\n' {
					line++
				}
				i++
			}
			if depth > 0 {
				tokens = append(tokens, braceLanguageToken{text: "<unterminated-comment>", line: startLine, start: i, end: i})
			}
			continue
		}
		if cfg.swiftRegexLiterals && c == '/' && swiftRegexCanStart(tokens) {
			startLine := line
			end, closed := skipSwiftRegex(source, i, &line)
			if !closed {
				tokens = append(tokens, braceLanguageToken{text: "<unterminated-regex>", line: startLine, start: i, end: end})
			}
			i = end
			continue
		}
		if cfg.phpComments && c == '#' && (i+1 >= len(source) || source[i+1] != '[') {
			for i < len(source) && source[i] != '\n' {
				i++
			}
			continue
		}
		if (c == '"' || c == '\'') && cfg.tripleStrings && i+2 < len(source) && source[i+1] == c && source[i+2] == c {
			start := i
			startLine := line
			i += 3
			closed := false
			for i+2 < len(source) && !(source[i] == c && source[i+1] == c && source[i+2] == c) {
				if exprStart, exprEnd, ok := interpolationAt(source, i, start, c, cfg); ok {
					appendInterpolatedTokens(&tokens, source, exprStart, exprEnd, start, startLine, cfg)
					i = exprEnd + 1
					continue
				}
				if source[i] == '\\' && i+1 < len(source) {
					if source[i+1] == '\n' {
						line++
					}
					i += 2
					continue
				}
				if source[i] == '\n' {
					line++
				}
				i++
			}
			if i+2 < len(source) {
				i += 3
				closed = true
			}
			if !closed {
				tokens = append(tokens, braceLanguageToken{text: "<unterminated-string>", line: startLine, start: start, end: i})
			}
			continue
		}
		if c == '"' || c == '\'' || c == 96 {
			quote := c
			start := i
			startLine := line
			interpolatedVerbatim := cfg.csharpInterpolation && cfg.csharpVerbatimStrings && quote == '"' && (strings.HasSuffix(source[:start], "$@") || strings.HasSuffix(source[:start], "@$"))
			i++
			closed := false
			for i < len(source) {
				if exprStart, exprEnd, ok := interpolationAt(source, i, start, quote, cfg); ok {
					appendInterpolatedTokens(&tokens, source, exprStart, exprEnd, start, startLine, cfg)
					i = exprEnd + 1
					continue
				}
				if source[i] == '\n' {
					if !cfg.phpComments && quote != 96 && !interpolatedVerbatim {
						break
					}
					line++
				}
				if source[i] == '\\' && i+1 < len(source) {
					if source[i+1] == '\n' {
						line++
					}
					i += 2
					continue
				}
				if source[i] == quote {
					if interpolatedVerbatim && i+1 < len(source) && source[i+1] == quote {
						i += 2
						continue
					}
					i++
					closed = true
					break
				}
				i++
			}
			if !closed {
				tokens = append(tokens, braceLanguageToken{text: "<unterminated-string>", line: startLine, start: start, end: i})
			}
			continue
		}
		if isSourceIdentStart(c) {
			start := i
			for i < len(source) && isSourceIdentPart(source[i]) {
				i++
			}
			text := source[start:i]
			if cfg.phpComments {
				text = strings.ToLower(text)
			}
			tokens = append(tokens, braceLanguageToken{text: text, line: line, start: start, end: i})
			continue
		}
		if cfg.phpComments && c == '<' && i+1 < len(source) && source[i+1] == '>' {
			tokens = append(tokens, braceLanguageToken{text: "<>", line: line, start: i, end: i + 2})
			i += 2
			continue
		}
		if c == '=' || c == '!' {
			if c == '=' && i+1 < len(source) && source[i+1] == '>' {
				tokens = append(tokens, braceLanguageToken{text: "=>", line: line, start: i, end: i + 2})
				i += 2
				continue
			}
			start := i
			i++
			for i < len(source) && source[i] == '=' && i-start < 3 {
				i++
			}
			tokens = append(tokens, braceLanguageToken{text: source[start:i], line: line, start: start, end: i})
			continue
		}
		if strings.ContainsRune("{}();[],:<>+-*/&|^~?", rune(c)) {
			tokens = append(tokens, braceLanguageToken{text: string(c), line: line, start: i, end: i + 1})
		}
		i++
	}
	return tokens
}

func appendInterpolatedTokens(tokens *[]braceLanguageToken, source string, exprStart, exprEnd, quoteStart, quoteLine int, cfg braceLanguageConfig) {
	baseLine := quoteLine + strings.Count(source[quoteStart:exprStart], "\n")
	for _, token := range lexBraceLanguage(source[exprStart:exprEnd], cfg) {
		token.line += baseLine - 1
		token.start += exprStart
		token.end += exprStart
		*tokens = append(*tokens, token)
	}
}

func appendCSharpRawInterpolations(tokens *[]braceLanguageToken, source string, start, end, startLine int, cfg braceLanguageConfig) {
	quoteStart := start
	for quoteStart < end && source[quoteStart] == '$' {
		quoteStart++
	}
	if quoteStart == start || quoteStart >= end || source[quoteStart] != '"' {
		return
	}
	dollarCount := quoteStart - start
	quoteEnd := quoteStart
	for quoteEnd < end && source[quoteEnd] == '"' {
		quoteEnd++
	}
	for i := quoteEnd; i < end; {
		if dollarCount == 1 {
			if exprStart, exprEnd, ok := interpolationAt(source, i, quoteStart, '"', cfg); ok {
				appendInterpolatedTokens(tokens, source, exprStart, exprEnd, start, startLine, cfg)
				i = exprEnd + 1
				continue
			}
		}
		if dollarCount > 1 {
			if exprStart, exprEnd, ok := findCSharpMultiDollarExpression(source, i, end, dollarCount); ok {
				appendInterpolatedTokens(tokens, source, exprStart, exprEnd, start, startLine, cfg)
				i = exprEnd + 1
				continue
			}
		}
		i++
	}
}

func findCSharpMultiDollarExpression(source string, start, limit, dollars int) (int, int, bool) {
	for open := start; open < limit; open++ {
		if source[open] != '{' {
			continue
		}
		count := 0
		for open+count < limit && source[open+count] == '{' {
			count++
		}
		if count < dollars {
			open += count - 1
			continue
		}
		exprStart := open + dollars
		depth := 0
		var quote byte
		for i := exprStart; i < limit; i++ {
			c := source[i]
			if quote != 0 {
				if c == '\\' {
					i++
					continue
				}
				if c == quote {
					quote = 0
				}
				continue
			}
			if c == '\'' || c == '"' {
				quote = c
				continue
			}
			if c == '{' {
				depth++
				continue
			}
			if c == '}' {
				run := 1
				for i+run < limit && source[i+run] == '}' {
					run++
				}
				if depth == 0 && run >= dollars {
					return exprStart, i, true
				}
				if depth > 0 {
					depth--
				}
			}
		}
		return 0, 0, false
	}
	return 0, 0, false
}

func appendSwiftRawInterpolations(tokens *[]braceLanguageToken, source string, start, end, startLine int, cfg braceLanguageConfig) {
	hashEnd := start
	for hashEnd < end && source[hashEnd] == '#' {
		hashEnd++
	}
	quoteStart := hashEnd
	quoteCount := 0
	for quoteStart+quoteCount < end && quoteCount < 3 && source[quoteStart+quoteCount] == '"' {
		quoteCount++
	}
	if quoteCount != 1 && quoteCount != 3 {
		return
	}
	contentStart := quoteStart + quoteCount
	contentEnd := end - quoteCount - (hashEnd - start)
	for i := contentStart; i < contentEnd; {
		if exprStart, exprEnd, ok := interpolationAt(source, i, quoteStart, '"', cfg); ok {
			appendInterpolatedTokens(tokens, source, exprStart, exprEnd, start, startLine, cfg)
			i = exprEnd + 1
			continue
		}
		i++
	}
}

func interpolationAt(source string, index, quoteStart int, quote byte, cfg braceLanguageConfig) (int, int, bool) {
	if index >= len(source) {
		return 0, 0, false
	}
	open, close := byte(0), byte(0)
	if cfg.csharpInterpolation && quote == '"' {
		prefix := source[:quoteStart]
		if strings.HasSuffix(prefix, "$") || strings.HasSuffix(prefix, "$@") || strings.HasSuffix(prefix, "@$") {
			if source[index] == '{' && (index == 0 || source[index-1] != '{') && (index+1 >= len(source) || source[index+1] != '{') {
				open, close = '{', '}'
			}
		}
	}
	if cfg.kotlinInterpolation && source[index] == '$' && index+1 < len(source) && source[index+1] == '{' {
		open, close = '{', '}'
		index++
	}
	if cfg.swiftInterpolation && source[index] == '\\' {
		rawHashes := 0
		for i := quoteStart - 1; i >= 0 && source[i] == '#'; i-- {
			rawHashes++
		}
		markerEnd := index + 1
		for markerEnd < len(source) && source[markerEnd] == '#' {
			markerEnd++
		}
		if markerEnd-index-1 == rawHashes && markerEnd < len(source) && source[markerEnd] == '(' {
			open, close = '(', ')'
			index = markerEnd
		}
	}
	if cfg.phpInterpolation && quote == '"' && source[index] == '{' && index+1 < len(source) && source[index+1] == '$' {
		open, close = '{', '}'
	}
	if open == 0 || source[index] != open {
		return 0, 0, false
	}
	contentStart := index + 1
	depth := 1
	var innerQuote byte
	for i := contentStart; i < len(source); i++ {
		c := source[i]
		if innerQuote != 0 {
			if c == '\\' {
				i++
				continue
			}
			if c == innerQuote {
				innerQuote = 0
			}
			continue
		}
		if c == '\'' || c == '"' || c == '`' {
			innerQuote = c
			continue
		}
		if c == '/' && i+1 < len(source) && source[i+1] == '/' {
			for i < len(source) && source[i] != '\n' {
				i++
			}
			continue
		}
		if c == '/' && i+1 < len(source) && source[i+1] == '*' {
			i += 2
			for i+1 < len(source) && !(source[i] == '*' && source[i+1] == '/') {
				i++
			}
			i++
			continue
		}
		if c == '\\' {
			i++
			continue
		}
		if c == open {
			depth++
		} else if c == close {
			depth--
			if depth == 0 {
				return contentStart, i, true
			}
		}
	}
	return 0, 0, false
}

func skipSwiftRegex(source string, start int, line *int) (int, bool) {
	inClass := false
	for i := start + 1; i < len(source); i++ {
		switch source[i] {
		case '\\':
			i++
		case '[':
			inClass = true
		case ']':
			inClass = false
		case '\n':
			*line++
			return i + 1, false
		case '/':
			if !inClass {
				return i + 1, true
			}
		}
	}
	return len(source), false
}

func isBooleanOperand(tokens []braceLanguageToken, index int, left bool, literals map[string]bool) bool {
	start, end := index, index
	if index < 0 || index >= len(tokens) {
		return false
	}
	if left && tokens[index].text == ")" {
		open := matchingLanguageParen(tokens, index, false)
		if open < 0 {
			return false
		}
		start = open
	} else if !left && tokens[index].text == "(" {
		close := matchingLanguageParen(tokens, index, true)
		if close < 0 {
			return false
		}
		end = close
	}
	for start < end && tokens[start].text == "(" && matchingLanguageParen(tokens, start, true) == end {
		start++
		end--
	}
	return start == end && literals[tokens[start].text]
}

func matchingLanguageParen(tokens []braceLanguageToken, index int, forward bool) int {
	depth := 0
	if forward {
		for i := index; i < len(tokens); i++ {
			switch tokens[i].text {
			case "(":
				depth++
			case ")":
				depth--
				if depth == 0 {
					return i
				}
			}
		}
	} else {
		for i := index; i >= 0; i-- {
			switch tokens[i].text {
			case ")":
				depth++
			case "(":
				depth--
				if depth == 0 {
					return i
				}
			}
		}
	}
	return -1
}

func skipRustRawString(source string, start int) (int, bool, bool) {
	rIndex := start
	if strings.HasPrefix(source[start:], "br") {
		rIndex++
	} else if start >= len(source) || source[start] != 'r' {
		return start, false, false
	}
	quote := rIndex + 1
	for quote < len(source) && source[quote] == '#' {
		quote++
	}
	if quote >= len(source) || source[quote] != '"' {
		return start, false, false
	}
	closing := `"` + strings.Repeat("#", quote-rIndex-1)
	end := strings.Index(source[quote+1:], closing)
	if end < 0 {
		return len(source), true, false
	}
	return quote + 1 + end + len(closing), true, true
}

func skipCppRawString(source string, start int) (int, bool, bool) {
	prefixes := []string{"u8R\"", "uR\"", "UR\"", "LR\"", "R\""}
	prefix := ""
	for _, candidate := range prefixes {
		if strings.HasPrefix(source[start:], candidate) {
			prefix = candidate
			break
		}
	}
	if prefix == "" {
		return start, false, false
	}
	delimStart := start + len(prefix)
	open := strings.IndexByte(source[delimStart:], '(')
	if open < 0 || open > 16 {
		return start, false, false
	}
	delim := source[delimStart : delimStart+open]
	if strings.ContainsAny(delim, " ()\\\t\r\n") {
		return start, false, false
	}
	closing := ")" + delim + `"`
	end := strings.Index(source[delimStart+open+1:], closing)
	if end < 0 {
		return len(source), true, false
	}
	return delimStart + open + 1 + end + len(closing), true, true
}

func skipCSharpVerbatimString(source string, start int) (int, bool, bool) {
	quote := -1
	for _, prefix := range []string{`@$"`, `$@"`, `@"`} {
		if strings.HasPrefix(source[start:], prefix) {
			quote = start + len(prefix) - 1
			break
		}
	}
	if quote < 0 {
		return start, false, false
	}
	for i := quote + 1; i < len(source); i++ {
		if source[i] == '"' {
			if i+1 < len(source) && source[i+1] == '"' {
				i++
				continue
			}
			return i + 1, true, true
		}
	}
	return len(source), true, false
}

func skipCSharpRawString(source string, start int) (int, bool, bool) {
	quoteStart := start
	for quoteStart < len(source) && source[quoteStart] == '$' {
		quoteStart++
	}
	if quoteStart >= len(source) || source[quoteStart] != '"' {
		return start, false, false
	}
	quoteEnd := quoteStart
	for quoteEnd < len(source) && source[quoteEnd] == '"' {
		quoteEnd++
	}
	quoteCount := quoteEnd - quoteStart
	if quoteCount < 3 {
		return start, false, false
	}
	closing := strings.Repeat(`"`, quoteCount)
	end := strings.Index(source[quoteEnd:], closing)
	if end < 0 {
		return len(source), true, false
	}
	return quoteEnd + end + len(closing), true, true
}

func skipSwiftRawString(source string, start int) (int, bool, bool) {
	if start >= len(source) || source[start] != '#' {
		return start, false, false
	}
	hashEnd := start
	for hashEnd < len(source) && source[hashEnd] == '#' {
		hashEnd++
	}
	quoteEnd := hashEnd
	for quoteEnd < len(source) && quoteEnd-hashEnd < 3 && source[quoteEnd] == '"' {
		quoteEnd++
	}
	quoteCount := quoteEnd - hashEnd
	if quoteCount != 1 && quoteCount != 3 {
		return start, false, false
	}
	closing := strings.Repeat(`"`, quoteCount) + strings.Repeat("#", hashEnd-start)
	end := strings.Index(source[quoteEnd:], closing)
	if end < 0 {
		return len(source), true, false
	}
	return quoteEnd + end + len(closing), true, true
}

func skipPHPLiteral(source string, start int) (int, bool, bool) {
	if start+3 > len(source) || source[start:start+3] != "<<<" {
		return start, false, false
	}
	i := start + 3
	for i < len(source) && (source[i] == ' ' || source[i] == '\t') {
		i++
	}
	quote := byte(0)
	if i < len(source) && (source[i] == '\'' || source[i] == '"') {
		quote = source[i]
		i++
	}
	labelStart := i
	if i >= len(source) || !(source[i] == '_' || source[i] >= 'a' && source[i] <= 'z' || source[i] >= 'A' && source[i] <= 'Z') {
		return start, false, false
	}
	i++
	for i < len(source) && (source[i] == '_' || source[i] >= 'a' && source[i] <= 'z' || source[i] >= 'A' && source[i] <= 'Z' || source[i] >= '0' && source[i] <= '9') {
		i++
	}
	label := source[labelStart:i]
	if quote != 0 {
		if i >= len(source) || source[i] != quote {
			return start, false, false
		}
		i++
	}
	for i < len(source) && (source[i] == ' ' || source[i] == '\t' || source[i] == '\r') {
		i++
	}
	if i >= len(source) || source[i] != '\n' {
		return start, false, false
	}
	i++
	for i <= len(source) {
		lineEnd := strings.IndexByte(source[i:], '\n')
		if lineEnd < 0 {
			lineEnd = len(source) - i
		}
		line := source[i : i+lineEnd]
		candidate := strings.TrimLeft(line, " \t")
		if strings.HasPrefix(candidate, label) {
			next := candidate[len(label):]
			if next == "" || next[0] == ';' || next[0] == ',' || next[0] == ')' || next[0] == ']' || next[0] == ' ' || next[0] == '\t' || next[0] == '\r' {
				indent := len(line) - len(candidate)
				return i + indent + len(label), true, true
			}
		}
		if i+lineEnd >= len(source) {
			break
		}
		i += lineEnd + 1
	}
	return len(source), true, false
}

func isPreprocessorLine(source string, index int) bool {
	lineStart := strings.LastIndex(source[:index], "\n") + 1
	for _, c := range source[lineStart:index] {
		if c != ' ' && c != '\t' && c != '\r' {
			return false
		}
	}
	return true
}

func skipPreprocessorLines(source string, start int) int {
	for start < len(source) {
		lineEnd := strings.IndexByte(source[start:], '\n')
		if lineEnd < 0 {
			return len(source)
		}
		line := strings.TrimRight(source[start:start+lineEnd], " \t\r")
		start += lineEnd + 1
		if !strings.HasSuffix(line, "\\") {
			return start
		}
	}
	return start
}

func braceLanguageStructureError(tokens []braceLanguageToken) error {
	type delimiter struct {
		text string
		line int
	}
	var stack []delimiter
	pairs := map[string]string{")": "(", "]": "[", "}": "{"}
	for _, tok := range tokens {
		if strings.HasPrefix(tok.text, "<unterminated-") {
			return fmt.Errorf("unterminated source literal or comment on line %d", tok.line)
		}
		switch tok.text {
		case "(", "[", "{":
			stack = append(stack, delimiter{text: tok.text, line: tok.line})
		case ")", "]", "}":
			if len(stack) == 0 || stack[len(stack)-1].text != pairs[tok.text] {
				return fmt.Errorf("unmatched %q on line %d", tok.text, tok.line)
			}
			stack = stack[:len(stack)-1]
		}
	}
	if len(stack) > 0 {
		top := stack[len(stack)-1]
		return fmt.Errorf("unclosed %q from line %d", top.text, top.line)
	}
	return nil
}
