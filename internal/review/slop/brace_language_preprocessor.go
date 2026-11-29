package slop

import (
	"fmt"
	"strings"
)

func maskPHPOutsideTags(source string) string {
	masked := []byte(source)
	_, found := nextPHPOpenTag(source, 0)
	if !found {
		if hasXMLProlog(source) {
			maskSourceLine(masked, 0, len(source))
			return string(masked)
		}
		return source // Permit diff fragments that contain only PHP code.
	}
	active := false
	for i := 0; i < len(source); {
		if !active {
			start, ok := nextPHPOpenTag(source, i)
			if !ok {
				maskSourceLine(masked, i, len(source))
				break
			}
			maskSourceLine(masked, i, start)
			i = start + 2
			if strings.HasPrefix(strings.ToLower(source[start:]), "<?php") {
				i = start + 5
			} else if i < len(source) && source[i] == '=' {
				i++
			}
			active = true
			continue
		}
		end := strings.Index(source[i:], "?>")
		if end < 0 {
			break
		}
		end += i
		maskSourceLine(masked, end, end+2)
		i = end + 2
		active = false
	}
	return string(masked)
}

func hasXMLProlog(source string) bool {
	source = strings.TrimPrefix(source, "\uFEFF")
	source = strings.TrimLeft(source, " \t\r\n")
	return strings.HasPrefix(source, "<?xml")
}

func nextPHPOpenTag(source string, from int) (int, bool) {
	for from < len(source) {
		relative := strings.Index(source[from:], "<?")
		if relative < 0 {
			return 0, false
		}
		start := from + relative
		if !strings.HasPrefix(strings.ToLower(source[start:]), "<?xml") {
			return start, true
		}
		from = start + 5
	}
	return 0, false
}

func comparisonAddedLine(tokens []braceLanguageToken, operator int, added map[int]bool) (int, bool) {
	start, end := operator-1, operator+1
	if start >= 0 && tokens[start].text == ")" {
		if open := matchingLanguageParen(tokens, start, false); open >= 0 {
			start = open
		}
	}
	if end < len(tokens) && tokens[end].text == "(" {
		if close := matchingLanguageParen(tokens, end, true); close >= 0 {
			end = close
		}
	}
	for index := start; index <= end; index++ {
		if index >= 0 && index < len(tokens) && added[tokens[index].line] {
			return tokens[index].line, true
		}
	}
	return 0, false
}

func findFunctionBody(tokens []braceLanguageToken, start int) int {
	paren, bracket := 0, 0
	for i := start; i < len(tokens); i++ {
		switch tokens[i].text {
		case "(":
			paren++
		case ")":
			paren--
		case "[":
			bracket++
		case "]":
			bracket--
		case ";":
			if paren == 0 && bracket == 0 {
				return -1
			}
		case "{":
			if paren == 0 && bracket == 0 {
				return i
			}
		}
	}
	return -1
}

func findFunctionScopeBlocks(tokens []braceLanguageToken, controls map[int]braceControl) map[int]bool {
	scopes := make(map[int]bool)
	for i, token := range tokens {
		if token.text == "function" {
			if open := findFunctionBody(tokens, i+1); open >= 0 {
				scopes[open] = true
			}
		}
		if token.text == "=>" && i+1 < len(tokens) && tokens[i+1].text == "{" {
			scopes[i+1] = true
		}
	}
	for open, token := range tokens {
		if token.text != "{" || controls[open].line != 0 || open == 0 || tokens[open-1].text != ")" {
			continue
		}
		paren := matchingLanguageParen(tokens, open-1, false)
		if paren <= 0 {
			continue
		}
		name := tokens[paren-1].text
		switch name {
		case "if", "for", "foreach", "while", "switch", "catch", "synchronized", "using", "lock", "with":
			continue
		}
		scopes[open] = true
	}
	return scopes
}

func preprocessorVariants(source string) ([]string, error) {
	lines := strings.SplitAfter(source, "\n")
	index := 0
	variants, stop, err := expandPreprocessorSequence(lines, &index, map[string]bool{})
	if err != nil {
		return nil, err
	}
	if stop != "" {
		return nil, fmt.Errorf("unexpected %s directive", stop)
	}
	if len(variants) == 0 {
		return []string{source}, nil
	}
	return variants, nil
}

func expandPreprocessorSequence(lines []string, index *int, stopAt map[string]bool) ([]string, string, error) {
	variants := []string{""}
	for *index < len(lines) {
		directive, expression, afterDirective, directiveLines := parsePreprocessorDirectiveAt(lines, *index)
		if stopAt[directive] {
			return variants, directive, nil
		}
		if directive != "#if" && directive != "#ifdef" && directive != "#ifndef" {
			if directive != "" {
				var masked strings.Builder
				writeMaskedDirective(&masked, lines, directiveLines)
				line := masked.String()
				for i := range variants {
					variants[i] += line
				}
				*index = afterDirective
				continue
			}
			for i := range variants {
				variants[i] += lines[*index]
			}
			*index = afterDirective
			continue
		}
		blockStartLines := directiveLines
		*index = afterDirective
		branches := make([][]string, 0, 3)
		branchStarts := make([]int, 0, 3)
		branchEnds := make([]int, 0, 3)
		branchDirectives := make([][]int, 0, 3)
		conditions := []int{preprocessorCondition(directive, expression)} // -1 false, 0 unknown, +1 true
		hasElse := false
		stop := ""
		var endifLines []int
		for {
			branchStarts = append(branchStarts, *index)
			body, bodyStop, err := expandPreprocessorSequence(lines, index, map[string]bool{"#elif": true, "#elseif": true, "#else": true, "#endif": true})
			if err != nil {
				return nil, "", err
			}
			branches = append(branches, body)
			branchEnds = append(branchEnds, *index)
			stop = bodyStop
			if stop == "#elif" || stop == "#elseif" {
				_, expression, afterDirective, directiveLines = parsePreprocessorDirectiveAt(lines, *index)
				branchDirectives = append(branchDirectives, directiveLines)
				conditions = append(conditions, preprocessorCondition(stop, expression))
				*index = afterDirective
				continue
			}
			if stop == "#else" {
				hasElse = true
				_, _, afterDirective, directiveLines = parsePreprocessorDirectiveAt(lines, *index)
				branchDirectives = append(branchDirectives, directiveLines)
				conditions = append(conditions, 0)
				*index = afterDirective
				branchStarts = append(branchStarts, *index)
				body, stop, err = expandPreprocessorSequence(lines, index, map[string]bool{"#endif": true})
				if err != nil {
					return nil, "", err
				}
				branches = append(branches, body)
				branchEnds = append(branchEnds, *index)
			}
			if stop != "#endif" {
				return nil, "", fmt.Errorf("unterminated conditional directive")
			}
			_, _, afterDirective, endifLines = parsePreprocessorDirectiveAt(lines, *index)
			*index = afterDirective
			break
		}
		choices := make([]int, 0, len(branches)+1)
		canReach := true
		for branch, condition := range conditions {
			if !canReach {
				break
			}
			if condition >= 0 {
				choices = append(choices, branch)
			}
			if condition > 0 {
				canReach = false
			}
		}
		if canReach && !hasElse {
			choices = append(choices, -1)
		}
		combined := make([]string, 0, len(variants)*maxInt(1, len(choices)))
		for _, prefix := range variants {
			for _, choice := range choices {
				selectedBodies := []string{""}
				if choice >= 0 {
					selectedBodies = branches[choice]
				}
				for _, selectedBody := range selectedBodies {
					var block strings.Builder
					writeMaskedDirective(&block, lines, blockStartLines)
					for branch := range branches {
						if branch == choice {
							block.WriteString(selectedBody)
						} else {
							for lineIndex := branchStarts[branch]; lineIndex < branchEnds[branch]; lineIndex++ {
								block.WriteString(maskDirective(lines[lineIndex]))
							}
						}
						if branch < len(branchDirectives) {
							writeMaskedDirective(&block, lines, branchDirectives[branch])
						}
					}
					writeMaskedDirective(&block, lines, endifLines)
					combined = append(combined, prefix+block.String())
					if len(combined) > 64 {
						return nil, "", fmt.Errorf("conditional source expands to more than 64 build variants")
					}
				}
			}
		}
		variants = combined
	}
	return variants, "", nil
}

func parsePreprocessorDirective(line string) (string, string) {
	trimmed := strings.TrimSpace(line)
	if !strings.HasPrefix(trimmed, "#") {
		return "", ""
	}
	fields := strings.Fields(trimmed)
	if len(fields) == 0 {
		return "", ""
	}
	return fields[0], strings.TrimSpace(strings.TrimPrefix(trimmed, fields[0]))
}

func parsePreprocessorDirectiveAt(lines []string, start int) (string, string, int, []int) {
	directive, expression := parsePreprocessorDirective(lines[start])
	lineIndexes := []int{start}
	for strings.HasSuffix(strings.TrimRight(lines[start], " \t\r\n"), "\\") && start+1 < len(lines) {
		expression = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(expression), "\\"))
		start++
		lineIndexes = append(lineIndexes, start)
		continued := strings.TrimSpace(lines[start])
		if strings.HasSuffix(continued, "\\") {
			continued = strings.TrimSpace(strings.TrimSuffix(continued, "\\"))
		}
		expression += " " + continued
		if !strings.HasSuffix(strings.TrimRight(lines[start], " \t\r\n"), "\\") {
			break
		}
	}
	return directive, expression, start + 1, lineIndexes
}

func writeMaskedDirective(builder *strings.Builder, lines []string, indexes []int) {
	for _, index := range indexes {
		builder.WriteString(maskDirective(lines[index]))
	}
}

func preprocessorCondition(directive, expression string) int {
	if directive == "#ifdef" || directive == "#ifndef" {
		return 0
	}
	switch strings.ToLower(strings.TrimSpace(expression)) {
	case "0", "false":
		return -1
	case "1", "true":
		return 1
	default:
		return 0
	}
}

func maskDirective(line string) string {
	return strings.Map(func(r rune) rune {
		if r == '\n' {
			return r
		}
		return ' '
	}, line)
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func maskSourceLine(source []byte, start, end int) {
	for i := start; i < end; i++ {
		source[i] = ' '
	}
}

func phpAlternativeSyntax(tokens []braceLanguageToken) (map[int]int, map[int]bool, error) {
	starts, ends := map[int]int{}, map[int]bool{}
	type block struct {
		end  string
		line int
	}
	var stack []block
	for i, token := range tokens {
		switch token.text {
		case "if", "for", "foreach", "while", "switch":
			if colon := phpAlternativeColon(tokens, i+1); colon >= 0 {
				starts[colon] = token.line
				end := map[string]string{"if": "endif", "for": "endfor", "foreach": "endforeach", "while": "endwhile", "switch": "endswitch"}[token.text]
				stack = append(stack, block{end: end, line: token.line})
			}
		case "endif", "endfor", "endforeach", "endwhile", "endswitch":
			if len(stack) == 0 || stack[len(stack)-1].end != token.text {
				return nil, nil, fmt.Errorf("unexpected %s on line %d", token.text, token.line)
			}
			ends[i] = true
			stack = stack[:len(stack)-1]
		}
	}
	if len(stack) > 0 {
		block := stack[len(stack)-1]
		return nil, nil, fmt.Errorf("expected %s to close block started on line %d", block.end, block.line)
	}
	return starts, ends, nil
}

func phpAlternativeColon(tokens []braceLanguageToken, start int) int {
	if start >= len(tokens) || tokens[start].text != "(" {
		return -1
	}
	depth := 0
	for i := start; i < len(tokens); i++ {
		switch tokens[i].text {
		case "(":
			depth++
		case ")":
			depth--
			if depth == 0 && i+1 < len(tokens) && tokens[i+1].text == ":" {
				return i + 1
			}
		}
	}
	return -1
}

func isPHPAlternativeEnd(token string) bool {
	switch token {
	case "endif", "endfor", "endforeach", "endwhile", "endswitch":
		return true
	default:
		return false
	}
}
