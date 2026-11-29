package slop

import (
	"fmt"
	"strings"
)

type braceLanguageConfig struct {
	name                  string
	controls              map[string]bool
	directBlocks          map[string]bool
	optionalParen         bool
	boolLiterals          map[string]bool
	phpComments           bool
	phpAltSyntax          bool
	tripleStrings         bool
	rustRawStrings        bool
	nestedBlockComments   bool
	cppRawStrings         bool
	csharpVerbatimStrings bool
	csharpRawStrings      bool
	swiftRawStrings       bool
	phpHeredoc            bool
	preprocessor          bool
	depthBlocks           map[string]bool
	allowUnbracedBodies   bool
	cppIfModifiers        bool
	javaTryResources      bool
	swiftRegexLiterals    bool
	csharpInterpolation   bool
	kotlinInterpolation   bool
	swiftInterpolation    bool
	phpInterpolation      bool
	rustLetPatterns       bool
	strictBoolOperators   bool
}

type braceLanguageToken struct {
	text             string
	line, start, end int
}

func wordSet(words ...string) map[string]bool {
	set := make(map[string]bool, len(words))
	for _, word := range words {
		set[word] = true
	}
	return set
}

func analyzeBraceLanguage(file, source string, added map[int]bool, cfg braceLanguageConfig) []Finding {
	if cfg.preprocessor {
		variants, err := preprocessorVariants(source)
		if err != nil {
			return []Finding{{Rule: "code-slop-analysis-error", Severity: "high", File: file, Line: 0, Message: "Could not safely analyze " + cfg.name + " preprocessor branches: " + err.Error(), Remediation: "Simplify conditional compilation or review each build configuration separately."}}
		}
		cfg.preprocessor = false
		var findings []Finding
		seen := make(map[string]bool)
		for _, variant := range variants {
			for _, finding := range analyzeBraceLanguage(file, variant, added, cfg) {
				appendSlopFinding(&findings, seen, file, finding.Line, finding.Message, finding.Remediation)
			}
		}
		return findings
	}
	if cfg.phpComments {
		source = maskPHPOutsideTags(source)
	}
	tokens := lexBraceLanguage(source, cfg)
	if err := braceLanguageStructureError(tokens); err != nil {
		return []Finding{{Rule: "code-slop-analysis-error", Severity: "high", File: file, Line: 0, Message: "Could not safely analyze " + cfg.name + " structure: " + err.Error(), Remediation: "Fix mismatched braces or delimiters, then rerun the review."}}
	}
	controlOpen := make(map[int]braceControl)
	altStarts, altEnds := map[int]int{}, map[int]bool{}
	if cfg.phpAltSyntax {
		var err error
		altStarts, altEnds, err = phpAlternativeSyntax(tokens)
		if err != nil {
			return []Finding{{Rule: "code-slop-analysis-error", Severity: "high", File: file, Line: 0, Message: "Could not safely analyze PHP structure: " + err.Error(), Remediation: "Fix alternate-syntax control blocks, then rerun the review."}}
		}
	}
	for i, tok := range tokens {
		if cfg.controls[tok.text] && !isDoWhileTrailer(tokens, i) {
			start := i + 1
			if cfg.cppIfModifiers && tok.text == "if" && start < len(tokens) && tokens[start].text == "consteval" {
				if start+1 < len(tokens) && tokens[start+1].text == "{" {
					controlOpen[start+1] = braceControl{line: tok.line, addDepth: true}
				}
				continue
			}
			if cfg.cppIfModifiers && tok.text == "if" && start+2 < len(tokens) && tokens[start].text == "!" && tokens[start+1].text == "consteval" {
				if tokens[start+2].text == "{" {
					controlOpen[start+2] = braceControl{line: tok.line, addDepth: true}
				}
				continue
			}
			if cfg.cppIfModifiers && tok.text == "if" && start < len(tokens) && tokens[start].text == "constexpr" {
				start++
			}
			if !cfg.optionalParen && start < len(tokens) && tokens[start].text != "(" {
				return []Finding{{Rule: "code-slop-analysis-error", Severity: "high", File: file, Line: 0, Message: "Could not safely analyze " + cfg.name + " structure: expected a parenthesized " + tok.text + " condition on line " + fmt.Sprint(tok.line), Remediation: "Fix the control statement syntax, then rerun the review."}}
			}
			if open := findLanguageBody(tokens, start, cfg.optionalParen, cfg.rustLetPatterns); open >= 0 {
				controlOpen[open] = braceControl{line: tok.line, addDepth: true}
			}
		}
		if cfg.directBlocks[tok.text] && i+1 < len(tokens) {
			open := i + 1
			if cfg.javaTryResources && tok.text == "try" && tokens[open].text == "(" {
				open = closingDelimiter(tokens, open, "(", ")") + 1
			}
			if open < len(tokens) && tokens[open].text == "{" {
				controlOpen[open] = braceControl{line: tok.line, addDepth: cfg.depthBlocks[tok.text]}
			}
		}
	}
	unbracedStarts, unbracedEnds := map[int]int{}, map[int]int{}
	if cfg.allowUnbracedBodies {
		unbracedStarts, unbracedEnds = languageUnbracedNesting(tokens, cfg)
	}
	scopeOpen := findFunctionScopeBlocks(tokens, controlOpen)
	var findings []Finding
	seen := make(map[string]bool)
	type braceFrame struct {
		counted            bool
		scope              bool
		parentDepth        int
		parentDeepReported bool
	}
	var stack []braceFrame
	depth := 0
	deepReported := false
	for i, tok := range tokens {
		if depth < 4 {
			deepReported = false
		}
		if cfg.phpAltSyntax && (tok.text == "else" || tok.text == "elseif") && i+2 < len(tokens) && tokens[i+1].text == ":" && (isPHPAlternativeEnd(tokens[i+2].text) || tokens[i+2].text == "else" || tokens[i+2].text == "elseif") && added[tok.line] {
			appendSlopFinding(&findings, seen, file, tok.line, "Empty block", "Remove the empty block or add an explanatory comment.")
		}
		if line, ok := altStarts[i]; ok {
			depth++
			if depth >= 4 && added[line] && !deepReported {
				appendSlopFinding(&findings, seen, file, line, "Excessive syntax nesting depth (4+ levels)", "Refactor to reduce nesting depth.")
				deepReported = true
			}
			if i+1 < len(tokens) && (tokens[i+1].text == "else" || tokens[i+1].text == "elseif" || isPHPAlternativeEnd(tokens[i+1].text)) && added[line] {
				appendSlopFinding(&findings, seen, file, line, "Empty block", "Remove the empty block or add an explanatory comment.")
			}
		}
		if altEnds[i] {
			depth--
		}
		if line, ok := unbracedStarts[i]; ok {
			depth++
			if depth >= 4 && added[line] && !deepReported {
				appendSlopFinding(&findings, seen, file, line, "Excessive syntax nesting depth (4+ levels)", "Refactor to reduce nesting depth.")
				deepReported = true
			}
		}
		if added[tok.line] && depth >= 4 && !deepReported {
			appendSlopFinding(&findings, seen, file, tok.line, "Excessive syntax nesting depth (4+ levels)", "Refactor to reduce nesting depth.")
			deepReported = true
		}
		switch tok.text {
		case "{":
			control, isControl := controlOpen[i]
			scope := scopeOpen[i]
			frame := braceFrame{counted: isControl && control.addDepth, scope: scope}
			if scope {
				frame.parentDepth = depth
				frame.parentDeepReported = deepReported
				depth = 0
				deepReported = false
			}
			stack = append(stack, frame)
			if !isControl {
				continue
			}
			if control.addDepth {
				depth++
			}
			if control.addDepth && depth >= 4 && added[control.line] && !deepReported {
				appendSlopFinding(&findings, seen, file, control.line, "Excessive syntax nesting depth (4+ levels)", "Refactor to reduce nesting depth.")
				deepReported = true
			}
			if i+1 < len(tokens) && tokens[i+1].text == "}" && added[control.line] && strings.TrimSpace(source[tok.end:tokens[i+1].start]) == "" {
				appendSlopFinding(&findings, seen, file, control.line, "Empty block", "Remove the empty block or add an explanatory comment.")
			}
		case "}":
			if len(stack) > 0 {
				frame := stack[len(stack)-1]
				if frame.counted {
					depth--
				}
				stack = stack[:len(stack)-1]
				if frame.scope {
					depth = frame.parentDepth
					deepReported = frame.parentDeepReported
				} else if depth < 4 {
					deepReported = false
				}
			}
		}
		if unbracedEnds[i] > 0 {
			depth -= unbracedEnds[i]
		}
	}
	for i := 1; i+1 < len(tokens); i++ {
		findingLine, comparisonAdded := comparisonAddedLine(tokens, i, added)
		if !isBooleanComparisonOperator(tokens[i].text, cfg) || !comparisonAdded {
			continue
		}
		if cfg.strictBoolOperators && (tokens[i].text == "==" || tokens[i].text == "!=" || tokens[i].text == "<>") {
			continue
		}
		if (cfg.name == "C" || cfg.name == "C++") && (tokens[i].text == "==" || tokens[i].text == "!=") && !hasTypedCBoolOperand(tokens, i, cfg.name == "C++") {
			continue
		}
		if isBooleanOperand(tokens, i-1, true, cfg.boolLiterals) || isBooleanOperand(tokens, i+1, false, cfg.boolLiterals) {
			message, remediation := booleanComparisonAdvice(cfg.name)
			appendSlopFinding(&findings, seen, file, findingLine, message, remediation)
		}
	}
	findings = append(findings, braceFlowFindings(file, cfg.name, tokens, added)...)
	return findings
}

func isBooleanComparisonOperator(operator string, cfg braceLanguageConfig) bool {
	return operator == "==" || operator == "===" || operator == "!=" || operator == "!==" || cfg.phpComments && operator == "<>"
}

func booleanComparisonAdvice(languageName string) (string, string) {
	switch languageName {
	case "JavaScript", "TypeScript", "PHP":
		return "Redundant boolean comparison", "Only remove this comparison when the operand is guaranteed to be boolean; otherwise the comparison can change behavior."
	default:
		return "Redundant boolean comparison", "Remove the explicit comparison to a boolean literal."
	}
}

func hasTypedCBoolOperand(tokens []braceLanguageToken, operator int, cppAutoInference bool) bool {
	if isBooleanOperand(tokens, operator-1, true, wordSet("true", "false")) && isBooleanOperand(tokens, operator+1, false, wordSet("true", "false")) {
		return true
	}
	var identifier string
	if isBooleanOperand(tokens, operator-1, true, wordSet("true", "false")) {
		identifier = simpleComparisonIdentifier(tokens, operator+1, true)
	} else if isBooleanOperand(tokens, operator+1, false, wordSet("true", "false")) {
		identifier = simpleComparisonIdentifier(tokens, operator-1, false)
	}
	if identifier == "" {
		return false
	}
	types := wordSet("bool", "_Bool", "char", "short", "int", "long", "float", "double", "signed", "unsigned", "auto")
	qualifiers := wordSet("const", "volatile", "restrict")
	declarations, scalarBoolDeclarations := 0, 0
	for index := 1; index < len(tokens); index++ {
		if tokens[index].text != identifier {
			continue
		}
		typeIndex := index - 1
		for typeIndex >= 0 && qualifiers[tokens[typeIndex].text] {
			typeIndex--
		}
		if typeIndex < 0 || !types[tokens[typeIndex].text] {
			continue
		}
		declarations++
		pointerDeclaration := false
		for between := typeIndex + 1; between < index; between++ {
			if tokens[between].text == "*" {
				pointerDeclaration = true
				break
			}
		}
		explicitBool := tokens[typeIndex].text == "bool" || tokens[typeIndex].text == "_Bool"
		autoBool := cppAutoInference && tokens[typeIndex].text == "auto" && autoBoolInitializer(tokens, index)
		if (explicitBool || autoBool) && !pointerDeclaration {
			scalarBoolDeclarations++
		}
	}
	// Name-based type inference is only safe when the file has one recognizable
	// declaration for the name. Multiple declarations can be shadows in different
	// scopes, and pointer declarations are not scalar boolean values. C++
	// references remain eligible because they refer to a scalar bool value.
	return declarations == 1 && scalarBoolDeclarations == 1
}

func autoBoolInitializer(tokens []braceLanguageToken, identifier int) bool {
	if identifier+2 < len(tokens) && tokens[identifier+1].text == "=" {
		return tokens[identifier+2].text == "true" || tokens[identifier+2].text == "false"
	}
	if identifier+3 < len(tokens) && tokens[identifier+1].text == "{" && tokens[identifier+3].text == "}" {
		return tokens[identifier+2].text == "true" || tokens[identifier+2].text == "false"
	}
	return false
}

func simpleComparisonIdentifier(tokens []braceLanguageToken, index int, right bool) string {
	if index < 0 || index >= len(tokens) {
		return ""
	}
	start, end := index, index
	if right && tokens[index].text == "(" {
		if close := matchingLanguageParen(tokens, index, true); close >= 0 {
			end = close
		}
	} else if !right && tokens[index].text == ")" {
		if open := matchingLanguageParen(tokens, index, false); open >= 0 {
			start = open
		}
	}
	for start < end && tokens[start].text == "(" && matchingLanguageParen(tokens, start, true) == end {
		start++
		end--
	}
	if start == end && tokens[start].text != "" && isSourceIdentStart(tokens[start].text[0]) {
		return tokens[start].text
	}
	return ""
}

func braceAnalyzer(r SlopRule, file string, added []int, cfg braceLanguageConfig) []Finding {
	source, err := r.readSourceForAnalysis(file)
	if err != nil {
		return r.analysisReadError(file, err)
	}
	return analyzeBraceLanguage(file, string(source), addedLineMap(added), cfg)
}

func findLanguageBody(tokens []braceLanguageToken, start int, optionalParen, rustLetPatterns bool) int {
	if start >= len(tokens) {
		return -1
	}
	if !optionalParen {
		if tokens[start].text != "(" {
			return -1
		}
		depth := 0
		for i := start; i < len(tokens); i++ {
			if tokens[i].text == "(" {
				depth++
			} else if tokens[i].text == ")" {
				depth--
				if depth == 0 {
					if i+1 < len(tokens) && tokens[i+1].text == "{" {
						return i + 1
					}
					return -1
				}
			}
		}
		return -1
	}
	// Kotlin, Rust, and Swift normally put conditions in parentheses (Rust
	// also permits `if let pattern = value {`). If a parenthesized condition
	// has no immediately following block, it is an unbraced body; never scan
	// forward and accidentally attach a later function's block to it.
	if tokens[start].text == "(" {
		if close := closingDelimiter(tokens, start, "(", ")"); close >= 0 && close+1 < len(tokens) && tokens[close+1].text == "{" {
			return close + 1
		}
		return -1
	}
	paren, bracket, brace := 0, 0, 0
	seenAssignment := false
	skipPatternBraces := rustLetPatterns && tokens[start].text == "let"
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
		case "=":
			if paren == 0 && bracket == 0 && brace == 0 {
				seenAssignment = true
			}
		case ";", "=>":
			if paren <= 0 && bracket <= 0 {
				return -1
			}
		case "{":
			if paren <= 0 && bracket <= 0 {
				if brace == 0 && skipPatternBraces && !seenAssignment {
					if close := closingDelimiter(tokens, i, "{", "}"); close >= 0 {
						i = close
						continue
					}
				}
				if brace == 0 {
					return i
				}
				brace++
			} else {
				brace++
			}
		case "}":
			if brace > 0 {
				brace--
			}
		}
	}
	return -1
}

func isDoWhileTrailer(tokens []braceLanguageToken, index int) bool {
	if index == 0 || tokens[index].text != "while" {
		return false
	}
	if tokens[index-1].text == "}" {
		open := matchingBrace(tokens, index-1)
		return open > 0 && tokens[open-1].text == "do"
	}
	if tokens[index-1].text == ";" {
		for i := index - 2; i >= 0; i-- {
			switch tokens[i].text {
			case "do":
				return true
			case ";", "{", "}":
				return false
			}
		}
	}
	return false
}

func matchingBrace(tokens []braceLanguageToken, close int) int {
	depth := 0
	for i := close; i >= 0; i-- {
		switch tokens[i].text {
		case "}":
			depth++
		case "{":
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

func closingDelimiter(tokens []braceLanguageToken, start int, open, close string) int {
	if start < 0 || start >= len(tokens) || tokens[start].text != open {
		return -1
	}
	depth := 0
	for i := start; i < len(tokens); i++ {
		if tokens[i].text == open {
			depth++
		} else if tokens[i].text == close {
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

// languageUnbracedNesting records control statements whose bodies are another
// statement instead of a brace block. The parser intentionally handles only
// statement boundaries needed for nesting attribution, not full syntax.
func languageUnbracedNesting(tokens []braceLanguageToken, cfg braceLanguageConfig) (map[int]int, map[int]int) {
	starts, ends := map[int]int{}, map[int]int{}
	cache := make(map[int]int)
	visiting := make(map[int]bool)
	var parseStatement func(int) int

	parseControl := func(index int) int {
		if end, ok := cache[index]; ok {
			return end
		}
		if visiting[index] {
			return index
		}
		visiting[index] = true
		headerEnd := index
		start := index + 1
		if tokens[index].text == "do" {
			headerEnd = index
		} else if cfg.cppIfModifiers && tokens[index].text == "if" && start+1 < len(tokens) && tokens[start].text == "!" && tokens[start+1].text == "consteval" {
			headerEnd = start + 1
		} else if cfg.cppIfModifiers && tokens[index].text == "if" && start < len(tokens) && tokens[start].text == "constexpr" {
			start++
		}
		if tokens[index].text == "do" {
			// `do` has no header; its single following statement is the body.
		} else if cfg.cppIfModifiers && tokens[index].text == "if" && start+1 < len(tokens) && tokens[start].text == "!" && tokens[start+1].text == "consteval" {
			headerEnd = start + 1
		} else if start < len(tokens) && tokens[start].text == "consteval" {
			headerEnd = start
		} else if !cfg.optionalParen {
			if close := closingDelimiter(tokens, start, "(", ")"); close >= 0 {
				headerEnd = close
			} else {
				delete(visiting, index)
				cache[index] = index
				return index
			}
		} else if start < len(tokens) && tokens[start].text == "(" {
			if close := closingDelimiter(tokens, start, "(", ")"); close >= 0 {
				headerEnd = close
			} else {
				delete(visiting, index)
				cache[index] = index
				return index
			}
		} else {
			for i := start; i < len(tokens); i++ {
				if tokens[i].text == "{" {
					headerEnd = i - 1
					break
				}
			}
		}
		bodyStart := headerEnd + 1
		if bodyStart >= len(tokens) {
			delete(visiting, index)
			cache[index] = len(tokens) - 1
			return len(tokens) - 1
		}
		bodyEnd := parseStatement(bodyStart)
		if tokens[bodyStart].text != "{" {
			starts[index] = tokens[index].line
			ends[bodyEnd]++
		}
		end := bodyEnd
		if tokens[index].text == "do" && end+1 < len(tokens) && tokens[end+1].text == "while" {
			if close := closingDelimiter(tokens, end+2, "(", ")"); close >= 0 {
				end = close
			}
		}
		if tokens[index].text == "if" && end+1 < len(tokens) && tokens[end+1].text == "else" {
			elseStart := end + 2
			if elseStart < len(tokens) {
				end = parseStatement(elseStart)
			}
		}
		delete(visiting, index)
		cache[index] = end
		return end
	}

	parseStatement = func(start int) int {
		if start >= len(tokens) {
			return len(tokens) - 1
		}
		if tokens[start].text == "{" {
			if close := closingDelimiter(tokens, start, "{", "}"); close >= 0 {
				return close
			}
			return len(tokens) - 1
		}
		if (cfg.controls[tokens[start].text] || cfg.depthBlocks[tokens[start].text]) && !isDoWhileTrailer(tokens, start) {
			return parseControl(start)
		}
		paren, bracket, brace := 0, 0, 0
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
			case "{":
				brace++
			case "}":
				if brace == 0 {
					return i - 1
				}
				brace--
			case ";":
				if paren == 0 && bracket == 0 && brace == 0 {
					return i
				}
			}
			if i > start && tokens[i].line > tokens[i-1].line && paren == 0 && bracket == 0 && brace == 0 && !languageStatementContinues(tokens[i-1].text, tokens[i].text) {
				return i - 1
			}
		}
		return len(tokens) - 1
	}

	for i, tok := range tokens {
		if (cfg.controls[tok.text] || cfg.depthBlocks[tok.text]) && !isDoWhileTrailer(tokens, i) {
			parseControl(i)
		}
	}
	return starts, ends
}

func languageStatementContinues(previous, next string) bool {
	switch next {
	case "if", "for", "while", "switch", "return", "break", "continue", "throw":
		return false
	}
	switch previous {
	case ".", "->", "::", ",", "=", "==", "!=", "<", ">", "+", "-", "*", "/", "&&", "||", "?", ":", "=>":
		return true
	}
	switch next {
	case ".", "->", "::", ")", "]", "}", ",", "else", "catch", "finally", "while":
		return true
	}
	return false
}
