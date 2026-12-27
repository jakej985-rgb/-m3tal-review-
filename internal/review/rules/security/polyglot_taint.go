package security

import (
	"fmt"
	"github.com/jakej985-rgb/m3tal-review/internal/review/rulekit"
	"regexp"
	"sort"
	"strings"

	"github.com/jakej985-rgb/m3tal-review/internal/review/model"
)

var (
	// Python patterns
	pyFuncDefRe        = regexp.MustCompile(`(?m)^\s*def\s+([A-Za-z_]\w*)\s*\(([^)]*)\):`)
	pyRouteDecoratorRe = regexp.MustCompile(`@(?:app|router|bp|blueprint|api_router)\.(?:get|post|put|delete|patch|route)\b`)
	pyFlaskSourceRe    = regexp.MustCompile(`\brequest\.(?:args|form|values|json|get_json|data|files|headers|cookies)\b`)
	pyFastAPISourceRe  = regexp.MustCompile(`\b(?:request\.query_params|Query\s*\(|Body\s*\(|request\.body\s*\()`)
	pyAssignRe         = regexp.MustCompile(`(?m)^\s*([A-Za-z_]\w*)\s*=\s*([^\n#]{1,300})`)
	pyGuardCallRe      = regexp.MustCompile(`\b(?:int|float|shlex\.quote|html\.escape|re\.escape|sanitize\w*|validate\w*|clean\w*|escape\w*)\s*\(`)
	pySQLSinkRe        = regexp.MustCompile(`\b(?:cursor|conn|connection|db|session|engine)\.(?:execute|executemany)\s*\(`)
	pyShellSinkRe      = regexp.MustCompile(`\b(?:os\.(?:system|popen)|subprocess\.(?:run|Popen|call|check_output|check_call))\s*\(`)

	// TypeScript / JavaScript patterns
	tsFuncDefRe       = regexp.MustCompile(`(?m)(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s+([A-Za-z_$]\w*)\s*\(([^)]*)\)|(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$]\w*)\s*=\s*(?:async\s+)?\(([^)]*)\)\s*=>`)
	tsExpressSourceRe = regexp.MustCompile(`\b(?:req|request)\.(?:query|body|params|headers|cookies)\b`)
	tsNextSourceRe    = regexp.MustCompile(`\b(?:request\.nextUrl\.searchParams|searchParams\.get|request\.json\s*\(\))`)
	tsAssignRe        = regexp.MustCompile(`(?m)(?:const|let|var)\s+([$\w]+)\s*=\s*([^\n;]{1,300})`)
	tsDestructureRe   = regexp.MustCompile(`(?m)(?:const|let|var)\s*\{([^}]+)\}\s*=\s*([^\n;]{1,300})`)
	tsGuardCallRe     = regexp.MustCompile(`\b(?:encodeURIComponent|parseInt|parseFloat|Number|DOMPurify\.sanitize|sanitize\w*|validate\w*|escape\w*)\s*\(`)
	tsSQLSinkRe       = regexp.MustCompile(`\b(?:db|pool|client|prisma|knex|sequelize)\.(?:query|raw|\$queryRaw|\$executeRaw)\s*\(`)
	// Match bare command-execution calls and child_process.* calls, excluding
	// member calls like RegExp.prototype.exec(...) / /re/.exec(...).
	tsShellSinkRe = regexp.MustCompile(`(?:^|[^\w$.])(?:child_process\.)?(?:exec|execSync|execFile|execFileSync|spawn|spawnSync|fork)\s*\(`)
)

type polyglotFunc struct {
	name      string
	params    []string
	file      string
	blockIdx  int
	startIdx  int
	endIdx    int
	startLine int
	endLine   int
	isRoute   bool
}

func isIdentByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_' || b == '$'
}

// containsIdentToken reports whether ident appears as a standalone identifier
// token in text (not as part of a method selector like `.query` or larger word).
func containsIdentToken(text, ident string) bool {
	if ident == "" {
		return false
	}
	searchFrom := 0
	for searchFrom < len(text) {
		idx := strings.Index(text[searchFrom:], ident)
		if idx < 0 {
			return false
		}
		pos := searchFrom + idx
		end := pos + len(ident)
		prevOK := pos == 0 || (!isIdentByte(text[pos-1]) && text[pos-1] != '.')
		nextOK := end == len(text) || !isIdentByte(text[end])
		if prevOK && nextOK {
			return true
		}
		searchFrom = pos + 1
	}
	return false
}

func sortedTaintVars(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		if m[k] {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

// firstCallArgument extracts the first top-level argument inside `call(...)`
// starting at the match of sinkRe on line. For SQL calls like
// `cursor.execute("SELECT ... WHERE id = %s", (uid,))` or
// `db.query("SELECT ... WHERE id = $1", [id])`, only the query expression
// (arg 0) is an injection vector; bound parameter tuples/arrays in arg 1+ are safe.
func firstSinkArg(line string, sinkRe *regexp.Regexp) string {
	loc := sinkRe.FindStringIndex(line)
	if loc == nil {
		return line
	}
	rest := line[loc[1]:]
	depth := 0
	var quote byte
	for i := 0; i < len(rest); i++ {
		c := rest[i]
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
		switch c {
		case '"', '\'', '`':
			quote = c
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth == 0 {
				return rest[:i]
			}
			depth--
		case ',':
			if depth == 0 {
				return rest[:i]
			}
		}
	}
	return rest
}

func isPythonFile(path string) bool {
	lower := strings.ToLower(path)
	return strings.HasSuffix(lower, ".py") && !rulekit.IsTestFile(path)
}

func isTypeScriptFile(path string) bool {
	lower := strings.ToLower(path)
	return (strings.HasSuffix(lower, ".ts") || strings.HasSuffix(lower, ".tsx") ||
		strings.HasSuffix(lower, ".js") || strings.HasSuffix(lower, ".jsx") ||
		strings.HasSuffix(lower, ".mjs") || strings.HasSuffix(lower, ".cjs")) && !rulekit.IsTestFile(path)
}

// splitPyParams parses parameter names from a Python parameter list string.
func splitPyParams(paramStr string) []string {
	var params []string
	parts := strings.Split(paramStr, ",")
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" || p == "self" || p == "cls" || p == "*" || p == "/" || strings.HasPrefix(p, "**") {
			continue
		}
		// Drop type annotations and defaults: `user_id: int = 1` -> `user_id`
		if idx := strings.IndexAny(p, ":="); idx >= 0 {
			p = strings.TrimSpace(p[:idx])
		}
		if p != "" {
			params = append(params, p)
		}
	}
	return params
}

// splitTSParams parses parameter names from a TypeScript/JavaScript parameter list string.
func splitTSParams(paramStr string) []string {
	var params []string
	parts := strings.Split(paramStr, ",")
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		// Strip TS type annotations or defaults: `id: string = ""` -> `id`
		if idx := strings.IndexAny(p, ":="); idx >= 0 {
			p = strings.TrimSpace(p[:idx])
		}
		p = strings.TrimPrefix(p, "...")
		p = strings.TrimSpace(p)
		if p != "" && !strings.Contains(p, "{") && !strings.Contains(p, "[") {
			params = append(params, p)
		}
	}
	return params
}

// checkPythonCrossFile performs cross-file and intra-file taint tracing for Python
// applications using FastAPI or Flask into SQL or shell command execution sinks.
func checkPythonCrossFile(blocks []rulekit.SourceBlock) []rulekit.Finding {
	if len(blocks) == 0 {
		return nil
	}

	funcs := make([]polyglotFunc, 0)
	sigs := make(map[string]polyglotFunc)
	maskedLinesByBlock := make([][]string, len(blocks))

	for bIdx, block := range blocks {
		masked := string(rulekit.MaskComments(block.File, block.Text))
		lines := strings.Split(masked, "\n")
		maskedLinesByBlock[bIdx] = lines
		blockFuncStart := len(funcs)
		for i, line := range lines {
			m := pyFuncDefRe.FindStringSubmatch(line)
			if len(m) >= 3 {
				fnName := m[1]
				params := splitPyParams(m[2])
				isRoute := false
				// Check preceding lines for decorators
				for j := i - 1; j >= 0 && j >= i-3; j-- {
					if pyRouteDecoratorRe.MatchString(lines[j]) {
						isRoute = true
						break
					}
				}
				fn := polyglotFunc{
					name:      fnName,
					params:    params,
					file:      block.File,
					blockIdx:  bIdx,
					startIdx:  i,
					endIdx:    len(lines),
					startLine: block.FirstLine + i,
					endLine:   block.FirstLine + len(lines) - 1,
					isRoute:   isRoute,
				}
				funcs = append(funcs, fn)
			}
		}
		for k := blockFuncStart; k < len(funcs); k++ {
			if k+1 < len(funcs) {
				funcs[k].endIdx = funcs[k+1].startIdx
				funcs[k].endLine = block.FirstLine + funcs[k].endIdx - 1
			}
			sigs[funcs[k].name] = funcs[k]
		}
	}

	// 1. Initial seeds per function
	funcSeeds := make([]map[string]bool, len(funcs))
	for i, fn := range funcs {
		seeds := make(map[string]bool)
		lines := maskedLinesByBlock[fn.blockIdx][fn.startIdx:fn.endIdx]
		// Route handler parameters are automatically seeded as untrusted inputs
		if fn.isRoute {
			for _, p := range fn.params {
				if p != "db" && p != "session" && p != "request" {
					seeds[p] = true
				}
			}
		}
		// Check for local Flask/FastAPI source reads
		for _, line := range lines {
			if pyFlaskSourceRe.MatchString(line) || pyFastAPISourceRe.MatchString(line) {
				assignMatches := pyAssignRe.FindStringSubmatch(line)
				if len(assignMatches) >= 3 {
					lhs := assignMatches[1]
					rhs := assignMatches[2]
					if !pyGuardCallRe.MatchString(rhs) {
						seeds[lhs] = true
					}
				}
			}
		}
		funcSeeds[i] = seeds
	}

	// 2. Fixpoint iteration over call edges across functions and files
	paramTaint := make(map[string]map[string]bool)
	for pass := 0; pass < 4; pass++ {
		changed := false
		for i, fn := range funcs {
			lines := maskedLinesByBlock[fn.blockIdx][fn.startIdx:fn.endIdx]
			localTaint := make(map[string]bool)
			for s := range funcSeeds[i] {
				localTaint[s] = true
			}
			for p := range paramTaint[fn.name] {
				localTaint[p] = true
			}

			// Propagate assignments inside function
			for _, line := range lines {
				assignMatches := pyAssignRe.FindStringSubmatch(line)
				if len(assignMatches) >= 3 {
					lhs := assignMatches[1]
					rhs := assignMatches[2]
					if !pyGuardCallRe.MatchString(rhs) {
						for _, t := range sortedTaintVars(localTaint) {
							if containsIdentToken(rhs, t) {
								if !localTaint[lhs] {
									localTaint[lhs] = true
								}
								break
							}
						}
					}
				}

				// Check function calls: fnCall(arg1, arg2)
				for calleeName, calleeFn := range sigs {
					if calleeName == fn.name {
						continue
					}
					callPattern := `\b` + regexp.QuoteMeta(calleeName) + `\s*\(([^)]*)\)`
					re := regexp.MustCompile(callPattern)
					m := re.FindStringSubmatch(line)
					if len(m) >= 2 {
						args := strings.Split(m[1], ",")
						for argIdx, arg := range args {
							arg = strings.TrimSpace(arg)
							if pyGuardCallRe.MatchString(arg) {
								continue
							}
							for _, t := range sortedTaintVars(localTaint) {
								if containsIdentToken(arg, t) {
									// Taint corresponding callee param
									if argIdx < len(calleeFn.params) {
										calleeParam := calleeFn.params[argIdx]
										if paramTaint[calleeName] == nil {
											paramTaint[calleeName] = make(map[string]bool)
										}
										if !paramTaint[calleeName][calleeParam] {
											paramTaint[calleeName][calleeParam] = true
											changed = true
										}
									}
									break
								}
							}
						}
					}
				}
			}
		}
		if !changed {
			break
		}
	}

	// 3. Scan for sinks with converged taint
	var findings []rulekit.Finding
	seen := make(map[string]bool)

	for i, fn := range funcs {
		block := blocks[fn.blockIdx]
		lines := maskedLinesByBlock[fn.blockIdx][fn.startIdx:fn.endIdx]
		localTaint := make(map[string]bool)
		for s := range funcSeeds[i] {
			localTaint[s] = true
		}
		for p := range paramTaint[fn.name] {
			localTaint[p] = true
		}

		for relIdx, line := range lines {
			lineNum := block.FirstLine + fn.startIdx + relIdx

			// Local assignment propagation
			assignMatches := pyAssignRe.FindStringSubmatch(line)
			if len(assignMatches) >= 3 {
				lhs := assignMatches[1]
				rhs := assignMatches[2]
				if !pyGuardCallRe.MatchString(rhs) {
					for _, t := range sortedTaintVars(localTaint) {
						if containsIdentToken(rhs, t) {
							localTaint[lhs] = true
							break
						}
					}
				}
			}

			// Only report on added or modified lines in diff
			if !block.AddedLines[lineNum] {
				continue
			}

			// Check SQL sinks (inspecting only the query argument so parameterized queries stay clean)
			if pySQLSinkRe.MatchString(line) {
				queryArg := firstSinkArg(line, pySQLSinkRe)
				for _, t := range sortedTaintVars(localTaint) {
					if containsIdentToken(queryArg, t) {
						key := fmt.Sprintf("%s:%d:sql", block.File, lineNum)
						if !seen[key] {
							seen[key] = true
							findings = append(findings, rulekit.Finding{
								Rule:        "request-taint",
								Severity:    "high",
								Category:    "security",
								Confidence:  "High",
								File:        block.File,
								Line:        lineNum,
								Signature:   "py-sql:" + fn.name + ":" + t,
								Message:     fmt.Sprintf("Tainted request data flows into SQL sink; untrusted variable %q passed to database execute", t),
								Remediation: "Use parameterized queries (e.g. cursor.execute('SELECT ... WHERE id = %s', (id,))) instead of formatting untrusted input.",
								Explanation: &model.FindingExplanation{
									RuleRationale:   "Untrusted user input interpolated into database queries enables SQL injection.",
									EvidenceSummary: fmt.Sprintf("Variable %q carrying request taint reaches database query execution.", t),
									EvidenceKind:    "taint-flow",
								},
							})
						}
						break
					}
				}
			}

			// Check Shell sinks
			if pyShellSinkRe.MatchString(line) {
				for _, t := range sortedTaintVars(localTaint) {
					if containsIdentToken(line, t) {
						key := fmt.Sprintf("%s:%d:shell", block.File, lineNum)
						if !seen[key] {
							seen[key] = true
							findings = append(findings, rulekit.Finding{
								Rule:        "request-taint",
								Severity:    "high",
								Category:    "security",
								Confidence:  "High",
								File:        block.File,
								Line:        lineNum,
								Signature:   "py-shell:" + fn.name + ":" + t,
								Message:     fmt.Sprintf("Tainted request data flows into shell command sink; untrusted variable %q passed to execution call", t),
								Remediation: "Avoid shell command execution with untrusted input; pass argument lists to subprocess.run(shell=False).",
								Explanation: &model.FindingExplanation{
									RuleRationale:   "Untrusted input passed to shell commands enables remote arbitrary command execution.",
									EvidenceSummary: fmt.Sprintf("Variable %q carrying request taint reaches shell execution.", t),
									EvidenceKind:    "taint-flow",
								},
							})
						}
						break
					}
				}
			}
		}
	}

	return findings
}

// checkTypeScriptCrossFile performs cross-file and intra-file taint tracing for
// TypeScript and JavaScript applications using Express or Next.js.
func checkTypeScriptCrossFile(blocks []rulekit.SourceBlock) []rulekit.Finding {
	if len(blocks) == 0 {
		return nil
	}

	funcs := make([]polyglotFunc, 0)
	sigs := make(map[string]polyglotFunc)
	maskedLinesByBlock := make([][]string, len(blocks))

	for bIdx, block := range blocks {
		masked := string(rulekit.MaskComments(block.File, block.Text))
		lines := strings.Split(masked, "\n")
		maskedLinesByBlock[bIdx] = lines
		blockFuncStart := len(funcs)
		for i, line := range lines {
			m := tsFuncDefRe.FindStringSubmatch(line)
			if len(m) >= 5 {
				fnName := m[1]
				paramStr := m[2]
				if fnName == "" {
					fnName = m[3]
					paramStr = m[4]
				}
				if fnName != "" {
					params := splitTSParams(paramStr)
					fn := polyglotFunc{
						name:      fnName,
						params:    params,
						file:      block.File,
						blockIdx:  bIdx,
						startIdx:  i,
						endIdx:    len(lines),
						startLine: block.FirstLine + i,
						endLine:   block.FirstLine + len(lines) - 1,
					}
					funcs = append(funcs, fn)
				}
			}
		}
		for k := blockFuncStart; k < len(funcs); k++ {
			if k+1 < len(funcs) {
				funcs[k].endIdx = funcs[k+1].startIdx
				funcs[k].endLine = block.FirstLine + funcs[k].endIdx - 1
			}
			sigs[funcs[k].name] = funcs[k]
		}
	}

	// 1. Initial seeds per function
	funcSeeds := make([]map[string]bool, len(funcs))
	for i, fn := range funcs {
		seeds := make(map[string]bool)
		lines := maskedLinesByBlock[fn.blockIdx][fn.startIdx:fn.endIdx]

		for _, line := range lines {
			if tsExpressSourceRe.MatchString(line) || tsNextSourceRe.MatchString(line) {
				// Destructuring: const { id, name } = req.query;
				if dest := tsDestructureRe.FindStringSubmatch(line); len(dest) >= 3 {
					rhs := dest[2]
					if !tsGuardCallRe.MatchString(rhs) {
						for _, id := range strings.Split(dest[1], ",") {
							if colon := strings.IndexByte(id, ':'); colon >= 0 {
								id = id[colon+1:]
							}
							if eq := strings.IndexByte(id, '='); eq >= 0 {
								id = id[:eq]
							}
							id = strings.TrimSpace(id)
							if id != "" {
								seeds[id] = true
							}
						}
					}
				}
				// Plain assignment: const id = req.query.id;
				if assign := tsAssignRe.FindStringSubmatch(line); len(assign) >= 3 {
					lhs := assign[1]
					rhs := assign[2]
					if !tsGuardCallRe.MatchString(rhs) {
						seeds[lhs] = true
					}
				}
			}
		}
		funcSeeds[i] = seeds
	}

	// 2. Fixpoint iteration over call edges across functions and files
	paramTaint := make(map[string]map[string]bool)
	for pass := 0; pass < 4; pass++ {
		changed := false
		for i, fn := range funcs {
			lines := maskedLinesByBlock[fn.blockIdx][fn.startIdx:fn.endIdx]
			localTaint := make(map[string]bool)
			for s := range funcSeeds[i] {
				localTaint[s] = true
			}
			for p := range paramTaint[fn.name] {
				localTaint[p] = true
			}

			// Propagate assignments
			for _, line := range lines {
				if assign := tsAssignRe.FindStringSubmatch(line); len(assign) >= 3 {
					lhs := assign[1]
					rhs := assign[2]
					if !tsGuardCallRe.MatchString(rhs) {
						for _, t := range sortedTaintVars(localTaint) {
							if containsIdentToken(rhs, t) {
								if !localTaint[lhs] {
									localTaint[lhs] = true
								}
								break
							}
						}
					}
				}

				// Check call edges: calleeFn(arg1, arg2)
				for calleeName, calleeFn := range sigs {
					if calleeName == fn.name {
						continue
					}
					callPattern := `(?:^|[^A-Za-z0-9_$.])` + regexp.QuoteMeta(calleeName) + `\s*\(([^)]*)\)`
					re := regexp.MustCompile(callPattern)
					m := re.FindStringSubmatch(line)
					if len(m) >= 2 {
						args := strings.Split(m[1], ",")
						for argIdx, arg := range args {
							arg = strings.TrimSpace(arg)
							if tsGuardCallRe.MatchString(arg) {
								continue
							}
							for _, t := range sortedTaintVars(localTaint) {
								if containsIdentToken(arg, t) {
									if argIdx < len(calleeFn.params) {
										calleeParam := calleeFn.params[argIdx]
										if paramTaint[calleeName] == nil {
											paramTaint[calleeName] = make(map[string]bool)
										}
										if !paramTaint[calleeName][calleeParam] {
											paramTaint[calleeName][calleeParam] = true
											changed = true
										}
									}
									break
								}
							}
						}
					}
				}
			}
		}
		if !changed {
			break
		}
	}

	// 3. Scan for sinks with converged taint
	var findings []rulekit.Finding
	seen := make(map[string]bool)
	tsSafeArrayExecRe := regexp.MustCompile(`\b(?:execFile|execFileSync|spawn|spawnSync|fork)\s*\(`)

	for i, fn := range funcs {
		block := blocks[fn.blockIdx]
		lines := maskedLinesByBlock[fn.blockIdx][fn.startIdx:fn.endIdx]
		localTaint := make(map[string]bool)
		for s := range funcSeeds[i] {
			localTaint[s] = true
		}
		for p := range paramTaint[fn.name] {
			localTaint[p] = true
		}

		for relIdx, line := range lines {
			lineNum := block.FirstLine + fn.startIdx + relIdx

			// Local assignment propagation
			if assign := tsAssignRe.FindStringSubmatch(line); len(assign) >= 3 {
				lhs := assign[1]
				rhs := assign[2]
				if !tsGuardCallRe.MatchString(rhs) {
					for _, t := range sortedTaintVars(localTaint) {
						if containsIdentToken(rhs, t) {
							localTaint[lhs] = true
							break
						}
					}
				}
			}

			if !block.AddedLines[lineNum] {
				continue
			}

			// Check SQL sinks: db.query(sql) — inspect only query argument so parameterized queries stay clean
			if tsSQLSinkRe.MatchString(line) {
				queryArg := firstSinkArg(line, tsSQLSinkRe)
				for _, t := range sortedTaintVars(localTaint) {
					if containsIdentToken(queryArg, t) {
						key := fmt.Sprintf("%s:%d:sql", block.File, lineNum)
						if !seen[key] {
							seen[key] = true
							findings = append(findings, rulekit.Finding{
								Rule:        "request-taint",
								Severity:    "high",
								Category:    "security",
								Confidence:  "High",
								File:        block.File,
								Line:        lineNum,
								Signature:   "ts-sql:" + fn.name + ":" + t,
								Message:     fmt.Sprintf("Tainted request data flows into SQL query sink; untrusted variable %q passed to database execute", t),
								Remediation: "Use parameterized queries or ORM query builders (e.g. db.query('SELECT ... WHERE id = $1', [id])).",
								Explanation: &model.FindingExplanation{
									RuleRationale:   "Untrusted request inputs interpolated into database queries enable SQL injection.",
									EvidenceSummary: fmt.Sprintf("Variable %q carrying request taint reaches database query execution.", t),
									EvidenceKind:    "taint-flow",
								},
							})
						}
						break
					}
				}
			}

			// Check Shell sinks: child_process.exec(cmd) (for execFile/spawn, only command arg 0 is dangerous unless shell:true)
			if tsShellSinkRe.MatchString(line) {
				shellTarget := line
				if tsSafeArrayExecRe.MatchString(line) && !strings.Contains(line, "shell:") {
					shellTarget = firstSinkArg(line, tsShellSinkRe)
				}
				for _, t := range sortedTaintVars(localTaint) {
					if containsIdentToken(shellTarget, t) {
						key := fmt.Sprintf("%s:%d:shell", block.File, lineNum)
						if !seen[key] {
							seen[key] = true
							findings = append(findings, rulekit.Finding{
								Rule:        "request-taint",
								Severity:    "high",
								Category:    "security",
								Confidence:  "High",
								File:        block.File,
								Line:        lineNum,
								Signature:   "ts-shell:" + fn.name + ":" + t,
								Message:     fmt.Sprintf("Tainted request data flows into shell execution sink; untrusted variable %q passed to exec call", t),
								Remediation: "Avoid shell command execution with untrusted input; use execFile or spawn without shell expansion.",
								Explanation: &model.FindingExplanation{
									RuleRationale:   "Untrusted request data passed to command execution enables remote code execution.",
									EvidenceSummary: fmt.Sprintf("Variable %q carrying request taint reaches shell command sink.", t),
									EvidenceKind:    "taint-flow",
								},
							})
						}
						break
					}
				}
			}
		}
	}

	sort.Slice(findings, func(a, b int) bool {
		if findings[a].File != findings[b].File {
			return findings[a].File < findings[b].File
		}
		return findings[a].Line < findings[b].Line
	})

	return findings
}
