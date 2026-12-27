package sqlast

import "strings"

// Parse splits tokens into top-level SQL statements and constructs typed AST nodes.
func Parse(tokens []Token) []Statement {
	var stmts []Statement
	for _, grp := range splitStatements(tokens) {
		if len(grp) == 0 {
			continue
		}
		if stmt := parseStatement(grp); stmt != nil {
			stmts = append(stmts, stmt)
		}
	}
	return stmts
}

func splitStatements(tokens []Token) [][]Token {
	var out [][]Token
	var cur []Token
	paren := 0
	for _, tok := range tokens {
		switch tok.Kind {
		case TokLParen:
			paren++
			cur = append(cur, tok)
		case TokRParen:
			if paren > 0 {
				paren--
			}
			cur = append(cur, tok)
		case TokSemi:
			if paren == 0 {
				if len(cur) > 0 {
					out = append(out, cur)
					cur = nil
				}
				continue
			}
			cur = append(cur, tok)
		default:
			cur = append(cur, tok)
		}
	}
	if len(cur) > 0 {
		out = append(out, cur)
	}
	return out
}

func parseStatement(toks []Token) Statement {
	first := toks[0]
	switch {
	case first.IsWord("CREATE"):
		return parseCreate(toks)
	case first.IsWord("ALTER"):
		return parseAlter(toks)
	case first.IsWord("DROP"):
		return parseDrop(toks)
	case first.IsWord("TRUNCATE"):
		return parseTruncate(toks)
	case first.IsWord("GRANT"):
		return parseGrant(toks)
	case first.IsWord("DELETE"):
		return parseDelete(toks)
	case first.IsWord("UPDATE"):
		return parseUpdate(toks)
	case first.IsWord("DO"):
		return parseDo(toks)
	}
	return nil
}

func parseCreate(toks []Token) Statement {
	i := 1
	isTemp := false
	for i < len(toks) {
		switch {
		case toks[i].IsWord("OR") && i+1 < len(toks) && toks[i+1].IsWord("REPLACE"):
			i += 2
		case toks[i].IsWord("TEMP"), toks[i].IsWord("TEMPORARY"), toks[i].IsWord("LOCAL"), toks[i].IsWord("GLOBAL"):
			isTemp = true
			i++
		case toks[i].IsWord("UNLOGGED"), toks[i].IsWord("UNIQUE"), toks[i].IsWord("MATERIALIZED"), toks[i].IsWord("RECURSIVE"):
			i++
		default:
			goto donePrefix
		}
	}
donePrefix:
	if i >= len(toks) {
		return nil
	}
	switch {
	case toks[i].IsWord("TABLE"):
		return parseCreateTable(toks, i+1, isTemp)
	case toks[i].IsWord("POLICY"):
		return parseCreatePolicy(toks, i+1)
	case toks[i].IsWord("FUNCTION"), toks[i].IsWord("PROCEDURE"):
		return parseCreateFunction(toks, i+1)
	case toks[i].IsWord("VIEW"):
		return parseCreateView(toks, i+1)
	case toks[i].IsWord("INDEX"):
		return parseCreateIndex(toks, i+1)
	}
	return nil
}

func parseQualifiedName(toks []Token, idx int) (schema, name, qualified string, next int) {
	if idx >= len(toks) || !isNameTok(toks[idx]) {
		return "", "", "", idx
	}
	first := toks[idx].IdentValue()
	if idx+2 < len(toks) && toks[idx+1].Kind == TokDot && isNameTok(toks[idx+2]) {
		second := toks[idx+2].IdentValue()
		return first, second, first + "." + second, idx + 3
	}
	return "", first, first, idx + 1
}

func isNameTok(t Token) bool {
	return t.Kind == TokWord || t.Kind == TokIdent
}

func parseCreateTable(toks []Token, i int, isTemp bool) *CreateTableStmt {
	ifNotExists := false
	if i+2 < len(toks) && toks[i].IsWord("IF") && toks[i+1].IsWord("NOT") && toks[i+2].IsWord("EXISTS") {
		ifNotExists = true
		i += 3
	}
	schema, name, qual, _ := parseQualifiedName(toks, i)
	if name == "" {
		return nil
	}
	return &CreateTableStmt{
		Schema:      schema,
		Name:        name,
		Qualified:   qual,
		IfNotExists: ifNotExists,
		IsTemp:      isTemp,
		Line:        toks[0].Line,
	}
}

func parseAlter(toks []Token) Statement {
	if len(toks) < 3 || !toks[1].IsWord("TABLE") {
		return nil
	}
	i := 2
	if i+1 < len(toks) && toks[i].IsWord("IF") && toks[i+1].IsWord("EXISTS") {
		i += 2
	}
	if i < len(toks) && toks[i].IsWord("ONLY") {
		i++
	}
	schema, name, qual, next := parseQualifiedName(toks, i)
	if name == "" {
		return nil
	}
	stmt := &AlterTableStmt{
		Schema:    schema,
		Name:      name,
		Qualified: qual,
		Line:      toks[0].Line,
	}
	for j := next; j < len(toks); j++ {
		if j+3 < len(toks) && toks[j+1].IsWord("ROW") && toks[j+2].IsWord("LEVEL") && toks[j+3].IsWord("SECURITY") {
			switch {
			case toks[j].IsWord("ENABLE"):
				stmt.EnableRLS = true
			case toks[j].IsWord("DISABLE"):
				stmt.DisableRLS = true
			case toks[j].IsWord("FORCE"):
				stmt.ForceRLS = true
			}
		}
	}
	return stmt
}

func parseCreatePolicy(toks []Token, i int) *CreatePolicyStmt {
	if i >= len(toks) || !isNameTok(toks[i]) {
		return nil
	}
	policyName := toks[i].IdentValue()
	i++
	if i >= len(toks) || !toks[i].IsWord("ON") {
		return nil
	}
	i++
	tSchema, tName, tQual, next := parseQualifiedName(toks, i)
	if tName == "" {
		return nil
	}
	stmt := &CreatePolicyStmt{
		Name:           policyName,
		TableSchema:    tSchema,
		TableName:      tName,
		TableQualified: tQual,
		Command:        "ALL",
		Line:           toks[0].Line,
	}
	for j := next; j < len(toks); j++ {
		switch {
		case toks[j].IsWord("FOR") && j+1 < len(toks):
			stmt.Command = toks[j+1].Value
			j++
		case toks[j].IsWord("TO") && j+1 < len(toks):
			j++
			for j < len(toks) && !toks[j].IsWord("USING") && !toks[j].IsWord("WITH") && !toks[j].IsWord("FOR") && !toks[j].IsWord("AS") {
				if toks[j].Kind == TokComma {
					j++
					continue
				}
				if isNameTok(toks[j]) {
					stmt.Roles = append(stmt.Roles, toks[j].IdentValue())
				}
				j++
			}
			j--
		case toks[j].IsWord("USING") && j+1 < len(toks) && toks[j+1].Kind == TokLParen:
			inner, endIdx := extractParenGroup(toks, j+1)
			stmt.HasUsing = true
			stmt.UsingExpr = joinTokenRaw(inner)
			stmt.UsingIsTrue = isAlwaysTrueExpr(inner)
			j = endIdx
		case toks[j].IsWord("WITH") && j+2 < len(toks) && toks[j+1].IsWord("CHECK") && toks[j+2].Kind == TokLParen:
			inner, endIdx := extractParenGroup(toks, j+2)
			stmt.HasCheck = true
			stmt.CheckExpr = joinTokenRaw(inner)
			stmt.CheckIsTrue = isAlwaysTrueExpr(inner)
			j = endIdx
		}
	}
	return stmt
}

func extractParenGroup(toks []Token, openIdx int) ([]Token, int) {
	depth := 0
	for i := openIdx; i < len(toks); i++ {
		if toks[i].Kind == TokLParen {
			depth++
		} else if toks[i].Kind == TokRParen {
			depth--
			if depth == 0 {
				return toks[openIdx+1 : i], i
			}
		}
	}
	return toks[openIdx+1:], len(toks) - 1
}

func isAlwaysTrueExpr(toks []Token) bool {
	// Unwrap redundant outer parentheses: ((true)) -> true
	for len(toks) >= 2 && toks[0].Kind == TokLParen && toks[len(toks)-1].Kind == TokRParen {
		inner, end := extractParenGroup(toks, 0)
		if end == len(toks)-1 {
			toks = inner
		} else {
			break
		}
	}
	if len(toks) == 1 && toks[0].IsWord("TRUE") {
		return true
	}
	// 1 = 1
	if len(toks) == 3 && toks[0].Kind == TokNumber && toks[1].Raw == "=" && toks[2].Kind == TokNumber && toks[0].Value == toks[2].Value {
		return true
	}
	return false
}

func parseDrop(toks []Token) Statement {
	if len(toks) < 2 {
		return nil
	}
	if toks[1].IsWord("POLICY") {
		i := 2
		ifExists := false
		if i+1 < len(toks) && toks[i].IsWord("IF") && toks[i+1].IsWord("EXISTS") {
			ifExists = true
			i += 2
		}
		if i >= len(toks) || !isNameTok(toks[i]) {
			return nil
		}
		name := toks[i].IdentValue()
		i++
		tQual := ""
		if i < len(toks) && toks[i].IsWord("ON") {
			_, _, tQual, _ = parseQualifiedName(toks, i+1)
		}
		return &DropPolicyStmt{
			Name:           name,
			TableQualified: tQual,
			IfExists:       ifExists,
			Line:           toks[0].Line,
		}
	}
	if toks[1].IsWord("TABLE") {
		i := 2
		ifExists := false
		if i+1 < len(toks) && toks[i].IsWord("IF") && toks[i+1].IsWord("EXISTS") {
			ifExists = true
			i += 2
		}
		var tables []string
		for i < len(toks) && !toks[i].IsWord("CASCADE") && !toks[i].IsWord("RESTRICT") {
			if toks[i].Kind == TokComma {
				i++
				continue
			}
			_, name, qual, next := parseQualifiedName(toks, i)
			if name == "" {
				break
			}
			tables = append(tables, qual)
			i = next
		}
		return &DropTableStmt{
			Tables:   tables,
			IfExists: ifExists,
			Line:     toks[0].Line,
		}
	}
	return nil
}

func parseTruncate(toks []Token) *TruncateStmt {
	i := 1
	if i < len(toks) && toks[i].IsWord("TABLE") {
		i++
	}
	var tables []string
	for i < len(toks) && !toks[i].IsWord("RESTART") && !toks[i].IsWord("CONTINUE") && !toks[i].IsWord("CASCADE") && !toks[i].IsWord("RESTRICT") {
		if toks[i].Kind == TokComma {
			i++
			continue
		}
		if toks[i].IsWord("ONLY") {
			i++
			continue
		}
		_, name, qual, next := parseQualifiedName(toks, i)
		if name == "" {
			break
		}
		tables = append(tables, qual)
		i = next
	}
	return &TruncateStmt{Tables: tables, Line: toks[0].Line}
}

func parseGrant(toks []Token) *GrantStmt {
	stmt := &GrantStmt{Line: toks[0].Line}
	i := 1
	for i < len(toks) && !toks[i].IsWord("ON") && !toks[i].IsWord("TO") {
		if toks[i].Kind == TokComma {
			i++
			continue
		}
		if toks[i].IsWord("ALL") {
			stmt.Privileges = append(stmt.Privileges, "ALL")
			if i+1 < len(toks) && toks[i+1].IsWord("PRIVILEGES") {
				i++
			}
		} else if isNameTok(toks[i]) {
			stmt.Privileges = append(stmt.Privileges, toks[i].Value)
		}
		i++
	}
	if i < len(toks) && toks[i].IsWord("ON") {
		i++
		if i < len(toks) && (toks[i].IsWord("TABLE") || toks[i].IsWord("FUNCTION") || toks[i].IsWord("SCHEMA") || toks[i].IsWord("SEQUENCE") || toks[i].IsWord("PROCEDURE") || toks[i].IsWord("DATABASE") || toks[i].IsWord("ALL")) {
			stmt.ObjectKind = toks[i].Value
			i++
		}
		var parts []string
		for i < len(toks) && !toks[i].IsWord("TO") {
			parts = append(parts, toks[i].Raw)
			i++
		}
		stmt.Target = strings.Join(parts, " ")
	}
	if i < len(toks) && toks[i].IsWord("TO") {
		i++
		for i < len(toks) && !toks[i].IsWord("WITH") {
			if toks[i].Kind == TokComma {
				i++
				continue
			}
			if isNameTok(toks[i]) {
				stmt.Grantees = append(stmt.Grantees, toks[i].IdentValue())
			}
			i++
		}
	}
	return stmt
}

func parseCreateFunction(toks []Token, i int) *CreateFunctionStmt {
	schema, name, qual, next := parseQualifiedName(toks, i)
	if name == "" {
		return nil
	}
	stmt := &CreateFunctionStmt{
		Schema:    schema,
		Name:      name,
		Qualified: qual,
		Line:      toks[0].Line,
	}
	paren := 0
	for j := next; j < len(toks); j++ {
		if toks[j].Kind == TokLParen {
			paren++
			continue
		}
		if toks[j].Kind == TokRParen {
			if paren > 0 {
				paren--
			}
			continue
		}
		if paren > 0 {
			continue
		}
		switch {
		case toks[j].IsWord("LANGUAGE") && j+1 < len(toks) && isNameTok(toks[j+1]):
			stmt.Language = toks[j+1].IdentValue()
			j++
		case toks[j].IsWord("SECURITY") && j+1 < len(toks) && toks[j+1].IsWord("DEFINER"):
			stmt.SecurityDefiner = true
			j++
		case toks[j].IsWord("SET") && j+1 < len(toks) && strings.EqualFold(toks[j+1].Raw, "search_path"):
			stmt.HasSearchPath = true
			k := j + 2
			if k < len(toks) && (toks[k].Raw == "=" || toks[k].IsWord("TO")) {
				k++
			}
			var vals []string
			for k < len(toks) && !isFuncAttrKeyword(toks[k]) {
				vals = append(vals, toks[k].Raw)
				k++
			}
			stmt.SearchPathValue = strings.Join(vals, " ")
			j = k - 1
		case toks[j].IsWord("AS") && j+1 < len(toks) && (toks[j+1].Kind == TokDollarQuote || toks[j+1].Kind == TokString):
			stmt.Body = toks[j+1].Value
			stmt.BodyStartLine = toks[j+1].Line
			j++
		}
	}
	if stmt.Language == "plpgsql" && stmt.Body != "" {
		stmt.Executes = ExtractPLpgSQLExecutes(stmt.Body, stmt.BodyStartLine)
	}
	return stmt
}

func isFuncAttrKeyword(t Token) bool {
	return t.IsWord("AS") || t.IsWord("LANGUAGE") || t.IsWord("SECURITY") ||
		t.IsWord("IMMUTABLE") || t.IsWord("STABLE") || t.IsWord("VOLATILE") ||
		t.IsWord("STRICT") || t.IsWord("CALLED") || t.IsWord("RETURNS") ||
		t.IsWord("COST") || t.IsWord("ROWS") || t.IsWord("SET") || t.IsWord("PARALLEL")
}

func parseCreateView(toks []Token, i int) *CreateViewStmt {
	schema, name, qual, next := parseQualifiedName(toks, i)
	if name == "" {
		return nil
	}
	stmt := &CreateViewStmt{
		Schema:    schema,
		Name:      name,
		Qualified: qual,
		Line:      toks[0].Line,
	}
	for j := next; j < len(toks); j++ {
		if toks[j].IsWord("AS") {
			for k := j + 1; k+1 < len(toks); k++ {
				if toks[k].IsWord("SELECT") {
					// Skip optional DISTINCT
					m := k + 1
					if m < len(toks) && toks[m].IsWord("DISTINCT") {
						m++
					}
					if m < len(toks) && toks[m].Kind == TokStar {
						stmt.HasSelectStar = true
						stmt.SelectStarLine = toks[m].Line
						break
					}
				}
			}
			break
		}
	}
	return stmt
}

func parseCreateIndex(toks []Token, i int) *CreateIndexStmt {
	if i < len(toks) && toks[i].IsWord("CONCURRENTLY") {
		i++
	}
	ifNotExists := false
	if i+2 < len(toks) && toks[i].IsWord("IF") && toks[i+1].IsWord("NOT") && toks[i+2].IsWord("EXISTS") {
		ifNotExists = true
		i += 3
	}
	idxName := ""
	if i < len(toks) && isNameTok(toks[i]) && !toks[i].IsWord("ON") {
		idxName = toks[i].IdentValue()
		i++
	}
	tQual := ""
	for j := i; j < len(toks); j++ {
		if toks[j].IsWord("ON") {
			k := j + 1
			if k < len(toks) && toks[k].IsWord("ONLY") {
				k++
			}
			_, _, tQual, _ = parseQualifiedName(toks, k)
			break
		}
	}
	return &CreateIndexStmt{
		Name:           idxName,
		TableQualified: tQual,
		IfNotExists:    ifNotExists,
		Line:           toks[0].Line,
	}
}

func parseDelete(toks []Token) *DeleteStmt {
	i := 1
	if i < len(toks) && toks[i].IsWord("FROM") {
		i++
	}
	if i < len(toks) && toks[i].IsWord("ONLY") {
		i++
	}
	_, name, qual, next := parseQualifiedName(toks, i)
	if name == "" {
		return nil
	}
	hasWhere := false
	paren := 0
	for j := next; j < len(toks); j++ {
		if toks[j].Kind == TokLParen {
			paren++
		} else if toks[j].Kind == TokRParen && paren > 0 {
			paren--
		} else if paren == 0 && toks[j].IsWord("WHERE") {
			hasWhere = true
			break
		}
	}
	return &DeleteStmt{
		TableQualified: qual,
		HasWhere:       hasWhere,
		Line:           toks[0].Line,
	}
}

func parseUpdate(toks []Token) *UpdateStmt {
	i := 1
	if i < len(toks) && toks[i].IsWord("ONLY") {
		i++
	}
	_, name, qual, next := parseQualifiedName(toks, i)
	if name == "" {
		return nil
	}
	hasWhere := false
	paren := 0
	for j := next; j < len(toks); j++ {
		if toks[j].Kind == TokLParen {
			paren++
		} else if toks[j].Kind == TokRParen && paren > 0 {
			paren--
		} else if paren == 0 && toks[j].IsWord("WHERE") {
			hasWhere = true
			break
		}
	}
	return &UpdateStmt{
		TableQualified: qual,
		HasWhere:       hasWhere,
		Line:           toks[0].Line,
	}
}

func parseDo(toks []Token) *DoStmt {
	stmt := &DoStmt{Line: toks[0].Line}
	for i := 1; i < len(toks); i++ {
		if toks[i].Kind == TokDollarQuote || toks[i].Kind == TokString {
			stmt.Body = toks[i].Value
			stmt.BodyStartLine = toks[i].Line
			stmt.Executes = ExtractPLpgSQLExecutes(stmt.Body, stmt.BodyStartLine)
			break
		}
	}
	return stmt
}

// ExtractPLpgSQLExecutes scans a PL/pgSQL body using the real SQL lexer and
// extracts dynamic EXECUTE statements with exact source line numbers.
func ExtractPLpgSQLExecutes(body string, baseLine int) []DynamicExecute {
	toks, _ := lexWithBaseLine(body, baseLine)
	var out []DynamicExecute
	for i := 0; i < len(toks); i++ {
		if !toks[i].IsWord("EXECUTE") {
			continue
		}
		// Skip DDL/privilege forms like `GRANT EXECUTE ON FUNCTION ...` or `FOR EXECUTE PROCEDURE`
		if i > 0 && (toks[i-1].IsWord("GRANT") || toks[i-1].IsWord("REVOKE") || toks[i-1].IsWord("FOR") || toks[i-1].IsWord("ON")) {
			continue
		}
		// Collect expression tokens up to ';' or INTO/USING at paren depth 0.
		execLine := toks[i].Line
		hasConcat := false
		hasFormat := false
		formatSafe := true
		hasUsing := false
		var exprToks []Token
		paren := 0
		j := i + 1
		for ; j < len(toks); j++ {
			t := toks[j]
			if t.Kind == TokLParen {
				paren++
			} else if t.Kind == TokRParen && paren > 0 {
				paren--
			} else if paren == 0 && t.Kind == TokSemi {
				break
			} else if paren == 0 && t.IsWord("USING") {
				hasUsing = true
				// Continue to ';' so we skip the USING args cleanly.
				for j < len(toks) && toks[j].Kind != TokSemi {
					j++
				}
				break
			} else if paren == 0 && t.IsWord("INTO") {
				// Collect remaining clause checking for USING.
				for j < len(toks) && toks[j].Kind != TokSemi {
					if toks[j].IsWord("USING") {
						hasUsing = true
					}
					j++
				}
				break
			}
			if t.Kind == TokConcat {
				hasConcat = true
			}
			if t.IsWord("FORMAT") && j+1 < len(toks) && toks[j+1].Kind == TokLParen {
				hasFormat = true
				inner, _ := extractParenGroup(toks, j+1)
				if len(inner) > 0 && (inner[0].Kind == TokString || inner[0].Kind == TokDollarQuote) {
					if hasUnsafeFormatVerb(inner[0].Value) {
						formatSafe = false
					}
				} else {
					formatSafe = false
				}
			}
			exprToks = append(exprToks, t)
		}
		if hasConcat || (hasFormat && !formatSafe) {
			out = append(out, DynamicExecute{
				Line:       execLine,
				HasConcat:  hasConcat,
				HasFormat:  hasFormat,
				FormatSafe: formatSafe,
				HasUsing:   hasUsing,
				RawExpr:    joinTokenRaw(exprToks),
			})
		}
		i = j
	}
	return out
}

func hasUnsafeFormatVerb(tmpl string) bool {
	for i := 0; i < len(tmpl); i++ {
		if tmpl[i] != '%' {
			continue
		}
		if i+1 < len(tmpl) && tmpl[i+1] == '%' {
			i++
			continue
		}
		k := i + 1
		// Skip optional position `1$`, width/precision, or `-` flag.
		for k < len(tmpl) && (isDigit(tmpl[k]) || tmpl[k] == '$' || tmpl[k] == '-') {
			k++
		}
		if k < len(tmpl) && tmpl[k] == 's' {
			return true
		}
	}
	return false
}

func joinTokenRaw(toks []Token) string {
	var b strings.Builder
	for i, t := range toks {
		if i > 0 {
			b.WriteByte(' ')
		}
		b.WriteString(t.Raw)
	}
	return b.String()
}
