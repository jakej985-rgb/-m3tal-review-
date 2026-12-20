package slop

import (
	"go/ast"
	"go/token"
	"strconv"
	"strings"
)

// checkResourceClose reports http response bodies, sql.Rows and opened files
// that are never closed within the same function.
func (v *slopInspector) checkResourceClose(fn *ast.FuncDecl) {
	if fn.Body == nil {
		return
	}
	var respVars, rowsVars, fileVars []string
	returnedIdents := make(map[string]bool)
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.ReturnStmt:
			for _, res := range node.Results {
				if id, ok := res.(*ast.Ident); ok && id.Name != "_" {
					returnedIdents[id.Name] = true
				}
			}
		case *ast.AssignStmt:
			// Go resource-opening calls (http.Get/Do, db.Query, os.Open/Create) all
			// return `(resource, error)` when multi-valued on a single call RHS.
			multiReturn := len(node.Rhs) == 1 && len(node.Lhs) >= 2
			for i, e := range node.Rhs {
				call, ok := e.(*ast.CallExpr)
				if !ok || i >= len(node.Lhs) {
					continue
				}
				if !multiReturn {
					continue
				}
				name := callName(call)
				lhs, ok := node.Lhs[i].(*ast.Ident)
				if !ok || lhs.Name == "_" {
					continue
				}
				switch {
				case isHTTPDoCall(name):
					respVars = append(respVars, lhs.Name)
				case isSQLRowsCall(name):
					rowsVars = append(rowsVars, lhs.Name)
				case isFileOpenCall(name):
					fileVars = append(fileVars, lhs.Name)
				}
			}
		}
		return true
	})
	// A .Close() on any selector/ident counts as closing the variable it is
	// called on; collect closed base identifiers too.
	closedIdents := make(map[string]bool)
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		if call, ok := n.(*ast.CallExpr); ok {
			if sel, ok := call.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "Close" {
				base := baseIdent(sel.X)
				if base != "" {
					closedIdents[base] = true
				}
			}
		}
		return true
	})
	for _, name := range respVars {
		if !returnedIdents[name] && !closedIdents[name] && !closedIdents[name+".Body"] {
			v.addFindingPos(fn.Pos(), "HTTP response body is never closed", "Defer resp.Body.Close() immediately after checking the error.")
		}
	}
	for _, name := range rowsVars {
		if !returnedIdents[name] && !closedIdents[name] {
			v.addFindingPos(fn.Pos(), "sql.Rows is never closed", "Defer rows.Close() after checking the error.")
		}
	}
	for _, name := range fileVars {
		if !returnedIdents[name] && !closedIdents[name] {
			v.addFindingPos(fn.Pos(), "Opened file is never closed", "Defer file.Close() or use a helper that closes it.")
		}
	}
}

// checkDeferBeforeErrCheck detects deferring .Close() on a resource before checking if err != nil.
// If the call returns an error, the resource is nil and calling .Close() causes a panic on return.
func (v *slopInspector) checkDeferBeforeErrCheck(fn *ast.FuncDecl) {
	if fn.Body == nil {
		return
	}
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		block, ok := n.(*ast.BlockStmt)
		if !ok {
			return true
		}
		for i := 0; i < len(block.List)-1; i++ {
			assign, ok := block.List[i].(*ast.AssignStmt)
			if !ok || len(assign.Lhs) < 2 || len(assign.Rhs) != 1 {
				continue
			}
			call, ok := assign.Rhs[0].(*ast.CallExpr)
			if !ok {
				continue
			}
			name := callName(call)
			if !isHTTPDoCall(name) && !isFileOpenCall(name) && !isSQLRowsCall(name) {
				continue
			}

			resIdent, ok1 := assign.Lhs[0].(*ast.Ident)
			errIdent, ok2 := assign.Lhs[len(assign.Lhs)-1].(*ast.Ident)
			if !ok1 || !ok2 {
				continue
			}
			resName := resIdent.Name
			errName := errIdent.Name

			deferStmt, ok := block.List[i+1].(*ast.DeferStmt)
			if !ok || deferStmt.Call == nil {
				continue
			}
			sel, ok := deferStmt.Call.Fun.(*ast.SelectorExpr)
			if !ok || sel.Sel.Name != "Close" {
				continue
			}
			base := baseIdent(sel.X)
			if base != resName && base != resName+".Body" {
				continue
			}

			if i+2 < len(block.List) {
				if ifStmt, ok := block.List[i+2].(*ast.IfStmt); ok {
					if isErrCheck(ifStmt.Cond, errName) {
						v.addFindingPos(deferStmt.Pos(),
							"Resource closed with defer before checking error",
							"Check `if err != nil` before calling `defer "+base+".Close()`; a non-nil error leaves the resource nil and panics.")
					}
				}
			}
		}
		return true
	})
}

func isErrCheck(cond ast.Expr, errName string) bool {
	bin, ok := cond.(*ast.BinaryExpr)
	if !ok {
		return false
	}
	if bin.Op == token.NEQ || bin.Op == token.EQL {
		if id, ok := bin.X.(*ast.Ident); ok && id.Name == errName {
			if id2, ok := bin.Y.(*ast.Ident); ok && id2.Name == "nil" {
				return true
			}
		}
		if id, ok := bin.Y.(*ast.Ident); ok && id.Name == errName {
			if id2, ok := bin.X.(*ast.Ident); ok && id2.Name == "nil" {
				return true
			}
		}
	}
	return false
}

// checkWaitGroupAddInGo detects calling sync.WaitGroup.Add inside a spawned goroutine.
func (v *slopInspector) checkWaitGroupAddInGo(goStmt *ast.GoStmt) {
	if goStmt == nil || goStmt.Call == nil {
		return
	}
	ast.Inspect(goStmt.Call, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		if sel, ok := call.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "Add" {
			base := baseIdent(sel.X)
			baseLower := strings.ToLower(base)
			if strings.Contains(baseLower, "wg") || strings.Contains(baseLower, "waitgroup") {
				v.addFindingPos(call.Pos(),
					"sync.WaitGroup.Add called inside spawned goroutine",
					"Call wg.Add in the coordinator goroutine before `go` to prevent a race where wg.Wait() finishes before the goroutine starts.")
			}
		}
		return true
	})
}

func callName(call *ast.CallExpr) string {
	if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
		if id, ok := sel.X.(*ast.Ident); ok {
			return id.Name + "." + sel.Sel.Name
		}
		return sel.Sel.Name
	}
	return ""
}

func baseIdent(e ast.Expr) string {
	switch x := e.(type) {
	case *ast.Ident:
		return x.Name
	case *ast.SelectorExpr:
		if id, ok := x.X.(*ast.Ident); ok {
			return id.Name + "." + x.Sel.Name
		}
		return x.Sel.Name
	}
	return ""
}

func isHTTPDoCall(name string) bool {
	i := strings.LastIndex(name, ".")
	if i < 0 {
		return false
	}
	recv := strings.ToLower(name[:i])
	method := name[i+1:]
	if method == "Do" {
		return recv == "http" || strings.Contains(recv, "client") || recv == "c" || recv == "hc"
	}
	switch method {
	case "Get", "Post", "PostForm", "Head":
		return recv == "http" || strings.Contains(recv, "client")
	}
	return false
}

func isSQLRowsCall(name string) bool {
	i := strings.LastIndex(name, ".")
	if i < 0 {
		return false
	}
	// Note: QueryRow / QueryRowContext return *sql.Row, which has no Close() method.
	switch name[i+1:] {
	case "Query", "QueryContext":
		return true
	}
	return false
}

func isFileOpenCall(name string) bool {
	i := strings.LastIndex(name, ".")
	if i < 0 {
		return false
	}
	if name[:i] != "os" {
		return false
	}
	switch name[i+1:] {
	case "Open", "Create", "OpenFile", "CreateTemp":
		return true
	}
	return false
}

func exprLooksLikeString(e ast.Expr, stringVars map[string]bool) bool {
	switch x := e.(type) {
	case *ast.BasicLit:
		return x.Kind == token.STRING
	case *ast.Ident:
		return stringVars[x.Name]
	case *ast.BinaryExpr:
		if x.Op == token.ADD {
			return exprLooksLikeString(x.X, stringVars) || exprLooksLikeString(x.Y, stringVars)
		}
	case *ast.CallExpr:
		if id, ok := x.Fun.(*ast.Ident); ok && id.Name == "string" {
			return true
		}
		cn := callName(x)
		if strings.HasPrefix(cn, "fmt.Sprint") || strings.HasPrefix(cn, "strings.") ||
			strings.HasPrefix(cn, "strconv.Format") || strings.HasPrefix(cn, "strconv.Itoa") ||
			strings.HasPrefix(cn, "strconv.Quote") || strings.HasPrefix(cn, "filepath.") {
			return true
		}
	case *ast.ParenExpr:
		return exprLooksLikeString(x.X, stringVars)
	}
	return false
}

// collectStringVars identifies local/file variables initialized with string
// expressions or `var s string` so integer `sum += n` loops are not flagged.
func (v *slopInspector) collectStringVars() map[string]bool {
	stringVars := make(map[string]bool)
	var root ast.Node
	if len(v.stack) > 0 {
		root = v.stack[0]
	} else if fn := v.enclosingFuncDecl(); fn != nil {
		root = fn
	}
	if root == nil {
		return stringVars
	}
	ast.Inspect(root, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.ValueSpec:
			isStrType := false
			if id, ok := node.Type.(*ast.Ident); ok && id.Name == "string" {
				isStrType = true
			}
			for i, name := range node.Names {
				if isStrType || (i < len(node.Values) && exprLooksLikeString(node.Values[i], stringVars)) {
					stringVars[name.Name] = true
				}
			}
		case *ast.Field:
			if id, ok := node.Type.(*ast.Ident); ok && id.Name == "string" {
				for _, name := range node.Names {
					stringVars[name.Name] = true
				}
			}
		case *ast.AssignStmt:
			if node.Tok == token.DEFINE || node.Tok == token.ASSIGN {
				for i, rhs := range node.Rhs {
					if i < len(node.Lhs) {
						if id, ok := node.Lhs[i].(*ast.Ident); ok && exprLooksLikeString(rhs, stringVars) {
							stringVars[id.Name] = true
						}
					}
				}
			}
		}
		return true
	})
	return stringVars
}

// checkStringConcatLoop reports `s += ...` inside a for/range loop when s/RHS is a string.
func (v *slopInspector) checkStringConcatLoop(stmt ast.Stmt) {
	var body *ast.BlockStmt
	switch s := stmt.(type) {
	case *ast.ForStmt:
		body = s.Body
	case *ast.RangeStmt:
		body = s.Body
	default:
		return
	}
	if body == nil {
		return
	}
	stringVars := v.collectStringVars()
	found := false
	ast.Inspect(body, func(n ast.Node) bool {
		if found {
			return false
		}
		if as, ok := n.(*ast.AssignStmt); ok && as.Tok == token.ADD_ASSIGN {
			if len(as.Lhs) > 0 && len(as.Rhs) > 0 {
				if lhs, ok := as.Lhs[0].(*ast.Ident); ok {
					if stringVars[lhs.Name] || exprLooksLikeString(as.Rhs[0], stringVars) {
						found = true
					}
				}
			}
		}
		return true
	})
	if found {
		line := v.fset.Position(stmt.Pos()).Line
		if v.lineMap[line] {
			v.addFinding(line, "String concatenation inside a loop", "Use strings.Builder or strings.Join to avoid quadratic allocation.")
		}
	}
}

// checkMustCompileFunc reports regexp.MustCompile calls inside functions
// (they recompile on every call; hoist to package level).
func (v *slopInspector) checkMustCompile(call *ast.CallExpr) {
	if !strings.Contains(callName(call), "MustCompile") {
		return
	}
	line := v.fset.Position(call.Pos()).Line
	if v.lineMap[line] {
		v.addFinding(line, "regexp.MustCompile inside a function", "Hoist the compiled regexp to package level to avoid recompiling per call.")
	}
}

// checkIgnoredErrorCall reports expression statements that discard error
// returns from well-known fallible APIs.
func (v *slopInspector) checkIgnoredErrorCall(stmt *ast.ExprStmt) {
	call, ok := stmt.X.(*ast.CallExpr)
	if !ok {
		return
	}
	name := callName(call)
	if name == "" {
		return
	}
	base := name
	if i := strings.LastIndex(base, "."); i >= 0 {
		base = base[i+1:]
	}
	switch base {
	case "Unmarshal", "Decode", "Atoi", "ParseInt", "ParseFloat", "ParseBool", "ParseUint", "Sscanf", "Fscanf", "Scan", "Scanln":
		line := v.fset.Position(stmt.Pos()).Line
		if v.lineMap[line] {
			v.addFinding(line, "Error return ignored on "+name+"()", "Check and handle the returned error explicitly.")
		}
	}
}

// checkUncheckedAssert reports bare type assertions whose result is discarded.
func (v *slopInspector) checkUncheckedAssert(stmt *ast.ExprStmt) {
	if _, ok := stmt.X.(*ast.TypeAssertExpr); ok {
		line := v.fset.Position(stmt.Pos()).Line
		if v.lineMap[line] {
			v.addFinding(line, "Unchecked type assertion", "Use the two-value form and handle the ok result.")
		}
	}
}

// checkDivBeforeMul reports `a / b * c` which loses precision; suggest
// `(a * c) / b` ordering when safe.
func (v *slopInspector) checkDivBeforeMul(expr *ast.BinaryExpr) {
	if expr.Op != token.MUL {
		return
	}
	left, ok := expr.X.(*ast.BinaryExpr)
	if !ok || left.Op != token.QUO {
		return
	}
	line := v.fset.Position(expr.Pos()).Line
	if v.lineMap[line] {
		v.addFinding(line, "Division before multiplication", "Reorder to (a * c) / b to reduce integer precision loss.")
	}
}

// checkDeferInLoop reports defer statements inside loop bodies.
func (v *slopInspector) checkDeferInLoop(stmt ast.Stmt) {
	var body *ast.BlockStmt
	switch s := stmt.(type) {
	case *ast.ForStmt:
		body = s.Body
	case *ast.RangeStmt:
		body = s.Body
	default:
		return
	}
	if body == nil {
		return
	}
	found := false
	ast.Inspect(body, func(n ast.Node) bool {
		if found {
			return false
		}
		if _, ok := n.(*ast.DeferStmt); ok {
			found = true
		}
		return true
	})
	if found {
		line := v.fset.Position(stmt.Pos()).Line
		if v.lineMap[line] {
			v.addFinding(line, "defer inside a loop", "Defers accumulate until function return; restructure to bound resource lifetime.")
		}
	}
}

// checkSleepInCode reports time.Sleep calls in non-test Go files.
func (v *slopInspector) checkSleep(call *ast.CallExpr) {
	if !strings.HasSuffix(v.file, "_test.go") && callName(call) == "Sleep" {
		line := v.fset.Position(call.Pos()).Line
		if v.lineMap[line] {
			v.addFinding(line, "time.Sleep in production code", "Avoid sleeps for synchronization; use channels, contexts or timers.")
		}
	}
}

// checkInitFunc reports init() functions with substantial bodies.
func (v *slopInspector) checkInitFunc(fn *ast.FuncDecl) {
	if fn.Recv != nil || fn.Name.Name != "init" || fn.Body == nil {
		return
	}
	stmts := len(fn.Body.List)
	if stmts < 3 {
		return
	}
	line := v.fset.Position(fn.Pos()).Line
	if v.lineMap[line] {
		v.addFinding(line, "init() with substantial body", "Prefer explicit initialization; init() runs implicitly and is hard to test.")
	}
}

// checkFatalOutsideMain reports os.Exit/log.Fatal in functions other than main.
func (v *slopInspector) checkFatalOutsideMain(fn *ast.FuncDecl, call *ast.CallExpr) {
	if fn.Name.Name == "main" || strings.Contains(v.file, "/cmd/") {
		return
	}
	name := callName(call)
	if name != "Exit" && name != "Fatal" && name != "Fatalf" && name != "Fatalln" {
		return
	}
	line := v.fset.Position(call.Pos()).Line
	if v.lineMap[line] {
		v.addFinding(line, "Process-exiting call outside main()", "Return an error instead of exiting the host process from library code.")
	}
}

// checkCyclomatic reports functions with high branch density.
func (v *slopInspector) checkCyclomatic(fn *ast.FuncDecl) {
	if fn.Body == nil {
		return
	}
	branches := 0
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.IfStmt, *ast.ForStmt, *ast.RangeStmt, *ast.CaseClause, *ast.CommClause:
			branches++
		case *ast.BinaryExpr:
			if n.Op == token.LAND || n.Op == token.LOR {
				branches++
			}
		}
		return true
	})
	if branches > 15 {
		line := v.fset.Position(fn.Pos()).Line
		if v.lineMap[line] {
			v.addFinding(line, "Function has high branch complexity ("+strconv.Itoa(branches)+" branches)", "Consider splitting into smaller functions or a lookup table.")
		}
	}
}

func (v *slopInspector) addFindingPos(pos token.Pos, message, remediation string) {
	line := v.fset.Position(pos).Line
	if v.lineMap[line] {
		v.addFinding(line, message, remediation)
	}
}

// checkTypedNilError detects functions returning a concrete pointer variable
// as an error interface, which results in a typed nil (err != nil evaluates to true).
func (v *slopInspector) checkTypedNilError(fn *ast.FuncDecl) {
	if fn == nil || fn.Type == nil || fn.Type.Results == nil || fn.Body == nil {
		return
	}
	errorIndices := make(map[int]bool)
	slot := 0
	for _, field := range fn.Type.Results.List {
		count := len(field.Names)
		if count == 0 {
			count = 1
		}
		if id, ok := field.Type.(*ast.Ident); ok && id.Name == "error" {
			for s := 0; s < count; s++ {
				errorIndices[slot+s] = true
			}
		}
		slot += count
	}
	if len(errorIndices) == 0 {
		return
	}

	pointerVars := make(map[string]bool)
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		if _, ok := n.(*ast.FuncLit); ok {
			return false
		}
		switch stmt := n.(type) {
		case *ast.DeclStmt:
			if gen, ok := stmt.Decl.(*ast.GenDecl); ok && gen.Tok == token.VAR {
				for _, spec := range gen.Specs {
					if vspec, ok := spec.(*ast.ValueSpec); ok {
						if _, ok := vspec.Type.(*ast.StarExpr); ok {
							for _, name := range vspec.Names {
								pointerVars[name.Name] = true
							}
						}
					}
				}
			}
		case *ast.AssignStmt:
			for i, rhs := range stmt.Rhs {
				if call, ok := rhs.(*ast.CallExpr); ok {
					if _, ok := call.Fun.(*ast.StarExpr); ok && i < len(stmt.Lhs) {
						if id, ok := stmt.Lhs[i].(*ast.Ident); ok {
							pointerVars[id.Name] = true
						}
					}
				}
			}
		}
		return true
	})

	if len(pointerVars) == 0 {
		return
	}

	ast.Inspect(fn.Body, func(n ast.Node) bool {
		if _, ok := n.(*ast.FuncLit); ok {
			return false // Do not inspect return statements inside inner closures
		}
		ret, ok := n.(*ast.ReturnStmt)
		if !ok {
			return true
		}
		for i, res := range ret.Results {
			if !errorIndices[i] {
				continue
			}
			if id, ok := res.(*ast.Ident); ok && pointerVars[id.Name] {
				if isGuardedNonNil(fn.Body, ret, id.Name) {
					continue
				}
				v.addFindingPos(ret.Pos(),
					"Concrete pointer returned as error interface",
					"Returning a concrete pointer variable as an error interface creates a typed-nil trap where `err != nil` evaluates to true; return nil explicitly or declare the variable as error.")
			}
		}
		return true
	})
}

func isNodeDescendant(root, target ast.Node) bool {
	if root == nil || target == nil {
		return false
	}
	found := false
	ast.Inspect(root, func(n ast.Node) bool {
		if n == target {
			found = true
			return false
		}
		return !found
	})
	return found
}

func isVarNotNilCond(cond ast.Expr, varName string) bool {
	if bin, ok := cond.(*ast.BinaryExpr); ok {
		if bin.Op == token.NEQ {
			if id, ok := bin.X.(*ast.Ident); ok && id.Name == varName {
				if id2, ok := bin.Y.(*ast.Ident); ok && id2.Name == "nil" {
					return true
				}
			}
			if id, ok := bin.Y.(*ast.Ident); ok && id.Name == varName {
				if id2, ok := bin.X.(*ast.Ident); ok && id2.Name == "nil" {
					return true
				}
			}
		}
		if bin.Op == token.LAND {
			return isVarNotNilCond(bin.X, varName) || isVarNotNilCond(bin.Y, varName)
		}
	}
	return false
}

func isVarNilCond(cond ast.Expr, varName string) bool {
	if bin, ok := cond.(*ast.BinaryExpr); ok {
		if bin.Op == token.EQL {
			if id, ok := bin.X.(*ast.Ident); ok && id.Name == varName {
				if id2, ok := bin.Y.(*ast.Ident); ok && id2.Name == "nil" {
					return true
				}
			}
			if id, ok := bin.Y.(*ast.Ident); ok && id.Name == varName {
				if id2, ok := bin.X.(*ast.Ident); ok && id2.Name == "nil" {
					return true
				}
			}
		}
	}
	return false
}

func blockExits(b *ast.BlockStmt) bool {
	if b == nil || len(b.List) == 0 {
		return false
	}
	last := b.List[len(b.List)-1]
	switch last.(type) {
	case *ast.ReturnStmt:
		return true
	}
	return false
}

func isGuardedNonNil(body *ast.BlockStmt, targetRet *ast.ReturnStmt, varName string) bool {
	var checkBlock func(b *ast.BlockStmt, guardedInParent bool) bool
	checkBlock = func(b *ast.BlockStmt, guardedInParent bool) bool {
		if b == nil {
			return false
		}
		guardedInCurrent := guardedInParent
		for _, stmt := range b.List {
			if stmt == targetRet {
				return guardedInCurrent
			}

			if ifStmt, ok := stmt.(*ast.IfStmt); ok {
				if isNodeDescendant(ifStmt.Body, targetRet) {
					isNonNilBranch := isVarNotNilCond(ifStmt.Cond, varName)
					return checkBlock(ifStmt.Body, guardedInCurrent || isNonNilBranch)
				}
				if ifStmt.Else != nil && isNodeDescendant(ifStmt.Else, targetRet) {
					isNilBranch := isVarNilCond(ifStmt.Cond, varName)
					if elseBlock, ok := ifStmt.Else.(*ast.BlockStmt); ok {
						return checkBlock(elseBlock, guardedInCurrent || isNilBranch)
					}
				}
				if isVarNilCond(ifStmt.Cond, varName) && blockExits(ifStmt.Body) {
					guardedInCurrent = true
				}
			} else if forStmt, ok := stmt.(*ast.ForStmt); ok {
				if isNodeDescendant(forStmt.Body, targetRet) {
					return checkBlock(forStmt.Body, guardedInCurrent)
				}
			} else if rangeStmt, ok := stmt.(*ast.RangeStmt); ok {
				if isNodeDescendant(rangeStmt.Body, targetRet) {
					return checkBlock(rangeStmt.Body, guardedInCurrent)
				}
			} else if blockStmt, ok := stmt.(*ast.BlockStmt); ok {
				if isNodeDescendant(blockStmt, targetRet) {
					return checkBlock(blockStmt, guardedInCurrent)
				}
			}
		}
		return false
	}
	return checkBlock(body, false)
}

func isCloningExpr(expr ast.Expr) bool {
	switch e := expr.(type) {
	case *ast.CallExpr:
		name := callName(e)
		switch name {
		case "bytes.Clone", "strings.Clone", "slices.Clone":
			return true
		case "append":
			return true
		}
	}
	return false
}

func isLongLivedStoreTarget(expr ast.Expr) bool {
	if _, ok := expr.(*ast.SelectorExpr); ok {
		return true // struct field (e.g. s.cache, c.store)
	}
	if id, ok := expr.(*ast.Ident); ok {
		lower := strings.ToLower(id.Name)
		keywords := []string{"cache", "store", "storage", "registry", "pool", "session", "persist", "history", "items", "entries", "records", "table", "index"}
		for _, kw := range keywords {
			if strings.Contains(lower, kw) {
				return true
			}
		}
	}
	return false
}

// checkSubsliceRetention detects storing subslices directly in maps or long-lived state,
// which pins large backing buffers in memory and causes memory leaks.
func (v *slopInspector) checkSubsliceRetention(fn *ast.FuncDecl) {
	if fn == nil || fn.Body == nil {
		return
	}
	subsliceVars := make(map[string]bool)
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.AssignStmt:
			for i, rhs := range node.Rhs {
				if i >= len(node.Lhs) {
					continue
				}
				lhsId, isId := node.Lhs[i].(*ast.Ident)
				if !isId {
					continue
				}
				if _, ok := rhs.(*ast.SliceExpr); ok {
					subsliceVars[lhsId.Name] = true
				} else if isCloningExpr(rhs) {
					delete(subsliceVars, lhsId.Name)
				}
			}
			// Check assignment to map index
			if len(node.Lhs) == 1 && len(node.Rhs) == 1 {
				if idxExpr, ok := node.Lhs[0].(*ast.IndexExpr); ok {
					if isLongLivedStoreTarget(idxExpr.X) && !isCloningExpr(node.Rhs[0]) {
						isSub := false
						if _, ok := node.Rhs[0].(*ast.SliceExpr); ok {
							isSub = true
						} else if id, ok := node.Rhs[0].(*ast.Ident); ok && subsliceVars[id.Name] {
							isSub = true
						}
						if isSub {
							v.addFindingPos(node.Pos(),
								"Subslice stored directly in map retains underlying allocation buffer",
								"Copy the subslice data with append([]byte(nil), sub...) or strings.Clone to prevent memory buffer pinning leaks.")
						}
					}
				}
			}
		case *ast.CallExpr:
			if callName(node) == "copy" && len(node.Args) > 0 {
				if id, ok := node.Args[0].(*ast.Ident); ok {
					delete(subsliceVars, id.Name)
				}
			}
		}
		return true
	})
}

// checkSyncPoolDirtyState detects putting struct pointers into sync.Pool
// without resetting modified fields or re-initializing with zero value.
func (v *slopInspector) checkSyncPoolDirtyState(fn *ast.FuncDecl) {
	if fn == nil || fn.Body == nil {
		return
	}
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok || sel.Sel.Name != "Put" || len(call.Args) != 1 {
			return true
		}
		if !strings.Contains(strings.ToLower(baseIdent(sel.X)), "pool") {
			return true
		}
		isDeferred := false
		for _, stmt := range fn.Body.List {
			if def, ok := stmt.(*ast.DeferStmt); ok && def.Call == call {
				isDeferred = true
				break
			}
		}
		if isDeferred {
			v.addFindingPos(call.Pos(),
				"Deferred sync.Pool.Put retains dirty struct state across recycled instances",
				"Reset struct fields or re-initialize with zero value before returning instances to sync.Pool to prevent privilege escalation and state leaks.")
		}
		return true
	})
}

// checkSliceAliasingReturn detects methods returning internal slice fields directly,
// which leaks internal slice headers and allows callers to mutate internal state.
func (v *slopInspector) checkSliceAliasingReturn(fn *ast.FuncDecl) {
	if fn == nil || fn.Recv == nil || len(fn.Recv.List) == 0 || fn.Type == nil || fn.Type.Results == nil || fn.Body == nil {
		return
	}
	returnsSlice := false
	for _, field := range fn.Type.Results.List {
		if _, ok := field.Type.(*ast.ArrayType); ok {
			returnsSlice = true
			break
		}
	}
	if !returnsSlice {
		return
	}
	recvName := ""
	if len(fn.Recv.List[0].Names) > 0 {
		recvName = fn.Recv.List[0].Names[0].Name
	}
	if recvName == "" {
		return
	}

	ast.Inspect(fn.Body, func(n ast.Node) bool {
		ret, ok := n.(*ast.ReturnStmt)
		if !ok {
			return true
		}
		for _, res := range ret.Results {
			if sel, ok := res.(*ast.SelectorExpr); ok {
				if id, ok := sel.X.(*ast.Ident); ok && id.Name == recvName {
					v.addFindingPos(ret.Pos(),
						"Method returns internal slice field directly (slice aliasing hazard)",
						"Return a defensive copy (e.g. slices.Clone or make+copy) to prevent callers from corrupting internal slice state.")
				}
			}
		}
		return true
	})
}

// checkStatefulHasherInMethod detects methods using shared struct hash.Hash fields
// without visible synchronization.
func (v *slopInspector) checkStatefulHasherInMethod(fn *ast.FuncDecl) {
	if fn == nil || fn.Recv == nil || len(fn.Recv.List) == 0 || fn.Body == nil {
		return
	}
	recvName := ""
	if len(fn.Recv.List[0].Names) > 0 {
		recvName = fn.Recv.List[0].Names[0].Name
	}
	if recvName == "" {
		return
	}
	hasHasherReset := false
	var resetPos token.Pos
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		if sel, ok := call.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "Reset" {
			if innerSel, ok := sel.X.(*ast.SelectorExpr); ok {
				if id, ok := innerSel.X.(*ast.Ident); ok && id.Name == recvName {
					nameLower := strings.ToLower(innerSel.Sel.Name)
					if strings.Contains(nameLower, "hash") || strings.Contains(nameLower, "sha") || strings.Contains(nameLower, "md5") {
						hasHasherReset = true
						resetPos = call.Pos()
					}
				}
			}
		}
		return true
	})
	if hasHasherReset {
		v.addFindingPos(resetPos,
			"Stateful hash.Hash field reset and reused in method without synchronization",
			"hash.Hash is not thread-safe; instantiate a local hasher per call (e.g. h := sha256.New()) or guard with a mutex.")
	}
}

// enclosingFuncDecl returns the innermost function declaration on the
// inspector's ancestor stack, or nil at package level.
func (v *slopInspector) enclosingFuncDecl() *ast.FuncDecl {
	for i := len(v.stack) - 1; i >= 0; i-- {
		if fn, ok := v.stack[i].(*ast.FuncDecl); ok {
			return fn
		}
	}
	return nil
}
