package security

import (
	"go/ast"
	"go/parser"
	"go/token"
	"strconv"
	"strings"
)

var integerTypeNames = map[string]bool{
	"int": true, "int8": true, "int16": true, "int32": true, "int64": true,
	"uint": true, "uint8": true, "uint16": true, "uint32": true, "uint64": true,
	"uintptr": true, "byte": true, "rune": true,
}

// safeGoSQLPragmaLines returns relative line numbers where a Go query call uses
// fmt.Sprintf only to insert type-proven integer values into a PRAGMA statement.
// Any parse failure, unknown variable type, non-integer format verb, or
// non-PRAGMA statement leaves the line unmarked so the normal finding applies.
func safeGoSQLPragmaLines(filename, source string) map[int]bool {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, filename, source, 0)
	if err != nil {
		return nil
	}
	safe := make(map[int]bool)
	ast.Inspect(file, func(node ast.Node) bool {
		fn, ok := node.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			return true
		}
		intVars := functionIntegerVars(fn)
		ast.Inspect(fn.Body, func(child ast.Node) bool {
			call, ok := child.(*ast.CallExpr)
			if !ok || !isSafeGoPragmaQueryCall(call, intVars) {
				return true
			}
			start := fset.Position(call.Pos()).Line
			end := fset.Position(call.End()).Line
			for line := start; line <= end; line++ {
				safe[line] = true
			}
			return true
		})
		return false
	})
	return safe
}

type intVarStats struct {
	total   int
	intDecl int
	other   int
}

func functionIntegerVars(fn *ast.FuncDecl) map[string]bool {
	stats := make(map[string]intVarStats)
	add := func(name string, isInt bool) {
		if name == "" || name == "_" {
			return
		}
		s := stats[name]
		s.total++
		if isInt {
			s.intDecl++
		} else {
			s.other++
		}
		stats[name] = s
	}
	addFieldList := func(fields *ast.FieldList) {
		if fields == nil {
			return
		}
		for _, field := range fields.List {
			isInt := isIntegerTypeExpr(field.Type)
			for _, name := range field.Names {
				add(name.Name, isInt)
			}
		}
	}
	addFieldList(fn.Type.Params)
	if fn.Body == nil {
		return nil
	}
	ast.Inspect(fn.Body, func(node ast.Node) bool {
		switch n := node.(type) {
		case *ast.DeclStmt:
			gen, ok := n.Decl.(*ast.GenDecl)
			if !ok || gen.Tok != token.VAR {
				return true
			}
			for _, spec := range gen.Specs {
				value, ok := spec.(*ast.ValueSpec)
				if !ok {
					continue
				}
				isInt := isIntegerTypeExpr(value.Type)
				for _, name := range value.Names {
					add(name.Name, isInt)
				}
			}
		case *ast.AssignStmt:
			if n.Tok != token.DEFINE {
				return true
			}
			for _, lhs := range n.Lhs {
				if id, ok := lhs.(*ast.Ident); ok {
					add(id.Name, false)
				}
			}
		}
		return true
	})
	intVars := make(map[string]bool)
	for name, s := range stats {
		if s.total == 1 && s.intDecl == 1 && s.other == 0 {
			intVars[name] = true
		}
	}
	return intVars
}

func isIntegerTypeExpr(expr ast.Expr) bool {
	id, ok := expr.(*ast.Ident)
	return ok && integerTypeNames[id.Name]
}

func isSafeGoPragmaQueryCall(call *ast.CallExpr, intVars map[string]bool) bool {
	selector, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	argIndex, ok := sqlQueryArgIndex(selector.Sel.Name)
	if !ok || argIndex >= len(call.Args) {
		return false
	}
	sprintf, ok := unwrapExprParens(call.Args[argIndex]).(*ast.CallExpr)
	if !ok {
		return false
	}
	formatSelector, ok := sprintf.Fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	pkg, ok := formatSelector.X.(*ast.Ident)
	if !ok || pkg.Name != "fmt" || formatSelector.Sel.Name != "Sprintf" || len(sprintf.Args) == 0 {
		return false
	}
	literal, ok := sprintf.Args[0].(*ast.BasicLit)
	if !ok || literal.Kind != token.STRING {
		return false
	}
	format, err := strconv.Unquote(literal.Value)
	if err != nil || !isSafeIntegerPragmaFormat(format, len(sprintf.Args)-1) {
		return false
	}
	for _, arg := range sprintf.Args[1:] {
		if !isProvenIntegerArg(arg, intVars) {
			return false
		}
	}
	return true
}

func sqlQueryArgIndex(method string) (int, bool) {
	switch method {
	case "Query", "QueryRow", "Exec", "Prepare":
		return 0, true
	case "QueryContext", "QueryRowContext", "ExecContext", "PrepareContext":
		return 1, true
	default:
		return 0, false
	}
}

func isSafeIntegerPragmaFormat(format string, argCount int) bool {
	trimmed := strings.TrimSpace(format)
	if len(trimmed) < len("PRAGMA ") || !strings.EqualFold(trimmed[:len("PRAGMA ")], "PRAGMA ") {
		return false
	}
	verbs := 0
	for i := 0; i < len(format); i++ {
		if format[i] != '%' {
			continue
		}
		if i+1 >= len(format) {
			return false
		}
		switch format[i+1] {
		case '%':
			i++
		case 'd':
			verbs++
			i++
		default:
			return false
		}
	}
	return verbs == argCount
}

func isProvenIntegerArg(expr ast.Expr, intVars map[string]bool) bool {
	switch e := unwrapExprParens(expr).(type) {
	case *ast.BasicLit:
		return e.Kind == token.INT
	case *ast.Ident:
		return intVars[e.Name]
	case *ast.UnaryExpr:
		return (e.Op == token.ADD || e.Op == token.SUB) && isProvenIntegerArg(e.X, intVars)
	case *ast.BinaryExpr:
		switch e.Op {
		case token.ADD, token.SUB, token.MUL, token.QUO, token.REM,
			token.AND, token.OR, token.XOR, token.AND_NOT, token.SHL, token.SHR:
			return isProvenIntegerArg(e.X, intVars) && isProvenIntegerArg(e.Y, intVars)
		}
	}
	return false
}

func unwrapExprParens(expr ast.Expr) ast.Expr {
	for {
		paren, ok := expr.(*ast.ParenExpr)
		if !ok {
			return expr
		}
		expr = paren.X
	}
}
