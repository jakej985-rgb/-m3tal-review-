package sqlast

import "strings"

// FileModel captures the parsed AST and semantic facts for a single SQL file.
type FileModel struct {
	Path        string
	Statements  []Statement
	Diagnostics []Diagnostic

	// Semantic facts
	CreatedTables   []*CreateTableStmt
	AlteredTables   map[string]*AlterTableStmt
	RLSEnabled      map[string]bool
	RLSDisabled     map[string]*AlterTableStmt
	PoliciesByTable map[string][]*CreatePolicyStmt
	AllPolicies     []*CreatePolicyStmt
	Functions       []*CreateFunctionStmt
	Views           []*CreateViewStmt
	Indexes         []*CreateIndexStmt
	Grants          []*GrantStmt
	DropTables      []*DropTableStmt
	Truncates       []*TruncateStmt
	Deletes         []*DeleteStmt
	Updates         []*UpdateStmt
	DoBlocks        []*DoStmt
	DroppedPolicies map[string]bool // key: "table::policy"
}

// CanonicalTable normalizes an unqualified table name to "public.<name>" for
// RLS/policy correlation while keeping explicit schemas intact.
func CanonicalTable(qualified string) string {
	q := strings.ToLower(strings.TrimSpace(qualified))
	if q == "" {
		return ""
	}
	if !strings.Contains(q, ".") {
		return "public." + q
	}
	return q
}

// AnalyzeFile lexes, parses, and builds a semantic FileModel for content.
func AnalyzeFile(path, content string) *FileModel {
	tokens, diags := Lex(content)
	stmts := Parse(tokens)
	m := &FileModel{
		Path:            path,
		Statements:      stmts,
		Diagnostics:     diags,
		AlteredTables:   make(map[string]*AlterTableStmt),
		RLSEnabled:      make(map[string]bool),
		RLSDisabled:     make(map[string]*AlterTableStmt),
		PoliciesByTable: make(map[string][]*CreatePolicyStmt),
		DroppedPolicies: make(map[string]bool),
	}

	for _, stmt := range stmts {
		switch s := stmt.(type) {
		case *CreateTableStmt:
			m.CreatedTables = append(m.CreatedTables, s)
		case *AlterTableStmt:
			key := CanonicalTable(s.Qualified)
			m.AlteredTables[key] = s
			if s.EnableRLS {
				m.RLSEnabled[key] = true
				delete(m.RLSDisabled, key)
			}
			if s.DisableRLS {
				m.RLSDisabled[key] = s
				m.RLSEnabled[key] = false
			}
		case *DropPolicyStmt:
			key := CanonicalTable(s.TableQualified) + "::" + strings.ToLower(s.Name)
			m.DroppedPolicies[key] = true
		case *CreatePolicyStmt:
			key := CanonicalTable(s.TableQualified)
			m.PoliciesByTable[key] = append(m.PoliciesByTable[key], s)
			m.AllPolicies = append(m.AllPolicies, s)
		case *CreateFunctionStmt:
			m.Functions = append(m.Functions, s)
		case *CreateViewStmt:
			m.Views = append(m.Views, s)
		case *CreateIndexStmt:
			m.Indexes = append(m.Indexes, s)
		case *GrantStmt:
			m.Grants = append(m.Grants, s)
		case *DropTableStmt:
			m.DropTables = append(m.DropTables, s)
		case *TruncateStmt:
			m.Truncates = append(m.Truncates, s)
		case *DeleteStmt:
			m.Deletes = append(m.Deletes, s)
		case *UpdateStmt:
			m.Updates = append(m.Updates, s)
		case *DoStmt:
			m.DoBlocks = append(m.DoBlocks, s)
		}
	}
	return m
}

// IsSupabaseOrRLSMigration reports whether the file path or content indicates
// a PostgreSQL/Supabase migration context where RLS checks apply cleanly
// without spamming generic ANSI SQL/SQLite seed scripts.
func (m *FileModel) IsSupabaseOrRLSMigration() bool {
	p := strings.ToLower(strings.ReplaceAll(m.Path, "\\", "/"))
	if strings.Contains(p, "/migrations/") || strings.HasPrefix(p, "migrations/") || strings.Contains(p, "supabase/") {
		return true
	}
	if len(m.RLSEnabled) > 0 || len(m.RLSDisabled) > 0 || len(m.AllPolicies) > 0 {
		return true
	}
	return false
}
