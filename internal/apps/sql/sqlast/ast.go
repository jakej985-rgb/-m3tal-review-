package sqlast

// Statement is implemented by every parsed top-level SQL AST node.
type Statement interface {
	StmtLine() int
	stmtNode()
}

// CreateTableStmt models CREATE [TEMP|TEMPORARY|UNLOGGED] TABLE ...
type CreateTableStmt struct {
	Schema      string
	Name        string
	Qualified   string // lower-cased schema.name (defaults schema to "public" when omitted? no, "" if omitted)
	IfNotExists bool
	IsTemp      bool
	Line        int
}

func (s *CreateTableStmt) StmtLine() int { return s.Line }
func (*CreateTableStmt) stmtNode()       {}

// AlterTableStmt models ALTER TABLE ...
type AlterTableStmt struct {
	Schema     string
	Name       string
	Qualified  string
	EnableRLS  bool
	DisableRLS bool
	ForceRLS   bool
	Line       int
}

func (s *AlterTableStmt) StmtLine() int { return s.Line }
func (*AlterTableStmt) stmtNode()       {}

// CreatePolicyStmt models CREATE POLICY <name> ON <table> ...
type CreatePolicyStmt struct {
	Name           string
	TableSchema    string
	TableName      string
	TableQualified string
	Command        string // ALL, SELECT, INSERT, UPDATE, DELETE
	Roles          []string
	HasUsing       bool
	UsingExpr      string
	UsingIsTrue    bool
	HasCheck       bool
	CheckExpr      string
	CheckIsTrue    bool
	Line           int
}

func (s *CreatePolicyStmt) StmtLine() int { return s.Line }
func (*CreatePolicyStmt) stmtNode()       {}

// DropPolicyStmt models DROP POLICY [IF EXISTS] <name> ON <table>
type DropPolicyStmt struct {
	Name           string
	TableQualified string
	IfExists       bool
	Line           int
}

func (s *DropPolicyStmt) StmtLine() int { return s.Line }
func (*DropPolicyStmt) stmtNode()       {}

// GrantStmt models GRANT <privileges> ON [TABLE|FUNCTION|...] <target> TO <grantees>
type GrantStmt struct {
	Privileges []string
	ObjectKind string // TABLE, FUNCTION, SCHEMA, SEQUENCE, etc.
	Target     string
	Grantees   []string
	Line       int
}

func (s *GrantStmt) StmtLine() int { return s.Line }
func (*GrantStmt) stmtNode()       {}

// CreateFunctionStmt models CREATE [OR REPLACE] FUNCTION ...
type CreateFunctionStmt struct {
	Schema          string
	Name            string
	Qualified       string
	Language        string // lower-cased (plpgsql, sql, etc.)
	SecurityDefiner bool
	HasSearchPath   bool
	SearchPathValue string
	Body            string
	BodyStartLine   int
	Executes        []DynamicExecute
	Line            int
}

func (s *CreateFunctionStmt) StmtLine() int { return s.Line }
func (*CreateFunctionStmt) stmtNode()       {}

// CreateViewStmt models CREATE [OR REPLACE] [MATERIALIZED] VIEW ...
type CreateViewStmt struct {
	Schema         string
	Name           string
	Qualified      string
	HasSelectStar  bool
	SelectStarLine int
	Line           int
}

func (s *CreateViewStmt) StmtLine() int { return s.Line }
func (*CreateViewStmt) stmtNode()       {}

// CreateIndexStmt models CREATE [UNIQUE] INDEX [CONCURRENTLY] [IF NOT EXISTS] <name> ON <table>
type CreateIndexStmt struct {
	Name           string
	TableQualified string
	IfNotExists    bool
	Line           int
}

func (s *CreateIndexStmt) StmtLine() int { return s.Line }
func (*CreateIndexStmt) stmtNode()       {}

// DropTableStmt models DROP TABLE [IF EXISTS] ...
type DropTableStmt struct {
	Tables   []string
	IfExists bool
	Line     int
}

func (s *DropTableStmt) StmtLine() int { return s.Line }
func (*DropTableStmt) stmtNode()       {}

// TruncateStmt models TRUNCATE [TABLE] ...
type TruncateStmt struct {
	Tables []string
	Line   int
}

func (s *TruncateStmt) StmtLine() int { return s.Line }
func (*TruncateStmt) stmtNode()       {}

// DeleteStmt models DELETE FROM <table> [WHERE ...]
type DeleteStmt struct {
	TableQualified string
	HasWhere       bool
	Line           int
}

func (s *DeleteStmt) StmtLine() int { return s.Line }
func (*DeleteStmt) stmtNode()       {}

// UpdateStmt models UPDATE <table> SET ... [WHERE ...]
type UpdateStmt struct {
	TableQualified string
	HasWhere       bool
	Line           int
}

func (s *UpdateStmt) StmtLine() int { return s.Line }
func (*UpdateStmt) stmtNode()       {}

// DoStmt models DO $$ ... $$ anonymous PL/pgSQL blocks.
type DoStmt struct {
	Body          string
	BodyStartLine int
	Executes      []DynamicExecute
	Line          int
}

func (s *DoStmt) StmtLine() int { return s.Line }
func (*DoStmt) stmtNode()       {}

// DynamicExecute represents a PL/pgSQL EXECUTE statement inside a function or DO block.
type DynamicExecute struct {
	Line       int
	HasConcat  bool
	HasFormat  bool
	FormatSafe bool // true if format() uses only %I/%L and never %s
	HasUsing   bool
	RawExpr    string
}
