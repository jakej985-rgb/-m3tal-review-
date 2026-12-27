package sqlast

import "testing"

func TestLexAndParseSupabaseMigration(t *testing.T) {
	src := `-- Comment with 'unclosed quote and /* not a comment
CREATE TABLE IF NOT EXISTS public.items (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id text NOT NULL
);

/* Nested /* block */ comment */
ALTER TABLE public.items ENABLE ROW LEVEL SECURITY;

CREATE POLICY "select_items"
  ON public.items FOR SELECT TO authenticated
  USING (public.is_shop_member(org_id));

CREATE OR REPLACE FUNCTION public.run_dyn(tbl text)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $body$
BEGIN
  EXECUTE 'SELECT * FROM ' || tbl;
  EXECUTE format('SELECT * FROM %I WHERE id = $1', tbl) USING 1;
END;
$body$;

DO $$
BEGIN
  EXECUTE format('DELETE FROM %s', 'items');
END;
$$;
`
	m := AnalyzeFile("supabase/migrations/01_items.sql", src)
	if len(m.Diagnostics) != 0 {
		t.Fatalf("unexpected diagnostics: %+v", m.Diagnostics)
	}
	if len(m.CreatedTables) != 1 || m.CreatedTables[0].Qualified != "public.items" {
		t.Fatalf("CreatedTables = %+v", m.CreatedTables)
	}
	if !m.RLSEnabled["public.items"] {
		t.Fatal("expected RLS enabled on public.items")
	}
	if len(m.AllPolicies) != 1 || m.AllPolicies[0].Name != "select_items" || m.AllPolicies[0].Command != "SELECT" {
		t.Fatalf("AllPolicies = %+v", m.AllPolicies)
	}
	if len(m.Functions) != 1 || !m.Functions[0].SecurityDefiner || !m.Functions[0].HasSearchPath {
		t.Fatalf("Functions = %+v", m.Functions)
	}
	if len(m.Functions[0].Executes) != 1 || !m.Functions[0].Executes[0].HasConcat {
		t.Fatalf("expected exactly 1 unsafe EXECUTE (concat) in function, got %+v", m.Functions[0].Executes)
	}
	if len(m.DoBlocks) != 1 || len(m.DoBlocks[0].Executes) != 1 || m.DoBlocks[0].Executes[0].FormatSafe {
		t.Fatalf("expected 1 unsafe EXECUTE format(%%s) in DO block, got %+v", m.DoBlocks)
	}
}

func TestLexReportsUnclosedDelimiters(t *testing.T) {
	cases := []struct {
		name string
		src  string
	}{
		{"single quote", "SELECT 'unterminated;"},
		{"double quote", `SELECT "unterminated;`},
		{"dollar quote", "DO $$ BEGIN SELECT 1;"},
		{"block comment", "/* unclosed /* nested */"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, diags := Lex(tc.src)
			if len(diags) == 0 {
				t.Fatalf("expected diagnostic for %s", tc.name)
			}
		})
	}
}
