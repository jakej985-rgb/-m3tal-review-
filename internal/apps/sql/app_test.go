package sql

import (
	"testing"

	"github.com/jakej985-rgb/m3tal-review/protocol"
)

func TestAppRespectsAddedLinesAndReportsParseErrors(t *testing.T) {
	app := App{}
	out := app.Run(protocol.Input{
		Protocol: protocol.Version,
		Files: []protocol.File{
			{
				Path:       "supabase/migrations/02_rls.sql",
				Status:     "modified",
				AddedLines: []int{2},
				Content: "CREATE TABLE public.a (id int);\n" +
					"CREATE TABLE public.b (id int);\n",
			},
			{
				Path:    "broken.sql",
				Status:  "added",
				Content: "DO $$ BEGIN SELECT 1;",
			},
		},
	})
	if len(out.Findings) != 1 || out.Findings[0].Line != 2 {
		t.Fatalf("expected 1 finding on added line 2, got %+v", out.Findings)
	}
	if len(out.Unanalyzed) != 1 || out.Unanalyzed[0].File != "broken.sql" {
		t.Fatalf("expected unanalyzed entry for broken.sql, got %+v", out.Unanalyzed)
	}
}

func TestAppIgnoresNonRLSScriptForRLSMissing(t *testing.T) {
	app := App{}
	out := app.Run(protocol.Input{
		Protocol: protocol.Version,
		Files: []protocol.File{
			{
				Path:    "scripts/local_schema.sql",
				Status:  "added",
				Content: "CREATE TABLE scratch_items (id int PRIMARY KEY);\n",
			},
		},
	})
	if len(out.Findings) != 0 {
		t.Fatalf("expected 0 findings on non-migration SQL script, got %+v", out.Findings)
	}
}
