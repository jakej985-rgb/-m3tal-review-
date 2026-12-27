package security

import (
	"testing"

	"github.com/jakej985-rgb/m3tal-review/internal/review/rulekit"
)

func TestPR182SecurityFalsePositivesAndNegatives(t *testing.T) {
	t.Run("entropy/wrangler account_id allowed but real secret flagged", func(t *testing.T) {
		rule := EntropyRule{}
		clean := rulekit.UnifiedDiff("workers/r2-signing-broker/wrangler.staging.toml", `name = "broker"
account_id = "ed2576400ca84224f92d2ef3fbea5a19"
`)
		if got := rule.Check(clean); len(got) != 0 {
			t.Fatalf("expected 0 findings for wrangler account_id, got %+v", got)
		}
		bad := rulekit.UnifiedDiff("workers/r2-signing-broker/wrangler.staging.toml", `name = "broker"
api_token = "ed2576400ca84224f92d2ef3fbea5a19"
`)
		if got := rule.Check(bad); len(got) != 1 || got[0].Rule != "high-entropy-secret" {
			t.Fatalf("expected 1 high-entropy-secret finding for wrangler api_token, got %+v", got)
		}
	})

	t.Run("request-taint/RegExp.exec allowed while child_process.exec flagged", func(t *testing.T) {
		rule := TaintRule{}
		clean := rulekit.UnifiedDiff("supabase/functions/handler.ts", `export async function handle(req: Request) {
  const authHeader = req.headers.get("Authorization") ?? "";
  const match = /^Bearer\s+(\S+)$/i.exec(authHeader.trim());
  const cleaned = (req.headers.get("Content-Disposition") ?? "").trim();
  const fn = /^attachment;\s*filename="([^"]+)"$/i.exec(cleaned);
  const maxAgeMatch = /\bmax-age=(\d+)\b/i.exec(cleaned);
  return { match, fn, maxAgeMatch };
}
`)
		for _, f := range rule.Check(clean) {
			if f.Rule == "request-taint" {
				t.Fatalf("expected no request-taint for RegExp.exec, got %+v", f)
			}
		}

		bad := rulekit.UnifiedDiff("supabase/functions/handler.ts", `import * as child_process from "node:child_process";
export async function handle(req: Request) {
  const cmd = req.headers.get("X-Cmd") ?? "";
  child_process.exec(cmd);
}
`)
		found := false
		for _, f := range rule.Check(bad) {
			if f.Rule == "request-taint" {
				found = true
			}
		}
		if !found {
			t.Fatal("expected request-taint for child_process.exec(cmd)")
		}
	})

	t.Run("sensitive-data-logging/prose allowed while secret value flagged", func(t *testing.T) {
		var rule rulekit.Rule
		for _, r := range ExtendedRules("") {
			if r.Name() == "sensitive-data-logging" {
				rule = r
				break
			}
		}
		if rule == nil {
			t.Fatal("sensitive-data-logging rule not found")
		}
		clean := rulekit.UnifiedDiff("supabase/functions/shared/google-client.ts", "if (!refreshRes.ok) {\n  console.error(`Google token refresh failed status=${refreshRes.status}`);\n}\n") +
			rulekit.UnifiedDiff("supabase/functions/update-recovery-password/handler.ts", `console.error("update-recovery-password update failed:", updateError.code ?? updateError.name ?? "auth_error");
`)
		if got := rule.Check(clean); len(got) != 0 {
			t.Fatalf("expected 0 findings for status/code logs mentioning token/password in prose, got %+v", got)
		}
		badCases := []struct {
			name string
			src  string
		}{
			{"token variable", "console.log(access_token);\n"},
			{"template interpolation", "console.error(`token=${tok}`);\n"},
			{"key-value literal", "console.log(\"password:\", value);\n"},
			{"object property", "console.log({ secret });\n"},
		}
		for _, tc := range badCases {
			t.Run(tc.name, func(t *testing.T) {
				diff := rulekit.UnifiedDiff("handler.ts", tc.src)
				if got := rule.Check(diff); len(got) == 0 {
					t.Fatalf("expected sensitive-data-logging finding for %s", tc.name)
				}
			})
		}
	})

	t.Run("sqli/multi-line for-of and destructured tuple array", func(t *testing.T) {
		rule := SQLiRule{}
		clean := rulekit.UnifiedDiff("scripts/media-integration/private_docs_sql_suite.ts", `async function run(asRole: any, ADMIN_A: any) {
  for (const tbl of [
    "client_documents",
    "document_upload_sessions",
  ]) {
    await expectThrows(
      () => asRole("authenticated", ADMIN_A, (c: any) => c.query(`+"`SELECT * FROM public.${tbl}`"+`)),
      "denied",
    );
  }
}
`) + rulekit.UnifiedDiff("scripts/media-integration/sql_suite.ts", `async function run(asRole: any, ADMIN_A: any, clientB: string, apptB: string) {
  for (const [tbl, idB, insertSql, insertParams] of [
    ["clients", clientB, "INSERT INTO public.clients (org_id) VALUES ('org-b')", []],
    ["appointments", apptB, "INSERT INTO public.appointments (org_id, client_id) VALUES ('org-b', $1)", [clientB]],
  ] as const) {
    await asRole("authenticated", ADMIN_A, (c: any) =>
      c.query(`+"`UPDATE public.${tbl} SET is_deleted = true WHERE id = $1 RETURNING id`"+`, [idB])
    );
  }
}
`)
		if got := rule.Check(clean); len(got) != 0 {
			t.Fatalf("expected 0 sqli findings for safe multi-line/tuple for-of loops, got %+v", got)
		}

		bad := rulekit.UnifiedDiff("scripts/media-integration/sql_suite.ts", `async function run(db: any, userTbl: string, idB: string) {
  for (const [tbl, id] of [
    [userTbl, idB],
    ["appointments", idB],
  ] as const) {
    await db.query(`+"`UPDATE public.${tbl} SET is_deleted = true WHERE id = $1`"+`, [id]);
  }
}
`)
		if got := rule.Check(bad); len(got) == 0 {
			t.Fatal("expected sqli finding when tuple element 0 is non-literal")
		}
	})
}
