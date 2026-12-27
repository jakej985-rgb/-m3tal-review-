package security

import (
	"fmt"
	"strings"

	"github.com/jakej985-rgb/m3tal-review/internal/apps/sql/sqlast"
	"github.com/jakej985-rgb/m3tal-review/protocol"
)

// Rules returns all PostgreSQL/Supabase SQL security detector metadata.
func Rules() []protocol.RuleInfo {
	return []protocol.RuleInfo{
		{ID: "sql/security/security-definer-no-search-path", Category: protocol.CategorySecurity, Severity: protocol.SeverityHigh, Summary: "SECURITY DEFINER function omits explicit SET search_path"},
		{ID: "sql/security/rls-missing-on-table", Category: protocol.CategorySecurity, Severity: protocol.SeverityHigh, Summary: "Migration creates a table without enabling Row Level Security"},
		{ID: "sql/security/rls-disabled", Category: protocol.CategorySecurity, Severity: protocol.SeverityHigh, Summary: "ALTER TABLE explicitly disables Row Level Security"},
		{ID: "sql/security/rls-permissive-policy", Category: protocol.CategorySecurity, Severity: protocol.SeverityHigh, Summary: "RLS policy allows unrestricted access with USING (true) or WITH CHECK (true)"},
		{ID: "sql/security/grant-all-public-or-anon", Category: protocol.CategorySecurity, Severity: protocol.SeverityHigh, Summary: "Overly broad GRANT privileges assigned to PUBLIC or anon"},
		{ID: "sql/security/plpgsql-dynamic-execute", Category: protocol.CategorySecurity, Severity: protocol.SeverityHigh, Summary: "PL/pgSQL EXECUTE builds dynamic SQL via concatenation or unsafe %s formatting"},
	}
}

// Analyze runs PostgreSQL/Supabase SQL security rules against a parsed FileModel.
func Analyze(m *sqlast.FileModel, allowed func(int) bool) []protocol.Finding {
	var out []protocol.Finding

	// 1. SECURITY DEFINER functions without SET search_path.
	for _, fn := range m.Functions {
		if fn.SecurityDefiner && !fn.HasSearchPath && allowed(fn.Line) {
			out = append(out, protocol.Finding{
				Rule:        "sql/security/security-definer-no-search-path",
				Category:    protocol.CategorySecurity,
				Severity:    protocol.SeverityHigh,
				Confidence:  protocol.ConfidenceHigh,
				File:        m.Path,
				Line:        fn.Line,
				Message:     fmt.Sprintf("SECURITY DEFINER function %q omits SET search_path (object-shadowing privilege escalation risk)", fn.Qualified),
				Evidence:    "SECURITY DEFINER without SET search_path",
				Remediation: "Add `SET search_path = ''` (or explicit trusted schemas) and fully qualify object references.",
			})
		}
		// 5. Dynamic EXECUTE inside PL/pgSQL functions.
		for _, ex := range fn.Executes {
			if allowed(ex.Line) {
				out = append(out, dynamicExecuteFinding(m.Path, ex))
			}
		}
	}
	for _, d := range m.DoBlocks {
		for _, ex := range d.Executes {
			if allowed(ex.Line) {
				out = append(out, dynamicExecuteFinding(m.Path, ex))
			}
		}
	}

	// 2. CREATE TABLE without ENABLE ROW LEVEL SECURITY in Supabase/RLS migrations.
	if m.IsSupabaseOrRLSMigration() {
		for _, tbl := range m.CreatedTables {
			if tbl.IsTemp || isInternalSchema(tbl.Schema) {
				continue
			}
			key := sqlast.CanonicalTable(tbl.Qualified)
			if !m.RLSEnabled[key] && allowed(tbl.Line) {
				out = append(out, protocol.Finding{
					Rule:        "sql/security/rls-missing-on-table",
					Category:    protocol.CategorySecurity,
					Severity:    protocol.SeverityHigh,
					Confidence:  protocol.ConfidenceMedium,
					File:        m.Path,
					Line:        tbl.Line,
					Message:     fmt.Sprintf("Table %q created without ALTER TABLE ... ENABLE ROW LEVEL SECURITY in this migration", tbl.Qualified),
					Evidence:    "CREATE TABLE " + tbl.Qualified,
					Remediation: "Add `ALTER TABLE " + tbl.Qualified + " ENABLE ROW LEVEL SECURITY;` and least-privilege policies.",
				})
			}
		}
	}

	// 3. Explicit DISABLE ROW LEVEL SECURITY.
	for _, alt := range m.RLSDisabled {
		if allowed(alt.Line) {
			out = append(out, protocol.Finding{
				Rule:        "sql/security/rls-disabled",
				Category:    protocol.CategorySecurity,
				Severity:    protocol.SeverityHigh,
				Confidence:  protocol.ConfidenceHigh,
				File:        m.Path,
				Line:        alt.Line,
				Message:     fmt.Sprintf("Row Level Security explicitly disabled on %q", alt.Qualified),
				Evidence:    "ALTER TABLE " + alt.Qualified + " DISABLE ROW LEVEL SECURITY",
				Remediation: "Keep Row Level Security enabled and add scoped policies for authorized roles.",
			})
		}
	}

	// 4. Permissive RLS policies: USING (true) / WITH CHECK (true) for PUBLIC, anon, or write ops for authenticated.
	for _, pol := range m.AllPolicies {
		if !allowed(pol.Line) {
			continue
		}
		if !pol.UsingIsTrue && !pol.CheckIsTrue {
			continue
		}
		if isPermissivePolicyRisk(pol) {
			clause := "USING (true)"
			if pol.CheckIsTrue && !pol.UsingIsTrue {
				clause = "WITH CHECK (true)"
			}
			roles := "PUBLIC"
			if len(pol.Roles) > 0 {
				roles = strings.Join(pol.Roles, ", ")
			}
			out = append(out, protocol.Finding{
				Rule:        "sql/security/rls-permissive-policy",
				Category:    protocol.CategorySecurity,
				Severity:    protocol.SeverityHigh,
				Confidence:  protocol.ConfidenceHigh,
				File:        m.Path,
				Line:        pol.Line,
				Message:     fmt.Sprintf("RLS policy %q on %q permits unrestricted %s access to %s via %s", pol.Name, pol.TableQualified, pol.Command, roles, clause),
				Evidence:    fmt.Sprintf("CREATE POLICY %s ON %s FOR %s TO %s %s", pol.Name, pol.TableQualified, pol.Command, roles, clause),
				Remediation: "Restrict USING/WITH CHECK predicates to tenant/owner checks (e.g. org_id / auth.uid()).",
			})
		}
	}

	// 5. Overly broad GRANT to PUBLIC or anon.
	for _, g := range m.Grants {
		if !allowed(g.Line) {
			continue
		}
		riskyRole := firstRiskyGrantee(g.Grantees)
		if riskyRole == "" {
			continue
		}
		riskyPriv := firstRiskyPrivilege(g.Privileges, g.ObjectKind)
		if riskyPriv == "" {
			continue
		}
		out = append(out, protocol.Finding{
			Rule:        "sql/security/grant-all-public-or-anon",
			Category:    protocol.CategorySecurity,
			Severity:    protocol.SeverityHigh,
			Confidence:  protocol.ConfidenceHigh,
			File:        m.Path,
			Line:        g.Line,
			Message:     fmt.Sprintf("GRANT %s on %s to %q exposes overly broad privileges", riskyPriv, strings.TrimSpace(g.Target), riskyRole),
			Evidence:    fmt.Sprintf("GRANT %s ... TO %s", riskyPriv, riskyRole),
			Remediation: "Revoke default privileges from PUBLIC and anon, and grant only least-privilege access to authenticated or service_role.",
		})
	}

	return out
}

func dynamicExecuteFinding(file string, ex sqlast.DynamicExecute) protocol.Finding {
	reason := "string concatenation (||)"
	if ex.HasFormat && !ex.FormatSafe {
		reason = "format() with unescaped %s placeholder"
	}
	return protocol.Finding{
		Rule:        "sql/security/plpgsql-dynamic-execute",
		Category:    protocol.CategorySecurity,
		Severity:    protocol.SeverityHigh,
		Confidence:  protocol.ConfidenceHigh,
		File:        file,
		Line:        ex.Line,
		Message:     fmt.Sprintf("PL/pgSQL EXECUTE constructs dynamic SQL using %s (SQL injection risk)", reason),
		Evidence:    "EXECUTE " + ex.RawExpr,
		Remediation: "Use format() with %I (identifiers) / %L (literals) or pass runtime values via EXECUTE ... USING.",
	}
}

func isInternalSchema(schema string) bool {
	switch strings.ToLower(schema) {
	case "pg_catalog", "information_schema", "pg_toast":
		return true
	}
	return false
}

func isPermissivePolicyRisk(pol *sqlast.CreatePolicyStmt) bool {
	roles := pol.Roles
	if len(roles) == 0 {
		// Omitting TO defaults to PUBLIC in PostgreSQL.
		return true
	}
	hasPublicOrAnon := false
	hasServiceOnly := true
	for _, r := range roles {
		lr := strings.ToLower(r)
		if lr != "service_role" && lr != "postgres" && lr != "supabase_admin" {
			hasServiceOnly = false
		}
		if lr == "public" || lr == "anon" {
			hasPublicOrAnon = true
		}
	}
	if hasServiceOnly {
		return false
	}
	if hasPublicOrAnon {
		return true
	}
	// For authenticated/other non-admin roles, flag unrestricted write/ALL policies.
	switch strings.ToUpper(pol.Command) {
	case "ALL", "INSERT", "UPDATE", "DELETE":
		return true
	}
	return false
}

func firstRiskyGrantee(grantees []string) string {
	for _, g := range grantees {
		lg := strings.ToLower(g)
		if lg == "public" || lg == "anon" {
			return lg
		}
	}
	return ""
}

func firstRiskyPrivilege(privs []string, objectKind string) string {
	for _, p := range privs {
		up := strings.ToUpper(p)
		if up == "ALL" {
			return "ALL"
		}
		if objectKind != "FUNCTION" && objectKind != "PROCEDURE" {
			switch up {
			case "INSERT", "UPDATE", "DELETE", "TRUNCATE", "REFERENCES", "TRIGGER":
				return up
			}
		}
	}
	return ""
}
