package bug

import (
	"fmt"
	"strings"

	"github.com/jakej985-rgb/m3tal-review/internal/apps/sql/sqlast"
	"github.com/jakej985-rgb/m3tal-review/protocol"
)

// Rules returns all PostgreSQL/Supabase SQL bug detector metadata.
func Rules() []protocol.RuleInfo {
	return []protocol.RuleInfo{
		{ID: "sql/bug/unbounded-delete-update", Category: protocol.CategoryBug, Severity: protocol.SeverityHigh, Summary: "DELETE FROM or UPDATE statement lacks a WHERE clause"},
		{ID: "sql/bug/destructive-ddl", Category: protocol.CategoryBug, Severity: protocol.SeverityMedium, Summary: "DROP TABLE without IF EXISTS or unguarded TRUNCATE in SQL"},
		{ID: "sql/bug/invalid-policy-clause", Category: protocol.CategoryBug, Severity: protocol.SeverityMedium, Summary: "PostgreSQL RLS policy uses WITH CHECK on SELECT or USING on INSERT"},
	}
}

// Analyze runs PostgreSQL/Supabase SQL bug rules against a parsed FileModel.
func Analyze(m *sqlast.FileModel, allowed func(int) bool) []protocol.Finding {
	var out []protocol.Finding

	for _, del := range m.Deletes {
		if !del.HasWhere && allowed(del.Line) {
			out = append(out, protocol.Finding{
				Rule:        "sql/bug/unbounded-delete-update",
				Category:    protocol.CategoryBug,
				Severity:    protocol.SeverityHigh,
				Confidence:  protocol.ConfidenceHigh,
				File:        m.Path,
				Line:        del.Line,
				Message:     fmt.Sprintf("DELETE FROM %q has no WHERE clause and will remove every row", del.TableQualified),
				Evidence:    "DELETE FROM " + del.TableQualified,
				Remediation: "Add an explicit WHERE predicate or use TRUNCATE intentionally if clearing the table.",
			})
		}
	}
	for _, upd := range m.Updates {
		if !upd.HasWhere && allowed(upd.Line) {
			out = append(out, protocol.Finding{
				Rule:        "sql/bug/unbounded-delete-update",
				Category:    protocol.CategoryBug,
				Severity:    protocol.SeverityHigh,
				Confidence:  protocol.ConfidenceHigh,
				File:        m.Path,
				Line:        upd.Line,
				Message:     fmt.Sprintf("UPDATE %q has no WHERE clause and will modify every row", upd.TableQualified),
				Evidence:    "UPDATE " + upd.TableQualified,
				Remediation: "Add an explicit WHERE predicate to scope the update.",
			})
		}
	}
	for _, drp := range m.DropTables {
		if !drp.IfExists && allowed(drp.Line) {
			out = append(out, protocol.Finding{
				Rule:        "sql/bug/destructive-ddl",
				Category:    protocol.CategoryBug,
				Severity:    protocol.SeverityMedium,
				Confidence:  protocol.ConfidenceHigh,
				File:        m.Path,
				Line:        drp.Line,
				Message:     fmt.Sprintf("DROP TABLE (%s) omits IF EXISTS guard", strings.Join(drp.Tables, ", ")),
				Evidence:    "DROP TABLE " + strings.Join(drp.Tables, ", "),
				Remediation: "Use `DROP TABLE IF EXISTS` for idempotent migrations and confirm data backup before dropping tables.",
			})
		}
	}
	for _, tr := range m.Truncates {
		if allowed(tr.Line) {
			out = append(out, protocol.Finding{
				Rule:        "sql/bug/destructive-ddl",
				Category:    protocol.CategoryBug,
				Severity:    protocol.SeverityMedium,
				Confidence:  protocol.ConfidenceHigh,
				File:        m.Path,
				Line:        tr.Line,
				Message:     fmt.Sprintf("TRUNCATE destroys all rows in %s", strings.Join(tr.Tables, ", ")),
				Evidence:    "TRUNCATE " + strings.Join(tr.Tables, ", "),
				Remediation: "Verify TRUNCATE is intended only for test/reset scripts and never runs in forward-only production migrations.",
			})
		}
	}
	for _, pol := range m.AllPolicies {
		if !allowed(pol.Line) {
			continue
		}
		cmd := strings.ToUpper(pol.Command)
		if cmd == "SELECT" && pol.HasCheck {
			out = append(out, protocol.Finding{
				Rule:        "sql/bug/invalid-policy-clause",
				Category:    protocol.CategoryBug,
				Severity:    protocol.SeverityMedium,
				Confidence:  protocol.ConfidenceHigh,
				File:        m.Path,
				Line:        pol.Line,
				Message:     fmt.Sprintf("RLS policy %q FOR SELECT specifies WITH CHECK (invalid in PostgreSQL)", pol.Name),
				Evidence:    fmt.Sprintf("CREATE POLICY %s ... FOR SELECT ... WITH CHECK", pol.Name),
				Remediation: "Use USING (...) for SELECT policies; WITH CHECK applies to INSERT/UPDATE/ALL.",
			})
		} else if cmd == "INSERT" && pol.HasUsing {
			out = append(out, protocol.Finding{
				Rule:        "sql/bug/invalid-policy-clause",
				Category:    protocol.CategoryBug,
				Severity:    protocol.SeverityMedium,
				Confidence:  protocol.ConfidenceHigh,
				File:        m.Path,
				Line:        pol.Line,
				Message:     fmt.Sprintf("RLS policy %q FOR INSERT specifies USING (invalid in PostgreSQL)", pol.Name),
				Evidence:    fmt.Sprintf("CREATE POLICY %s ... FOR INSERT ... USING", pol.Name),
				Remediation: "Use WITH CHECK (...) for INSERT policies; USING applies to SELECT/UPDATE/DELETE/ALL.",
			})
		}
	}
	return out
}
