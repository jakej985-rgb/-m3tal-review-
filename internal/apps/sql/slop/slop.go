package slop

import (
	"fmt"
	"strings"

	"github.com/jakej985-rgb/m3tal-review/internal/apps/sql/sqlast"
	"github.com/jakej985-rgb/m3tal-review/protocol"
)

// Rules returns all PostgreSQL/Supabase SQL slop detector metadata.
func Rules() []protocol.RuleInfo {
	return []protocol.RuleInfo{
		{ID: "sql/slop/select-star-in-view", Category: protocol.CategorySlop, Severity: protocol.SeverityLow, Summary: "View definition uses SELECT * which couples callers to column order"},
		{ID: "sql/slop/duplicate-policy-or-index", Category: protocol.CategorySlop, Severity: protocol.SeverityLow, Summary: "Duplicate RLS policy or index name defined in the same SQL file"},
	}
}

// Analyze runs PostgreSQL/Supabase SQL slop rules against a parsed FileModel.
func Analyze(m *sqlast.FileModel, allowed func(int) bool) []protocol.Finding {
	var out []protocol.Finding

	for _, v := range m.Views {
		if v.HasSelectStar && allowed(v.SelectStarLine) {
			out = append(out, protocol.Finding{
				Rule:        "sql/slop/select-star-in-view",
				Category:    protocol.CategorySlop,
				Severity:    protocol.SeverityLow,
				Confidence:  protocol.ConfidenceHigh,
				File:        m.Path,
				Line:        v.SelectStarLine,
				Message:     fmt.Sprintf("View %q uses SELECT *; list explicit columns instead", v.Qualified),
				Evidence:    "CREATE VIEW " + v.Qualified + " AS SELECT *",
				Remediation: "Enumerate columns explicitly so schema changes do not break view contracts or leak added columns.",
			})
		}
	}

	seenPolicies := make(map[string]bool)
	for _, pol := range m.AllPolicies {
		key := sqlast.CanonicalTable(pol.TableQualified) + "::" + strings.ToLower(pol.Name)
		if seenPolicies[key] {
			if allowed(pol.Line) {
				out = append(out, protocol.Finding{
					Rule:        "sql/slop/duplicate-policy-or-index",
					Category:    protocol.CategorySlop,
					Severity:    protocol.SeverityLow,
					Confidence:  protocol.ConfidenceHigh,
					File:        m.Path,
					Line:        pol.Line,
					Message:     fmt.Sprintf("Duplicate RLS policy %q on %q in the same file", pol.Name, pol.TableQualified),
					Evidence:    fmt.Sprintf("CREATE POLICY %s ON %s", pol.Name, pol.TableQualified),
					Remediation: "Remove the duplicate CREATE POLICY or add DROP POLICY IF EXISTS before redefining it.",
				})
			}
			continue
		}
		seenPolicies[key] = true
	}

	seenIndexes := make(map[string]bool)
	for _, idx := range m.Indexes {
		if idx.Name == "" {
			continue
		}
		key := strings.ToLower(idx.Name)
		if seenIndexes[key] {
			if allowed(idx.Line) {
				out = append(out, protocol.Finding{
					Rule:        "sql/slop/duplicate-policy-or-index",
					Category:    protocol.CategorySlop,
					Severity:    protocol.SeverityLow,
					Confidence:  protocol.ConfidenceHigh,
					File:        m.Path,
					Line:        idx.Line,
					Message:     fmt.Sprintf("Duplicate index %q defined in the same file", idx.Name),
					Evidence:    "CREATE INDEX " + idx.Name,
					Remediation: "Use unique index names or remove the redundant definition.",
				})
			}
			continue
		}
		seenIndexes[key] = true
	}

	return out
}
