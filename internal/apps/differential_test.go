package apps_test

import (
	"fmt"
	"path"
	"sort"
	"strings"
	"testing"

	"github.com/jakej985-rgb/m3tal-review/internal/apps"
	"github.com/jakej985-rgb/m3tal-review/internal/review"
	"github.com/jakej985-rgb/m3tal-review/internal/review/rulekit"
	"github.com/jakej985-rgb/m3tal-review/protocol"
)

// differentialResult records how one built-in rule and its app owner treat the
// same content. It compares defect presence by file and line, not message text.
type differentialResult struct {
	Row    string
	Owner  string
	Status string // parity, app-only, line-mismatch, builtin-negative, error
	Detail string
}

// TestDifferentialParity runs each built-in overlap row and the owning app rule
// on the app rule's positive and negative fixture. A retired row must pass.
func TestDifferentialParity(t *testing.T) {
	manifests, err := apps.LoadBundledManifests()
	if err != nil {
		t.Fatalf("LoadBundledManifests: %v", err)
	}
	appRules := make([]string, 0, 80)
	for _, m := range manifests {
		appRules = append(appRules, m.Rules...)
	}
	sets, problems := parseRuleFixtureSets(ruleFixtureRoot)
	if len(problems) > 0 {
		t.Fatalf("fixtures: %s", strings.Join(problems, "; "))
	}
	fixtures := make(map[string]ruleFixtureSet, len(sets))
	for _, s := range sets {
		fixtures[s.Rule] = s
	}

	builtins := make(map[string]review.Rule)
	for _, r := range review.AllRules(t.TempDir()) {
		builtins[r.Name()] = r
	}
	retired := review.RetiredBuiltinRules()
	manifestOf := make(map[string]apps.BundledManifest, len(manifests))
	ownerApp := make(map[string]string, len(appRules))
	for _, m := range manifests {
		manifestOf[m.Name] = m
		for _, rule := range m.Rules {
			ownerApp[rule] = m.Name
		}
	}
	routeFiles := loadRouteFixtures(t)
	retiredRows := make(map[string]bool, len(retired))

	var results []differentialResult
	for _, row := range legacyOverlaps {
		rule, ok := builtins[row.Builtin]
		if !ok {
			t.Fatalf("%s: built-in rule not found", row.Builtin)
		}
		owners := resolveOwnerRules(row.Owners, appRules)
		if len(owners) == 0 {
			t.Fatalf("%s: no owner matches %v", row.Builtin, row.Owners)
		}
		var rowResults []differentialResult
		for _, owner := range owners {
			set, ok := fixtures[owner]
			if !ok {
				rowResults = append(rowResults, differentialResult{
					Row: row.Builtin, Owner: owner, Status: "error", Detail: "no fixture set",
				})
				continue
			}
			rowResults = append(rowResults, compareOnFixture(t, rule, set))
			rowResults = append(rowResults, compareRouteCorpus(t, rule, owner, manifestOf[ownerApp[owner]], routeFiles)...)
		}
		verdict := rowVerdict(rowResults)
		if strings.HasPrefix(row.Retirement, "retired") {
			retiredRows[row.Builtin] = true
		}
		t.Logf("%-32s %-9s %s", row.Builtin, verdict, rowDetail(rowResults))
		if strings.HasPrefix(row.Retirement, "retired") {
			if !retired[row.Builtin] {
				t.Errorf("%s: row says retired but the rule is not in RetiredBuiltinRules", row.Builtin)
			}
			if verdict != "parity" {
				t.Errorf("%s: retired without parity: %s", row.Builtin, rowDetail(rowResults))
			}
		}
		if !strings.HasPrefix(row.Retirement, "retired") && retired[row.Builtin] {
			t.Errorf("%s: rule is retired but the row does not say retired", row.Builtin)
		}
		results = append(results, rowResults...)
	}

	for _, r := range results {
		if r.Status == "error" {
			t.Errorf("%s/%s: %s", r.Row, r.Owner, r.Detail)
		}
	}
	for name := range retired {
		if !retiredRows[name] {
			t.Errorf("%s: retired in RetiredBuiltinRules but has no retired allowlist row", name)
		}
	}
	if len(results) == 0 {
		t.Fatal("no differential results")
	}
	t.Logf("checked %d built-in/app pairs across %d rows", len(results), len(legacyOverlaps))
}

func resolveOwnerRules(patterns, appRules []string) []string {
	seen := make(map[string]bool)
	var out []string
	for _, pattern := range patterns {
		for _, rule := range appRules {
			if ok, _ := path.Match(pattern, rule); ok && !seen[rule] {
				seen[rule] = true
				out = append(out, rule)
			}
		}
	}
	sort.Strings(out)
	return out
}

func compareOnFixture(t *testing.T, rule review.Rule, set ruleFixtureSet) differentialResult {
	t.Helper()
	run, ok := ruleFixtureRunners()[set.App]
	if !ok {
		return differentialResult{Row: rule.Name(), Owner: set.Rule, Status: "error", Detail: "no runner"}
	}
	appPositive := findingsFor(runFixture(t, set, set.Positive, run, false).Findings, set.Rule)
	appNegative := findingsFor(runFixture(t, set, set.Negative, run, false).Findings, set.Rule)
	if len(appPositive) == 0 {
		return differentialResult{Row: rule.Name(), Owner: set.Rule, Status: "error", Detail: "app does not fire on positive"}
	}
	if len(appNegative) != 0 {
		return differentialResult{Row: rule.Name(), Owner: set.Rule, Status: "error", Detail: "app fires on negative"}
	}

	builtinPositive := rule.Check(newFileDiff(set.Positive.Path, set.Positive.Content))
	builtinNegative := rule.Check(newFileDiff(set.Negative.Path, set.Negative.Content))
	if len(builtinNegative) != 0 {
		return differentialResult{
			Row: rule.Name(), Owner: set.Rule, Status: "builtin-negative",
			Detail: fmt.Sprintf("built-in fires on negative at %s", locations(builtinNegative)),
		}
	}

	appLines := lineSet(appPositive)
	if len(builtinPositive) == 0 {
		return differentialResult{
			Row: rule.Name(), Owner: set.Rule, Status: "app-only",
			Detail: fmt.Sprintf("app %s, built-in silent", describe(appPositive)),
		}
	}
	var missing []string
	for _, f := range builtinPositive {
		if !appLines[f.File+":"+fmt.Sprint(f.Line)] {
			missing = append(missing, fmt.Sprintf("%s:%d", f.File, f.Line))
		}
	}
	if len(missing) > 0 {
		return differentialResult{
			Row: rule.Name(), Owner: set.Rule, Status: "line-mismatch",
			Detail: fmt.Sprintf("built-in %s not in app %s", strings.Join(missing, ","), describe(appPositive)),
		}
	}
	return differentialResult{
		Row: rule.Name(), Owner: set.Rule, Status: "parity",
		Detail: fmt.Sprintf("%s", describe(appPositive)),
	}
}

func rowVerdict(results []differentialResult) string {
	verdict := "parity"
	for _, r := range results {
		switch r.Status {
		case "error", "builtin-negative":
			return r.Status
		case "line-mismatch", "route-miss":
			verdict = r.Status
		}
	}
	return verdict
}

func rowDetail(results []differentialResult) string {
	parts := make([]string, 0, len(results))
	for _, r := range results {
		parts = append(parts, r.Owner+"="+r.Status+" ("+r.Detail+")")
	}
	return strings.Join(parts, "; ")
}

func findingsFor(findings []protocol.Finding, rule string) []protocol.Finding {
	var out []protocol.Finding
	for _, f := range findings {
		if f.Rule == rule {
			out = append(out, f)
		}
	}
	return out
}

func lineSet(findings []protocol.Finding) map[string]bool {
	out := make(map[string]bool, len(findings))
	for _, f := range findings {
		out[f.File+":"+fmt.Sprint(f.Line)] = true
	}
	return out
}

func describe(findings []protocol.Finding) string {
	parts := make([]string, 0, len(findings))
	for _, f := range findings {
		parts = append(parts, fmt.Sprintf("%s:%d", f.File, f.Line))
	}
	return strings.Join(parts, ",")
}

func locations(findings []rulekit.Finding) string {
	parts := make([]string, 0, len(findings))
	for _, f := range findings {
		parts = append(parts, fmt.Sprintf("%s:%d", f.File, f.Line))
	}
	return strings.Join(parts, ",")
}

// newFileDiff turns a fixture into a unified diff that adds the whole file.
// Built-in rules read added lines, so this gives them the same content the app
// sees in protocol.File.
// compareRouteCorpus runs both detectors on the 8.3 route fixtures the app
// claims. It requires the app to report every file and line the built-in
// reports; it does not require the app to fire when the built-in is silent.
func compareRouteCorpus(t *testing.T, rule review.Rule, owner string, manifest apps.BundledManifest, files []protocol.File) []differentialResult {
	t.Helper()
	run, ok := ruleFixtureRunners()[manifest.Name]
	if !ok {
		return nil
	}
	var out []differentialResult
	for _, f := range files {
		if !fixturePathClaimed(manifest, f.Path) {
			continue
		}
		app := run(protocol.Input{
			Protocol: protocol.Version,
			Run:      protocol.RunInfo{Root: ".", Scope: "fixture", Mode: "review"},
			Files:    []protocol.File{{Path: f.Path, Status: "added", Content: f.Content}},
		})
		builtin := rule.Check(newFileDiff(f.Path, f.Content))
		if len(builtin) == 0 {
			continue
		}
		appLines := lineSet(findingsFor(app.Findings, owner))
		var missing []string
		for _, finding := range builtin {
			if !appLines[finding.File+":"+fmt.Sprint(finding.Line)] {
				missing = append(missing, fmt.Sprintf("%s:%d", finding.File, finding.Line))
			}
		}
		if len(missing) > 0 {
			out = append(out, differentialResult{
				Row: rule.Name(), Owner: owner, Status: "route-miss",
				Detail: fmt.Sprintf("%s: built-in %s not in app %s", f.Path, strings.Join(missing, ","), describe(findingsFor(app.Findings, owner))),
			})
		}
	}
	return out
}

func newFileDiff(file, content string) string {
	lines := strings.Split(content, "\n")
	if len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	var b strings.Builder
	fmt.Fprintf(&b, "diff --git a/%s b/%s\nnew file mode 100644\n--- /dev/null\n+++ b/%s\n", file, file, file)
	fmt.Fprintf(&b, "@@ -0,0 +1,%d @@\n", len(lines))
	for _, line := range lines {
		b.WriteString("+")
		b.WriteString(line)
		b.WriteString("\n")
	}
	return b.String()
}
