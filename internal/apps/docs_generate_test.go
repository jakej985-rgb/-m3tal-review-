package apps_test

import (
	"flag"
	"fmt"
	"os"
	"sort"
	"strings"
	"testing"

	"github.com/jakej985-rgb/m3tal-review/internal/apps"
	"github.com/jakej985-rgb/m3tal-review/internal/review"
)

const ownershipDocPath = "../../docs/analyzer-ownership-inventory.md"

const (
	ownershipDocBegin = "<!-- BEGIN GENERATED RULE OWNERSHIP -->"
	ownershipDocEnd   = "<!-- END GENERATED RULE OWNERSHIP -->"
	coverageDocBegin  = "<!-- BEGIN GENERATED RULE COVERAGE -->"
	coverageDocEnd    = "<!-- END GENERATED RULE COVERAGE -->"
)

var updateOwnershipDoc = flag.Bool("update-ownership-doc", false,
	"rewrite the generated ownership and coverage blocks in docs/analyzer-ownership-inventory.md")

// TestOwnershipTableMatchesDocs keeps both generated blocks in the inventory in
// step with the manifests, the fixture tree and the rule registries.
func TestOwnershipTableMatchesDocs(t *testing.T) {
	manifests, err := apps.LoadBundledManifests()
	if err != nil {
		t.Fatalf("LoadBundledManifests: %v", err)
	}
	sets, problems := parseRuleFixtureSets(ruleFixtureRoot)
	if len(problems) > 0 {
		t.Fatalf("fixtures: %s", strings.Join(problems, "; "))
	}
	want := ownershipTable(manifests) + "\n\n" + coverageTable(manifests, sets)

	data, err := os.ReadFile(ownershipDocPath)
	if err != nil {
		t.Fatalf("read %s: %v", ownershipDocPath, err)
	}
	doc := string(data)
	start := strings.Index(doc, ownershipDocBegin)
	end := strings.Index(doc, coverageDocEnd)
	if start < 0 || end < 0 || end < start {
		t.Fatalf("%s has no generated ownership/coverage blocks", ownershipDocPath)
	}
	end += len(coverageDocEnd)
	got := doc[start:end]
	if got == want {
		return
	}
	if *updateOwnershipDoc {
		updated := doc[:start] + want + doc[end:]
		if err := os.WriteFile(ownershipDocPath, []byte(updated), 0o644); err != nil {
			t.Fatalf("write %s: %v", ownershipDocPath, err)
		}
		return
	}
	t.Fatalf("generated blocks in %s are stale; rerun with -update-ownership-doc\ngot:\n%s\nwant:\n%s",
		ownershipDocPath, got, want)
}

// ownershipTable renders one row per app rule, sorted by rule ID.
func ownershipTable(manifests []apps.BundledManifest) string {
	type row struct{ rule, owner, category string }
	var rows []row
	for _, bm := range manifests {
		for _, rule := range bm.Rules {
			category := ""
			if parts := strings.Split(rule, "/"); len(parts) == 3 {
				category = parts[1]
			}
			rows = append(rows, row{rule: rule, owner: bm.Name, category: category})
		}
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].rule < rows[j].rule })

	var b strings.Builder
	b.WriteString(ownershipDocBegin + "\n")
	b.WriteString("| Rule | Owner | Category |\n")
	b.WriteString("| :--- | :--- | :--- |\n")
	for _, r := range rows {
		fmt.Fprintf(&b, "| `%s` | `%s` | %s |\n", r.rule, r.owner, r.category)
	}
	fmt.Fprintf(&b, "| **Total** | **%d rules** | |\n", len(rows))
	b.WriteString(ownershipDocEnd)
	return b.String()
}

func coverageTable(manifests []apps.BundledManifest, sets []ruleFixtureSet) string {
	have := make(map[string]int, len(manifests))
	for _, s := range sets {
		have[s.App]++
	}
	sorted := append([]apps.BundledManifest(nil), manifests...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Name < sorted[j].Name })

	declared, covered := 0, 0
	for _, m := range sorted {
		declared += len(m.Rules)
		covered += have[m.Name]
	}
	retired := len(review.RetiredBuiltinRules())
	registered := len(review.DefaultRules(""))
	coreOnly := 0
	for _, row := range legacyOverlaps {
		if strings.HasPrefix(row.Retirement, "core-only") {
			coreOnly++
		}
	}

	var b strings.Builder
	b.WriteString(coverageDocBegin + "\n")
	fmt.Fprintf(&b, "%d apps; %d declared app rules; %d have a positive and a negative fixture.\n",
		len(sorted), declared, covered)
	fmt.Fprintf(&b, "%d built-in rules are registered; %d retired; %d core-only.\n\n",
		registered, retired, coreOnly)
	b.WriteString("| App | Declared | With fixtures |\n")
	b.WriteString("| :--- | ---: | ---: |\n")
	for _, m := range sorted {
		fmt.Fprintf(&b, "| `%s` | %d | %d |\n", m.Name, len(m.Rules), have[m.Name])
	}
	fmt.Fprintf(&b, "| **Total** | **%d** | **%d** |\n", declared, covered)
	b.WriteString(coverageDocEnd)
	return b.String()
}
