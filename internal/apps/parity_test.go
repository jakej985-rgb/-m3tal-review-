package apps

import (
	"flag"
	"fmt"
	"os"
	"sort"
	"strings"
	"testing"
)

const (
	ownershipDocPath  = "../../docs/analyzer-ownership-inventory.md"
	ownershipDocBegin = "<!-- BEGIN GENERATED RULE OWNERSHIP -->"
	ownershipDocEnd   = "<!-- END GENERATED RULE OWNERSHIP -->"
)

var updateOwnershipDoc = flag.Bool("update-ownership-doc", false,
	"rewrite the generated ownership table in docs/analyzer-ownership-inventory.md")

func TestRegistryParityMatchesBundledManifests(t *testing.T) {
	reg, err := LoadRegistry()
	if err != nil {
		t.Fatalf("LoadRegistry: %v", err)
	}
	manifests, err := LoadBundledManifests()
	if err != nil {
		t.Fatalf("LoadBundledManifests: %v", err)
	}
	if len(manifests) == 0 {
		t.Fatal("no bundled manifests found")
	}
	for _, iss := range CheckParity(reg, manifests, nil) {
		t.Errorf("parity issue: %s", iss)
	}
}

func TestRegistryParityDetectsExtensionDrift(t *testing.T) {
	reg, err := LoadRegistry()
	if err != nil {
		t.Fatalf("LoadRegistry: %v", err)
	}
	manifests, err := LoadBundledManifests()
	if err != nil {
		t.Fatalf("LoadBundledManifests: %v", err)
	}
	drifted := cloneManifests(manifests)
	drifted[0].Extensions = append(drifted[0].Extensions, ".zzz")
	issues := CheckParity(reg, drifted, nil)
	if !containsSubstring(issues, ".zzz") {
		t.Fatalf("expected drift issue for .zzz, got %v", issues)
	}
}

func TestRegistryParityDetectsMissingRegistryEntry(t *testing.T) {
	reg, err := LoadRegistry()
	if err != nil {
		t.Fatalf("LoadRegistry: %v", err)
	}
	manifests, err := LoadBundledManifests()
	if err != nil {
		t.Fatalf("LoadBundledManifests: %v", err)
	}
	drifted := cloneManifests(manifests)
	drifted[0].Name = "review-not-in-registry"
	issues := CheckParity(reg, drifted, nil)
	if !containsSubstring(issues, "not in registry.json") {
		t.Fatalf("expected missing registry entry issue, got %v", issues)
	}
}

func TestRegistryParityDetectsDescribeDrift(t *testing.T) {
	reg, err := LoadRegistry()
	if err != nil {
		t.Fatalf("LoadRegistry: %v", err)
	}
	manifests, err := LoadBundledManifests()
	if err != nil {
		t.Fatalf("LoadBundledManifests: %v", err)
	}
	first := manifests[0]
	app := App{Name: first.Name, Rules: nil}
	issues := CheckParity(reg, manifests, []App{app})
	if !containsSubstring(issues, "manifest rules and Describe rules differ") {
		t.Fatalf("expected manifest/Describe drift issue, got %v", issues)
	}
}

func TestRegistryExemptionsHaveReasons(t *testing.T) {
	reg, err := LoadRegistry()
	if err != nil {
		t.Fatalf("LoadRegistry: %v", err)
	}
	manifests, err := LoadBundledManifests()
	if err != nil {
		t.Fatalf("LoadBundledManifests: %v", err)
	}
	if issues := exemptionIssues(reg, manifests, RegistryExemptions); len(issues) > 0 {
		t.Errorf("registry exemptions are not valid: %v", issues)
	}
}

// TestRegistryExemptionChecksCanFail proves the exemption rules reject bad data.
func TestRegistryExemptionChecksCanFail(t *testing.T) {
	reg, err := LoadRegistry()
	if err != nil {
		t.Fatalf("LoadRegistry: %v", err)
	}
	manifests, err := LoadBundledManifests()
	if err != nil {
		t.Fatalf("LoadBundledManifests: %v", err)
	}
	bad := []RegistryExemption{
		{App: "review-go", Claim: ".not-claimed", Reason: "test"},
		{App: "review-unknown", Claim: ".go", Reason: "test"},
		{App: "review-go", Claim: ".go", Reason: ""},
	}
	issues := exemptionIssues(reg, manifests, bad)
	if len(issues) != 4 {
		t.Fatalf("expected 4 exemption issues, got %d: %v", len(issues), issues)
	}
}

func exemptionIssues(reg Registry, manifests []BundledManifest, exemptions []RegistryExemption) []string {
	regByName := make(map[string]RegistryEntry, len(reg.Apps))
	for _, e := range reg.Apps {
		regByName[e.Name] = e
	}
	manifestByName := make(map[string]Manifest, len(manifests))
	for _, m := range manifests {
		manifestByName[m.Name] = m.Manifest
	}
	var issues []string
	for _, ex := range exemptions {
		if strings.TrimSpace(ex.Reason) == "" {
			issues = append(issues, fmt.Sprintf("exemption %s %s has no written reason", ex.App, ex.Claim))
		}
		m, ok := manifestByName[ex.App]
		if !ok {
			issues = append(issues, fmt.Sprintf("exemption names unknown app %q", ex.App))
			continue
		}
		if entry, ok := regByName[ex.App]; ok {
			if hasFold(entry.Extensions, ex.Claim) || hasExact(entry.FilePatterns, ex.Claim) {
				issues = append(issues, fmt.Sprintf("exemption %s %s is stale: registry.json already lists it", ex.App, ex.Claim))
			}
		}
		if !hasFold(m.Extensions, ex.Claim) && !hasExact(m.FilePatterns, ex.Claim) {
			issues = append(issues, fmt.Sprintf("exemption %s %s is stale: the manifest does not claim it", ex.App, ex.Claim))
		}
	}
	return issues
}

func TestOwnershipParityDetectsDuplicateRuleIDs(t *testing.T) {
	reg, err := LoadRegistry()
	if err != nil {
		t.Fatalf("LoadRegistry: %v", err)
	}
	manifests, err := LoadBundledManifests()
	if err != nil {
		t.Fatalf("LoadBundledManifests: %v", err)
	}

	same := cloneManifests(manifests)
	same[0].Rules = append(same[0].Rules, same[0].Rules[0])
	if issues := CheckParity(reg, same, nil); !containsSubstring(issues, "declared twice") {
		t.Fatalf("expected a same-app duplicate issue, got %v", issues)
	}

	cross := cloneManifests(manifests)
	cross[1].Rules = append(cross[1].Rules, cross[0].Rules[0])
	if issues := CheckParity(reg, cross, nil); !containsSubstring(issues, "declared by both") {
		t.Fatalf("expected a cross-app duplicate issue, got %v", issues)
	}
}

func TestOwnershipRuleIDsAreUnique(t *testing.T) {
	manifests, err := LoadBundledManifests()
	if err != nil {
		t.Fatalf("LoadBundledManifests: %v", err)
	}
	owner := make(map[string]string)
	for _, m := range manifests {
		for _, rule := range m.Rules {
			if err := ValidateRuleID(rule); err != nil {
				t.Errorf("%s: rule %q: %v", m.Name, rule, err)
			}
			if prev, ok := owner[rule]; ok {
				t.Errorf("rule %q is declared by both %s and %s", rule, prev, m.Name)
			}
			owner[rule] = m.Name
		}
	}
}

func TestOwnershipTableMatchesDocs(t *testing.T) {
	manifests, err := LoadBundledManifests()
	if err != nil {
		t.Fatalf("LoadBundledManifests: %v", err)
	}
	want := ownershipTable(manifests)

	data, err := os.ReadFile(ownershipDocPath)
	if err != nil {
		t.Fatalf("read %s: %v", ownershipDocPath, err)
	}
	doc := string(data)
	start := strings.Index(doc, ownershipDocBegin)
	end := strings.Index(doc, ownershipDocEnd)
	if start < 0 || end < start {
		t.Fatalf("%s has no generated ownership block", ownershipDocPath)
	}
	end += len(ownershipDocEnd)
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
	t.Fatalf("generated ownership table in %s is stale; rerun with -update-ownership-doc\ngot:\n%s\nwant:\n%s",
		ownershipDocPath, got, want)
}

// ownershipTable renders the docs table: one row per app rule.
func ownershipTable(manifests []BundledManifest) string {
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
	b.WriteString("<!-- BEGIN GENERATED RULE OWNERSHIP -->\n")
	b.WriteString("| Rule | Owner | Category |\n")
	b.WriteString("| :--- | :--- | :--- |\n")
	for _, r := range rows {
		fmt.Fprintf(&b, "| `%s` | `%s` | %s |\n", r.rule, r.owner, r.category)
	}
	fmt.Fprintf(&b, "| **Total** | **%d rules** | |\n", len(rows))
	b.WriteString("<!-- END GENERATED RULE OWNERSHIP -->")
	return b.String()
}

func cloneManifests(in []BundledManifest) []BundledManifest {
	out := make([]BundledManifest, len(in))
	for i, m := range in {
		out[i] = m
		out[i].Extensions = append([]string(nil), m.Extensions...)
		out[i].FilePatterns = append([]string(nil), m.FilePatterns...)
		out[i].Rules = append([]string(nil), m.Rules...)
	}
	return out
}

func containsSubstring(list []string, sub string) bool {
	for _, v := range list {
		if strings.Contains(v, sub) {
			return true
		}
	}
	return false
}
