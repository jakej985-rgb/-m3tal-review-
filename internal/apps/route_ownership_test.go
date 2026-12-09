package apps_test

import (
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/jakej985-rgb/m3tal-review/internal/apps"
	"github.com/jakej985-rgb/m3tal-review/internal/apps/repo"
	"github.com/jakej985-rgb/m3tal-review/internal/apps/shell"
	"github.com/jakej985-rgb/m3tal-review/protocol"
)

// routeOwner names one app and the rule families it owns on a contested path.
// A family is a rule ID or a path.Match pattern over rule IDs.
type routeOwner struct {
	App      string
	Families []string
}

// routeOverlapPath is an allowlist row for a path pattern that two apps claim.
// The row says which rule families each app owns and why both claims stay.
type routeOverlapPath struct {
	Pattern string // the file pattern as a manifest declares it
	Probe   string // a concrete path that matches Pattern
	Owners  []routeOwner
	Reason  string
}

// routeFamilyExemption records a rule that a family lists but the fixture does
// not cover. Every exemption needs a written reason.
type routeFamilyExemption struct {
	App    string
	Rule   string
	Reason string
}

var routeFamilyExemptions = []routeFamilyExemption{
	{
		App:    "review-shell",
		Rule:   "shell/bug/cd-without-exit",
		Reason: "The detector matches only a line that starts with \"cd\". A shell line in a Dockerfile starts with \"RUN\", so the rule cannot match. review-shell keeps the rule for .sh files.",
	},
}

func dockerfileOwners() []routeOwner {
	return []routeOwner{
		{App: "review-repo", Families: []string{"repo/security/docker-*", "repo/security/hardcoded-secret"}},
		{App: "review-shell", Families: []string{
			"shell/bug/cd-without-exit",
			"shell/bug/unquoted-var-expansion",
			"shell/security/pipe-to-shell",
			"shell/security/unquoted-rm-var",
			"shell/security/eval-var",
		}},
	}
}

func workflowOwners() []routeOwner {
	return []routeOwner{
		{App: "review-repo", Families: []string{
			"repo/bug/gha-secrets-in-if",
			"repo/security/gha-script-injection",
			"repo/security/gha-missing-permissions",
			"repo/security/hardcoded-secret",
			"repo/security/k8s-privileged",
		}},
		{App: "review-shell", Families: []string{
			"shell/security/actions-write-all",
			"shell/security/actions-unpinned-uses",
		}},
	}
}

var routeOverlapPaths = []routeOverlapPath{
	{
		Pattern: "Dockerfile",
		Probe:   "Dockerfile",
		Owners:  dockerfileOwners(),
		Reason:  "review-repo owns container hardening; review-shell owns shell commands inside RUN lines. The rule sets do not overlap.",
	},
	{
		Pattern: "Dockerfile.*",
		Probe:   "Dockerfile.probe",
		Owners:  dockerfileOwners(),
		Reason:  "Same split as Dockerfile: container rules from review-repo, shell-command rules from review-shell.",
	},
	{
		Pattern: ".github/workflows/*.yml",
		Probe:   ".github/workflows/probe.yml",
		Owners:  workflowOwners(),
		Reason:  "review-repo owns workflow injection, permissions and secret rules; review-shell owns Actions permissions and pinning. The rule sets do not overlap.",
	},
	{
		Pattern: ".github/workflows/*.yaml",
		Probe:   ".github/workflows/probe.yaml",
		Owners:  workflowOwners(),
		Reason:  "Same split as .github/workflows/*.yml.",
	},
}

// TestRouteOwnershipTable enforces one owner per rule family on contested paths.
//
// It fails when a path pattern routes to two apps and has no allowlist row, when
// a row names an app that no longer claims the path, when a row has no written
// reason, or when one family is listed under two apps. Built-in overlaps live in
// ownership_test.go; this file covers app-to-app routing only.
func TestRouteOwnershipTable(t *testing.T) {
	manifests, reg, appList := routeTestInputs(t)
	for _, issue := range routeOwnershipIssues(appList, reg, manifests, routeOverlapPaths) {
		t.Error(issue)
	}
}

// TestRouteOwnershipTableRejectsInjectedOverlap proves the route table test
// fails when a path gets a second owner without an allowlist row, or when a row
// has no written reason.
func TestRouteOwnershipTableRejectsInjectedOverlap(t *testing.T) {
	manifests, reg, appList := routeTestInputs(t)

	t.Run("two owners without a row", func(t *testing.T) {
		injected := append(append([]apps.App{}, appList...), apps.App{Name: "injected-repo", FilePatterns: []string{"Dockerfile"}})
		issues := routeOwnershipIssues(injected, reg, manifests, nil)
		if !containsIssue(issues, "Dockerfile: pattern routes to") {
			t.Fatalf("expected a missing-row issue for Dockerfile, got %v", issues)
		}
	})

	t.Run("row without a reason", func(t *testing.T) {
		row := routeOverlapPaths[0]
		row.Reason = " "
		issues := routeOwnershipIssues(appList, reg, manifests, []routeOverlapPath{row})
		if !containsIssue(issues, "has no written reason") {
			t.Fatalf("expected a missing-reason issue, got %v", issues)
		}
	})
}

// TestRouteOverlapFixturesReportEachDefectOnce routes the contested fixture files
// through apps.Route, runs both apps on the files they receive, and checks three
// things: every expected finding appears exactly once, every rule family on a
// contested path is covered by the fixture or exempted with a reason, and no
// finding is reported twice.
func TestRouteOverlapFixturesReportEachDefectOnce(t *testing.T) {
	manifests, reg, appList := routeTestInputs(t)
	rulesByApp := make(map[string][]string, len(manifests))
	for _, m := range manifests {
		rulesByApp[m.Name] = m.Rules
	}

	files := loadRouteFixtures(t)
	plan := apps.Route(appList, reg, files)

	type finding struct {
		App      string
		Rule     string
		File     string
		Category string
		Line     int
	}
	var got []finding
	for _, a := range []struct {
		name string
		run  func(protocol.Input) protocol.Output
	}{
		{name: "review-repo", run: repo.App{}.Run},
		{name: "review-shell", run: shell.App{}.Run},
	} {
		routed := plan.ByApp[a.name]
		if len(routed) != len(files) {
			t.Errorf("%s receives %d of %d contested fixture files", a.name, len(routed), len(files))
		}
		out := a.run(protocol.Input{
			Protocol: protocol.Version,
			Run:      protocol.RunInfo{Root: ".", Scope: "fixture", Mode: "review"},
			Files:    routed,
		})
		for _, f := range out.Findings {
			got = append(got, finding{App: a.name, Rule: f.Rule, File: f.File, Category: f.Category, Line: f.Line})
		}
	}

	want := []finding{
		{App: "review-repo", Rule: "repo/security/docker-latest-tag", File: "Dockerfile", Category: "security", Line: 1},
		{App: "review-repo", Rule: "repo/security/docker-root-user", File: "Dockerfile", Category: "security", Line: 2},
		{App: "review-repo", Rule: "repo/security/docker-remote-add", File: "Dockerfile", Category: "security", Line: 3},
		{App: "review-shell", Rule: "shell/security/pipe-to-shell", File: "Dockerfile", Category: "security", Line: 4},
		{App: "review-shell", Rule: "shell/security/eval-var", File: "Dockerfile", Category: "security", Line: 5},
		{App: "review-shell", Rule: "shell/security/unquoted-rm-var", File: "Dockerfile", Category: "security", Line: 6},
		{App: "review-repo", Rule: "repo/security/hardcoded-secret", File: "Dockerfile", Category: "security", Line: 7},
		{App: "review-shell", Rule: "shell/bug/unquoted-var-expansion", File: "Dockerfile", Category: "bug", Line: 8},
		{App: "review-shell", Rule: "shell/security/actions-write-all", File: ".github/workflows/ci.yml", Category: "security", Line: 3},
		{App: "review-repo", Rule: "repo/bug/gha-secrets-in-if", File: ".github/workflows/ci.yml", Category: "bug", Line: 7},
		{App: "review-shell", Rule: "shell/security/actions-unpinned-uses", File: ".github/workflows/ci.yml", Category: "security", Line: 9},
		{App: "review-repo", Rule: "repo/security/gha-script-injection", File: ".github/workflows/ci.yml", Category: "security", Line: 10},
		{App: "review-repo", Rule: "repo/security/hardcoded-secret", File: ".github/workflows/ci.yml", Category: "security", Line: 11},
		{App: "review-repo", Rule: "repo/security/gha-missing-permissions", File: ".github/workflows/release.yaml", Category: "security", Line: 1},
		{App: "review-shell", Rule: "shell/security/actions-unpinned-uses", File: ".github/workflows/release.yaml", Category: "security", Line: 7},
		{App: "review-repo", Rule: "repo/security/k8s-privileged", File: ".github/workflows/k8s-deploy.yaml", Category: "security", Line: 16},
	}

	key := func(f finding) string {
		return strings.Join([]string{f.App, f.Rule, f.File, f.Category, strconv.Itoa(f.Line)}, "|")
	}
	gotKeys := make([]string, 0, len(got))
	for _, f := range got {
		gotKeys = append(gotKeys, key(f))
	}
	wantKeys := make([]string, 0, len(want))
	for _, f := range want {
		wantKeys = append(wantKeys, key(f))
	}
	sort.Strings(gotKeys)
	sort.Strings(wantKeys)
	if strings.Join(gotKeys, "\n") != strings.Join(wantKeys, "\n") {
		t.Fatalf("contested-path findings differ\n got:\n%s\nwant:\n%s", strings.Join(gotKeys, "\n"), strings.Join(wantKeys, "\n"))
	}

	seen := make(map[string]bool, len(got))
	for _, f := range got {
		if seen[key(f)] {
			t.Errorf("%s: rule %s reported twice for %s:%d", f.App, f.Rule, f.File, f.Line)
		}
		seen[key(f)] = true
	}
	covered := func(app, rule string) bool {
		for _, f := range got {
			if f.App == app && f.Rule == rule {
				return true
			}
		}
		return false
	}

	// Every rule family on a contested path must be covered or exempted.
	inFamilies := make(map[string]bool)
	for _, row := range routeOverlapPaths {
		for _, o := range row.Owners {
			for _, family := range o.Families {
				for _, rule := range matchingRules(family, rulesByApp[o.App]) {
					inFamilies[o.App+"|"+rule] = true
				}
			}
		}
	}
	exempt := make(map[string]string, len(routeFamilyExemptions))
	for _, e := range routeFamilyExemptions {
		key := e.App + "|" + e.Rule
		if !inFamilies[key] {
			t.Errorf("%s rule %s: exemption names a rule that no contested path family lists", e.App, e.Rule)
		}
		if strings.TrimSpace(e.Reason) == "" {
			t.Errorf("%s rule %s: exemption has no written reason", e.App, e.Rule)
		}
		if _, dup := exempt[key]; dup {
			t.Errorf("%s rule %s: duplicate exemption", e.App, e.Rule)
		}
		exempt[key] = e.Reason
	}
	for appRule := range inFamilies {
		parts := strings.SplitN(appRule, "|", 2)
		app, rule := parts[0], parts[1]
		if covered(app, rule) {
			continue
		}
		if _, ok := exempt[appRule]; ok {
			continue
		}
		t.Errorf("%s rule %s can fire on a contested path, but no fixture finding covers it and no exemption gives a reason", app, rule)
	}
	for _, e := range routeFamilyExemptions {
		if covered(e.App, e.Rule) {
			t.Errorf("%s rule %s: exemption is stale, the fixture covers it", e.App, e.Rule)
		}
	}
}

func routeTestInputs(t *testing.T) ([]apps.BundledManifest, apps.Registry, []apps.App) {
	t.Helper()
	manifests, err := apps.LoadBundledManifests()
	if err != nil {
		t.Fatalf("LoadBundledManifests: %v", err)
	}
	reg, err := apps.LoadRegistry()
	if err != nil {
		t.Fatalf("LoadRegistry: %v", err)
	}
	return manifests, reg, routeApps(manifests)
}

// routeOwnershipIssues returns one message per routing or allowlist problem.
func routeOwnershipIssues(appList []apps.App, reg apps.Registry, manifests []apps.BundledManifest, table []routeOverlapPath) []string {
	var issues []string
	fail := func(format string, args ...any) {
		issues = append(issues, fmt.Sprintf(format, args...))
	}

	rulesByApp := make(map[string][]string, len(manifests))
	for _, m := range manifests {
		rulesByApp[m.Name] = m.Rules
	}
	byPattern := make(map[string]bool, len(table))
	for _, row := range table {
		if byPattern[row.Pattern] {
			fail("%s: duplicate allowlist row", row.Pattern)
		}
		byPattern[row.Pattern] = true
	}

	for _, row := range table {
		if strings.TrimSpace(row.Reason) == "" {
			fail("%s: allowlist row has no written reason", row.Pattern)
		}
		owners := routeOwners(appList, reg, row.Probe)
		var want []string
		familyOwner := make(map[string]string)
		for _, o := range row.Owners {
			want = append(want, o.App)
			if len(o.Families) == 0 {
				fail("%s: %s has no rule family", row.Pattern, o.App)
			}
			for _, family := range o.Families {
				if prev, ok := familyOwner[family]; ok && prev != o.App {
					fail("%s: family %s is listed under %s and %s", row.Pattern, family, prev, o.App)
				}
				familyOwner[family] = o.App
				if len(matchingRules(family, rulesByApp[o.App])) == 0 {
					fail("%s: %s family %q matches no rule of that app", row.Pattern, o.App, family)
				}
			}
		}
		sort.Strings(want)
		if strings.Join(owners, ",") != strings.Join(want, ",") {
			fail("%s (probe %s): routed to %v, allowlist says %v", row.Pattern, row.Probe, owners, want)
		}
		if len(owners) < 2 {
			fail("%s: allowlist row is stale, only %v claims the path", row.Pattern, owners)
		}
	}

	// Any manifest pattern that routes to two apps needs an allowlist row.
	for _, m := range manifests {
		for _, pattern := range m.FilePatterns {
			probe := strings.ReplaceAll(pattern, "*", "probe")
			owners := routeOwners(appList, reg, probe)
			if len(owners) < 2 {
				continue
			}
			if !byPattern[pattern] {
				fail("%s: pattern routes to %v with no allowlist row", pattern, owners)
			}
		}
	}

	return issues
}

func routeApps(manifests []apps.BundledManifest) []apps.App {
	out := make([]apps.App, 0, len(manifests))
	for _, m := range manifests {
		out = append(out, apps.App{
			Name:         m.Name,
			Version:      m.Version,
			Extensions:   m.Extensions,
			FilePatterns: m.FilePatterns,
		})
	}
	return out
}

func routeOwners(appList []apps.App, reg apps.Registry, filePath string) []string {
	plan := apps.Route(appList, reg, []protocol.File{{Path: filePath, Status: "added"}})
	var owners []string
	for name, list := range plan.ByApp {
		if len(list) > 0 {
			owners = append(owners, name)
		}
	}
	sort.Strings(owners)
	return owners
}

func matchingRules(family string, rules []string) []string {
	var out []string
	for _, rule := range rules {
		if ruleMatchesFamily(family, rule) {
			out = append(out, rule)
		}
	}
	return out
}

func ruleMatchesFamily(family, rule string) bool {
	ok, err := path.Match(family, rule)
	return err == nil && ok
}

func containsIssue(issues []string, substr string) bool {
	for _, issue := range issues {
		if strings.Contains(issue, substr) {
			return true
		}
	}
	return false
}

func loadRouteFixtures(t *testing.T) []protocol.File {
	t.Helper()
	root := filepath.Join("testdata", "route-overlap")
	var out []protocol.File
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		out = append(out, protocol.File{Path: filepath.ToSlash(rel), Status: "added", Content: string(data)})
		return nil
	})
	if err != nil {
		t.Fatalf("walk %s: %v", root, err)
	}
	if len(out) == 0 {
		t.Fatalf("no fixtures under %s", root)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out
}
