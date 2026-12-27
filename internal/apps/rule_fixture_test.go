package apps_test

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"

	"github.com/jakej985-rgb/m3tal-review/internal/apps"
	"github.com/jakej985-rgb/m3tal-review/internal/apps/cpp"
	"github.com/jakej985-rgb/m3tal-review/internal/apps/dart"
	"github.com/jakej985-rgb/m3tal-review/internal/apps/golang"
	"github.com/jakej985-rgb/m3tal-review/internal/apps/jvm"
	"github.com/jakej985-rgb/m3tal-review/internal/apps/python"
	"github.com/jakej985-rgb/m3tal-review/internal/apps/repo"
	"github.com/jakej985-rgb/m3tal-review/internal/apps/rust"
	"github.com/jakej985-rgb/m3tal-review/internal/apps/shell"
	"github.com/jakej985-rgb/m3tal-review/internal/apps/sql"
	"github.com/jakej985-rgb/m3tal-review/internal/apps/ts"
	"github.com/jakej985-rgb/m3tal-review/protocol"
)

// ruleFixtureRoot holds one directory per declared app rule:
//
//	testdata/rules/<app>/<bug|security|slop>/<slug>/positive.<suffix>
//	testdata/rules/<app>/<bug|security|slop>/<slug>/negative.<suffix>
//
// The suffix selects the path the app sees. A plain suffix such as "go" gives
// "fixture.go". Special suffixes map to the paths that file-pattern rules need:
// Dockerfile, workflow.yml, workflow.yaml, env, package.json, requirements.txt
// and tf.
const ruleFixtureRoot = "testdata/rules"

// rulePrefixByApp maps a directory-level app name to its rule ID prefix.
var rulePrefixByApp = map[string]string{
	"review-go":     "go",
	"review-ts":     "ts",
	"review-python": "py",
	"review-shell":  "shell",
	"review-repo":   "repo",
	"review-rust":   "rust",
	"review-cpp":    "cpp",
	"review-jvm":    "jvm",
	"review-dart":   "dart",
	"review-sql":    "sql",
}

type ruleFixtureFile struct {
	Path    string
	Content string
}

type ruleFixtureSet struct {
	App      string
	Rule     string
	Dir      string
	Positive ruleFixtureFile
	Negative ruleFixtureFile
}

// TestRuleFixtures runs every declared app rule on its positive and negative
// fixture. It runs apps in process, so it needs no built binary and works on
// every OS.
func TestRuleFixtures(t *testing.T) {
	sets, problems := parseRuleFixtureSets(ruleFixtureRoot)
	for _, problem := range problems {
		t.Error(problem)
	}
	if len(sets) == 0 {
		t.Fatalf("no rule fixtures under %s", ruleFixtureRoot)
	}
	for _, set := range sets {
		set := set
		subtest := set.App + "/" + strings.TrimPrefix(set.Rule, rulePrefixByApp[set.App]+"/")
		t.Run(subtest, func(t *testing.T) {
			for _, issue := range runRuleFixture(t, set) {
				t.Error(issue)
			}
		})
	}
}

// TestRuleFixtureCoverage prints owned / declared / with fixtures per app and
// fails unless every declared rule has a positive and a negative fixture.
func TestRuleFixtureCoverage(t *testing.T) {
	manifests, err := apps.LoadBundledManifests()
	if err != nil {
		t.Fatalf("LoadBundledManifests: %v", err)
	}
	sets, problems := parseRuleFixtureSets(ruleFixtureRoot)
	problems = append(problems, ruleCoverageIssues(manifests, sets)...)

	byApp := make(map[string]int)
	for _, s := range sets {
		byApp[s.App]++
	}
	owned, covered := 0, 0
	t.Logf("%-14s %7s %7s", "app", "rules", "fixtures")
	for _, m := range manifests {
		have := byApp[m.Name]
		t.Logf("%-14s %7d %7d", m.Name, len(m.Rules), have)
		owned += len(m.Rules)
		covered += have
	}
	t.Logf("%-14s %7d %7d", "total", owned, covered)

	for _, problem := range problems {
		t.Error(problem)
	}
	if owned != covered {
		t.Errorf("coverage is %d/%d rules with a positive and negative fixture", covered, owned)
	}
}

// TestRuleFixtureCoverageRejectsMissingPair proves the coverage check fails when
// a declared rule has no fixture directory.
func TestRuleFixtureCoverageRejectsMissingPair(t *testing.T) {
	manifests := []apps.BundledManifest{{
		Manifest: apps.Manifest{Name: "review-x", Rules: []string{"x/bug/example"}},
	}}
	issues := ruleCoverageIssues(manifests, nil)
	if len(issues) != 1 || !strings.Contains(issues[0], "x/bug/example") {
		t.Fatalf("expected one missing-fixture issue for x/bug/example, got %v", issues)
	}
}

// TestRuleFixtureRunnerRejectsFiringNegative proves the runner fails when a
// negative fixture still triggers its rule.
func TestRuleFixtureRunnerRejectsFiringNegative(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "review-go", "bug", "empty-branch")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	bad := "package fixture\n\nfunc check(ok bool) {\n\tif ok {\n\t}\n}\n"
	if err := os.WriteFile(filepath.Join(dir, "positive.go"), []byte(bad), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "negative.go"), []byte(bad), 0o644); err != nil {
		t.Fatal(err)
	}
	sets, problems := parseRuleFixtureSets(root)
	if len(problems) != 0 || len(sets) != 1 {
		t.Fatalf("parse: sets=%d problems=%v", len(sets), problems)
	}
	issues := runRuleFixture(t, sets[0])
	if len(issues) == 0 || !strings.Contains(strings.Join(issues, "\n"), "negative fixture fires") {
		t.Fatalf("expected a firing-negative issue, got %v", issues)
	}
}

// TestRuleFixtureRunnerRejectsNonFiringPositive proves the runner fails when a
// positive fixture does not trigger its rule.
func TestRuleFixtureRunnerRejectsNonFiringPositive(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "review-go", "bug", "empty-branch")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	clean := "package fixture\n\nfunc ok() int { return 1 }\n"
	if err := os.WriteFile(filepath.Join(dir, "positive.go"), []byte(clean), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "negative.go"), []byte(clean), 0o644); err != nil {
		t.Fatal(err)
	}

	sets, problems := parseRuleFixtureSets(root)
	if len(problems) != 0 {
		t.Fatalf("unexpected parse problems: %v", problems)
	}
	if len(sets) != 1 {
		t.Fatalf("expected one fixture set, got %d", len(sets))
	}
	issues := runRuleFixture(t, sets[0])
	if len(issues) == 0 || !strings.Contains(strings.Join(issues, "\n"), "does not fire") {
		t.Fatalf("expected a non-firing positive issue, got %v", issues)
	}
}

func ruleFixtureRunners() map[string]func(protocol.Input) protocol.Output {
	return map[string]func(protocol.Input) protocol.Output{
		"review-go":     golang.Run,
		"review-ts":     ts.App{}.Run,
		"review-python": python.App{}.Run,
		"review-shell":  shell.App{}.Run,
		"review-repo":   repo.App{}.Run,
		"review-rust":   rust.App{}.Run,
		"review-cpp":    cpp.App{}.Run,
		"review-jvm":    jvm.App{}.Run,
		"review-dart":   dart.App{}.Run,
		"review-sql":    sql.App{}.Run,
	}
}

func parseRuleFixtureSets(root string) ([]ruleFixtureSet, []string) {
	var problems []string
	byDir := make(map[string]map[string]string)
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
		dir := filepath.Dir(rel)
		if byDir[dir] == nil {
			byDir[dir] = make(map[string]string)
		}
		byDir[dir][filepath.Base(rel)] = p
		return nil
	})
	if err != nil {
		return nil, []string{fmt.Sprintf("walk %s: %v", root, err)}
	}

	dirs := make([]string, 0, len(byDir))
	for dir := range byDir {
		dirs = append(dirs, dir)
	}
	sort.Strings(dirs)

	var sets []ruleFixtureSet
	for _, dir := range dirs {
		parts := strings.Split(filepath.ToSlash(dir), "/")
		if len(parts) != 3 {
			problems = append(problems, fmt.Sprintf("%s: want <app>/<category>/<slug>", dir))
			continue
		}
		files := byDir[dir]
		if len(files) != 2 {
			problems = append(problems, fmt.Sprintf("%s: want exactly positive.* and negative.*, got %d file(s)", dir, len(files)))
			continue
		}
		prefix, ok := rulePrefixByApp[parts[0]]
		if !ok {
			problems = append(problems, fmt.Sprintf("%s: unknown app %q", dir, parts[0]))
			continue
		}
		set := ruleFixtureSet{App: parts[0], Rule: prefix + "/" + parts[1] + "/" + parts[2], Dir: dir}
		complete := true
		specs := []struct {
			kind string
			dst  *ruleFixtureFile
		}{
			{kind: "positive", dst: &set.Positive},
			{kind: "negative", dst: &set.Negative},
		}
		for _, spec := range specs {
			name, problem := singleFixtureFile(files, spec.kind)
			if problem != "" {
				problems = append(problems, dir+": "+problem)
				complete = false
				continue
			}
			suffix := strings.TrimPrefix(name, spec.kind+".")
			target, problem := fixtureTargetPath(suffix)
			if problem != "" {
				problems = append(problems, dir+": "+problem)
				complete = false
				continue
			}
			data, err := os.ReadFile(files[name])
			if err != nil {
				problems = append(problems, fmt.Sprintf("%s: %v", name, err))
				complete = false
				continue
			}
			*spec.dst = ruleFixtureFile{Path: target, Content: string(data)}
		}
		if complete {
			sets = append(sets, set)
		}
	}
	return sets, problems
}

func singleFixtureFile(files map[string]string, kind string) (string, string) {
	var found []string
	for name := range files {
		if strings.HasPrefix(name, kind+".") {
			found = append(found, name)
		}
	}
	sort.Strings(found)
	switch len(found) {
	case 0:
		return "", "missing " + kind + ".*"
	case 1:
		return found[0], ""
	default:
		return "", "more than one " + kind + ".* file"
	}
}

func fixtureTargetPath(suffix string) (string, string) {
	switch suffix {
	case "Dockerfile":
		return "Dockerfile", ""
	case "workflow.yml":
		return ".github/workflows/fixture.yml", ""
	case "workflow.yaml":
		return ".github/workflows/fixture.yaml", ""
	case "migration.sql":
		return "supabase/migrations/fixture.sql", ""
	case "env":
		return ".env", ""
	case "package.json":
		return "package.json", ""
	case "requirements.txt":
		return "requirements.txt", ""
	case "tf":
		return "main.tf", ""
	}
	if suffix == "" || strings.ContainsAny(suffix, `/\`) {
		return "", fmt.Sprintf("unsupported fixture suffix %q", suffix)
	}
	return "fixture." + suffix, ""
}

func runRuleFixture(t *testing.T, set ruleFixtureSet) []string {
	t.Helper()
	run, ok := ruleFixtureRunners()[set.App]
	if !ok {
		return []string{fmt.Sprintf("%s: no in-process runner for app %s", set.Dir, set.App)}
	}
	var issues []string
	positive := runFixture(t, set, set.Positive, run, true)
	if !hasRule(positive, set.Rule) {
		issues = append(issues, fmt.Sprintf("%s: positive fixture does not fire %s", set.Dir, set.Rule))
	}
	negative := runFixture(t, set, set.Negative, run, false)
	if hasRule(negative, set.Rule) {
		issues = append(issues, fmt.Sprintf("%s: negative fixture fires %s", set.Dir, set.Rule))
	}
	return issues
}

// externalToolStub gives the four wrapper rules a deterministic tool to call.
// CI has no eslint, ruff or cargo clippy, so the stub proves that the wrapper
// maps tool output to the rule. It does not test the external tool itself.
func externalToolStub(t *testing.T, set ruleFixtureSet, defect bool) (tool, output string, ok bool) {
	switch set.Rule {
	case "ts/bug/eslint-diagnostic":
		t.Setenv("M3TAL_REVIEW_ALLOW_ESLINT", "1")
		if !defect {
			return "eslint", "[]", true
		}
		return "eslint", `[{"messages":[{"ruleId":"no-unused-vars","severity":2,"message":"unused variable","line":2}]}]`, true
	case "py/bug/ruff-diagnostic":
		if !defect {
			return "ruff", "[]", true
		}
		return "ruff", `[{"code":"F401","message":"unused import","location":{"row":2,"column":1}}]`, true
	case "py/security/ruff-security":
		if !defect {
			return "ruff", "[]", true
		}
		return "ruff", `[{"code":"S105","message":"hardcoded password","location":{"row":2,"column":1}}]`, true
	case "rust/bug/clippy-diagnostic":
		if !defect {
			return "cargo", "", true
		}
		return "cargo", `{"reason":"compiler-message","message":{"level":"warning","message":"unused variable","code":{"code":"clippy::let_and_return"},"spans":[{"file_name":"fixture.rs","line_start":2,"is_primary":true}]}}`, true
	}
	return "", "", false
}

func writeStubTool(t *testing.T, dir, tool, output string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		script := "@echo off\r\n"
		if output != "" {
			script += "echo " + output + "\r\n"
		}
		if err := os.WriteFile(filepath.Join(dir, tool+".bat"), []byte(script), 0o755); err != nil {
			t.Fatalf("write %s stub: %v", tool, err)
		}
		return
	}
	script := "#!/bin/sh\n"
	if output != "" {
		script += "cat <<'STUB'\n" + output + "\nSTUB\n"
	}
	if err := os.WriteFile(filepath.Join(dir, tool), []byte(script), 0o755); err != nil {
		t.Fatalf("write %s stub: %v", tool, err)
	}
}

func runFixture(t *testing.T, set ruleFixtureSet, f ruleFixtureFile, run func(protocol.Input) protocol.Output, defect bool) protocol.Output {
	t.Helper()
	in := protocol.Input{
		Protocol: protocol.Version,
		Run:      protocol.RunInfo{Root: ".", Scope: "fixture", Mode: "review"},
		Files:    []protocol.File{{Path: f.Path, Status: "added", Content: f.Content}},
	}
	if tool, output, ok := externalToolStub(t, set, defect); ok {
		dir := t.TempDir()
		writeStubTool(t, dir, tool, output)
		t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
		if set.Rule == "rust/bug/clippy-diagnostic" {
			if err := os.WriteFile(filepath.Join(dir, "Cargo.toml"), []byte("[package]\nname = \"fixture\"\nversion = \"0.1.0\"\n"), 0o644); err != nil {
				t.Fatalf("%s: write Cargo.toml: %v", set.Dir, err)
			}
			if err := os.WriteFile(filepath.Join(dir, filepath.FromSlash(f.Path)), []byte(f.Content), 0o644); err != nil {
				t.Fatalf("%s: write %s: %v", set.Dir, f.Path, err)
			}
			in.Run.Root = dir
			in.Config = map[string]any{"allow_clippy": true}
		}
	}
	if set.Rule == "go/bug/vet-diagnostic" {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module fixture\n\ngo 1.21\n"), 0o644); err != nil {
			t.Fatalf("%s: write go.mod: %v", set.Dir, err)
		}
		if err := os.WriteFile(filepath.Join(dir, filepath.FromSlash(f.Path)), []byte(f.Content), 0o644); err != nil {
			t.Fatalf("%s: write %s: %v", set.Dir, f.Path, err)
		}
		in.Run.Root = dir
		in.Run.Mode = "audit"
	}
	return run(in)
}

func hasRule(out protocol.Output, rule string) bool {
	for _, f := range out.Findings {
		if f.Rule == rule {
			return true
		}
	}
	return false
}

// ruleCoverageIssues returns one message per declared rule without a fixture and
// per fixture that names an undeclared app rule.
// fixturePathClaimed reports whether the app would receive the fixture path
// through apps.Route. A fixture on an unclaimed path cannot occur in production.
func fixturePathClaimed(m apps.BundledManifest, target string) bool {
	a := apps.App{Name: m.Name, Extensions: m.Extensions, FilePatterns: m.FilePatterns}
	plan := apps.Route([]apps.App{a}, apps.Registry{}, []protocol.File{{Path: target, Status: "added"}})
	return len(plan.ByApp[m.Name]) == 1
}

func ruleCoverageIssues(manifests []apps.BundledManifest, sets []ruleFixtureSet) []string {
	appOf := make(map[string]string)
	for _, m := range manifests {
		for _, rule := range m.Rules {
			appOf[rule] = m.Name
		}
	}
	manifestOf := make(map[string]apps.BundledManifest, len(manifests))
	for _, m := range manifests {
		manifestOf[m.Name] = m
	}
	var issues []string
	have := make(map[string]bool, len(sets))
	for _, s := range sets {
		app, ok := appOf[s.Rule]
		if !ok {
			issues = append(issues, fmt.Sprintf("%s: %s is not a declared rule", s.Dir, s.Rule))
			continue
		}
		if app != s.App {
			issues = append(issues, fmt.Sprintf("%s: rule %s belongs to %s, not %s", s.Dir, s.Rule, app, s.App))
		}
		if m, ok := manifestOf[s.App]; ok && !fixturePathClaimed(m, s.Positive.Path) {
			issues = append(issues, fmt.Sprintf("%s: path %s is not claimed by %s", s.Dir, s.Positive.Path, s.App))
		}
		have[s.Rule] = true
	}
	var missing []string
	for rule := range appOf {
		if !have[rule] {
			missing = append(missing, rule)
		}
	}
	sort.Strings(missing)
	for _, rule := range missing {
		issues = append(issues, fmt.Sprintf("%s: no positive/negative fixture for %s", appOf[rule], rule))
	}
	return issues
}
