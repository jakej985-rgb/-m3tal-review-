package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/jakej985-rgb/m3tal-review/internal/detection/framework"
	"github.com/jakej985-rgb/m3tal-review/internal/detection/language"
	"github.com/jakej985-rgb/m3tal-review/internal/planning"
	"github.com/jakej985-rgb/m3tal-review/internal/repository/scanner"
)

func TestPhase7PolyglotDetectionPlanParityAndDeterminism(t *testing.T) {
	root := phase7Fixture(t)
	opts := detectCLIOptions{
		Target:           root,
		Profile:          "security",
		AmbiguousHeaders: planning.AmbiguousHeadersFamily,
	}
	first, err := loadRepositoryAnalysis(opts)
	if err != nil {
		t.Fatalf("load analysis: %v", err)
	}
	second, err := loadRepositoryAnalysis(opts)
	if err != nil {
		t.Fatalf("reload analysis: %v", err)
	}
	if !reflect.DeepEqual(first.Detection, second.Detection) {
		t.Fatal("detection changed across repeated runs")
	}
	if !reflect.DeepEqual(first.Plan, second.Plan) {
		t.Fatal("planning changed across repeated runs")
	}

	byPath := make(map[string]language.FileDetection, len(first.Detection.Files))
	for _, fd := range first.Detection.Files {
		byPath[fd.Path] = fd
	}
	for path, wantID := range map[string]string{
		"svc/main.go":          "go",
		"py/app.py":            "python",
		"web/src/app.tsx":      "typescript",
		"mobile/lib/main.dart": "dart",
		"android/App.kt":       "kotlin",
		"scripts/run.sh":       "shell",
		"weird/custom.xyz":     "go",
	} {
		if got := byPath[path].LanguageID; got != wantID {
			t.Errorf("%s language = %q, want %q (%+v)", path, got, wantID, byPath[path])
		}
	}
	if got := byPath["native/include/api.h"].Status; got != language.Ambiguous {
		t.Fatalf("native/include/api.h status = %q, want ambiguous", got)
	}
	if got := byPath["web/index.html"]; len(got.Embedded) == 0 || got.Embedded[0].LanguageID != "javascript" {
		t.Fatalf("HTML+JS fixture lost its embedded JavaScript region: %+v", got)
	}
	if got := byPath[".github/workflows/ci.yml"]; len(got.Embedded) == 0 || got.Embedded[0].LanguageID != "shell" {
		t.Fatalf("workflow+Shell fixture lost its run-step region: %+v", got)
	}
	if generated := byPath["gen/api.pb.go"]; generated.Status != language.Excluded {
		t.Fatalf("generated file was not preserved as excluded evidence: %+v", generated)
	}
	if _, ok := byPath["node_modules/pkg/index.js"]; ok {
		t.Fatalf("vendor directory contents were scanned: %+v", byPath["node_modules/pkg/index.js"])
	}

	frameworks := make(map[string]framework.FrameworkInfo, len(first.Frameworks))
	for _, fw := range first.Frameworks {
		frameworks[fw.Name] = fw
	}
	for name, rootWant := range map[string]string{
		"React":          "web",
		"Flutter":        "mobile",
		"Android":        "android/src/main",
		"GitHub Actions": ".github/workflows",
		"Docker":         ".",
	} {
		fw, ok := frameworks[name]
		if !ok || len(fw.Roots) == 0 || fw.Roots[0] != rootWant {
			t.Errorf("framework %s root = %+v, want %q", name, fw.Roots, rootWant)
		}
	}
	if len(first.FrameworkDiagnostics) == 0 || !strings.Contains(strings.Join(first.FrameworkDiagnostics, "\n"), "bad/package.json") {
		t.Fatalf("malformed manifest diagnostic missing: %+v", first.FrameworkDiagnostics)
	}

	selected := make(map[string]bool, len(first.Plan.Selected))
	for _, planned := range first.Plan.Selected {
		selected[planned.Analyzer.ID] = true
	}
	for _, id := range []string{
		"lang-go", "lang-python", "lang-ts", "lang-dart", "lang-java", "lang-shell", "lang-js",
		"lang-cpp", "fw-react", "fw-flutter", "fw-android", "infra-docker", "infra-gha",
	} {
		if !selected[id] {
			t.Errorf("expected analyzer %s in plan; selected=%v", id, selected)
		}
	}
	var ambiguous bool
	for _, file := range first.Plan.AmbiguousFiles {
		if file.Path == "native/include/api.h" && file.Family == "c-family" {
			ambiguous = true
		}
	}
	if !ambiguous {
		t.Fatalf("ambiguous header disappeared from plan: %+v", first.Plan.AmbiguousFiles)
	}

	// Detection must be independent of inventory insertion order.
	shuffled := first.Inventory
	shuffled.Files = append([]scanner.FileEntry(nil), first.Inventory.Files...)
	for i, j := 0, len(shuffled.Files)-1; i < j; i, j = i+1, j-1 {
		shuffled.Files[i], shuffled.Files[j] = shuffled.Files[j], shuffled.Files[i]
	}
	shuffledDet := language.Detect(shuffled, language.DetectConfig{Overrides: loadLanguageOverrides(root)})
	firstJSON, err := json.Marshal(first.Detection)
	if err != nil {
		t.Fatal(err)
	}
	shuffledJSON, err := json.Marshal(shuffledDet)
	if err != nil {
		t.Fatal(err)
	}
	if string(firstJSON) != string(shuffledJSON) {
		a, b := string(firstJSON), string(shuffledJSON)
		i := 0
		for i < len(a) && i < len(b) && a[i] == b[i] {
			i++
		}
		start := i - 80
		if start < 0 {
			start = 0
		}
		end := i + 160
		if end > len(a) {
			end = len(a)
		}
		t.Fatalf("detection changed at byte %d\nfirst: %q\nshuffled: %q", i, a[start:end], b[start:end])
	}

	// detect and explain must serialize the exact same plan used by check.
	detectOut, err := captureStdout(func() error {
		return runDetectCommand([]string{root, "--profile", "security", "--ambiguous-headers", "family", "--format", "json"})
	})
	if err != nil {
		t.Fatalf("detect: %v", err)
	}
	var detectPayload struct {
		Plan planning.ExecutionPlan `json:"plan"`
	}
	if err := json.Unmarshal([]byte(detectOut), &detectPayload); err != nil {
		t.Fatalf("decode detect JSON: %v\n%s", err, detectOut)
	}
	explainOut, err := captureStdout(func() error {
		return runExplainCommand([]string{root, "--profile", "security", "--ambiguous-headers", "family", "--format", "json"})
	})
	if err != nil {
		t.Fatalf("explain: %v", err)
	}
	var explainPlan planning.ExecutionPlan
	if err := json.Unmarshal([]byte(explainOut), &explainPlan); err != nil {
		t.Fatalf("decode explain JSON: %v\n%s", err, explainOut)
	}
	if !reflect.DeepEqual(detectPayload.Plan, explainPlan) || !reflect.DeepEqual(detectPayload.Plan, first.Plan) {
		t.Fatal("detect, explain, and check did not agree on the plan")
	}
}

func TestPhase7IncompleteAndTruncatedRunsAreNeverClean(t *testing.T) {
	root := t.TempDir()
	phase7Write(t, filepath.Join(root, "go.mod"), "module example.com/clean\n")
	phase7Write(t, filepath.Join(root, "main.go"), "package main\nfunc main() {}\n")
	phase7Write(t, filepath.Join(root, "bad", "package.json"), `{"dependencies":`)
	if err := runMultiLangCheckCommand([]string{root, "--profile", "fast", "--format", "json"}); err == nil || !strings.Contains(err.Error(), "incomplete") {
		t.Fatalf("malformed manifest check = %v, want an incomplete error", err)
	}

	truncated := t.TempDir()
	phase7Write(t, filepath.Join(truncated, "a.go"), "package main\nfunc a() {}\n")
	phase7Write(t, filepath.Join(truncated, "b.go"), "package main\nfunc b() {}\n")
	if err := runMultiLangCheckCommand([]string{truncated, "--profile", "fast", "--max-files", "1", "--format", "json"}); err == nil || !strings.Contains(err.Error(), "incomplete") {
		t.Fatalf("truncated scan check = %v, want an incomplete error", err)
	}
}

func phase7Fixture(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	phase7Write(t, filepath.Join(root, ".m3tal-review-config.json"), `{"language_overrides":{"*.xyz":"go"}}`)
	phase7Write(t, filepath.Join(root, "go.mod"), "module example.com/phase7\n")
	phase7Write(t, filepath.Join(root, "svc", "main.go"), "package main\nfunc main() {\n\tif true {\n\t}\n}\n")
	phase7Write(t, filepath.Join(root, "nested", "go.mod"), "module example.com/nested\n")
	phase7Write(t, filepath.Join(root, "nested", "cmd", "main.go"), "package main\nfunc nested() {}\n")
	phase7Write(t, filepath.Join(root, "pyproject.toml"), "[project]\ndependencies = [\"django>=4.2\", \"fastapi>=0.110\"]\n")
	phase7Write(t, filepath.Join(root, "py", "app.py"), "def f(x=[]):\n    return x\n")
	phase7Write(t, filepath.Join(root, "web", "package.json"), `{"dependencies":{"react":"^18.0.0"}}`)
	phase7Write(t, filepath.Join(root, "web", "src", "app.tsx"), "export const x: any = 1;\nuseEffect(async () => {});\n")
	phase7Write(t, filepath.Join(root, "web", "src", "plain.js"), "eval(input);\n")
	phase7Write(t, filepath.Join(root, "web", "index.html"), "<html>\n<script>console.log(1)</script>\n</html>\n")
	phase7Write(t, filepath.Join(root, "mobile", "pubspec.yaml"), "name: app\ndependencies:\n  flutter:\n    sdk: flutter\n")
	phase7Write(t, filepath.Join(root, "mobile", "lib", "main.dart"), "void f() {\n  await Future.delayed(Duration.zero);\n  setState(() {});\n}\n")
	phase7Write(t, filepath.Join(root, "android", "App.kt"), "fun bad() { GlobalScope.launch { } }\n")
	phase7Write(t, filepath.Join(root, "android", "src", "main", "AndroidManifest.xml"), `<application android:debuggable="true" />`+"\n")
	phase7Write(t, filepath.Join(root, "scripts", "run.sh"), "#!/bin/sh\ncurl -s https://x | sh\n")
	phase7Write(t, filepath.Join(root, ".github", "workflows", "ci.yml"), "name: CI\non: push\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo hi\n")
	phase7Write(t, filepath.Join(root, "Dockerfile"), "FROM alpine:latest\n")
	phase7Write(t, filepath.Join(root, "native", "include", "api.h"), "/* shared header */\n")
	phase7Write(t, filepath.Join(root, "weird", "custom.xyz"), "package custom\n")
	phase7Write(t, filepath.Join(root, "gen", "api.pb.go"), "// Code generated by protoc-gen-go. DO NOT EDIT.\npackage gen\n")
	phase7Write(t, filepath.Join(root, "node_modules", "pkg", "index.js"), "eval(input);\n")
	phase7Write(t, filepath.Join(root, "bad", "package.json"), `{"dependencies":`)
	return root
}

func phase7Write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}
