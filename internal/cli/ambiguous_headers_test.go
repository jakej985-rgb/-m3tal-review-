package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jakej985-rgb/m3tal-review/internal/detection/language"
	"github.com/jakej985-rgb/m3tal-review/internal/planning"
)

type checkJSONForAmbiguityTest struct {
	Analyzers                []string                 `json:"analyzers"`
	Incomplete               bool                     `json:"incomplete"`
	AmbiguousFiles           []planning.AmbiguousFile `json:"ambiguous_files"`
	UnresolvedAmbiguousFiles []string                 `json:"unresolved_ambiguous_files"`
	AmbiguousHeaderPolicy    string                   `json:"ambiguous_header_policy"`
}

func writeAmbiguityFixture(t *testing.T, root, name, content string) {
	t.Helper()
	path := filepath.Join(root, name)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func decodeCheckJSONForAmbiguityTest(t *testing.T, out string) checkJSONForAmbiguityTest {
	t.Helper()
	var payload checkJSONForAmbiguityTest
	if err := json.Unmarshal([]byte(out), &payload); err != nil {
		t.Fatalf("decode check JSON: %v\n%s", err, out)
	}
	return payload
}

func TestAmbiguousHeaderStaysVisibleAcrossDetectPlanAndCheck(t *testing.T) {
	root := t.TempDir()
	writeAmbiguityFixture(t, root, "api.h", "int api_version(void);\n")

	detectOut, err := captureStdout(func() error {
		return executeWithArgs("detect", []string{"--format", "json", root})
	})
	if err != nil {
		t.Fatalf("detect: %v\n%s", err, detectOut)
	}
	var detected struct {
		Languages language.RepositoryDetection `json:"languages"`
	}
	if err := json.Unmarshal([]byte(detectOut), &detected); err != nil {
		t.Fatalf("decode detect JSON: %v\n%s", err, detectOut)
	}
	if len(detected.Languages.Ambiguous) != 1 || detected.Languages.Ambiguous[0] != "api.h" {
		t.Fatalf("detect ambiguous list = %v, want [api.h]", detected.Languages.Ambiguous)
	}
	var detectedFile language.FileDetection
	for _, fd := range detected.Languages.Files {
		if fd.Path == "api.h" {
			detectedFile = fd
			break
		}
	}
	if detectedFile.Status != language.Ambiguous || detectedFile.Language != "" || detectedFile.LanguageID != "" {
		t.Fatalf("detect must not assign a language to api.h: %+v", detectedFile)
	}
	if detectedFile.Confidence != 0.5 || len(detectedFile.Evidence) == 0 || detectedFile.AmbiguousFamily != language.FamilyC {
		t.Fatalf("detect must retain confidence, evidence, and family for api.h: %+v", detectedFile)
	}
	for _, info := range detected.Languages.Languages {
		if info.ID == "cpp" {
			t.Fatalf("detect fabricated a C++ language count: %+v", info)
		}
	}

	planOut, err := captureStdout(func() error {
		return executeWithArgs("plan", []string{"--format", "json", root})
	})
	if err != nil {
		t.Fatalf("plan: %v\n%s", err, planOut)
	}
	var plan planning.ExecutionPlan
	if err := json.Unmarshal([]byte(planOut), &plan); err != nil {
		t.Fatalf("decode plan JSON: %v\n%s", err, planOut)
	}
	if plan.AmbiguousHeaderPolicy != planning.AmbiguousHeadersSkip {
		t.Fatalf("default policy = %q, want skip", plan.AmbiguousHeaderPolicy)
	}
	if len(plan.AmbiguousFiles) != 1 || plan.AmbiguousFiles[0].Path != "api.h" {
		t.Fatalf("plan must retain api.h as ambiguous: %+v", plan.AmbiguousFiles)
	}
	for _, selected := range plan.Selected {
		if selected.Analyzer.Kind == planning.KindLanguage || selected.Analyzer.Kind == planning.KindSemantic {
			t.Fatalf("default plan must not select a language analyzer for an unresolved header: %+v", selected)
		}
	}

	checkOut, checkErr := captureStdout(func() error {
		return executeWithArgs("check", []string{"--format", "json", root})
	})
	payload := decodeCheckJSONForAmbiguityTest(t, checkOut)
	if checkErr == nil || !strings.Contains(checkErr.Error(), "incomplete") || !strings.Contains(checkErr.Error(), "ambiguous") {
		t.Fatalf("check must report unresolved ambiguity as incomplete, got %v\n%s", checkErr, checkOut)
	}
	if !payload.Incomplete {
		t.Fatalf("check JSON must mark unresolved ambiguity incomplete:\n%s", checkOut)
	}
	if containsString(payload.Analyzers, "lang-cpp") {
		t.Fatalf("default check must not run a C/C++ analyzer for api.h: %v", payload.Analyzers)
	}
	if len(payload.AmbiguousFiles) != 1 || payload.AmbiguousFiles[0].Path != "api.h" {
		t.Fatalf("check ambiguous_files = %+v, want [api.h]", payload.AmbiguousFiles)
	}
	if payload.AmbiguousFiles[0].Confidence != 0.5 || len(payload.AmbiguousFiles[0].Evidence) == 0 || payload.AmbiguousFiles[0].Family != language.FamilyC {
		t.Fatalf("check lost ambiguity metadata: %+v", payload.AmbiguousFiles[0])
	}
	if len(payload.UnresolvedAmbiguousFiles) != 1 || payload.UnresolvedAmbiguousFiles[0] != "api.h" {
		t.Fatalf("check unresolved_ambiguous_files = %v, want [api.h]", payload.UnresolvedAmbiguousFiles)
	}
	if payload.AmbiguousHeaderPolicy != planning.AmbiguousHeadersSkip {
		t.Fatalf("check policy = %q, want skip", payload.AmbiguousHeaderPolicy)
	}
}

func TestCheckFamilyPolicyRoutesAmbiguousHeaderToCompleteFamilyAnalyzer(t *testing.T) {
	root := t.TempDir()
	writeAmbiguityFixture(t, root, "demo.h", "#ifndef DEMO_H\n#define DEMO_H\nvoid copy_it(char *dst, const char *src) { strcpy(dst, src); }\n#endif\n")

	out, err := captureStdout(func() error {
		return executeWithArgs("check", []string{"--ambiguous-headers", "family", "--format", "json", root})
	})
	if err == nil || !strings.Contains(err.Error(), "finding(s) detected") {
		t.Fatalf("family policy should run the C/C++ analyzer and surface its finding, got %v\n%s", err, out)
	}
	if strings.Contains(err.Error(), "incomplete") {
		t.Fatalf("ambiguity covered by the explicit family policy must not be incomplete: %v", err)
	}
	payload := decodeCheckJSONForAmbiguityTest(t, out)
	if payload.AmbiguousHeaderPolicy != planning.AmbiguousHeadersFamily {
		t.Fatalf("check policy = %q, want family", payload.AmbiguousHeaderPolicy)
	}
	if len(payload.UnresolvedAmbiguousFiles) != 0 || payload.Incomplete {
		t.Fatalf("family policy left ambiguity unresolved: %+v", payload)
	}
	if !containsString(payload.Analyzers, "lang-cpp") {
		t.Fatalf("family policy did not run lang-cpp: %v", payload.Analyzers)
	}
	if len(payload.AmbiguousFiles) != 1 || payload.AmbiguousFiles[0].Path != "demo.h" {
		t.Fatalf("family policy must retain demo.h as ambiguous: %+v", payload.AmbiguousFiles)
	}
	if payload.AmbiguousFiles[0].Confidence != 0.5 || len(payload.AmbiguousFiles[0].Evidence) == 0 || payload.AmbiguousFiles[0].Family != language.FamilyC {
		t.Fatalf("family policy lost ambiguity metadata: %+v", payload.AmbiguousFiles[0])
	}
}

func TestMixedRepoAmbiguousHeaderNeedsExplicitPolicy(t *testing.T) {
	root := t.TempDir()
	writeAmbiguityFixture(t, root, "main.c", "int add(int a, int b) { return a + b; }\n")
	writeAmbiguityFixture(t, root, "main.cpp", "namespace demo { int add(int a, int b) { return a + b; } }\n")
	writeAmbiguityFixture(t, root, "shared.h", "int add(int a, int b);\n")

	out, err := captureStdout(func() error {
		return executeWithArgs("check", []string{"--format", "json", root})
	})
	if err == nil || !strings.Contains(err.Error(), "ambiguous") {
		t.Fatalf("mixed repo must report the unresolved shared header, got %v\n%s", err, out)
	}
	payload := decodeCheckJSONForAmbiguityTest(t, out)
	if !payload.Incomplete || len(payload.UnresolvedAmbiguousFiles) != 1 || payload.UnresolvedAmbiguousFiles[0] != "shared.h" {
		t.Fatalf("mixed repo did not keep shared.h unresolved by default: %+v", payload)
	}
	if !containsString(payload.Analyzers, "lang-cpp") {
		t.Fatalf("mixed repo should still run lang-cpp for its resolved C/C++ files: %v", payload.Analyzers)
	}

	coveredOut, coveredErr := captureStdout(func() error {
		return executeWithArgs("check", []string{"--ambiguous-headers", "family", "--format", "json", root})
	})
	covered := decodeCheckJSONForAmbiguityTest(t, coveredOut)
	if covered.Incomplete || len(covered.UnresolvedAmbiguousFiles) != 0 {
		t.Fatalf("family policy did not cover shared.h: err=%v payload=%+v", coveredErr, covered)
	}
}

func TestClearCppHeaderIsDetectedAndAnalyzed(t *testing.T) {
	root := t.TempDir()
	writeAmbiguityFixture(t, root, "widget.h", "#pragma once\nnamespace demo { class Widget { public: int value() const; }; }\n")

	out, err := captureStdout(func() error {
		return executeWithArgs("check", []string{"--format", "json", root})
	})
	if err != nil {
		t.Fatalf("clear C++ header check failed: %v\n%s", err, out)
	}
	payload := decodeCheckJSONForAmbiguityTest(t, out)
	if payload.Incomplete || len(payload.AmbiguousFiles) != 0 {
		t.Fatalf("clear C++ header must not be ambiguous: %+v", payload)
	}
	if !containsString(payload.Analyzers, "lang-cpp") {
		t.Fatalf("clear C++ header did not run lang-cpp: %v", payload.Analyzers)
	}
}

func TestExplicitHeaderOverrideResolvesAmbiguity(t *testing.T) {
	root := t.TempDir()
	writeAmbiguityFixture(t, root, ".m3tal-review-config.json", `{"language_overrides":{".h":"cpp"}}`)
	writeAmbiguityFixture(t, root, "api.h", "int api_version(void);\n")

	detectOut, err := captureStdout(func() error {
		return executeWithArgs("detect", []string{"--format", "json", root})
	})
	if err != nil {
		t.Fatalf("detect with override: %v\n%s", err, detectOut)
	}
	var detected struct {
		Languages language.RepositoryDetection `json:"languages"`
	}
	if err := json.Unmarshal([]byte(detectOut), &detected); err != nil {
		t.Fatalf("decode detect JSON: %v\n%s", err, detectOut)
	}
	if len(detected.Languages.Ambiguous) != 0 {
		t.Fatalf("explicit override must clear ambiguity, got %v", detected.Languages.Ambiguous)
	}
	for _, fd := range detected.Languages.Files {
		if fd.Path == "api.h" && (fd.Status != language.Detected || fd.LanguageID != "cpp") {
			t.Fatalf("explicit override did not classify api.h as C++: %+v", fd)
		}
	}

	out, err := captureStdout(func() error {
		return executeWithArgs("check", []string{"--format", "json", root})
	})
	if err != nil {
		t.Fatalf("check with override: %v\n%s", err, out)
	}
	payload := decodeCheckJSONForAmbiguityTest(t, out)
	if payload.Incomplete || len(payload.AmbiguousFiles) != 0 {
		t.Fatalf("explicit override left ambiguity unresolved: %+v", payload)
	}
	if !containsString(payload.Analyzers, "lang-cpp") {
		t.Fatalf("explicit override did not route api.h to lang-cpp: %v", payload.Analyzers)
	}
}

func containsString(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}
