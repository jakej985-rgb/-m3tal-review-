package planning

import (
	"reflect"
	"strings"
	"testing"

	"github.com/jakej985-rgb/m3tal-review/internal/detection/buildsystem"
	"github.com/jakej985-rgb/m3tal-review/internal/detection/framework"
	"github.com/jakej985-rgb/m3tal-review/internal/detection/language"
)

func selectedAnalyzerIDs(plan ExecutionPlan) map[string]bool {
	ids := make(map[string]bool, len(plan.Selected))
	for _, selected := range plan.Selected {
		ids[selected.Analyzer.ID] = true
	}
	return ids
}

func skippedAnalyzerReason(plan ExecutionPlan, id string) string {
	for _, skipped := range plan.Skipped {
		if skipped.Analyzer.ID == id {
			return skipped.Reason
		}
	}
	return ""
}

func TestBuildPlanRejectsUnsafeCatalog(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("BuildPlan accepted a raw traversal pattern after normalization")
		}
	}()
	BuildPlan(language.RepositoryDetection{}, nil, nil, PlanConfig{Profile: "fast"}, []AnalyzerMetadata{
		{ID: "bad", Kind: KindCrossLanguage, Scopes: []string{ScopeFile}, FilePatterns: []string{"src/../outside/**"}},
	})
}

func TestPlanNormalizesAnalyzerMetadataAtBoundary(t *testing.T) {
	det := language.RepositoryDetection{Languages: []language.LanguageInfo{
		{ID: "go", Name: "Go", FileCount: 1},
	}}
	plan := BuildPlan(det, nil, nil, PlanConfig{Profile: "fast"}, []AnalyzerMetadata{{
		ID:           "normalize-test",
		Name:         "normalize",
		Kind:         KindLanguage,
		Languages:    []string{"Go", "C++", "C-FAMILY", "JavaScript"},
		Scopes:       []string{"FILE", "Embedded", "file"},
		Capabilities: []string{"AST", "static", "AST"},
		Requires:     []string{"AST", "semantic", "ast"},
		FilePatterns: []string{"./src/**", "src/**"},
	}})
	if len(plan.Selected) != 1 {
		t.Fatalf("expected normalized analyzer to be selected, got %+v", plan)
	}
	meta := plan.Selected[0].Analyzer
	wantLanguages := []string{"c-family", "cpp", "go", "javascript"}
	if !reflect.DeepEqual(meta.Languages, wantLanguages) {
		t.Fatalf("languages = %v, want %v", meta.Languages, wantLanguages)
	}
	if !reflect.DeepEqual(meta.Scopes, []string{ScopeEmbedded, ScopeFile}) {
		t.Fatalf("scopes = %v, want [embedded file]", meta.Scopes)
	}
	if !reflect.DeepEqual(meta.Capabilities, []string{"ast", "static"}) {
		t.Fatalf("capabilities = %v, want [ast static]", meta.Capabilities)
	}
	if !reflect.DeepEqual(meta.Requires, []string{"ast", "semantic"}) {
		t.Fatalf("requires = %v, want [ast semantic]", meta.Requires)
	}
	if !reflect.DeepEqual(meta.FilePatterns, []string{"src/**"}) {
		t.Fatalf("file patterns = %v, want [src/**]", meta.FilePatterns)
	}
}

func TestPlanSkipsUnavailableAndUnknownCapabilities(t *testing.T) {
	det := language.RepositoryDetection{Languages: []language.LanguageInfo{
		{ID: "go", Name: "Go", FileCount: 1},
	}}
	catalog := []AnalyzerMetadata{
		{ID: "needs-semantic", Kind: KindLanguage, Languages: []string{"go"}, Requires: []string{"semantic"}, Scopes: []string{ScopeFile}},
		{ID: "needs-quantum", Kind: KindLanguage, Languages: []string{"go"}, Requires: []string{"quantum"}, Scopes: []string{ScopeFile}},
	}
	plan := BuildPlan(det, nil, nil, PlanConfig{
		Profile:                 "fast",
		UnavailableCapabilities: []string{"semantic"},
	}, catalog)

	if len(plan.Selected) != 0 {
		t.Fatalf("unsupported capabilities must not be selected: %+v", plan.Selected)
	}
	if reason := skippedAnalyzerReason(plan, "needs-semantic"); !strings.Contains(reason, "unavailable capability") {
		t.Fatalf("unavailable capability skip reason = %q", reason)
	}
	if reason := skippedAnalyzerReason(plan, "needs-quantum"); !strings.Contains(reason, "unsupported capability") {
		t.Fatalf("unknown capability skip reason = %q", reason)
	}
}

func TestPlanRequiredCapabilityDoesNotSkipProvidedOnlyCapability(t *testing.T) {
	det := language.RepositoryDetection{Languages: []language.LanguageInfo{
		{ID: "go", Name: "Go", FileCount: 1},
	}}
	plan := BuildPlan(det, nil, nil, PlanConfig{
		Profile:               "security",
		AvailableCapabilities: []string{"ast", "static"},
	}, DefaultAnalyzers())
	selected := selectedAnalyzerIDs(plan)
	if !selected["lang-go"] {
		t.Fatalf("lang-go must run without its optional provided semantic/repair capabilities: %+v", plan.Skipped)
	}
	if selected["semantic-go"] {
		t.Fatalf("semantic-go must be skipped when its required semantic capabilities are unavailable")
	}
	if reason := skippedAnalyzerReason(plan, "semantic-go"); !strings.Contains(reason, "unavailable capability") {
		t.Fatalf("semantic-go skip reason = %q", reason)
	}
}

func TestPlanDependencyGateUsesRequiredCapabilities(t *testing.T) {
	plan := BuildPlan(language.RepositoryDetection{}, nil, nil, PlanConfig{Profile: "fast"}, []AnalyzerMetadata{
		{ID: "provides-deps", Kind: KindCrossLanguage, Capabilities: []string{"dependencies"}, Scopes: []string{ScopeRepository}},
		{ID: "requires-deps", Kind: KindCrossLanguage, Requires: []string{"dependencies"}, Scopes: []string{ScopeRepository}},
	})
	selected := selectedAnalyzerIDs(plan)
	if !selected["provides-deps"] {
		t.Fatalf("provided dependency capability must not gate selection: %+v", plan.Skipped)
	}
	if selected["requires-deps"] {
		t.Fatalf("required dependency capability was selected without a build manifest")
	}
	if reason := skippedAnalyzerReason(plan, "requires-deps"); !strings.Contains(reason, "no package/build manifest") {
		t.Fatalf("required dependency skip reason = %q", reason)
	}
}

func TestPlanFrameworkSelectionDoesNotImplyLanguageMatches(t *testing.T) {
	// Framework context is present, but there are no JavaScript or TypeScript
	// sources. The framework analyzer may run for its own files; the language
	// analyzers must not be selected merely because React was detected.
	plan := BuildPlan(language.RepositoryDetection{}, []framework.FrameworkInfo{
		{Name: "React", Kind: "framework", Roots: []string{"web"}},
	}, nil, PlanConfig{Profile: "fast"}, []AnalyzerMetadata{
		{ID: "fw-react", Kind: KindFramework, Frameworks: []string{"React"}, Languages: []string{"javascript", "typescript"}, Capabilities: []string{"framework"}, Scopes: []string{ScopeFile}},
		{ID: "lang-js", Kind: KindLanguage, Languages: []string{"javascript"}, Capabilities: []string{"ast", "static"}, Scopes: []string{ScopeFile}},
		{ID: "lang-ts", Kind: KindLanguage, Languages: []string{"typescript"}, Capabilities: []string{"ast", "static"}, Scopes: []string{ScopeFile}},
	})

	selected := selectedAnalyzerIDs(plan)
	if !selected["fw-react"] {
		t.Fatalf("React analyzer was not selected for React context: %+v", plan)
	}
	if selected["lang-js"] || selected["lang-ts"] {
		t.Fatalf("framework detection manufactured a source-language match: %+v", plan.Selected)
	}
}

func TestPlanFrameworkScopeRequiresMatchingFile(t *testing.T) {
	det := language.RepositoryDetection{Files: []language.FileDetection{{Path: "README.md"}}}
	plan := BuildPlan(det, []framework.FrameworkInfo{
		{Name: "Docker", Kind: "infrastructure", Roots: []string{"."}},
	}, nil, PlanConfig{Profile: "fast"}, []AnalyzerMetadata{
		{ID: "infra-docker", Kind: KindInfrastructure, Frameworks: []string{"Docker"}, Scopes: []string{ScopeFile}, FilePatterns: []string{"**/Dockerfile"}},
	})
	if selectedAnalyzerIDs(plan)["infra-docker"] {
		t.Fatalf("framework-scoped analyzer was selected without a matching file: %+v", plan.Selected)
	}
	if reason := skippedAnalyzerReason(plan, "infra-docker"); !strings.Contains(reason, "no files match declared scope") {
		t.Fatalf("framework scope skip reason = %q", reason)
	}
}

func TestPlanJSTypeScriptMonorepoSelectsBothLanguagesAndFramework(t *testing.T) {
	det := language.RepositoryDetection{Languages: []language.LanguageInfo{
		{ID: "javascript", Name: "JavaScript", FileCount: 2},
		{ID: "typescript", Name: "TypeScript", FileCount: 3},
	}}
	plan := BuildPlan(det, []framework.FrameworkInfo{
		{Name: "React", Kind: "framework", Roots: []string{"web"}},
	}, nil, PlanConfig{Profile: "fast"}, []AnalyzerMetadata{
		{ID: "lang-js", Kind: KindLanguage, Languages: []string{"javascript"}, Capabilities: []string{"ast", "static"}, Scopes: []string{ScopeFile}},
		{ID: "lang-ts", Kind: KindLanguage, Languages: []string{"typescript"}, Capabilities: []string{"ast", "static"}, Scopes: []string{ScopeFile}},
		{ID: "fw-react", Kind: KindFramework, Frameworks: []string{"React"}, Languages: []string{"javascript", "typescript"}, Capabilities: []string{"framework"}, Scopes: []string{ScopeFile}},
	})

	selected := selectedAnalyzerIDs(plan)
	for _, want := range []string{"lang-js", "lang-ts", "fw-react"} {
		if !selected[want] {
			t.Errorf("expected %s in a JS+TS React monorepo; selected=%v", want, selected)
		}
	}
}

func TestPlanLanguageFilterSemantics(t *testing.T) {
	det := language.RepositoryDetection{Languages: []language.LanguageInfo{
		{ID: "javascript", Name: "JavaScript", FileCount: 1},
		{ID: "typescript", Name: "TypeScript", FileCount: 1},
	}}
	plan := BuildPlan(det, []framework.FrameworkInfo{
		{Name: "React", Kind: "framework", Roots: []string{"web"}},
	}, nil, PlanConfig{Profile: "fast", LanguageFilter: []string{"typescript"}}, []AnalyzerMetadata{
		{ID: "lang-js", Kind: KindLanguage, Languages: []string{"javascript"}, Scopes: []string{ScopeFile}},
		{ID: "lang-ts", Kind: KindLanguage, Languages: []string{"typescript"}, Scopes: []string{ScopeFile}},
		{ID: "fw-react", Kind: KindFramework, Frameworks: []string{"React"}, Languages: []string{"javascript", "typescript"}, Scopes: []string{ScopeFile}},
		{ID: "cross-security", Kind: KindCrossLanguage, Scopes: []string{ScopeRepository}},
		{ID: "infra-docker", Kind: KindInfrastructure, Frameworks: []string{"Docker"}, Scopes: []string{ScopeFile}},
	})

	selected := selectedAnalyzerIDs(plan)
	if selected["lang-js"] {
		t.Fatalf("--language typescript selected the JavaScript analyzer: %+v", plan.Selected)
	}
	if !selected["lang-ts"] {
		t.Fatalf("--language typescript did not select the TypeScript analyzer: %+v", plan.Selected)
	}
	if !selected["fw-react"] {
		t.Fatalf("framework analyzer that declares TypeScript was filtered out: %+v", plan.Selected)
	}
	if !selected["cross-security"] {
		t.Fatalf("repository-wide analyzer without languages must remain selected: %+v", plan.Selected)
	}
	if selected["infra-docker"] {
		t.Fatalf("undetected infrastructure analyzer should only be skipped: %+v", plan.Selected)
	}
}

func TestPlanCrossLanguageAnalyzersCanDeclareScopes(t *testing.T) {
	det := language.RepositoryDetection{Files: []language.FileDetection{
		{Path: "docs/guide.md"},
		{Path: "docs/excluded.md", Status: language.Excluded},
		{Path: "docs/binary.md", Status: language.Binary},
	}}
	plan := BuildPlan(det, nil, nil, PlanConfig{Profile: "fast"}, []AnalyzerMetadata{
		{ID: "cross-repo", Kind: KindCrossLanguage, Scopes: []string{ScopeRepository}},
		{ID: "cross-docs", Kind: KindCrossLanguage, Scopes: []string{ScopeFile}, FilePatterns: []string{"docs/**/*.md"}},
	})
	selected := selectedAnalyzerIDs(plan)
	if !selected["cross-repo"] || !selected["cross-docs"] {
		t.Fatalf("cross-language analyzers were not selected: %+v", plan.Selected)
	}
	reasons := make(map[string]string, len(plan.Selected))
	for _, selected := range plan.Selected {
		reasons[selected.Analyzer.ID] = selected.Reason
	}
	if !strings.Contains(reasons["cross-repo"], "repository-wide scope") {
		t.Fatalf("repository-wide reason is not explainable: %q", reasons["cross-repo"])
	}
	if !strings.Contains(reasons["cross-docs"], "1 file(s) match declared scope docs/**/*.md") {
		t.Fatalf("scoped reason is not explainable: %q", reasons["cross-docs"])
	}

	empty := BuildPlan(language.RepositoryDetection{Files: []language.FileDetection{
		{Path: "docs/excluded.md", Status: language.Excluded},
		{Path: "docs/binary.md", Status: language.Binary},
	}}, nil, nil, PlanConfig{Profile: "fast"}, []AnalyzerMetadata{
		{ID: "cross-docs", Kind: KindCrossLanguage, Scopes: []string{ScopeFile}, FilePatterns: []string{"docs/**/*.md"}},
	})
	if selectedAnalyzerIDs(empty)["cross-docs"] {
		t.Fatalf("scoped analyzer was selected without a matching file: %+v", empty.Selected)
	}
	if reason := skippedAnalyzerReason(empty, "cross-docs"); !strings.Contains(reason, "no files match declared scope") {
		t.Fatalf("empty-scope skip reason = %q", reason)
	}
}

func TestPlanSkipsEmbeddedOnlyWithoutSelectorsWhenNoRegionsExist(t *testing.T) {
	plan := BuildPlan(language.RepositoryDetection{}, nil, nil, PlanConfig{Profile: "fast"}, []AnalyzerMetadata{
		{ID: "cross-embedded", Kind: KindCrossLanguage, Scopes: []string{ScopeEmbedded}},
	})
	if selectedAnalyzerIDs(plan)["cross-embedded"] {
		t.Fatalf("embedded-only analyzer was selected without embedded evidence: %+v", plan.Selected)
	}
	if reason := skippedAnalyzerReason(plan, "cross-embedded"); !strings.Contains(reason, "embedded") {
		t.Fatalf("embedded-only skip reason = %q", reason)
	}
}

func TestPlanSelectsEmbeddedOnlyWithoutSelectorsForEmbeddedEvidence(t *testing.T) {
	plan := BuildPlan(embeddedDetectionForTest(), nil, nil, PlanConfig{Profile: "fast"}, []AnalyzerMetadata{
		{ID: "cross-embedded", Kind: KindCrossLanguage, Scopes: []string{ScopeEmbedded}},
	})
	if !selectedAnalyzerIDs(plan)["cross-embedded"] {
		t.Fatalf("embedded-only analyzer was not selected for embedded evidence: %+v", plan.Skipped)
	}
	if !strings.Contains(plan.Selected[0].Reason, "embedded") {
		t.Fatalf("embedded-only selection reason = %q", plan.Selected[0].Reason)
	}
}

func TestPlanFrameworkPatternsAreRootScoped(t *testing.T) {
	det := language.RepositoryDetection{Files: []language.FileDetection{
		{Path: "Dockerfile"},
		{Path: "web/README.md"},
	}}
	plan := BuildPlan(det, []framework.FrameworkInfo{
		{Name: "Docker", Kind: "infrastructure", Roots: []string{"web"}},
	}, nil, PlanConfig{Profile: "fast"}, []AnalyzerMetadata{
		{ID: "infra-docker", Kind: KindInfrastructure, Frameworks: []string{"Docker"}, Scopes: []string{ScopeFile}, FilePatterns: []string{"Dockerfile"}},
	})
	if selectedAnalyzerIDs(plan)["infra-docker"] {
		t.Fatalf("framework pattern outside its roots was selected: %+v", plan.Selected)
	}
	if reason := skippedAnalyzerReason(plan, "infra-docker"); !strings.Contains(reason, "no files match declared scope") {
		t.Fatalf("framework-root scope skip reason = %q", reason)
	}
}

func TestPlanSelectsRepositoryScopedLanguageAnalyzer(t *testing.T) {
	det := language.RepositoryDetection{Languages: []language.LanguageInfo{
		{ID: "go", Name: "Go", FileCount: 1},
	}}
	plan := BuildPlan(det, nil, nil, PlanConfig{Profile: "fast"}, []AnalyzerMetadata{
		{ID: "lang-go-repo", Kind: KindLanguage, Languages: []string{"go"}, Scopes: []string{ScopeRepository}},
	})
	if !selectedAnalyzerIDs(plan)["lang-go-repo"] {
		t.Fatalf("repository-scoped language analyzer was not selected for Go evidence: %+v", plan.Skipped)
	}
}

func TestPlanDoesNotSelectEmbeddedOnlyAnalyzerForStandaloneOnly(t *testing.T) {
	det := language.RepositoryDetection{Languages: []language.LanguageInfo{
		{ID: "javascript", Name: "JavaScript", FileCount: 2},
	}}
	plan := BuildPlan(det, nil, nil, PlanConfig{Profile: "fast"}, []AnalyzerMetadata{
		{ID: "lang-js-embedded", Kind: KindLanguage, Languages: []string{"javascript"}, Scopes: []string{ScopeEmbedded}},
	})
	if selectedAnalyzerIDs(plan)["lang-js-embedded"] {
		t.Fatalf("embedded-only analyzer was selected for standalone files: %+v", plan.Selected)
	}
	if reason := skippedAnalyzerReason(plan, "lang-js-embedded"); !strings.Contains(reason, "embedded-only scope") {
		t.Fatalf("embedded-only skip reason = %q", reason)
	}
}

func TestPlanSelectsEmbeddedOnlyAnalyzerForEmbeddedEvidence(t *testing.T) {
	plan := BuildPlan(embeddedDetectionForTest(), nil, nil, PlanConfig{Profile: "fast"}, []AnalyzerMetadata{
		{ID: "lang-js-embedded", Kind: KindLanguage, Languages: []string{"javascript"}, Scopes: []string{ScopeEmbedded}},
	})
	if !selectedAnalyzerIDs(plan)["lang-js-embedded"] {
		t.Fatalf("embedded-only analyzer was not selected for embedded evidence: %+v", plan.Skipped)
	}
	if !strings.Contains(plan.Selected[0].Reason, "embedded") {
		t.Fatalf("embedded-only selection reason = %q", plan.Selected[0].Reason)
	}
}

func TestPlanOutputIsDeterministicAcrossCatalogOrder(t *testing.T) {
	det := language.RepositoryDetection{
		Languages: []language.LanguageInfo{
			{ID: "go", Name: "Go", FileCount: 2},
			{ID: "javascript", Name: "JavaScript", FileCount: 1},
		},
		EmbeddedLanguages: []language.EmbeddedLanguageInfo{
			{ID: "shell", Name: "Shell", FileCount: 1, RegionCount: 2},
		},
	}
	frameworks := []framework.FrameworkInfo{{Name: "React", Kind: "framework", Roots: []string{"web"}}}
	builds := []buildsystem.BuildSystemInfo{{Name: "npm"}, {Name: "go modules"}}
	reversedBuilds := []buildsystem.BuildSystemInfo{{Name: "go modules"}, {Name: "npm"}}
	catalog := []AnalyzerMetadata{
		{ID: "lang-go", Kind: KindLanguage, Languages: []string{"go"}, Capabilities: []string{"ast", "static"}, Scopes: []string{ScopeFile}},
		{ID: "lang-js", Kind: KindLanguage, Languages: []string{"javascript"}, Capabilities: []string{"ast", "static"}, Scopes: []string{ScopeFile, ScopeEmbedded}},
		{ID: "lang-shell", Kind: KindLanguage, Languages: []string{"shell"}, Capabilities: []string{"static"}, Scopes: []string{ScopeFile, ScopeEmbedded}},
		{ID: "fw-react", Kind: KindFramework, Frameworks: []string{"React"}, Languages: []string{"javascript"}, Capabilities: []string{"framework"}, Scopes: []string{ScopeFile}},
		{ID: "infra-docker", Kind: KindInfrastructure, Frameworks: []string{"Docker"}, Capabilities: []string{"infrastructure"}, Scopes: []string{ScopeFile}},
		{ID: "cross-deps", Kind: KindCrossLanguage, Requires: []string{"dependencies"}, Scopes: []string{ScopeRepository}},
	}
	reversed := make([]AnalyzerMetadata, len(catalog))
	for i := range catalog {
		reversed[len(catalog)-1-i] = catalog[i]
	}

	first := BuildPlan(det, frameworks, builds, PlanConfig{Profile: "fast"}, catalog)
	second := BuildPlan(det, frameworks, reversedBuilds, PlanConfig{Profile: "fast"}, reversed)
	if !reflect.DeepEqual(first, second) {
		t.Fatalf("plan output depends on catalog order:\nfirst=%+v\nsecond=%+v", first, second)
	}
}
