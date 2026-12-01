package analyzers

import (
	"context"
	"testing"

	"github.com/jakej985-rgb/m3tal-review/internal/detection/framework"
	"github.com/jakej985-rgb/m3tal-review/internal/detection/language"
	"github.com/jakej985-rgb/m3tal-review/internal/planning"
)

func runRoutingTest(t *testing.T, meta planning.AnalyzerMetadata, files []TargetFile, frameworks []framework.FrameworkInfo) []string {
	t.Helper()
	capture := &captureAnalyzer{meta: meta}
	reg := NewRegistry()
	reg.Register(capture)
	plan := planning.ExecutionPlan{Selected: []planning.PlannedAnalyzer{{Analyzer: meta, Reason: "test"}}}
	reg.RunPlan(context.Background(), plan, "/repo", files, language.RepositoryDetection{}, frameworks, "", nil)
	if len(capture.files) == 0 {
		return nil
	}
	out := make([]string, len(capture.files))
	copy(out, capture.files)
	return out
}

type badMetadataAnalyzer struct{}

func (badMetadataAnalyzer) Metadata() planning.AnalyzerMetadata {
	return planning.AnalyzerMetadata{
		ID: "bad-metadata", Kind: planning.KindCrossLanguage,
		Scopes: []string{planning.ScopeFile}, FilePatterns: []string{"src/../outside/**"},
	}
}

func (badMetadataAnalyzer) Analyze(context.Context, Request) (Result, error) {
	return Result{}, nil
}

func TestRegistryRejectsRawUnsafeFilePattern(t *testing.T) {
	reg := NewRegistry()
	defer func() {
		if recover() == nil {
			t.Fatal("registry accepted a traversal pattern after normalization")
		}
	}()
	reg.Register(badMetadataAnalyzer{})
}

func TestRegistryNormalizesRegistrationID(t *testing.T) {
	reg := NewRegistry()
	reg.Register(&captureAnalyzer{meta: planning.AnalyzerMetadata{
		ID: "  trimmed-id  ", Kind: planning.KindCrossLanguage, Scopes: []string{planning.ScopeRepository},
	}})
	if _, ok := reg.Lookup("trimmed-id"); !ok {
		t.Fatal("normalized ID was not found in the registry")
	}
	catalog := reg.Catalog()
	if len(catalog) != 1 || catalog[0].ID != "trimmed-id" {
		t.Fatalf("catalog ID = %+v, want trimmed-id", catalog)
	}
}

func TestRunPlanSkipsExcludedAndBinaryTargets(t *testing.T) {
	meta := planning.AnalyzerMetadata{
		ID: "cross-docs", Kind: planning.KindCrossLanguage,
		Scopes: []string{planning.ScopeFile}, FilePatterns: []string{"docs/**/*.md"},
	}
	got := runRoutingTest(t, meta, []TargetFile{
		{Path: "docs/excluded.md", Status: language.Excluded},
		{Path: "docs/binary.md", Status: language.Binary},
		{Path: "docs/guide.md"},
	}, nil)
	if len(got) != 1 || got[0] != "docs/guide.md" {
		t.Fatalf("routing included excluded/binary files: %v", got)
	}
}

func TestRunPlanRoutesDeclaredFilePatterns(t *testing.T) {
	meta := planning.AnalyzerMetadata{
		ID:           "cross-docs",
		Kind:         planning.KindCrossLanguage,
		Scopes:       []string{planning.ScopeFile},
		FilePatterns: []string{"docs/**/*.md"},
	}
	got := runRoutingTest(t, meta, []TargetFile{
		{Path: "docs/README.md"},
		{Path: "docs/nested/guide.md"},
		{Path: "src/main.go"},
	}, nil)
	want := []string{"docs/README.md", "docs/nested/guide.md"}
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("pattern-routed files = %v, want %v", got, want)
	}
}

func TestRunPlanRoutesRepositoryWideScope(t *testing.T) {
	meta := planning.AnalyzerMetadata{
		ID:     "cross-repo",
		Kind:   planning.KindCrossLanguage,
		Scopes: []string{planning.ScopeRepository},
	}
	got := runRoutingTest(t, meta, []TargetFile{
		{Path: "main.go"},
		{Path: "docs/README.md"},
		{Path: "Dockerfile"},
	}, nil)
	if len(got) != 3 {
		t.Fatalf("repository-wide analyzer received %v, want all three files", got)
	}
}

func TestRunPlanRepositoryScopeRoutesWholeInventory(t *testing.T) {
	meta := planning.AnalyzerMetadata{
		ID:        "lang-go-repo",
		Kind:      planning.KindLanguage,
		Languages: []string{"go"},
		Scopes:    []string{planning.ScopeRepository},
	}
	got := runRoutingTest(t, meta, []TargetFile{
		{Path: "main.go", LanguageID: "go", Language: "Go"},
		{Path: "app.ts", LanguageID: "typescript", Language: "TypeScript"},
	}, nil)
	if len(got) != 2 || got[0] != "main.go" || got[1] != "app.ts" {
		t.Fatalf("repository-scoped analyzer did not receive the whole inventory: %v", got)
	}
}

func TestRunPlanRepositoryScopedFrameworkBypassesRoots(t *testing.T) {
	meta := planning.AnalyzerMetadata{
		ID:         "fw-android-repo",
		Kind:       planning.KindFramework,
		Frameworks: []string{"Android"},
		Scopes:     []string{planning.ScopeRepository},
	}
	got := runRoutingTest(t, meta, []TargetFile{
		{Path: "app/AndroidManifest.xml"},
		{Path: "other/AndroidManifest.xml"},
	}, []framework.FrameworkInfo{{Name: "Android", Roots: []string{"app"}}})
	if len(got) != 2 {
		t.Fatalf("repository-scoped framework analyzer was narrowed by roots: %v", got)
	}
}

func TestRunPlanUsesRegisteredMetadataNotPlanCopy(t *testing.T) {
	registered := planning.AnalyzerMetadata{
		ID:        "lang-go",
		Kind:      planning.KindLanguage,
		Languages: []string{"go"},
		Scopes:    []string{planning.ScopeFile},
	}
	forged := registered
	forged.Languages = []string{"html"}
	forged.Scopes = []string{planning.ScopeRepository}

	capture := &captureAnalyzer{meta: registered}
	reg := NewRegistry()
	reg.Register(capture)
	plan := planning.ExecutionPlan{Selected: []planning.PlannedAnalyzer{{Analyzer: forged, Reason: "forged plan"}}}
	reg.RunPlan(context.Background(), plan, "/repo", []TargetFile{
		{Path: "main.go", LanguageID: "go", Language: "Go"},
		{Path: "page.html", LanguageID: "html", Language: "HTML"},
	}, language.RepositoryDetection{}, nil, "", nil)

	if len(capture.files) != 1 || capture.files[0] != "main.go" {
		t.Fatalf("execution trusted plan metadata instead of the registered analyzer: %v", capture.files)
	}
}

func TestRunPlanEmbeddedOnlyScopeExcludesWholeFiles(t *testing.T) {
	content, regions := embeddedHTMLFixture(t)
	meta := planning.AnalyzerMetadata{
		ID:        "lang-js-embedded",
		Kind:      planning.KindLanguage,
		Languages: []string{"javascript"},
		Scopes:    []string{planning.ScopeEmbedded},
	}
	capture := &embeddedCaptureAnalyzer{meta: meta}
	reg := NewRegistry()
	reg.Register(capture)
	plan := planning.ExecutionPlan{Selected: []planning.PlannedAnalyzer{{Analyzer: meta, Reason: "test"}}}
	reg.RunPlan(context.Background(), plan, "/repo", []TargetFile{
		{Path: "standalone.js", LanguageID: "javascript", Language: "JavaScript", Content: "alert(1);"},
		{Path: "page.html", LanguageID: "html", Language: "HTML", Embedded: regions[:1], Content: content},
	}, language.RepositoryDetection{}, nil, "", nil)

	if len(capture.files) != 1 || capture.files[0].Path != "page.html" || capture.files[0].Region == nil {
		t.Fatalf("embedded-only analyzer received whole files or missed its region: %+v", capture.files)
	}
}

func TestRunPlanReportsCanonicalRegisteredID(t *testing.T) {
	raw := planning.AnalyzerMetadata{
		ID:     "  padded-id  ",
		Kind:   planning.KindCrossLanguage,
		Scopes: []string{planning.ScopeRepository},
	}
	capture := &captureAnalyzer{meta: raw}
	reg := NewRegistry()
	reg.Register(capture)
	meta := planning.NormalizeAnalyzerMetadata(raw)
	plan := planning.ExecutionPlan{Selected: []planning.PlannedAnalyzer{{Analyzer: meta, Reason: "test"}}}
	rep := reg.RunPlan(context.Background(), plan, "/repo", []TargetFile{{Path: "README.md"}}, language.RepositoryDetection{}, nil, "", nil)

	if len(rep.RanIDs) != 1 || rep.RanIDs[0] != "padded-id" {
		t.Fatalf("execution reported non-canonical IDs: %v", rep.RanIDs)
	}
	if len(rep.Statuses) != 1 || rep.Statuses[0].ID != "padded-id" {
		t.Fatalf("execution status used a non-canonical ID: %+v", rep.Statuses)
	}
}

func TestRunPlanExcludesUnrelatedLanguageFiles(t *testing.T) {
	meta := planning.AnalyzerMetadata{
		ID:        "lang-go",
		Kind:      planning.KindLanguage,
		Languages: []string{"go"},
		Scopes:    []string{planning.ScopeFile},
	}
	got := runRoutingTest(t, meta, []TargetFile{
		{Path: "main.go", LanguageID: "go", Language: "Go"},
		{Path: "app.ts", LanguageID: "typescript", Language: "TypeScript"},
		{Path: "docs/README.md"},
	}, nil)
	if len(got) != 1 || got[0] != "main.go" {
		t.Fatalf("Go analyzer received unrelated files: %v", got)
	}
}

func TestRunPlanLanguageAnalyzerSkipsManifests(t *testing.T) {
	meta := planning.AnalyzerMetadata{
		ID:        "lang-go",
		Kind:      planning.KindLanguage,
		Languages: []string{"go"},
		Scopes:    []string{planning.ScopeFile},
	}
	got := runRoutingTest(t, meta, []TargetFile{
		{Path: "go.mod", LanguageID: "go", Language: "Go", IsManifest: true},
		{Path: "main.go", LanguageID: "go", Language: "Go"},
	}, nil)
	if len(got) != 1 || got[0] != "main.go" {
		t.Fatalf("language routing included a detector-declared manifest: %v", got)
	}
}

func TestRunPlanRoutesFrameworkFilePatterns(t *testing.T) {
	meta := planning.MustDefaultAnalyzer("fw-android")
	got := runRoutingTest(t, meta, []TargetFile{
		{Path: "app/src/main/AndroidManifest.xml", Content: "<manifest/>"},
		{Path: "app/src/main/App.kt", LanguageID: "kotlin", Language: "Kotlin"},
		{Path: "web/app.ts", LanguageID: "typescript", Language: "TypeScript"},
	}, []framework.FrameworkInfo{{Name: "Android", Roots: []string{"app"}}})
	if len(got) != 1 || got[0] != "app/src/main/AndroidManifest.xml" {
		t.Fatalf("Android analyzer received files outside its manifest scope: %v", got)
	}
}

func TestRunPlanRoutesInfrastructureFilePatterns(t *testing.T) {
	meta := planning.AnalyzerMetadata{
		ID:           "infra-test",
		Kind:         planning.KindInfrastructure,
		Frameworks:   []string{"Docker"},
		Scopes:       []string{planning.ScopeFile},
		FilePatterns: []string{"Dockerfile", "Dockerfile.*"},
	}
	got := runRoutingTest(t, meta, []TargetFile{
		{Path: "Dockerfile"},
		{Path: "deploy/Dockerfile.prod"},
		{Path: "README.md"},
	}, nil)
	want := map[string]bool{"Dockerfile": true, "deploy/Dockerfile.prod": true}
	if len(got) != len(want) {
		t.Fatalf("infrastructure-routed files = %v, want two Dockerfiles", got)
	}
	for _, path := range got {
		if !want[path] {
			t.Fatalf("infrastructure analyzer received unrelated file %q", path)
		}
	}
}
