package registry

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/jakej985-rgb/m3tal-review/internal/analyzers"
	"github.com/jakej985-rgb/m3tal-review/internal/detection/framework"
	"github.com/jakej985-rgb/m3tal-review/internal/detection/language"
	"github.com/jakej985-rgb/m3tal-review/internal/planning"
)

func TestAndroidAnalyzerReceivesManifest(t *testing.T) {
	reg := New()
	plan := planning.ExecutionPlan{
		Selected: []planning.PlannedAnalyzer{
			{Analyzer: planning.AnalyzerMetadata{ID: "fw-android", Kind: planning.KindFramework, Frameworks: []string{"Android"}, Languages: []string{"java", "kotlin"}, Scopes: []string{planning.ScopeFile}, FilePatterns: []string{"AndroidManifest.xml"}}},
		},
	}
	files := []analyzers.TargetFile{
		{
			Path:     "app/src/main/AndroidManifest.xml",
			Language: "XML",
			Content:  `<application android:debuggable="true" android:usesCleartextTraffic="true" />`,
		},
	}
	fws := []framework.FrameworkInfo{{Name: "Android", Roots: []string{"."}}}
	rep := reg.RunPlan(context.Background(), plan, t.TempDir(), files, language.RepositoryDetection{}, fws, "test", nil)
	if len(rep.Findings) != 2 {
		t.Fatalf("expected 2 android manifest findings, got %d: %+v", len(rep.Findings), rep.Findings)
	}
}

func TestProtocolAdapterIncompleteNotCached(t *testing.T) {
	reg := New()
	cachePath := filepath.Join(t.TempDir(), "cache.json")
	cache := analyzers.LoadResultCache("test", cachePath)

	plan := planning.ExecutionPlan{
		Selected: []planning.PlannedAnalyzer{
			{Analyzer: planning.AnalyzerMetadata{ID: "lang-go", Kind: planning.KindLanguage, Languages: []string{"Go"}}},
		},
	}
	files := []analyzers.TargetFile{
		{
			Path:     "broken.go",
			Language: "Go",
			Content:  "package main\nfunc broken( {",
		},
	}

	rep1 := reg.RunPlan(context.Background(), plan, t.TempDir(), files, language.RepositoryDetection{}, nil, "test", cache)
	if !rep1.Incomplete {
		t.Fatalf("expected rep1.Incomplete = true for unparseable Go file, got false (statuses=%+v)", rep1.Statuses)
	}
	if len(rep1.Statuses) != 1 || rep1.Statuses[0].State != analyzers.StateFailed {
		t.Fatalf("expected StateFailed status, got %+v", rep1.Statuses)
	}

	rep2 := reg.RunPlan(context.Background(), plan, t.TempDir(), files, language.RepositoryDetection{}, nil, "test", cache)
	if !rep2.Incomplete {
		t.Fatalf("expected rep2.Incomplete = true (not cached), got false (statuses=%+v)", rep2.Statuses)
	}
	if len(rep2.Statuses) != 1 || rep2.Statuses[0].State == analyzers.StateCached {
		t.Fatalf("incomplete result must not be cached, got %+v", rep2.Statuses)
	}
}

func TestSemanticGoAnalyzerLoadErrorIncompleteNotCached(t *testing.T) {
	reg := New()
	cachePath := filepath.Join(t.TempDir(), "cache.json")
	cache := analyzers.LoadResultCache("test", cachePath)

	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "go.mod"), []byte("not valid go.mod\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "main.go"), []byte("package main\nfunc broken( {\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	plan := planning.ExecutionPlan{
		Selected: []planning.PlannedAnalyzer{
			{Analyzer: planning.AnalyzerMetadata{ID: "semantic-go", Kind: planning.KindSemantic, Languages: []string{"Go"}}},
		},
	}
	files := []analyzers.TargetFile{
		{Path: "main.go", Language: "Go", Content: "package main\nfunc broken( {\n"},
	}

	rep := reg.RunPlan(context.Background(), plan, root, files, language.RepositoryDetection{}, nil, "test", cache)
	if !rep.Incomplete {
		t.Fatalf("expected semantic-go with LoadError to mark rep.Incomplete = true, got false (statuses=%+v)", rep.Statuses)
	}
	if len(rep.Statuses) != 1 || rep.Statuses[0].State != analyzers.StateFailed {
		t.Fatalf("expected StateFailed for semantic-go LoadError, got %+v", rep.Statuses)
	}
}
