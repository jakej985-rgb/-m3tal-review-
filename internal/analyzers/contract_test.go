package analyzers

import (
	"context"
	"testing"

	"github.com/jakej985-rgb/m3tal-review/internal/detection/language"
	"github.com/jakej985-rgb/m3tal-review/internal/planning"
)

type captureAnalyzer struct {
	meta  planning.AnalyzerMetadata
	files []string
}

func (c *captureAnalyzer) Metadata() planning.AnalyzerMetadata { return c.meta }

func (c *captureAnalyzer) Analyze(_ context.Context, req Request) (Result, error) {
	for _, f := range req.Files {
		c.files = append(c.files, f.Path)
	}
	return Result{}, nil
}

func TestRunPlanSelectsFilesByCanonicalID(t *testing.T) {
	tests := []struct {
		name     string
		declared []string
		want     []string
	}{
		{name: "canonical id", declared: []string{"go"}, want: []string{"main.go"}},
		{name: "display name", declared: []string{"Go"}, want: []string{"main.go"}},
		{name: "alias", declared: []string{"golang"}, want: []string{"main.go"}},
		{name: "family", declared: []string{"c-family"}, want: []string{"api.c", "app.cpp"}},
		{name: "family uppercase", declared: []string{"C-FAMILY"}, want: []string{"api.c", "app.cpp"}},
		{name: "family label", declared: []string{"C/C++"}, want: []string{"api.c", "app.cpp"}},
		{name: "exact language", declared: []string{"cpp"}, want: []string{"app.cpp"}},
		{name: "unrelated", declared: []string{"JavaScript"}, want: nil},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			a := &captureAnalyzer{meta: planning.AnalyzerMetadata{
				ID:        "test-lang",
				Name:      "test",
				Kind:      planning.KindLanguage,
				Languages: tc.declared,
			}}
			reg := NewRegistry()
			reg.Register(a)

			files := []TargetFile{
				{Path: "main.go", Language: "Go", LanguageID: "go"},
				{Path: "api.c", Language: "C", LanguageID: "c"},
				{Path: "app.cpp", Language: "C++", LanguageID: "cpp"},
			}
			plan := planning.ExecutionPlan{
				Selected: []planning.PlannedAnalyzer{{Analyzer: a.meta, Reason: "test"}},
			}
			reg.RunPlan(context.Background(), plan, "/repo", files, language.RepositoryDetection{}, nil, "", nil)

			if len(a.files) != len(tc.want) {
				t.Fatalf("selected %v, want %v", a.files, tc.want)
			}
			for i, want := range tc.want {
				if a.files[i] != want {
					t.Fatalf("selected %v, want %v", a.files, tc.want)
				}
			}
		})
	}
}

func TestRunPlanUsesDisplayNameWhenLanguageIDMissing(t *testing.T) {
	a := &captureAnalyzer{meta: planning.AnalyzerMetadata{
		ID:        "test-display",
		Name:      "test",
		Kind:      planning.KindLanguage,
		Languages: []string{"cpp"},
	}}
	reg := NewRegistry()
	reg.Register(a)
	files := []TargetFile{{Path: "legacy.h", Language: "C++"}}
	plan := planning.ExecutionPlan{
		Selected: []planning.PlannedAnalyzer{{Analyzer: a.meta, Reason: "test"}},
	}
	reg.RunPlan(context.Background(), plan, "/repo", files, language.RepositoryDetection{}, nil, "", nil)

	if len(a.files) != 1 || a.files[0] != "legacy.h" {
		t.Fatalf("expected display-name fallback to select legacy.h, got %v", a.files)
	}
}
