package analyzers

import (
	"context"
	"testing"

	"github.com/jakej985-rgb/m3tal-review/internal/detection/language"
	"github.com/jakej985-rgb/m3tal-review/internal/planning"
)

type targetCaptureAnalyzer struct {
	meta  planning.AnalyzerMetadata
	files []TargetFile
}

func (a *targetCaptureAnalyzer) Metadata() planning.AnalyzerMetadata { return a.meta }

func (a *targetCaptureAnalyzer) Analyze(_ context.Context, req Request) (Result, error) {
	a.files = append(a.files, req.Files...)
	return Result{}, nil
}

func TestAmbiguousHeaderRoutingRequiresExplicitCompleteFamilyPolicy(t *testing.T) {
	files := []TargetFile{
		{Path: "api.c", Language: "C", LanguageID: "c", Status: language.Detected, Confidence: 0.9},
		{Path: "app.cpp", Language: "C++", LanguageID: "cpp", Status: language.Detected, Confidence: 0.9},
		{
			Path:            "shared.h",
			Status:          language.Ambiguous,
			Confidence:      0.5,
			Evidence:        []string{"ambiguous .h header (C vs C++)"},
			AmbiguousFamily: language.FamilyC,
		},
	}

	cOnly := &targetCaptureAnalyzer{meta: planning.AnalyzerMetadata{
		ID: "c-only", Kind: planning.KindLanguage, Languages: []string{"C"},
	}}
	cppOnly := &targetCaptureAnalyzer{meta: planning.AnalyzerMetadata{
		ID: "cpp-only", Kind: planning.KindLanguage, Languages: []string{"C++"},
	}}
	family := &targetCaptureAnalyzer{meta: planning.AnalyzerMetadata{
		ID: "c-family", Kind: planning.KindLanguage, Languages: []string{"C", "C++"},
	}}
	reg := NewRegistry()
	reg.Register(cOnly)
	reg.Register(cppOnly)
	reg.Register(family)
	plan := planning.ExecutionPlan{Selected: []planning.PlannedAnalyzer{
		{Analyzer: cOnly.meta, Reason: "test"},
		{Analyzer: cppOnly.meta, Reason: "test"},
		{Analyzer: family.meta, Reason: "test"},
	}}

	reg.RunPlan(context.Background(), plan, "/repo", files, language.RepositoryDetection{}, nil, "", nil)
	for name, analyzer := range map[string]*targetCaptureAnalyzer{
		"c-only": cOnly, "cpp-only": cppOnly, "c-family": family,
	} {
		for _, file := range analyzer.files {
			if file.Path == "shared.h" {
				t.Fatalf("%s received an unresolved header by default: %+v", name, file)
			}
		}
	}

	cOnly.files = nil
	cppOnly.files = nil
	family.files = nil
	plan.AmbiguousHeaderPolicy = planning.AmbiguousHeadersFamily
	reg.RunPlan(context.Background(), plan, "/repo", files, language.RepositoryDetection{}, nil, "", nil)

	for _, file := range cOnly.files {
		if file.Path == "shared.h" {
			t.Fatalf("C-only analyzer received an unresolved header: %+v", file)
		}
	}
	for _, file := range cppOnly.files {
		if file.Path == "shared.h" {
			t.Fatalf("C++-only analyzer received an unresolved header: %+v", file)
		}
	}
	var received *TargetFile
	for i := range family.files {
		if family.files[i].Path == "shared.h" {
			received = &family.files[i]
		}
	}
	if received == nil {
		t.Fatalf("complete family analyzer did not receive shared.h: %+v", family.files)
	}
	if received.Status != language.Ambiguous || received.Language != "" || received.LanguageID != "" {
		t.Fatalf("family routing erased ambiguity metadata: %+v", received)
	}
	if received.Confidence != 0.5 || len(received.Evidence) == 0 || received.AmbiguousFamily != language.FamilyC {
		t.Fatalf("family routing lost confidence/evidence/family: %+v", received)
	}
}
