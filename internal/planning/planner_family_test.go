package planning

import (
	"testing"

	"github.com/jakej985-rgb/m3tal-review/internal/detection/language"
)

func languageDetectionForTest() language.RepositoryDetection {
	return language.RepositoryDetection{Languages: []language.LanguageInfo{
		{ID: "c", Name: "C", Tier: 1, FileCount: 3},
		{ID: "cpp", Name: "C++", Tier: 1, FileCount: 1},
	}}
}

func TestPlanMatchesCanonicalIDsAndFamilies(t *testing.T) {
	det := languageDetectionForTest()

	catalog := []AnalyzerMetadata{
		{ID: "lang-family", Kind: KindLanguage, Languages: []string{"c-family"}},
		{ID: "lang-cpp", Kind: KindLanguage, Languages: []string{"C++"}},
		{ID: "lang-c-only", Kind: KindLanguage, Languages: []string{"C"}},
		{ID: "lang-js", Kind: KindLanguage, Languages: []string{"JavaScript"}},
	}

	plan := BuildPlan(det, nil, nil, PlanConfig{Profile: "fast"}, catalog)
	selected := make(map[string]bool, len(plan.Selected))
	for _, s := range plan.Selected {
		selected[s.Analyzer.ID] = true
	}

	if !selected["lang-family"] {
		t.Error("expected a c-family declaration to be selected when C is detected")
	}
	if !selected["lang-cpp"] {
		t.Error("expected an exact C++ declaration to be selected when C++ is detected")
	}
	if !selected["lang-c-only"] {
		t.Error("expected an exact C declaration to be selected when C is detected")
	}
	if selected["lang-js"] {
		t.Error("expected JavaScript analyzer to be skipped for a C/C++ repository")
	}
}

func TestPlanRejectsPartialFamilyClaims(t *testing.T) {
	// A C++-only detection must not satisfy a C-only analyzer.
	det := language.RepositoryDetection{Languages: []language.LanguageInfo{
		{ID: "cpp", Name: "C++", Tier: 1, FileCount: 2},
	}}

	plan := BuildPlan(det, nil, nil, PlanConfig{Profile: "fast"}, []AnalyzerMetadata{
		{ID: "lang-c-only", Kind: KindLanguage, Languages: []string{"C"}},
		{ID: "lang-cpp", Kind: KindLanguage, Languages: []string{"cpp"}},
	})

	for _, s := range plan.Selected {
		if s.Analyzer.ID == "lang-c-only" {
			t.Fatal("C-only analyzer must not be selected for a C++ detection")
		}
	}
	if len(plan.Selected) != 1 || plan.Selected[0].Analyzer.ID != "lang-cpp" {
		t.Fatalf("expected only the cpp analyzer to be selected, got %+v", plan.Selected)
	}
}

func TestPlanNormalizesFamilyCasing(t *testing.T) {
	plan := BuildPlan(languageDetectionForTest(), nil, nil, PlanConfig{Profile: "fast"}, []AnalyzerMetadata{
		{ID: "lang-family-upper", Kind: KindLanguage, Languages: []string{"C-FAMILY"}},
	})
	if len(plan.Selected) != 1 || plan.Selected[0].Analyzer.ID != "lang-family-upper" {
		t.Fatalf("expected a C-FAMILY declaration to be selected, got %+v", plan.Selected)
	}
}

func TestPlanLanguageFilterIsCanonical(t *testing.T) {
	det := languageDetectionForTest()
	plan := BuildPlan(det, nil, nil, PlanConfig{Profile: "fast", LanguageFilter: []string{"c++"}}, []AnalyzerMetadata{
		{ID: "lang-cpp", Kind: KindLanguage, Languages: []string{"C++"}},
		{ID: "lang-go", Kind: KindLanguage, Languages: []string{"Go"}},
	})

	if len(plan.Selected) != 1 || plan.Selected[0].Analyzer.ID != "lang-cpp" {
		t.Fatalf("expected --language c++ to select only the C++ analyzer, got %+v", plan.Selected)
	}
}
