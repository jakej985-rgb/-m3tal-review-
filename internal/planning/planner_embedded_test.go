package planning

import (
	"strings"
	"testing"

	"github.com/jakej985-rgb/m3tal-review/internal/detection/language"
)

func embeddedDetectionForTest() language.RepositoryDetection {
	return language.RepositoryDetection{
		Languages: []language.LanguageInfo{
			{ID: "html", Name: "HTML", Tier: 2, FileCount: 1},
		},
		EmbeddedLanguages: []language.EmbeddedLanguageInfo{
			{ID: "javascript", Name: "JavaScript", FileCount: 1, RegionCount: 2},
		},
	}
}

func TestPlanSelectsEmbeddedCapableAnalyzer(t *testing.T) {
	plan := BuildPlan(embeddedDetectionForTest(), nil, nil, PlanConfig{Profile: "fast"}, []AnalyzerMetadata{
		{
			ID:        "lang-js",
			Kind:      KindLanguage,
			Languages: []string{"JavaScript"},
			Scopes:    []string{ScopeFile, ScopeEmbedded},
		},
	})
	if len(plan.Selected) != 1 || plan.Selected[0].Analyzer.ID != "lang-js" {
		t.Fatalf("expected embedded-capable JS analyzer to be selected, got %+v", plan.Selected)
	}
	if !strings.Contains(plan.Selected[0].Reason, "embedded") {
		t.Fatalf("expected the selection reason to explain embedded coverage, got %q", plan.Selected[0].Reason)
	}
}

func TestPlanSkipsEmbeddedOnlyForFileScopedAnalyzer(t *testing.T) {
	plan := BuildPlan(embeddedDetectionForTest(), nil, nil, PlanConfig{Profile: "fast"}, []AnalyzerMetadata{
		{
			ID:        "lang-js",
			Kind:      KindLanguage,
			Languages: []string{"JavaScript"},
			Scopes:    []string{ScopeFile},
		},
	})
	if len(plan.Selected) != 0 {
		t.Fatalf("file-scoped analyzer must not be selected for embedded-only content, got %+v", plan.Selected)
	}
	if len(plan.Skipped) != 1 || !strings.Contains(plan.Skipped[0].Reason, "embedded scope") {
		t.Fatalf("expected an actionable embedded-scope skip reason, got %+v", plan.Skipped)
	}
}

func TestPlanReportsStandaloneAndEmbeddedCountsSeparately(t *testing.T) {
	det := embeddedDetectionForTest()
	det.Languages = append(det.Languages, language.LanguageInfo{ID: "javascript", Name: "JavaScript", Tier: 1, FileCount: 3})
	plan := BuildPlan(det, nil, nil, PlanConfig{Profile: "fast"}, []AnalyzerMetadata{
		{
			ID:        "lang-js",
			Kind:      KindLanguage,
			Languages: []string{"JavaScript"},
			Scopes:    []string{ScopeFile, ScopeEmbedded},
		},
	})
	if len(plan.Selected) != 1 {
		t.Fatalf("expected one selected analyzer, got %+v", plan.Selected)
	}
	reason := plan.Selected[0].Reason
	if !strings.Contains(reason, "3 JavaScript file(s)") || !strings.Contains(reason, "embedded in 1 host file(s)") {
		t.Fatalf("expected separate standalone/embedded counts in reason, got %q", reason)
	}
}
