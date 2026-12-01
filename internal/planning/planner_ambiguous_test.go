package planning

import (
	"strings"
	"testing"

	"github.com/jakej985-rgb/m3tal-review/internal/detection/language"
)

func ambiguousHeaderDetectionForTest() language.RepositoryDetection {
	return language.RepositoryDetection{
		Files: []language.FileDetection{{
			Path:            "api.h",
			Status:          language.Ambiguous,
			Confidence:      0.5,
			Evidence:        []string{"ambiguous .h header (C vs C++)"},
			AmbiguousFamily: language.FamilyC,
		}},
		Ambiguous: []string{"api.h"},
	}
}

func TestPlanKeepsAmbiguousHeaderExplicitAndSkippedByDefault(t *testing.T) {
	catalog := []AnalyzerMetadata{
		{ID: "lang-cpp", Kind: KindLanguage, Languages: []string{"C", "C++"}},
		{ID: "lang-c-only", Kind: KindLanguage, Languages: []string{"C"}},
	}
	plan := BuildPlan(ambiguousHeaderDetectionForTest(), nil, nil, PlanConfig{Profile: "fast"}, catalog)

	if plan.AmbiguousHeaderPolicy != AmbiguousHeadersSkip {
		t.Fatalf("policy = %q, want skip", plan.AmbiguousHeaderPolicy)
	}
	if len(plan.AmbiguousFiles) != 1 || plan.AmbiguousFiles[0].Path != "api.h" {
		t.Fatalf("ambiguous files not preserved: %+v", plan.AmbiguousFiles)
	}
	if len(plan.Selected) != 0 {
		t.Fatalf("default plan must not select language analyzers for an ambiguous header: %+v", plan.Selected)
	}
	reason := ""
	for _, skipped := range plan.Skipped {
		if skipped.Analyzer.ID == "lang-cpp" {
			reason = skipped.Reason
		}
	}
	if !strings.Contains(reason, "ambiguous header") || !strings.Contains(reason, "--ambiguous-headers=family") {
		t.Fatalf("skip diagnostic is not actionable: %q", reason)
	}
}

func TestPlanFamilyPolicySelectsOnlyCompleteFamilyAnalyzer(t *testing.T) {
	catalog := []AnalyzerMetadata{
		{ID: "lang-cpp", Kind: KindLanguage, Languages: []string{"C", "C++"}},
		{ID: "lang-c-only", Kind: KindLanguage, Languages: []string{"C"}},
		{ID: "lang-cpp-only", Kind: KindLanguage, Languages: []string{"C++"}},
	}
	plan := BuildPlan(ambiguousHeaderDetectionForTest(), nil, nil, PlanConfig{
		Profile:               "fast",
		AmbiguousHeaderPolicy: "family",
	}, catalog)

	if plan.AmbiguousHeaderPolicy != AmbiguousHeadersFamily {
		t.Fatalf("policy = %q, want family", plan.AmbiguousHeaderPolicy)
	}
	if len(plan.Selected) != 1 || plan.Selected[0].Analyzer.ID != "lang-cpp" {
		t.Fatalf("family policy must select only the complete C/C++ analyzer, got %+v", plan.Selected)
	}
	if !strings.Contains(plan.Selected[0].Reason, "explicit family policy") {
		t.Fatalf("selection reason does not explain the explicit policy: %q", plan.Selected[0].Reason)
	}
	for _, selected := range plan.Selected {
		if selected.Analyzer.ID == "lang-c-only" || selected.Analyzer.ID == "lang-cpp-only" {
			t.Fatalf("partial family analyzer received an ambiguous header: %+v", selected)
		}
	}
}

func TestAmbiguousHeaderPolicyDefaultsToSkip(t *testing.T) {
	for _, policy := range []string{"", "all", "FAMILY "} {
		got := NormalizeAmbiguousHeaderPolicy(policy)
		want := AmbiguousHeadersSkip
		if strings.TrimSpace(strings.ToLower(policy)) == AmbiguousHeadersFamily {
			want = AmbiguousHeadersFamily
		}
		if got != want {
			t.Errorf("NormalizeAmbiguousHeaderPolicy(%q) = %q, want %q", policy, got, want)
		}
	}
}
