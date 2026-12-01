package planning

import (
	"strings"
	"testing"
)

func TestValidateAnalyzerMetadataAcceptsNormalizedFamilies(t *testing.T) {
	metas := []AnalyzerMetadata{{
		ID:        "test-family",
		Languages: []string{"C-FAMILY", "C/C++", "GOLANG"},
	}}
	if err := ValidateAnalyzerMetadata(metas); err != nil {
		t.Fatalf("normalized family/alias declarations must validate: %v", err)
	}
}

func TestValidateAnalyzerMetadataRejectsUnknownLanguage(t *testing.T) {
	err := ValidateAnalyzerMetadata([]AnalyzerMetadata{
		{ID: "test-analyzer", Languages: []string{"Go", "CustomDSL"}},
	})
	if err == nil {
		t.Fatal("unregistered analyzer languages must be rejected")
	}
	if !strings.Contains(strings.ToLower(err.Error()), "customdsl") {
		t.Fatalf("error %q does not name the offending language", err.Error())
	}
}

func TestValidateAnalyzerMetadataAcceptsBuiltins(t *testing.T) {
	if err := ValidateAnalyzerMetadata(DefaultAnalyzers()); err != nil {
		t.Fatalf("built-in analyzer metadata must be valid: %v", err)
	}
}

func TestValidateAnalyzerMetadataRejectsStructuralProblems(t *testing.T) {
	tests := []struct {
		name  string
		metas []AnalyzerMetadata
		want  string
	}{
		{
			name: "duplicate ID",
			metas: []AnalyzerMetadata{
				{ID: "duplicate"},
				{ID: "duplicate"},
			},
			want: "registered by both",
		},
		{
			name:  "unknown scope",
			metas: []AnalyzerMetadata{{ID: "bad-scope", Scopes: []string{"planet"}}},
			want:  "unknown file scope",
		},
		{
			name:  "unsafe file pattern",
			metas: []AnalyzerMetadata{{ID: "bad-pattern", FilePatterns: []string{"../outside/**"}}},
			want:  "parent traversal",
		},
		{
			name:  "hidden traversal",
			metas: []AnalyzerMetadata{{ID: "hidden-pattern", FilePatterns: []string{"src/../outside/**"}}},
			want:  "parent traversal",
		},
		{
			name:  "unknown language",
			metas: []AnalyzerMetadata{{ID: "bad-language", Languages: []string{"cobol"}}},
			want:  "unregistered language",
		},
		{
			name:  "embedded-only file patterns",
			metas: []AnalyzerMetadata{{ID: "embedded-pattern", Scopes: []string{ScopeEmbedded}, FilePatterns: []string{"**/*.html"}}},
			want:  "file patterns without file scope",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateAnalyzerMetadata(tc.metas)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("ValidateAnalyzerMetadata() = %v, want error containing %q", err, tc.want)
			}
		})
	}
}

func TestRequiredCapabilitiesExcludeProvidedOnlyTokens(t *testing.T) {
	for _, provided := range []string{"framework", "infrastructure", "secrets", "injection"} {
		if IsKnownRequiredCapability(provided) {
			t.Errorf("provided-only capability %q is treated as a required execution capability", provided)
		}
	}
	for _, required := range []string{"ast", "static", "semantic", "flow", "concurrency", "typestate", "repair", "dependencies"} {
		if !IsKnownRequiredCapability(required) {
			t.Errorf("execution capability %q is missing from the required set", required)
		}
	}
}

func TestValidateAnalyzerMetadataAllowsUnknownCapabilitiesForExplicitSkip(t *testing.T) {
	metas := []AnalyzerMetadata{{ID: "future", Requires: []string{"quantum"}}}
	if err := ValidateAnalyzerMetadata(metas); err != nil {
		t.Fatalf("unknown capabilities must be reported by the planner, not rejected as malformed metadata: %v", err)
	}
}
