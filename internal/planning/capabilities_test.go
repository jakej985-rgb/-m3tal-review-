package planning

import (
	"strings"
	"testing"
)

func TestDefaultAnalyzerLanguagesAreValid(t *testing.T) {
	if err := ValidateAnalyzerLanguages(DefaultAnalyzers()); err != nil {
		t.Fatalf("built-in analyzer metadata must be valid: %v", err)
	}
}

func TestValidateAnalyzerLanguagesAcceptsNormalizedFamilies(t *testing.T) {
	metas := []AnalyzerMetadata{{
		ID:        "test-family",
		Languages: []string{"C-FAMILY", "C/C++", "GOLANG"},
	}}
	if err := ValidateAnalyzerLanguages(metas); err != nil {
		t.Fatalf("normalized family/alias declarations must validate: %v", err)
	}
}

func TestValidateAnalyzerLanguagesRejectsUnknown(t *testing.T) {
	err := ValidateAnalyzerLanguages([]AnalyzerMetadata{
		{ID: "test-analyzer", Languages: []string{"Go", "CustomDSL"}},
	})
	if err == nil {
		t.Fatal("unregistered analyzer languages must be rejected")
	}
	if !strings.Contains(err.Error(), "CustomDSL") {
		t.Fatalf("error %q does not name the offending language", err.Error())
	}
}
