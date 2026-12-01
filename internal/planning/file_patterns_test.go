package planning

import (
	"strings"
	"testing"
)

func TestMatchFilePattern(t *testing.T) {
	tests := []struct {
		name    string
		pattern string
		path    string
		want    bool
	}{
		{name: "exact root", pattern: "Dockerfile", path: "Dockerfile", want: true},
		{name: "base name match", pattern: "Dockerfile", path: "deploy/Dockerfile", want: true},
		{name: "suffix pattern", pattern: "Dockerfile.*", path: "deploy/Dockerfile.prod", want: true},
		{name: "double star root", pattern: "**/Dockerfile", path: "Dockerfile", want: true},
		{name: "double star nested", pattern: "**/Dockerfile", path: "deploy/nested/Dockerfile", want: true},
		{name: "double star suffix root", pattern: "**/*.tf", path: "main.tf", want: true},
		{name: "double star suffix nested", pattern: "**/*.tf", path: "infra/modules/network.tf", want: true},
		{name: "double star suffix mismatch", pattern: "**/*.tf", path: "infra/main.tfvars", want: false},
		{name: "workflow direct", pattern: ".github/workflows/*.yml", path: ".github/workflows/ci.yml", want: true},
		{name: "workflow nested mismatch", pattern: ".github/workflows/*.yml", path: ".github/workflows/reusable/ci.yml", want: false},
		{name: "workflow recursive", pattern: ".github/workflows/**/*.yml", path: ".github/workflows/reusable/ci.yml", want: true},
		{name: "android manifest", pattern: "**/AndroidManifest.xml", path: "app/src/main/AndroidManifest.xml", want: true},
		{name: "directory prefix", pattern: ".github/workflows/**", path: ".github/workflows/release/publish.yml", want: true},
		{name: "unrelated", pattern: "**/*.go", path: "README.md", want: false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := MatchFilePattern(tc.pattern, tc.path); got != tc.want {
				t.Fatalf("MatchFilePattern(%q, %q) = %v, want %v", tc.pattern, tc.path, got, tc.want)
			}
		})
	}
}

func TestValidateFilePatternsRejectsUnsafeScopes(t *testing.T) {
	for _, pattern := range []string{"", "/tmp/**", "../outside/**", "src/../outside/**", "C:/repo/**"} {
		if err := ValidateFilePattern(pattern); err == nil {
			t.Errorf("ValidateFilePattern(%q) accepted an unsafe scope", pattern)
		}
	}
	for _, pattern := range []string{"**/*.go", "Dockerfile", "./docs/**/*.md", ".github/workflows/**"} {
		if err := ValidateFilePattern(pattern); err != nil {
			t.Errorf("ValidateFilePattern(%q) = %v, want nil", pattern, err)
		}
	}
	if err := ValidateFilePatterns([]string{"**/*.go", "/tmp/**"}); err == nil || !strings.Contains(err.Error(), "/tmp/**") {
		t.Fatalf("ValidateFilePatterns did not name the unsafe pattern: %v", err)
	}
}

func TestNormalizeFilePatterns(t *testing.T) {
	got := NormalizeFilePatterns([]string{"./docs/**", "docs/**", "**/*.go", ""})
	want := []string{"**/*.go", "docs/**"}
	if len(got) != len(want) {
		t.Fatalf("NormalizeFilePatterns = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("NormalizeFilePatterns = %v, want %v", got, want)
		}
	}
}
