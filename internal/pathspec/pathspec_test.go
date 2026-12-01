package pathspec

import (
	"strings"
	"testing"
)

func TestValidateRejectsUnsafePatterns(t *testing.T) {
	unsafe := []string{
		"",
		"/tmp/**",
		"../outside/**",
		"src/../outside/**",
		"C:/repo/**",
		`C:\repo\**`,
		"//server/share/**",
		`\\server\share\**`,
		"src/[",
	}
	for _, pattern := range unsafe {
		if err := Validate(pattern); err == nil {
			t.Errorf("Validate(%q) accepted an unsafe pattern", pattern)
		}
	}
}

func TestValidateAcceptsRepositoryRelativePatterns(t *testing.T) {
	safe := []string{"**/*.go", "Dockerfile", "./docs/**/*.md", `.github\workflows\**`, "src/**", "*.custom"}
	for _, pattern := range safe {
		if err := Validate(pattern); err != nil {
			t.Errorf("Validate(%q) = %v, want nil", pattern, err)
		}
	}
}

func TestMatchNormalizesSeparatorsAndSupportsDoubleStar(t *testing.T) {
	tests := []struct {
		pattern string
		path    string
		want    bool
	}{
		{"**/*.go", "main.go", true},
		{"**/*.go", "internal/auth/main.go", true},
		{"src\\**\\*.go", "src/auth/main.go", true},
		{"Dockerfile", "deploy/Dockerfile", true},
		{"**/Dockerfile", "deploy/nested/Dockerfile", true},
		{"*.go", "src/main.go", true},
		{"src/*.go", "src/main.go", true},
		{"src/*.go", "src/nested/main.go", false},
		{"**/*.go", "README.md", false},
	}
	for _, tc := range tests {
		if got := Match(tc.pattern, tc.path); got != tc.want {
			t.Errorf("Match(%q, %q) = %v, want %v", tc.pattern, tc.path, got, tc.want)
		}
	}
}

func TestMatchIsCaseSensitiveButSeparatorsAreNormalized(t *testing.T) {
	if !Match("src/*.Go", "src/main.Go") {
		t.Fatal("expected case-sensitive glob to match the same case")
	}
	if Match("src/*.Go", "src/main.go") {
		t.Fatal("glob matching must be case-sensitive; extension folding belongs to detection")
	}
}

func TestValidatePatternsNamesEveryProblem(t *testing.T) {
	err := ValidatePatterns([]string{"**/*.go", "/tmp/**", "../secret"}, "test patterns")
	if err == nil {
		t.Fatal("expected unsafe patterns to be rejected")
	}
	for _, want := range []string{"/tmp/**", "../secret"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not name %q", err, want)
		}
	}
}
