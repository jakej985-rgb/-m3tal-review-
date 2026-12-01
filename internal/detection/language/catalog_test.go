package language

import (
	"strings"
	"testing"
)

func TestDefaultCatalogIsValid(t *testing.T) {
	defs := DefaultCatalog()
	if err := ValidateCatalog(defs); err != nil {
		t.Fatalf("built-in catalog must be valid: %v", err)
	}
	if len(defs) == 0 {
		t.Fatal("catalog is empty")
	}

	seen := make(map[string]bool, len(defs))
	for _, d := range defs {
		if d.ID == "" || d.DisplayName == "" {
			t.Errorf("definition has empty ID or display name: %+v", d)
		}
		if seen[d.ID] {
			t.Errorf("duplicate ID %q", d.ID)
		}
		seen[d.ID] = true
		if d.Tier != 1 && d.Tier != 2 {
			t.Errorf("%s has invalid tier %d", d.ID, d.Tier)
		}
	}

	sorted := Catalog()
	for i := 1; i < len(sorted); i++ {
		if sorted[i-1].ID > sorted[i].ID {
			t.Fatalf("Catalog() is not sorted by ID: %q before %q", sorted[i-1].ID, sorted[i].ID)
		}
	}
}

func TestCatalogLookupIsCaseInsensitive(t *testing.T) {
	cases := map[string]string{
		"go": "go", "Go": "go", "  GO  ": "go", "golang": "go",
		"c": "c", "C": "c",
		"c++": "cpp", "C++": "cpp", "cpp": "cpp", "cxx": "cpp",
		"c#": "csharp", "C#": "csharp", "csharp": "csharp", "cs": "csharp",
		"js": "javascript", "JavaScript": "javascript", "node": "javascript",
		"ts": "typescript", "TypeScript": "typescript",
		"shell": "shell", "bash": "shell", "sh": "shell",
		"yml": "yaml", "YAML": "yaml",
		"dockerfile": "dockerfile", "make": "makefile",
	}
	for input, want := range cases {
		got, ok := CanonicalID(input)
		if !ok || got != want {
			t.Errorf("CanonicalID(%q) = (%q, %t), want (%q, true)", input, got, ok, want)
		}
	}
}

func TestCanonicalIDRejectsUnregisteredIdentifiers(t *testing.T) {
	for _, input := range []string{"", "  ", "CustomDSL", "cobol", "go lang", "Go-Lang!", "javascript "} {
		if input == "javascript " {
			// Trailing whitespace is trimmed, so this one is registered.
			if _, ok := CanonicalID(input); !ok {
				t.Errorf("CanonicalID(%q) should trim whitespace", input)
			}
			continue
		}
		if id, ok := CanonicalID(input); ok {
			t.Errorf("CanonicalID(%q) = %q, want unregistered", input, id)
		}
	}
}

func TestCustomLanguageDoesNotInheritCapabilities(t *testing.T) {
	if _, ok := CapabilitiesFor("CustomDSL"); ok {
		t.Fatal("unregistered language must not resolve to capabilities")
	}
	if def, ok := Lookup("CustomDSL"); ok {
		t.Fatalf("unregistered language resolved to %+v", def)
	}
}

func TestExtensionsAreUniqueCaseInsensitiveAndAmbiguityAware(t *testing.T) {
	if def, ok := DefinitionByExtension(".GO"); !ok || def.ID != "go" {
		t.Errorf("DefinitionByExtension(.GO) = (%+v, %t), want go", def, ok)
	}
	if def, ok := DefinitionByExtension("Go"); !ok || def.ID != "go" {
		t.Errorf("DefinitionByExtension(Go) = (%+v, %t), want go", def, ok)
	}
	if _, ok := DefinitionByExtension(".notregistered"); ok {
		t.Error("unknown extension must not resolve")
	}
	for _, ext := range AmbiguousExtensions {
		if def, ok := DefinitionByExtension(ext); ok {
			t.Errorf("ambiguous extension %q must not be registered to %q", ext, def.ID)
		}
	}
}

func TestValidateCatalogRejectsConflicts(t *testing.T) {
	tests := []struct {
		name string
		defs []Definition
		want string
	}{
		{
			name: "duplicate extension",
			defs: []Definition{
				{ID: "alpha", DisplayName: "Alpha", Tier: 1, Extensions: []string{".x"}},
				{ID: "beta", DisplayName: "Beta", Tier: 1, Extensions: []string{".x"}},
			},
			want: "registered by both",
		},
		{
			name: "duplicate id",
			defs: []Definition{
				{ID: "alpha", DisplayName: "Alpha", Tier: 1},
				{ID: "alpha", DisplayName: "Alpha Two", Tier: 1},
			},
			want: "duplicate language ID",
		},
		{
			name: "invalid id",
			defs: []Definition{
				{ID: "Go Lang", DisplayName: "Go Lang", Tier: 1},
			},
			want: "invalid language ID",
		},
		{
			name: "uppercase extension",
			defs: []Definition{
				{ID: "alpha", DisplayName: "Alpha", Tier: 1, Extensions: []string{".X"}},
			},
			want: "extensions must be lowercase",
		},
		{
			name: "alias collision",
			defs: []Definition{
				{ID: "alpha", DisplayName: "Alpha", Tier: 1, Aliases: []string{"beta"}},
				{ID: "beta", DisplayName: "Beta", Tier: 1},
			},
			want: "collides with language ID",
		},
		{
			name: "duplicate filename",
			defs: []Definition{
				{ID: "alpha", DisplayName: "Alpha", Tier: 1, Filenames: []string{"manifest.json"}},
				{ID: "beta", DisplayName: "Beta", Tier: 1, Filenames: []string{"manifest.json"}},
			},
			want: "manifest filename",
		},
		{
			name: "single member family",
			defs: []Definition{
				{ID: "alpha", DisplayName: "Alpha", Tier: 1, Family: "alpha-family"},
			},
			want: "a family needs at least two",
		},
		{
			name: "invalid tier",
			defs: []Definition{
				{ID: "alpha", DisplayName: "Alpha", Tier: 3},
			},
			want: "tier must be 1 or 2",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateCatalog(tc.defs)
			if err == nil {
				t.Fatalf("expected validation error containing %q", tc.want)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %q does not contain %q", err.Error(), tc.want)
			}
		})
	}
}

func TestCAndCppStayDistinctWithExplicitFamily(t *testing.T) {
	cDef, ok := DefinitionByID("c")
	if !ok {
		t.Fatal("c must be registered")
	}
	cppDef, ok := DefinitionByID("cpp")
	if !ok {
		t.Fatal("cpp must be registered")
	}
	if cDef.DisplayName != "C" || cppDef.DisplayName != "C++" {
		t.Fatalf("display names must stay distinct, got %q and %q", cDef.DisplayName, cppDef.DisplayName)
	}
	if cDef.Family != FamilyC || cppDef.Family != FamilyC {
		t.Fatalf("c and cpp must belong to %q", FamilyC)
	}
	if FamilyID("go") != "" {
		t.Fatal("go must not belong to a language family")
	}
	if got := FamilyMembers(FamilyC); len(got) != 2 || got[0] != "c" || got[1] != "cpp" {
		t.Fatalf("FamilyMembers(%q) = %v, want [c cpp]", FamilyC, got)
	}
}

func TestFamilyLookupsNormalizeCaseAndLabels(t *testing.T) {
	for _, name := range []string{"c-family", "C-FAMILY", "C/C++"} {
		members := FamilyMembers(name)
		if len(members) != 2 || members[0] != "c" || members[1] != "cpp" {
			t.Errorf("FamilyMembers(%q) = %v, want [c cpp]", name, members)
		}
		if got := ExpandLanguage(name); len(got) != 2 || got[0] != "c" || got[1] != "cpp" {
			t.Errorf("ExpandLanguage(%q) = %v, want [c cpp]", name, got)
		}
		if !DeclaresFamily([]string{name}, FamilyC) {
			t.Errorf("DeclaresFamily([%q], %q) = false, want true", name, FamilyC)
		}
		if !MatchesLanguage([]string{name}, "C++") {
			t.Errorf("MatchesLanguage([%q], C++) = false, want true", name)
		}
	}
}

func TestFamilyClaimRequiresEveryMember(t *testing.T) {
	if !DeclaresFamily([]string{"C", "C++"}, FamilyC) {
		t.Error("declaring both C and C++ must satisfy the family claim")
	}
	if !DeclaresFamily([]string{"c-family"}, FamilyC) {
		t.Error("declaring the family ID must satisfy the family claim")
	}
	if DeclaresFamily([]string{"C"}, FamilyC) {
		t.Error("C alone must not satisfy the C/C++ family claim")
	}
	if DeclaresFamily([]string{"Go"}, FamilyC) {
		t.Error("unrelated languages must not satisfy the C/C++ family claim")
	}
	if !MatchesLanguage([]string{"c-family"}, "C++") {
		t.Error("family declaration must match C++")
	}
	if MatchesLanguage([]string{"C"}, "C++") {
		t.Error("C declaration must not match C++")
	}
	if !MatchesLanguage([]string{"JavaScript"}, "javascript") {
		t.Error("JavaScript declaration must match the javascript ID")
	}
	if MatchesLanguage([]string{"TypeScript"}, "JavaScript") {
		t.Error("TypeScript declaration must not match JavaScript")
	}
}

func TestSupportedLanguagesStaysCompatible(t *testing.T) {
	caps := SupportedLanguages()
	if len(caps) != 17 {
		t.Fatalf("SupportedLanguages() returned %d entries, want 17", len(caps))
	}

	wantOrder := []string{"Go", "Python", "JavaScript", "TypeScript", "Dart", "Rust", "Java", "C/C++", "C#", "Kotlin", "Swift", "PHP", "Ruby", "Shell", "SQL", "YAML", "Terraform"}
	for i, want := range wantOrder {
		if caps[i].Name != want {
			t.Fatalf("entry %d = %q, want %q", i, caps[i].Name, want)
		}
		if caps[i].ID == "" {
			t.Errorf("entry %q is missing its canonical ID", caps[i].Name)
		}
	}

	var merged LanguageCapability
	for _, c := range caps {
		if c.Name == "C/C++" {
			merged = c
		}
	}
	wantExts := []string{".c", ".h", ".cpp", ".cc", ".cxx", ".hpp", ".hxx", ".hh", ".c++", ".h++"}
	if strings.Join(merged.Extensions, ",") != strings.Join(wantExts, ",") {
		t.Fatalf("merged C/C++ extensions = %v, want %v", merged.Extensions, wantExts)
	}
	if merged.Tier != 1 || !merged.Static || merged.Semantic {
		t.Fatalf("merged C/C++ capabilities changed: %+v", merged)
	}

	seen := make(map[string]bool, len(caps))
	for _, c := range caps {
		if seen[c.Name] {
			t.Fatalf("duplicate capability entry %q", c.Name)
		}
		seen[c.Name] = true
	}
}

func TestValidateOverrides(t *testing.T) {
	if err := ValidateOverrides(nil); err != nil {
		t.Fatalf("empty overrides must be valid: %v", err)
	}
	if err := ValidateOverrides(map[string]string{".xyz": "golang", ".abc": "C++"}); err != nil {
		t.Fatalf("registered aliases must be valid: %v", err)
	}

	err := ValidateOverrides(map[string]string{".xyz": "CustomDSL", ".abc": "cobol"})
	if err == nil {
		t.Fatal("unregistered override targets must be rejected")
	}
	for _, want := range []string{".xyz", "CustomDSL", ".abc", "cobol"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not mention %q", err.Error(), want)
		}
	}
}

func TestValidateLanguageFilter(t *testing.T) {
	if err := ValidateLanguageFilter(nil); err != nil {
		t.Fatalf("empty filter must be valid: %v", err)
	}
	valid := []string{"go", "Go", "golang", "c++", "c-family", "C/C++"}
	if err := ValidateLanguageFilter(valid); err != nil {
		t.Fatalf("registered IDs, aliases, and families must be accepted: %v", err)
	}

	if err := ValidateLanguageFilter([]string{""}); err == nil || !strings.Contains(err.Error(), "empty language identifier") {
		t.Fatalf("empty --language values must be rejected, got %v", err)
	}

	err := ValidateLanguageFilter([]string{"cobol", "CustomDSL"})
	if err == nil {
		t.Fatal("unregistered --language values must be rejected")
	}
	for _, want := range []string{"cobol", "CustomDSL"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not mention %q", err.Error(), want)
		}
	}
	if strings.Contains(err.Error(), "\n") {
		t.Errorf("CLI-facing filter error must be single-line, got %q", err.Error())
	}
}

func TestFilterMatchesUsesCanonicalPolicy(t *testing.T) {
	tests := []struct {
		name     string
		declared []string
		filter   map[string]bool
		want     bool
	}{
		{name: "exact id", declared: []string{"go"}, filter: map[string]bool{"go": true}, want: true},
		{name: "display name", declared: []string{"Go"}, filter: map[string]bool{"go": true}, want: true},
		{name: "alias", declared: []string{"golang"}, filter: map[string]bool{"go": true}, want: true},
		{name: "family declaration", declared: []string{"C/C++"}, filter: map[string]bool{"cpp": true}, want: true},
		{name: "family filter", declared: []string{"C"}, filter: map[string]bool{"c-family": true}, want: true},
		{name: "partial claim does not match", declared: []string{"C"}, filter: map[string]bool{"cpp": true}, want: false},
		{name: "unrelated", declared: []string{"Go"}, filter: map[string]bool{"cpp": true}, want: false},
		{name: "empty declaration", declared: nil, filter: map[string]bool{"go": true}, want: false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := FilterMatches(tc.declared, tc.filter); got != tc.want {
				t.Fatalf("FilterMatches(%v, %v) = %t, want %t", tc.declared, tc.filter, got, tc.want)
			}
		})
	}
}

func TestCatalogReturnsCopy(t *testing.T) {
	first := Catalog()
	for i := range first {
		if first[i].ID == "go" {
			first[i].Extensions[0] = ".mutated"
			first[i].DisplayName = "Mutated"
		}
	}
	def, ok := DefinitionByID("go")
	if !ok {
		t.Fatal("go must still resolve")
	}
	if def.DisplayName != "Go" || def.Extensions[0] != ".go" {
		t.Fatalf("Catalog() exposed mutable internal state: %+v", def)
	}
}
