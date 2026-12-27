package language

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/jakej985-rgb/m3tal-review/internal/pathspec"
)

// Family identifiers group languages whose analyzers may claim the whole
// family. A family claim is only honored when an analyzer declares support for
// every member, so a "C and C++" claim can never be satisfied by C-only
// support.
const (
	FamilyC = "c-family"
)

// AmbiguousExtensions lists extensions whose language cannot be resolved from
// the file name alone. They are never registered to a single language;
// detection reports them as ambiguous unless content or directory context
// resolves them.
var AmbiguousExtensions = []string{".h"}

// canonicalIDPattern is the grammar for canonical language identifiers:
// lowercase letters and digits, starting with a letter, with single hyphens as
// separators (for example "javascript", "cpp", "c-family").
var canonicalIDPattern = regexp.MustCompile(`^[a-z][a-z0-9]*(-[a-z0-9]+)*$`)

// Capabilities describes what m3tal-review supports for one language.
//
// Capabilities are declared by the catalog. They are never inferred from an
// identifier, so a custom or unregistered language cannot inherit a built-in
// analyzer's capabilities.
type Capabilities struct {
	Detection bool
	Basic     bool
	Static    bool
	AST       bool
	Semantic  bool
	Flow      bool
	Repair    bool
}

// Definition is one canonical entry in the language catalog.
type Definition struct {
	ID           string
	DisplayName  string
	Tier         int
	Aliases      []string
	Extensions   []string
	Filenames    []string
	Family       string
	Capabilities Capabilities
}

func capsBasic() Capabilities {
	return Capabilities{Detection: true, Basic: true}
}

func capsStatic() Capabilities {
	return Capabilities{Detection: true, Basic: true, Static: true}
}

func capsAST() Capabilities {
	return Capabilities{Detection: true, Basic: true, Static: true, AST: true}
}

func capsASTSemantic() Capabilities {
	return Capabilities{Detection: true, Basic: true, Static: true, AST: true, Semantic: true}
}

func capsPython() Capabilities {
	return Capabilities{Detection: true, Basic: true, Static: true, AST: true, Repair: true}
}

func capsFull() Capabilities {
	return Capabilities{
		Detection: true, Basic: true, Static: true, AST: true,
		Semantic: true, Flow: true, Repair: true,
	}
}

// DefaultCatalog returns the built-in language catalog. It is the single
// source of truth for canonical IDs, display names, aliases, extensions,
// manifest filenames, tiers, families, and capabilities.
func DefaultCatalog() []Definition {
	return []Definition{
		{
			ID: "go", DisplayName: "Go", Tier: 1,
			Aliases:      []string{"golang"},
			Extensions:   []string{".go"},
			Filenames:    []string{"go.mod"},
			Capabilities: capsFull(),
		},
		{
			ID: "python", DisplayName: "Python", Tier: 1,
			Aliases:      []string{"py"},
			Extensions:   []string{".py", ".pyi"},
			Capabilities: capsPython(),
		},
		{
			ID: "javascript", DisplayName: "JavaScript", Tier: 1,
			Aliases:      []string{"js", "node", "nodejs", "ecmascript"},
			Extensions:   []string{".js", ".mjs", ".cjs", ".jsx"},
			Capabilities: capsAST(),
		},
		{
			ID: "typescript", DisplayName: "TypeScript", Tier: 1,
			Aliases:      []string{"ts"},
			Extensions:   []string{".ts", ".mts", ".cts", ".tsx"},
			Capabilities: capsAST(),
		},
		{
			ID: "dart", DisplayName: "Dart", Tier: 1,
			Extensions:   []string{".dart"},
			Filenames:    []string{"pubspec.yaml"},
			Capabilities: capsStatic(),
		},
		{
			ID: "rust", DisplayName: "Rust", Tier: 1,
			Aliases:      []string{"rs"},
			Extensions:   []string{".rs"},
			Filenames:    []string{"Cargo.toml"},
			Capabilities: capsStatic(),
		},
		{
			ID: "java", DisplayName: "Java", Tier: 1,
			Extensions:   []string{".java"},
			Capabilities: capsStatic(),
		},
		{
			ID: "c", DisplayName: "C", Tier: 1,
			Extensions:   []string{".c"},
			Family:       FamilyC,
			Capabilities: capsStatic(),
		},
		{
			ID: "cpp", DisplayName: "C++", Tier: 1,
			Aliases:      []string{"c++", "cxx", "cplusplus"},
			Extensions:   []string{".cpp", ".cc", ".cxx", ".hpp", ".hxx", ".hh", ".c++", ".h++"},
			Family:       FamilyC,
			Capabilities: capsStatic(),
		},
		{
			ID: "csharp", DisplayName: "C#", Tier: 2,
			Aliases:      []string{"c#", "cs", "c-sharp"},
			Extensions:   []string{".cs", ".csx"},
			Capabilities: capsStatic(),
		},
		{
			ID: "kotlin", DisplayName: "Kotlin", Tier: 2,
			Aliases:      []string{"kt"},
			Extensions:   []string{".kt", ".kts"},
			Capabilities: capsStatic(),
		},
		{
			ID: "swift", DisplayName: "Swift", Tier: 2,
			Extensions:   []string{".swift"},
			Capabilities: capsStatic(),
		},
		{
			ID: "php", DisplayName: "PHP", Tier: 2,
			Extensions:   []string{".php", ".phtml"},
			Capabilities: capsStatic(),
		},
		{
			ID: "ruby", DisplayName: "Ruby", Tier: 2,
			Aliases:      []string{"rb"},
			Extensions:   []string{".rb"},
			Capabilities: capsBasic(),
		},
		{
			ID: "shell", DisplayName: "Shell", Tier: 2,
			Aliases:      []string{"sh", "bash", "zsh", "shellscript"},
			Extensions:   []string{".sh", ".bash", ".zsh"},
			Capabilities: capsStatic(),
		},
		{
			ID: "sql", DisplayName: "SQL", Tier: 2,
			Extensions:   []string{".sql"},
			Capabilities: capsASTSemantic(),
		},
		{
			ID: "yaml", DisplayName: "YAML", Tier: 2,
			Aliases:      []string{"yml"},
			Extensions:   []string{".yml", ".yaml"},
			Capabilities: capsStatic(),
		},
		{
			ID: "terraform", DisplayName: "Terraform", Tier: 2,
			Aliases:      []string{"tf", "hcl"},
			Extensions:   []string{".tf", ".tfvars"},
			Capabilities: capsStatic(),
		},
		{
			ID: "powershell", DisplayName: "PowerShell", Tier: 2,
			Aliases:      []string{"ps1", "pwsh"},
			Extensions:   []string{".ps1"},
			Capabilities: capsBasic(),
		},
		{
			ID: "lua", DisplayName: "Lua", Tier: 2,
			Extensions:   []string{".lua"},
			Capabilities: capsBasic(),
		},
		{
			ID: "scala", DisplayName: "Scala", Tier: 2,
			Extensions:   []string{".scala"},
			Capabilities: capsBasic(),
		},
		{
			ID: "elixir", DisplayName: "Elixir", Tier: 2,
			Aliases:      []string{"ex"},
			Extensions:   []string{".ex", ".exs"},
			Capabilities: capsBasic(),
		},
		{
			ID: "haskell", DisplayName: "Haskell", Tier: 2,
			Aliases:      []string{"hs"},
			Extensions:   []string{".hs"},
			Capabilities: capsBasic(),
		},
		{
			ID: "zig", DisplayName: "Zig", Tier: 2,
			Extensions:   []string{".zig"},
			Capabilities: capsBasic(),
		},
		{
			ID: "html", DisplayName: "HTML", Tier: 2,
			Extensions:   []string{".html"},
			Capabilities: capsBasic(),
		},
		{
			ID: "vue", DisplayName: "Vue", Tier: 2,
			Extensions:   []string{".vue"},
			Capabilities: capsBasic(),
		},
		{
			ID: "dockerfile", DisplayName: "Dockerfile", Tier: 2,
			Aliases:      []string{"docker"},
			Filenames:    []string{"Dockerfile"},
			Capabilities: capsBasic(),
		},
		{
			ID: "makefile", DisplayName: "Makefile", Tier: 2,
			Aliases:      []string{"make"},
			Filenames:    []string{"Makefile"},
			Capabilities: capsBasic(),
		},
		{
			ID: "groovy", DisplayName: "Groovy", Tier: 2,
			Filenames:    []string{"Jenkinsfile"},
			Capabilities: capsBasic(),
		},
	}
}

// catalogIndex is the immutable lookup table derived from a validated catalog.
type catalogIndex struct {
	defs       []Definition
	byID       map[string]Definition
	byExt      map[string]string
	byFilename map[string]string
	byAlias    map[string]string
	families   map[string][]string
}

// defaultIndex is built once at package load. An invalid built-in catalog is a
// programming error, so it fails fast instead of silently dropping languages.
var defaultIndex = mustBuildIndex(DefaultCatalog())

func mustBuildIndex(defs []Definition) *catalogIndex {
	idx, err := buildIndex(defs)
	if err != nil {
		panic("language: invalid built-in catalog: " + err.Error())
	}
	return idx
}

func buildIndex(defs []Definition) (*catalogIndex, error) {
	if err := ValidateCatalog(defs); err != nil {
		return nil, err
	}
	idx := &catalogIndex{
		defs:       cloneDefinitions(defs),
		byID:       make(map[string]Definition, len(defs)),
		byExt:      make(map[string]string, len(defs)*2),
		byFilename: make(map[string]string, len(defs)),
		byAlias:    make(map[string]string, len(defs)*3),
		families:   make(map[string][]string, 2),
	}
	sort.Slice(idx.defs, func(i, j int) bool { return idx.defs[i].ID < idx.defs[j].ID })
	for _, d := range idx.defs {
		idx.byID[d.ID] = d
		idx.byAlias[normalizeIdentifier(d.ID)] = d.ID
		idx.byAlias[normalizeIdentifier(d.DisplayName)] = d.ID
		for _, a := range d.Aliases {
			idx.byAlias[normalizeIdentifier(a)] = d.ID
		}
		for _, e := range d.Extensions {
			idx.byExt[e] = d.ID
		}
		for _, f := range d.Filenames {
			idx.byFilename[normalizeIdentifier(f)] = d.ID
		}
		if d.Family != "" {
			idx.families[d.Family] = append(idx.families[d.Family], d.ID)
		}
	}
	for family := range idx.families {
		sort.Strings(idx.families[family])
	}
	return idx, nil
}

func normalizeIdentifier(s string) string {
	return strings.ToLower(strings.TrimSpace(s))
}

func normalizeExtension(ext string) string {
	e := strings.ToLower(strings.TrimSpace(ext))
	if e == "" {
		return ""
	}
	if !strings.HasPrefix(e, ".") {
		e = "." + e
	}
	return e
}

// ValidateCatalog reports every structural problem in a catalog: invalid or
// duplicate IDs, duplicate display names, conflicting extension or filename
// registrations, alias collisions, and malformed families.
//
// Conflicting extension registrations are an error rather than a last-wins
// decision, so a duplicate can never be resolved by map iteration order.
func ValidateCatalog(defs []Definition) error {
	if len(defs) == 0 {
		return fmt.Errorf("language catalog is empty")
	}
	var problems []string
	add := func(format string, args ...any) {
		problems = append(problems, fmt.Sprintf(format, args...))
	}

	ids := make(map[string]string, len(defs))
	names := make(map[string]string, len(defs))
	aliasOwners := make(map[string]string, len(defs))
	exts := make(map[string]string, len(defs)*2)
	filenames := make(map[string]string, len(defs))
	familyMembers := make(map[string][]string, 2)

	for _, d := range defs {
		if !canonicalIDPattern.MatchString(d.ID) {
			add("invalid language ID %q: IDs must be lowercase, start with a letter, and use single hyphens as separators", d.ID)
		}
		if prev, dup := ids[d.ID]; dup {
			add("duplicate language ID %q (already declared by %q)", d.ID, prev)
		} else {
			ids[d.ID] = d.ID
		}

		if strings.TrimSpace(d.DisplayName) == "" {
			add("language %q has an empty display name", d.ID)
		}
		nameKey := normalizeIdentifier(d.DisplayName)
		if nameKey != "" {
			if prev, dup := names[nameKey]; dup && prev != d.ID {
				add("display name %q is used by both %q and %q", d.DisplayName, prev, d.ID)
			} else {
				names[nameKey] = d.ID
			}
		}

		if d.Tier != 1 && d.Tier != 2 {
			add("language %q has tier %d: tier must be 1 or 2", d.ID, d.Tier)
		}

		for _, ext := range d.Extensions {
			switch {
			case !strings.HasPrefix(ext, "."):
				add("language %q declares extension %q without a leading dot", d.ID, ext)
			case ext != strings.ToLower(ext):
				add("language %q declares non-canonical extension %q: extensions must be lowercase", d.ID, ext)
			case exts[ext] != "" && exts[ext] != d.ID:
				add("extension %q is registered by both %q and %q", ext, exts[ext], d.ID)
			default:
				exts[ext] = d.ID
			}
		}

		for _, fn := range d.Filenames {
			key := normalizeIdentifier(fn)
			if key == "" {
				add("language %q declares an empty manifest filename", d.ID)
				continue
			}
			if prev, dup := filenames[key]; dup && prev != d.ID {
				add("manifest filename %q is registered by both %q and %q", fn, prev, d.ID)
				continue
			}
			filenames[key] = d.ID
		}

		for _, a := range d.Aliases {
			key := normalizeIdentifier(a)
			if key == "" {
				add("language %q declares an empty alias", d.ID)
				continue
			}
			if owner, dup := aliasOwners[key]; dup && owner != d.ID {
				add("alias %q is declared by both %q and %q", a, owner, d.ID)
				continue
			}
			aliasOwners[key] = d.ID
		}

		if d.Family != "" {
			if !canonicalIDPattern.MatchString(d.Family) {
				add("language %q has invalid family %q", d.ID, d.Family)
			}
			familyMembers[d.Family] = append(familyMembers[d.Family], d.ID)
		}
	}

	for alias, owner := range aliasOwners {
		if idOwner, ok := ids[alias]; ok && idOwner != owner {
			add("alias %q of %q collides with language ID %q", alias, owner, idOwner)
		}
		if nameOwner, ok := names[alias]; ok && nameOwner != owner {
			add("alias %q of %q collides with the display name of %q", alias, owner, nameOwner)
		}
	}
	for nameKey, owner := range names {
		if idOwner, ok := ids[nameKey]; ok && idOwner != owner {
			add("display name %q of %q collides with language ID %q", nameKey, owner, idOwner)
		}
	}
	for family, members := range familyMembers {
		if len(members) < 2 {
			add("family %q has %d member(s): a family needs at least two languages", family, len(members))
		}
		if _, clash := ids[family]; clash {
			add("family %q collides with a language ID", family)
		}
	}

	if len(problems) == 0 {
		return nil
	}
	sort.Strings(problems)
	return fmt.Errorf("invalid language catalog:\n  - %s", strings.Join(problems, "\n  - "))
}

// Catalog returns the canonical catalog sorted by ID. The returned slice and
// its nested slices are copies; mutating them does not affect lookups.
func Catalog() []Definition {
	return cloneDefinitions(defaultIndex.defs)
}

func cloneDefinitions(defs []Definition) []Definition {
	out := make([]Definition, len(defs))
	for i, d := range defs {
		out[i] = cloneDefinition(d)
	}
	return out
}

// cloneDefinition copies the nested slices so callers can never mutate the
// catalog's internal state through a returned definition.
func cloneDefinition(d Definition) Definition {
	d.Aliases = append([]string(nil), d.Aliases...)
	d.Extensions = append([]string(nil), d.Extensions...)
	d.Filenames = append([]string(nil), d.Filenames...)
	return d
}

// DefinitionByID returns the definition for a canonical ID. The returned
// value owns its nested slices and can be mutated freely.
func DefinitionByID(id string) (Definition, bool) {
	d, ok := defaultIndex.byID[normalizeIdentifier(id)]
	if !ok {
		return Definition{}, false
	}
	return cloneDefinition(d), true
}

// CanonicalID resolves an identifier, display name, or alias to its canonical
// ID. Matching is case-insensitive and ignores surrounding whitespace.
func CanonicalID(name string) (string, bool) {
	id, ok := defaultIndex.byAlias[normalizeIdentifier(name)]
	return id, ok
}

// Lookup resolves an identifier, display name, or alias to its definition.
func Lookup(name string) (Definition, bool) {
	id, ok := CanonicalID(name)
	if !ok {
		return Definition{}, false
	}
	return DefinitionByID(id)
}

// DefinitionByExtension resolves a file extension to its language definition.
// Extension matching is case-insensitive by policy so results do not depend on
// the host filesystem's case sensitivity.
func DefinitionByExtension(ext string) (Definition, bool) {
	id, ok := defaultIndex.byExt[normalizeExtension(ext)]
	if !ok {
		return Definition{}, false
	}
	return DefinitionByID(id)
}

// DefinitionByFilename resolves a manifest filename to its language
// definition. Matching is case-insensitive for the same reason extensions are.
func DefinitionByFilename(base string) (Definition, bool) {
	id, ok := defaultIndex.byFilename[normalizeIdentifier(base)]
	if !ok {
		return Definition{}, false
	}
	return DefinitionByID(id)
}

// CapabilitiesFor returns the declared capabilities for a language. An
// unregistered identifier returns false rather than inheriting built-in
// capabilities.
func CapabilitiesFor(name string) (Capabilities, bool) {
	d, ok := Lookup(name)
	if !ok {
		return Capabilities{}, false
	}
	return d.Capabilities, true
}

// FamilyID returns the family a language belongs to, or "" when it is
// standalone.
func FamilyID(name string) string {
	d, ok := Lookup(name)
	if !ok {
		return ""
	}
	return d.Family
}

// FamilyMembers returns the canonical IDs in a family, sorted by ID. Family
// identifiers and labels are matched case-insensitively.
func FamilyMembers(family string) []string {
	key, ok := CanonicalFamily(family)
	if !ok {
		return nil
	}
	return append([]string(nil), defaultIndex.families[key]...)
}

// ExpandLanguage returns the language IDs a declaration covers: the family
// members for a family identifier or label, or the language itself otherwise.
// Family matching is case-insensitive, so validation and selection agree.
func ExpandLanguage(name string) []string {
	if family, ok := CanonicalFamily(name); ok {
		return append([]string(nil), defaultIndex.families[family]...)
	}
	if id, ok := CanonicalID(name); ok {
		return []string{id}
	}
	return nil
}

// FilterMatches reports whether any declaration matches the canonical filter
// set produced by NormalizeFilterSet. Declarations may be language IDs,
// aliases, display names, or families. This is the single matching policy used
// by the planner and CLI so validation and selection cannot diverge.
func FilterMatches(declared []string, filter map[string]bool) bool {
	for _, d := range declared {
		for _, id := range ExpandLanguage(d) {
			if filter[id] {
				return true
			}
			if family := FamilyID(id); family != "" && filter[family] {
				return true
			}
		}
	}
	return false
}

// DeclaresFamily reports whether a declaration covers every member of a
// family. A partial claim (for example C without C++) is not a family claim.
func DeclaresFamily(declared []string, family string) bool {
	members := FamilyMembers(family)
	if len(members) == 0 {
		return false
	}
	declaredIDs := make(map[string]bool, len(declared))
	for _, d := range declared {
		for _, id := range ExpandLanguage(d) {
			declaredIDs[id] = true
		}
	}
	for _, member := range members {
		if !declaredIDs[member] {
			return false
		}
	}
	return true
}

// MatchesLanguage reports whether an analyzer declaration applies to a
// detected language. Exact matches and complete family claims match; partial
// family claims do not.
func MatchesLanguage(declared []string, detected string) bool {
	detectedID, ok := CanonicalID(detected)
	if !ok {
		return false
	}
	for _, d := range declared {
		for _, id := range ExpandLanguage(d) {
			if id == detectedID {
				return true
			}
		}
	}
	return false
}

// ValidateOverride checks that an override pattern is repository-relative and
// that its target resolves to a registered language.
func ValidateOverride(pattern, target string) error {
	if err := pathspec.Validate(pattern); err != nil {
		return fmt.Errorf("override pattern %q is invalid: %w", pattern, err)
	}
	if _, ok := CanonicalID(target); ok {
		return nil
	}
	return fmt.Errorf("override %q targets unregistered language %q: use a canonical ID or alias such as \"go\", \"cpp\", or \"javascript\"", pattern, target)
}

// ValidateOverrides checks every override pattern and target. Invalid,
// ambiguous, or unknown entries are reported in one actionable error, sorted
// for deterministic output. Two patterns that normalize to the same path are
// a conflict, not an accidental duplicate.
func ValidateOverrides(overrides map[string]string) error {
	if len(overrides) == 0 {
		return nil
	}
	patterns := make([]string, 0, len(overrides))
	for pat := range overrides {
		patterns = append(patterns, pat)
	}
	sort.Strings(patterns)
	var problems []string
	seen := make(map[string]string, len(patterns))
	for _, pat := range patterns {
		if err := ValidateOverride(pat, overrides[pat]); err != nil {
			problems = append(problems, err.Error())
			continue
		}
		normalized := pathspec.Normalize(pat)
		if previous, ok := seen[normalized]; ok {
			problems = append(problems, fmt.Sprintf("override patterns %q and %q normalize to the same path %q", previous, pat, normalized))
			continue
		}
		seen[normalized] = pat
	}
	if len(problems) == 0 {
		return nil
	}
	return fmt.Errorf("invalid language overrides:\n  - %s", strings.Join(problems, "\n  - "))
}

// CanonicalFamily resolves a family identifier or presentation label to the
// family key used by the planner (for example "C/C++" -> "c-family").
func CanonicalFamily(name string) (string, bool) {
	key := normalizeIdentifier(name)
	if key == "c/c++" {
		key = FamilyC
	}
	if len(defaultIndex.families[key]) == 0 {
		return "", false
	}
	return key, true
}

// NormalizeFilter resolves a language input to its canonical filter key: a
// language ID, alias, display name, or family key.
func NormalizeFilter(name string) (string, bool) {
	if id, ok := CanonicalID(name); ok {
		return id, true
	}
	return CanonicalFamily(name)
}

// NormalizeFilterSet builds a canonical filter set from --language values.
// Values are expected to be validated first; unrecognized values are kept
// lowercased so callers that skip validation still behave deterministically.
func NormalizeFilterSet(values []string) map[string]bool {
	set := make(map[string]bool, len(values))
	for _, v := range values {
		t := strings.TrimSpace(v)
		if t == "" {
			continue
		}
		if key, ok := NormalizeFilter(t); ok {
			set[key] = true
			continue
		}
		set[strings.ToLower(t)] = true
	}
	return set
}

// ValidateLanguageFilter rejects unregistered language identifiers at input
// boundaries. Family identifiers (including the "C/C++" presentation label)
// are accepted because the planner expands them to their members.
func ValidateLanguageFilter(values []string) error {
	var problems []string
	for _, v := range values {
		t := strings.TrimSpace(v)
		if t == "" {
			problems = append(problems, "empty language identifier")
			continue
		}
		if _, ok := NormalizeFilter(t); ok {
			continue
		}
		problems = append(problems, fmt.Sprintf("unregistered language %q: use a canonical ID or alias such as \"go\", \"cpp\", \"c++\", or \"javascript\"", t))
	}
	if len(problems) == 0 {
		return nil
	}
	sort.Strings(problems)
	// Keep the CLI-facing diagnostic on one line: the CLI sanitizes control
	// characters, so an embedded newline would be rendered as a literal \x0a.
	return fmt.Errorf("invalid --language filter: %s", strings.Join(problems, "; "))
}

// legacyCapabilityOrder preserves the historical output order of
// SupportedLanguages, including the merged C/C++ row (represented by
// FamilyC), so CLI and JSON output stay byte-compatible for existing entries.
var legacyCapabilityOrder = []string{
	"go", "python", "javascript", "typescript", "dart", "rust", "java",
	FamilyC, "csharp", "kotlin", "swift", "php", "ruby", "shell", "sql",
	"yaml", "terraform",
}

// SupportedLanguages returns the legacy Tier 1 and Tier 2 capability matrix.
// It is derived from the canonical catalog; C and C++ are merged into a single
// presentation row for backward compatibility.
func SupportedLanguages() []LanguageCapability {
	out := make([]LanguageCapability, 0, len(legacyCapabilityOrder))
	for _, key := range legacyCapabilityOrder {
		if key == FamilyC {
			cDef, cOK := DefinitionByID("c")
			cppDef, cppOK := DefinitionByID("cpp")
			if !cOK || !cppOK {
				continue
			}
			exts := append([]string{}, cDef.Extensions...)
			exts = append(exts, AmbiguousExtensions...)
			exts = append(exts, cppDef.Extensions...)
			caps := mergeCapabilities(cDef.Capabilities, cppDef.Capabilities)
			out = append(out, capabilityFrom(FamilyC, "C/C++", cDef.Tier, exts, caps))
			continue
		}
		def, ok := DefinitionByID(key)
		if !ok {
			continue
		}
		out = append(out, capabilityFrom(def.ID, def.DisplayName, def.Tier, def.Extensions, def.Capabilities))
	}
	return out
}

func mergeCapabilities(a, b Capabilities) Capabilities {
	return Capabilities{
		Detection: a.Detection || b.Detection,
		Basic:     a.Basic || b.Basic,
		Static:    a.Static || b.Static,
		AST:       a.AST || b.AST,
		Semantic:  a.Semantic || b.Semantic,
		Flow:      a.Flow || b.Flow,
		Repair:    a.Repair || b.Repair,
	}
}

func capabilityFrom(id, name string, tier int, exts []string, caps Capabilities) LanguageCapability {
	return LanguageCapability{
		ID:         id,
		Name:       name,
		Tier:       tier,
		Extensions: append([]string(nil), exts...),
		Detection:  caps.Detection,
		Basic:      caps.Basic,
		Static:     caps.Static,
		AST:        caps.AST,
		Semantic:   caps.Semantic,
		Flow:       caps.Flow,
		Repair:     caps.Repair,
	}
}
