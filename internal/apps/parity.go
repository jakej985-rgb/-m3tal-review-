package apps

import (
	"embed"
	"encoding/json"
	"fmt"
	"path"
	"sort"
	"strings"

	"github.com/jakej985-rgb/m3tal-review/protocol"
)

// bundledManifests holds every app manifest that is shipped in this package tree.
//
//go:embed */review-app.json
var bundledManifests embed.FS

// BundledManifest is a review-app.json embedded in the binary, with its directory.
type BundledManifest struct {
	Dir string
	Manifest
}

// RegistryExemption records a manifest claim that registry.json deliberately
// omits. Every entry needs a written reason.
type RegistryExemption struct {
	App    string
	Claim  string // extension (".tf") or file pattern ("Dockerfile.*")
	Reason string
}

// RegistryExemptions lists the manifest claims that registry.json may omit.
// Keep this list empty when possible: fix the drift instead.
var RegistryExemptions = []RegistryExemption{}

// ruleCategories are the allowed rule categories in an app rule ID.
var ruleCategories = map[string]bool{"bug": true, "security": true, "slop": true}

// LoadBundledManifests parses every review-app.json embedded in this package.
func LoadBundledManifests() ([]BundledManifest, error) {
	entries, err := bundledManifests.ReadDir(".")
	if err != nil {
		return nil, fmt.Errorf("read bundled manifests: %w", err)
	}
	var out []BundledManifest
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		name := path.Join(e.Name(), "review-app.json")
		data, err := bundledManifests.ReadFile(name)
		if err != nil {
			return nil, fmt.Errorf("read bundled manifest %s: %w", name, err)
		}
		var m Manifest
		if err := json.Unmarshal(data, &m); err != nil {
			return nil, fmt.Errorf("parse bundled manifest %s: %w", name, err)
		}
		if m.Name == "" {
			return nil, fmt.Errorf("bundled manifest %s has no app name", name)
		}
		out = append(out, BundledManifest{Dir: e.Name(), Manifest: m})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// ValidateRuleID checks the <lang>/<bug|security|slop>/<slug> shape.
func ValidateRuleID(id string) error {
	parts := strings.Split(id, "/")
	if len(parts) != 3 {
		return fmt.Errorf("want <lang>/<bug|security|slop>/<slug>, got %d segment(s)", len(parts))
	}
	for _, p := range parts {
		if p == "" || strings.TrimSpace(p) != p {
			return fmt.Errorf("empty or padded segment in %q", id)
		}
	}
	if !ruleCategories[parts[1]] {
		return fmt.Errorf("unknown category %q (want bug, security or slop)", parts[1])
	}
	return nil
}

// RuleIDs returns the sorted rule IDs of a Describe result.
func RuleIDs(rules []protocol.RuleInfo) []string {
	out := make([]string, 0, len(rules))
	for _, r := range rules {
		out = append(out, r.ID)
	}
	sort.Strings(out)
	return out
}

// CheckParity compares bundled manifests, Describe output and the registry.
// It returns one message per problem, sorted and de-duplicated.
func CheckParity(reg Registry, manifests []BundledManifest, discovered []App) []string {
	var issues []string
	add := func(format string, args ...any) {
		issues = append(issues, fmt.Sprintf(format, args...))
	}

	regByName := make(map[string]RegistryEntry, len(reg.Apps))
	for _, e := range reg.Apps {
		regByName[e.Name] = e
	}
	appByName := make(map[string]App, len(discovered))
	for _, a := range discovered {
		appByName[a.Name] = a
	}
	exempt := make(map[string]bool, len(RegistryExemptions))
	for _, e := range RegistryExemptions {
		exempt[e.App+"|"+e.Claim] = true
	}

	owners := make(map[string]string) // rule ID -> app name
	declared := make(map[string]bool) // app|"rule" -> seen in that app
	claim := func(app, rule string) {
		key := app + "|" + rule
		if declared[key] {
			add("rule %q is declared twice by %s", rule, app)
			return
		}
		declared[key] = true
		if prev, ok := owners[rule]; ok {
			add("rule %q is declared by both %s and %s", rule, prev, app)
			return
		}
		owners[rule] = app
	}

	for _, bm := range manifests {
		m := bm.Manifest
		entry, inReg := regByName[m.Name]
		if !inReg {
			add("%s: app %q is not in registry.json", bm.Dir, m.Name)
		}

		for _, ext := range m.Extensions {
			ext = strings.ToLower(ext)
			if exempt[m.Name+"|"+ext] {
				continue
			}
			if !inReg || !hasFold(entry.Extensions, ext) {
				add("%s: %s declares extension %s but registry.json does not list it", bm.Dir, m.Name, ext)
			}
		}
		for _, pat := range m.FilePatterns {
			if exempt[m.Name+"|"+pat] {
				continue
			}
			if !inReg || !hasExact(entry.FilePatterns, pat) {
				add("%s: %s declares file pattern %q but registry.json does not list it", bm.Dir, m.Name, pat)
			}
		}
		if inReg {
			for _, ext := range entry.Extensions {
				if !hasFold(m.Extensions, ext) {
					add("%s: registry.json lists extension %s for %s but the manifest does not", bm.Dir, ext, m.Name)
				}
			}
			for _, pat := range entry.FilePatterns {
				if !hasExact(m.FilePatterns, pat) {
					add("%s: registry.json lists file pattern %q for %s but the manifest does not", bm.Dir, pat, m.Name)
				}
			}
		}

		for _, rule := range m.Rules {
			if err := ValidateRuleID(rule); err != nil {
				add("%s: rule %q has an invalid ID: %v", bm.Dir, rule, err)
			}
			claim(m.Name, rule)
		}

		if a, ok := appByName[m.Name]; ok {
			missing, extra := setDiff(m.Rules, RuleIDs(a.Rules))
			if len(missing) > 0 || len(extra) > 0 {
				add("%s: manifest rules and Describe rules differ: only in manifest %v; only in Describe %v (rebuild or upgrade the app binary to match its manifest)", m.Name, missing, extra)
			}
		}
	}

	// Apps that Describe rules but have no bundled manifest still take part in
	// the duplicate check.
	for _, a := range discovered {
		for _, rule := range RuleIDs(a.Rules) {
			declared[a.Name+"|"+rule] = true
			if prev, ok := owners[rule]; ok {
				if prev != a.Name {
					add("rule %q is declared by both %s and %s", rule, prev, a.Name)
				}
				continue
			}
			owners[rule] = a.Name
		}
	}

	return dedupeSorted(issues)
}

func setDiff(want, got []string) (missing, extra []string) {
	have := make(map[string]bool, len(got))
	for _, g := range got {
		have[g] = true
	}
	seen := make(map[string]bool, len(want))
	for _, w := range want {
		seen[w] = true
		if !have[w] {
			missing = append(missing, w)
		}
	}
	for _, g := range got {
		if !seen[g] {
			extra = append(extra, g)
		}
	}
	sort.Strings(missing)
	sort.Strings(extra)
	return missing, extra
}

func hasFold(list []string, want string) bool {
	for _, v := range list {
		if strings.EqualFold(v, want) {
			return true
		}
	}
	return false
}

func hasExact(list []string, want string) bool {
	for _, v := range list {
		if v == want {
			return true
		}
	}
	return false
}

func dedupeSorted(in []string) []string {
	sort.Strings(in)
	out := in[:0]
	for i, v := range in {
		if i > 0 && v == in[i-1] {
			continue
		}
		out = append(out, v)
	}
	return out
}
