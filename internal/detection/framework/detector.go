package framework

import (
	"path/filepath"
	"sort"
	"strings"

	"github.com/jakej985-rgb/m3tal-review/internal/repository/scanner"
)

// FrameworkInstance associates one detected framework version with the
// project root whose manifest declared it.
type FrameworkInstance struct {
	Name       string  `json:"name"`
	Kind       string  `json:"kind"`
	Root       string  `json:"root"`
	Version    string  `json:"version,omitempty"`
	Confidence float64 `json:"confidence"`
}

// FrameworkInfo describes a detected framework or infrastructure platform.
// Roots and Instances retain every monorepo occurrence; Evidence is the
// deduplicated evidence set for display.
type FrameworkInfo struct {
	Name       string              `json:"name"`
	Kind       string              `json:"kind"` // "framework" | "infrastructure"
	Confidence float64             `json:"confidence"`
	Roots      []string            `json:"roots,omitempty"`
	Instances  []FrameworkInstance `json:"instances,omitempty"`
	Evidence   []string            `json:"evidence"`
}

// Detection is the framework detection result plus degraded-input diagnostics.
type Detection struct {
	Frameworks  []FrameworkInfo `json:"frameworks"`
	Diagnostics []string        `json:"diagnostics,omitempty"`
}

// Detect returns only the frameworks, preserving the historical API for
// planning and tests. Use DetectAll when diagnostics matter.
func Detect(inv scanner.RepositoryInventory) []FrameworkInfo {
	return DetectAll(inv).Frameworks
}

// DetectAll identifies frameworks and infrastructure platforms from parsed
// manifest evidence and repository inventory.
func DetectAll(inv scanner.RepositoryInventory) Detection {
	found := make(map[string]*FrameworkInfo)
	var diagnostics []string

	add := func(name, kind string, conf float64, rootDir, version, ev string) {
		f, ok := found[name]
		if !ok {
			f = &FrameworkInfo{Name: name, Kind: kind, Confidence: conf}
			found[name] = f
		}
		if conf > f.Confidence {
			f.Confidence = conf
		}
		if rootDir != "" {
			f.Roots = appendUnique(f.Roots, rootDir)
			instance := FrameworkInstance{Name: name, Kind: kind, Root: rootDir, Version: version, Confidence: conf}
			seen := false
			for _, existing := range f.Instances {
				if existing.Root == instance.Root && existing.Version == instance.Version {
					seen = true
					break
				}
			}
			if !seen {
				f.Instances = append(f.Instances, instance)
			}
		}
		f.Evidence = appendUnique(f.Evidence, ev)
	}
	read := func(rel string) ([]byte, bool) {
		data, err := readManifest(inv.Root, rel)
		if err != nil {
			diagnostics = append(diagnostics, "manifest "+rel+": "+err.Error())
			return nil, false
		}
		return data, true
	}
	rootOf := func(rel string) string { return filepath.ToSlash(filepath.Dir(rel)) }
	fail := func(rel string, err error) {
		diagnostics = append(diagnostics, "manifest "+rel+": "+err.Error())
	}

	// pubspec.yaml -> Flutter
	for _, rel := range inv.Manifests["pubspec.yaml"] {
		data, ok := read(rel)
		if !ok {
			continue
		}
		deps, err := parsePubspec(data)
		if err != nil {
			fail(rel, err)
			continue
		}
		if _, ok := deps["flutter"]; ok {
			add("Flutter", "framework", 0.98, rootOf(rel), "", "manifest "+rel+" declares the flutter SDK")
		}
	}

	// package.json -> React, Next.js, Vue, Angular. Only dependency tables are
	// inspected; description/scripts/comments cannot trigger a framework.
	for _, rel := range inv.Manifests["package.json"] {
		data, ok := read(rel)
		if !ok {
			continue
		}
		deps, err := parsePackageJSON(data)
		if err != nil {
			fail(rel, err)
			continue
		}
		for dep, name := range map[string]string{
			"react": "React", "next": "Next.js", "vue": "Vue", "@angular/core": "Angular",
		} {
			if version, ok := deps[dep]; ok {
				add(name, "framework", 0.95, rootOf(rel), version, "manifest "+rel+" depends on "+dep+"@"+version)
			}
		}
	}

	// Python manifests -> Django, FastAPI.
	for _, rel := range inv.Manifests["pyproject.toml"] {
		data, ok := read(rel)
		if !ok {
			continue
		}
		deps, err := parsePyproject(data)
		if err != nil {
			fail(rel, err)
			continue
		}
		addPythonFrameworks(add, rootOf(rel), rel, deps)
	}
	for _, rel := range inv.Manifests["requirements.txt"] {
		data, ok := read(rel)
		if !ok {
			continue
		}
		addPythonFrameworks(add, rootOf(rel), rel, parseRequirements(data))
	}

	// Maven/Gradle -> Android, Spring.
	for _, rel := range inv.Manifests["pom.xml"] {
		data, ok := read(rel)
		if !ok {
			continue
		}
		deps, err := parsePOM(data)
		if err != nil {
			fail(rel, err)
			continue
		}
		addJVMFrameworks(add, rootOf(rel), rel, deps)
	}
	for _, key := range []string{"build.gradle", "build.gradle.kts"} {
		for _, rel := range inv.Manifests[key] {
			data, ok := read(rel)
			if !ok {
				continue
			}
			addJVMFrameworks(add, rootOf(rel), rel, parseGradle(data))
		}
	}

	// File-based platform evidence.
	for _, f := range inv.Files {
		if f.Excluded {
			continue
		}
		dir := filepath.ToSlash(filepath.Dir(f.Path))
		switch {
		case f.Ext == ".csproj" || f.Ext == ".sln":
			add(".NET", "framework", 0.95, dir, "", "file "+f.Path)
		case f.Ext == ".vue":
			add("Vue", "framework", 0.95, dir, "", "file "+f.Path)
		case f.Base == "AndroidManifest.xml":
			add("Android", "framework", 0.95, dir, "", "file "+f.Path)
		case f.Base == "Dockerfile" || strings.HasPrefix(f.Base, "Dockerfile.") || f.Base == "compose.yaml" || f.Base == "docker-compose.yml":
			add("Docker", "infrastructure", 0.98, dir, "", "file "+f.Path)
		case f.Ext == ".tf" || f.Ext == ".tfvars":
			add("Terraform", "infrastructure", 0.98, dir, "", "file "+f.Path)
		case strings.HasPrefix(f.Path, ".github/workflows/") && (f.Ext == ".yml" || f.Ext == ".yaml"):
			add("GitHub Actions", "infrastructure", 0.98, ".github/workflows", "", "workflow "+f.Path)
		}
	}

	out := make([]FrameworkInfo, 0, len(found))
	for _, f := range found {
		sort.Strings(f.Roots)
		sort.Strings(f.Evidence)
		sort.Slice(f.Instances, func(i, j int) bool {
			if f.Instances[i].Root != f.Instances[j].Root {
				return f.Instances[i].Root < f.Instances[j].Root
			}
			return f.Instances[i].Version < f.Instances[j].Version
		})
		out = append(out, *f)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	sort.Strings(diagnostics)
	return Detection{Frameworks: out, Diagnostics: diagnostics}
}

func addPythonFrameworks(add func(string, string, float64, string, string, string), root, rel string, deps map[string]string) {
	for dep, name := range map[string]string{"django": "Django", "fastapi": "FastAPI"} {
		if version, ok := deps[dep]; ok {
			add(name, "framework", 0.90, root, version, "manifest "+rel+" depends on "+dep)
		}
	}
}

func addJVMFrameworks(add func(string, string, float64, string, string, string), root, rel string, deps []dependency) {
	for _, dep := range deps {
		lower := strings.ToLower(dep.Group + " " + dep.Artifact)
		if strings.Contains(lower, "com.android") || strings.Contains(lower, "android.application") || strings.Contains(lower, "android.library") {
			add("Android", "framework", 0.95, root, dep.Version, "manifest "+rel+" uses Android plugin "+dep.Group+":"+dep.Artifact)
		}
		if strings.Contains(lower, "spring-boot") || strings.Contains(lower, "org.springframework.boot") {
			add("Spring", "framework", 0.95, root, dep.Version, "manifest "+rel+" uses "+dep.Group+":"+dep.Artifact)
		}
	}
}

func appendUnique(values []string, value string) []string {
	for _, existing := range values {
		if existing == value {
			return values
		}
	}
	return append(values, value)
}
