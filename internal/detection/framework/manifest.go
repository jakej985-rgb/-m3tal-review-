package framework

import (
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/BurntSushi/toml"
	"gopkg.in/yaml.v3"
)

const (
	maxManifestBytes = 1 << 20
	maxYAMLNodes     = 10000
	maxYAMLDepth     = 100
	maxYALMAliases   = 128
	maxManifestParse = 2 * time.Second
)

type dependency struct {
	Group    string
	Artifact string
	Version  string
}

// readManifest bounds every manifest read. Framework detection must never load
// an arbitrarily large repository file into memory.
func readManifest(root, rel string) ([]byte, error) {
	start := time.Now()
	f, err := os.Open(filepath.Join(root, filepath.FromSlash(rel)))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxManifestBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxManifestBytes {
		return nil, fmt.Errorf("manifest exceeds %d bytes", maxManifestBytes)
	}
	if time.Since(start) > maxManifestParse {
		return nil, fmt.Errorf("manifest read exceeded %s", maxManifestParse)
	}
	return data, nil
}

func parsePackageJSON(data []byte) (map[string]string, error) {
	start := time.Now()
	var doc struct {
		Dependencies     map[string]string `json:"dependencies"`
		DevDependencies  map[string]string `json:"devDependencies"`
		PeerDependencies map[string]string `json:"peerDependencies"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	if time.Since(start) > maxManifestParse {
		return nil, fmt.Errorf("manifest parse exceeded %s", maxManifestParse)
	}
	out := make(map[string]string)
	for _, deps := range []map[string]string{doc.Dependencies, doc.DevDependencies, doc.PeerDependencies} {
		for name, version := range deps {
			out[strings.ToLower(name)] = version
		}
	}
	return out, nil
}

func parsePubspec(data []byte) (map[string]string, error) {
	start := time.Now()
	var root yaml.Node
	if err := yaml.Unmarshal(data, &root); err != nil {
		return nil, err
	}
	if err := validateYAMLNode(&root, 0, new(int), new(int)); err != nil {
		return nil, err
	}
	var doc struct {
		Dependencies    map[string]any `yaml:"dependencies"`
		DevDependencies map[string]any `yaml:"devDependencies"`
		Flutter         any            `yaml:"flutter"`
	}
	if err := root.Decode(&doc); err != nil {
		return nil, err
	}
	if time.Since(start) > maxManifestParse {
		return nil, fmt.Errorf("manifest parse exceeded %s", maxManifestParse)
	}
	out := make(map[string]string)
	for _, deps := range []map[string]any{doc.Dependencies, doc.DevDependencies} {
		for name, value := range deps {
			out[strings.ToLower(name)] = fmt.Sprint(value)
		}
	}
	if doc.Flutter != nil {
		out["flutter"] = "flutter"
	}
	return out, nil
}

func validateYAMLNode(node *yaml.Node, depth int, count, aliases *int) error {
	if node == nil {
		return nil
	}
	*count++
	if *count > maxYAMLNodes {
		return fmt.Errorf("YAML node count exceeds %d", maxYAMLNodes)
	}
	if depth > maxYAMLDepth {
		return fmt.Errorf("YAML nesting depth exceeds %d", maxYAMLDepth)
	}
	if node.Kind == yaml.AliasNode {
		*aliases++
		if *aliases > maxYALMAliases {
			return fmt.Errorf("YAML alias count exceeds %d", maxYALMAliases)
		}
		return nil
	}
	for _, child := range node.Content {
		if err := validateYAMLNode(child, depth+1, count, aliases); err != nil {
			return err
		}
	}
	return nil
}

func parsePyproject(data []byte) (map[string]string, error) {
	start := time.Now()
	var doc struct {
		Project struct {
			Dependencies []string `toml:"dependencies"`
		} `toml:"project"`
		Tool struct {
			Poetry struct {
				Dependencies map[string]any `toml:"dependencies"`
			} `toml:"poetry"`
		} `toml:"tool"`
	}
	if err := toml.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	if time.Since(start) > maxManifestParse {
		return nil, fmt.Errorf("manifest parse exceeded %s", maxManifestParse)
	}
	out := make(map[string]string)
	for _, requirement := range doc.Project.Dependencies {
		if name := packageName(requirement); name != "" {
			out[name] = requirement
		}
	}
	for name, version := range doc.Tool.Poetry.Dependencies {
		out[canonicalPackage(name)] = fmt.Sprint(version)
	}
	return out, nil
}

func parseRequirements(data []byte) map[string]string {
	start := time.Now()
	out := make(map[string]string)
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "-") {
			continue
		}
		if index := strings.IndexByte(line, '#'); index >= 0 {
			line = strings.TrimSpace(line[:index])
		}
		if name := packageName(line); name != "" {
			out[name] = line
		}
	}
	if time.Since(start) > maxManifestParse {
		return nil
	}
	return out
}

func parsePOM(data []byte) ([]dependency, error) {
	start := time.Now()
	var doc struct {
		Dependencies []struct {
			GroupID    string `xml:"groupId"`
			ArtifactID string `xml:"artifactId"`
			Version    string `xml:"version"`
		} `xml:"dependencies>dependency"`
		Plugins []struct {
			GroupID    string `xml:"groupId"`
			ArtifactID string `xml:"artifactId"`
			Version    string `xml:"version"`
		} `xml:"build>plugins>plugin"`
	}
	if err := xml.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	if time.Since(start) > maxManifestParse {
		return nil, fmt.Errorf("manifest parse exceeded %s", maxManifestParse)
	}
	out := make([]dependency, 0, len(doc.Dependencies)+len(doc.Plugins))
	for _, d := range doc.Dependencies {
		out = append(out, dependency{Group: d.GroupID, Artifact: d.ArtifactID, Version: d.Version})
	}
	for _, p := range doc.Plugins {
		out = append(out, dependency{Group: p.GroupID, Artifact: p.ArtifactID, Version: p.Version})
	}
	return out, nil
}

var gradleCoordinate = regexp.MustCompile(`["']([A-Za-z0-9_.-]+):([A-Za-z0-9_.-]+)(?::([^"']+))?["']`)

func parseGradle(data []byte) []dependency {
	start := time.Now()
	var out []dependency
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "//") {
			continue
		}
		lower := strings.ToLower(line)
		switch {
		case strings.Contains(lower, "com.android.application"):
			out = append(out, dependency{Group: "com.android", Artifact: "application"})
		case strings.Contains(lower, "com.android.library"):
			out = append(out, dependency{Group: "com.android", Artifact: "library"})
		case strings.Contains(lower, "org.springframework.boot"):
			out = append(out, dependency{Group: "org.springframework.boot", Artifact: "boot"})
		}
		for _, match := range gradleCoordinate.FindAllStringSubmatch(line, -1) {
			out = append(out, dependency{Group: match[1], Artifact: match[2], Version: match[3]})
		}
	}
	if time.Since(start) > maxManifestParse {
		return nil
	}
	return out
}

// packageName extracts a normalized package name from a PEP 508 style
// requirement or a requirements.txt line.
func packageName(requirement string) string {
	requirement = strings.TrimSpace(requirement)
	if requirement == "" {
		return ""
	}
	if strings.HasPrefix(requirement, "git+") || strings.HasPrefix(requirement, "http://") || strings.HasPrefix(requirement, "https://") {
		return ""
	}
	index := strings.IndexAny(requirement, " \t[<>=!~;")
	if index >= 0 {
		requirement = requirement[:index]
	}
	return canonicalPackage(requirement)
}

func canonicalPackage(name string) string {
	name = strings.ToLower(strings.TrimSpace(name))
	name = strings.ReplaceAll(name, "_", "-")
	return name
}
