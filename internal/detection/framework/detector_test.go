package framework

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jakej985-rgb/m3tal-review/internal/repository/scanner"
)

func TestDetectFrameworksAndInfrastructure(t *testing.T) {
	root := t.TempDir()
	mustWrite(t, filepath.Join(root, "pubspec.yaml"), "name: app\ndependencies:\n  flutter:\n    sdk: flutter\n")
	mustWrite(t, filepath.Join(root, "web", "package.json"), `{"dependencies":{"react":"^18.0.0","next":"^14.0.0"}}`)
	mustWrite(t, filepath.Join(root, "Dockerfile"), "FROM alpine:3.19\n")
	mustWrite(t, filepath.Join(root, ".github", "workflows", "ci.yml"), "on: push\n")
	mustWrite(t, filepath.Join(root, "infra", "main.tf"), "resource \"aws_s3_bucket\" \"b\" {}\n")

	inv, err := scanner.Scan(root, scanner.ScanOptions{})
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	got := Detect(inv)
	seen := make(map[string]bool, len(got))
	for _, f := range got {
		seen[f.Name] = true
	}
	for _, want := range []string{"Flutter", "React", "Next.js", "Docker", "GitHub Actions", "Terraform"} {
		if !seen[want] {
			t.Errorf("expected %s to be detected, got %+v", want, got)
		}
	}
}

func TestDetectStructuredManifestEvidenceAndNestedVersions(t *testing.T) {
	root := t.TempDir()
	mustWrite(t, filepath.Join(root, "web", "package.json"), `{"dependencies":{"react":"^18.0.0"},"description":"react is mentioned here only","scripts":{"react":"echo decoy"}}`)
	mustWrite(t, filepath.Join(root, "web", "admin", "package.json"), `{"dependencies":{"react":"^19.0.0"}}`)
	mustWrite(t, filepath.Join(root, "mobile", "pubspec.yaml"), "name: app\ndependencies:\n  flutter:\n    sdk: flutter\n  decoy: \"flutter: not a dependency\"\n")
	mustWrite(t, filepath.Join(root, "service", "pyproject.toml"), "[project]\ndependencies = [\"django>=4.2\", \"fastapi[standard]==0.115\"]\n")
	mustWrite(t, filepath.Join(root, "service", "requirements.txt"), "# django must not count in a comment\nfastapi[standard]>=0.1\n")
	mustWrite(t, filepath.Join(root, "jvm", "pom.xml"), `<project><dependencies><dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-web</artifactId><version>3.2.0</version></dependency></dependencies></project>`)
	mustWrite(t, filepath.Join(root, "android", "build.gradle"), "plugins { id 'com.android.application' version '8.1.0' }\n")

	inv, err := scanner.Scan(root, scanner.ScanOptions{})
	if err != nil {
		t.Fatal(err)
	}
	detection := DetectAll(inv)
	byName := make(map[string]FrameworkInfo, len(detection.Frameworks))
	for _, fw := range detection.Frameworks {
		byName[fw.Name] = fw
	}
	for _, want := range []string{"React", "Flutter", "Django", "FastAPI", "Spring", "Android"} {
		if _, ok := byName[want]; !ok {
			t.Errorf("expected %s, got %+v", want, detection.Frameworks)
		}
	}
	react := byName["React"]
	reactRoots := react.Roots
	if len(reactRoots) != 2 || reactRoots[0] != "web" || reactRoots[1] != "web/admin" {
		t.Fatalf("React roots = %v, want web and web/admin", react.Roots)
	}
	if len(react.Instances) != 2 || react.Instances[0].Version != "^18.0.0" || react.Instances[1].Version != "^19.0.0" {
		t.Fatalf("React instances = %+v, want both monorepo versions", react.Instances)
	}
	if strings.Contains(strings.Join(byName["Flutter"].Evidence, " "), "decoy") {
		t.Fatalf("decoy string produced Flutter evidence: %+v", byName["Flutter"])
	}
}

func TestDetectReportsMalformedAndOversizedManifests(t *testing.T) {
	root := t.TempDir()
	mustWrite(t, filepath.Join(root, "bad", "package.json"), `{"dependencies":`)
	mustWrite(t, filepath.Join(root, "huge", "package.json"), strings.Repeat("x", maxManifestBytes+10))

	inv, err := scanner.Scan(root, scanner.ScanOptions{})
	if err != nil {
		t.Fatal(err)
	}
	detection := DetectAll(inv)
	joined := strings.Join(detection.Diagnostics, "\n")
	if !strings.Contains(joined, "bad/package.json") || !strings.Contains(joined, "huge/package.json") {
		t.Fatalf("diagnostics = %q, want malformed and oversized manifest names", joined)
	}
}

func TestDetectBoundsYAMLNesting(t *testing.T) {
	root := t.TempDir()
	var yaml strings.Builder
	yaml.WriteString("name: app\n")
	for i := 0; i < maxYAMLDepth+10; i++ {
		yaml.WriteString(strings.Repeat("  ", i))
		yaml.WriteString("nested:\n")
	}
	mustWrite(t, filepath.Join(root, "pubspec.yaml"), yaml.String())

	inv, err := scanner.Scan(root, scanner.ScanOptions{})
	if err != nil {
		t.Fatal(err)
	}
	detection := DetectAll(inv)
	if !strings.Contains(strings.Join(detection.Diagnostics, "\n"), "nesting depth") {
		t.Fatalf("expected a YAML depth diagnostic, got %+v", detection.Diagnostics)
	}
}

func TestDetectRejectsYAMLAliasBombsAndExternalXMLEntities(t *testing.T) {
	root := t.TempDir()
	var yaml strings.Builder
	yaml.WriteString("name: app\ndependencies:\n  base: &base {sdk: flutter}\n  items:\n")
	for i := 0; i < maxYALMAliases+10; i++ {
		yaml.WriteString("    - *base\n")
	}
	mustWrite(t, filepath.Join(root, "pubspec.yaml"), yaml.String())
	mustWrite(t, filepath.Join(root, "pom.xml"), `<!DOCTYPE project [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><project><name>&xxe;</name></project>`)

	inv, err := scanner.Scan(root, scanner.ScanOptions{})
	if err != nil {
		t.Fatal(err)
	}
	detection := DetectAll(inv)
	joined := strings.Join(detection.Diagnostics, "\n")
	if !strings.Contains(joined, "alias count") {
		t.Fatalf("expected a YAML alias diagnostic, got %+v", detection.Diagnostics)
	}
	if !strings.Contains(joined, "pom.xml") {
		t.Fatalf("expected malformed/unsafe XML to be reported, got %+v", detection.Diagnostics)
	}
}

func mustWrite(t *testing.T, p, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(p, []byte(content), 0644); err != nil {
		t.Fatalf("write: %v", err)
	}
}
