package language

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jakej985-rgb/m3tal-review/internal/repository/scanner"
)

func TestDetectRecordsCanonicalIDs(t *testing.T) {
	inv := scanner.RepositoryInventory{
		Root: "/repo",
		Files: []scanner.FileEntry{
			{Path: "main.go", Base: "main.go", Ext: ".go", Header: "package main\n"},
			{Path: "include/header.hpp", Base: "header.hpp", Ext: ".hpp", Header: "#pragma once\n"},
		},
	}
	det := Detect(inv, DetectConfig{})

	if len(det.Files) != 2 {
		t.Fatalf("expected 2 file detections, got %d", len(det.Files))
	}
	byLang := make(map[string]LanguageInfo, len(det.Languages))
	for _, l := range det.Languages {
		byLang[l.ID] = l
	}
	if byLang["go"].Name != "Go" {
		t.Fatalf("expected canonical go bucket with display name Go, got %+v", byLang)
	}
	if byLang["cpp"].Name != "C++" {
		t.Fatalf("expected canonical cpp bucket with display name C++, got %+v", byLang)
	}
}

func TestOverrideTargetMustBeRegistered(t *testing.T) {
	inv := scanner.RepositoryInventory{
		Root:  "/repo",
		Files: []scanner.FileEntry{{Path: "data.xyz", Base: "data.xyz", Ext: ".xyz"}},
	}

	det := Detect(inv, DetectConfig{Overrides: map[string]string{".xyz": "golang"}})
	if len(det.Files) != 1 {
		t.Fatalf("expected one detection, got %d", len(det.Files))
	}
	got := det.Files[0]
	if got.Status != Detected || got.Language != "Go" || got.LanguageID != "go" {
		t.Fatalf("registered alias override should resolve to canonical Go, got %+v", got)
	}

	bad := Detect(inv, DetectConfig{Overrides: map[string]string{".xyz": "CustomDSL"}})
	if len(bad.Files) != 1 {
		t.Fatalf("expected one detection, got %d", len(bad.Files))
	}
	got = bad.Files[0]
	if got.Status != Unknown {
		t.Fatalf("unregistered override target must produce Unknown status, got %+v", got)
	}
	if got.Language != "" || got.LanguageID != "" {
		t.Fatalf("unregistered override must not invent a language bucket, got %+v", got)
	}
	if !strings.Contains(strings.Join(got.Evidence, " "), "unregistered language") {
		t.Fatalf("expected actionable evidence, got %v", got.Evidence)
	}
	if len(bad.Languages) != 0 {
		t.Fatalf("unregistered override must not appear in language summaries, got %+v", bad.Languages)
	}
	if len(bad.Warnings) == 0 || !strings.Contains(strings.Join(bad.Warnings, " "), "CustomDSL") {
		t.Fatalf("expected a configuration warning naming the unknown target, got %v", bad.Warnings)
	}
	if len(bad.Unknown) != 1 || bad.Unknown[0] != "data.xyz" {
		t.Fatalf("expected the file to be reported as unknown, got %v", bad.Unknown)
	}
}

func TestConflictingExtensionAndShebangIsAmbiguous(t *testing.T) {
	fd := classifyFile(scanner.FileEntry{
		Path: "scripts/worker.py", Base: "worker.py", Ext: ".py",
		Header: "#!/bin/sh\necho hi\n",
	}, scanner.RepositoryInventory{}, DetectConfig{}, false, false)

	if fd.Status != Ambiguous {
		t.Fatalf("expected Ambiguous for conflicting extension/shebang, got %+v", fd)
	}
	if fd.Language != "" {
		t.Fatalf("ambiguous conflict must not pick a language, got %q", fd.Language)
	}
	ev := strings.Join(fd.Evidence, " ")
	if !strings.Contains(ev, "conflicting evidence") {
		t.Fatalf("expected conflict evidence, got %v", fd.Evidence)
	}
}

func TestNodeShebangOnTypeScriptIsNotAConflict(t *testing.T) {
	fd := classifyFile(scanner.FileEntry{
		Path: "bin/cli.ts", Base: "cli.ts", Ext: ".ts",
		Header: "#!/usr/bin/env node\nconsole.log(1)\n",
	}, scanner.RepositoryInventory{}, DetectConfig{}, false, false)

	if fd.Status != Detected || fd.LanguageID != "typescript" {
		t.Fatalf("node shebang on TypeScript should stay detected, got %+v", fd)
	}
}

func TestBinaryHeaderIsNeverContentSniffed(t *testing.T) {
	fd := classifyFile(scanner.FileEntry{
		Path: "include/header.h", Base: "header.h", Ext: ".h",
		Binary: true,
		Header: "namespace demo { class A {}; }",
	}, scanner.RepositoryInventory{}, DetectConfig{}, false, false)

	if fd.Status != Binary {
		t.Fatalf("binary .h must report the explicit binary status, got %+v", fd)
	}
	if fd.Language != "" {
		t.Fatalf("binary .h must not be classified from content, got %+v", fd)
	}
	if !strings.Contains(strings.Join(fd.Evidence, " "), "binary content") {
		t.Fatalf("expected binary evidence, got %v", fd.Evidence)
	}
}

func TestInvalidUTF8HeaderIsNeverContentSniffed(t *testing.T) {
	fd := classifyFile(scanner.FileEntry{
		Path: "include/header.h", Base: "header.h", Ext: ".h",
		Header: "namespace \xff\xfe demo",
	}, scanner.RepositoryInventory{}, DetectConfig{}, false, false)

	if fd.Status != Binary {
		t.Fatalf("undecodable .h must report the explicit binary status, got %+v", fd)
	}
	if !strings.Contains(strings.Join(fd.Evidence, " "), "invalid UTF-8") {
		t.Fatalf("expected undecodable evidence, got %v", fd.Evidence)
	}
}

func TestBinaryExtensionDetectionUsesMetadataOnly(t *testing.T) {
	fd := classifyFile(scanner.FileEntry{
		Path: "lib/native.c", Base: "native.c", Ext: ".c", Binary: true,
	}, scanner.RepositoryInventory{}, DetectConfig{}, false, false)

	if fd.Status != Binary || fd.LanguageID != "c" {
		t.Fatalf("binary .c should be classified from metadata with an explicit binary status, got %+v", fd)
	}
	if !strings.Contains(strings.Join(fd.Evidence, " "), "content inspection skipped") {
		t.Fatalf("expected content-skip evidence, got %v", fd.Evidence)
	}
}

func TestBinaryFilesAreNotCountedAsSource(t *testing.T) {
	inv := scanner.RepositoryInventory{
		Root: "/repo",
		Files: []scanner.FileEntry{
			{Path: "lib/native.c", Base: "native.c", Ext: ".c", Binary: true},
			{Path: "lib/main.c", Base: "main.c", Ext: ".c", Header: "int main(void) { return 0; }\n"},
		},
	}
	det := Detect(inv, DetectConfig{})
	if len(det.Binary) != 1 || det.Binary[0] != "lib/native.c" {
		t.Fatalf("expected the binary file to be listed explicitly, got %v", det.Binary)
	}
	for _, l := range det.Languages {
		if l.ID == "c" && l.FileCount != 1 {
			t.Fatalf("binary files must not count as source files, got %+v", l)
		}
	}
}

func TestBinaryWithoutLanguageIsStillBinary(t *testing.T) {
	files := []scanner.FileEntry{
		{Path: "assets/blob.bin", Base: "blob.bin", Ext: ".bin", Binary: true},
		{Path: "notes/weird.txt", Base: "weird.txt", Ext: ".txt", Header: "\xff\xfe"},
	}
	for _, f := range files {
		det := Detect(scanner.RepositoryInventory{Root: "/repo", Files: []scanner.FileEntry{f}}, DetectConfig{})
		if len(det.Files) != 1 || det.Files[0].Status != Binary {
			t.Fatalf("%s: expected binary status, got %+v", f.Path, det.Files)
		}
		if len(det.Binary) != 1 || det.Binary[0] != f.Path {
			t.Fatalf("%s: expected binary listing, got %v", f.Path, det.Binary)
		}
		if len(det.Unknown) != 0 {
			t.Fatalf("%s: binary files must not be reported as unknown, got %v", f.Path, det.Unknown)
		}
	}
}

func TestManifestFilenameWinsOverFormatExtension(t *testing.T) {
	fd := classifyFile(scanner.FileEntry{
		Path: "pubspec.yaml", Base: "pubspec.yaml", Ext: ".yaml",
		Header: "name: app\n",
	}, scanner.RepositoryInventory{}, DetectConfig{}, false, false)

	if fd.Status != Detected || fd.LanguageID != "dart" || !fd.IsManifest {
		t.Fatalf("pubspec.yaml must stay a Dart manifest, got %+v", fd)
	}
}

func TestHeaderContentWinsOverDirectoryContext(t *testing.T) {
	fd := classifyFile(scanner.FileEntry{
		Path: "include/api.h", Base: "api.h", Ext: ".h",
		Header: "namespace demo { class A {}; }\n",
	}, scanner.RepositoryInventory{}, DetectConfig{}, true, false)

	if fd.Status != Detected || fd.LanguageID != "cpp" {
		t.Fatalf("C++ content must decide a .h header despite C files elsewhere, got %+v", fd)
	}
}

func TestOverrideResolutionIsDeterministic(t *testing.T) {
	overrides := map[string]string{
		".go":  "go",
		"*.go": "python",
	}
	inv := scanner.RepositoryInventory{
		Root:  "/repo",
		Files: []scanner.FileEntry{{Path: "main.go", Base: "main.go", Ext: ".go"}},
	}

	var first FileDetection
	for i := 0; i < 30; i++ {
		det := Detect(inv, DetectConfig{Overrides: overrides})
		if len(det.Files) != 1 {
			t.Fatalf("expected one detection, got %d", len(det.Files))
		}
		if i == 0 {
			first = det.Files[0]
			continue
		}
		if det.Files[0].LanguageID != first.LanguageID {
			t.Fatalf("override resolution is not deterministic: %q then %q", first.LanguageID, det.Files[0].LanguageID)
		}
	}
	// Exact extension precedence beats a basename glob regardless of map order.
	if first.LanguageID != "go" {
		t.Fatalf("expected .go to beat *.go deterministically, got %+v", first)
	}
}

func TestEqualPrecedenceOverrideIsAmbiguous(t *testing.T) {
	got := DetectFile("main.go", nil, map[string]string{
		".GO": "go",
		".go": "python",
	})
	if got.Status != Ambiguous {
		t.Fatalf("expected equal-precedence overrides to be ambiguous, got %+v", got)
	}
	if !strings.Contains(strings.Join(got.Evidence, " "), "conflicting equal-precedence overrides") {
		t.Fatalf("expected conflict evidence, got %v", got.Evidence)
	}
}

func TestMostSpecificOverrideGlobWins(t *testing.T) {
	got := DetectFile("src/main.go", nil, map[string]string{
		"**/*.go":  "python",
		"src/*.go": "go",
	})
	if got.Status != Detected || got.LanguageID != "go" {
		t.Fatalf("expected src/*.go to beat **/*.go, got %+v", got)
	}
}

func TestValidateOverridesRejectsUnsafePatternsAndDuplicates(t *testing.T) {
	for _, pattern := range []string{"../secret", "/tmp/**", `C:\repo`, `\\server\share`, "src/../outside"} {
		if err := ValidateOverrides(map[string]string{pattern: "go"}); err == nil {
			t.Errorf("ValidateOverrides(%q) accepted an unsafe pattern", pattern)
		}
	}
	if err := ValidateOverrides(map[string]string{
		"./src/*.go": "go",
		"src/*.go":   "python",
	}); err == nil {
		t.Fatal("expected normalized duplicate override patterns to be rejected")
	}
}

func TestOverrideMatchesSymlinkPathNotResolvedTarget(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "real.go"), []byte("package real\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("real.go", filepath.Join(root, "link.go")); err != nil {
		t.Skipf("symlink unsupported: %v", err)
	}
	inv, err := scanner.Scan(root, scanner.ScanOptions{})
	if err != nil {
		t.Fatal(err)
	}
	det := Detect(inv, DetectConfig{Overrides: map[string]string{"link.go": "python"}})
	for _, fd := range det.Files {
		if fd.Path == "link.go" && fd.LanguageID != "python" {
			t.Fatalf("override did not match the symlink path: %+v", fd)
		}
		if fd.Path == "real.go" && fd.LanguageID == "python" {
			t.Fatalf("override leaked onto the symlink target: %+v", fd)
		}
	}
}
