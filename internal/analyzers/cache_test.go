package analyzers

import (
	"path/filepath"
	"testing"

	"github.com/jakej985-rgb/m3tal-review/internal/review"
)

func TestResultCachePersistence(t *testing.T) {
	dir := t.TempDir()
	cachePath := filepath.Join(dir, "cache", "analyzers.json")

	files := []TargetFile{{Path: "main.go", Language: "go", Content: "package main\n"}}
	want := []review.Finding{{Rule: "go/bug/sample", File: "main.go", Line: 1, Severity: "medium"}}

	c1 := LoadResultCache("1.0.0", cachePath)
	c1.Put("go-analyzer", "fast", files, want)
	if err := c1.Save(cachePath); err != nil {
		t.Fatalf("Save failed: %v", err)
	}

	c2 := LoadResultCache("1.0.0", cachePath)
	got, ok := c2.Get("go-analyzer", "fast", files)
	if !ok || len(got) != 1 || got[0].Rule != want[0].Rule {
		t.Fatalf("expected cached finding after reload, got ok=%v findings=%+v", ok, got)
	}

	c3 := LoadResultCache("2.0.0", cachePath)
	if _, ok := c3.Get("go-analyzer", "fast", files); ok {
		t.Fatal("expected version mismatch to invalidate cache")
	}
}
