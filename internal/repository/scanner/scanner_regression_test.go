//go:build !windows

package scanner

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestScanSymlinkedRootAndNamedPipe(t *testing.T) {
	realDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(realDir, "main.go"), []byte("package main\nfunc main() {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	fifoPath := filepath.Join(realDir, "hang.pipe")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}

	linkParent := t.TempDir()
	linkRoot := filepath.Join(linkParent, "repo-link")
	if err := os.Symlink(realDir, linkRoot); err != nil {
		t.Fatalf("symlink: %v", err)
	}

	inv, err := Scan(linkRoot, ScanOptions{})
	if err != nil {
		t.Fatalf("Scan failed: %v", err)
	}

	var sawMain, sawPipeExcluded bool
	for _, f := range inv.Files {
		if f.Path == "main.go" && !f.Excluded {
			sawMain = true
		}
		if f.Path == "hang.pipe" && f.Excluded && f.ExclWhy == "non-regular file" {
			sawPipeExcluded = true
		}
	}
	if !sawMain {
		t.Fatalf("expected main.go inside symlinked root to be scanned, got %+v", inv.Files)
	}
	if !sawPipeExcluded {
		t.Fatalf("expected named pipe to be excluded without hanging, got %+v", inv.Files)
	}
}
