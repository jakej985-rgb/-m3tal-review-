package scanner

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/jakej985-rgb/m3tal-review/internal/pathspec"
)

// HeaderReadBytes is the number of leading bytes inspected for content
// metadata such as shebangs and binary NUL bytes.
const HeaderReadBytes = 2048

// FileEntry represents a discovered file in the repository.
type FileEntry struct {
	Path      string
	Ext       string
	Base      string
	Size      int64
	Excluded  bool
	ExclWhy   string
	Generated bool
	Binary    bool
	Header    string
}

// SkipReason records a file or directory that was not scanned because a
// budget was exhausted. A non-empty list means the inventory is incomplete.
type SkipReason struct {
	Path   string `json:"path"`
	Reason string `json:"reason"`
}

// RepositoryInventory is the deterministic output of scanning a repository root.
type RepositoryInventory struct {
	Root      string
	Files     []FileEntry
	Manifests map[string][]string // manifest filename -> relative paths
	// Truncated is true when a scan budget or deadline stopped the walk or
	// omitted a file. Callers must treat truncated inventories as incomplete.
	Truncated bool         `json:"truncated,omitempty"`
	Skipped   []SkipReason `json:"skipped,omitempty"`
}

// ScanOptions configures repository scanning. Zero values leave a limit
// unlimited; callers that require bounded analysis should set every field.
type ScanOptions struct {
	MaxFiles     int
	MaxBytes     int64
	MaxFileBytes int64
	MaxDepth     int
	Deadline     time.Time
	Exclude      []string
}

var defaultSkipDirs = map[string]bool{
	".git":          true,
	".m3tal-review": true,
	"node_modules":  true,
	"vendor":        true,
	"__pycache__":   true,
	".venv":         true,
	"venv":          true,
	"target":        true,
	"dist":          true,
	"build":         true,
	".dart_tool":    true,
}

var knownManifests = map[string]bool{
	"go.mod":           true,
	"Cargo.toml":       true,
	"package.json":     true,
	"pnpm-lock.yaml":   true,
	"yarn.lock":        true,
	"pubspec.yaml":     true,
	"pyproject.toml":   true,
	"requirements.txt": true,
	"pom.xml":          true,
	"build.gradle":     true,
	"build.gradle.kts": true,
	"composer.json":    true,
	"Gemfile":          true,
}

// Scan walks root deterministically and returns a RepositoryInventory.
func Scan(root string, opts ScanOptions) (RepositoryInventory, error) {
	if err := pathspec.ValidatePatterns(opts.Exclude, "exclude"); err != nil {
		return RepositoryInventory{}, fmt.Errorf("invalid exclude pattern: %w", err)
	}

	absRoot, err := filepath.Abs(root)
	if err != nil {
		return RepositoryInventory{}, err
	}
	inv := RepositoryInventory{
		Root:      absRoot,
		Manifests: make(map[string][]string),
	}

	resolvedRoot, err := filepath.EvalSymlinks(absRoot)
	if err != nil {
		resolvedRoot = absRoot
	}
	inv.Root = resolvedRoot

	fileCount := 0
	totalBytes := int64(0)
	skip := func(path, reason string) {
		inv.Truncated = true
		inv.Skipped = append(inv.Skipped, SkipReason{Path: path, Reason: reason})
	}

	err = filepath.WalkDir(resolvedRoot, func(p string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if !opts.Deadline.IsZero() && time.Now().After(opts.Deadline) {
			skip(".", "scan deadline exceeded")
			return filepath.SkipAll
		}
		rel, err := filepath.Rel(resolvedRoot, p)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		slashRel := filepath.ToSlash(rel)

		if d.IsDir() {
			if opts.MaxDepth > 0 && pathDepth(slashRel) > opts.MaxDepth {
				skip(slashRel, fmt.Sprintf("max depth %d exceeded", opts.MaxDepth))
				return filepath.SkipDir
			}
			if defaultSkipDirs[d.Name()] {
				inv.Files = append(inv.Files, FileEntry{
					Path:     slashRel,
					Base:     d.Name(),
					Excluded: true,
					ExclWhy:  "vendored/ignored directory",
				})
				return filepath.SkipDir
			}
			return nil
		}

		if opts.MaxDepth > 0 && pathDepth(slashRel) > opts.MaxDepth {
			skip(slashRel, fmt.Sprintf("max depth %d exceeded", opts.MaxDepth))
			return nil
		}
		if opts.MaxFiles > 0 && fileCount >= opts.MaxFiles {
			skip(slashRel, fmt.Sprintf("max files %d reached", opts.MaxFiles))
			return filepath.SkipAll
		}

		base := d.Name()
		ext := strings.ToLower(filepath.Ext(base))
		headerPath := p

		var size int64
		if d.Type()&os.ModeSymlink != 0 {
			target, evalErr := filepath.EvalSymlinks(p)
			if evalErr != nil || !isWithinRoot(target, resolvedRoot) {
				inv.Files = append(inv.Files, FileEntry{
					Path:     slashRel,
					Ext:      ext,
					Base:     base,
					Excluded: true,
					ExclWhy:  "symlink outside repository root",
				})
				fileCount++
				return nil
			}
			headerPath = target
			st, stErr := os.Stat(target)
			if stErr != nil || !st.Mode().IsRegular() {
				inv.Files = append(inv.Files, FileEntry{
					Path:     slashRel,
					Ext:      ext,
					Base:     base,
					Excluded: true,
					ExclWhy:  "non-regular symlink target",
				})
				fileCount++
				return nil
			}
			size = st.Size()
		} else if !d.Type().IsRegular() {
			inv.Files = append(inv.Files, FileEntry{
				Path:     slashRel,
				Ext:      ext,
				Base:     base,
				Excluded: true,
				ExclWhy:  "non-regular file",
			})
			fileCount++
			return nil
		} else if info, infoErr := d.Info(); infoErr == nil {
			size = info.Size()
		}

		if opts.MaxFileBytes > 0 && size > opts.MaxFileBytes {
			skip(slashRel, fmt.Sprintf("file exceeds %d bytes", opts.MaxFileBytes))
			inv.Files = append(inv.Files, FileEntry{
				Path:     slashRel,
				Ext:      ext,
				Base:     base,
				Size:     size,
				Excluded: true,
				ExclWhy:  "file exceeds max file bytes",
			})
			fileCount++
			return nil
		}
		if opts.MaxBytes > 0 && totalBytes+size > opts.MaxBytes {
			skip(slashRel, fmt.Sprintf("max bytes %d reached", opts.MaxBytes))
			return filepath.SkipAll
		}
		totalBytes += size
		fileCount++

		header, isBin := readHeader(headerPath)
		generated := isGeneratedContent(base, header)
		excluded := generated
		exclWhy := ""
		if generated {
			exclWhy = "generated file"
		}
		for _, pat := range opts.Exclude {
			if pathspec.Match(pat, slashRel) {
				excluded = true
				exclWhy = "excluded by pattern"
				break
			}
		}

		if !excluded && (knownManifests[base] || ext == ".csproj" || ext == ".sln") {
			inv.Manifests[base] = append(inv.Manifests[base], slashRel)
		}
		inv.Files = append(inv.Files, FileEntry{
			Path:      slashRel,
			Ext:       ext,
			Base:      base,
			Size:      size,
			Excluded:  excluded,
			ExclWhy:   exclWhy,
			Generated: generated,
			Binary:    isBin,
			Header:    header,
		})
		return nil
	})
	if err != nil {
		return RepositoryInventory{}, err
	}

	sort.Slice(inv.Files, func(i, j int) bool {
		return inv.Files[i].Path < inv.Files[j].Path
	})
	sort.Slice(inv.Skipped, func(i, j int) bool {
		if inv.Skipped[i].Path != inv.Skipped[j].Path {
			return inv.Skipped[i].Path < inv.Skipped[j].Path
		}
		return inv.Skipped[i].Reason < inv.Skipped[j].Reason
	})
	for k := range inv.Manifests {
		sort.Strings(inv.Manifests[k])
	}
	return inv, nil
}

func pathDepth(rel string) int {
	if rel == "" || rel == "." {
		return 0
	}
	return strings.Count(rel, "/")
}

func isWithinRoot(target, root string) bool {
	rel, err := filepath.Rel(root, target)
	if err != nil {
		return false
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)))
}

func readHeader(path string) (string, bool) {
	f, err := os.Open(path)
	if err != nil {
		return "", false
	}
	defer f.Close()
	var buf [HeaderReadBytes]byte
	n, err := io.ReadFull(f, buf[:])
	if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
		return "", false
	}
	return HeaderFromContent(buf[:n])
}

// HeaderFromContent applies the scanner's bounded header rules to content
// already in memory. Binary content returns an empty header.
func HeaderFromContent(content []byte) (string, bool) {
	if len(content) > HeaderReadBytes {
		content = content[:HeaderReadBytes]
	}
	if bytes.IndexByte(content, 0) >= 0 {
		return "", true
	}
	return string(content), false
}

func isGeneratedContent(base, header string) bool {
	lower := strings.ToLower(base)
	if strings.HasSuffix(lower, ".pb.go") || strings.HasSuffix(lower, ".g.dart") || strings.HasSuffix(lower, ".min.js") {
		return true
	}
	return strings.Contains(header, "Code generated") && strings.Contains(header, "DO NOT EDIT")
}
