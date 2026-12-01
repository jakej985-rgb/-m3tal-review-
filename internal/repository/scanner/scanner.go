package scanner

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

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

// RepositoryInventory is the deterministic output of scanning a repository root.
type RepositoryInventory struct {
	Root      string
	Files     []FileEntry
	Manifests map[string][]string // manifest filename -> relative paths
}

// ScanOptions configures repository scanning.
type ScanOptions struct {
	MaxFiles int
	Exclude  []string
}

var defaultSkipDirs = map[string]bool{
	".git":         true,
	"node_modules": true,
	"vendor":       true,
	"__pycache__":  true,
	".venv":        true,
	"venv":         true,
	"target":       true,
	"dist":         true,
	"build":        true,
	".dart_tool":   true,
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
	if err := pathspec.ValidatePatterns(opts.Exclude, "exclude patterns"); err != nil {
		return RepositoryInventory{}, err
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

	err = filepath.WalkDir(resolvedRoot, func(p string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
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

		if opts.MaxFiles > 0 && len(inv.Files) >= opts.MaxFiles {
			return nil
		}

		base := d.Name()
		ext := strings.ToLower(filepath.Ext(base))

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
				return nil
			}
			st, stErr := os.Stat(target)
			if stErr != nil || !st.Mode().IsRegular() {
				inv.Files = append(inv.Files, FileEntry{
					Path:     slashRel,
					Ext:      ext,
					Base:     base,
					Excluded: true,
					ExclWhy:  "non-regular symlink target",
				})
				return nil
			}
		} else if !d.Type().IsRegular() {
			inv.Files = append(inv.Files, FileEntry{
				Path:     slashRel,
				Ext:      ext,
				Base:     base,
				Excluded: true,
				ExclWhy:  "non-regular file",
			})
			return nil
		}

		info, err := d.Info()
		var size int64
		if err == nil {
			size = info.Size()
		}

		if knownManifests[base] || ext == ".csproj" || ext == ".sln" {
			inv.Manifests[base] = append(inv.Manifests[base], slashRel)
		}

		header, isBin := readHeader(p)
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
	for k := range inv.Manifests {
		sort.Strings(inv.Manifests[k])
	}
	return inv, nil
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
