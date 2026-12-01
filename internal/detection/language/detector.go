package language

import (
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/jakej985-rgb/m3tal-review/internal/pathspec"
	"github.com/jakej985-rgb/m3tal-review/internal/repository/scanner"
)

// Detect classifies all files in a scanned repository using multi-source
// evidence.
//
// Canonical language IDs are recorded alongside display names. Overrides that
// target an unregistered language never create a new language bucket: the file
// is reported as unknown with an actionable diagnostic instead.
func Detect(inv scanner.RepositoryInventory, cfg DetectConfig) RepositoryDetection {
	var res RepositoryDetection
	if err := ValidateOverrides(cfg.Overrides); err != nil {
		res.Warnings = append(res.Warnings, err.Error())
	}

	langStats := make(map[string]*LanguageInfo)
	langEvidenceSet := make(map[string]map[string]bool)
	// Manifest evidence can be visited before its language's first source file
	// (inventory order is not semantically meaningful). Hold it until the
	// language bucket exists so evidence does not depend on walk order.
	pendingManifestEvidence := make(map[string][]string)
	pendingManifestSeen := make(map[string]map[string]bool)

	hasCppDir := false
	hasCDir := false
	for _, f := range inv.Files {
		if f.Ext == ".cpp" || f.Ext == ".cc" || f.Ext == ".cxx" || f.Ext == ".hpp" {
			hasCppDir = true
		}
		if f.Ext == ".c" {
			hasCDir = true
		}
	}

	recordLang := func(def Definition, conf float64, ev []string) {
		info, ok := langStats[def.ID]
		if !ok {
			info = &LanguageInfo{ID: def.ID, Name: def.DisplayName, Tier: def.Tier, Confidence: conf}
			langStats[def.ID] = info
			langEvidenceSet[def.ID] = make(map[string]bool)
			for _, e := range pendingManifestEvidence[def.ID] {
				if !langEvidenceSet[def.ID][e] {
					langEvidenceSet[def.ID][e] = true
					info.Evidence = append(info.Evidence, e)
				}
			}
		}
		info.FileCount++
		if conf > info.Confidence {
			info.Confidence = conf
		}
		for _, e := range ev {
			if !langEvidenceSet[def.ID][e] {
				langEvidenceSet[def.ID][e] = true
				info.Evidence = append(info.Evidence, e)
			}
		}
	}

	for _, f := range inv.Files {
		if f.Excluded {
			res.Files = append(res.Files, FileDetection{
				Path:     f.Path,
				Status:   Excluded,
				Evidence: []string{f.ExclWhy},
			})
			res.Excluded = append(res.Excluded, f.Path)
			continue
		}

		fd := classifyFile(f, inv, cfg, hasCDir, hasCppDir)
		res.Files = append(res.Files, fd)
		switch fd.Status {
		case Detected:
			def, ok := DefinitionByID(fd.LanguageID)
			if !ok {
				def, ok = Lookup(fd.Language)
			}
			if !ok {
				// Defensive: a detection without a resolvable language must not
				// silently disappear or invent a language bucket.
				res.Unknown = append(res.Unknown, f.Path)
				continue
			}
			if fd.IsManifest {
				// Retain manifest evidence without inflating source-file counts.
				if pendingManifestSeen[def.ID] == nil {
					pendingManifestSeen[def.ID] = make(map[string]bool)
				}
				for _, e := range fd.Evidence {
					if pendingManifestSeen[def.ID][e] {
						continue
					}
					pendingManifestSeen[def.ID][e] = true
					pendingManifestEvidence[def.ID] = append(pendingManifestEvidence[def.ID], e)
					if info, ok := langStats[def.ID]; ok && !langEvidenceSet[def.ID][e] {
						langEvidenceSet[def.ID][e] = true
						info.Evidence = append(info.Evidence, e)
					}
				}
				continue
			}
			recordLang(def, fd.Confidence, fd.Evidence)
		case Ambiguous:
			res.Ambiguous = append(res.Ambiguous, f.Path)
		case Unknown:
			res.Unknown = append(res.Unknown, f.Path)
		case Binary:
			res.Binary = append(res.Binary, f.Path)
		}
	}

	embeddedStats := make(map[string]*EmbeddedLanguageInfo)
	embeddedFiles := make(map[string]map[string]bool)
	for _, fd := range res.Files {
		for _, region := range fd.Embedded {
			info, ok := embeddedStats[region.LanguageID]
			if !ok {
				info = &EmbeddedLanguageInfo{
					ID:         region.LanguageID,
					Name:       region.Language,
					Confidence: 0.85,
				}
				embeddedStats[region.LanguageID] = info
				embeddedFiles[region.LanguageID] = make(map[string]bool)
			}
			if !embeddedFiles[region.LanguageID][fd.Path] {
				embeddedFiles[region.LanguageID][fd.Path] = true
				info.FileCount++
			}
			info.RegionCount++
			info.Evidence = appendUnique(info.Evidence, region.Evidence...)
		}
	}
	for _, info := range embeddedStats {
		sort.Strings(info.Evidence)
		res.EmbeddedLanguages = append(res.EmbeddedLanguages, *info)
	}
	sort.Slice(res.EmbeddedLanguages, func(i, j int) bool {
		if res.EmbeddedLanguages[i].FileCount != res.EmbeddedLanguages[j].FileCount {
			return res.EmbeddedLanguages[i].FileCount > res.EmbeddedLanguages[j].FileCount
		}
		return res.EmbeddedLanguages[i].Name < res.EmbeddedLanguages[j].Name
	})

	for _, info := range langStats {
		sort.Strings(info.Evidence)
		res.Languages = append(res.Languages, *info)
	}
	sort.Slice(res.Languages, func(i, j int) bool {
		if res.Languages[i].FileCount != res.Languages[j].FileCount {
			return res.Languages[i].FileCount > res.Languages[j].FileCount
		}
		return res.Languages[i].Name < res.Languages[j].Name
	})
	// Detection must not depend on filesystem traversal or inventory insertion
	// order: the same repository always produces the same ordered evidence.
	sort.Slice(res.Files, func(i, j int) bool { return res.Files[i].Path < res.Files[j].Path })
	sort.Strings(res.Excluded)
	sort.Strings(res.Ambiguous)
	sort.Strings(res.Unknown)
	sort.Strings(res.Binary)
	sort.Strings(res.Warnings)
	return res
}

// DetectFile classifies one file path and its content with the same rules as
// repository detection, including the same bounded content header. It is the
// supported entry point for per-file consumers that do not have a repository
// inventory.
//
// Repository-only context such as sibling C/C++ sources is not available here,
// so an unresolved .h header is reported as ambiguous rather than guessed from
// directory context. Override matching and every other classification rule are
// shared with Detect, so the two entry points cannot drift.
func DetectFile(filePath string, content []byte, overrides map[string]string) FileDetection {
	normPath := filepath.ToSlash(filePath)
	base := path.Base(normPath)
	header, binary := scanner.HeaderFromContent(content)
	entry := scanner.FileEntry{
		Path:   normPath,
		Ext:    strings.ToLower(path.Ext(base)),
		Base:   base,
		Size:   int64(len(content)),
		Header: header,
		Binary: binary,
	}
	return classifyFile(entry, scanner.RepositoryInventory{}, DetectConfig{Overrides: overrides}, false, false)
}

func classifyFile(f scanner.FileEntry, inv scanner.RepositoryInventory, cfg DetectConfig, hasCDir, hasCppDir bool) FileDetection {
	// Content-derived evidence is only trustworthy for text files. Binary or
	// undecodable files are still classified by name/extension (deterministic
	// signals), but never by content sniffing.
	contentUsable := !f.Binary && utf8.ValidString(f.Header)

	// 1. Explicit configuration override (Highest priority)
	pat, target, conflicts, ok := matchOverride(cfg.Overrides, f)
	if len(conflicts) > 0 {
		return FileDetection{
			Path:       f.Path,
			Status:     Ambiguous,
			Confidence: 0.5,
			Evidence:   []string{"conflicting equal-precedence overrides: " + strings.Join(conflicts, ", ")},
		}
	}
	if ok {
		def, registered := Lookup(target)
		if !registered {
			return FileDetection{
				Path:     f.Path,
				Status:   Unknown,
				Evidence: []string{fmt.Sprintf("override %q targets unregistered language %q", pat, target)},
			}
		}
		ev := []string{"explicit config override: " + pat}
		status := Detected
		if !contentUsable {
			status = Binary
			ev = append(ev, contentUnusableEvidence(f))
		}
		return FileDetection{
			Path:       f.Path,
			Language:   def.DisplayName,
			LanguageID: def.ID,
			Confidence: 1.0,
			Status:     status,
			Evidence:   ev,
		}
	}

	// 2. Known filenames & project manifests (High priority, excluded from
	// source counts). A manifest whose extension implies a different language is
	// reported as ambiguous instead of silently preferring one signal.
	if def, ok := DefinitionByFilename(f.Base); ok {
		ev := []string{"known filename/manifest: " + f.Base}
		status := Detected
		if !contentUsable {
			status = Binary
			ev = append(ev, contentUnusableEvidence(f))
		}
		return FileDetection{
			Path:       f.Path,
			Language:   def.DisplayName,
			LanguageID: def.ID,
			Confidence: 0.98,
			Status:     status,
			IsManifest: true,
			Evidence:   ev,
		}
	}
	if strings.HasPrefix(f.Base, "Dockerfile.") {
		if def, ok := DefinitionByID("dockerfile"); ok {
			ev := []string{"filename prefix: Dockerfile."}
			status := Detected
			if !contentUsable {
				status = Binary
				ev = append(ev, contentUnusableEvidence(f))
			}
			return FileDetection{
				Path:       f.Path,
				Language:   def.DisplayName,
				LanguageID: def.ID,
				Confidence: 0.95,
				Status:     status,
				IsManifest: true,
				Evidence:   ev,
			}
		}
	}

	// 3. Ambiguous extensions resolved via content or directory context. When
	// both signals are available and disagree, the conflict is surfaced as
	// ambiguous instead of being resolved by priority.
	if f.Ext == ".h" {
		contentCpp := contentUsable && hasCppSyntax(f.Header)
		dirC := hasCDir && !hasCppDir
		dirCpp := hasCppDir && !hasCDir

		if contentCpp {
			return FileDetection{
				Path:       f.Path,
				Language:   displayName("cpp"),
				LanguageID: "cpp",
				Confidence: 0.85,
				Status:     Detected,
				Evidence:   []string{"extension .h", "content inspection: C++ syntax"},
			}
		}

		// Directory context is file metadata, not content sniffing, so it stays
		// usable for binary or undecodable headers.
		if dirC || dirCpp {
			id := "c"
			ev := []string{"extension .h", "directory context: C sources present"}
			if dirCpp {
				id = "cpp"
				ev = []string{"extension .h", "directory context: C++ sources present"}
			}
			status := Detected
			if !contentUsable {
				status = Binary
				ev = append(ev, contentUnusableEvidence(f))
			}
			return FileDetection{
				Path:       f.Path,
				Language:   displayName(id),
				LanguageID: id,
				Confidence: 0.75,
				Status:     status,
				Evidence:   ev,
			}
		}

		ev := []string{"ambiguous .h header (C vs C++)"}
		status := Ambiguous
		if !contentUsable {
			status = Binary
			ev = append(ev, contentUnusableEvidence(f))
		}
		fd := FileDetection{
			Path:       f.Path,
			Status:     status,
			Confidence: 0.5,
			Evidence:   ev,
		}
		if status == Ambiguous {
			// The file is not assigned to C or C++, but a complete C/C++ family
			// analyzer may opt in to it under an explicit policy.
			fd.AmbiguousFamily = FamilyC
		}
		return fd
	}

	// 4. File extensions (Medium priority)
	if def, ok := DefinitionByExtension(f.Ext); ok {
		ev := []string{"extension: " + f.Ext}
		conf := 0.90
		if manifestEv := manifestContextForLang(def.ID, inv); manifestEv != "" {
			ev = append(ev, manifestEv)
			conf = 0.98
		}
		// Qt translation files use the .ts extension but contain XML, not
		// TypeScript. Treat the conflicting signals as ambiguous instead of
		// routing translation files through TypeScript analyzers.
		if def.ID == "typescript" && f.Ext == ".ts" && contentUsable && isXMLTranslationHeader(f.Header) {
			return FileDetection{
				Path:       f.Path,
				Status:     Ambiguous,
				Confidence: 0.5,
				Evidence: []string{
					"extension: .ts implies TypeScript",
					"content inspection: XML translation file",
					"conflicting evidence: extension and content disagree",
				},
			}
		}
		var embedded []EmbeddedRegion
		if contentUsable {
			var source string
			switch {
			case def.ID == "html":
				source = embeddedSource(inv, f)
				embedded = htmlScriptRegions(source)
			case def.ID == "yaml" && isWorkflowPath(f.Path):
				source = embeddedSource(inv, f)
				embedded = workflowRunRegions(source)
			}
			if err := ValidateEmbeddedRegions(source, embedded); err != nil {
				embedded = nil
				ev = append(ev, "embedded regions rejected: "+err.Error())
			}
			if shebangID, shebangLine := detectShebang(f.Header); shebangID != "" {
				if !compatibleEvidence(def.ID, shebangID) {
					return FileDetection{
						Path:       f.Path,
						Status:     Ambiguous,
						Confidence: 0.5,
						Evidence: []string{
							"extension: " + f.Ext + " implies " + def.DisplayName,
							"shebang: " + shebangLine + " implies " + displayName(shebangID),
							"conflicting evidence: extension and shebang disagree",
						},
					}
				}
				ev = append(ev, "shebang: "+shebangLine)
			}
		}
		status := Detected
		if !contentUsable {
			status = Binary
			ev = append(ev, contentUnusableEvidence(f))
		}
		return FileDetection{
			Path:               f.Path,
			Language:           def.DisplayName,
			LanguageID:         def.ID,
			SecondaryLanguages: secondaryLanguages(embedded),
			Embedded:           embedded,
			Confidence:         conf,
			Status:             status,
			Evidence:           ev,
		}
	}

	// 5. Shebang inspection (Medium priority)
	if contentUsable {
		if id, shebang := detectShebang(f.Header); id != "" {
			return FileDetection{
				Path:       f.Path,
				Language:   displayName(id),
				LanguageID: id,
				Confidence: 0.90,
				Status:     Detected,
				Evidence:   []string{"shebang: " + shebang},
			}
		}
	}

	ev := []string{"no matching manifest, extension, or shebang"}
	status := Unknown
	if !contentUsable {
		// Binary or undecodable content is an explicit outcome even when no
		// name metadata identifies a language.
		status = Binary
		ev = append(ev, contentUnusableEvidence(f))
	}
	return FileDetection{
		Path:     f.Path,
		Status:   status,
		Evidence: ev,
	}
}

// matchOverride resolves the winning override for a file. Precedence is
// explicit: exact path > exact basename > exact extension > most-specific
// glob > lexicographic tie-break. Two matches at the same precedence are
// returned as conflicts instead of being resolved by map order.
func matchOverride(overrides map[string]string, f scanner.FileEntry) (pattern, target string, conflicts []string, ok bool) {
	return matchOverridePath(overrides, f.Path, f.Ext)
}

// matchOverridePath resolves the winning override for a slash-normalized path.
// It preserves the legacy review formats: an extension (.go), an exact path
// (scripts/run), a basename (legacy.h), a basename glob (*.custom), or a path
// glob with ** recursion (internal/**/*.stub). Unsafe patterns are ignored;
// Detect reports them as warnings through ValidateOverrides.
func matchOverridePath(overrides map[string]string, normPath, ext string) (pattern, target string, conflicts []string, ok bool) {
	if len(overrides) == 0 {
		return "", "", nil, false
	}
	normPath = pathspec.Normalize(normPath)
	base := path.Base(normPath)

	type candidate struct {
		raw    string
		norm   string
		target string
		score  globScore
	}
	var exactPath, exactBase, exactExt, globs []candidate
	for raw, target := range overrides {
		norm := pathspec.Normalize(raw)
		if pathspec.Validate(norm) != nil {
			continue
		}
		c := candidate{raw: raw, norm: norm, target: target}
		switch {
		case norm == normPath:
			exactPath = append(exactPath, c)
		case norm == base:
			exactBase = append(exactBase, c)
		case !strings.ContainsAny(norm, "*?[") && strings.EqualFold(norm, ext):
			exactExt = append(exactExt, c)
		case strings.ContainsAny(norm, "*?["):
			globs = append(globs, c)
		}
	}
	pick := func(matches []candidate) (string, string, []string, bool) {
		sort.Slice(matches, func(i, j int) bool { return matches[i].raw < matches[j].raw })
		if len(matches) == 1 {
			return matches[0].raw, matches[0].target, nil, true
		}
		conflicts := make([]string, len(matches))
		for i, match := range matches {
			conflicts[i] = match.raw
		}
		return "", "", conflicts, false
	}
	if len(exactPath) > 0 {
		return pick(exactPath)
	}
	if len(exactBase) > 0 {
		return pick(exactBase)
	}
	if len(exactExt) > 0 {
		return pick(exactExt)
	}

	var matches []candidate
	for _, c := range globs {
		if strings.Contains(c.norm, "/") {
			if !matchOverrideGlob(c.norm, normPath) {
				continue
			}
		} else if matched, _ := path.Match(c.norm, base); !matched {
			continue
		}
		c.score = scoreGlob(c.norm)
		matches = append(matches, c)
	}
	if len(matches) == 0 {
		return "", "", nil, false
	}
	sort.Slice(matches, func(i, j int) bool {
		return betterGlob(matches[i].score, matches[j].score, matches[i].raw, matches[j].raw)
	})
	top := matches[0]
	var tied []string
	for _, match := range matches {
		if match.score == top.score {
			tied = append(tied, match.raw)
		}
	}
	if len(tied) > 1 {
		sort.Strings(tied)
		return "", "", tied, false
	}
	return top.raw, top.target, nil, true
}

type globScore struct {
	segments  int
	literals  int
	wildcards int
}

func scoreGlob(pattern string) globScore {
	var score globScore
	for _, segment := range strings.Split(pattern, "/") {
		score.segments++
		for _, r := range segment {
			switch r {
			case '*', '?', '[':
				score.wildcards++
			default:
				score.literals++
			}
		}
	}
	return score
}

func betterGlob(a, b globScore, aPattern, bPattern string) bool {
	if a.segments != b.segments {
		return a.segments > b.segments
	}
	if a.literals != b.literals {
		return a.literals > b.literals
	}
	if a.wildcards != b.wildcards {
		return a.wildcards < b.wildcards
	}
	if len(aPattern) != len(bPattern) {
		return len(aPattern) > len(bPattern)
	}
	return aPattern < bPattern
}

func matchOverrideGlob(pattern, file string) bool {
	patternParts := strings.Split(pattern, "/")
	fileParts := strings.Split(file, "/")
	return matchOverrideGlobParts(patternParts, fileParts, 0, 0)
}

func matchOverrideGlobParts(patternParts, fileParts []string, pi, fi int) bool {
	if pi == len(patternParts) {
		return fi == len(fileParts)
	}
	if patternParts[pi] == "**" {
		for next := fi; next <= len(fileParts); next++ {
			if matchOverrideGlobParts(patternParts, fileParts, pi+1, next) {
				return true
			}
		}
		return false
	}
	if fi == len(fileParts) {
		return false
	}
	matched, err := path.Match(patternParts[pi], fileParts[fi])
	return err == nil && matched && matchOverrideGlobParts(patternParts, fileParts, pi+1, fi+1)
}

func displayName(id string) string {
	if def, ok := DefinitionByID(id); ok {
		return def.DisplayName
	}
	return id
}

// compatibleEvidence reports whether two language IDs describe the same
// runtime, so a matching shebang is not treated as conflicting evidence.
// JavaScript and TypeScript share the Node runtime, so a Node shebang on a
// .ts file is consistent rather than contradictory.
func compatibleEvidence(a, b string) bool {
	if a == b {
		return true
	}
	jsRuntime := func(id string) bool { return id == "javascript" || id == "typescript" }
	return jsRuntime(a) && jsRuntime(b)
}

func secondaryLanguages(regions []EmbeddedRegion) []string {
	var out []string
	seen := make(map[string]bool)
	for _, region := range regions {
		name := region.Language
		if name == "" {
			name = displayName(region.LanguageID)
		}
		if name == "" || seen[name] {
			continue
		}
		seen[name] = true
		out = append(out, name)
	}
	return out
}

func appendUnique(dst []string, values ...string) []string {
	seen := make(map[string]bool, len(dst))
	for _, value := range dst {
		seen[value] = true
	}
	for _, value := range values {
		if value == "" || seen[value] {
			continue
		}
		seen[value] = true
		dst = append(dst, value)
	}
	return dst
}

func isWorkflowPath(path string) bool {
	return strings.Contains(filepath.ToSlash(path), ".github/workflows/")
}

// embeddedSource reads a bounded text prefix for embedded-region detection.
// It falls back to the scanner header when the file cannot be read or exceeds
// the bound, and refuses content that is not valid UTF-8.
func embeddedSource(inv scanner.RepositoryInventory, f scanner.FileEntry) string {
	if inv.Root == "" || f.Path == "" {
		return f.Header
	}
	fh, err := os.Open(filepath.Join(inv.Root, filepath.FromSlash(f.Path)))
	if err != nil {
		return f.Header
	}
	defer fh.Close()
	data, err := io.ReadAll(io.LimitReader(fh, maxEmbeddedSourceBytes+1))
	if err != nil || len(data) > maxEmbeddedSourceBytes {
		return f.Header
	}
	if !utf8.Valid(data) {
		return ""
	}
	return string(data)
}

// contentUnusableEvidence explains why content-derived evidence was skipped.
func contentUnusableEvidence(f scanner.FileEntry) string {
	if f.Binary {
		return "binary content: content inspection skipped"
	}
	return "undecodable content (invalid UTF-8): content inspection skipped"
}

func isXMLTranslationHeader(header string) bool {
	trimmed := strings.TrimSpace(header)
	return strings.HasPrefix(trimmed, "<?xml") || strings.HasPrefix(trimmed, "<TS")
}

func hasCppSyntax(header string) bool {
	return strings.Contains(header, "namespace ") ||
		strings.Contains(header, "std::") ||
		strings.Contains(header, "class ") ||
		strings.Contains(header, "#include <iostream>")
}

func manifestContextForLang(id string, inv scanner.RepositoryInventory) string {
	switch id {
	case "go":
		if len(inv.Manifests["go.mod"]) > 0 {
			return "manifest: go.mod"
		}
	case "rust":
		if len(inv.Manifests["Cargo.toml"]) > 0 {
			return "manifest: Cargo.toml"
		}
	case "dart":
		if len(inv.Manifests["pubspec.yaml"]) > 0 {
			return "manifest: pubspec.yaml"
		}
	case "python":
		if len(inv.Manifests["pyproject.toml"]) > 0 || len(inv.Manifests["requirements.txt"]) > 0 {
			return "manifest: python"
		}
	case "typescript", "javascript":
		if len(inv.Manifests["package.json"]) > 0 {
			return "manifest: package.json"
		}
	}
	return ""
}

// detectShebang returns the canonical language ID implied by a shebang line.
func detectShebang(header string) (string, string) {
	if !strings.HasPrefix(header, "#!") {
		return "", ""
	}
	firstLine, _, _ := strings.Cut(header, "\n")
	lower := strings.ToLower(firstLine)
	switch {
	case strings.Contains(lower, "python"):
		return "python", firstLine
	case strings.Contains(lower, "bash"), strings.Contains(lower, "zsh"), strings.Contains(lower, "/sh"):
		return "shell", firstLine
	case strings.Contains(lower, "node"):
		return "javascript", firstLine
	case strings.Contains(lower, "ruby"):
		return "ruby", firstLine
	case strings.Contains(lower, "php"):
		return "php", firstLine
	}
	return "", ""
}
