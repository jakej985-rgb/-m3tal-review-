package language

import "testing"

// TestCatalogCoversEveryLegacyExtension locks the extension table that existed
// before the catalog was introduced. Adding languages is fine; silently
// dropping one is a regression.
func TestCatalogCoversEveryLegacyExtension(t *testing.T) {
	legacy := map[string]string{
		".go": "go", ".py": "python", ".pyi": "python",
		".js": "javascript", ".mjs": "javascript", ".cjs": "javascript", ".jsx": "javascript",
		".ts": "typescript", ".mts": "typescript", ".cts": "typescript", ".tsx": "typescript",
		".dart": "dart", ".rs": "rust", ".java": "java",
		".c": "c", ".cpp": "cpp", ".cc": "cpp", ".cxx": "cpp", ".hpp": "cpp", ".hxx": "cpp",
		".hh": "cpp", ".c++": "cpp", ".h++": "cpp",
		".cs": "csharp", ".csx": "csharp", ".kt": "kotlin", ".kts": "kotlin",
		".swift": "swift", ".php": "php", ".phtml": "php", ".rb": "ruby",
		".sh": "shell", ".bash": "shell", ".zsh": "shell", ".ps1": "powershell",
		".sql": "sql", ".lua": "lua", ".scala": "scala",
		".ex": "elixir", ".exs": "elixir", ".hs": "haskell", ".zig": "zig",
		".yml": "yaml", ".yaml": "yaml", ".tf": "terraform", ".tfvars": "terraform",
		".html": "html", ".vue": "vue",
	}
	for ext, want := range legacy {
		def, ok := DefinitionByExtension(ext)
		if !ok {
			t.Errorf("extension %q no longer maps to a language (want %q)", ext, want)
			continue
		}
		if def.ID != want {
			t.Errorf("extension %q maps to %q, want %q", ext, def.ID, want)
		}
	}
}

func TestCatalogCoversEveryLegacyFilename(t *testing.T) {
	legacy := map[string]string{
		"Dockerfile": "dockerfile", "Makefile": "makefile", "Jenkinsfile": "groovy",
		"go.mod": "go", "Cargo.toml": "rust", "pubspec.yaml": "dart",
	}
	for name, want := range legacy {
		def, ok := DefinitionByFilename(name)
		if !ok {
			t.Errorf("manifest filename %q no longer maps to a language (want %q)", name, want)
			continue
		}
		if def.ID != want {
			t.Errorf("manifest filename %q maps to %q, want %q", name, def.ID, want)
		}
	}
}
