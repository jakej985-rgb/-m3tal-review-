package appcli

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/jakej985-rgb/m3tal-review/protocol"
)

// App defines the minimal interface implemented by every Go-based language review app.
type App interface {
	Describe() protocol.DescribeResult
	Run(protocol.Input) protocol.Output
}

// FixerApp is optionally implemented by apps advertising protocol.CapabilityFix.
type FixerApp interface {
	App
	Fix(protocol.FixInput) protocol.FixOutput
}

// Main runs the standard CLI loop (--describe, --fix, standalone targets, or stdin JSON) for an App.
func Main(name string, app App, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	describe := fs.Bool("describe", false, "Print app capabilities and exit")
	fixMode := fs.Bool("fix", false, "Emit deterministic fix patches for input findings")
	format := fs.String("format", "json", "Output format for standalone mode: json|text|sarif|github")
	if err := fs.Parse(args); err != nil {
		return protocol.ExitError
	}

	desc := app.Describe()
	if *describe {
		if err := json.NewEncoder(stdout).Encode(desc); err != nil {
			fmt.Fprintf(stderr, "encode describe: %v\n", err)
			return protocol.ExitError
		}
		return protocol.ExitClean
	}

	if *fixMode {
		fixer, ok := app.(FixerApp)
		if !ok {
			fmt.Fprintf(stderr, "%s does not support --fix\n", name)
			return protocol.ExitError
		}
		raw, err := io.ReadAll(io.LimitReader(stdin, protocol.MaxInputBytes+1))
		if err != nil {
			fmt.Fprintf(stderr, "read stdin: %v\n", err)
			return protocol.ExitError
		}
		var fixIn protocol.FixInput
		if err := json.Unmarshal(raw, &fixIn); err != nil || fixIn.Protocol != protocol.Version {
			fmt.Fprintf(stderr, "invalid fix input: %v\n", err)
			return protocol.ExitProtocol
		}
		fixOut := fixer.Fix(fixIn)
		if err := json.NewEncoder(stdout).Encode(fixOut); err != nil {
			fmt.Fprintf(stderr, "encode fix output: %v\n", err)
			return protocol.ExitError
		}
		return protocol.ExitClean
	}

	rest := fs.Args()
	if len(rest) > 0 {
		switch *format {
		case "json", "text", "sarif", "github":
		default:
			fmt.Fprintf(stderr, "invalid --format %q (expected json, text, sarif, or github)\n", *format)
			return protocol.ExitError
		}
		return runStandalone(app, desc, rest, *format, stdout, stderr)
	}

	raw, err := io.ReadAll(io.LimitReader(stdin, protocol.MaxInputBytes+1))
	if err != nil {
		fmt.Fprintf(stderr, "read stdin: %v\n", err)
		return protocol.ExitError
	}
	in, err := protocol.DecodeInput(raw)
	if err != nil {
		fmt.Fprintf(stderr, "invalid input: %v\n", err)
		return protocol.ExitProtocol
	}

	out := app.Run(in)
	if err := json.NewEncoder(stdout).Encode(out); err != nil {
		fmt.Fprintf(stderr, "encode output: %v\n", err)
		return protocol.ExitError
	}
	if len(out.Findings) > 0 {
		return protocol.ExitFindings
	}
	return protocol.ExitClean
}

func runStandalone(app App, desc protocol.DescribeResult, targets []string, format string, stdout, stderr io.Writer) int {
	extSet := make(map[string]bool, len(desc.Extensions))
	for _, e := range desc.Extensions {
		extSet[strings.ToLower(e)] = true
	}

	var files []protocol.File
	for _, t := range targets {
		clean := strings.TrimSuffix(strings.TrimSuffix(t, "/..."), `\...`)
		if clean == "" {
			clean = "."
		}
		resolvedRoot, rootErr := filepath.EvalSymlinks(clean)
		walkRoot := clean
		if rootErr == nil {
			walkRoot = resolvedRoot
		}
		err := filepath.WalkDir(walkRoot, func(p string, d os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.Type()&os.ModeSymlink != 0 {
				if d.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
			if d.IsDir() {
				switch d.Name() {
				case ".git", "vendor", "node_modules", "__pycache__", "target", "dist":
					return filepath.SkipDir
				}
				return nil
			}
			if rootErr == nil {
				if resolvedFile, symErr := filepath.EvalSymlinks(p); symErr != nil {
					return nil
				} else if rel, relErr := filepath.Rel(resolvedRoot, resolvedFile); relErr != nil || !filepath.IsLocal(rel) {
					return nil
				}
			}
			ext := strings.ToLower(filepath.Ext(p))
			if !extSet[ext] && !matchesAny(filepath.ToSlash(p), desc.FilePatterns) {
				return nil
			}
			data, readErr := os.ReadFile(p)
			if readErr != nil {
				return readErr
			}
			files = append(files, protocol.File{
				Path:    filepath.ToSlash(p),
				Status:  "modified",
				Content: string(data),
			})
			return nil
		})
		if err != nil {
			fmt.Fprintf(stderr, "walk %s: %v\n", t, err)
			return protocol.ExitError
		}
	}

	out := app.Run(protocol.Input{
		Protocol: protocol.Version,
		Run:      protocol.RunInfo{Root: ".", Scope: "standalone", Mode: "review"},
		Files:    files,
	})
	if err := protocol.RenderOutput(stdout, out, format); err != nil {
		fmt.Fprintf(stderr, "render output: %v\n", err)
		return protocol.ExitError
	}
	if len(out.Findings) > 0 {
		return protocol.ExitFindings
	}
	return protocol.ExitClean
}

func matchesAny(p string, patterns []string) bool {
	base := filepath.Base(p)
	for _, pat := range patterns {
		if ok, _ := filepath.Match(pat, p); ok {
			return true
		}
		if ok, _ := filepath.Match(pat, base); ok {
			return true
		}
	}
	return false
}
