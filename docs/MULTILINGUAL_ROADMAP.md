# M3TAL Review — Multilingual Architecture & Refactoring Roadmap

## Core Principle

M3TAL Review is organized around one repository scanner, one detection system, one analysis planner, and a collection of specialized analyzers that all produce findings through a shared review engine:

- **Detection** determines what is in the repository.
- **Planning** determines what should run.
- **Analyzers** determine what is wrong.
- **The review engine** manages findings.
- **Output systems** communicate the results.

No language analyzer should need to know how the repository was discovered.

---

## 1. Target Architecture

```text
Repository Scanner (internal/repository/)
  └─ Discovers files, directories, manifests, and repository metadata

Detection System (internal/detection/)
  └─ Languages · Frameworks · Project types · Build systems

Analysis Planner (internal/planning/)
  └─ Selects applicable analyzers based on detection, configuration, and scope

Analyzers (internal/analyzers/) & Semantic Frontends (internal/semantic/)
  ├─ Language Analyzers (Go, Python, JS/TS, Dart, Rust, Java, C/C++, …)
  ├─ Framework Analyzers (Flutter, React, Android, .NET, …)
  ├─ Cross-Language Analyzers (security, secrets, architecture)
  ├─ Infrastructure Analyzers (Docker, Kubernetes, Terraform, GitHub Actions, Shell)
  └─ Semantic Analyzers (flow, state, concurrency, protocols, typestate, authproto)

Unified Review Engine (internal/review/)
  └─ Findings · Severity · Evidence · Suppression · Baselines · Policy · Reports

Output & Integrations (internal/cli/, internal/prreview/, internal/repair/)
  └─ CLI · JSON · SARIF · GitHub PR reviews · Repair suggestions
```

---

## 2. Language Detection Subsystem (`internal/detection/language/`)

Languages are identified using multiple evidence sources (never just extensions):

| Detection Source | Example | Priority |
|---|---|---|
| Explicit configuration | User declares a language | Highest |
| Project manifests | `go.mod`, `Cargo.toml`, `pubspec.yaml` | High |
| Known filenames | `Dockerfile`, `Makefile` | High |
| File extensions | `.go`, `.py`, `.rs` | Medium |
| Shebang | `#!/usr/bin/env python3` | Medium |
| Content inspection | Syntax and recognizable patterns | Supporting |
| Directory context | Files within a known project | Supporting |

Statuses: `detected | ambiguous | binary | unknown | excluded`. Every detection records `Confidence` and `Evidence`.

Binary or invalid-UTF-8 files are never classified by content sniffing: they are reported
with the `binary` status, listed under `binary` in `detect` JSON, and excluded from language
source counts. When an extension and a shebang disagree, the file is reported as `ambiguous`
with both signals recorded in `evidence` rather than silently resolved by a fixed priority.
Known manifest filenames are classified by the manifest they name, not by their format
extension. Override targets that do not resolve to a registered language are rejected with an
actionable warning instead of creating an ad-hoc language bucket.

Unresolved headers stay unresolved through `detect`, `plan`, and `check`: an ambiguous `.h`
is never promoted to C++, and `check` reports it as not analyzed (a non-clean result) until
the user resolves it with an explicit `language_overrides` entry. A complete C/C++ family
analyzer may receive unresolved headers only with the explicit
`--ambiguous-headers=family` policy; confidence, evidence, and family metadata remain on
the analyzer input. Partial C-only or C++-only analyzers never receive them.

Embedded languages (inline HTML scripts and GitHub Actions `run:` steps) are recorded as
regions of the host file, never as standalone files. Each region carries a registered
language ID, 0-based byte offsets with an exclusive end, and 1-based line/column
coordinates derived from those offsets (columns count bytes). Regions must be in bounds,
non-overlapping, and in source order; invalid ranges are rejected. Repository summaries
keep standalone `languages` counts separate from `embedded_languages` host-file and
region counts, so embedded content never inflates source totals. The planner can select
an analyzer for embedded-only content only when its metadata declares the `embedded`
scope; an analyzer that declares only `embedded` receives no whole host files, while
one that declares both `file` and `embedded` receives both. Routing projects just the
region to the analyzer, line-aligned to the host file, and host/embedded findings are
deduplicated by file, line, and rule. `detect` reports primary and embedded coverage
separately.

### Analyzer planning and language-filter contract

Analyzer metadata declares canonical language IDs or complete family IDs,
framework requirements, file scopes (`file`, `embedded`, `repository`),
repository-relative file patterns, provided capabilities, and separately the
required execution capabilities. The registry validates raw metadata before
normalizing it at its boundary; plan output uses canonical IDs, not display
names. One shared built-in table drives both planning and the registered
analyzers. Exact-language declarations match one language, while a family
declaration such as `c-family` matches every family member and a partial C-only
or C++-only claim never does.

`--language` filters analyzers that declare languages. Framework analyzers with
declared source languages follow the same filter; repository-wide analyzers and
analyzers with no language declaration remain eligible by profile/framework
context. The filter changes planning, not detection. Framework detection selects
framework/infrastructure analyzers independently and never creates a
source-language match. Execution routes only the files declared by the
analyzer's languages, patterns, framework roots, or repository scope. A scoped
cross-language analyzer is eligible only when at least one detected file matches
its patterns. Patterns are repository-relative and support `**`; absolute paths,
drive letters, and parent traversal are invalid. Required capabilities are
checked against the build's available set; unknown or unavailable requirements
produce an explicit skipped reason, while provided-only capabilities do not
block execution. Selected/skipped output is sorted for deterministic plans.

---

## 3. Language Support Tiers & Capability Levels

- **Tier 1 (Core)**: Go (`.go`), Python (`.py`), JavaScript (`.js`, `.mjs`, `.cjs`), TypeScript (`.ts`, `.mts`, `.cts`), Dart (`.dart`), Rust (`.rs`), Java (`.java`), C/C++ (`.c`, `.h`, `.cpp`, `.hpp`).
- **Tier 2**: C# (`.cs`), Kotlin (`.kt`, `.kts`), Swift (`.swift`), PHP (`.php`), Ruby (`.rb`), Shell (`.sh`, `.bash`, `.zsh`), PowerShell, SQL, Lua, R, Scala, Elixir, Haskell, Zig.
- **Tier 3**: Solidity, Julia, Perl, OCaml, Erlang, Clojure, F#, Visual Basic, Objective-C, Assembly, WAT.

Capability matrix levels (always reported honestly, never overstated):
`Detection` → `Basic analysis` → `Static analysis` → `AST analysis` → `Semantic analysis` → `Flow analysis` → `Repair`.

---

## 4. Migration Phases

- **Phase 0**: Architecture audit and inventory (`docs/ARCHITECTURE_INVENTORY.md`).
- **Phase 1**: Repository scanner (`internal/repository/`) and multi-evidence language detection (`internal/detection/language/`).
- **Phase 2**: Framework, project, and build-system detection (`internal/detection/framework/`, `project/`, `buildsystem/`).
- **Phase 3**: Analyzer registry and execution planner (`internal/planning/`).
- **Phase 4**: Package decomposition (separating review engine, CLI commands/output/config, and analyzer contracts).
- **Phase 5**: Tier 1 language expansion, capability matrices, and semantic frontends.
- **Phase 6**: Framework, infrastructure, and cross-language security expansion.
- **Phase 7**: Performance, incremental analysis, and safe caching.
- **Phase 8**: Documentation, canonical agents, CI alignment, and release readiness. Complete (December 2026); see `docs/analyzer-ownership-inventory.md`, `docs/migration-phase8.md`, and the `make phase8-check` gate.
