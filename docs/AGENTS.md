# Agent & Sub-Agent Team Architecture

As `m3tal-review` expands across multi-language frontends, SSA semantic analyzers, automated repair sandboxes, and GitHub pull request integrations, the project uses a specialized multi-agent architecture.

This enables developers and AI assistants to delegate specific tasks to targeted agents with scoped domain expertise and codebase boundaries.

```
                           ┌─────────────────────────┐
                           │   Main Pair Programmer  │
                           │       (Antigravity)     │
                           └────────────┬────────────┘
                                        │
           ┌────────────────────────────┼────────────────────────────┐
           ▼                            ▼                            ▼
    ┌──────────────┐             ┌──────────────┐             ┌──────────────┐
    │  github_agent│             │  langmaster  │             │security_audit│
    └──────────────┘             └──────┬───────┘             └──────────────┘
                                        │
        ┌───────────────┬───────────────┼───────────────┬───────────────┐
        ▼               ▼               ▼               ▼               ▼
 ┌─────────────┐ ┌─────────────┐ ┌─────────────┐ ┌─────────────┐ ┌─────────────┐
 │   go_lang   │ │ python_lang │ │javascript_la│ │  rust_lang  │ │dart_flutter_│
 └─────────────┘ └─────────────┘ └─────────────┘ └─────────────┘ └─────────────┘
```

---

## Agent Roster

### 1. `langmaster` (Language Orchestrator)
- **Role**: Coordinates polyglot language analysis, diff taxonomy classification, and routes tasks to language specialists.
- **Key Files**:
  - `internal/detection/language/` (canonical catalog and detector)
  - `internal/review/language/` (`lang_checker.go` compatibility adapter)
  - `internal/prreview/ast_synthesizer.go`
  - `internal/review/slop/` (`brace_language_slop.go`, `line_slop.go`)
  - `internal/review/rules/security/polyglot_taint.go`
- **When to Invoke**: Multi-language diff reviews, adding new language support, calibrating global severity and grading thresholds.

---

### 2. Language-Specific Specialists (`*_lang`)

| Agent | Focus Area & Frameworks | Primary Packages | Key Test Commands |
| :--- | :--- | :--- | :--- |
| **`go_lang`** | Go AST, SSA whole-program loader, 6 semantic analyzers (`flow`, `statemachine`, `typestate`, `concurrency`, `authproto`, `protocol`), `gofmt`/`govet` | `internal/semantic/golang`, `internal/analysis/`, `internal/review/slop/go_correctness.go` | `go test ./internal/analysis/...` |
| **`python_lang`** | Python AST, indentation/nesting slop, mutable defaults, pickle/eval security, ruff/bandit | `internal/review/slop/python_slop.go`, `internal/review/rules/security/` | `go test ./internal/review/slop ./internal/review/rules/security -run "TestPython\|TestEval\|TestDeserialization\|TestSQLi\|TestShell"` |
| **`javascript_lang`** | JS/TS AST, intra-file taint, prototype pollution, DOM XSS, React/Vue/Node patterns | `internal/review/slop/javascript_slop.go`, `internal/review/rules/security/js_taint_rule.go`, `internal/review/rules/security/patterns.go` | `go test ./internal/review -run "TestJSTaint\|TestExtraRulesDetections"` |
| **`rust_lang`** | Rust frontend rules: unsafe block rationale, FFI panic unwinding, async lock hazards | `internal/review/rules/languages/rust_frontend.go`, `internal/review/slop/brace_languages.go` | `go test ./internal/review/rules/languages -run TestRust` |
| **`jvm_lang`** | Java & Kotlin AST, Android signing/manifest, JVM deserialization (`ObjectInputStream`) | `internal/review/rules/languages/jvm_frontend.go`, `internal/review/rules/flutter/android_signing_rule.go`, `internal/review/rules/security/deserialization_rule.go` | `go test ./internal/review/rules/languages ./internal/review/rules/flutter ./internal/review/rules/security -run "TestJVM\|TestAndroid\|TestDeserialization"` |
| **`cpp_lang`** | C & C++ AST, memory safety, buffer boundary bounds, banned string APIs | `internal/review/rules/languages/cpp_frontend.go`, `internal/review/slop/brace_languages.go` | `go test ./internal/review/rules/languages -run TestCPP` |
| **`csharp_lang`** | C# / .NET slop heuristics, async anti-patterns, unsafe deserialization, SQL injection | `internal/review/slop/brace_languages.go`, `internal/review/rules/languages/csharp_frontend.go`, `internal/review/rules/security/deserialization_rule.go`, `internal/review/rules/security/sqli_rule.go` | `go test ./internal/review/rules/languages ./internal/review/rules/security -run "TestCSharp\|TestDeserialization\|TestSQLi"` |
| **`swift_lang`** | Swift slop heuristics: nesting, boolean comparisons, raw strings, conditional compilation | `internal/review/slop/brace_languages.go` | `go test ./internal/review/slop -run TestSwift` |
| **`dart_flutter_lang`**| Flutter UI / a11y heuristics, touch targets (48x48dp), async gaps across `BuildContext` | `internal/review/rules/flutter/flutter_semantics_rule.go`, `internal/review/rules/flutter/touch_target_rule.go` | `go test ./internal/review/rules/flutter -run "TestFlutter\|TestTouch"` |
| **`php_lang`** | PHP slop heuristics, SQL injection, shell execution, unsafe deserialization, dynamic eval/assert | `internal/review/slop/brace_languages.go`, `internal/review/rules/security/` | `go test ./internal/review/slop -run TestPHP && go test ./internal/review/rules/security` |
| **`shell_lang`** | Bash/sh scripts, pipe-to-shell, unquoted expansions, GitHub Actions injection, unpinned actions, SLSA provenance | `internal/review/rules/security/shell_rule.go`, `internal/review/rules/ci/actions_injection_rule.go`, `internal/review/rules/ci/patterns.go`, `internal/review/rules/ci/slsa_provenance.go` | `go test ./internal/review ./internal/review/rules/security ./internal/review/rules/ci -run "TestShell\|TestActions\|TestUnpinned\|TestSLSA"` |

---

### 3. Workflow & Infrastructure Specialists

| Agent | Responsibilities | Target Areas |
| :--- | :--- | :--- |
| **`github_agent`** | Pull Request lifecycle, CodeRabbit-style markdown summaries, inline suggestions, `@m3tal-review` bot commands, GitHub CLI (`gh`), CI workflows | `internal/prreview/`, `internal/prreview/github/`, `.github/workflows/` |
| **`security_audit`** | High-entropy secret scanning, credential leaks, package-scoped taint, OSV supply-chain vulnerability database queries, threat model | `internal/review/rules/security/entropy_rule.go`, `internal/review/rules/security/secret_rule.go`, `docs/threat-model.md` |
| **`repair_agent`** | Deterministic automated repair proposals, isolated ephemeral sandboxes, AST patch synthesis, durable repair audit logs | `internal/repair/` (`fixer.go`, `engine.go`, `sandbox.go`, `proposal.go`) |
| **`ai_review_agent`** | Ingest AI review findings, expand rules, repair PR code | `.agents/agents/ai_review_agent/` |

---

## Agent Configuration Locations

`.agents/agents/<name>/agent.md` is the single canonical, tracked location for
each agent definition. The former plugin tree has been removed; the canonical
tree is the only agent-definition location tracked in this repository.

- **Workspace customizations**: `.agents/agents/<name>/agent.md` (tracked in git)
- **Global discovery**: `~/.gemini/config/agents/<name>/agent.md`

The `testmaster`, `testmaster_cleaner`, and `testmaster_struct` definitions are
tracked under `.agents/agents/` and are part of the canonical set.
