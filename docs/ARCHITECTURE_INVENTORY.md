# M3TAL Review — Phase 0 Architecture Audit & Inventory

> **Historical snapshot.** This Phase 0 inventory predates the current package layout; its package count and target paths are not a map of the current tree.

Generated at Phase 0 from a repository with 78 Go packages across `cmd/`, `internal/`, `protocol/`.

---

## 1. Current Package Map & Target Destinations

| Current Package(s) | Current Responsibility | Target Destination |
|---|---|---|
| `cmd/m3tal-review` | Main CLI entrypoint | `cmd/m3tal-review` |
| `cmd/m3tal-review-{go,ts,python,shell,repo,rust,cpp,jvm}` | Standalone `review-app/1` binaries | `internal/analyzers/languages/*` + optional standalone wrappers |
| `internal/cli` | Flag parsing, `review`/`audit`/`apps`/`pr-review` runners, output formatting, config, audit cache | `internal/cli/{commands,output,configuration,integrations}` + `internal/application/` |
| `internal/git` | Git diff, staged content, working-tree file listing, branch/SHA helpers | `internal/git` + `internal/repository/scanner` |
| `internal/review/language` | Thin compatibility facade over `internal/detection/language` for review-rule language targeting | Retained as an adapter; canonical detection lives in `internal/detection/language/` |
| `internal/review` | Legacy rule registry (`DefaultRules`), `categoryForRule`, pattern/AST/taint rules, `Report`, `Finding`, `Baseline`, `Policy` | Split: engine/findings/reports/baseline/policy → `internal/review/*`; rules → `internal/analyzers/*` |
| `internal/review/slop` | Polyglot slop heuristics (`go_correctness.go`, `python_slop.go`, `javascript_slop.go`, `brace_languages.go`) | `internal/analyzers/quality/` + `internal/analyzers/languages/*` |
| `internal/apps/*` | `review-app/1` process orchestrator + 8 language apps (`bug/`, `security/`, `slop/`) | `internal/analyzers/languages/*` & `internal/planning/` |
| `internal/semantic`, `internal/semantic/golang` | Go `go/packages` + SSA frontend | `internal/semantic/{model,frontend/go}` |
| `internal/analysis/{flow,concurrency,typestate,statemachine,protocol,authproto,pipeline}` | 6 deterministic semantic engines + pipeline | `internal/semantic/{engine,analysis}` |
| `internal/deps` | Dependency & license checking, OSV/vuln scan | `internal/analyzers/dependencies/` |
| `internal/repair` | Automated deterministic fixers | `internal/repair/` |
| `internal/prreview`, `internal/prreview/github` | GitHub PR review & check-run integration | `internal/prreview/` |
| `internal/plugin` | Legacy external plugin runner | `internal/plugins/` (or consolidate with `internal/apps`) |
| `internal/benchmark` | Precision/recall/latency benchmarks | `testdata/` & benchmark suite |

---

## 2. Language Detection & Rule Inventory

- **Current Language Detection**: Canonical multi-evidence detection lives in `internal/detection/language` (catalog, manifest/extension/shebang/content evidence, confidence, and explicit `Ambiguous`/`Unknown`/`Binary` status). [`internal/review/language/lang_checker.go`](file:///home/m3tal/apps/m3tal-review/internal/review/language/lang_checker.go) is now a compatibility adapter that converts canonical IDs into the review rules' `CodeLanguage` shape, and [`internal/apps/router.go`](file:///home/m3tal/apps/m3tal-review/internal/apps/router.go) retains app-level `file_patterns` claims.
- **Language-Specific Frontends & Rules in `internal/review/rules/`**:
  - **Go**: `slop/go_correctness.go` (18 AST checks), `framework_packs.go` (Gin/Echo/Chi/Fiber/net/http), `rules/security/` (`tls_rule.go`, `taint_rule.go`, `dns_ssrf_rule.go`, `client_timeout_rule.go`, `transport_rule.go`, `credential_file_perm_rule.go`), `internal/semantic/golang/`.
  - **JS/TS**: `rules/security/` (`js_taint_rule.go`, `xss_rule.go`, `eval_rule.go`), `slop/javascript_slop.go`, `internal/apps/ts/`.
  - **Python**: `slop/python_slop.go`, `rules/security/` (`polyglot_taint.go`, `deserialization_rule.go`, `shell_rule.go`, `sqli_rule.go`), `internal/apps/python/`.
  - **Rust**: `rules/languages/` (`rust_frontend.go`, `patterns.go`), `internal/apps/rust/`.
  - **C/C++**: `rules/languages/` (`cpp_frontend.go`, `patterns.go`), `rules/security/shell_rule.go`, `internal/apps/cpp/`.
  - **Java/Kotlin**: `rules/languages/jvm_frontend.go`, `rules/flutter/android_signing_rule.go`, `rules/security/` (`deserialization_rule.go`, `sqli_rule.go`), `internal/apps/jvm/`.
  - **Shell/CI**: `rules/ci/` (`actions_injection_rule.go`, `gh_cli_asset.go`, `orphaned_tests.go`, `patterns.go`), `internal/apps/shell/`.

### Legacy language-checker consumers (#207)

All production consumers reach detection through the canonical detector, either directly or through the compatibility adapter:

| Consumer | Role |
|---|---|
| `internal/cli/cmd_review.go`, `internal/cli/cmd_audit.go` | Unanalyzed-source coverage for unknown-language files |
| `internal/review/rulekit/pattern.go` | Language-gated pattern rules |
| `internal/review/rules/security/*` | Language-gated security rules |
| `internal/review/rules/ci/*`, `rules/hardware/*`, `rules/languages/*` | Language-gated CI/domain rules |
| `internal/review/slop/slop_rule.go` | Slop analyzer routing |
| `internal/review/custom_rules.go` | Custom-rule language validation and targeting |
| `internal/review/snippet.go` | Snippet display labels from the canonical catalog |
| `internal/cli/config.go` | Global override registration for review detection |
| `internal/review/framework_packs.go`, `internal/review/rules/*/patterns.go`, `internal/review/slop/brace_languages.go` | Language constants and per-language analyzer configs only (no detection calls) |

---

## 3. Remaining `internal/experimental/` Packages

Isolated R&D packages kept out of production paths until planner contracts are ready:
- **`experimental/arch`**, **`experimental/differential`**, **`experimental/mutation`**, **`experimental/testintel`**.
*(Overlapping packages `ecosystem`, `iac`, `lifecycle`, `policy`, and `aiassist` were removed.)*

---

## 4. Phase 0 Exit Criteria Status

- [x] Existing packages mapped (78 packages accounted for).
- [x] Language detection & rule inventory documented.
- [x] Overlapping experimental packages flagged for audit prior to promotion.
- [x] Test & build baseline green (`make check` exit `0`).
- **Next**: Phase 1 — `internal/repository/` (scanner, ignore, metadata) + `internal/detection/language/` (multi-evidence detection with confidence, evidence, ambiguity, and unknown states) + `m3tal-review detect` & `m3tal-review languages`.
