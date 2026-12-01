# Architecture

How `m3tal-review` is organized internally. For behavior guarantees and scope
limits, see [threat-model.md](threat-model.md).

## Package layout

```
cmd/m3tal-review/main.go      # entry point; os.Exit(1) on any command error
internal/cli/                 # command dispatch, flags, GitHub integration,
                              # formats, hooks, config, watch
internal/lsp/                 # Language Server Protocol daemon
internal/dashboard/           # local HTTP review dashboard
internal/vulnscan/            # dependency & OSV vulnerability scanner
internal/git/                 # thin wrapper over the `git` CLI:
                              # staged/unstaged/base diffs, file lists,
                              # statuses, repository root, file contents
internal/review/              # review engine, report model, storage, policy
internal/review/rulekit/      # shared rule interfaces, diff/source/masking
internal/review/rules/        # domain/language rule packages:
                              # ci/, flutter/, hardware/, languages/, security/
internal/review/history/      # JSONL history: record type, append/read,
                              # retention pruning, cross-process lock
internal/review/fsutil/       # injectable fs operations for atomic writes
internal/review/safetext/     # terminal/log control-character escaping
internal/review/language/     # compatibility adapter for review-rule language targeting
internal/review/slop/         # per-language code-quality analyzers
internal/review/model/        # shared finding model
internal/analyzers/           # unified multilingual Analyzer registry & adapters
internal/apps/                # review-app/1 out-of-process language adapters
internal/repair/              # sandboxed deterministic patch & repair engine
internal/prreview/            # PR review formatter & GitHub bot handler
internal/semantic/            # engine-neutral program model (packages,
                              # functions, CFG blocks, instructions, calls,
                              # types, positions, diagnostics)
internal/semantic/golang/     # Go frontend: go/packages + SSA + CHA
internal/analysis/            # shared result contract: Finding, Evidence,
                              # status/confidence, Diagnostics, Budgets,
                              # Report + legacy adapter
internal/analysis/flow/       # interprocedural data-flow engine
internal/analysis/statemachine/ # statemachine/1 contract evaluator
internal/analysis/typestate/  # typestate/1 single-use resource specs
internal/analysis/concurrency/  # check-then-act / lock-order analysis
internal/analysis/protocol/   # protocol/1 contract comparator + matrix
internal/analysis/authproto/  # authproto/1 modeled crypto checks
internal/analysis/pipeline/   # semantic orchestrator: shared frontend
                              # load, contract discovery, bounded
                              # parallel analyzers, deterministic merge
internal/experimental/        # implemented, tested subsystems that are not
                              # wired into the CLI; see its README
```

`internal/cli` is split by command (`cmd_audit.go`, `cmd_review.go`,
`cmd_history.go`, `cmd_diff.go`, `cmd_check.go`, `cmd_pr_review.go`,
`cmd_repair.go`, `cmd_lsp.go`, `cmd_dashboard.go`) with the shared dispatcher
in `cli.go`, help text in `help.go`, and the default rule registry assembled by
`internal/review/registry.go` (`DefaultRules`) + `heuristic_rules.go` (`HeuristicRules`).
`internal/experimental` is quarantined design work: nothing outside those
packages imports it, and its documentation lives in `docs/experimental/`.

`internal/review/history` owns the JSONL history log and does not import
`internal/review`. The report types, report writer/reader/validator, and
history recovery stay in `internal/review` because `attestation.go`,
`snippet.go`, and `analysis_adapter.go` take `*Report`.

`internal/cli` never contains detection logic; it gathers input (a diff, a
working-tree snapshot, or piped text), invokes `internal/review`, and renders
or persists the result. `internal/git` shells out to `git` with
`core.fsmonitor=false` and never stages or mutates the index.

`internal/semantic` is the foundation for semantic (non-regex) analysis:
`golang.Load` turns a Go working directory into a deterministic
`semantic.Program` — packages, functions, SSA-derived basic blocks and
instructions, call sites resolved by class-hierarchy analysis, types, and
source positions. Load failures, type errors, ignored files, and analysis
limits surface as `Program.Diagnostics` rather than being silently
skipped.

## Command flow

`cli.Run` dispatches on argv (`review`, `audit`, `diff`, `stdin`, `lint`,
`history`, `show`, `recover-history`, `install-hook`, `completions`,
`check`, `doctor`, `watch`, `list-rules`, `explain`, `version`). The two
analysis commands share a pipeline:

1. **Source acquisition**
   - `review`: `git.StagedDiff` by default; `--unstaged` uses the working-tree
     diff; `--base <ref>` diffs against a ref. Staged file *contents* are read
     from the index (`git show :<file>`), so unstaged edits are invisible.
   - `audit`: walks the working tree (tracked + non-ignored untracked files),
     reads current contents, and is bounded by `--max-files`/`--max-bytes`.
   - `diff`/`stdin`: parse an arbitrary patch or streamed diff.
2. **Policy + ignore loading**: `.m3tal-review-policy.json`,
   `.m3tal-review-ignore`, and user config
   (`~/.config/m3tal-review/config.json`) are read from the local working
   tree and size-capped; malformed entries become `review-policy-config-error`
   findings instead of aborting.
3. **Rule execution**: all registered rules run concurrently
   (`Engine.Run`, internal/review/engine.go). Each rule executes under panic
   recovery and a per-rule timeout (`M3TAL_RULE_TIMEOUT`, default 2m); a
   crashing or hanging rule produces a `<rule>-error`/`<rule>-timeout`
   confidence finding rather than failing the run. Results are concatenated
   in registration order, keeping output deterministic. This is the
   low-cost pattern/inventory tier.
4. **Semantic tier (opt-in)**: when `--semantic` is passed (or
   `semantic.enabled` is set in user config), `RunPipeline` invokes
   `internal/analysis/pipeline`: the Go frontend loads the program
   model once, contracts under `.m3tal/contracts/` are discovered by
   `schema_version`, and the enabled analyzers (flow, statemachine,
   typestate, concurrency, authproto, protocol) run with bounded
   parallelism, per-analyzer timeouts, and deterministic ordering.
   Findings are normalized to the shared `analysis.Finding` contract
   and adapted to the report with `category: "semantic"`; analyzer
   outcomes and merged diagnostics land in `report.analysis`. Load
   failures degrade to diagnostics + skipped analyzers, never abort
   the run. See [semantic-pipeline.md](semantic-pipeline.md).
5. **Post-processing**: `ApplyFindingFilters` applies inline suppressions,
   ignore globs, and policy overrides; `--only`/`--skip`/`--rule`,
   `--include`/`--exclude`, `--fail-on`, `--sort-by`, `--max-findings`, and
   `--baseline`/`--write-baseline` narrow or gate the result.
6. **Side effects**: the run writes `.m3tal-review/reports/<run-id>.json`
   (atomic tmp+fsync+rename), appends to `.m3tal-review/history.jsonl`
   (fsync before close), and optionally posts to GitHub (`--check-run`,
   `--pr-comment`) or invokes external scanners (`--with-tools`,
   `--vuln-scan`).

Exit status: 0 when the run passes within the `--fail-on` threshold; non-zero
when findings at/above the threshold exist or the run is incomplete.

## Rule engines

Rules implement a common interface (`internal/review/rule.go`) returning
`[]Finding`. They fall into a few families:

- **Line/diff pattern rules** (`internal/review/rulekit/pattern.go`,
  `internal/review/rules/security/`, `internal/review/rules/ci/`): heuristic
  regex and masked-mode matching over added lines / full file contents.
- **AST rules**: Go files are parsed with `go/parser`/`go/ast` for the slop
  analyzer and correctness checks (`internal/review/slop/go_correctness.go`).
- **Structural scanners**: non-Go languages use deterministic tokenizers that
  track delimiters and control flow — JS/TS (`javascript_slop.go` with the
  shared TypeScript scanner in `brace_languages.go`), Python
  (`python_slop.go`, indentation-aware), and a language-configured brace
  scanner (`brace_language_slop.go`) whose per-language configs live in
  `brace_languages.go` (Java, Kotlin, C/C++, C#, Rust, Swift, PHP, Dart).
  These are not full parsers; see the coverage table in the README.
- **Policy/config rules** (`policy_rule.go`): evaluate
  `.m3tal-review-policy.json` globs → `review-risk`, `review-policy`,
  `review-policy-config-error`.
- **External scanners** (`internal/cli/tool_scanners.go`, `vulnscan.go`):
  optional `gitleaks`, `gosec`, `osv-scanner` binaries and the OSV HTTP API,
  only when explicitly requested.

Language classification is owned by `internal/detection/language` (catalog,
multi-evidence file detection, and override matching).
`internal/review/language/lang_checker.go` is a compatibility adapter that
converts those canonical results into the `CodeLanguage` shape used by the
review and slop routers; it contains no language-detection extension table of
its own (`IsLikelySourceFile` is coverage policy only). Common extensions
without an analyzer are reported as unanalyzed, which marks the run incomplete.

## Analyzer planning and routing

`internal/planning.AnalyzerMetadata` is the routing contract. Metadata declares
canonical language IDs (or a family only when the analyzer covers every member),
framework requirements, file scopes (`file`, `embedded`, or `repository`),
repository-relative `file_patterns`, the capabilities it provides, and the
execution capabilities it requires (`requires`). `file` scope permits whole
host files and `embedded` permits projected regions; declaring only `embedded`
excludes whole host files, while declaring both routes both. `repository` scope
receives the inventory. Display names are
presentation-only: the registry validates raw metadata on registration,
normalizes every catalog entry before the planner sees it, and plan output
carries the canonical IDs. The planner and the registered implementations share
one built-in metadata table, so their names and selectors cannot drift.

Exact-language and family matching are deliberately different. A declaration of
`go` applies only to Go; a declaration of `c-family` applies to both C and C++;
a C-only declaration never applies to C++. `--language` filters analyzers that
declare languages, including framework analyzers that declare their source
languages. Repository-wide analyzers and analyzers with no language declaration
are not removed by `--language`; their framework/profile requirements still
apply. Detection itself is never narrowed by `--language`.

Framework and infrastructure selection uses framework evidence only; detecting
React or Docker never manufactures a source-language match. Execution then
routes files by the analyzer's declared language IDs, `file_patterns`, framework
roots, and repository scope. Patterns support `**` for zero or more path
segments and must be repository-relative; absolute paths, drive letters, and
`..` segments are rejected. File patterns require file scope, so an embedded-only
analyzer cannot declare them. Analyzer-ID special cases are not part of routing.

Required capabilities are checked before a plan selects an analyzer, using the
build's `PlanConfig.AvailableCapabilities` set (all
`KnownRequiredCapabilities()` in the CLI) minus any `UnavailableCapabilities`.
Provided capabilities are
informational: a language analyzer that provides optional semantic or repair
support still runs when those optional capabilities are unavailable. An unknown
required capability or an unavailable one produces an explicit `skipped` reason
instead of silently running. Scoped cross-language analyzers are selected only
when at least one detected file matches their declared patterns. Selected and
skipped entries are sorted by analyzer ID, and the catalog is normalized in
sorted order, so plan output is deterministic. `detect --format json` includes
the same plan produced by `plan`; `detect`, `plan`, and `check` share one
detection snapshot rather than reimplementing classification or planning.

## Storage layout (`.m3tal-review/`)

Per repository root (gitignored in this repo; consumers should gitignore it):

```
.m3tal-review/
  history.jsonl          # append-only JSONL log of run summaries
  history.jsonl.lock     # advisory lock for appends
  reports/<run-id>.json  # full Report per run (16-hex-char run ID)
```

- **History entry**: `{run_id, timestamp, status, finding_count, summary}`
  plus optional `scope` (`"working-tree"` for audits). Status is one of
  `passed`, `failed`, `incomplete`.
- **Report** (`internal/review/report.go`): `run_id`, `timestamp`,
  `repository`, `branch`, `commit_sha`, `base_commit_sha`, `diff_hash`,
  `tool_version`, `profile`, `scope`, `reviewed_files`,
  `unanalyzed_files`, `passed`, `summary`, `findings[]`, `checks[]`,
  `finding_changes`, and (when `--semantic` ran) `analysis` — the
  semantic pipeline's program summary, per-analyzer check results,
  and merged analysis diagnostics. Semantic findings carry
  `category: "semantic"` and `analyzers[]`.
- **Finding** (`internal/review/model/finding.go`): `rule`, `severity`
  (`low|medium|high`), `file`, `line`, `message`, `remediation`, plus
  `category` (`security|review|confidence|risk|drift|semantic`, assigned by
  `categoryForRule` in engine.go or the semantic adapter), `id`, and
  diff-change metadata.
- **Durability**: report writes are tmp-file + `fsync` + `os.Rename`;
  history appends `fsync` before close; directory sync is best-effort.
  `recover-history` rebuilds `history.jsonl` from valid reports
  non-destructively, resolving duplicate run IDs deterministically
  (canonical `<run-id>.json` filename wins, then newest timestamp).

> **Name collision warning:** M3tal-core's internal review workflow also uses
> a `.m3tal-review/` directory, but with different file names and JSON
> schemas. It is a separate feature owned by M3tal-core; this CLI's
> `history.jsonl`/`reports/` layout is unrelated to it. See
> [INTEGRATION.md](INTEGRATION.md#m3tal-core-internal-review-vs-m3tal-review-cli).

## Config and state outside the repo

- `~/.config/m3tal-review/config.json` — user defaults (`profile`,
  `fail_on`, `format`, `only`, `skip`, `plugin_dir`,
  `plugin_allow_sha256`, `semantic`); CLI flags override. The `semantic`
  object enables/configures the opt-in semantic pipeline (analyzers,
  contract dir, parallelism, timeout, depth, test variants).
- `~/.config/m3tal-review/plugins/` — trusted external analyzer plugins,
  loaded by default. Plugins under `<repo>/.m3tal-review/plugins` are
  untrusted: they require `--allow-repo-plugins` plus a SHA-256 match in
  `plugin_allow_sha256`, verified before any `--manifest` probe.
- `~/.cache/m3tal-review/` — incremental audit cache.
- `M3TAL_RULE_TIMEOUT`, `M3TAL_DEBUG` — environment tuning.
