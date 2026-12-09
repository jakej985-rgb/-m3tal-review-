# Analyzer Ownership Inventory (Phase 8.1)

Status: **inventory only.**

Baseline: **`origin/main` at `e59eeb8`**. Analyzer changes on
`feat/phase8-analyzer-coverage` are excluded, so this inventory reflects merged
Phase 7 behavior. Re-run the inventory after that work lands in `main`.

This inventory maps rule ownership across the nine registered language apps, the
embedded app registry, the default review engine, and the current test evidence.
It is the baseline for Phase 8.2 (Go parity and legacy retirement) and later
coverage work.

## Method

Reproduce from a clean `origin/main` worktree:

```bash
APPDIR=$(mktemp -d)
for name in go ts python shell repo rust cpp jvm dart; do
  go build -o "$APPDIR/m3tal-review-$name" "./cmd/m3tal-review-$name"
done

go run ./cmd/m3tal-review apps list --app-path "$APPDIR" --format json
go run ./cmd/m3tal-review apps doctor --app-path "$APPDIR" --format json
go test -count=1 ./internal/apps -run TestLanguageAppsConformance
```

The comparison also reads each `internal/apps/*/review-app.json`, the embedded
`internal/apps/registry.json`, app `Describe` output, app source, app tests, and
the built-in `internal/review` rule registries.

## Baseline

- **9 apps discovered**, all `review-app/1`, version `0.1.0`.
- **`apps doctor` healthy**: no missing required app, no discovery diagnostics.
- **73 app rules** declared in manifests.
- **Manifest/Describe parity is exact** for all nine apps: every manifest rule is
  present in `Describe`, with no extra `Describe` rules.
- **Every declared app rule appears in its app source**; no phantom manifest rule
  was found.
- **No exact duplicate rule IDs** across apps, and **no duplicate extension claims**
  in the discovered app set.
- `review-go` is the only required app; the other eight are optional.
- `review-go`, `review-repo`, and `review-shell` advertise `fix`; all three have
  an implemented `Fix` path. `review-go` has direct Fix tests; `review-repo` and
  `review-shell` do not, so their capability is implemented but not directly
  regression-tested.

## App inventory

| App | Rules | Required | Extensions | File patterns | Inputs | Capabilities |
| :--- | ---: | :--- | ---: | :--- | :--- | :--- |
| `review-go` | 15 | yes | 1 | none | content, worktree | fix |
| `review-ts` | 9 | no | 8 | none | content | none |
| `review-python` | 10 | no | 2 | none | content | none |
| `review-shell` | 8 | no | 3 | 6 | content | fix |
| `review-repo` | 11 | no | 5 | 7 | content | fix |
| `review-rust` | 5 | no | 1 | none | content | none |
| `review-cpp` | 4 | no | 7 | none | content | none |
| `review-jvm` | 4 | no | 3 | none | content | none |
| `review-dart` | 7 | no | 1 | none | content | none |
| **Total** | **73** | | | | | |

## Test evidence

`TestLanguageAppsConformance` is a smoke test: one clean input and one bad input
per app, asserting one named rule. It currently asserts **9 of 73 app rules**.
The table below counts direct rule-ID references in app tests and in the
conformance case; it does not claim line coverage.

| App | Rules | In conformance | In app tests | Any direct test ref | No direct ref |
| :--- | ---: | ---: | ---: | ---: | ---: |
| `review-go` | 15 | 1 | 8 | 10 | 5 |
| `review-ts` | 9 | 1 | 1 | 2 | 7 |
| `review-python` | 10 | 1 | 0 | 1 | 9 |
| `review-shell` | 8 | 1 | 2 | 4 | 4 |
| `review-repo` | 11 | 1 | 7 | 8 | 3 |
| `review-rust` | 5 | 1 | 0 | 1 | 4 |
| `review-cpp` | 4 | 1 | 0 | 1 | 3 |
| `review-jvm` | 4 | 1 | 0 | 1 | 3 |
| `review-dart` | 7 | 1 | 4 | 5 | 2 |
| **Total** | **73** | **9** | **22** | **33** | **40** |

### Rules with no direct test reference

- `cpp/bug/empty-catch`, `cpp/security/command-exec`,
  `cpp/slop/using-namespace-header`
- `dart/security/webview-js-unrestricted`,
  `dart/slop/missing-semantics-label`
- `go/security/exec-command-var`, `go/security/sql-string-concat`,
  `go/security/ssrf-unvalidated-url`, `go/slop/else-after-return`,
  `go/slop/restating-comment`
- `jvm/security/command-injection`,
  `jvm/security/insecure-deserialization`, `jvm/slop/debug-leftover`
- `py/bug/bare-except`, `py/bug/ruff-diagnostic`, `py/security/eval-exec`,
  `py/security/ruff-security`, `py/security/sql-fstring`,
  `py/security/subprocess-shell-true`, `py/security/unsafe-deserialization`,
  `py/slop/none-equality`, `py/slop/redundant-bool-compare`
- `repo/bug/unpinned-dependency`, `repo/security/hardcoded-secret`,
  `repo/security/iac-public-cidr`
- `rust/bug/clippy-diagnostic`, `rust/bug/unwrap-in-prod`,
  `rust/security/insecure-tls`, `rust/slop/broad-allow-lint`
- `shell/bug/cd-without-exit`, `shell/security/actions-unpinned-uses`,
  `shell/security/unquoted-rm-var`, `shell/slop/missing-strict-mode`
- `ts/bug/empty-catch`, `ts/bug/eslint-diagnostic`, `ts/bug/missing-radix`,
  `ts/bug/non-strict-equality`, `ts/security/child-process-exec`,
  `ts/security/dom-xss`, `ts/slop/redundant-boolean`

This is an evidence gap, not proof that those rules are broken. Phase 8.2 should
turn these into per-rule positive/negative fixtures before legacy removal.

### Capability evidence

`review-go` has direct Fix coverage in `TestRunFix` and
`TestRunFixMultilineBoolCompare`. `review-repo` and `review-shell` implement
`Fix`, and the shared CLI supports `--fix`, but their app tests only exercise
analysis. Add direct Fix fixtures for both before treating the advertised
capability as regression-tested.

## Duplicate ownership

### Routing overlap

No two apps claim the same extension, but `review-repo` and `review-shell` both
route these paths through file patterns:

| Path pattern | `review-repo` | `review-shell` |
| :--- | :--- | :--- |
| `Dockerfile` | yes | yes |
| `Dockerfile.*` | yes | yes |
| `.github/workflows/*.yml` | yes | yes |
| `.github/workflows/*.yaml` | yes | yes |

`Route` considers every app for every file, so these paths can be sent to both
apps. Their rule sets differ, but both contain GitHub Actions and container
concerns; this is a duplicate-analysis risk to resolve in 8.2, not a current
finding that every file produces duplicates.

### Legacy built-in vs app ownership

The following built-in rules remain active in `review.DefaultRules` while an app
now owns the same defect class under a different ID. These are semantic overlaps,
not exact-ID duplicates; differential fixtures are required before retirement.

| Built-in rule | App rule | Area |
| :--- | :--- | :--- |
| `cpp-unbounded-buffer` | `cpp/security/unbounded-buffer` | C/C++ buffer |
| `jvm-coroutine-leak` | `jvm/bug/coroutine-global-scope` | JVM coroutine leak |
| `jvm-insecure-deserialization` | `jvm/security/insecure-deserialization` | JVM deserialization |
| `rust-unsafe-safety-rationale` | `rust/security/unsafe-without-safety` | Rust unsafe rationale |
| `code-slop` | `*/slop/*` app rules | Slop families |
| `insecure-tls-verification` | `go/security/tls-insecure-skip-verify` | TLS verification |
| `sql-injection` | `go/security/sql-string-concat`, `py/security/sql-fstring` | SQL construction |
| `dangerous-eval` | `ts/security/eval-call`, `py/security/eval-exec` | Dynamic eval |
| `unsafe-deserialization` | `py/security/unsafe-deserialization`, `jvm/security/insecure-deserialization` | Deserialization |
| `cross-site-scripting` | `ts/security/dom-xss` | DOM XSS |
| `hardcoded-credential`, `exposed-secret`, `high-entropy-secret` | `repo/security/hardcoded-secret`, `repo/security/env-secret-committed` | Committed secrets |
| `actions-script-injection` | `repo/security/gha-script-injection` | Actions injection |
| `debug-leftover` | `jvm/slop/debug-leftover`, `dart/slop/print-in-prod` | Debug leftovers |
| Flutter lifecycle/semantics/async rules | `dart/bug/async-build-context`, `dart/slop/missing-semantics-label` | Dart/Flutter |

### Legacy-only coverage

These built-in rules have no corresponding app rule today. They are coverage
gaps, not duplicate claims, and should remain until an app proves parity or the
capability matrix explicitly marks them as core-only:

- `rust-ffi-unwind`
- `rust-async-lock-hazard`
- `csharp-async-anti-pattern` (no C# app)
- Most Flutter lifecycle and accessibility rules; `review-dart` has only seven
  rules against the built-in Flutter set
- Generic built-in security rules such as `path-traversal`, `request-taint`,
  `weak-cryptography`, and `client-timeouts` where no app covers the same class

## Registry drift and unsupported-looking claims

The app registry is not a complete mirror of app metadata:

- `review-repo` advertises `.yml` and `.yaml` in its manifest/`Describe`, but
  `internal/apps/registry.json` lists only `.env`, `.tf`, and `.tfvars` for that
  app. Because `review-repo` is optional, `apps doctor` does not flag this drift.
- The registry records extensions, not app file patterns, so `review-shell`'s
  Dockerfile/workflow claims and `review-repo`'s manifest patterns are not
  represented there.
- `apps doctor` checks required-app presence and discovery diagnostics. It does
  **not** compare manifest rules with `Describe`, compare registry extensions
  with app claims, detect overlapping file patterns, or require per-rule tests.
- The conformance test checks name and version plus one rule. It does not assert
  that the manifest rule set equals the `Describe` rule set, even though they
  currently match for all nine apps.

## Phase 8.2 implications

1. Add an ownership assertion: manifest rules == `Describe` rules, rule IDs are
   globally unique, and each app's declared extensions are represented in the
   registry or explicitly exempt.
2. Resolve `review-repo`/`review-shell` route overlap and decide whether each
   workflow/Dockerfile concern has one owner or intentionally split rules.
3. Retire built-in language rules only after differential fixtures show the app
   reports the same defect with a stable, documented identity.
4. Add per-rule fixtures for the 40 rules with no direct reference, starting with
   security and C/C++/JVM/Rust rules that currently depend only on smoke tests.
5. Add direct Fix fixtures for `review-repo` and `review-shell`.
6. Keep legacy-only rules until their app equivalents exist; do not delete broad
   built-in security/slop coverage as part of a Go-only migration.
