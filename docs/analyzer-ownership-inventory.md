# Analyzer Ownership Inventory (Phase 8.1)

Status: **inventory only.**

Baseline: **`main` at `bc38667`** (2026-12-09). This refresh follows #235 and
replaces the counts taken at `e59eeb8` in the first inventory.

This inventory maps rule ownership across the nine registered language apps, the
embedded app registry, the default review engine, and the current test evidence.
It is the baseline for Phase 8.2 (ownership contract) and later coverage work.

## Method

Reproduce from a clean `main` worktree:

```bash
APPDIR=$(mktemp -d)
for name in go ts python shell repo rust cpp jvm dart; do
  go build -o "$APPDIR/m3tal-review-$name" "./cmd/m3tal-review-$name"
done

go run ./cmd/m3tal-review apps list --app-path "$APPDIR" --format json
go run ./cmd/m3tal-review apps doctor --app-path "$APPDIR" --format json
go run ./cmd/m3tal-review list-rules
go test -count=1 ./internal/apps -run TestLanguageAppsConformance
```

The comparison also reads each `internal/apps/*/review-app.json`, the embedded
`internal/apps/registry.json`, app `Describe` output, app source, app tests, and
the built-in `internal/review` rule registries.

Counting rules:

- Rule counts and manifest sets come from `internal/apps/*/review-app.json`.
- `Describe` sets come from `Rules[].id` in the `apps list` JSON.
- A **direct test reference** means the exact rule ID appears in a `*_test.go`
  file under `internal/apps`. Conformance references are counted in their own
  column. No `testdata` directories exist under `internal/apps`; every test uses
  inline strings.
- Rules with no direct reference can be listed with:

```bash
for id in $(jq -r '.rules[]' internal/apps/*/review-app.json); do
  grep -rqF "\"$id\"" internal/apps --include='*_test.go' || echo "$id"
done
```

The tables are printed by these commands:

```bash
# Per-app rule counts
jq -r '"\(.name) \(.rules|length)"' internal/apps/*/review-app.json

# Totals: rules=74 conformance=9 app_tests=26 any=33 none=41
python3 - <<'EOF'
import glob, json
rules = {d['name']: d['rules'] for f in glob.glob('internal/apps/*/review-app.json')
         for d in [json.load(open(f))]}
conf = open('internal/apps/conformance_test.go').read()
tests = [open(p).read() for p in glob.glob('internal/apps/**/*_test.go', recursive=True)
         if not p.endswith('conformance_test.go')]
total = sum(map(len, rules.values()))
c = sum(1 for rs in rules.values() for x in rs if x in conf)
t = sum(1 for rs in rules.values() for x in rs if any(x in s for s in tests))
anyref = sum(1 for rs in rules.values() for x in rs if x in conf or any(x in s for s in tests))
print(f"rules={total} conformance={c} app_tests={t} any={anyref} none={total-anyref}")
EOF

# Built-in rule entries: 155
go run ./cmd/m3tal-review list-rules | grep -c '^  [a-z]'
```

## Baseline

- **9 apps discovered**, all `review-app/1`, version `0.1.0`.
- **`apps doctor` healthy**: no missing required app, no discovery diagnostics.
- **74 app rules** declared in manifests.
- **Manifest/Describe parity is exact** for all nine apps: every manifest rule is
  present in `Describe`, with no extra `Describe` rules.
- **No exact duplicate rule IDs** across apps. Two slugs repeat across languages
  by design: `empty-catch` in C++, TypeScript and Dart, and
  `redundant-bool-compare` in Dart, Python and Go. The full IDs stay unique.
- **`review-go` is the only required app**; the other eight are optional.
- **155 built-in rule entries** are listed by `list-rules`.
- `review-go`, `review-repo` and `review-shell` advertise `fix`. Only
  `review-go` has direct Fix tests; the other two have none.

## App inventory

| App | Rules | Required | Extensions | File patterns | Inputs | Capabilities |
| :--- | ---: | :--- | ---: | ---: | :--- | :--- |
| `review-go` | 16 | yes | 1 | 0 | content, worktree | fix |
| `review-ts` | 9 | no | 10 | 0 | content | none |
| `review-python` | 10 | no | 2 | 0 | content | none |
| `review-shell` | 8 | no | 3 | 6 | content | fix |
| `review-repo` | 11 | no | 5 | 7 | content | fix |
| `review-rust` | 5 | no | 1 | 0 | content | none |
| `review-cpp` | 4 | no | 7 | 0 | content | none |
| `review-jvm` | 4 | no | 3 | 0 | content | none |
| `review-dart` | 7 | no | 1 | 0 | content | none |
| **Total** | **74** | | | | | |

## Test evidence

`TestLanguageAppsConformance` is a smoke test: one clean input and one bad input
per app, asserting one named rule. It asserts **9 of 74 app rules** and has
`//go:build !windows`, so it does not run on Windows.

The table counts direct rule-ID references in `internal/apps/**/*_test.go`. It
does not claim line coverage, and it does not count a rule as tested unless its
ID appears in a test.

| App | Rules | In conformance | In app tests | Any direct ref | No direct ref |
| :--- | ---: | ---: | ---: | ---: | ---: |
| `review-go` | 16 | 1 | 10 | 10 | 6 |
| `review-ts` | 9 | 1 | 3 | 4 | 5 |
| `review-python` | 10 | 1 | 0 | 1 | 9 |
| `review-shell` | 8 | 1 | 2 | 3 | 5 |
| `review-repo` | 11 | 1 | 7 | 8 | 3 |
| `review-rust` | 5 | 1 | 0 | 1 | 4 |
| `review-cpp` | 4 | 1 | 0 | 1 | 3 |
| `review-jvm` | 4 | 1 | 0 | 1 | 3 |
| `review-dart` | 7 | 1 | 4 | 4 | 3 |
| **Total** | **74** | **9** | **26** | **33** | **41** |

There are **0 per-rule fixture directories** under `internal/apps`. The legacy
`testdata/fixtures` tree holds fixtures for some built-in rules, not for app
rules. This is an evidence gap, not proof that the 41 rules are broken. Phase 8.4 should add
positive and negative fixtures per rule before Phase 8.5 retires anything.

### Rules with no direct test reference

- `cpp/bug/empty-catch`, `cpp/security/command-exec`,
  `cpp/slop/using-namespace-header`
- `dart/bug/empty-catch`, `dart/security/webview-js-unrestricted`,
  `dart/slop/missing-semantics-label`
- `go/security/tls-insecure-skip-verify`, `go/security/exec-command-var`,
  `go/security/sql-string-concat`, `go/security/ssrf-unvalidated-url`,
  `go/slop/restating-comment`, `go/slop/else-after-return`
- `jvm/security/insecure-deserialization`, `jvm/security/command-injection`,
  `jvm/slop/debug-leftover`
- `py/bug/bare-except`, `py/bug/ruff-diagnostic`, `py/security/eval-exec`,
  `py/security/ruff-security`, `py/security/sql-fstring`,
  `py/security/subprocess-shell-true`, `py/security/unsafe-deserialization`,
  `py/slop/none-equality`, `py/slop/redundant-bool-compare`
- `repo/bug/unpinned-dependency`, `repo/security/hardcoded-secret`,
  `repo/security/iac-public-cidr`
- `rust/bug/clippy-diagnostic`, `rust/bug/unwrap-in-prod`,
  `rust/security/insecure-tls`, `rust/slop/broad-allow-lint`
- `shell/bug/cd-without-exit`, `shell/security/actions-unpinned-uses`,
  `shell/security/pipe-to-shell`, `shell/security/unquoted-rm-var`,
  `shell/slop/missing-strict-mode`
- `ts/bug/eslint-diagnostic`, `ts/bug/missing-radix`,
  `ts/bug/non-strict-equality`, `ts/security/child-process-exec`,
  `ts/slop/redundant-boolean`

### Capability evidence

`review-go` has direct Fix coverage in `TestRunFix` and
`TestRunFixMultilineBoolCompare`. `review-repo` and `review-shell` implement
`Fix`, and the standalone app CLI (`internal/apps/appcli`) supports `--fix`; the
main `review` command does not. Neither app has a test that calls its Fix path. Add direct Fix fixtures for both before treating the advertised
capability as regression-tested (#231).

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
concerns; this is a duplicate-analysis risk to resolve in 8.3 (#236), not a
current finding that every file produces duplicates.

### Legacy built-in vs app ownership

The following built-in rules remain active in `review.DefaultRules` while an app
now owns the same defect class under a different ID. All are present in the
155-entry `list-rules` output at `bc38667`. These are semantic overlaps, not
exact-ID duplicates; differential fixtures are required before retirement.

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
  app. This is the only extension drift at `bc38667`. Because `review-repo` is
  optional, `apps doctor` does not flag it.
- The registry records extensions, not app file patterns, so `review-shell`'s
  Dockerfile/workflow claims and `review-repo`'s manifest patterns are not
  represented there.
- `apps doctor` checks required-app presence and discovery diagnostics. It does
  **not** compare manifest rules with `Describe`, compare registry extensions
  with app claims, detect overlapping file patterns, or require per-rule tests.
- The conformance test checks name and version plus one rule. It does not assert
  that the manifest rule set equals the `Describe` rule set, even though they
  currently match for all nine apps.

## Changes since the first inventory (`e59eeb8`)

- Declared rules: **73 → 74**. `go/bug/ignored-error` is the only added rule, so
  `review-go` is 16 rules, not 15.
- Direct test references: **33 of 74**. Rules with no direct reference: **41**.
  Since the first inventory, three rules entered that set
  (`dart/bug/empty-catch`, `go/security/tls-insecure-skip-verify`,
  `shell/security/pipe-to-shell`) and two left it (`ts/bug/empty-catch`,
  `ts/security/dom-xss`).
- `review-ts` counts **10 extensions** here; the first table said 8. The manifest
  and registry agree on the current 10.
- Registry drift is unchanged: only `review-repo` `.yml`/`.yaml`.
- Manifest/`Describe` parity is still exact for all nine apps.
- The `review-repo` / `review-shell` route overlap is unchanged.
- No `testdata` fixture directories exist.

## Phase 8.2 implications

1. Add an ownership assertion: manifest rules == `Describe` rules, rule IDs are
   globally unique, and each app's declared extensions are represented in the
   registry or explicitly exempt.
2. Resolve `review-repo`/`review-shell` route overlap and decide whether each
   workflow/Dockerfile concern has one owner or intentionally split rules.
3. Retire built-in language rules only after differential fixtures show the app
   reports the same defect with a stable, documented identity (8.5).
4. Add per-rule fixtures for the 41 rules with no direct reference, starting with
   security and C/C++/JVM/Rust rules that currently depend only on smoke tests
   (8.4).
5. Add direct Fix fixtures for `review-repo` and `review-shell` (8.6).
6. Keep legacy-only rules until their app equivalents exist; do not delete broad
   built-in security/slop coverage as part of a Go-only migration.
