# Analyzer Ownership Inventory (Phase 8.1)

Status: **inventory only.**

Baseline: **`main` at `bc38667`** (2026-12-09). This refresh follows #235 and
replaces the counts taken at `e59eeb8` in the first inventory.

This inventory maps rule ownership across the nine registered language apps, the
embedded app registry, the default review engine, and the current test evidence.
It is the baseline for Phase 8.2 (ownership contract) and later coverage work.

Phase 8.2 (#229) now enforces this inventory: a test and `apps doctor` fail when
manifests, `Describe` output and `registry.json` drift apart.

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
go test -count=1 ./internal/apps -run 'Parity|Registry|Ownership'
go test -count=1 ./internal/apps -run TestLanguageAppsConformance
```

The ownership table below is generated. Regenerate it after a manifest change
with `go test ./internal/apps -run TestOwnershipTableMatchesDocs -update-ownership-doc`.

The comparison also reads each `internal/apps/*/review-app.json`, the embedded
`internal/apps/registry.json`, app `Describe` output, app source, app tests, and
the built-in `internal/review` rule registries.

Counting rules:

- Rule counts and manifest sets come from `internal/apps/*/review-app.json`.
- `Describe` sets come from `Rules[].id` in the `apps list` JSON.
- A **direct test reference** means the exact rule ID appears in a `*_test.go`
  file under `internal/apps`. Conformance references are counted in their own
  column. Ownership metadata does not count: rule IDs in `ownership_test.go`,
  `parity_test.go` and `route_ownership_test.go` are owner lists and injected
  drift, not evidence that a rule runs. The route fixture under
  `internal/apps/testdata/route-overlap` does run rules, but one file covers
  many rules, so it is not a per-rule case. The per-rule fixtures under
  `internal/apps/testdata/rules` are counted separately in Phase 8.4 below.
- Rules with no direct reference can be listed with:

```bash
for id in $(jq -r '.rules[]' internal/apps/*/review-app.json); do
  grep -rqF "\"$id\"" internal/apps --include='*_test.go' \
    --exclude='ownership_test.go' --exclude='parity_test.go' \
    --exclude='route_ownership_test.go' || echo "$id"
done
```

The tables are printed by these commands:

```bash
# Per-app rule counts
jq -r '"\(.name) \(.rules|length)"' internal/apps/*/review-app.json

# The command prints the current totals. The count includes ownership
# allowlists; TestRuleFixtureCoverage is the authoritative per-rule coverage.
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

# Built-in rule entries (current registered set)
go run ./cmd/m3tal-review list-rules | grep -c '^  [a-z]'
```

## Baseline

- All discovered apps use `review-app/1`, version `0.1.0`.
- **`apps doctor` healthy**: no missing required app, no discovery diagnostics.
- App and rule totals are in the generated coverage block below.
- **Manifest/Describe parity is exact** for all nine apps: every manifest rule is
  present in `Describe`, with no extra `Describe` rules.
- **No exact duplicate rule IDs** across apps. Two slugs repeat across languages
  by design: `empty-catch` in C++, TypeScript and Dart, and
  `redundant-bool-compare` in Dart, Python and Go. The full IDs stay unique.
- **`review-go` is the only required app**; the other eight are optional.
- Registered and retired built-in counts are in the generated coverage block
  below. Phase 8.5 retired the duplicates it could prove; see
  `docs/migration-phase8.md`.
- `review-go`, `review-repo` and `review-shell` advertise `fix`. `review-go` has
  two patch cases; `review-repo` and `review-shell` each have a patch case and a
  refusal case.

## App inventory

Rule counts are in the generated coverage block below.

| App | Required | Extensions | File patterns | Inputs | Capabilities |
| :--- | :--- | ---: | ---: | :--- | :--- |
| `review-go` | yes | 1 | 0 | content, worktree | fix (tested) |
| `review-ts` | no | 10 | 0 | content | none |
| `review-python` | no | 2 | 0 | content | none |
| `review-shell` | no | 3 | 6 | content | fix (tested) |
| `review-repo` | no | 5 | 7 | content | fix (tested) |
| `review-rust` | no | 1 | 0 | content | none |
| `review-cpp` | no | 7 | 0 | content | none |
| `review-jvm` | no | 3 | 0 | content | none |
| `review-dart` | no | 1 | 0 | content | none |

## Rule ownership table (generated)

One owner per rule. This table comes from `internal/apps/*/review-app.json`.
`TestOwnershipTableMatchesDocs` fails when the table and the manifests drift
apart. Regenerate it with:

```bash
go test ./internal/apps -run TestOwnershipTableMatchesDocs -update-ownership-doc
```

<!-- BEGIN GENERATED RULE OWNERSHIP -->
| Rule | Owner | Category |
| :--- | :--- | :--- |
| `cpp/bug/empty-catch` | `review-cpp` | bug |
| `cpp/security/command-exec` | `review-cpp` | security |
| `cpp/security/unbounded-buffer` | `review-cpp` | security |
| `cpp/slop/using-namespace-header` | `review-cpp` | slop |
| `dart/bug/async-build-context` | `review-dart` | bug |
| `dart/bug/empty-catch` | `review-dart` | bug |
| `dart/security/insecure-http` | `review-dart` | security |
| `dart/security/webview-js-unrestricted` | `review-dart` | security |
| `dart/slop/missing-semantics-label` | `review-dart` | slop |
| `dart/slop/print-in-prod` | `review-dart` | slop |
| `dart/slop/redundant-bool-compare` | `review-dart` | slop |
| `go/bug/defer-in-loop` | `review-go` | bug |
| `go/bug/empty-branch` | `review-go` | bug |
| `go/bug/ignored-error` | `review-go` | bug |
| `go/bug/typed-nil-error` | `review-go` | bug |
| `go/bug/unchecked-type-assert` | `review-go` | bug |
| `go/bug/vet-diagnostic` | `review-go` | bug |
| `go/bug/waitgroup-add-in-goroutine` | `review-go` | bug |
| `go/security/exec-command-var` | `review-go` | security |
| `go/security/sql-string-concat` | `review-go` | security |
| `go/security/ssrf-unvalidated-url` | `review-go` | security |
| `go/security/tls-insecure-skip-verify` | `review-go` | security |
| `go/slop/bool-if-return` | `review-go` | slop |
| `go/slop/deep-nesting` | `review-go` | slop |
| `go/slop/else-after-return` | `review-go` | slop |
| `go/slop/redundant-bool-compare` | `review-go` | slop |
| `go/slop/restating-comment` | `review-go` | slop |
| `jvm/bug/coroutine-global-scope` | `review-jvm` | bug |
| `jvm/security/command-injection` | `review-jvm` | security |
| `jvm/security/insecure-deserialization` | `review-jvm` | security |
| `jvm/slop/debug-leftover` | `review-jvm` | slop |
| `py/bug/bare-except` | `review-python` | bug |
| `py/bug/mutable-default-arg` | `review-python` | bug |
| `py/bug/ruff-diagnostic` | `review-python` | bug |
| `py/security/eval-exec` | `review-python` | security |
| `py/security/ruff-security` | `review-python` | security |
| `py/security/sql-fstring` | `review-python` | security |
| `py/security/subprocess-shell-true` | `review-python` | security |
| `py/security/unsafe-deserialization` | `review-python` | security |
| `py/slop/none-equality` | `review-python` | slop |
| `py/slop/redundant-bool-compare` | `review-python` | slop |
| `repo/bug/gha-secrets-in-if` | `review-repo` | bug |
| `repo/bug/unpinned-dependency` | `review-repo` | bug |
| `repo/security/docker-latest-tag` | `review-repo` | security |
| `repo/security/docker-remote-add` | `review-repo` | security |
| `repo/security/docker-root-user` | `review-repo` | security |
| `repo/security/env-secret-committed` | `review-repo` | security |
| `repo/security/gha-missing-permissions` | `review-repo` | security |
| `repo/security/gha-script-injection` | `review-repo` | security |
| `repo/security/hardcoded-secret` | `review-repo` | security |
| `repo/security/iac-public-cidr` | `review-repo` | security |
| `repo/security/k8s-privileged` | `review-repo` | security |
| `rust/bug/clippy-diagnostic` | `review-rust` | bug |
| `rust/bug/unwrap-in-prod` | `review-rust` | bug |
| `rust/security/insecure-tls` | `review-rust` | security |
| `rust/security/unsafe-without-safety` | `review-rust` | security |
| `rust/slop/broad-allow-lint` | `review-rust` | slop |
| `shell/bug/cd-without-exit` | `review-shell` | bug |
| `shell/bug/unquoted-var-expansion` | `review-shell` | bug |
| `shell/security/actions-unpinned-uses` | `review-shell` | security |
| `shell/security/actions-write-all` | `review-shell` | security |
| `shell/security/eval-var` | `review-shell` | security |
| `shell/security/pipe-to-shell` | `review-shell` | security |
| `shell/security/unquoted-rm-var` | `review-shell` | security |
| `shell/slop/missing-strict-mode` | `review-shell` | slop |
| `sql/bug/destructive-ddl` | `review-sql` | bug |
| `sql/bug/invalid-policy-clause` | `review-sql` | bug |
| `sql/bug/unbounded-delete-update` | `review-sql` | bug |
| `sql/security/grant-all-public-or-anon` | `review-sql` | security |
| `sql/security/plpgsql-dynamic-execute` | `review-sql` | security |
| `sql/security/rls-disabled` | `review-sql` | security |
| `sql/security/rls-missing-on-table` | `review-sql` | security |
| `sql/security/rls-permissive-policy` | `review-sql` | security |
| `sql/security/security-definer-no-search-path` | `review-sql` | security |
| `sql/slop/duplicate-policy-or-index` | `review-sql` | slop |
| `sql/slop/select-star-in-view` | `review-sql` | slop |
| `ts/bug/empty-catch` | `review-ts` | bug |
| `ts/bug/eslint-diagnostic` | `review-ts` | bug |
| `ts/bug/missing-radix` | `review-ts` | bug |
| `ts/bug/non-strict-equality` | `review-ts` | bug |
| `ts/security/child-process-exec` | `review-ts` | security |
| `ts/security/dom-xss` | `review-ts` | security |
| `ts/security/eval-call` | `review-ts` | security |
| `ts/slop/explicit-any` | `review-ts` | slop |
| `ts/slop/redundant-boolean` | `review-ts` | slop |
| **Total** | **85 rules** | |
<!-- END GENERATED RULE OWNERSHIP -->

<!-- BEGIN GENERATED RULE COVERAGE -->
10 apps; 85 declared app rules; 85 have a positive and a negative fixture.
149 built-in rules are registered; 6 retired; 17 core-only.

| App | Declared | With fixtures |
| :--- | ---: | ---: |
| `review-cpp` | 4 | 4 |
| `review-dart` | 7 | 7 |
| `review-go` | 16 | 16 |
| `review-jvm` | 4 | 4 |
| `review-python` | 10 | 10 |
| `review-repo` | 11 | 11 |
| `review-rust` | 5 | 5 |
| `review-shell` | 8 | 8 |
| `review-sql` | 11 | 11 |
| `review-ts` | 9 | 9 |
| **Total** | **85** | **85** |
<!-- END GENERATED RULE COVERAGE -->

## Test evidence

`TestLanguageAppsConformance` is a binary handshake test: build, `Describe`,
one clean input, one bad input with decoded findings, and malformed stdin per
app. It asserts no individual rule; per-rule firing moved to
`TestRuleFixtures`. It no longer has a Windows build tag.

Direct rule-ID references in hand-written Go tests are not a coverage claim.
The counting command above prints them; per-app declared and fixture counts are
in the generated coverage block.

Phase 8.4 added a per-rule fixture directory under
`internal/apps/testdata/rules` for every declared rule. Each rule has a positive
and a negative fixture, and `TestRuleFixtureCoverage` fails when a rule has no
fixture. The fixture suite, not a hand-written reference, is the coverage
evidence.

`testdata/route-overlap` remains a route fixture, not a per-rule case. The
legacy `testdata/fixtures` tree holds fixtures for some built-in rules, not for
app rules.

### Rules with no direct test reference

The counting command above prints the current list. The per-rule fixture suite
is the authoritative test that every declared rule fires.

### Capability evidence

`review-go` has direct Fix coverage in `TestRunFix` and
`TestRunFixMultilineBoolCompare`. `review-repo` has
`TestRunFixGHAMissingPermissions` and `TestRunFixRefusesUnsupportedRule`.
`review-shell` has `TestRunFixQuotesUnquotedVars` and
`TestRunFixRefusesUnsupportedRule`. The standalone app CLI
(`internal/apps/appcli`) supports `--fix`; the main `review` command does not.

Rule: "tested" requires a test that calls the Fix path. Implementation alone is
not evidence.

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

Phase 8.3 (#236) measured this overlap and decided it. Both apps receive the
paths, but each rule family on a contested path has one owner, and the two rule
sets are disjoint, so one defect does not produce two findings.

| Contested path | Owner | Rule family | Fixture evidence |
| :--- | :--- | :--- | :--- |
| `Dockerfile`, `Dockerfile.*` | `review-repo` | `repo/security/docker-latest-tag`, `repo/security/docker-root-user`, `repo/security/docker-remote-add`, `repo/security/hardcoded-secret` | `Dockerfile:1,2,3,7` |
| `Dockerfile`, `Dockerfile.*` | `review-shell` | `shell/security/pipe-to-shell`, `shell/security/unquoted-rm-var`, `shell/security/eval-var`, `shell/bug/unquoted-var-expansion` | `Dockerfile:4,5,6,8` |
| `Dockerfile`, `Dockerfile.*` | `review-shell` | `shell/bug/cd-without-exit` | exempt: the rule matches only a line that starts with `cd`, and a shell line in a Dockerfile starts with `RUN` |
| `.github/workflows/*.yml`, `.github/workflows/*.yaml` | `review-repo` | `repo/bug/gha-secrets-in-if`, `repo/security/gha-script-injection`, `repo/security/gha-missing-permissions`, `repo/security/hardcoded-secret`, `repo/security/k8s-privileged` | `ci.yml:7,10,11`; `release.yaml:1`; `k8s-deploy.yaml:16` |
| `.github/workflows/*.yml`, `.github/workflows/*.yaml` | `review-shell` | `shell/security/actions-write-all`, `shell/security/actions-unpinned-uses` | `ci.yml:3,9`; `release.yaml:7` |

`repo/security/k8s-privileged` is content-gated: it needs `apiVersion:` and
`kind:` lines. A workflow that embeds a pod spec in a `run:` block matches, so
the rule stays in the workflow family and the fixture proves it fires once.

Both claims stay, because neither app can drop one without losing a rule family.
If `review-shell` stopped claiming `Dockerfile`, the four shell families above
would not run on shell commands in `RUN` lines. If either app stopped claiming
the workflow patterns, its Actions rules would not run. The manifests, file
patterns and registry already express this split, so no claim changes.

Evidence: `internal/apps/testdata/route-overlap` holds one defective Dockerfile,
one clean Dockerfile and three workflows.
`TestRouteOverlapFixturesReportEachDefectOnce` sends them through `apps.Route`,
runs both apps on the files they receive, and asserts 16 findings: each expected
rule once at its file and line, and every family above covered or exempted.

### Legacy built-in vs app ownership

Phase 8.5 ran `TestDifferentialParity` on every row. It runs the built-in rule
and the app owner on the same content: the app's positive and negative fixture,
plus every 8.3 route fixture the app claims. It compares defect presence by file
and line, not by message text. A row retires only when the app fires on the
positive, stays silent on the negative, and reports every line the built-in
reports on the route corpus. When the built-in is silent on a positive fixture,
the row records an app-only result.

The rows that passed are no longer registered in `review.DefaultRules`. The
wider-scope rows stay active with a reason. The generated coverage block above
gives the current registered, retired and core-only counts.

Retired in Phase 8.5:

| Built-in rule | App rule | Differential fixture |
| :--- | :--- | :--- |
| `cpp-unbounded-buffer` | `cpp/security/unbounded-buffer` | `review-cpp/security/unbounded-buffer` |
| `jvm-insecure-deserialization` | `jvm/security/insecure-deserialization` | `review-jvm/security/insecure-deserialization` |
| `rust-unsafe-safety-rationale` | `rust/security/unsafe-without-safety` | `review-rust/security/unsafe-without-safety` |
| `actions-write-all-permissions` | `shell/security/actions-write-all` | `review-shell/security/actions-write-all` |
| `dockerfile-user` | `repo/security/docker-root-user` | `review-repo/security/docker-root-user` |
| `unpinned-action` | `shell/security/actions-unpinned-uses` | `review-shell/security/actions-unpinned-uses` |

Core-only in Phase 8.5 (kept active, with a reason):

| Built-in rule | Reason it stays |
| :--- | :--- |
| `code-slop` | Family rule spans languages plus file-level findings the app slop rules do not use. |
| `insecure-tls-verification` | Also covers Python, JavaScript and TypeScript, which have no app owner. |
| `sql-injection` | Also covers PHP, Java, C# and JavaScript SQL sinks. |
| `dangerous-eval` | Also covers languages without an app owner, such as PHP, Java, C# and Ruby. |
| `unsafe-deserialization` | Also covers PHP, JavaScript, C# and Java loaders. |
| `cross-site-scripting` | Also covers Vue, Svelte and inline template syntax; the TS app does not run template-syntax checks. |
| `debug-leftover` | Also covers Go, JavaScript and TypeScript debug output. |
| `command-injection` | Also covers Go, Python, JavaScript, C# and PHP command execution. |
| `ssrf` | Also covers Python, JavaScript and TypeScript URL fetches. |
| `hardcoded-credential` | Generic secret rule scans every language; the repo app only claims repository files. |
| `exposed-secret` | Generic secret rule scans every language; the repo app only claims repository files. |
| `high-entropy-secret` | Generic entropy rule scans every language; the repo app only claims repository files. |
| `iac-exposure` | Generic IaC pattern scans any file; the repo app only claims Terraform and YAML. |
| `jvm-coroutine-leak` | The app matches only GlobalScope launches; the built-in also matches Executor thread pools. |
| `actions-script-injection` | The app scans `run:` blocks; the built-in also scans `actions/github-script` `script:` blocks. |
| `dockerfile-remote-add` | The app matches only `ADD` with a URL; the built-in also matches `RUN git clone`. |
| `pipe-to-shell` | The app skips workflow files and does not check the `curl -k` variant. |

Each retired name is in `internal/review/retired.go`. `DefaultRules` filters that
map; `AllRules` keeps the rule buildable so the differential test still checks
it. The ownership allowlist rejects an unknown state, a retired row that is
still registered, a core-only row with no reason, and a retired name with no
row. The differential test also fails when a retired name has no retired row.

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

At `bc38667` the registry was not a complete mirror of app metadata. Phase 8.2
closed the drift:

- `review-repo` advertised `.yml` and `.yaml` in its manifest/`Describe` while
  `internal/apps/registry.json` listed only `.env`, `.tf`, and `.tfvars`. The
  registry now lists all five extensions. Because `review-repo` is optional,
  `apps doctor` did not flag this before; the new parity check does.
- `RegistryEntry` now records `file_patterns` as well as extensions, so the
  `review-shell` Dockerfile/workflow claims and the `review-repo` patterns are in
  the registry.
- `apps doctor` now checks registry parity in both directions, manifest versus
  `Describe` rule sets, rule ID shape, and duplicate rule IDs across apps.
- `RegistryExemptions` in `internal/apps/parity.go` is the only way to keep a
  manifest claim out of the registry. Every entry needs a written reason, and
  `TestRegistryExemptionsHaveReasons` fails when an entry is stale. The list is
  empty today.
- The conformance test now asserts that the manifest rule set equals the
  `Describe` rule set for each app, not only name, version and one rule.

## Phase 8.2 enforcement

| Exit check | Where it is enforced |
| :--- | :--- |
| `go test ./internal/apps -run 'Parity\|Registry\|Ownership'` passes | `internal/apps/parity_test.go`, `internal/apps/ownership_test.go` |
| `apps doctor` fails on injected parity or registry drift | `TestRunAppsDoctorFailsOnInjectedDrift` |
| The docs table lists one owner per rule | `TestOwnershipTableMatchesDocs` |
| No duplicate rule ID exists across apps | `TestOwnershipRuleIDsAreUnique`, `CheckParity`, `apps doctor` |
| Every registry exemption has a written reason | `TestRegistryExemptionsHaveReasons` |

`internal/apps/ownership_test.go` holds the built-in overlap allowlist. Each row
names a built-in rule, its app owner, and a retirement state. The test fails when
a built-in rule has the same name as an app rule slug and has no row, or when a
row names a rule that no longer exists.

Limits of this enforcement:

- Semantic overlaps with different names, such as `sql-injection` and
  `go/security/sql-string-concat`, are hand-written rows. No test can infer them.
  The Phase 8.4 fixtures proved them, and Phase 8.5 retired the built-ins that
  passed.
- The manifest/`Describe` rule-set check in `TestLanguageAppsConformance` runs
  on Windows too: the `//go:build !windows` tag is gone and checked binaries get
  an `.exe` suffix.
- `apps doctor` compares installed apps with the manifests built into the CLI.
  A stale app binary therefore fails doctor, and the message asks for a rebuild
  or an upgrade.

## Phase 8.3 route ownership

| Exit check | Where it is enforced |
| :--- | :--- |
| A route table test fails when a path has two owners without an allowlist entry | `TestRouteOwnershipTable` in `internal/apps/route_ownership_test.go`; `TestRouteOwnershipTableRejectsInjectedOverlap` proves a new second owner and a missing reason both fail |
| The overlap fixture shows one finding per defect | `TestRouteOverlapFixturesReportEachDefectOnce` over `internal/apps/testdata/route-overlap` |
| No workflow or container rule family is silently dropped | The same test expands every allowlisted family and fails when a rule has neither a fixture finding nor an exemption with a written reason; `TestRouteOwnershipTable` fails when one family is listed under two apps |
| The decision is written in the inventory | "Routing overlap" above, and this section |

The route allowlist is a test table, not a production check: `apps doctor` does
not compare routing claims with it.

Limits of this enforcement:

- `shell/bug/cd-without-exit` anchors on a line that starts with `cd`. A shell
  line in a Dockerfile starts with `RUN`, so the rule cannot match. The family
  table lists it as exempt with that reason. `shell/bug/unquoted-var-expansion`
  can match `RUN cp $VAR`, so the fixture covers it.
- A rule can only fire on a path when the file content passes its gate.
  `repo/security/k8s-privileged` is the only gated rule on a contested path, and
  the fixture covers it. `review-shell` slop rules are gated to `.sh`, `.bash`
  and `.zsh` files, so they are not families on these paths.
- The family table is hand-written. A new rule in both apps for the same defect
  under different IDs is not detected, because no test can infer that the two
  rules mean the same thing. The fixture is the evidence that the current sets
  stay disjoint.
- The fixture calls `apps.Route` and then both apps in process. It does not
  build the app binaries; `TestLanguageAppsConformance` covers the binary path.
- The fixtures hold deliberate defects, so `.m3tal-review-policy.json` disables
  the rules that must fire on `internal/apps/testdata/route-overlap/**`. This
  keeps the repo review gate green without hiding a real defect.

## Phase 8.4 rule fixtures

Layout:

```
internal/apps/testdata/rules/<app>/<bug|security|slop>/<slug>/
    positive.<suffix>
    negative.<suffix>
```

`TestRuleFixtures` walks the tree, maps the path to a rule ID, and runs the
owning app in process. The positive file must make that rule fire. The negative
file must not. No app binary is built, so the suite runs on Linux, macOS and
Windows. The suffix selects the path the app sees: `go`, `ts`, `py`, `sh`, `rs`,
`c`, `cpp`, `java`, `kt` and `dart` give `fixture.<suffix>`. The special suffixes
`Dockerfile`, `workflow.yml`, `workflow.yaml`, `env`, `package.json`,
`requirements.txt` and `tf` give the paths that file-pattern rules need.

Two rules need more than a file:

- `go/bug/vet-diagnostic` runs in a temporary Go module with `go.mod`, and the
test calls the app in `audit` mode so `go vet` runs. It needs the Go toolchain.
- `ts/bug/eslint-diagnostic`, `py/bug/ruff-diagnostic`,
  `py/security/ruff-security` and `rust/bug/clippy-diagnostic` call external
tools. The test puts a deterministic stub for `eslint`, `ruff` or `cargo` on
  `PATH`. This proves that the wrapper maps tool output to the rule. It does not
test the third-party tool.

Evidence:

| Exit check | Where it is enforced |
| :--- | :--- |
| 100% of declared rules have a positive and a negative fixture | `TestRuleFixtureCoverage` prints owned / declared / with fixtures and fails when a declared rule has no fixture |
| Conformance asserts every declared rule | Rule firing moved to `TestRuleFixtures`; conformance keeps the binary handshake and manifest/`Describe` equality |
| A coverage test fails below 100% | `TestRuleFixtureCoverage` |
| Windows is covered, or the limit is documented | The `!windows` build tag is removed; the suite is in-process and cross-platform |
| No rule is removed to make the count pass | `TestRuleFixtureCoverage` fails on an undeclared or missing rule, and no rule was removed |

Negative controls: `TestRuleFixtureCoverageRejectsMissingPair` proves a missing
fixture fails, `TestRuleFixtureRunnerRejectsNonFiringPositive` proves a positive
fixture that does not fire fails, and `TestRuleFixtureRunnerRejectsFiringNegative`
proves a negative fixture that fires fails.

Limits:

- The wrapper fixtures test the app's parsing and mapping code with stubbed
tools, not the real eslint, ruff or cargo clippy.
- A fixture proves that a rule can fire once. It is not a fuzz or boundary test.
- `go/bug/vet-diagnostic` and the wrapper rules need tools on `PATH`; the Go
toolchain is present in CI, and the stubs are created by the test.

## Phase 8.6 Fix evidence

| App | Success case | Refusal case |
| :--- | :--- | :--- |
| `review-go` | `TestRunFix`, `TestRunFixMultilineBoolCompare` | existing refusal paths |
| `review-repo` | `TestRunFixGHAMissingPermissions` | `TestRunFixRefusesUnsupportedRule` |
| `review-shell` | `TestRunFixQuotesUnquotedVars` | `TestRunFixRefusesUnsupportedRule` |

The success cases call the real `Run` path to get findings, then call `Fix`, and
validate the output with `protocol.ValidateFixOutput`. The refusal cases use a
finding the app does not fix and require zero patches.

The app inventory marks `fix (tested)` only for these three apps. The other six
apps do not advertise `fix`.

## Phase 8.5 retirement and differential parity

`TestDifferentialParity` builds a one-file unified diff from each app fixture and
runs the built-in rule on it. It runs the owning app in process on the same
content. It compares finding presence by file and line, not message text, and
emits one result per overlap row.

A row can retire only when every app owner fires on the positive fixture, is
silent on the negative fixture, the built-in is silent on the negative, and each
built-in finding line also appears in the app findings. `app-only` is accepted:
the app detects the defect even when the built-in regex does not.

| Exit check | Where it is enforced |
| :--- | :--- |
| Every retired rule has a passing differential case | `TestDifferentialParity`; a retired row without parity fails |
| No duplicate built-in remains for a fully covered file scope | The retired set in `internal/review/retired.go`; `TestOwnershipLegacyOverlapAllowlist` fails when a retired name is still registered or a retired name has no row |
| Core-only entries are explicit with a reason | The core-only table above and `internal/apps/ownership_test.go` |
| Severity and identity change is explained | `docs/migration-phase8.md` |
| No rule is deleted without a fixture and a docs row | Rule sources stay; only registration changes; the fixture and table row stay |

Evidence: `TestDifferentialParity` covers 49 built-in/app pairs across all 23
rows, including the route corpus. Every row has an app fixture, so app firing
behavior cannot drift silently; the core-only rows stay in the same test.

Limits:

- The corpus is one positive and one negative fixture per app rule. It proves
  parity on those cases, not on every input.
- A core-only row is a scope decision, not a proof of equivalence. Its reason is
  in the table above.
- Retired rules remain in `review.AllRules`. `list-rules`, `review` and `audit`
  use `DefaultRules`, so they no longer show or run the retired IDs.

## Phase 8.7 gate and generated report

`make phase8-check` (or `bash scripts/phase8-check.sh`) runs the Phase 8
suites in one gate:

| Step | Command |
| :--- | :--- |
| Registry, ownership and parity | `go test -run 'Parity|Registry|Ownership' ./internal/apps` |
| Route ownership | `go test -run 'Route' ./internal/apps` |
| Per-rule fixtures and coverage | `go test -run 'TestRuleFixtures$|TestRuleFixtureCoverage$|TestRuleFixture.*Rejects' ./internal/apps` |
| Differential parity | `go test -run 'TestDifferentialParity' ./internal/apps` |
| Build every app | `go build` of the nine `./cmd/m3tal-review-*` packages |

The CI workflow has a `Phase 8 gate` job with the Ubuntu, macOS and Windows
matrix. It runs for every pull request and for `main`. A cancelled macOS job can
be re-run when its log shows that no step ran.

The ownership and coverage blocks above are generated by
`TestOwnershipTableMatchesDocs`; rerun it with `-update-ownership-doc`. The
coverage block prints the app, declared-rule and fixture totals, the registered
built-in count, the retired count and the core-only count. The hand-typed app
rule and built-in counts were removed.

Negative control: the gate runs `TestRuleFixtures`.
`TestRuleFixtureRunnerRejectsNonFiringPositive` and
`TestRuleFixtureRunnerRejectsFiringNegative` prove that a fixture which does not
fire, or a negative fixture that does fire, makes that test fail. A bad fixture
therefore fails the gate.

Limits:

- The gate is focused on Phase 8. The CI `Test & Build` job still runs the full
  suite on all three OS.
- The gate needs the Go toolchain for `go/bug/vet-diagnostic`; the wrapper rules
  use the deterministic stubs from Phase 8.4.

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
- Registry drift at `bc38667`: only `review-repo` `.yml`/`.yaml`. Phase 8.2 fixed
  it: `registry.json` now lists all five `review-repo` extensions and the file
  patterns of both `review-repo` and `review-shell`.
- Manifest/`Describe` parity is still exact for all nine apps.
- The `review-repo` / `review-shell` route overlap is resolved in 8.3: both
  claims stay, and each rule family on a contested path has one owner.
- Phase 8.3 added the first fixture tree under `internal/apps`:
  `testdata/route-overlap`. It is not a per-rule case, so the direct-reference
  counts do not change.
- Phase 8.6 added direct Fix tests for `review-repo` and `review-shell`.
  `review-repo` and `review-shell` each have a patch case and a refusal case;
  `review-go` has two patch cases.
- Phase 8.5 retired the built-in duplicates that passed differential parity and
  kept the wider-scope rules core-only with reasons. The JVM deserialization app
  rule now reports the `readObject` sink line, which matches the retired
  built-in line, and it stays silent when an `ObjectInputFilter` is set.
- Phase 8.7 added the Phase 8 gate, the three-OS CI job, and generated coverage
  counts that replace the hand-typed numbers.
- Phase 8.4 added `testdata/rules` with 74 positive/negative pairs, moved rule
  assertions out of the conformance test, and removed its Windows build tag.
  The direct-reference counts still describe hand-written tests only.

## Phase 8.2 implications

1. ~~Add an ownership assertion: manifest rules == `Describe` rules, rule IDs
   are globally unique, and each app's declared extensions are represented in
   the registry or explicitly exempt.~~ Done in #229.
2. ~~Resolve `review-repo`/`review-shell` route overlap and decide whether each
   workflow/Dockerfile concern has one owner or intentionally split rules.~~
   Done in #236: both claims stay, and each rule family has one owner.
3. Retire built-in language rules only after differential fixtures show the app
   reports the same defect with a stable, documented identity (8.5).
4. ~~Add per-rule fixtures for the 41 rules with no direct reference, starting
   with security and C/C++/JVM/Rust rules that currently depend only on smoke
   tests.~~ Done in #228: every declared rule has a positive and a negative
   fixture.
5. ~~Add direct Fix fixtures for `review-repo` and `review-shell`.~~ Done in
   #231: `review-repo` and `review-shell` each have a patch case and a refusal
   case.
6. Keep legacy-only rules until their app equivalents exist; do not delete broad
   built-in security/slop coverage as part of a Go-only migration.
