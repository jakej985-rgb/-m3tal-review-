# Phase 8 rule migration

Phase 8.5 removed ten built-in rule IDs from the registered rule set. The rules
still exist in source and in `review.AllRules`, but `DefaultRules` does not
register them. `list-rules`, `review`, `audit` and saved-report rule lists no
longer show them.

## Replacements

| Removed built-in rule | Replacement app rule | Area |
| :--- | :--- | :--- |
| `cpp-unbounded-buffer` | `cpp/security/unbounded-buffer` | C/C++ buffer |
| `jvm-coroutine-leak` | `jvm/bug/coroutine-global-scope` | JVM coroutine leak |
| `jvm-insecure-deserialization` | `jvm/security/insecure-deserialization` | JVM deserialization |
| `rust-unsafe-safety-rationale` | `rust/security/unsafe-without-safety` | Rust unsafe rationale |
| `actions-script-injection` | `repo/security/gha-script-injection` | Actions injection |
| `actions-write-all-permissions` | `shell/security/actions-write-all` | Actions permissions |
| `dockerfile-user` | `repo/security/docker-root-user` | Dockerfile user |
| `dockerfile-remote-add` | `repo/security/docker-remote-add` | Dockerfile remote ADD |
| `unpinned-action` | `shell/security/actions-unpinned-uses` | Actions pinning |
| `pipe-to-shell` | `shell/security/pipe-to-shell` | Remote script pipe |

The replacement carries the same defect class and the app owner's severity. The
app rule can report a different severity than the built-in did; `list-rules`
shows the current value for each ID.

## What changes for users

- Saved reports and dashboards that group by the removed IDs stop matching. The
  replacement ID is in the table above.
- A suppression or policy entry that names a removed ID no longer suppresses the
  defect. Point the entry at the replacement ID.
- The finding counts for a review can change by one per defect, not more: the
  differential test requires the app owner to fire on every case the built-in
  fired on, at the same file and line.

## Why there is no deprecation window

The plan chose one migration note. The retired rules were duplicate detectors,
so keeping both for a release would keep two findings for one defect. Pin the
previous release if you need the old IDs for a transition period.

## Not removed

Thirteen rows stay active as core-only rules because their language or file scope
is wider than the app owner's. Examples: `sql-injection` also covers PHP, Java,
C# and JavaScript; `debug-leftover` also covers Go and JavaScript; the three
committed-secret rules scan every language. The reasons are in
`docs/analyzer-ownership-inventory.md` and in `internal/apps/ownership_test.go`.

The rule sources are not deleted. `review.AllRules` still returns every rule, and
`internal/apps/TestDifferentialParity` keeps a check on each retired rule.
