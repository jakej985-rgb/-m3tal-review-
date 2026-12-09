# Phase 8 rule migration

Phase 8.5 removed six built-in rule IDs from the registered rule set. The rules
still exist in source and in `review.AllRules`, but `DefaultRules` does not
register them. `list-rules`, `review`, `audit` and saved-report rule lists no
longer show them.

## Replacements

| Removed built-in rule | Replacement app rule | Area |
| :--- | :--- | :--- |
| `cpp-unbounded-buffer` | `cpp/security/unbounded-buffer` | C/C++ buffer |
| `jvm-insecure-deserialization` | `jvm/security/insecure-deserialization` | JVM deserialization |
| `rust-unsafe-safety-rationale` | `rust/security/unsafe-without-safety` | Rust unsafe rationale |
| `actions-write-all-permissions` | `shell/security/actions-write-all` | Actions permissions |
| `dockerfile-user` | `repo/security/docker-root-user` | Dockerfile user |
| `unpinned-action` | `shell/security/actions-unpinned-uses` | Actions pinning |

Each replacement covers the same defect on the same file and line in the
differential corpus. The app owner's severity is used; `list-rules` shows the
current value for each ID.

## What changes for users

- Saved reports and dashboards that group by the removed IDs stop matching. The
  replacement ID is in the table above.
- A suppression or policy entry that names a removed ID no longer suppresses the
  defect. Point the entry at the replacement ID.
- For the six retired rules, a review no longer reports one defect twice when the
  built-in and the app owner both fired on it. The 17 core-only rules still
  overlap by design.

## Why there is no deprecation window

The plan chose one migration note. The retired rules were duplicate detectors,
so keeping both for a release would keep two findings for one defect. Pin the
previous release if you need the old IDs for a transition period.

## Not removed

Seventeen rows stay active as core-only rules because their language or file
scope is wider than the app owner's. Examples: `sql-injection` also covers PHP,
Java, C# and JavaScript; `debug-leftover` also covers Go and JavaScript; the
three committed-secret rules scan every language; `pipe-to-shell` also covers
workflow files the shell app skips. The reasons are in
`docs/analyzer-ownership-inventory.md` and in `internal/apps/ownership_test.go`.

The rule sources are not deleted. `review.AllRules` still returns every rule,
and `internal/apps/TestDifferentialParity` keeps a check on each retired rule
and on every core-only row.
