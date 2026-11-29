# Experimental subsystems

Packages in this directory compile cleanly and have unit tests, but no
non-test package imports them: they are not reachable from `cmd/m3tal-review`
and no CLI command uses them. They were implemented as R&D work and are
kept here so the package graph reflects that status.

| Package | Purpose | Would attach to |
| :--- | :--- | :--- |
| `arch` | Repository architecture graph, cache, and change-impact policy | audit coverage / PR context |
| `differential` | Differential verification of findings across runs | history and baseline comparison |
| `mutation` | Mutation-style test adequacy checks | test intelligence |
| `testintel` | Test discovery, association, coverage gaps, and suggestions | test-gap rules |

Documentation for these subsystems lives in `docs/experimental/`.
