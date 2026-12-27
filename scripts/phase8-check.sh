#!/usr/bin/env bash
# Phase 8 gate: registry, ownership, routing, per-rule fixtures, coverage,
# differential parity, and a build of every app command.
set -euo pipefail
cd "$(dirname "$0")/.."

echo "== Phase 8: registry, ownership and parity =="
go test -count=1 -run 'Parity|Registry|Ownership' ./internal/apps

echo "== Phase 8: route ownership =="
go test -count=1 -run 'Route' ./internal/apps

echo "== Phase 8: per-rule fixtures and coverage =="
go test -count=1 -run 'TestRuleFixtures$|TestRuleFixtureCoverage$|TestRuleFixture.*Rejects' ./internal/apps

echo "== Phase 8: differential parity =="
go test -count=1 -run 'TestDifferentialParity' ./internal/apps

echo "== Phase 8: build the ten app commands =="
go build ./cmd/m3tal-review-cpp ./cmd/m3tal-review-dart ./cmd/m3tal-review-go \
  ./cmd/m3tal-review-jvm ./cmd/m3tal-review-python ./cmd/m3tal-review-repo \
  ./cmd/m3tal-review-rust ./cmd/m3tal-review-shell ./cmd/m3tal-review-sql ./cmd/m3tal-review-ts

echo "phase8-check: ok"
