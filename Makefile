.PHONY: build build-apps test vet fmt bench bench-audit bench-jobs lint check phase8-check release release-all checksums sbom verify-reproducible clean audit audit-sec audit-slop

BUILD_FLAGS = -trimpath -ldflags="-s -w -buildid="
APP_CMDS = m3tal-review-cpp m3tal-review-dart m3tal-review-go m3tal-review-jvm m3tal-review-python m3tal-review-repo m3tal-review-rust m3tal-review-shell m3tal-review-sql m3tal-review-ts

build:
	CGO_ENABLED=0 go build $(BUILD_FLAGS) -o m3tal-review ./cmd/m3tal-review

build-apps:
	@set -e; for cmd in $(APP_CMDS); do \
		CGO_ENABLED=0 go build $(BUILD_FLAGS) -o $$cmd ./cmd/$$cmd; \
	done

test:
	go test -race ./...

vet:
	go vet ./...

fmt:
	gofmt -l -w .

bench:
	go test ./internal/review/ -run XXX -bench . -benchtime 1s

bench-audit:
	go test ./internal/benchmark/ -run XXX -bench BenchmarkAudit -benchmem

# Sweep audit --jobs settings (default, 1, 2, 4, half the cores) on a real repo and
# report wall time and peak CPU. Override with JOBS_SWEEP_REPS=5 JOBS_SWEEP_REPO=/path.
JOBS_SWEEP_REPS ?= 3
JOBS_SWEEP_REPO ?= .

bench-jobs:
	@./scripts/bench-jobs.sh "$(JOBS_SWEEP_REPO)" "$(JOBS_SWEEP_REPS)"

check: fmt vet build test

phase8-check:
	bash scripts/phase8-check.sh

audit:
	go run ./cmd/m3tal-review audit

audit-sec:
	go run ./cmd/m3tal-review audit --profile fast

audit-slop:
	go run ./cmd/m3tal-review audit --with-slop

clean:
	rm -rf dist/

release: clean
	mkdir -p dist
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
		go build $(BUILD_FLAGS) -o dist/m3tal-review-linux-amd64 ./cmd/m3tal-review
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 \
		go build $(BUILD_FLAGS) -o dist/m3tal-review-linux-arm64 ./cmd/m3tal-review
	CGO_ENABLED=0 GOOS=darwin GOARCH=amd64 \
		go build $(BUILD_FLAGS) -o dist/m3tal-review-darwin-amd64 ./cmd/m3tal-review
	CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 \
		go build $(BUILD_FLAGS) -o dist/m3tal-review-darwin-arm64 ./cmd/m3tal-review
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 \
		go build $(BUILD_FLAGS) -o dist/m3tal-review-windows-amd64.exe ./cmd/m3tal-review

release-all: release
	@set -e; for cmd in $(APP_CMDS); do \
		CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build $(BUILD_FLAGS) -o dist/$$cmd-linux-amd64 ./cmd/$$cmd; \
		CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build $(BUILD_FLAGS) -o dist/$$cmd-linux-arm64 ./cmd/$$cmd; \
		CGO_ENABLED=0 GOOS=darwin GOARCH=amd64 go build $(BUILD_FLAGS) -o dist/$$cmd-darwin-amd64 ./cmd/$$cmd; \
		CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build $(BUILD_FLAGS) -o dist/$$cmd-darwin-arm64 ./cmd/$$cmd; \
		CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build $(BUILD_FLAGS) -o dist/$$cmd-windows-amd64.exe ./cmd/$$cmd; \
	done

checksums:
	@if ! ls dist/m3tal-review-* >/dev/null 2>&1; then $(MAKE) release; fi
	cd dist && sha256sum m3tal-review* > checksums.txt

sbom:
	mkdir -p dist
	go list -m -json all > dist/sbom.json

verify-reproducible:
	@mkdir -p /tmp/m3tal-repro
	@CGO_ENABLED=0 go build $(BUILD_FLAGS) -o /tmp/m3tal-repro/b1 ./cmd/m3tal-review
	@CGO_ENABLED=0 go build $(BUILD_FLAGS) -o /tmp/m3tal-repro/b2 ./cmd/m3tal-review
	@H1=$$(sha256sum /tmp/m3tal-repro/b1 | cut -d' ' -f1); \
	H2=$$(sha256sum /tmp/m3tal-repro/b2 | cut -d' ' -f1); \
	rm -rf /tmp/m3tal-repro; \
	if [ "$$H1" = "$$H2" ]; then \
		echo "Reproducible build verified: SHA256 $$H1"; \
	else \
		echo "ERROR: Build hashes differ: $$H1 vs $$H2"; exit 1; \
	fi
