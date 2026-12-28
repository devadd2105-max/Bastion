#!/usr/bin/env bash
# The whole test suite from a clean build:
#   1. unit and integration tests (no root)
#   2. kernel tests of the XDP program, and live end-to-end tests (root)
#   3. a short fuzzing round
#
# Step 2 runs on this machine if it is root and the kernel allows bpf().
# With USE_VM=1 it runs in a throwaway QEMU guest instead (scripts/vm-test.sh).
set -euo pipefail
cd "$(dirname "$0")/.."
export GOFLAGS=-p=${JOBS:-2}
pkgs="./cmd/... ./internal/..."

echo "### clean build"
make clean >/dev/null
go clean -testcache
make build
go vet $pkgs
test -z "$(gofmt -l cmd internal)" || { echo "gofmt needed"; exit 1; }

echo "### 1. unit and integration tests"
# shellcheck disable=SC2086
go test -count=1 -v $pkgs >build/unit.log 2>&1 || { tail -40 build/unit.log; exit 1; }
grep -E '^(ok|FAIL)' build/unit.log
echo "passed=$(grep -c -- '--- PASS' build/unit.log) failed=$(grep -c -- '--- FAIL' build/unit.log || true) skipped=$(grep -c -- '--- SKIP' build/unit.log || true)"

echo "### 2. kernel and live tests"
go test -c -o build/xdp.test ./internal/xdp
live='(cd internal/xdp && BASTION_REQUIRE_BPF=1 ../../build/xdp.test -test.v -test.count=1) && python3 -B tests/e2e.py'
if [ "${USE_VM:-0}" = 1 ]; then
	scripts/vm-test.sh "$live"
elif [ "$(id -u)" = 0 ]; then
	bash -c "$live"
else
	echo "SKIPPED: needs root (or USE_VM=1)"
fi

echo "### 3. fuzzing (${FUZZTIME:-15s} per target)"
FUZZTIME=${FUZZTIME:-15s} scripts/fuzz.sh >build/fuzz.log 2>&1 || { tail -40 build/fuzz.log; exit 1; }
grep -E '^(==|ok|FAIL)' build/fuzz.log | paste - - | awk '{print $2, $3}'
echo "### all steps finished"
