#!/bin/sh
set -eu

cd /workspace

unformatted="$(gofmt -l \
  internal/finalityanchorartifact/*.go \
  internal/finalityanchorworkflow/*.go \
  internal/finalityanchoroperatorclient/*.go \
  internal/finalityanchorlocaloperator/*.go \
  cmd/finality-anchor-recovery-candidate/*.go \
  cmd/finality-trust-floor-operator/*.go \
  tests/finalityv5fixture/*.go)"
if [ -n "$unformatted" ]; then
  printf 'gofmt required:\n%s\n' "$unformatted" >&2
  exit 1
fi

mkdir -p /tmp/go-build /tmp/home /tmp/test-bin
go build -trimpath -buildvcs=false \
  -o /tmp/test-bin/finality-trust-floor-operator \
  ./cmd/finality-trust-floor-operator
go build -trimpath -buildvcs=false \
  -o /tmp/test-bin/finality-anchor-recovery-candidate \
  ./cmd/finality-anchor-recovery-candidate

export W2CPAY_RELEASE_FLOOR_OPERATOR=/tmp/test-bin/finality-trust-floor-operator

coverage_gate() {
  package="$1"
  profile_name="$2"
  required="$3"
  profile="/tmp/${profile_name}.cover"

  go test -race -count=1 -covermode=atomic -coverpkg="$package" \
    -coverprofile="$profile" "$package"
  total="$(go tool cover -func="$profile" | awk '/^total:/ {gsub(/%/, "", $3); print $3}')"
  awk -v package="$package" -v total="$total" -v required="$required" 'BEGIN {
    if (total == "" || total + 0 < required + 0) {
      printf "coverage gate failed: %s total=%s%% required=%s%%\n", package, total, required > "/dev/stderr"
      exit 1
    }
  }'
  printf 'coverage_gate package=%s total=%s%% required=%s%% status=PASS\n' \
    "$package" "$total" "$required"
}

coverage_gate ./internal/finalityanchorartifact finalityanchorartifact 80
coverage_gate ./internal/finalityanchorworkflow finalityanchorworkflow 80
coverage_gate ./internal/finalityanchoroperatorclient finalityanchoroperatorclient 80
coverage_gate ./internal/finalityanchorlocaloperator finalityanchorlocaloperator 80
coverage_gate ./cmd/finality-anchor-recovery-candidate finality-anchor-recovery-candidate 80
coverage_gate ./cmd/finality-trust-floor-operator finality-trust-floor-operator 80
