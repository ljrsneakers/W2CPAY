#!/bin/sh
set -eu

cd /workspace

unformatted="$(gofmt -l \
  internal/finalityadmission/*.go \
  cmd/finality-admission-verifier/*.go)"
if [ -n "$unformatted" ]; then
  printf '%s\n' "$unformatted" >&2
  exit 1
fi

go vet \
  ./internal/finalityadmission \
  ./cmd/finality-admission-verifier

go test -count=1 -race \
  ./internal/finalityadmission \
  ./cmd/finality-admission-verifier

grep -Eq 'ReleaseSchemaMax[[:space:]]+uint[[:space:]]*=[[:space:]]*54' \
  internal/platform/migration/migration.go
if find migrations -maxdepth 1 -type f -name '000056*' | grep -q .; then
  printf '%s\n' 'production migration 000056 is forbidden' >&2
  exit 1
fi

printf '%s\n' 'finality_external_verifier_candidate=PASS'
printf '%s\n' 'FINALITY_EXTERNAL_VERIFY_BUNDLE_CANDIDATE_OK|1'
printf '%s\n' 'H1_EXTERNAL_ADMISSION_UNSATISFIED|signature_verifier=OFFLINE_CANDIDATE_ONLY|live_deployment_gate=ABSENT|compose_admission=ABSENT|durable_replay=ABSENT|production_runner_pins=ABSENT'
printf '%s\n' 'H1_STATUS=OPEN'
printf '%s\n' 'SCHEMA_MAX=54'
