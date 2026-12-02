#!/bin/sh
set -eu

cd /workspace

unformatted="$(gofmt -l \
  internal/finalityadmission/*.go \
  internal/finalitylive/*.go \
  internal/finalitynetwork/*.go \
  cmd/finality-network-provenance-verifier/*.go)"
if [ -n "$unformatted" ]; then
  printf '%s\n' "$unformatted" >&2
  exit 1
fi

go vet \
  ./internal/finalityadmission \
  ./internal/finalitylive \
  ./internal/finalitynetwork \
  ./cmd/finality-network-provenance-verifier

go test -count=1 -race \
  ./internal/finalityadmission \
  ./internal/finalitylive \
  ./internal/finalitynetwork \
  ./cmd/finality-network-provenance-verifier

unexpected_imports="$(grep -R -l --include='*.go' \
  'internal/finalitynetwork' cmd internal 2>/dev/null | \
  grep -v '^cmd/finality-network-provenance-verifier/' || true)"
if [ -n "$unexpected_imports" ]; then
  printf '%s\n' "$unexpected_imports" >&2
  exit 1
fi

if grep -R -E -i -l \
  'finality-network-provenance|finality_network_provenance|finalitynetwork' \
  deploy docker-compose.yml docker-compose.yaml 2>/dev/null | grep -q .; then
  printf '%s\n' 'Stage 2b1 candidate is wired into deployment configuration' >&2
  exit 1
fi

grep -Eq 'ReleaseSchemaMax[[:space:]]+uint[[:space:]]*=[[:space:]]*54' \
  internal/platform/migration/migration.go
if find migrations -maxdepth 1 -type f -name '000056*' | grep -q .; then
  printf '%s\n' 'production migration 000056 is forbidden' >&2
  exit 1
fi

printf '%s\n' 'finality_network_provenance_candidate=PASS'
printf '%s\n' 'FINALITY_NETWORK_PROVENANCE_CANDIDATE_OK|1'
printf '%s\n' 'H1_STAGE2B1_BOUNDARY|production_import=ABSENT|compose_admission=ABSENT|database_import=ABSENT|payment_transition=ABSENT'
printf '%s\n' 'H1_STAGE2B1_LIMIT|routing_observers=1|beneficial_owner_proof=ABSENT'
printf '%s\n' 'H1_REMAINING|second_routing_observer=ABSENT|controller_evidence=ABSENT|backend_identity=ABSENT|collector_session=ABSENT|protected_runner_pins=ABSENT|origin_auth=ABSENT|durable_replay=ABSENT|stage3_atomic_admission=ABSENT'
printf '%s\n' 'H1_STATUS=OPEN'
printf '%s\n' 'SCHEMA_MAX=54'
