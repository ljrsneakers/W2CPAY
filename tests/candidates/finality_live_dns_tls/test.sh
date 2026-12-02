#!/bin/sh
set -eu

cd /workspace

unformatted="$(gofmt -l \
  internal/finalityadmission/*.go \
  internal/finalitylive/*.go \
  cmd/finality-admission-verifier/*.go \
  cmd/finality-live-dns-tls-verifier/*.go)"
if [ -n "$unformatted" ]; then
  printf '%s\n' "$unformatted" >&2
  exit 1
fi

go vet \
  ./internal/finalityadmission \
  ./internal/finalitylive \
  ./cmd/finality-admission-verifier \
  ./cmd/finality-live-dns-tls-verifier

go test -count=1 -race \
  ./internal/finalityadmission \
  ./internal/finalitylive \
  ./cmd/finality-admission-verifier \
  ./cmd/finality-live-dns-tls-verifier

unexpected_imports="$(grep -R -l --include='*.go' \
  'internal/finalitylive' cmd internal 2>/dev/null | \
  grep -v '^cmd/finality-live-dns-tls-verifier/' | \
  grep -v '^internal/finalitynetwork/' || true)"
if [ -n "$unexpected_imports" ]; then
  printf '%s\n' "$unexpected_imports" >&2
  exit 1
fi

if grep -R -E -i -l \
  'finality-live-dns-tls|finality_live_dns_tls|finalitylive' \
  deploy docker-compose.yml docker-compose.yaml 2>/dev/null | grep -q .; then
  printf '%s\n' 'Stage 2a candidate is wired into deployment configuration' >&2
  exit 1
fi

grep -Eq 'ReleaseSchemaMax[[:space:]]+uint[[:space:]]*=[[:space:]]*54' \
  internal/platform/migration/migration.go
if find migrations -maxdepth 1 -type f -name '000056*' | grep -q .; then
  printf '%s\n' 'production migration 000056 is forbidden' >&2
  exit 1
fi

printf '%s\n' 'finality_live_dns_tls_candidate=PASS'
printf '%s\n' 'FINALITY_LIVE_DNS_TLS_CANDIDATE_OK|1'
printf '%s\n' 'H1_STAGE2A_BOUNDARY|production_import=ABSENT|compose_admission=ABSENT|database_import=ABSENT|payment_transition=ABSENT'
printf '%s\n' 'H1_REMAINING|asn_rpki=ABSENT|controller_evidence=ABSENT|collector_session=ABSENT|protected_runner_pins=ABSENT|origin_auth=ABSENT|durable_replay=ABSENT|stage3_atomic_admission=ABSENT'
printf '%s\n' 'H1_STATUS=OPEN'
printf '%s\n' 'SCHEMA_MAX=54'
