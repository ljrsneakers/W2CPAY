#!/bin/sh
set -eu
export PATH="/usr/local/go/bin:$PATH"
gofmt_check="$(gofmt -l internal/finalitycontrol cmd/finality-signed-control-verifier)"
test -z "$gofmt_check"
go test -race -cover ./internal/finalitycontrol ./cmd/finality-signed-control-verifier
go vet ./internal/finalitycontrol ./cmd/finality-signed-control-verifier

if grep -R -n -E 'database/sql|gorm|pgx|redis|asynq|paymentmatcher|webhook|outbox' internal/finalitycontrol; then
  echo 'forbidden production dependency in finalitycontrol' >&2
  exit 1
fi
if grep -R -n 'finalitycontrol' deploy docker-compose.yml 2>/dev/null; then
  echo 'finalitycontrol must not be wired into production deployment' >&2
  exit 1
fi
