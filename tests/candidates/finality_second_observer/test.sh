#!/bin/sh
set -eu
export PATH="/usr/local/go/bin:$PATH"
test -z "$(gofmt -l internal/finalitysecondobserver cmd/finality-second-observer-verifier)"
go test -race -cover ./internal/finalitysecondobserver ./cmd/finality-second-observer-verifier
go vet ./internal/finalitysecondobserver ./cmd/finality-second-observer-verifier
if grep -R -n -E 'database/sql|gorm|pgx|redis|asynq|paymentmatcher|webhook|outbox' internal/finalitysecondobserver; then exit 1; fi
if grep -R -n 'finalitysecondobserver' deploy docker-compose.yml 2>/dev/null; then exit 1; fi
if grep -R -n -E 'finality-second-observer|second-routing-rpki' deploy docker-compose.yml 2>/dev/null; then exit 1; fi
