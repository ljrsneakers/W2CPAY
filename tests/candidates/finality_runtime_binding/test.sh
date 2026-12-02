#!/bin/sh
set -eu
export PATH="/usr/local/go/bin:$PATH"
test -z "$(gofmt -l internal/finalityruntime cmd/finality-runtime-binding-verifier)"
go test -race -cover ./internal/finalityruntime ./cmd/finality-runtime-binding-verifier
go vet ./internal/finalityruntime ./cmd/finality-runtime-binding-verifier
if grep -R -n -E 'database/sql|gorm|pgx|redis|asynq|paymentmatcher|webhook|outbox' internal/finalityruntime;then exit 1;fi
if grep -R -n -E 'finalityruntime|finality-runtime' deploy docker-compose.yml 2>/dev/null;then exit 1;fi
