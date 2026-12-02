#!/bin/sh
set -eu
export PATH="/usr/local/go/bin:$PATH"
test -z "$(gofmt -l internal/finalityegressnetwork cmd/finality-egress-network-verifier)"
go test -race -cover ./internal/finalityegressnetwork ./cmd/finality-egress-network-verifier
go vet ./internal/finalityegressnetwork ./cmd/finality-egress-network-verifier
if grep -R -n -E 'database/sql|gorm|pgx|redis|asynq|paymentmatcher|webhook|outbox' internal/finalityegressnetwork;then exit 1;fi
if grep -R -n -E 'internal/finalityegressnetwork|finality-egress-network-provenance' deploy docker-compose.yml 2>/dev/null;then exit 1;fi
