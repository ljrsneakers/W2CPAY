#!/bin/sh
set -eu
export PATH="/usr/local/go/bin:$PATH"
test -z "$(gofmt -l internal/finalityegress cmd/finality-live-egress-verifier)"
go test -race -cover ./internal/finalityegress ./cmd/finality-live-egress-verifier
go vet ./internal/finalityegress ./cmd/finality-live-egress-verifier
if grep -R -n -E 'database/sql|gorm|pgx|redis|asynq|paymentmatcher|webhook|outbox' internal/finalityegress;then exit 1;fi
if grep -R -n -E 'internal/finalityegress|finality-live-egress|finality-egress-observer' deploy docker-compose.yml 2>/dev/null;then exit 1;fi
