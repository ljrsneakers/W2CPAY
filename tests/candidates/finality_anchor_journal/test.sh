#!/bin/sh
set -eu
test -z "$(/usr/local/go/bin/gofmt -l /workspace/internal/finalityanchorjournal)"
/usr/local/go/bin/go test -race -cover ./internal/finalityanchorjournal
