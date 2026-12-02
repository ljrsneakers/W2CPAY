#!/bin/sh
set -eu
test -z "$(/usr/local/go/bin/gofmt -l /workspace/internal/finalityanchorrecovery /workspace/internal/finalityanchorclient)"
/usr/local/go/bin/go test -race -cover ./internal/finalityanchorrecovery ./internal/finalityanchorclient
