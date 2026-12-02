#!/bin/sh
set -eu
test -z "$(/usr/local/go/bin/gofmt -l /workspace/internal/finalityanchorclient)"
/usr/local/go/bin/go test -race -cover ./internal/finalityanchorclient
