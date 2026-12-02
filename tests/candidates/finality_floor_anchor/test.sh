#!/bin/sh
set -eu
test -z "$(/usr/local/go/bin/gofmt -l /workspace/internal/finalityflooranchor)"
/usr/local/go/bin/go test -race -cover ./internal/finalityflooranchor
