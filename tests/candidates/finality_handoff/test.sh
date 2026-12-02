#!/bin/sh
set -eu
test -z "$(/usr/local/go/bin/gofmt -l /workspace/internal/finalityhandoff)"
/usr/local/go/bin/go test -race -cover ./internal/finalityhandoff
