#!/bin/sh
set -eu
/usr/local/go/bin/go test -race -cover ./cmd/finality-trust-floor-operator
