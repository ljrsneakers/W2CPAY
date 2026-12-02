#!/bin/sh
set -eu
/usr/local/go/bin/go test -race -cover ./internal/finalitytrust ./internal/finalitytrustfloor ./cmd/finality-trust-distribution-verifier
