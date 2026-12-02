#!/bin/sh
set -eu

minimum_coverage=80.0
for package in ./internal/finalitytrust ./internal/finalitytrustfloor; do
	profile="/tmp/$(printf '%s' "$package" | tr '/.' '__')-coverage.out"
	/usr/local/go/bin/go test -count=1 -race -covermode=atomic -coverprofile="$profile" "$package"
	total=$(/usr/local/go/bin/go tool cover -func="$profile" | awk '/^total:/ {gsub(/%/, "", $3); print $3}')
	if [ -z "$total" ]; then
		echo "coverage total missing for $package" >&2
		exit 1
	fi
	awk -v package="$package" -v total="$total" -v minimum="$minimum_coverage" 'BEGIN {
		if ((total + 0) < (minimum + 0)) {
			printf "coverage gate failed for %s: %.1f%% < %.1f%%\n", package, total, minimum > "/dev/stderr"
			exit 1
		}
		printf "coverage gate passed for %s: %.1f%% >= %.1f%%\n", package, total, minimum
	}'
done
