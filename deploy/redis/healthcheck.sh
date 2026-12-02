#!/bin/sh
set -eu

secret_file="${W2CPAY_REDIS_PASSWORD_FILE:-/run/secrets/redis_password}"
if [ ! -r "$secret_file" ]; then
  exit 1
fi

REDISCLI_AUTH="$(tr -d '\r\n' < "$secret_file")"
export REDISCLI_AUTH
exec redis-cli -h 127.0.0.1 -p 6379 ping

