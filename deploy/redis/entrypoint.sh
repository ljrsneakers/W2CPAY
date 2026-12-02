#!/bin/sh
set -eu

secret_file="${W2CPAY_REDIS_PASSWORD_FILE:-/run/secrets/redis_password}"
if [ ! -r "$secret_file" ]; then
  echo "Redis password file is missing or unreadable: $secret_file" >&2
  exit 1
fi

password="$(tr -d '\r\n' < "$secret_file")"
case "$password" in
  *[!A-Za-z0-9._~-]*|'')
    echo "Redis password must contain only URL-safe characters" >&2
    exit 1
    ;;
esac

if [ "${#password}" -lt 32 ]; then
  echo "Redis password must be at least 32 characters" >&2
  exit 1
fi

umask 077
runtime_config=/tmp/w2cpay-redis.conf
{
  printf '%s\n' 'bind 0.0.0.0'
  printf '%s\n' 'protected-mode yes'
  printf '%s\n' 'port 6379'
  printf '%s\n' 'appendonly yes'
  printf '%s\n' 'appendfsync everysec'
  printf '%s\n' 'dir /data'
  printf 'requirepass %s\n' "$password"
} > "$runtime_config"

unset password
exec redis-server "$runtime_config"

