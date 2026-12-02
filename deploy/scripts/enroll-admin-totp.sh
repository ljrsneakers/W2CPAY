#!/usr/bin/env bash
set -Eeuo pipefail

if [[ ! -t 0 || ! -t 1 || ! -t 2 ]]; then
  echo "A local interactive terminal is required for TOTP enrollment." >&2
  exit 2
fi

repo_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
env_file="${W2CPAY_ENV_FILE:-$repo_dir/.env}"
compose=(docker compose --file "$repo_dir/docker-compose.yml")
[[ -r "$env_file" ]] && compose+=(--env-file "$env_file")

exec "${compose[@]}" --profile tools run --rm init-admin \
  enroll-initial-admin-totp
