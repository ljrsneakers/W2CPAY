#!/bin/sh
set -eu

read_secret() {
  secret_path="$1"
  if [ ! -r "$secret_path" ]; then
    echo "Required secret is missing or unreadable: $secret_path" >&2
    exit 1
  fi
  secret_value="$(tr -d '\r\n' < "$secret_path")"
  if [ "${#secret_value}" -lt 32 ]; then
    echo "Database passwords must be at least 32 characters" >&2
    exit 1
  fi
  case "$secret_value" in
    *[!A-Za-z0-9._~-]*)
      echo "Database passwords must contain only URL-safe characters" >&2
      exit 1
      ;;
  esac
  printf '%s' "$secret_value"
}

sql_file="${W2CPAY_RUNTIME_LOGIN_SQL:-/opt/w2cpay/provision-runtime-logins.sql}"
if [ ! -r "$sql_file" ]; then
  echo "Runtime login SQL is missing or unreadable: $sql_file" >&2
  exit 1
fi

export PGPASSWORD
PGPASSWORD="$(read_secret "${W2CPAY_POSTGRES_PASSWORD_FILE:-/run/secrets/postgres_password}")"
export W2CPAY_DB_API_PASSWORD
W2CPAY_DB_API_PASSWORD="$(read_secret "${W2CPAY_DATABASE_API_PASSWORD_FILE:-/run/secrets/database_api_password}")"
export W2CPAY_DB_AUTH_PASSWORD
W2CPAY_DB_AUTH_PASSWORD="$(read_secret "${W2CPAY_DATABASE_AUTH_PASSWORD_FILE:-/run/secrets/database_auth_password}")"
export W2CPAY_DB_BOOTSTRAP_PASSWORD
W2CPAY_DB_BOOTSTRAP_PASSWORD="$(read_secret "${W2CPAY_DATABASE_BOOTSTRAP_PASSWORD_FILE:-/run/secrets/database_bootstrap_password}")"
export W2CPAY_DB_WORKER_PASSWORD
W2CPAY_DB_WORKER_PASSWORD="$(read_secret "${W2CPAY_DATABASE_WORKER_PASSWORD_FILE:-/run/secrets/database_worker_password}")"
export W2CPAY_DB_RATE_INGESTOR_PASSWORD
W2CPAY_DB_RATE_INGESTOR_PASSWORD="$(read_secret "${W2CPAY_DATABASE_RATE_INGESTOR_PASSWORD_FILE:-/run/secrets/database_rate_ingestor_password}")"
export W2CPAY_DB_MATCHER_PASSWORD
W2CPAY_DB_MATCHER_PASSWORD="$(read_secret "${W2CPAY_DATABASE_MATCHER_PASSWORD_FILE:-/run/secrets/database_matcher_password}")"
export W2CPAY_DB_RECONCILER_PASSWORD
W2CPAY_DB_RECONCILER_PASSWORD="$(read_secret "${W2CPAY_DATABASE_RECONCILER_PASSWORD_FILE:-/run/secrets/database_reconciler_password}")"
export W2CPAY_DB_WATCHER_PASSWORD
W2CPAY_DB_WATCHER_PASSWORD="$(read_secret "${W2CPAY_DATABASE_WATCHER_PASSWORD_FILE:-/run/secrets/database_watcher_password}")"
export W2CPAY_DB_READONLY_PASSWORD
W2CPAY_DB_READONLY_PASSWORD="$(read_secret "${W2CPAY_DATABASE_READONLY_PASSWORD_FILE:-/run/secrets/database_readonly_password}")"
export W2CPAY_DB_BACKUP_PASSWORD
W2CPAY_DB_BACKUP_PASSWORD="$(read_secret "${W2CPAY_DATABASE_BACKUP_PASSWORD_FILE:-/run/secrets/database_backup_password}")"

psql -X --set=ON_ERROR_STOP=1 --file="$sql_file"

unset PGPASSWORD W2CPAY_DB_API_PASSWORD W2CPAY_DB_AUTH_PASSWORD W2CPAY_DB_BOOTSTRAP_PASSWORD
unset W2CPAY_DB_WORKER_PASSWORD
unset W2CPAY_DB_RATE_INGESTOR_PASSWORD
unset W2CPAY_DB_MATCHER_PASSWORD
unset W2CPAY_DB_RECONCILER_PASSWORD
unset W2CPAY_DB_WATCHER_PASSWORD W2CPAY_DB_READONLY_PASSWORD W2CPAY_DB_BACKUP_PASSWORD
echo "Runtime database login principals provisioned."
