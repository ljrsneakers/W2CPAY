#!/bin/sh
set -eu
set +x

cleanup() {
  unset PGPASSWORD
  unset W2CPAY_DB_FA_ADMISSION_PASSWORD
  unset W2CPAY_DB_FA_FENCE_CONSUMPTION_PASSWORD
  unset W2CPAY_DB_FA_EXACT_PAID_WORKFLOW_PASSWORD
  unset secret_value
}
trap cleanup 0
trap 'exit 1' HUP INT TERM

fail() {
  echo "$1" >&2
  exit 1
}

read_secret() {
  secret_path="$1"
  if [ ! -f "$secret_path" ] || [ ! -r "$secret_path" ]; then
    fail "Required secret is missing or unreadable: $secret_path"
  fi
  secret_value="$(tr -d '\r\n' < "$secret_path")"
  if [ "${#secret_value}" -lt 32 ] || [ "${#secret_value}" -gt 128 ]; then
    fail "Database passwords must contain between 32 and 128 characters"
  fi
  case "$secret_value" in
    *[!A-Za-z0-9._~-]*)
      fail "Database passwords must contain only URL-safe characters"
      ;;
  esac
  printf '%s' "$secret_value"
}

sql_file="${W2CPAY_FA_EXACT_PAID_LOGIN_SQL:-/opt/w2cpay/provision-finality-exact-paid-logins.sql}"
if [ ! -f "$sql_file" ] || [ ! -r "$sql_file" ]; then
  fail "Finality exact-paid LOGIN SQL is missing or unreadable: $sql_file"
fi
if [ -n "${PGPASSWORD:-}" ]; then
  fail "PGPASSWORD must not be inherited; use the PostgreSQL owner secret file"
fi

export PGPASSWORD
PGPASSWORD="$(read_secret "${W2CPAY_POSTGRES_PASSWORD_FILE:-/run/secrets/postgres_password}")"
export W2CPAY_DB_FA_ADMISSION_PASSWORD
W2CPAY_DB_FA_ADMISSION_PASSWORD="$(read_secret "${W2CPAY_DATABASE_FA_ADMISSION_PASSWORD_FILE:-/run/secrets/database_fa_admission_password}")"
export W2CPAY_DB_FA_FENCE_CONSUMPTION_PASSWORD
W2CPAY_DB_FA_FENCE_CONSUMPTION_PASSWORD="$(read_secret "${W2CPAY_DATABASE_FA_FENCE_CONSUMPTION_PASSWORD_FILE:-/run/secrets/database_fa_fence_consumption_password}")"
export W2CPAY_DB_FA_EXACT_PAID_WORKFLOW_PASSWORD
W2CPAY_DB_FA_EXACT_PAID_WORKFLOW_PASSWORD="$(read_secret "${W2CPAY_DATABASE_FA_EXACT_PAID_WORKFLOW_PASSWORD_FILE:-/run/secrets/database_fa_exact_paid_workflow_password}")"

if [ "$W2CPAY_DB_FA_ADMISSION_PASSWORD" = "$PGPASSWORD" ] ||
   [ "$W2CPAY_DB_FA_FENCE_CONSUMPTION_PASSWORD" = "$PGPASSWORD" ] ||
   [ "$W2CPAY_DB_FA_EXACT_PAID_WORKFLOW_PASSWORD" = "$PGPASSWORD" ]; then
  fail "A finality exact-paid password must differ from the PostgreSQL owner password"
fi

psql -X --set=ON_ERROR_STOP=1 --file="$sql_file"

echo "Finality exact-paid database LOGIN principals provisioned for Schema57."

