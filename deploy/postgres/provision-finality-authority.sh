#!/bin/sh
set -eu
set +x

cleanup() {
  unset PGPASSWORD
}
trap cleanup 0
trap 'exit 1' HUP INT TERM

read_owner_secret() {
  secret_path="$1"
  if [ ! -f "$secret_path" ] || [ ! -r "$secret_path" ]; then
    echo "Required PostgreSQL owner secret is missing or unreadable: $secret_path" >&2
    exit 1
  fi
  secret_value="$(tr -d '\r\n' < "$secret_path")"
  if [ "${#secret_value}" -lt 32 ] || [ "${#secret_value}" -gt 128 ]; then
    echo "PostgreSQL owner password must contain between 32 and 128 characters" >&2
    exit 1
  fi
  case "$secret_value" in
    *[!A-Za-z0-9._~-]*)
      echo "PostgreSQL owner password must contain only URL-safe characters" >&2
      exit 1
      ;;
  esac
  printf '%s' "$secret_value"
}

sql_file="${W2CPAY_FA_PROVISION_SQL:-/opt/w2cpay/provision-finality-authority.sql}"
if [ ! -f "$sql_file" ] || [ ! -r "$sql_file" ]; then
  echo "Finality authority binding SQL is missing or unreadable: $sql_file" >&2
  exit 1
fi
if [ -n "${PGPASSWORD:-}" ]; then
  echo "PGPASSWORD must not be inherited; use the PostgreSQL owner secret file" >&2
  exit 1
fi
if [ -z "${W2CPAY_FA_PRINCIPAL_ID:-}" ] || [ -z "${W2CPAY_FA_BUSINESS_ROOT_ID:-}" ]; then
  echo "W2CPAY_FA_PRINCIPAL_ID and W2CPAY_FA_BUSINESS_ROOT_ID are required" >&2
  exit 1
fi

export PGPASSWORD
PGPASSWORD="$(read_owner_secret "${W2CPAY_POSTGRES_PASSWORD_FILE:-/run/secrets/postgres_password}")"
export W2CPAY_FA_PRINCIPAL_ID W2CPAY_FA_BUSINESS_ROOT_ID

psql -X --set=ON_ERROR_STOP=1 --file="$sql_file"

echo "Finality authority principal and business-root bindings provisioned for Schema56."
