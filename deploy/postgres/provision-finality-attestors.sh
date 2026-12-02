#!/bin/sh
set -eu
set +x

# Manifest format (one collector per line):
#   LOGIN_ROLE|GROUP_CODE|CONFIG_VERSION|file:/run/secrets/password
#   LOGIN_ROLE|GROUP_CODE|CONFIG_VERSION|env:SECRET_VARIABLE_NAME
#
# The manifest carries no plaintext secret.  Blank lines and lines beginning
# with "#" are ignored.  Every password is resolved in this process, passed to
# psql through its private COPY stdin data channel, and never written to a file,
# environment variable inherited by psql, command argument, or terminal.

cleanup() {
  unset PGPASSWORD W2CPAY_POSTGRES_PASSWORD
  unset spec_json secret_value postgres_password
}

trap cleanup 0
trap 'exit 1' HUP INT TERM

fail() {
  echo "$1" >&2
  exit 1
}

read_secret_file() {
  secret_path="$1"
  if [ ! -f "$secret_path" ] || [ ! -r "$secret_path" ]; then
    fail "Required secret is missing or unreadable: $secret_path"
  fi
  secret_value="$(tr -d '\r\n' < "$secret_path")"
  validate_secret "$secret_value"
  printf '%s' "$secret_value"
}

read_secret_environment() {
  secret_name="$1"
  case "$secret_name" in
    ''|*[!A-Z0-9_]*)
      fail "Secret environment variable names must use A-Z, 0-9, and underscore"
      ;;
  esac
  if ! secret_value="$(printenv "$secret_name" 2>/dev/null)"; then
    fail "Required secret environment variable is not set: $secret_name"
  fi
  validate_secret "$secret_value"
  printf '%s' "$secret_value"
}

validate_secret() {
  candidate="$1"
  if [ "${#candidate}" -lt 32 ] || [ "${#candidate}" -gt 128 ]; then
    fail "Database passwords must contain between 32 and 128 characters"
  fi
  case "$candidate" in
    *[!A-Za-z0-9._~-]*)
      fail "Database passwords must contain only URL-safe characters"
      ;;
  esac
}

sql_file="${W2CPAY_FINALITY_ATTESTOR_SQL:-/opt/w2cpay/provision-finality-attestors.sql}"
manifest_file="${W2CPAY_FINALITY_ATTESTOR_MANIFEST_FILE:-/run/secrets/finality_attestors.manifest}"

if [ ! -f "$sql_file" ] || [ ! -r "$sql_file" ]; then
  fail "Finality attestor SQL is missing or unreadable: $sql_file"
fi
if [ ! -f "$manifest_file" ] || [ ! -r "$manifest_file" ]; then
  fail "Finality attestor manifest is missing or unreadable: $manifest_file"
fi

if [ -n "${PGPASSWORD:-}" ]; then
  fail "PGPASSWORD must not be inherited; use the W2CPAY owner secret input"
fi
if [ -n "${W2CPAY_POSTGRES_PASSWORD:-}" ] &&
   [ -n "${W2CPAY_POSTGRES_PASSWORD_FILE:-}" ]; then
  fail "Set only one of W2CPAY_POSTGRES_PASSWORD or W2CPAY_POSTGRES_PASSWORD_FILE"
fi

if [ -n "${W2CPAY_POSTGRES_PASSWORD:-}" ]; then
  validate_secret "$W2CPAY_POSTGRES_PASSWORD"
  postgres_password="$W2CPAY_POSTGRES_PASSWORD"
else
  postgres_password="$(
    read_secret_file \
      "${W2CPAY_POSTGRES_PASSWORD_FILE:-/run/secrets/postgres_password}"
  )"
fi
unset W2CPAY_POSTGRES_PASSWORD

spec_json='['
separator=''
entry_count=0
secret_environment_names=''

while IFS='|' read -r login_role group_code config_version secret_source extra ||
  [ -n "${login_role}${group_code}${config_version}${secret_source}${extra}" ]; do
  login_role="$(printf '%s' "$login_role" | tr -d '\r')"
  group_code="$(printf '%s' "$group_code" | tr -d '\r')"
  config_version="$(printf '%s' "$config_version" | tr -d '\r')"
  secret_source="$(printf '%s' "$secret_source" | tr -d '\r')"
  extra="$(printf '%s' "$extra" | tr -d '\r')"

  case "$login_role" in
    '')
      if [ -n "$group_code$config_version$secret_source$extra" ]; then
        fail "Malformed finality attestor manifest line"
      fi
      continue
      ;;
    \#*)
      continue
      ;;
  esac

  if [ -n "$extra" ]; then
    fail "Finality attestor manifest entries must contain exactly four fields"
  fi
  case "$login_role" in
    w2cpay_finality_*_login) ;;
    *) fail "Invalid finality attestor LOGIN role name" ;;
  esac
  if [ "${#login_role}" -gt 63 ]; then
    fail "Finality attestor LOGIN role names must fit PostgreSQL name"
  fi
  if ! printf '%s\n' "$login_role" |
    grep -Eq '^w2cpay_finality_[a-z0-9_]{1,48}_login$'; then
    fail "Invalid finality attestor LOGIN role name"
  fi
  if ! printf '%s\n' "$group_code" |
    grep -Eq '^[A-Z0-9][A-Z0-9_.:-]{1,39}$'; then
    fail "Invalid finality provider group code"
  fi
  case "$config_version" in
    ''|*[!0-9]*|0) fail "Provider group config version must be positive" ;;
  esac
  if [ "${#config_version}" -gt 9 ]; then
    fail "Provider group config version is too large"
  fi

  case "$secret_source" in
    file:*)
      secret_path="${secret_source#file:}"
      if [ -z "$secret_path" ]; then
        fail "A finality attestor password file path is required"
      fi
      secret_value="$(read_secret_file "$secret_path")"
      ;;
    env:*)
      secret_name="${secret_source#env:}"
      secret_value="$(read_secret_environment "$secret_name")"
      secret_environment_names="$secret_environment_names $secret_name"
      ;;
    *)
      fail "Password sources must use file:/path or env:VARIABLE"
      ;;
  esac

  if [ "$secret_value" = "$postgres_password" ]; then
    fail "A finality attestor password must differ from the PostgreSQL owner password"
  fi

  spec_json="${spec_json}${separator}{\"login_role_name\":\"${login_role}\",\"group_code\":\"${group_code}\",\"provider_group_config_version\":${config_version},\"password\":\"${secret_value}\"}"
  separator=','
  entry_count=$((entry_count + 1))
  unset secret_value
done < "$manifest_file"

if [ "$entry_count" -lt 2 ] || [ "$entry_count" -gt 32 ]; then
  fail "The finality attestor manifest must contain between 2 and 32 entries"
fi

spec_json="${spec_json}]"
if [ "${#spec_json}" -gt 65536 ]; then
  fail "The finality attestor manifest is too large"
fi

# Do not forward individually named secret variables to psql.
for secret_name in $secret_environment_names; do
  unset "$secret_name"
done
unset secret_environment_names secret_name secret_path secret_source

export PGPASSWORD="$postgres_password"
unset postgres_password

printf '%s\n' "$spec_json" |
  psql -X --set=ON_ERROR_STOP=1 --file="$sql_file"
unset spec_json

echo "Finality attestor database LOGIN principals provisioned."
