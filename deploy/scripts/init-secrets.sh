#!/usr/bin/env sh
set -eu

repo_dir="$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)"
secret_dir="${W2CPAY_SECRET_DIR:-$repo_dir/deploy/secrets}"
postgres_db="${W2CPAY_POSTGRES_DB:-w2cpay}"
postgres_owner="${W2CPAY_POSTGRES_USER:-w2cpay_owner}"

command -v openssl >/dev/null 2>&1 || {
  echo "openssl is required" >&2
  exit 1
}

mkdir -p "$secret_dir"
chmod 0700 "$secret_dir"
umask 077

generate_hex() {
  openssl rand -hex "$1"
}

write_once() {
  destination="$1"
  value="$2"
  if [ -e "$destination" ]; then
    echo "keep  ${destination#$repo_dir/}"
    return
  fi
  printf '%s\n' "$value" > "$destination"
  chmod 0600 "$destination"
  echo "write ${destination#$repo_dir/}"
}

ensure_password() {
  destination="$1"
  if [ ! -e "$destination" ]; then
    write_once "$destination" "$(generate_hex 32)"
  fi
}

postgres_password_file="$secret_dir/postgres_password"
api_password_file="$secret_dir/database_api_password"
auth_password_file="$secret_dir/database_auth_password"
bootstrap_password_file="$secret_dir/database_bootstrap_password"
worker_password_file="$secret_dir/database_worker_password"
rate_ingestor_password_file="$secret_dir/database_rate_ingestor_password"
matcher_password_file="$secret_dir/database_matcher_password"
reconciler_password_file="$secret_dir/database_reconciler_password"
watcher_password_file="$secret_dir/database_watcher_password"
readonly_password_file="$secret_dir/database_readonly_password"
backup_password_file="$secret_dir/database_backup_password"
fa_admission_password_file="$secret_dir/database_fa_admission_password"
fa_fence_password_file="$secret_dir/database_fa_fence_consumption_password"
fa_exact_paid_password_file="$secret_dir/database_fa_exact_paid_workflow_password"

ensure_password "$postgres_password_file"
ensure_password "$api_password_file"
ensure_password "$auth_password_file"
ensure_password "$bootstrap_password_file"
ensure_password "$worker_password_file"
ensure_password "$rate_ingestor_password_file"
ensure_password "$matcher_password_file"
ensure_password "$reconciler_password_file"
ensure_password "$watcher_password_file"
ensure_password "$readonly_password_file"
ensure_password "$backup_password_file"
ensure_password "$fa_admission_password_file"
ensure_password "$fa_fence_password_file"
ensure_password "$fa_exact_paid_password_file"

postgres_password="$(tr -d '\r\n' < "$postgres_password_file")"
api_password="$(tr -d '\r\n' < "$api_password_file")"
auth_password="$(tr -d '\r\n' < "$auth_password_file")"
bootstrap_password="$(tr -d '\r\n' < "$bootstrap_password_file")"
worker_password="$(tr -d '\r\n' < "$worker_password_file")"
rate_ingestor_password="$(tr -d '\r\n' < "$rate_ingestor_password_file")"
matcher_password="$(tr -d '\r\n' < "$matcher_password_file")"
reconciler_password="$(tr -d '\r\n' < "$reconciler_password_file")"
watcher_password="$(tr -d '\r\n' < "$watcher_password_file")"
readonly_password="$(tr -d '\r\n' < "$readonly_password_file")"
backup_password="$(tr -d '\r\n' < "$backup_password_file")"
fa_admission_password="$(tr -d '\r\n' < "$fa_admission_password_file")"
fa_fence_password="$(tr -d '\r\n' < "$fa_fence_password_file")"
fa_exact_paid_password="$(tr -d '\r\n' < "$fa_exact_paid_password_file")"

write_once "$secret_dir/database_migrator_url" \
  "postgres://${postgres_owner}:${postgres_password}@postgres:5432/${postgres_db}?sslmode=disable"
write_once "$secret_dir/database_api_url" \
  "postgres://w2cpay_api_login:${api_password}@postgres:5432/${postgres_db}?sslmode=disable"
write_once "$secret_dir/database_auth_url" \
  "postgres://w2cpay_auth_login:${auth_password}@postgres:5432/${postgres_db}?sslmode=disable"
write_once "$secret_dir/database_bootstrap_url" \
  "postgres://w2cpay_bootstrap_login:${bootstrap_password}@postgres:5432/${postgres_db}?sslmode=disable"
write_once "$secret_dir/database_worker_url" \
  "postgres://w2cpay_worker_login:${worker_password}@postgres:5432/${postgres_db}?sslmode=disable"
write_once "$secret_dir/database_rate_ingestor_url" \
  "postgres://w2cpay_rate_ingestor_login:${rate_ingestor_password}@postgres:5432/${postgres_db}?sslmode=disable"
write_once "$secret_dir/database_matcher_url" \
  "postgres://w2cpay_matcher_login:${matcher_password}@postgres:5432/${postgres_db}?sslmode=disable"
write_once "$secret_dir/database_reconciler_url" \
  "postgres://w2cpay_reconciler_login:${reconciler_password}@postgres:5432/${postgres_db}?sslmode=disable"
write_once "$secret_dir/database_watcher_url" \
  "postgres://w2cpay_watcher_login:${watcher_password}@postgres:5432/${postgres_db}?sslmode=disable"
write_once "$secret_dir/database_readonly_url" \
  "postgres://w2cpay_readonly_login:${readonly_password}@postgres:5432/${postgres_db}?sslmode=disable"
write_once "$secret_dir/database_backup_url" \
  "postgres://w2cpay_backup_login:${backup_password}@postgres:5432/${postgres_db}?sslmode=disable"
write_once "$secret_dir/database_fa_admission_url" \
  "postgres://w2cpay_fa_admission_login:${fa_admission_password}@postgres:5432/${postgres_db}?sslmode=disable"
write_once "$secret_dir/database_fa_fence_consumption_url" \
  "postgres://w2cpay_fa_fence_consumption_login:${fa_fence_password}@postgres:5432/${postgres_db}?sslmode=disable"
write_once "$secret_dir/database_fa_exact_paid_workflow_url" \
  "postgres://w2cpay_fa_exact_paid_workflow_login:${fa_exact_paid_password}@postgres:5432/${postgres_db}?sslmode=disable"

write_once "$secret_dir/redis_addr" "redis:6379"
write_once "$secret_dir/redis_password" "$(generate_hex 32)"
write_once "$secret_dir/jwt_signing_key" "$(generate_hex 64)"
write_once "$secret_dir/auth_rate_limit_key" "$(generate_hex 32)"
write_once "$secret_dir/config_encryption_key" "$(generate_hex 32)"
write_once "$secret_dir/api_key_kek_keyring" "1=$(generate_hex 32)"
write_once "$secret_dir/backup_passphrase" "$(generate_hex 32)"
write_once "$secret_dir/admin_password" "$(generate_hex 16)"
signing_private="$secret_dir/backup_signing_private.pem"
signing_public="$secret_dir/backup_signing_public.pem"
if [ ! -e "$signing_private" ] && [ ! -e "$signing_public" ]; then
  openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out "$signing_private" >/dev/null 2>&1
  chmod 0600 "$signing_private"
  openssl pkey -in "$signing_private" -pubout -out "$signing_public" >/dev/null 2>&1
  chmod 0644 "$signing_public"
  echo "write ${signing_private#$repo_dir/}"
  echo "write ${signing_public#$repo_dir/}"
elif [ -r "$signing_private" ] && [ ! -e "$signing_public" ]; then
  openssl pkey -in "$signing_private" -pubout -out "$signing_public" >/dev/null 2>&1
  chmod 0644 "$signing_public"
  echo "write ${signing_public#$repo_dir/}"
elif [ ! -r "$signing_private" ]; then
  echo "WARNING: signing private key is absent; this host can verify but cannot create backups" >&2
fi

unset postgres_password api_password auth_password bootstrap_password worker_password
unset rate_ingestor_password matcher_password reconciler_password watcher_password
unset readonly_password backup_password
unset fa_admission_password fa_fence_password fa_exact_paid_password
echo "Secret initialization complete. Back up these files through an encrypted channel."
