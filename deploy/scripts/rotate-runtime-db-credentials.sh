#!/usr/bin/env bash
set -Eeuo pipefail

repo_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
compose_file="$repo_dir/docker-compose.yml"
env_file="${W2CPAY_ENV_FILE:-$repo_dir/.env}"
lock_dir="$repo_dir/deploy/state/runtime-db-credential-rotation.lock"
confirmation="${W2CPAY_DB_ROTATE_CONFIRM:-}"

[[ "$confirmation" == "ROTATE_RUNTIME_DATABASE_CREDENTIALS" ]] || {
  echo "Set W2CPAY_DB_ROTATE_CONFIRM=ROTATE_RUNTIME_DATABASE_CREDENTIALS" >&2
  exit 2
}

for command_name in docker openssl awk; do
  command -v "$command_name" >/dev/null 2>&1 || {
    echo "$command_name is required" >&2
    exit 1
  }
done

mkdir -p "$repo_dir/deploy/state"
if ! mkdir "$lock_dir" 2>/dev/null; then
  echo "Another rotation may be active: $lock_dir" >&2
  echo "Remove this lock only after confirming no rotation process is running." >&2
  exit 1
fi
printf '%s\n' "$$" > "$lock_dir/pid"
release_rotation_lock() {
  rm -f -- "$lock_dir/pid"
  rmdir -- "$lock_dir" 2>/dev/null || true
}
trap release_rotation_lock EXIT

umask 077
compose=(docker compose --file "$compose_file")
[[ -r "$env_file" ]] && compose+=(--env-file "$env_file")

config_value() {
  local key="$1"
  local fallback="$2"
  local value="${!key-}"

  if [[ -z "$value" && -r "$env_file" ]]; then
    value="$(
      awk -v wanted="$key" '
        index($0, wanted "=") == 1 {
          value = substr($0, length(wanted) + 2)
        }
        END { print value }
      ' "$env_file"
    )"
    value="${value%$'\r'}"
    if [[ "$value" == \"*\" && "$value" == *\" ]]; then
      value="${value:1:${#value}-2}"
    elif [[ "$value" == \'*\' && "$value" == *\' ]]; then
      value="${value:1:${#value}-2}"
    fi
  fi

  printf '%s' "${value:-$fallback}"
}

absolute_path() {
  local candidate="$1"
  case "$candidate" in
    /* | [A-Za-z]:[\\/]*)
      printf '%s' "$candidate"
      ;;
    *)
      printf '%s' "$repo_dir/${candidate#./}"
      ;;
  esac
}

roles=(api auth worker watcher rate_ingestor matcher reconciler readonly backup)
login_names=(
  w2cpay_api_login
  w2cpay_auth_login
  w2cpay_worker_login
  w2cpay_watcher_login
  w2cpay_rate_ingestor_login
  w2cpay_matcher_login
  w2cpay_reconciler_login
  w2cpay_readonly_login
  w2cpay_backup_login
)
password_keys=(
  W2CPAY_DATABASE_API_PASSWORD_FILE
  W2CPAY_DATABASE_AUTH_PASSWORD_FILE
  W2CPAY_DATABASE_WORKER_PASSWORD_FILE
  W2CPAY_DATABASE_WATCHER_PASSWORD_FILE
  W2CPAY_DATABASE_RATE_INGESTOR_PASSWORD_FILE
  W2CPAY_DATABASE_MATCHER_PASSWORD_FILE
  W2CPAY_DATABASE_RECONCILER_PASSWORD_FILE
  W2CPAY_DATABASE_READONLY_PASSWORD_FILE
  W2CPAY_DATABASE_BACKUP_PASSWORD_FILE
)
url_keys=(
  W2CPAY_DATABASE_API_URL_FILE
  W2CPAY_DATABASE_AUTH_URL_FILE
  W2CPAY_DATABASE_WORKER_URL_FILE
  W2CPAY_DATABASE_WATCHER_URL_FILE
  W2CPAY_DATABASE_RATE_INGESTOR_URL_FILE
  W2CPAY_DATABASE_MATCHER_URL_FILE
  W2CPAY_DATABASE_RECONCILER_URL_FILE
  W2CPAY_DATABASE_READONLY_URL_FILE
  W2CPAY_DATABASE_BACKUP_URL_FILE
)

password_files=()
url_files=()
next_password_files=()
next_url_files=()
old_password_files=()
old_url_files=()
rotation_id="$(date -u +%Y%m%dT%H%M%SZ)-$$"

for index in "${!roles[@]}"; do
  role="${roles[$index]}"
  password_key="${password_keys[$index]}"
  url_key="${url_keys[$index]}"
  password_file="$(absolute_path "$(config_value "$password_key" "./deploy/secrets/database_${role}_password")")"
  url_file="$(absolute_path "$(config_value "$url_key" "./deploy/secrets/database_${role}_url")")"

  for current_file in "$password_file" "$url_file"; do
    [[ -f "$current_file" && ! -L "$current_file" && -r "$current_file" ]] || {
      echo "Credential target must be a readable regular file (not a symlink): $current_file" >&2
      exit 1
    }
    [[ -w "$current_file" && -w "$(dirname -- "$current_file")" ]] || {
      echo "Credential target and its directory must be writable: $current_file" >&2
      exit 1
    }
  done

  password_files+=("$password_file")
  url_files+=("$url_file")
  next_password_files+=("${password_file}.rotate.${rotation_id}.next")
  next_url_files+=("${url_file}.rotate.${rotation_id}.next")
  old_password_files+=("${password_file}.rotate.${rotation_id}.old")
  old_url_files+=("${url_file}.rotate.${rotation_id}.old")
done

cleanup_staging() {
  local path
  for path in \
    "${next_password_files[@]}" "${next_url_files[@]}" \
    "${old_password_files[@]}" "${old_url_files[@]}"; do
    rm -f -- "$path"
  done
}
trap 'cleanup_staging; release_rotation_lock' EXIT

for index in "${!roles[@]}"; do
  current_url="$(tr -d '\r\n' < "${url_files[$index]}")"
  expected_prefix="postgres://${login_names[$index]}:"
  case "$current_url" in
    "$expected_prefix"*'@'*)
      url_suffix="${current_url#*@}"
      ;;
    *)
      echo "Unexpected DSN format or login in ${url_files[$index]}" >&2
      cleanup_staging
      exit 1
      ;;
  esac

  new_password="$(openssl rand -hex 32)"
  printf '%s\n' "$new_password" > "${next_password_files[$index]}"
  printf 'postgres://%s:%s@%s\n' \
    "${login_names[$index]}" "$new_password" "$url_suffix" \
    > "${next_url_files[$index]}"
  chmod 0600 "${next_password_files[$index]}" "${next_url_files[$index]}"
  cp -p -- "${password_files[$index]}" "${old_password_files[$index]}"
  cp -p -- "${url_files[$index]}" "${old_url_files[$index]}"
  chmod 0600 "${old_password_files[$index]}" "${old_url_files[$index]}"
  unset current_url url_suffix new_password
done

provision_with_passwords() {
  local source_kind="$1"
  local -n selected_files="$source_kind"
  local overrides=()
  local index
  for index in "${!password_keys[@]}"; do
    overrides+=("${password_keys[$index]}=${selected_files[$index]}")
  done
  env "${overrides[@]}" \
    "${compose[@]}" run --rm --no-deps provision-runtime-logins
}

publish_files() {
  local index
  for index in "${!roles[@]}"; do
    mv -f -- "${next_password_files[$index]}" "${password_files[$index]}"
    chmod 0600 "${password_files[$index]}"
    mv -f -- "${next_url_files[$index]}" "${url_files[$index]}"
    chmod 0600 "${url_files[$index]}"
  done
}

restore_old_files() {
  local index
  for index in "${!roles[@]}"; do
    if [[ -f "${old_password_files[$index]}" ]]; then
      cp -p -- "${old_password_files[$index]}" "${password_files[$index]}"
      chmod 0600 "${password_files[$index]}"
    fi
    if [[ -f "${old_url_files[$index]}" ]]; then
      cp -p -- "${old_url_files[$index]}" "${url_files[$index]}"
      chmod 0600 "${url_files[$index]}"
    fi
  done
}

wait_for_runtime_health() {
  local deadline=$((SECONDS + 150))
  local service container_id state health

  while (( SECONDS < deadline )); do
    all_healthy=true
    for service in api worker watcher rate-ingestor matcher reconciler; do
      container_id="$("${compose[@]}" ps -q "$service")"
      if [[ -z "$container_id" ]]; then
        all_healthy=false
        break
      fi
      state="$(docker inspect --format '{{.State.Status}}' "$container_id")"
      health="$(docker inspect --format '{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}' "$container_id")"
      if [[ "$state" != "running" || "$health" != "healthy" ]]; then
        all_healthy=false
        break
      fi
    done
    [[ "$all_healthy" == true ]] && return 0
    sleep 3
  done
  return 1
}

runtime_stopped=false
database_switched=false
files_published=false
rollback_failed=false

rollback_rotation() {
  local original_status="$1"
  trap - EXIT INT TERM
  set +e

  if [[ "$runtime_stopped" == true || "$database_switched" == true || "$files_published" == true ]]; then
    echo "Rotation did not complete; restoring the prior credential generation." >&2
    "${compose[@]}" stop api worker watcher rate-ingestor matcher reconciler >/dev/null 2>&1
    runtime_stopped=true

    if ! provision_with_passwords old_password_files; then
      rollback_failed=true
      echo "CRITICAL: database rollback failed; API, Worker, Watcher, Rate Ingestor, Matcher, and Reconciler remain stopped." >&2
    fi

    restore_old_files

    if [[ "$rollback_failed" == false ]]; then
      if ! "${compose[@]}" up -d --no-deps --force-recreate api worker watcher rate-ingestor matcher reconciler; then
        rollback_failed=true
        echo "CRITICAL: old credentials were restored but runtime services could not restart." >&2
      elif ! wait_for_runtime_health; then
        rollback_failed=true
        echo "CRITICAL: rollback services did not become healthy and remain stopped." >&2
        "${compose[@]}" stop api worker watcher rate-ingestor matcher reconciler >/dev/null 2>&1
      fi
    fi
  fi

  if [[ "$rollback_failed" == true ]]; then
    echo "Recovery copies are retained with suffix .rotate.${rotation_id}.old/.next." >&2
    echo "Resolve database connectivity, reprovision from the .old files, then recreate runtime services." >&2
  else
    cleanup_staging
  fi
  release_rotation_lock
  exit "$original_status"
}

trap 'rollback_rotation $?' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

running_services="$("${compose[@]}" ps --status running --services)"
grep -qx postgres <<<"$running_services" || {
  echo "PostgreSQL must be running before credential rotation." >&2
  exit 1
}
for service in api worker watcher rate-ingestor matcher reconciler; do
  grep -qx "$service" <<<"$running_services" || {
    echo "$service must be running before credential rotation." >&2
    exit 1
  }
done

echo "Stopping API, Worker, Watcher, Rate Ingestor, Matcher, and Reconciler for a fail-closed credential cutover."
"${compose[@]}" stop api worker watcher rate-ingestor matcher reconciler
runtime_stopped=true

# The SQL provisioner runs all password changes in one PostgreSQL transaction.
database_switched=true
provision_with_passwords next_password_files

if [[ "${W2CPAY_DB_ROTATE_TEST_FAIL_AFTER_PROVISION:-0}" == "1" ]]; then
  echo "Intentional test failure after staged database provisioning." >&2
  exit 97
fi

# Each rename is atomic on its target filesystem. No runtime process is reading
# the bundle while these eighteen password/DSN files are published.
publish_files
files_published=true

"${compose[@]}" up -d --no-deps --force-recreate api worker watcher rate-ingestor matcher reconciler
wait_for_runtime_health || {
  echo "Rotated runtime services did not become healthy in time." >&2
  exit 1
}

trap - EXIT INT TERM
cleanup_staging
release_rotation_lock

echo "Runtime database credentials rotated as one maintenance cutover."
echo "API, Worker, Watcher, Rate Ingestor, Matcher, and Reconciler are healthy on the new credential generation."
