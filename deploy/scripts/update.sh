#!/usr/bin/env bash
set -Eeuo pipefail

repo_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
env_file="${W2CPAY_ENV_FILE:-$repo_dir/.env}"
state_dir="$repo_dir/deploy/state"
update_mode="${W2CPAY_UPDATE_MODE:-build}"
compose=(docker compose --file "$repo_dir/docker-compose.yml")
[[ -r "$env_file" ]] && compose+=(--env-file "$env_file")
api_maintenance=0
auth_principals_quiesced=0
chain_principal_quiesced=0
update_lock_dir="$state_dir/.update.lock"
update_lock_identity=""
frozen_env_file=""
approved_rollback_state_file="$state_dir/approved-rollback-image.env"
approved_rollback_in_progress_file="$state_dir/approved-rollback-image.env.in-progress"
release_pinned=0
release_authority_id=""
approved_app_image_ref=""
approved_admin_web_image_ref=""
approved_checkout_web_image_ref=""
approved_nginx_image_ref=""
approved_app_image_id=""
approved_admin_web_image_id=""
approved_checkout_web_image_id=""
approved_nginx_image_id=""

release_compose() {
  if (( release_pinned )); then
    W2CPAY_IMAGE="$approved_app_image_ref" \
    W2CPAY_ADMIN_WEB_IMAGE="$approved_admin_web_image_ref" \
    W2CPAY_CHECKOUT_WEB_IMAGE="$approved_checkout_web_image_ref" \
    W2CPAY_NGINX_IMAGE="$approved_nginx_image_ref" \
    W2CPAY_RELEASE_AUTHORITY_ID="$release_authority_id" \
      "${compose[@]}" "$@"
    return
  fi

  W2CPAY_RELEASE_AUTHORITY_ID="${release_authority_id:-unmanaged}" \
    "${compose[@]}" "$@"
}

release_update_lock() {
  local current_identity

  [[ -n "$update_lock_identity" &&
     ! -L "$update_lock_dir" &&
     -d "$update_lock_dir" ]] || return 0
  current_identity="$(stat -c '%d:%i' -- "$update_lock_dir" 2>/dev/null || true)"
  [[ "$current_identity" == "$update_lock_identity" ]] || {
    echo "Refusing to release a replaced update lock directory." >&2
    return 1
  }
  if [[ -n "$frozen_env_file" &&
        ( -e "$frozen_env_file" || -L "$frozen_env_file" ) ]]; then
    [[ "$frozen_env_file" == "$update_lock_dir"/frozen-env.* &&
       -f "$frozen_env_file" &&
       ! -L "$frozen_env_file" ]] || {
      echo "Refusing to remove an unsafe frozen environment snapshot." >&2
      return 1
    }
    rm -f -- "$frozen_env_file"
  fi
  rmdir -- "$update_lock_dir"
}

report_failed_update() {
  local status=$?
  trap - ERR

  if (( api_maintenance )); then
    release_compose stop --timeout 30 api worker rate-ingestor watcher matcher reconciler \
      admin-web checkout-web nginx \
      >/dev/null 2>&1 || true
  fi

  if (( auth_principals_quiesced || chain_principal_quiesced )); then
    echo "Update failed while runtime database principals were being quiesced." >&2
    echo "All release containers remain stopped and the database is intentionally fail-closed." >&2
    echo "Inspect the failed migration before re-running runtime-login provisioning." >&2
  elif (( api_maintenance )); then
    echo "Update failed during the administrator authentication maintenance window." >&2
    echo "All release containers remain stopped; inspect migration, provisioning, and service logs." >&2
  fi
  exit "$status"
}

trap report_failed_update ERR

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

freeze_update_environment() {
  local source="$env_file"
  local source_identity
  local source_identity_after
  local source_mode
  local source_owner
  local descriptor_identity
  local source_hash
  local snapshot_hash
  local env_fd

  frozen_env_file="$(mktemp "$update_lock_dir/frozen-env.XXXXXX")"
  chmod 0600 "$frozen_env_file"

  if [[ -e "$source" || -L "$source" ]]; then
    [[ -f "$source" && ! -L "$source" && -r "$source" ]] || {
      echo "Update environment must be a readable ordinary file, not a symlink: $source" >&2
      return 1
    }
    source_owner="$(stat -c '%u' -- "$source")"
    [[ "$source_owner" == "$(id -u)" ]] || {
      echo "Update environment must be owned by the update user: $source" >&2
      return 1
    }
    source_mode="$(stat -c '%a' -- "$source")"
    [[ "$source_mode" =~ ^[0-7]{3,4}$ ]] || {
      echo "Update environment has a non-canonical mode: $source" >&2
      return 1
    }
    (( (0$source_mode & 0022) == 0 )) || {
      echo "Update environment must not be group- or world-writable: $source" >&2
      return 1
    }

    source_identity="$(stat -c '%d:%i' -- "$source")"
    exec {env_fd}<"$source"
    descriptor_identity="$(stat -Lc '%d:%i' -- "/proc/self/fd/$env_fd")"
    if [[ "$source_identity" != "$descriptor_identity" || -L "$source" ]]; then
      exec {env_fd}<&-
      echo "Update environment changed while it was being opened: $source" >&2
      return 1
    fi
    if ! cp -- "/proc/self/fd/$env_fd" "$frozen_env_file"; then
      exec {env_fd}<&-
      return 1
    fi
    snapshot_hash="$(sha256sum "$frozen_env_file" | awk '{print $1}')"
    source_hash="$(sha256sum "/proc/self/fd/$env_fd" | awk '{print $1}')"
    source_identity_after="$(stat -c '%d:%i' -- "$source" 2>/dev/null || true)"
    exec {env_fd}<&-
    if [[ "$snapshot_hash" != "$source_hash" ||
          "$source_identity_after" != "$source_identity" ||
          -L "$source" ]]; then
      echo "Update environment changed while it was being frozen: $source" >&2
      return 1
    fi
  fi

  # BusyBox and GNU cp differ when overwriting an existing mktemp target.
  # Reassert and verify the security mode instead of depending on cp semantics.
  chmod 0600 "$frozen_env_file"
  [[ -f "$frozen_env_file" &&
     ! -L "$frozen_env_file" &&
     "$(stat -c '%a' -- "$frozen_env_file")" == 600 ]] || {
    echo "Frozen update environment is not a safe mode-0600 ordinary file." >&2
    return 1
  }

  # --env-file suppresses later reads of the mutable project .env. Process
  # environment variables are inherited values and cannot be rewritten by a
  # child after this updater starts.
  env_file="$frozen_env_file"
  compose=(docker compose --file "$repo_dir/docker-compose.yml" --env-file "$env_file")
}

pinned_image_ref_matches() {
  local image_ref="$1"
  local approved_digest="$2"

  [[ "$image_ref" =~ ^[a-z0-9._:/-]+@sha256:[0-9a-f]{64}$ &&
     "$image_ref" == *"@$approved_digest" ]]
}

resolve_image_id() {
  local image_ref="$1"
  local image_id

  image_id="$(docker image inspect --format '{{.Id}}' "$image_ref")" || {
    echo "Approved release image is unavailable after pull: $image_ref" >&2
    return 1
  }
  [[ "$image_id" =~ ^sha256:[0-9a-f]{64}$ ]] || {
    echo "Docker returned a non-canonical image ID for $image_ref." >&2
    return 1
  }
  printf '%s' "$image_id"
}

verify_release_container() {
  local service="$1"
  local container="$2"
  local expected_image_id="$3"
  local actual_image_id
  local actual_authority_id

  actual_image_id="$(docker inspect --format '{{.Image}}' "$container")" || {
    echo "Release attestation failed: cannot inspect $service container image." >&2
    return 1
  }
  if [[ "$actual_image_id" != "$expected_image_id" ]]; then
    echo "Release attestation failed: $service container image mismatch." >&2
    return 1
  fi

  actual_authority_id="$(docker inspect --format '{{index .Config.Labels "com.w2cpay.release-authority-id"}}' "$container")" || {
    echo "Release attestation failed: cannot inspect $service release authority." >&2
    return 1
  }
  if [[ "$actual_authority_id" != "$release_authority_id" ]]; then
    echo "Release attestation failed: $service release authority mismatch." >&2
    return 1
  fi
}

if [[ -L "$state_dir" ]]; then
  echo "Update state directory must not be a symbolic link: $state_dir" >&2
  exit 1
fi
mkdir -p "$state_dir"
if [[ ! -d "$state_dir" || -L "$state_dir" ]]; then
  echo "Update state directory is unsafe: $state_dir" >&2
  exit 1
fi
chmod 0700 "$state_dir"
if ! mkdir -- "$update_lock_dir"; then
  echo "Another update may be active: $update_lock_dir" >&2
  echo "Remove a stale lock only after confirming that no update is running." >&2
  exit 1
fi
chmod 0700 "$update_lock_dir"
update_lock_identity="$(stat -c '%d:%i' -- "$update_lock_dir")"
trap release_update_lock EXIT

if [[ -e "$approved_rollback_in_progress_file" ||
      -L "$approved_rollback_in_progress_file" ]]; then
  echo "A consumed or failed rollback authority requires operator resolution." >&2
  exit 1
fi

# Freeze the complete Compose environment before deciding whether admission is
# mandatory and before resolving any secret/config path. This prevents a
# post-check rewrite from changing infrastructure images, mounts, endpoints or
# other Compose inputs that are outside the four signed release image fields.
freeze_update_environment

effective_environment="$(config_value W2CPAY_ENVIRONMENT production)"
release_gate_request="${W2CPAY_PRODUCTION_RELEASE:-0}"
case "$effective_environment" in
  production | staging)
    run_release_gate=1
    ;;
  development | test)
    case "$release_gate_request" in
      0) run_release_gate=0 ;;
      1) run_release_gate=1 ;;
      *)
        echo "W2CPAY_PRODUCTION_RELEASE must be 0 or 1." >&2
        exit 2
        ;;
    esac
    ;;
  *)
    echo "W2CPAY_ENVIRONMENT must be development, test, staging, or production." >&2
    exit 2
    ;;
esac

persist_approved_rollback_authority() {
  local release_digest="$1"
  local rollback_digest="$2"
  local migrations_digest="$3"
  local release_authority_id="$4"
  local temporary_file

  [[ "$release_digest" =~ ^sha256:[0-9a-f]{64}$ &&
     "$rollback_digest" =~ ^sha256:[0-9a-f]{64}$ &&
     "$migrations_digest" =~ ^[0-9a-f]{64}$ &&
     "$release_authority_id" =~ ^[0-9a-f]{64}$ ]] || {
    echo "Production release gate returned invalid rollback authority." >&2
    return 1
  }
  if [[ -L "$approved_rollback_state_file" ||
        -d "$approved_rollback_state_file" ||
        ( -e "$approved_rollback_state_file" && ! -f "$approved_rollback_state_file" ) ]]; then
    echo "Approved rollback state path is unsafe." >&2
    return 1
  fi
  if [[ -e "$approved_rollback_in_progress_file" ||
        -L "$approved_rollback_in_progress_file" ]]; then
    echo "A consumed or failed rollback authority requires operator resolution." >&2
    return 1
  fi
  temporary_file="$(mktemp "$state_dir/.approved-rollback-image.XXXXXX")"
  if ! printf 'format=w2cpay-approved-rollback-v2\nrelease_authority_id=%s\nrelease_image_digest=%s\nrollback_image_digest=%s\nmigrations_tree_sha256=%s\n' \
       "$release_authority_id" "$release_digest" "$rollback_digest" "$migrations_digest" > "$temporary_file" ||
     ! chmod 0600 "$temporary_file" ||
     ! mv -f -- "$temporary_file" "$approved_rollback_state_file"; then
    rm -f -- "$temporary_file"
    return 1
  fi
}

invalidate_approved_rollback_digest() {
  if [[ -e "$approved_rollback_state_file" || -L "$approved_rollback_state_file" ]]; then
    [[ ! -d "$approved_rollback_state_file" ]] || {
      echo "Approved rollback state path must not be a directory." >&2
      return 1
    }
    rm -f -- "$approved_rollback_state_file"
  fi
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

for auth_secret in \
  "$(absolute_path "$(config_value W2CPAY_DATABASE_AUTH_PASSWORD_FILE ./deploy/secrets/database_auth_password)")" \
  "$(absolute_path "$(config_value W2CPAY_DATABASE_AUTH_URL_FILE ./deploy/secrets/database_auth_url)")" \
  "$(absolute_path "$(config_value W2CPAY_AUTH_RATE_LIMIT_KEY_FILE ./deploy/secrets/auth_rate_limit_key)")"; do
  if [[ ! -f "$auth_secret" || -L "$auth_secret" || ! -r "$auth_secret" ]]; then
    echo "Dedicated administrator Auth secret is missing or unsafe: $auth_secret" >&2
    echo "Run 'make secrets' or provision the configured secret path before updating." >&2
    echo "No migration has been executed." >&2
    exit 1
  fi
done

for rate_ingestor_secret in \
  "$(absolute_path "$(config_value W2CPAY_DATABASE_RATE_INGESTOR_PASSWORD_FILE ./deploy/secrets/database_rate_ingestor_password)")" \
  "$(absolute_path "$(config_value W2CPAY_DATABASE_RATE_INGESTOR_URL_FILE ./deploy/secrets/database_rate_ingestor_url)")"; do
  if [[ ! -f "$rate_ingestor_secret" ||
        -L "$rate_ingestor_secret" ||
        ! -r "$rate_ingestor_secret" ]]; then
    echo "Dedicated rate-ingestor database secret is missing or unsafe: $rate_ingestor_secret" >&2
    echo "Run 'make secrets' or provision the configured secret path before updating." >&2
    echo "No migration has been executed." >&2
    exit 1
  fi
done

for worker_secret in \
  "$(absolute_path "$(config_value W2CPAY_DATABASE_WORKER_PASSWORD_FILE ./deploy/secrets/database_worker_password)")" \
  "$(absolute_path "$(config_value W2CPAY_DATABASE_WORKER_URL_FILE ./deploy/secrets/database_worker_url)")"; do
  if [[ ! -f "$worker_secret" ||
        -L "$worker_secret" ||
        ! -r "$worker_secret" ]]; then
    echo "Dedicated worker database secret is missing or unsafe: $worker_secret" >&2
    echo "Run 'make secrets' or provision the configured secret path before updating." >&2
    echo "No migration has been executed." >&2
    exit 1
  fi
done

for watcher_secret in \
  "$(absolute_path "$(config_value W2CPAY_DATABASE_WATCHER_PASSWORD_FILE ./deploy/secrets/database_watcher_password)")" \
  "$(absolute_path "$(config_value W2CPAY_DATABASE_WATCHER_URL_FILE ./deploy/secrets/database_watcher_url)")"; do
  if [[ ! -f "$watcher_secret" ||
        -L "$watcher_secret" ||
        ! -r "$watcher_secret" ]]; then
    echo "Dedicated watcher database secret is missing or unsafe: $watcher_secret" >&2
    echo "Run 'make secrets' or provision the configured secret path before updating." >&2
    echo "No migration has been executed." >&2
    exit 1
  fi
done

for matcher_secret in \
  "$(absolute_path "$(config_value W2CPAY_DATABASE_MATCHER_PASSWORD_FILE ./deploy/secrets/database_matcher_password)")" \
  "$(absolute_path "$(config_value W2CPAY_DATABASE_MATCHER_URL_FILE ./deploy/secrets/database_matcher_url)")"; do
  if [[ ! -f "$matcher_secret" ||
        -L "$matcher_secret" ||
        ! -r "$matcher_secret" ]]; then
    echo "Dedicated matcher database secret is missing or unsafe: $matcher_secret" >&2
    echo "Run 'make secrets' or provision the configured secret path before updating." >&2
    echo "No migration has been executed." >&2
    exit 1
  fi
done

for reconciler_secret in \
  "$(absolute_path "$(config_value W2CPAY_DATABASE_RECONCILER_PASSWORD_FILE ./deploy/secrets/database_reconciler_password)")" \
  "$(absolute_path "$(config_value W2CPAY_DATABASE_RECONCILER_URL_FILE ./deploy/secrets/database_reconciler_url)")"; do
  if [[ ! -f "$reconciler_secret" ||
        -L "$reconciler_secret" ||
        ! -r "$reconciler_secret" ]]; then
    echo "Dedicated reconciler database secret is missing or unsafe: $reconciler_secret" >&2
    echo "Run 'make secrets' or provision the configured secret path before updating." >&2
    echo "No migration has been executed." >&2
    exit 1
  fi
done

release_authority_id="$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')"
[[ "$release_authority_id" =~ ^[0-9a-f]{64}$ ]] || {
  echo "Could not generate a unique release authority identity." >&2
  exit 1
}

"${compose[@]}" config --quiet

# Production and staging can never bypass release admission with
# W2CPAY_PRODUCTION_RELEASE=0. Development/test may opt into the exact same
# read-only gate with W2CPAY_PRODUCTION_RELEASE=1. This happens before any image
# build/pull, service stop, principal quiescence, or migration.
if (( run_release_gate )); then
  # Freeze the pullable registry references before invoking the gate. The gate
  # validates their content digests against signed evidence, and every later
  # Compose invocation receives these exact references through its environment.
  # A post-gate .env rewrite therefore cannot select different image content.
  approved_app_image_ref="$(config_value W2CPAY_IMAGE '')"
  approved_admin_web_image_ref="$(config_value W2CPAY_ADMIN_WEB_IMAGE '')"
  approved_checkout_web_image_ref="$(config_value W2CPAY_CHECKOUT_WEB_IMAGE '')"
  approved_nginx_image_ref="$(config_value W2CPAY_NGINX_IMAGE '')"
  gate_result="$(
    W2CPAY_IMAGE="$approved_app_image_ref" \
      W2CPAY_ADMIN_WEB_IMAGE="$approved_admin_web_image_ref" \
      W2CPAY_CHECKOUT_WEB_IMAGE="$approved_checkout_web_image_ref" \
      W2CPAY_NGINX_IMAGE="$approved_nginx_image_ref" \
      W2CPAY_ENV_FILE="$env_file" \
      W2CPAY_UPDATE_MODE="$update_mode" \
      DRY_RUN=1 \
      bash "$repo_dir/deploy/scripts/production-release-gate.sh"
  )"
  if [[ ! "$gate_result" =~ ^release_image_digest=(sha256:[0-9a-f]{64})\;admin_web_image_digest=(sha256:[0-9a-f]{64})\;checkout_web_image_digest=(sha256:[0-9a-f]{64})\;nginx_image_digest=(sha256:[0-9a-f]{64})\;rollback_image_digest=(sha256:[0-9a-f]{64})\;migrations_tree_sha256=([0-9a-f]{64})$ ]]; then
    echo "Production release gate returned a non-canonical result." >&2
    exit 1
  fi
  release_image_digest="${BASH_REMATCH[1]}"
  admin_web_image_digest="${BASH_REMATCH[2]}"
  checkout_web_image_digest="${BASH_REMATCH[3]}"
  nginx_image_digest="${BASH_REMATCH[4]}"
  rollback_image_digest="${BASH_REMATCH[5]}"
  migrations_tree_digest="${BASH_REMATCH[6]}"
  if ! pinned_image_ref_matches "$approved_app_image_ref" "$release_image_digest" ||
     ! pinned_image_ref_matches "$approved_admin_web_image_ref" "$admin_web_image_digest" ||
     ! pinned_image_ref_matches "$approved_checkout_web_image_ref" "$checkout_web_image_digest" ||
     ! pinned_image_ref_matches "$approved_nginx_image_ref" "$nginx_image_digest"; then
    echo "Production release image references do not match the signed gate digests." >&2
    exit 1
  fi
  release_pinned=1
  persist_approved_rollback_authority \
    "$release_image_digest" \
    "$rollback_image_digest" \
    "$migrations_tree_digest" \
    "$release_authority_id"
else
  # An ungated development/test update invalidates any older production
  # approval before changing images. Otherwise rollback could later treat a
  # digest approved for a different release as authority for this update.
  invalidate_approved_rollback_digest
fi

case "$update_mode" in
  build)
    release_compose build
    ;;
  pull)
    release_compose pull api worker watcher rate-ingestor matcher reconciler admin-web checkout-web nginx
    ;;
  *)
    echo "W2CPAY_UPDATE_MODE must be build or pull" >&2
    exit 2
    ;;
esac

if (( release_pinned )); then
  approved_app_image_id="$(resolve_image_id "$approved_app_image_ref")"
  approved_admin_web_image_id="$(resolve_image_id "$approved_admin_web_image_ref")"
  approved_checkout_web_image_id="$(resolve_image_id "$approved_checkout_web_image_ref")"
  approved_nginx_image_id="$(resolve_image_id "$approved_nginx_image_ref")"
fi

echo "Entering administrator authentication maintenance window."
api_maintenance=1
release_compose stop --timeout 30 api worker rate-ingestor watcher matcher reconciler

# NOLOGIN must be committed before existing API/Auth backends are terminated.
# This closes the snapshot race in authentication-boundary migrations: no old
# transaction can commit a fresh Session after the migration's invalidation
# statements, and no external replica can reconnect during the transition.
auth_principals_quiesced=1
release_compose run --rm --no-deps migrate quiesce-admin-auth

# Compose stop is not a database authorization boundary: an external or stale
# Watcher replica could still be connected. Commit NOLOGIN and drain every
# w2cpay_watcher_login backend before v25 removes its legacy chain DML grants.
chain_principal_quiesced=1
release_compose run --rm --no-deps migrate quiesce-chain-watcher

release_compose run --rm --no-deps migrate up-to 54
release_compose run --rm --no-deps provision-runtime-logins
auth_principals_quiesced=0
chain_principal_quiesced=0
release_compose up -d --no-build --no-deps --remove-orphans \
  api worker rate-ingestor watcher matcher reconciler admin-web checkout-web nginx

deadline=$((SECONDS + 120))
while (( SECONDS < deadline )); do
  api_container="$(release_compose ps --all -q api)"
  worker_container="$(release_compose ps --all -q worker)"
  rate_ingestor_container="$(release_compose ps --all -q rate-ingestor)"
  watcher_container="$(release_compose ps --all -q watcher)"
  matcher_container="$(release_compose ps --all -q matcher)"
  reconciler_container="$(release_compose ps --all -q reconciler)"
  admin_web_container="$(release_compose ps --all -q admin-web)"
  checkout_web_container="$(release_compose ps --all -q checkout-web)"
  nginx_container="$(release_compose ps --all -q nginx)"
  if [[ -z "$api_container" ||
        -z "$worker_container" ||
        -z "$rate_ingestor_container" ||
        -z "$watcher_container" ||
        -z "$matcher_container" ||
        -z "$reconciler_container" ||
        -z "$admin_web_container" ||
        -z "$checkout_web_container" ||
        -z "$nginx_container" ]]; then
    echo "Update failed health check: a required release container is missing." >&2
    false
  fi
  if [[ -n "$api_container" &&
        -n "$worker_container" &&
        -n "$rate_ingestor_container" &&
        -n "$watcher_container" &&
        -n "$matcher_container" &&
        -n "$reconciler_container" &&
        -n "$admin_web_container" &&
        -n "$checkout_web_container" &&
        -n "$nginx_container" ]]; then
    api_health="$(docker inspect --format '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' "$api_container")"
    worker_health="$(docker inspect --format '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' "$worker_container")"
    rate_ingestor_health="$(docker inspect --format '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' "$rate_ingestor_container")"
    watcher_health="$(docker inspect --format '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' "$watcher_container")"
    matcher_health="$(docker inspect --format '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' "$matcher_container")"
    reconciler_health="$(docker inspect --format '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' "$reconciler_container")"
    admin_web_health="$(docker inspect --format '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' "$admin_web_container")"
    checkout_web_health="$(docker inspect --format '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' "$checkout_web_container")"
    nginx_health="$(docker inspect --format '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' "$nginx_container")"
    if [[ "$api_health" == "healthy" &&
          "$worker_health" == "healthy" &&
          "$rate_ingestor_health" == "healthy" &&
          "$watcher_health" == "healthy" &&
          "$matcher_health" == "healthy" &&
          "$reconciler_health" == "healthy" &&
          "$admin_web_health" == "healthy" &&
          "$checkout_web_health" == "healthy" &&
      "$nginx_health" == "healthy" ]]; then
      if (( release_pinned )); then
        if ! verify_release_container api "$api_container" "$approved_app_image_id" ||
           ! verify_release_container worker "$worker_container" "$approved_app_image_id" ||
           ! verify_release_container rate-ingestor "$rate_ingestor_container" "$approved_app_image_id" ||
           ! verify_release_container watcher "$watcher_container" "$approved_app_image_id" ||
           ! verify_release_container matcher "$matcher_container" "$approved_app_image_id" ||
           ! verify_release_container reconciler "$reconciler_container" "$approved_app_image_id" ||
           ! verify_release_container admin-web "$admin_web_container" "$approved_admin_web_image_id" ||
           ! verify_release_container checkout-web "$checkout_web_container" "$approved_checkout_web_image_id" ||
           ! verify_release_container nginx "$nginx_container" "$approved_nginx_image_id"; then
          echo "Update failed release image/generation attestation." >&2
          false
        fi
      fi
      api_maintenance=0
      trap - ERR
      echo "Update complete; all release containers are healthy and match the admitted images."
      exit 0
    fi
    if [[ "$api_health" == "unhealthy" ||
          "$api_health" == "exited" ||
          "$worker_health" == "unhealthy" ||
          "$worker_health" == "exited" ||
          "$rate_ingestor_health" == "unhealthy" ||
          "$rate_ingestor_health" == "exited" ||
          "$watcher_health" == "unhealthy" ||
          "$watcher_health" == "exited" ||
          "$matcher_health" == "unhealthy" ||
          "$matcher_health" == "exited" ||
          "$reconciler_health" == "unhealthy" ||
          "$reconciler_health" == "exited" ||
          "$admin_web_health" == "unhealthy" ||
          "$admin_web_health" == "exited" ||
          "$checkout_web_health" == "unhealthy" ||
          "$checkout_web_health" == "exited" ||
          "$nginx_health" == "unhealthy" ||
          "$nginx_health" == "exited" ]]; then
      echo "Update failed health check. Inspect logs before considering rollback." >&2
      false
    fi
  fi
  sleep 2
done

echo "Timed out waiting for all release containers to become healthy." >&2
false
