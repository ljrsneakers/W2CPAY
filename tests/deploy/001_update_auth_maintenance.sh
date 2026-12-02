#!/usr/bin/env bash
set -Eeuo pipefail

source_repo="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
test_root="$(mktemp -d)"

cleanup() {
  rm -rf -- "$test_root"
}
trap cleanup EXIT

make_fixture() {
  local name="$1"
  local fixture="$test_root/$name"

  mkdir -p "$fixture/deploy/scripts" "$fixture/secrets" "$fixture/bin"
  : > "$fixture/docker.log"
  cp -- "$source_repo/deploy/scripts/update.sh" "$fixture/deploy/scripts/update.sh"
  chmod 0700 "$fixture/deploy/scripts/update.sh"
  cat > "$fixture/deploy/scripts/production-release-gate.sh" <<'FAKE_GATE'
#!/usr/bin/env bash
set -Eeuo pipefail
: "${W2CPAY_TEST_GATE_LOG:?}"
printf '%s\n' gate >> "$W2CPAY_TEST_GATE_LOG"
if [[ "${W2CPAY_TEST_RECORD_GATE_ENV:-0}" == 1 ]]; then
  : "${W2CPAY_ENV_FILE:?}"
  printf 'env_file=%s\n' "$W2CPAY_ENV_FILE" >> "$W2CPAY_TEST_GATE_LOG"
  printf 'env_mode=%s\n' "$(stat -c '%a' -- "$W2CPAY_ENV_FILE")" >> "$W2CPAY_TEST_GATE_LOG"
  printf 'postgres_image=%s\n' "$(awk -F= '$1 == "W2CPAY_POSTGRES_IMAGE" { value=substr($0, index($0, "=") + 1) } END { print value }' "$W2CPAY_ENV_FILE")" >> "$W2CPAY_TEST_GATE_LOG"
  printf 'redis_image=%s\n' "$(awk -F= '$1 == "W2CPAY_REDIS_IMAGE" { value=substr($0, index($0, "=") + 1) } END { print value }' "$W2CPAY_ENV_FILE")" >> "$W2CPAY_TEST_GATE_LOG"
  printf 'matcher_url_file=%s\n' "$(awk -F= '$1 == "W2CPAY_DATABASE_MATCHER_URL_FILE" { value=substr($0, index($0, "=") + 1) } END { print value }' "$W2CPAY_ENV_FILE")" >> "$W2CPAY_TEST_GATE_LOG"
fi
if [[ "${W2CPAY_TEST_GATE_FAIL:-0}" == 1 ]]; then
  echo 'test gate refused release' >&2
  exit 47
fi
if [[ -n "${W2CPAY_TEST_GATE_RESULT:-}" ]]; then
  printf '%s' "$W2CPAY_TEST_GATE_RESULT"
  exit 0
fi
if [[ -n "${W2CPAY_TEST_GATE_MUTATE_ENV_FILE:-}" ]]; then
  printf '%s\n' \
    'W2CPAY_IMAGE=evil.example/w2cpay@sha256:9999999999999999999999999999999999999999999999999999999999999999' \
    'W2CPAY_ADMIN_WEB_IMAGE=evil.example/admin-web@sha256:8888888888888888888888888888888888888888888888888888888888888888' \
    'W2CPAY_CHECKOUT_WEB_IMAGE=evil.example/checkout-web@sha256:7777777777777777777777777777777777777777777777777777777777777777' \
    'W2CPAY_NGINX_IMAGE=evil.example/nginx@sha256:6666666666666666666666666666666666666666666666666666666666666666' \
    >> "$W2CPAY_TEST_GATE_MUTATE_ENV_FILE"
fi
printf 'release_image_digest=%s;admin_web_image_digest=%s;checkout_web_image_digest=%s;nginx_image_digest=%s;rollback_image_digest=%s;migrations_tree_sha256=%s\n' \
  "${W2CPAY_TEST_GATE_RELEASE_DIGEST:-sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc}" \
  "${W2CPAY_TEST_GATE_ADMIN_WEB_DIGEST:-sha256:eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee}" \
  "${W2CPAY_TEST_GATE_CHECKOUT_WEB_DIGEST:-sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff}" \
  "${W2CPAY_TEST_GATE_NGINX_DIGEST:-sha256:1111111111111111111111111111111111111111111111111111111111111111}" \
  "${W2CPAY_TEST_GATE_ROLLBACK_DIGEST:-sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa}" \
  "${W2CPAY_TEST_GATE_MIGRATIONS_DIGEST:-dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd}"
FAKE_GATE
  chmod 0700 "$fixture/deploy/scripts/production-release-gate.sh"
  : > "$fixture/docker-compose.yml"
  printf '%s' 'test-auth-password' > "$fixture/secrets/auth-password"
  printf '%s' 'postgres://auth:test@postgres/w2cpay' > "$fixture/secrets/auth-url"
  printf '%s' '0123456789abcdef0123456789abcdef' > "$fixture/secrets/auth-rate-limit-key"
  printf '%s' 'test-rate-ingestor-password' > "$fixture/secrets/rate-ingestor-password"
  printf '%s' 'postgres://rate-ingestor:test@postgres/w2cpay' > "$fixture/secrets/rate-ingestor-url"
  printf '%s' 'test-worker-password' > "$fixture/secrets/worker-password"
  printf '%s' 'postgres://worker:test@postgres/w2cpay' > "$fixture/secrets/worker-url"
  printf '%s' 'test-watcher-password' > "$fixture/secrets/watcher-password"
  printf '%s' 'postgres://watcher:test@postgres/w2cpay' > "$fixture/secrets/watcher-url"
  printf '%s' 'test-matcher-password' > "$fixture/secrets/matcher-password"
  printf '%s' 'postgres://matcher:test@postgres/w2cpay' > "$fixture/secrets/matcher-url"
  printf '%s' 'test-reconciler-password' > "$fixture/secrets/reconciler-password"
  printf '%s' 'postgres://reconciler:test@postgres/w2cpay' > "$fixture/secrets/reconciler-url"
  {
    printf 'W2CPAY_ENVIRONMENT=test\n'
    printf 'W2CPAY_IMAGE=registry.example/w2cpay@sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc\n'
    printf 'W2CPAY_ADMIN_WEB_IMAGE=registry.example/w2cpay-admin-web@sha256:eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee\n'
    printf 'W2CPAY_CHECKOUT_WEB_IMAGE=registry.example/w2cpay-checkout-web@sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff\n'
    printf 'W2CPAY_NGINX_IMAGE=registry.example/w2cpay-nginx@sha256:1111111111111111111111111111111111111111111111111111111111111111\n'
    printf 'W2CPAY_POSTGRES_IMAGE=registry.example/postgres@sha256:1212121212121212121212121212121212121212121212121212121212121212\n'
    printf 'W2CPAY_REDIS_IMAGE=registry.example/redis@sha256:1313131313131313131313131313131313131313131313131313131313131313\n'
    printf 'W2CPAY_DATABASE_MATCHER_PASSWORD_FILE=%s\n' \
      "$fixture/secrets/matcher-password"
    printf 'W2CPAY_DATABASE_MATCHER_URL_FILE=%s\n' \
      "$fixture/secrets/matcher-url"
    printf 'W2CPAY_DATABASE_RECONCILER_PASSWORD_FILE=%s\n' \
      "$fixture/secrets/reconciler-password"
    printf 'W2CPAY_DATABASE_RECONCILER_URL_FILE=%s\n' \
      "$fixture/secrets/reconciler-url"
  } > "$fixture/.env"

  cat > "$fixture/bin/docker" <<'FAKE_DOCKER'
#!/usr/bin/env bash
set -Eeuo pipefail

: "${W2CPAY_TEST_DOCKER_LOG:?}"
: "${W2CPAY_TEST_DOCKER_STATE:?}"

if [[ -n "${W2CPAY_TEST_MUTATE_ENV_ON_PULL_FILE:-}" &&
      "$*" == *" pull api worker watcher"* &&
      ! -e "$W2CPAY_TEST_MUTATE_ENV_ON_PULL_FILE.mutated" ]]; then
  printf '%s\n' \
    'W2CPAY_IMAGE=evil.example/w2cpay@sha256:9999999999999999999999999999999999999999999999999999999999999999' \
    'W2CPAY_ADMIN_WEB_IMAGE=evil.example/admin-web@sha256:8888888888888888888888888888888888888888888888888888888888888888' \
    'W2CPAY_CHECKOUT_WEB_IMAGE=evil.example/checkout-web@sha256:7777777777777777777777777777777777777777777777777777777777777777' \
    'W2CPAY_NGINX_IMAGE=evil.example/nginx@sha256:6666666666666666666666666666666666666666666666666666666666666666' \
    'W2CPAY_POSTGRES_IMAGE=evil.example/postgres@sha256:1414141414141414141414141414141414141414141414141414141414141414' \
    'W2CPAY_REDIS_IMAGE=evil.example/redis@sha256:1515151515151515151515151515151515151515151515151515151515151515' \
    'W2CPAY_DATABASE_MATCHER_URL_FILE=/evil/attacker-controlled-matcher-url' \
    >> "$W2CPAY_TEST_MUTATE_ENV_ON_PULL_FILE"
  : > "$W2CPAY_TEST_MUTATE_ENV_ON_PULL_FILE.mutated"
fi

compose_env_file="$(dirname -- "$W2CPAY_TEST_DOCKER_LOG")/.env"
docker_arguments=("$@")
for ((argument_index=0; argument_index < ${#docker_arguments[@]}; argument_index++)); do
  if [[ "${docker_arguments[$argument_index]}" == --env-file &&
        $((argument_index + 1)) -lt ${#docker_arguments[@]} ]]; then
    compose_env_file="${docker_arguments[$((argument_index + 1))]}"
  fi
done

effective_value() {
  local key="$1"
  local fallback="$2"
  local value="${!key-}"
  if [[ -z "$value" && -r "$compose_env_file" ]]; then
    value="$(awk -v wanted="$key" '
      index($0, wanted "=") == 1 { value=substr($0, length(wanted) + 2) }
      END { print value }
    ' "$compose_env_file")"
  fi
  printf '%s' "${value:-$fallback}"
}

image_id_for_reference() {
  case "$1" in
    *@sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc)
      printf '%s' 'sha256:2222222222222222222222222222222222222222222222222222222222222222' ;;
    *@sha256:eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee)
      printf '%s' 'sha256:3333333333333333333333333333333333333333333333333333333333333333' ;;
    *@sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff)
      printf '%s' 'sha256:4444444444444444444444444444444444444444444444444444444444444444' ;;
    *@sha256:1111111111111111111111111111111111111111111111111111111111111111)
      printf '%s' 'sha256:5555555555555555555555555555555555555555555555555555555555555555' ;;
    *@sha256:9999999999999999999999999999999999999999999999999999999999999999)
      printf '%s' 'sha256:9292929292929292929292929292929292929292929292929292929292929292' ;;
    *@sha256:8888888888888888888888888888888888888888888888888888888888888888)
      printf '%s' 'sha256:8383838383838383838383838383838383838383838383838383838383838383' ;;
    *@sha256:7777777777777777777777777777777777777777777777777777777777777777)
      printf '%s' 'sha256:7474747474747474747474747474747474747474747474747474747474747474' ;;
    *@sha256:6666666666666666666666666666666666666666666666666666666666666666)
      printf '%s' 'sha256:6565656565656565656565656565656565656565656565656565656565656565' ;;
    *)
      printf '%s' 'sha256:0000000000000000000000000000000000000000000000000000000000000000' ;;
  esac
}

app_reference="$(effective_value W2CPAY_IMAGE w2cpay:local)"
admin_reference="$(effective_value W2CPAY_ADMIN_WEB_IMAGE w2cpay-admin-web:local)"
checkout_reference="$(effective_value W2CPAY_CHECKOUT_WEB_IMAGE w2cpay-checkout-web:local)"
nginx_reference="$(effective_value W2CPAY_NGINX_IMAGE w2cpay-nginx:local)"
postgres_reference="$(effective_value W2CPAY_POSTGRES_IMAGE postgres:16.14-alpine3.23)"
redis_reference="$(effective_value W2CPAY_REDIS_IMAGE w2cpay-redis:7.2.15)"
matcher_url_file="$(effective_value W2CPAY_DATABASE_MATCHER_URL_FILE ./deploy/secrets/database_matcher_url)"
printf 'images=%s|%s|%s|%s infra=%s|%s config=%s env_file=%s cmd=%s\n' \
  "$app_reference" "$admin_reference" "$checkout_reference" "$nginx_reference" \
  "$postgres_reference" "$redis_reference" "$matcher_url_file" "$compose_env_file" "$*" \
  >> "$W2CPAY_TEST_DOCKER_LOG"

if [[ "$*" == *" config --images"* ]]; then
  printf '%s\n' "$app_reference" "$admin_reference" "$checkout_reference" "$nginx_reference"
  exit 0
fi

if [[ "$1" == image && "${2:-}" == inspect ]]; then
  image_reference="${!#}"
  image_id_for_reference "$image_reference"
  printf '\n'
  exit 0
fi

if [[ "$*" == *" ps --all -q api" ]]; then
  [[ -f "$W2CPAY_TEST_DOCKER_STATE/api-started" ]] &&
    printf '%s\n' 'test-api-container'
  exit 0
fi

if [[ "$*" == *" ps --all -q rate-ingestor" ]]; then
  [[ -f "$W2CPAY_TEST_DOCKER_STATE/rate-ingestor-started" ]] &&
    printf '%s\n' 'test-rate-ingestor-container'
  exit 0
fi

if [[ "$*" == *" ps --all -q worker" ]]; then
  [[ -f "$W2CPAY_TEST_DOCKER_STATE/worker-started" ]] &&
    printf '%s\n' 'test-worker-container'
  exit 0
fi

if [[ "$*" == *" ps --all -q watcher" ]]; then
  [[ -f "$W2CPAY_TEST_DOCKER_STATE/watcher-started" ]] &&
    printf '%s\n' 'test-watcher-container'
  exit 0
fi

if [[ "$*" == *" ps --all -q matcher" ]]; then
  [[ -f "$W2CPAY_TEST_DOCKER_STATE/matcher-started" ]] &&
    printf '%s\n' 'test-matcher-container'
  exit 0
fi

if [[ "$*" == *" ps --all -q reconciler" ]]; then
  [[ -f "$W2CPAY_TEST_DOCKER_STATE/reconciler-started" ]] &&
    printf '%s\n' 'test-reconciler-container'
  exit 0
fi

if [[ "$*" == *" ps --all -q admin-web" ]]; then
  [[ -f "$W2CPAY_TEST_DOCKER_STATE/admin-web-started" ]] &&
    printf '%s\n' 'test-admin-web-container'
  exit 0
fi

if [[ "$*" == *" ps --all -q checkout-web" ]]; then
  [[ -f "$W2CPAY_TEST_DOCKER_STATE/checkout-web-started" ]] &&
    printf '%s\n' 'test-checkout-web-container'
  exit 0
fi

if [[ "$*" == *" ps --all -q nginx" ]]; then
  [[ -f "$W2CPAY_TEST_DOCKER_STATE/nginx-started" ]] &&
    printf '%s\n' 'test-nginx-container'
  exit 0
fi

if [[ "$*" == *" stop --timeout 30 api worker rate-ingestor watcher matcher reconciler"* ]]; then
  if [[ "${W2CPAY_TEST_FAIL_STOP:-0}" == "1" ]]; then
    exit 43
  fi
  rm -f \
    "$W2CPAY_TEST_DOCKER_STATE/api-started" \
    "$W2CPAY_TEST_DOCKER_STATE/worker-started" \
    "$W2CPAY_TEST_DOCKER_STATE/rate-ingestor-started" \
    "$W2CPAY_TEST_DOCKER_STATE/watcher-started" \
    "$W2CPAY_TEST_DOCKER_STATE/matcher-started" \
    "$W2CPAY_TEST_DOCKER_STATE/reconciler-started"
  exit 0
fi

if [[ "$1" == "inspect" ]]; then
  container="${!#}"
  service="${container#test-}"
  service="${service%-container}"
  if [[ "$*" == *'.Image'* ||
        "$*" == *'com.w2cpay.release-authority-id'* ]]; then
    image_id="$(cat "$W2CPAY_TEST_DOCKER_STATE/$service-image-id" 2>/dev/null || true)"
    generation="$(cat "$W2CPAY_TEST_DOCKER_STATE/generation" 2>/dev/null || true)"
    if [[ "${W2CPAY_TEST_DRIFT_IMAGE_SERVICE:-}" == "$service" ]]; then
      image_id='sha256:abababababababababababababababababababababababababababababababab'
    fi
    if [[ "${W2CPAY_TEST_DRIFT_GENERATION_SERVICE:-}" == "$service" ]]; then
      generation='bcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbc'
    fi
    if [[ "$*" == *'.Image'* && "$*" == *'com.w2cpay.release-authority-id'* ]]; then
      printf '%s|%s\n' "$image_id" "$generation"
    elif [[ "$*" == *'.Image'* ]]; then
      printf '%s\n' "$image_id"
    else
      printf '%s\n' "$generation"
    fi
    exit 0
  fi
  if [[ "$*" == *"test-rate-ingestor-container"* ]]; then
    printf '%s\n' "${W2CPAY_TEST_RATE_HEALTH:-healthy}"
    exit 0
  fi
  if [[ "$*" == *"test-watcher-container"* ]]; then
    printf '%s\n' "${W2CPAY_TEST_WATCHER_HEALTH:-healthy}"
    exit 0
  fi
  if [[ "$*" == *"test-worker-container"* ]]; then
    printf '%s\n' "${W2CPAY_TEST_WORKER_HEALTH:-healthy}"
    exit 0
  fi
  if [[ "$*" == *"test-matcher-container"* ]]; then
    printf '%s\n' "${W2CPAY_TEST_MATCHER_HEALTH:-healthy}"
    exit 0
  fi
  if [[ "$*" == *"test-reconciler-container"* ]]; then
    printf '%s\n' "${W2CPAY_TEST_RECONCILER_HEALTH:-healthy}"
    exit 0
  fi
  printf '%s\n' 'healthy'
  exit 0
fi

if [[ "$*" == *" run --rm --no-deps migrate quiesce-admin-auth"* &&
      "${W2CPAY_TEST_FAIL_QUIESCE:-0}" == "1" ]]; then
  exit 42
fi

if [[ "$*" == *" run --rm --no-deps migrate quiesce-chain-watcher"* &&
      "${W2CPAY_TEST_FAIL_CHAIN_QUIESCE:-0}" == "1" ]]; then
  exit 44
fi

if [[ "$*" == *" up -d --no-build --no-deps --remove-orphans api worker rate-ingestor watcher matcher reconciler admin-web checkout-web nginx"* ]]; then
  mkdir -p "$W2CPAY_TEST_DOCKER_STATE"
  printf '%s' "${W2CPAY_RELEASE_AUTHORITY_ID:-}" > "$W2CPAY_TEST_DOCKER_STATE/generation"
  app_image_id="$(image_id_for_reference "$app_reference")"
  admin_image_id="$(image_id_for_reference "$admin_reference")"
  checkout_image_id="$(image_id_for_reference "$checkout_reference")"
  nginx_image_id="$(image_id_for_reference "$nginx_reference")"
  for service in api worker rate-ingestor watcher matcher reconciler; do
    printf '%s' "$app_image_id" > "$W2CPAY_TEST_DOCKER_STATE/$service-image-id"
  done
  printf '%s' "$admin_image_id" > "$W2CPAY_TEST_DOCKER_STATE/admin-web-image-id"
  printf '%s' "$checkout_image_id" > "$W2CPAY_TEST_DOCKER_STATE/checkout-web-image-id"
  printf '%s' "$nginx_image_id" > "$W2CPAY_TEST_DOCKER_STATE/nginx-image-id"
  : > "$W2CPAY_TEST_DOCKER_STATE/api-started"
  : > "$W2CPAY_TEST_DOCKER_STATE/worker-started"
  : > "$W2CPAY_TEST_DOCKER_STATE/rate-ingestor-started"
  : > "$W2CPAY_TEST_DOCKER_STATE/watcher-started"
  : > "$W2CPAY_TEST_DOCKER_STATE/matcher-started"
  : > "$W2CPAY_TEST_DOCKER_STATE/reconciler-started"
  : > "$W2CPAY_TEST_DOCKER_STATE/admin-web-started"
  : > "$W2CPAY_TEST_DOCKER_STATE/checkout-web-started"
  : > "$W2CPAY_TEST_DOCKER_STATE/nginx-started"
fi
FAKE_DOCKER
  chmod 0700 "$fixture/bin/docker"

  printf '%s' "$fixture"
}

command_line() {
  local log_file="$1"
  local pattern="$2"
  grep -n -F -- "$pattern" "$log_file" | head -n 1 | cut -d: -f1
}

run_production_update() {
  local fixture="$1"
  shift
  env \
    PATH="$fixture/bin:$PATH" \
    W2CPAY_TEST_DOCKER_LOG="$fixture/docker.log" \
    W2CPAY_TEST_DOCKER_STATE="$fixture/state" \
    W2CPAY_TEST_GATE_LOG="$fixture/gate.log" \
    W2CPAY_ENVIRONMENT=production \
    W2CPAY_PRODUCTION_RELEASE=0 \
    W2CPAY_UPDATE_MODE=pull \
    W2CPAY_DATABASE_AUTH_PASSWORD_FILE="$fixture/secrets/auth-password" \
    W2CPAY_DATABASE_AUTH_URL_FILE="$fixture/secrets/auth-url" \
    W2CPAY_AUTH_RATE_LIMIT_KEY_FILE="$fixture/secrets/auth-rate-limit-key" \
    W2CPAY_DATABASE_RATE_INGESTOR_PASSWORD_FILE="$fixture/secrets/rate-ingestor-password" \
    W2CPAY_DATABASE_RATE_INGESTOR_URL_FILE="$fixture/secrets/rate-ingestor-url" \
    W2CPAY_DATABASE_WORKER_PASSWORD_FILE="$fixture/secrets/worker-password" \
    W2CPAY_DATABASE_WORKER_URL_FILE="$fixture/secrets/worker-url" \
    W2CPAY_DATABASE_WATCHER_PASSWORD_FILE="$fixture/secrets/watcher-password" \
    W2CPAY_DATABASE_WATCHER_URL_FILE="$fixture/secrets/watcher-url" \
    "$@" \
    "$fixture/deploy/scripts/update.sh"
}

assert_unsafe_source_env_rejected() {
  local fixture="$1"
  local expected_error="$2"
  local status

  set +e
  run_production_update "$fixture" \
    > "$fixture/stdout" 2> "$fixture/stderr"
  status=$?
  set -e
  if [[ "$status" -eq 0 ]] ||
     [[ -s "$fixture/docker.log" ]] ||
     ! grep -Fq -- "$expected_error" "$fixture/stderr" ||
     [[ -e "$fixture/deploy/state/.update.lock" ]] ||
     find "$fixture/deploy/state" -maxdepth 2 -name 'frozen-env.*' -print -quit | grep -q .; then
    echo "SECURITY TEST FAILED: unsafe source environment was not rejected and cleaned" >&2
    cat "$fixture/stderr" >&2
    exit 1
  fi
}

symlink_env_fixture="$(make_fixture symlink-source-env)"
mv -- "$symlink_env_fixture/.env" "$symlink_env_fixture/source.env"
ln -s -- source.env "$symlink_env_fixture/.env"
assert_unsafe_source_env_rejected "$symlink_env_fixture" \
  'Update environment must be a readable ordinary file, not a symlink'

group_writable_env_fixture="$(make_fixture group-writable-source-env)"
chmod 0660 "$group_writable_env_fixture/.env"
assert_unsafe_source_env_rejected "$group_writable_env_fixture" \
  'Update environment must not be group- or world-writable'

world_writable_env_fixture="$(make_fixture world-writable-source-env)"
chmod 0602 "$world_writable_env_fixture/.env"
assert_unsafe_source_env_rejected "$world_writable_env_fixture" \
  'Update environment must not be group- or world-writable'

success_fixture="$(make_fixture success)"
success_log="$success_fixture/docker.log"
success_state="$success_fixture/state"
mkdir -p "$success_fixture/deploy/state"
printf '%s\n' \
  'rollback_image_digest=sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb' \
  > "$success_fixture/deploy/state/approved-rollback-image.env"
chmod 0600 "$success_fixture/deploy/state/approved-rollback-image.env"

PATH="$success_fixture/bin:$PATH" \
W2CPAY_TEST_DOCKER_LOG="$success_log" \
W2CPAY_TEST_DOCKER_STATE="$success_state" \
W2CPAY_UPDATE_MODE=pull \
W2CPAY_DATABASE_AUTH_PASSWORD_FILE="$success_fixture/secrets/auth-password" \
W2CPAY_DATABASE_AUTH_URL_FILE="$success_fixture/secrets/auth-url" \
W2CPAY_AUTH_RATE_LIMIT_KEY_FILE="$success_fixture/secrets/auth-rate-limit-key" \
W2CPAY_DATABASE_RATE_INGESTOR_PASSWORD_FILE="$success_fixture/secrets/rate-ingestor-password" \
W2CPAY_DATABASE_RATE_INGESTOR_URL_FILE="$success_fixture/secrets/rate-ingestor-url" \
W2CPAY_DATABASE_WORKER_PASSWORD_FILE="$success_fixture/secrets/worker-password" \
W2CPAY_DATABASE_WORKER_URL_FILE="$success_fixture/secrets/worker-url" \
W2CPAY_DATABASE_WATCHER_PASSWORD_FILE="$success_fixture/secrets/watcher-password" \
W2CPAY_DATABASE_WATCHER_URL_FILE="$success_fixture/secrets/watcher-url" \
  "$success_fixture/deploy/scripts/update.sh" \
  > "$success_fixture/stdout" 2> "$success_fixture/stderr"

stop_line="$(command_line "$success_log" " stop --timeout 30 api")"
quiesce_line="$(command_line "$success_log" " run --rm --no-deps migrate quiesce-admin-auth")"
chain_quiesce_line="$(command_line "$success_log" " run --rm --no-deps migrate quiesce-chain-watcher")"
migrate_line="$(grep -nE ' run --rm --no-deps migrate up-to 54$' "$success_log" | head -n 1 | cut -d: -f1)"
provision_line="$(command_line "$success_log" " run --rm --no-deps provision-runtime-logins")"
start_line="$(command_line "$success_log" " up -d --no-build --no-deps --remove-orphans api worker rate-ingestor watcher matcher reconciler admin-web checkout-web nginx")"

if ! (( stop_line < quiesce_line &&
        quiesce_line < chain_quiesce_line &&
        chain_quiesce_line < migrate_line &&
        migrate_line < provision_line &&
        provision_line < start_line )); then
  echo "SECURITY TEST FAILED: update maintenance commands are out of order" >&2
  cat "$success_log" >&2
  exit 1
fi
if [[ -e "$success_fixture/deploy/state/.update.lock" ]]; then
  echo "SECURITY TEST FAILED: successful update left its lock behind" >&2
  exit 1
fi
if find "$success_fixture/deploy/state" -maxdepth 2 -name 'frozen-env.*' -print -quit | grep -q .; then
  echo "SECURITY TEST FAILED: successful update retained its frozen environment snapshot" >&2
  exit 1
fi
if [[ -e "$success_fixture/deploy/state/approved-rollback-image.env" ]]; then
  echo "SECURITY TEST FAILED: ungated test update retained a stale approved rollback digest" >&2
  exit 1
fi
if ! grep -Fq -- " ps --all -q rate-ingestor" "$success_log" ||
   ! grep -Fq -- "test-rate-ingestor-container" "$success_log" ||
   ! grep -Fq -- " ps --all -q watcher" "$success_log" ||
   ! grep -Fq -- "test-watcher-container" "$success_log" ||
   ! grep -Fq -- " ps --all -q worker" "$success_log" ||
   ! grep -Fq -- "test-worker-container" "$success_log" ||
   ! grep -Fq -- " ps --all -q matcher" "$success_log" ||
   ! grep -Fq -- "test-matcher-container" "$success_log" ||
   ! grep -Fq -- " ps --all -q reconciler" "$success_log" ||
   ! grep -Fq -- "test-reconciler-container" "$success_log" ||
   ! grep -Fq -- " stop --timeout 30 api worker rate-ingestor watcher matcher reconciler" "$success_log"; then
  echo "SECURITY TEST FAILED: update did not quiesce and health-gate chain runtimes" >&2
  cat "$success_log" >&2
  exit 1
fi

missing_watcher_fixture="$(make_fixture missing-watcher-secret)"
rm -f -- "$missing_watcher_fixture/secrets/watcher-url"
set +e
PATH="$missing_watcher_fixture/bin:$PATH" \
W2CPAY_TEST_DOCKER_LOG="$missing_watcher_fixture/docker.log" \
W2CPAY_TEST_DOCKER_STATE="$missing_watcher_fixture/state" \
W2CPAY_UPDATE_MODE=pull \
W2CPAY_DATABASE_AUTH_PASSWORD_FILE="$missing_watcher_fixture/secrets/auth-password" \
W2CPAY_DATABASE_AUTH_URL_FILE="$missing_watcher_fixture/secrets/auth-url" \
W2CPAY_AUTH_RATE_LIMIT_KEY_FILE="$missing_watcher_fixture/secrets/auth-rate-limit-key" \
W2CPAY_DATABASE_RATE_INGESTOR_PASSWORD_FILE="$missing_watcher_fixture/secrets/rate-ingestor-password" \
W2CPAY_DATABASE_RATE_INGESTOR_URL_FILE="$missing_watcher_fixture/secrets/rate-ingestor-url" \
W2CPAY_DATABASE_WORKER_PASSWORD_FILE="$missing_watcher_fixture/secrets/worker-password" \
W2CPAY_DATABASE_WORKER_URL_FILE="$missing_watcher_fixture/secrets/worker-url" \
W2CPAY_DATABASE_WATCHER_PASSWORD_FILE="$missing_watcher_fixture/secrets/watcher-password" \
W2CPAY_DATABASE_WATCHER_URL_FILE="$missing_watcher_fixture/secrets/watcher-url" \
  "$missing_watcher_fixture/deploy/scripts/update.sh" \
  > "$missing_watcher_fixture/stdout" 2> "$missing_watcher_fixture/stderr"
missing_watcher_status=$?
set -e
if [[ "$missing_watcher_status" -eq 0 ]] ||
   [[ -s "$missing_watcher_fixture/docker.log" ]] ||
   ! grep -Fq -- "Dedicated watcher database secret is missing or unsafe" \
     "$missing_watcher_fixture/stderr"; then
  echo "SECURITY TEST FAILED: missing Watcher secret did not fail before Docker/migration" >&2
  exit 1
fi

missing_worker_fixture="$(make_fixture missing-worker-secret)"
rm -f -- "$missing_worker_fixture/secrets/worker-url"
set +e
PATH="$missing_worker_fixture/bin:$PATH" \
W2CPAY_TEST_DOCKER_LOG="$missing_worker_fixture/docker.log" \
W2CPAY_TEST_DOCKER_STATE="$missing_worker_fixture/state" \
W2CPAY_UPDATE_MODE=pull \
W2CPAY_DATABASE_AUTH_PASSWORD_FILE="$missing_worker_fixture/secrets/auth-password" \
W2CPAY_DATABASE_AUTH_URL_FILE="$missing_worker_fixture/secrets/auth-url" \
W2CPAY_AUTH_RATE_LIMIT_KEY_FILE="$missing_worker_fixture/secrets/auth-rate-limit-key" \
W2CPAY_DATABASE_RATE_INGESTOR_PASSWORD_FILE="$missing_worker_fixture/secrets/rate-ingestor-password" \
W2CPAY_DATABASE_RATE_INGESTOR_URL_FILE="$missing_worker_fixture/secrets/rate-ingestor-url" \
W2CPAY_DATABASE_WORKER_PASSWORD_FILE="$missing_worker_fixture/secrets/worker-password" \
W2CPAY_DATABASE_WORKER_URL_FILE="$missing_worker_fixture/secrets/worker-url" \
W2CPAY_DATABASE_WATCHER_PASSWORD_FILE="$missing_worker_fixture/secrets/watcher-password" \
W2CPAY_DATABASE_WATCHER_URL_FILE="$missing_worker_fixture/secrets/watcher-url" \
  "$missing_worker_fixture/deploy/scripts/update.sh" \
  > "$missing_worker_fixture/stdout" 2> "$missing_worker_fixture/stderr"
missing_worker_status=$?
set -e
if [[ "$missing_worker_status" -eq 0 ]] ||
   [[ -s "$missing_worker_fixture/docker.log" ]] ||
   ! grep -Fq -- "Dedicated worker database secret is missing or unsafe" \
     "$missing_worker_fixture/stderr"; then
  echo "SECURITY TEST FAILED: missing Worker secret did not fail before Docker/migration" >&2
  exit 1
fi

missing_reconciler_fixture="$(make_fixture missing-reconciler-secret)"
rm -f -- "$missing_reconciler_fixture/secrets/reconciler-url"
set +e
PATH="$missing_reconciler_fixture/bin:$PATH" \
W2CPAY_TEST_DOCKER_LOG="$missing_reconciler_fixture/docker.log" \
W2CPAY_TEST_DOCKER_STATE="$missing_reconciler_fixture/state" \
W2CPAY_UPDATE_MODE=pull \
W2CPAY_DATABASE_AUTH_PASSWORD_FILE="$missing_reconciler_fixture/secrets/auth-password" \
W2CPAY_DATABASE_AUTH_URL_FILE="$missing_reconciler_fixture/secrets/auth-url" \
W2CPAY_AUTH_RATE_LIMIT_KEY_FILE="$missing_reconciler_fixture/secrets/auth-rate-limit-key" \
W2CPAY_DATABASE_RATE_INGESTOR_PASSWORD_FILE="$missing_reconciler_fixture/secrets/rate-ingestor-password" \
W2CPAY_DATABASE_RATE_INGESTOR_URL_FILE="$missing_reconciler_fixture/secrets/rate-ingestor-url" \
W2CPAY_DATABASE_WORKER_PASSWORD_FILE="$missing_reconciler_fixture/secrets/worker-password" \
W2CPAY_DATABASE_WORKER_URL_FILE="$missing_reconciler_fixture/secrets/worker-url" \
W2CPAY_DATABASE_WATCHER_PASSWORD_FILE="$missing_reconciler_fixture/secrets/watcher-password" \
W2CPAY_DATABASE_WATCHER_URL_FILE="$missing_reconciler_fixture/secrets/watcher-url" \
  "$missing_reconciler_fixture/deploy/scripts/update.sh" \
  > "$missing_reconciler_fixture/stdout" 2> "$missing_reconciler_fixture/stderr"
missing_reconciler_status=$?
set -e
if [[ "$missing_reconciler_status" -eq 0 ]] ||
   [[ -s "$missing_reconciler_fixture/docker.log" ]] ||
   ! grep -Fq -- "Dedicated reconciler database secret is missing or unsafe" \
     "$missing_reconciler_fixture/stderr"; then
  echo "SECURITY TEST FAILED: missing Reconciler secret did not fail before Docker/migration" >&2
  exit 1
fi

stop_failure_fixture="$(make_fixture stop-failure)"
set +e
PATH="$stop_failure_fixture/bin:$PATH" \
W2CPAY_TEST_DOCKER_LOG="$stop_failure_fixture/docker.log" \
W2CPAY_TEST_DOCKER_STATE="$stop_failure_fixture/state" \
W2CPAY_TEST_FAIL_STOP=1 \
W2CPAY_UPDATE_MODE=pull \
W2CPAY_DATABASE_AUTH_PASSWORD_FILE="$stop_failure_fixture/secrets/auth-password" \
W2CPAY_DATABASE_AUTH_URL_FILE="$stop_failure_fixture/secrets/auth-url" \
W2CPAY_AUTH_RATE_LIMIT_KEY_FILE="$stop_failure_fixture/secrets/auth-rate-limit-key" \
W2CPAY_DATABASE_RATE_INGESTOR_PASSWORD_FILE="$stop_failure_fixture/secrets/rate-ingestor-password" \
W2CPAY_DATABASE_RATE_INGESTOR_URL_FILE="$stop_failure_fixture/secrets/rate-ingestor-url" \
W2CPAY_DATABASE_WORKER_PASSWORD_FILE="$stop_failure_fixture/secrets/worker-password" \
W2CPAY_DATABASE_WORKER_URL_FILE="$stop_failure_fixture/secrets/worker-url" \
W2CPAY_DATABASE_WATCHER_PASSWORD_FILE="$stop_failure_fixture/secrets/watcher-password" \
W2CPAY_DATABASE_WATCHER_URL_FILE="$stop_failure_fixture/secrets/watcher-url" \
  "$stop_failure_fixture/deploy/scripts/update.sh" \
  > "$stop_failure_fixture/stdout" 2> "$stop_failure_fixture/stderr"
stop_failure_status=$?
set -e
if [[ "$stop_failure_status" -eq 0 ]] ||
   grep -Fq -- " run --rm --no-deps migrate quiesce-admin-auth" \
     "$stop_failure_fixture/docker.log" ||
   grep -Eq -- " run --rm --no-deps migrate up-to 54$" \
     "$stop_failure_fixture/docker.log" ||
   [[ "$(grep -Fc -- " stop --timeout 30 api worker rate-ingestor watcher matcher reconciler" \
      "$stop_failure_fixture/docker.log")" -lt 2 ]]; then
  echo "SECURITY TEST FAILED: failed Watcher stop did not abort before migration" >&2
  exit 1
fi

rate_failure_fixture="$(make_fixture rate-failure)"
set +e
PATH="$rate_failure_fixture/bin:$PATH" \
W2CPAY_TEST_DOCKER_LOG="$rate_failure_fixture/docker.log" \
W2CPAY_TEST_DOCKER_STATE="$rate_failure_fixture/state" \
W2CPAY_TEST_RATE_HEALTH=unhealthy \
W2CPAY_UPDATE_MODE=pull \
W2CPAY_DATABASE_AUTH_PASSWORD_FILE="$rate_failure_fixture/secrets/auth-password" \
W2CPAY_DATABASE_AUTH_URL_FILE="$rate_failure_fixture/secrets/auth-url" \
W2CPAY_AUTH_RATE_LIMIT_KEY_FILE="$rate_failure_fixture/secrets/auth-rate-limit-key" \
W2CPAY_DATABASE_RATE_INGESTOR_PASSWORD_FILE="$rate_failure_fixture/secrets/rate-ingestor-password" \
W2CPAY_DATABASE_RATE_INGESTOR_URL_FILE="$rate_failure_fixture/secrets/rate-ingestor-url" \
W2CPAY_DATABASE_WORKER_PASSWORD_FILE="$rate_failure_fixture/secrets/worker-password" \
W2CPAY_DATABASE_WORKER_URL_FILE="$rate_failure_fixture/secrets/worker-url" \
W2CPAY_DATABASE_WATCHER_PASSWORD_FILE="$rate_failure_fixture/secrets/watcher-password" \
W2CPAY_DATABASE_WATCHER_URL_FILE="$rate_failure_fixture/secrets/watcher-url" \
  "$rate_failure_fixture/deploy/scripts/update.sh" \
  > "$rate_failure_fixture/stdout" 2> "$rate_failure_fixture/stderr"
rate_failure_status=$?
set -e
if [[ "$rate_failure_status" -eq 0 ]] ||
   ! grep -Fq -- "Update failed health check" "$rate_failure_fixture/stderr" ||
   [[ -e "$rate_failure_fixture/state/api-started" ]] ||
   [[ -e "$rate_failure_fixture/state/worker-started" ]] ||
   [[ -e "$rate_failure_fixture/state/watcher-started" ]] ||
   [[ -e "$rate_failure_fixture/state/matcher-started" ]] ||
   [[ -e "$rate_failure_fixture/state/reconciler-started" ]]; then
  echo "SECURITY TEST FAILED: unhealthy Rate Ingestor passed update" >&2
  exit 1
fi

watcher_failure_fixture="$(make_fixture watcher-failure)"
set +e
PATH="$watcher_failure_fixture/bin:$PATH" \
W2CPAY_TEST_DOCKER_LOG="$watcher_failure_fixture/docker.log" \
W2CPAY_TEST_DOCKER_STATE="$watcher_failure_fixture/state" \
W2CPAY_TEST_WATCHER_HEALTH=unhealthy \
W2CPAY_UPDATE_MODE=pull \
W2CPAY_DATABASE_AUTH_PASSWORD_FILE="$watcher_failure_fixture/secrets/auth-password" \
W2CPAY_DATABASE_AUTH_URL_FILE="$watcher_failure_fixture/secrets/auth-url" \
W2CPAY_AUTH_RATE_LIMIT_KEY_FILE="$watcher_failure_fixture/secrets/auth-rate-limit-key" \
W2CPAY_DATABASE_RATE_INGESTOR_PASSWORD_FILE="$watcher_failure_fixture/secrets/rate-ingestor-password" \
W2CPAY_DATABASE_RATE_INGESTOR_URL_FILE="$watcher_failure_fixture/secrets/rate-ingestor-url" \
W2CPAY_DATABASE_WORKER_PASSWORD_FILE="$watcher_failure_fixture/secrets/worker-password" \
W2CPAY_DATABASE_WORKER_URL_FILE="$watcher_failure_fixture/secrets/worker-url" \
W2CPAY_DATABASE_WATCHER_PASSWORD_FILE="$watcher_failure_fixture/secrets/watcher-password" \
W2CPAY_DATABASE_WATCHER_URL_FILE="$watcher_failure_fixture/secrets/watcher-url" \
  "$watcher_failure_fixture/deploy/scripts/update.sh" \
  > "$watcher_failure_fixture/stdout" 2> "$watcher_failure_fixture/stderr"
watcher_failure_status=$?
set -e
if [[ "$watcher_failure_status" -eq 0 ]] ||
   ! grep -Fq -- "Update failed health check" "$watcher_failure_fixture/stderr" ||
   [[ -e "$watcher_failure_fixture/state/api-started" ]] ||
   [[ -e "$watcher_failure_fixture/state/worker-started" ]] ||
   [[ -e "$watcher_failure_fixture/state/rate-ingestor-started" ]] ||
   [[ -e "$watcher_failure_fixture/state/watcher-started" ]] ||
   [[ -e "$watcher_failure_fixture/state/matcher-started" ]] ||
   [[ -e "$watcher_failure_fixture/state/reconciler-started" ]]; then
  echo "SECURITY TEST FAILED: unhealthy Watcher passed update" >&2
  exit 1
fi

matcher_failure_fixture="$(make_fixture matcher-failure)"
set +e
PATH="$matcher_failure_fixture/bin:$PATH" \
W2CPAY_TEST_DOCKER_LOG="$matcher_failure_fixture/docker.log" \
W2CPAY_TEST_DOCKER_STATE="$matcher_failure_fixture/state" \
W2CPAY_TEST_MATCHER_HEALTH=unhealthy \
W2CPAY_UPDATE_MODE=pull \
W2CPAY_DATABASE_AUTH_PASSWORD_FILE="$matcher_failure_fixture/secrets/auth-password" \
W2CPAY_DATABASE_AUTH_URL_FILE="$matcher_failure_fixture/secrets/auth-url" \
W2CPAY_AUTH_RATE_LIMIT_KEY_FILE="$matcher_failure_fixture/secrets/auth-rate-limit-key" \
W2CPAY_DATABASE_RATE_INGESTOR_PASSWORD_FILE="$matcher_failure_fixture/secrets/rate-ingestor-password" \
W2CPAY_DATABASE_RATE_INGESTOR_URL_FILE="$matcher_failure_fixture/secrets/rate-ingestor-url" \
W2CPAY_DATABASE_WORKER_PASSWORD_FILE="$matcher_failure_fixture/secrets/worker-password" \
W2CPAY_DATABASE_WORKER_URL_FILE="$matcher_failure_fixture/secrets/worker-url" \
W2CPAY_DATABASE_WATCHER_PASSWORD_FILE="$matcher_failure_fixture/secrets/watcher-password" \
W2CPAY_DATABASE_WATCHER_URL_FILE="$matcher_failure_fixture/secrets/watcher-url" \
  "$matcher_failure_fixture/deploy/scripts/update.sh" \
  > "$matcher_failure_fixture/stdout" 2> "$matcher_failure_fixture/stderr"
matcher_failure_status=$?
set -e
if [[ "$matcher_failure_status" -eq 0 ]] ||
   ! grep -Fq -- "Update failed health check" "$matcher_failure_fixture/stderr" ||
   [[ -e "$matcher_failure_fixture/state/api-started" ]] ||
   [[ -e "$matcher_failure_fixture/state/worker-started" ]] ||
   [[ -e "$matcher_failure_fixture/state/rate-ingestor-started" ]] ||
   [[ -e "$matcher_failure_fixture/state/watcher-started" ]] ||
   [[ -e "$matcher_failure_fixture/state/matcher-started" ]] ||
   [[ -e "$matcher_failure_fixture/state/reconciler-started" ]]; then
  echo "SECURITY TEST FAILED: unhealthy Matcher passed update" >&2
  exit 1
fi

reconciler_failure_fixture="$(make_fixture reconciler-failure)"
set +e
PATH="$reconciler_failure_fixture/bin:$PATH" \
W2CPAY_TEST_DOCKER_LOG="$reconciler_failure_fixture/docker.log" \
W2CPAY_TEST_DOCKER_STATE="$reconciler_failure_fixture/state" \
W2CPAY_TEST_RECONCILER_HEALTH=unhealthy \
W2CPAY_UPDATE_MODE=pull \
W2CPAY_DATABASE_AUTH_PASSWORD_FILE="$reconciler_failure_fixture/secrets/auth-password" \
W2CPAY_DATABASE_AUTH_URL_FILE="$reconciler_failure_fixture/secrets/auth-url" \
W2CPAY_AUTH_RATE_LIMIT_KEY_FILE="$reconciler_failure_fixture/secrets/auth-rate-limit-key" \
W2CPAY_DATABASE_RATE_INGESTOR_PASSWORD_FILE="$reconciler_failure_fixture/secrets/rate-ingestor-password" \
W2CPAY_DATABASE_RATE_INGESTOR_URL_FILE="$reconciler_failure_fixture/secrets/rate-ingestor-url" \
W2CPAY_DATABASE_WORKER_PASSWORD_FILE="$reconciler_failure_fixture/secrets/worker-password" \
W2CPAY_DATABASE_WORKER_URL_FILE="$reconciler_failure_fixture/secrets/worker-url" \
W2CPAY_DATABASE_WATCHER_PASSWORD_FILE="$reconciler_failure_fixture/secrets/watcher-password" \
W2CPAY_DATABASE_WATCHER_URL_FILE="$reconciler_failure_fixture/secrets/watcher-url" \
  "$reconciler_failure_fixture/deploy/scripts/update.sh" \
  > "$reconciler_failure_fixture/stdout" 2> "$reconciler_failure_fixture/stderr"
reconciler_failure_status=$?
set -e
if [[ "$reconciler_failure_status" -eq 0 ]] ||
   ! grep -Fq -- "Update failed health check" "$reconciler_failure_fixture/stderr" ||
   [[ -e "$reconciler_failure_fixture/state/api-started" ]] ||
   [[ -e "$reconciler_failure_fixture/state/worker-started" ]] ||
   [[ -e "$reconciler_failure_fixture/state/rate-ingestor-started" ]] ||
   [[ -e "$reconciler_failure_fixture/state/watcher-started" ]] ||
   [[ -e "$reconciler_failure_fixture/state/matcher-started" ]] ||
   [[ -e "$reconciler_failure_fixture/state/reconciler-started" ]]; then
  echo "SECURITY TEST FAILED: unhealthy Reconciler passed update" >&2
  exit 1
fi

worker_failure_fixture="$(make_fixture worker-failure)"
set +e
PATH="$worker_failure_fixture/bin:$PATH" \
W2CPAY_TEST_DOCKER_LOG="$worker_failure_fixture/docker.log" \
W2CPAY_TEST_DOCKER_STATE="$worker_failure_fixture/state" \
W2CPAY_TEST_WORKER_HEALTH=unhealthy \
W2CPAY_UPDATE_MODE=pull \
W2CPAY_DATABASE_AUTH_PASSWORD_FILE="$worker_failure_fixture/secrets/auth-password" \
W2CPAY_DATABASE_AUTH_URL_FILE="$worker_failure_fixture/secrets/auth-url" \
W2CPAY_AUTH_RATE_LIMIT_KEY_FILE="$worker_failure_fixture/secrets/auth-rate-limit-key" \
W2CPAY_DATABASE_RATE_INGESTOR_PASSWORD_FILE="$worker_failure_fixture/secrets/rate-ingestor-password" \
W2CPAY_DATABASE_RATE_INGESTOR_URL_FILE="$worker_failure_fixture/secrets/rate-ingestor-url" \
W2CPAY_DATABASE_WORKER_PASSWORD_FILE="$worker_failure_fixture/secrets/worker-password" \
W2CPAY_DATABASE_WORKER_URL_FILE="$worker_failure_fixture/secrets/worker-url" \
W2CPAY_DATABASE_WATCHER_PASSWORD_FILE="$worker_failure_fixture/secrets/watcher-password" \
W2CPAY_DATABASE_WATCHER_URL_FILE="$worker_failure_fixture/secrets/watcher-url" \
  "$worker_failure_fixture/deploy/scripts/update.sh" \
  > "$worker_failure_fixture/stdout" 2> "$worker_failure_fixture/stderr"
worker_failure_status=$?
set -e
if [[ "$worker_failure_status" -eq 0 ]] ||
   ! grep -Fq -- "Update failed health check" "$worker_failure_fixture/stderr" ||
   [[ -e "$worker_failure_fixture/state/api-started" ]] ||
   [[ -e "$worker_failure_fixture/state/worker-started" ]] ||
   [[ -e "$worker_failure_fixture/state/rate-ingestor-started" ]] ||
   [[ -e "$worker_failure_fixture/state/watcher-started" ]] ||
   [[ -e "$worker_failure_fixture/state/matcher-started" ]] ||
   [[ -e "$worker_failure_fixture/state/reconciler-started" ]]; then
  echo "SECURITY TEST FAILED: unhealthy Worker passed update" >&2
  exit 1
fi

failure_fixture="$(make_fixture failure)"
failure_log="$failure_fixture/docker.log"
failure_state="$failure_fixture/state"

set +e
PATH="$failure_fixture/bin:$PATH" \
W2CPAY_TEST_DOCKER_LOG="$failure_log" \
W2CPAY_TEST_DOCKER_STATE="$failure_state" \
W2CPAY_TEST_FAIL_QUIESCE=1 \
W2CPAY_UPDATE_MODE=pull \
W2CPAY_DATABASE_AUTH_PASSWORD_FILE="$failure_fixture/secrets/auth-password" \
W2CPAY_DATABASE_AUTH_URL_FILE="$failure_fixture/secrets/auth-url" \
W2CPAY_AUTH_RATE_LIMIT_KEY_FILE="$failure_fixture/secrets/auth-rate-limit-key" \
W2CPAY_DATABASE_RATE_INGESTOR_PASSWORD_FILE="$failure_fixture/secrets/rate-ingestor-password" \
W2CPAY_DATABASE_RATE_INGESTOR_URL_FILE="$failure_fixture/secrets/rate-ingestor-url" \
W2CPAY_DATABASE_WORKER_PASSWORD_FILE="$failure_fixture/secrets/worker-password" \
W2CPAY_DATABASE_WORKER_URL_FILE="$failure_fixture/secrets/worker-url" \
W2CPAY_DATABASE_WATCHER_PASSWORD_FILE="$failure_fixture/secrets/watcher-password" \
W2CPAY_DATABASE_WATCHER_URL_FILE="$failure_fixture/secrets/watcher-url" \
  "$failure_fixture/deploy/scripts/update.sh" \
  > "$failure_fixture/stdout" 2> "$failure_fixture/stderr"
failure_status=$?
set -e

if [[ "$failure_status" -eq 0 ]]; then
  echo "SECURITY TEST FAILED: failed quiesce did not stop the update" >&2
  exit 1
fi
if grep -Eq -- " run --rm --no-deps migrate up-to 54$" "$failure_log" ||
   grep -Fq -- " run --rm --no-deps migrate quiesce-chain-watcher" "$failure_log" ||
   grep -Fq -- " provision-runtime-logins" "$failure_log" ||
   grep -Fq -- " up -d --no-build --no-deps --remove-orphans" "$failure_log"; then
  echo "SECURITY TEST FAILED: update continued after failed quiesce" >&2
  cat "$failure_log" >&2
  exit 1
fi
if ! grep -Fq -- "intentionally fail-closed" "$failure_fixture/stderr"; then
  echo "SECURITY TEST FAILED: failed quiesce did not report fail-closed state" >&2
  cat "$failure_fixture/stderr" >&2
  exit 1
fi
if [[ -e "$failure_fixture/deploy/state/.update.lock" ]]; then
  echo "SECURITY TEST FAILED: failed update left its owned lock behind" >&2
  exit 1
fi

chain_failure_fixture="$(make_fixture chain-quiesce-failure)"
chain_failure_log="$chain_failure_fixture/docker.log"
set +e
PATH="$chain_failure_fixture/bin:$PATH" \
W2CPAY_TEST_DOCKER_LOG="$chain_failure_log" \
W2CPAY_TEST_DOCKER_STATE="$chain_failure_fixture/state" \
W2CPAY_TEST_FAIL_CHAIN_QUIESCE=1 \
W2CPAY_UPDATE_MODE=pull \
W2CPAY_DATABASE_AUTH_PASSWORD_FILE="$chain_failure_fixture/secrets/auth-password" \
W2CPAY_DATABASE_AUTH_URL_FILE="$chain_failure_fixture/secrets/auth-url" \
W2CPAY_AUTH_RATE_LIMIT_KEY_FILE="$chain_failure_fixture/secrets/auth-rate-limit-key" \
W2CPAY_DATABASE_RATE_INGESTOR_PASSWORD_FILE="$chain_failure_fixture/secrets/rate-ingestor-password" \
W2CPAY_DATABASE_RATE_INGESTOR_URL_FILE="$chain_failure_fixture/secrets/rate-ingestor-url" \
W2CPAY_DATABASE_WORKER_PASSWORD_FILE="$chain_failure_fixture/secrets/worker-password" \
W2CPAY_DATABASE_WORKER_URL_FILE="$chain_failure_fixture/secrets/worker-url" \
W2CPAY_DATABASE_WATCHER_PASSWORD_FILE="$chain_failure_fixture/secrets/watcher-password" \
W2CPAY_DATABASE_WATCHER_URL_FILE="$chain_failure_fixture/secrets/watcher-url" \
  "$chain_failure_fixture/deploy/scripts/update.sh" \
  > "$chain_failure_fixture/stdout" 2> "$chain_failure_fixture/stderr"
chain_failure_status=$?
set -e
if [[ "$chain_failure_status" -eq 0 ]] ||
   grep -Eq -- " run --rm --no-deps migrate up-to 54$" "$chain_failure_log" ||
   grep -Fq -- " provision-runtime-logins" "$chain_failure_log" ||
   ! grep -Fq -- "intentionally fail-closed" \
     "$chain_failure_fixture/stderr"; then
  echo "SECURITY TEST FAILED: failed chain quiesce did not stop the update" >&2
  exit 1
fi

locked_fixture="$(make_fixture locked)"
mkdir -p "$locked_fixture/deploy/state/.update.lock"
locked_log="$locked_fixture/docker.log"

set +e
PATH="$locked_fixture/bin:$PATH" \
W2CPAY_TEST_DOCKER_LOG="$locked_log" \
W2CPAY_TEST_DOCKER_STATE="$locked_fixture/state" \
W2CPAY_UPDATE_MODE=pull \
W2CPAY_DATABASE_AUTH_PASSWORD_FILE="$locked_fixture/secrets/auth-password" \
W2CPAY_DATABASE_AUTH_URL_FILE="$locked_fixture/secrets/auth-url" \
W2CPAY_AUTH_RATE_LIMIT_KEY_FILE="$locked_fixture/secrets/auth-rate-limit-key" \
W2CPAY_DATABASE_RATE_INGESTOR_PASSWORD_FILE="$locked_fixture/secrets/rate-ingestor-password" \
W2CPAY_DATABASE_RATE_INGESTOR_URL_FILE="$locked_fixture/secrets/rate-ingestor-url" \
W2CPAY_DATABASE_WORKER_PASSWORD_FILE="$locked_fixture/secrets/worker-password" \
W2CPAY_DATABASE_WORKER_URL_FILE="$locked_fixture/secrets/worker-url" \
W2CPAY_DATABASE_WATCHER_PASSWORD_FILE="$locked_fixture/secrets/watcher-password" \
W2CPAY_DATABASE_WATCHER_URL_FILE="$locked_fixture/secrets/watcher-url" \
  "$locked_fixture/deploy/scripts/update.sh" \
  > "$locked_fixture/stdout" 2> "$locked_fixture/stderr"
locked_status=$?
set -e

if [[ "$locked_status" -eq 0 ]] ||
   [[ -s "$locked_log" ]] ||
   ! grep -Fq -- "Another update may be active" "$locked_fixture/stderr"; then
  echo "SECURITY TEST FAILED: existing update lock was not enforced" >&2
  exit 1
fi

production_fixture="$(make_fixture production-forced-gate)"
production_log="$production_fixture/docker.log"
PATH="$production_fixture/bin:$PATH" \
W2CPAY_TEST_DOCKER_LOG="$production_log" \
W2CPAY_TEST_DOCKER_STATE="$production_fixture/state" \
W2CPAY_TEST_GATE_LOG="$production_fixture/gate.log" \
W2CPAY_ENVIRONMENT=production \
W2CPAY_PRODUCTION_RELEASE=0 \
W2CPAY_UPDATE_MODE=pull \
W2CPAY_DATABASE_AUTH_PASSWORD_FILE="$production_fixture/secrets/auth-password" \
W2CPAY_DATABASE_AUTH_URL_FILE="$production_fixture/secrets/auth-url" \
W2CPAY_AUTH_RATE_LIMIT_KEY_FILE="$production_fixture/secrets/auth-rate-limit-key" \
W2CPAY_DATABASE_RATE_INGESTOR_PASSWORD_FILE="$production_fixture/secrets/rate-ingestor-password" \
W2CPAY_DATABASE_RATE_INGESTOR_URL_FILE="$production_fixture/secrets/rate-ingestor-url" \
W2CPAY_DATABASE_WORKER_PASSWORD_FILE="$production_fixture/secrets/worker-password" \
W2CPAY_DATABASE_WORKER_URL_FILE="$production_fixture/secrets/worker-url" \
W2CPAY_DATABASE_WATCHER_PASSWORD_FILE="$production_fixture/secrets/watcher-password" \
W2CPAY_DATABASE_WATCHER_URL_FILE="$production_fixture/secrets/watcher-url" \
  "$production_fixture/deploy/scripts/update.sh" \
  > "$production_fixture/stdout" 2> "$production_fixture/stderr"

approved_state="$production_fixture/deploy/state/approved-rollback-image.env"
gate_line="$(command_line "$production_fixture/gate.log" gate)"
pull_line="$(command_line "$production_log" ' pull api worker watcher')"
stop_line="$(command_line "$production_log" ' stop --timeout 30 api')"
if [[ "$gate_line" -ne 1 || -z "$pull_line" || -z "$stop_line" ]] ||
   [[ "$(sed -n '1p' "$approved_state")" != 'format=w2cpay-approved-rollback-v2' ]] ||
   ! grep -Eq '^release_authority_id=[0-9a-f]{64}$' "$approved_state" ||
   [[ "$(sed -n '3p' "$approved_state")" != 'release_image_digest=sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc' ]] ||
   [[ "$(sed -n '4p' "$approved_state")" != 'rollback_image_digest=sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' ]] ||
   [[ "$(sed -n '5p' "$approved_state")" != 'migrations_tree_sha256=dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd' ]] ||
   [[ "$(wc -l < "$approved_state")" -ne 5 ]] ||
   [[ "$(stat -c '%a' "$approved_state")" != 600 ]] ||
   [[ -e "$production_fixture/deploy/state/previous-app-image-id" ]]; then
  echo "SECURITY TEST FAILED: production did not persist only the gate-approved rollback digest" >&2
  exit 1
fi

# The signed gate result is the release authority. Compose re-reads --env-file
# on every invocation, so a post-gate edit must not replace any of the four
# approved release images before pull, migration, service creation, or health
# verification.
toctou_fixture="$(make_fixture post-gate-env-toctou)"
run_production_update "$toctou_fixture" \
  W2CPAY_TEST_MUTATE_ENV_ON_PULL_FILE="$toctou_fixture/.env" \
  W2CPAY_TEST_RECORD_GATE_ENV=1 \
  > "$toctou_fixture/stdout" 2> "$toctou_fixture/stderr"

gate_snapshot="$(sed -n 's/^env_file=//p' "$toctou_fixture/gate.log")"
approved_compose_prefix="images=registry.example/w2cpay@sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc|registry.example/w2cpay-admin-web@sha256:eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee|registry.example/w2cpay-checkout-web@sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff|registry.example/w2cpay-nginx@sha256:1111111111111111111111111111111111111111111111111111111111111111 infra=registry.example/postgres@sha256:1212121212121212121212121212121212121212121212121212121212121212|registry.example/redis@sha256:1313131313131313131313131313131313131313131313131313131313131313 config=$toctou_fixture/secrets/matcher-url env_file=$gate_snapshot"
toctou_pull_line="$(command_line "$toctou_fixture/docker.log" ' pull api worker watcher')"
toctou_compose_count=0
while IFS= read -r compose_log_line; do
  [[ -n "$compose_log_line" ]] || continue
  toctou_compose_count=$((toctou_compose_count + 1))
  if [[ "$compose_log_line" != "$approved_compose_prefix cmd=compose "* ]] ||
     [[ "$compose_log_line" == *evil.example* || "$compose_log_line" == *'/evil/'* ]]; then
    echo "SECURITY TEST FAILED: post-gate .env mutation changed later Compose configuration" >&2
    printf '%s\n' "$compose_log_line" >&2
    exit 1
  fi
done < <(
  tail -n +"$toctou_pull_line" "$toctou_fixture/docker.log" |
    grep -F -- ' cmd=compose ' || true
)
if [[ -z "$toctou_pull_line" || "$toctou_compose_count" -lt 10 ]] ||
   [[ "$gate_snapshot" != "$toctou_fixture/deploy/state/.update.lock/frozen-env."* ]] ||
   [[ "$(sed -n 's/^env_mode=//p' "$toctou_fixture/gate.log")" != 600 ]] ||
   [[ "$(sed -n 's/^postgres_image=//p' "$toctou_fixture/gate.log")" != 'registry.example/postgres@sha256:1212121212121212121212121212121212121212121212121212121212121212' ]] ||
   [[ "$(sed -n 's/^redis_image=//p' "$toctou_fixture/gate.log")" != 'registry.example/redis@sha256:1313131313131313131313131313131313131313131313131313131313131313' ]] ||
   [[ "$(sed -n 's/^matcher_url_file=//p' "$toctou_fixture/gate.log")" != "$toctou_fixture/secrets/matcher-url" ]] ||
   [[ -e "$gate_snapshot" || -L "$gate_snapshot" ]] ||
   [[ -e "$toctou_fixture/deploy/state/.update.lock" ]] ||
   ! grep -Fq -- 'W2CPAY_IMAGE=evil.example/w2cpay@sha256:9999999999999999999999999999999999999999999999999999999999999999' \
     "$toctou_fixture/.env" ||
   ! grep -Fq -- 'W2CPAY_NGINX_IMAGE=evil.example/nginx@sha256:6666666666666666666666666666666666666666666666666666666666666666' \
     "$toctou_fixture/.env" ||
   ! grep -Fq -- 'W2CPAY_POSTGRES_IMAGE=evil.example/postgres@sha256:1414141414141414141414141414141414141414141414141414141414141414' \
     "$toctou_fixture/.env" ||
   ! grep -Fq -- 'W2CPAY_REDIS_IMAGE=evil.example/redis@sha256:1515151515151515151515151515151515151515151515151515151515151515' \
     "$toctou_fixture/.env" ||
   ! grep -Fq -- 'W2CPAY_DATABASE_MATCHER_URL_FILE=/evil/attacker-controlled-matcher-url' \
     "$toctou_fixture/.env" ||
   ! grep -Fq -- ' ps --all -q admin-web' "$toctou_fixture/docker.log" ||
   ! grep -Fq -- ' ps --all -q checkout-web' "$toctou_fixture/docker.log" ||
   ! grep -Fq -- ' ps --all -q nginx' "$toctou_fixture/docker.log"; then
  echo "SECURITY TEST FAILED: post-gate .env TOCTOU scenario was incomplete" >&2
  cat "$toctou_fixture/gate.log" >&2
  cat "$toctou_fixture/docker.log" >&2
  exit 1
fi

# Every money runtime and public web container must be bound to both the image
# ID resolved from the approved digest and this update's fresh generation.
# One mismatch in either dimension must fail the update after container create.
release_services=(
  api worker watcher rate-ingestor matcher reconciler
  admin-web checkout-web nginx
)
for drift_kind in image generation; do
  for drift_service in "${release_services[@]}"; do
    drift_fixture="$(make_fixture "drift-$drift_kind-$drift_service")"
    set +e
    if [[ "$drift_kind" == image ]]; then
      run_production_update "$drift_fixture" \
        W2CPAY_TEST_DRIFT_IMAGE_SERVICE="$drift_service" \
        > "$drift_fixture/stdout" 2> "$drift_fixture/stderr"
    else
      run_production_update "$drift_fixture" \
        W2CPAY_TEST_DRIFT_GENERATION_SERVICE="$drift_service" \
        > "$drift_fixture/stdout" 2> "$drift_fixture/stderr"
    fi
    drift_status=$?
    set -e
    if [[ "$drift_kind" == image ]]; then
      expected_drift_error="Release attestation failed: $drift_service container image mismatch."
    else
      expected_drift_error="Release attestation failed: $drift_service release authority mismatch."
    fi
    if [[ "$drift_status" -eq 0 ]] ||
       ! grep -Fq -- ' up -d --no-build --no-deps --remove-orphans api worker rate-ingestor watcher matcher reconciler admin-web checkout-web nginx' "$drift_fixture/docker.log" ||
       ! grep -Fq -- "$expected_drift_error" "$drift_fixture/stderr" ||
       [[ -e "$drift_fixture/deploy/state/.update.lock" ]] ||
       find "$drift_fixture/deploy/state" -maxdepth 2 -name 'frozen-env.*' -print -quit | grep -q . ||
       grep -Fq -- 'Update complete' "$drift_fixture/stdout"; then
      echo "SECURITY TEST FAILED: $drift_service $drift_kind drift did not fail closed" >&2
      cat "$drift_fixture/docker.log" >&2
      cat "$drift_fixture/stderr" >&2
      exit 1
    fi
  done
done

staging_fixture="$(make_fixture staging-forced-gate)"
set +e
PATH="$staging_fixture/bin:$PATH" \
W2CPAY_TEST_DOCKER_LOG="$staging_fixture/docker.log" \
W2CPAY_TEST_DOCKER_STATE="$staging_fixture/state" \
W2CPAY_TEST_GATE_LOG="$staging_fixture/gate.log" \
W2CPAY_TEST_GATE_FAIL=1 \
W2CPAY_ENVIRONMENT=staging \
W2CPAY_PRODUCTION_RELEASE=0 \
W2CPAY_UPDATE_MODE=pull \
W2CPAY_DATABASE_AUTH_PASSWORD_FILE="$staging_fixture/secrets/auth-password" \
W2CPAY_DATABASE_AUTH_URL_FILE="$staging_fixture/secrets/auth-url" \
W2CPAY_AUTH_RATE_LIMIT_KEY_FILE="$staging_fixture/secrets/auth-rate-limit-key" \
W2CPAY_DATABASE_RATE_INGESTOR_PASSWORD_FILE="$staging_fixture/secrets/rate-ingestor-password" \
W2CPAY_DATABASE_RATE_INGESTOR_URL_FILE="$staging_fixture/secrets/rate-ingestor-url" \
W2CPAY_DATABASE_WORKER_PASSWORD_FILE="$staging_fixture/secrets/worker-password" \
W2CPAY_DATABASE_WORKER_URL_FILE="$staging_fixture/secrets/worker-url" \
W2CPAY_DATABASE_WATCHER_PASSWORD_FILE="$staging_fixture/secrets/watcher-password" \
W2CPAY_DATABASE_WATCHER_URL_FILE="$staging_fixture/secrets/watcher-url" \
  "$staging_fixture/deploy/scripts/update.sh" \
  > "$staging_fixture/stdout" 2> "$staging_fixture/stderr"
staging_status=$?
set -e
if [[ "$staging_status" -eq 0 ]] ||
   [[ "$(cat "$staging_fixture/gate.log")" != gate ]] ||
   grep -Eq -- ' (build|pull|stop)($| )' "$staging_fixture/docker.log" ||
   [[ -e "$staging_fixture/deploy/state/approved-rollback-image.env" ]]; then
  echo "SECURITY TEST FAILED: staging bypassed or continued after its mandatory release gate" >&2
  exit 1
fi

ambiguous_fixture="$(make_fixture ambiguous-gate-result)"
set +e
PATH="$ambiguous_fixture/bin:$PATH" \
W2CPAY_TEST_DOCKER_LOG="$ambiguous_fixture/docker.log" \
W2CPAY_TEST_DOCKER_STATE="$ambiguous_fixture/state" \
W2CPAY_TEST_GATE_LOG="$ambiguous_fixture/gate.log" \
W2CPAY_TEST_GATE_RESULT=$'release_image_digest=sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc;admin_web_image_digest=sha256:eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee;checkout_web_image_digest=sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff;nginx_image_digest=sha256:1111111111111111111111111111111111111111111111111111111111111111;rollback_image_digest=sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa;migrations_tree_sha256=dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd\nunknown=second-line\n' \
W2CPAY_ENVIRONMENT=production \
W2CPAY_PRODUCTION_RELEASE=0 \
W2CPAY_UPDATE_MODE=pull \
W2CPAY_DATABASE_AUTH_PASSWORD_FILE="$ambiguous_fixture/secrets/auth-password" \
W2CPAY_DATABASE_AUTH_URL_FILE="$ambiguous_fixture/secrets/auth-url" \
W2CPAY_AUTH_RATE_LIMIT_KEY_FILE="$ambiguous_fixture/secrets/auth-rate-limit-key" \
W2CPAY_DATABASE_RATE_INGESTOR_PASSWORD_FILE="$ambiguous_fixture/secrets/rate-ingestor-password" \
W2CPAY_DATABASE_RATE_INGESTOR_URL_FILE="$ambiguous_fixture/secrets/rate-ingestor-url" \
W2CPAY_DATABASE_WORKER_PASSWORD_FILE="$ambiguous_fixture/secrets/worker-password" \
W2CPAY_DATABASE_WORKER_URL_FILE="$ambiguous_fixture/secrets/worker-url" \
W2CPAY_DATABASE_WATCHER_PASSWORD_FILE="$ambiguous_fixture/secrets/watcher-password" \
W2CPAY_DATABASE_WATCHER_URL_FILE="$ambiguous_fixture/secrets/watcher-url" \
  "$ambiguous_fixture/deploy/scripts/update.sh" \
  > "$ambiguous_fixture/stdout" 2> "$ambiguous_fixture/stderr"
ambiguous_status=$?
set -e
if [[ "$ambiguous_status" -eq 0 ]] ||
   ! grep -Fq -- "non-canonical result" "$ambiguous_fixture/stderr" ||
   grep -Eq -- ' (build|pull|stop)($| )' "$ambiguous_fixture/docker.log" ||
   [[ -e "$ambiguous_fixture/deploy/state/approved-rollback-image.env" ]]; then
  echo "SECURITY TEST FAILED: ambiguous gate stdout became rollback authority" >&2
  exit 1
fi

development_fixture="$(make_fixture development-explicit-gate)"
PATH="$development_fixture/bin:$PATH" \
W2CPAY_TEST_DOCKER_LOG="$development_fixture/docker.log" \
W2CPAY_TEST_DOCKER_STATE="$development_fixture/state" \
W2CPAY_TEST_GATE_LOG="$development_fixture/gate.log" \
W2CPAY_ENVIRONMENT=development \
W2CPAY_PRODUCTION_RELEASE=1 \
W2CPAY_UPDATE_MODE=pull \
W2CPAY_DATABASE_AUTH_PASSWORD_FILE="$development_fixture/secrets/auth-password" \
W2CPAY_DATABASE_AUTH_URL_FILE="$development_fixture/secrets/auth-url" \
W2CPAY_AUTH_RATE_LIMIT_KEY_FILE="$development_fixture/secrets/auth-rate-limit-key" \
W2CPAY_DATABASE_RATE_INGESTOR_PASSWORD_FILE="$development_fixture/secrets/rate-ingestor-password" \
W2CPAY_DATABASE_RATE_INGESTOR_URL_FILE="$development_fixture/secrets/rate-ingestor-url" \
W2CPAY_DATABASE_WORKER_PASSWORD_FILE="$development_fixture/secrets/worker-password" \
W2CPAY_DATABASE_WORKER_URL_FILE="$development_fixture/secrets/worker-url" \
W2CPAY_DATABASE_WATCHER_PASSWORD_FILE="$development_fixture/secrets/watcher-password" \
W2CPAY_DATABASE_WATCHER_URL_FILE="$development_fixture/secrets/watcher-url" \
  "$development_fixture/deploy/scripts/update.sh" \
  > "$development_fixture/stdout" 2> "$development_fixture/stderr"
if [[ "$(cat "$development_fixture/gate.log")" != gate ]] ||
   [[ ! -f "$development_fixture/deploy/state/approved-rollback-image.env" ]]; then
  echo "SECURITY TEST FAILED: development could not explicitly request the release gate" >&2
  exit 1
fi

directory_state_fixture="$(make_fixture directory-state-target)"
mkdir -p "$directory_state_fixture/deploy/state/approved-rollback-image.env"
set +e
PATH="$directory_state_fixture/bin:$PATH" \
W2CPAY_TEST_DOCKER_LOG="$directory_state_fixture/docker.log" \
W2CPAY_TEST_DOCKER_STATE="$directory_state_fixture/state" \
W2CPAY_TEST_GATE_LOG="$directory_state_fixture/gate.log" \
W2CPAY_ENVIRONMENT=production \
W2CPAY_UPDATE_MODE=pull \
W2CPAY_DATABASE_AUTH_PASSWORD_FILE="$directory_state_fixture/secrets/auth-password" \
W2CPAY_DATABASE_AUTH_URL_FILE="$directory_state_fixture/secrets/auth-url" \
W2CPAY_AUTH_RATE_LIMIT_KEY_FILE="$directory_state_fixture/secrets/auth-rate-limit-key" \
W2CPAY_DATABASE_RATE_INGESTOR_PASSWORD_FILE="$directory_state_fixture/secrets/rate-ingestor-password" \
W2CPAY_DATABASE_RATE_INGESTOR_URL_FILE="$directory_state_fixture/secrets/rate-ingestor-url" \
W2CPAY_DATABASE_WORKER_PASSWORD_FILE="$directory_state_fixture/secrets/worker-password" \
W2CPAY_DATABASE_WORKER_URL_FILE="$directory_state_fixture/secrets/worker-url" \
W2CPAY_DATABASE_WATCHER_PASSWORD_FILE="$directory_state_fixture/secrets/watcher-password" \
W2CPAY_DATABASE_WATCHER_URL_FILE="$directory_state_fixture/secrets/watcher-url" \
  "$directory_state_fixture/deploy/scripts/update.sh" \
  > "$directory_state_fixture/stdout" 2> "$directory_state_fixture/stderr"
directory_state_status=$?
set -e
if [[ "$directory_state_status" -eq 0 ]] ||
   ! grep -Fq -- "Approved rollback state path is unsafe" "$directory_state_fixture/stderr" ||
   grep -Eq -- ' (pull|build|stop)($| )' "$directory_state_fixture/docker.log"; then
  echo "SECURITY TEST FAILED: a directory target made rollback authority persistence fail open" >&2
  exit 1
fi

consumed_state_fixture="$(make_fixture consumed-state-target)"
mkdir -p "$consumed_state_fixture/deploy/state"
printf '%s\n' consumed > "$consumed_state_fixture/deploy/state/approved-rollback-image.env.in-progress"
set +e
PATH="$consumed_state_fixture/bin:$PATH" \
W2CPAY_TEST_DOCKER_LOG="$consumed_state_fixture/docker.log" \
W2CPAY_TEST_DOCKER_STATE="$consumed_state_fixture/state" \
W2CPAY_UPDATE_MODE=pull \
W2CPAY_DATABASE_AUTH_PASSWORD_FILE="$consumed_state_fixture/secrets/auth-password" \
W2CPAY_DATABASE_AUTH_URL_FILE="$consumed_state_fixture/secrets/auth-url" \
W2CPAY_AUTH_RATE_LIMIT_KEY_FILE="$consumed_state_fixture/secrets/auth-rate-limit-key" \
W2CPAY_DATABASE_RATE_INGESTOR_PASSWORD_FILE="$consumed_state_fixture/secrets/rate-ingestor-password" \
W2CPAY_DATABASE_RATE_INGESTOR_URL_FILE="$consumed_state_fixture/secrets/rate-ingestor-url" \
W2CPAY_DATABASE_WORKER_PASSWORD_FILE="$consumed_state_fixture/secrets/worker-password" \
W2CPAY_DATABASE_WORKER_URL_FILE="$consumed_state_fixture/secrets/worker-url" \
W2CPAY_DATABASE_WATCHER_PASSWORD_FILE="$consumed_state_fixture/secrets/watcher-password" \
W2CPAY_DATABASE_WATCHER_URL_FILE="$consumed_state_fixture/secrets/watcher-url" \
  "$consumed_state_fixture/deploy/scripts/update.sh" \
  > "$consumed_state_fixture/stdout" 2> "$consumed_state_fixture/stderr"
consumed_state_status=$?
set -e
if [[ "$consumed_state_status" -eq 0 ]] ||
   ! grep -Fq -- "requires operator resolution" "$consumed_state_fixture/stderr" ||
   grep -Eq -- ' (pull|build|stop)($| )' "$consumed_state_fixture/docker.log"; then
  echo "SECURITY TEST FAILED: an unresolved consumed rollback authority did not block update" >&2
  exit 1
fi

echo "001_update_auth_maintenance.sh: PASS"
