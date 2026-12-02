#!/usr/bin/env bash
set -Eeuo pipefail

repo_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
env_file="${W2CPAY_ENV_FILE:-$repo_dir/.env}"
state_dir="$repo_dir/deploy/state"
state_file="$state_dir/approved-rollback-image.env"
in_progress_state_file="$state_file.in-progress"
deployment_lock_dir="$state_dir/.update.lock"
deployment_lock_identity=""
rollback_tag="${W2CPAY_ROLLBACK_TAG:-w2cpay:rollback-candidate}"
rollback_started=0
schema_lease_name=""
compatibility_file=""
compose=(docker compose --file "$repo_dir/docker-compose.yml")
[[ -r "$env_file" ]] && compose+=(--env-file "$env_file")
source "$repo_dir/deploy/scripts/evidence-kv-lib.sh"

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

release_deployment_lock() {
  local current_identity
  [[ -n "$deployment_lock_identity" &&
     ! -L "$deployment_lock_dir" &&
     -d "$deployment_lock_dir" ]] || return 0
  current_identity="$(stat -c '%d:%i' -- "$deployment_lock_dir" 2>/dev/null || true)"
  [[ "$current_identity" == "$deployment_lock_identity" ]] || {
    echo "Refusing to release a replaced deployment lock directory." >&2
    return 1
  }
  rmdir -- "$deployment_lock_dir"
  deployment_lock_identity=""
}

cleanup_schema_lease() {
  if [[ -n "$schema_lease_name" ]]; then
    docker rm -f "$schema_lease_name" >/dev/null 2>&1 || true
    schema_lease_name=""
  fi
}

cleanup_rollback() {
  cleanup_schema_lease
  [[ -z "$compatibility_file" ]] || rm -f -- "$compatibility_file"
  release_deployment_lock
}
trap cleanup_rollback EXIT

report_failed_rollback() {
  local status=$?
  trap - ERR
  if (( rollback_started )); then
    "${compose[@]}" stop --timeout 30 api worker watcher rate-ingestor matcher reconciler \
      >/dev/null 2>&1 || true
  fi
  exit "$status"
}
trap report_failed_rollback ERR

[[ "${W2CPAY_ROLLBACK_CONFIRM:-}" == "ROLLBACK_APPLICATION_ONLY" ]] || {
  echo "Set W2CPAY_ROLLBACK_CONFIRM=ROLLBACK_APPLICATION_ONLY to continue." >&2
  echo "This does not reverse database migrations; confirm schema compatibility first." >&2
  exit 2
}
effective_environment="$(config_value W2CPAY_ENVIRONMENT production)"
case "$effective_environment" in
  production | staging) ;;
  development | test)
    echo "Approved application rollback is restricted to production or staging." >&2
    exit 1
    ;;
  *)
    echo "W2CPAY_ENVIRONMENT must be development, test, staging, or production." >&2
    exit 2
    ;;
esac

[[ -d "$state_dir" && ! -L "$state_dir" ]] || {
  echo "No safe approved rollback state directory is available." >&2
  exit 1
}
[[ "$(stat -c '%u' "$state_dir")" == "$(id -u)" ]] || {
  echo "Approved rollback state directory has the wrong owner." >&2
  exit 1
}
chmod 0700 "$state_dir"
if ! mkdir -- "$deployment_lock_dir"; then
  echo "Another update or rollback may be active: $deployment_lock_dir" >&2
  exit 1
fi
chmod 0700 "$deployment_lock_dir"
deployment_lock_identity="$(stat -c '%d:%i' -- "$deployment_lock_dir")"

[[ ! -e "$in_progress_state_file" && ! -L "$in_progress_state_file" ]] || {
  echo "A rollback authority was already consumed or a prior rollback failed." >&2
  exit 1
}
[[ -f "$state_file" && ! -L "$state_file" && -r "$state_file" ]] || {
  echo "No safe approved rollback image state is available." >&2
  exit 1
}
[[ "$(stat -c '%u' "$state_file")" == "$(id -u)" &&
   "$(stat -c '%a' "$state_file")" == 600 ]] || {
  echo "Approved rollback image state must be owned by the invoking user and mode 0600." >&2
  exit 1
}

state_keys=$'format\nrelease_authority_id\nrelease_image_digest\nrollback_image_digest\nmigrations_tree_sha256'
w2cpay_evidence_require_schema "$state_file" "$state_keys" 512 || {
  echo "Approved rollback image state is not canonical V2 authority." >&2
  exit 1
}
[[ "$(w2cpay_evidence_value "$state_file" format)" == w2cpay-approved-rollback-v2 ]] || {
  echo "Approved rollback image state has an unsupported format." >&2
  exit 1
}
release_image="$(w2cpay_evidence_value "$state_file" release_image_digest)"
approved_image="$(w2cpay_evidence_value "$state_file" rollback_image_digest)"
approved_tree="$(w2cpay_evidence_value "$state_file" migrations_tree_sha256)"
release_authority_id="$(w2cpay_evidence_value "$state_file" release_authority_id)"
[[ "$release_image" =~ ^sha256:[0-9a-f]{64}$ &&
   "$approved_image" =~ ^sha256:[0-9a-f]{64}$ &&
   "$approved_tree" =~ ^[0-9a-f]{64}$ &&
   "$release_authority_id" =~ ^[0-9a-f]{64}$ ]] || {
  echo "Approved rollback authority contains an invalid digest." >&2
  exit 1
}

"${compose[@]}" config --quiet
docker image inspect "$release_image" >/dev/null
docker image inspect "$approved_image" >/dev/null
release_image_id="$(docker image inspect --format '{{.Id}}' "$release_image")"
[[ "$release_image_id" =~ ^sha256:[0-9a-f]{64}$ ]] || {
  echo "Approved release target does not resolve to one immutable local image." >&2
  exit 1
}

# A copied authority from another release is unusable: every current money
# runtime must still be the exact target image for which this rollback was
# approved.
for service in api worker watcher rate-ingestor matcher reconciler; do
  container="$("${compose[@]}" ps --all -q "$service")"
  [[ -n "$container" && "$container" != *$'\n'* ]] || {
    echo "Current $service container is absent or ambiguous; rollback target binding failed." >&2
    exit 1
  }
  running_image_id="$(docker inspect --format '{{.Image}}' "$container")"
  [[ "$running_image_id" == "$release_image_id" ]] || {
    echo "Current $service container is not the release bound by this rollback authority." >&2
    exit 1
  }
  running_authority_id="$(docker inspect --format '{{ index .Config.Labels "com.w2cpay.release-authority-id" }}' "$container")"
  [[ "$running_authority_id" == "$release_authority_id" ]] || {
    echo "Current $service container has a different release generation authority." >&2
    exit 1
  }
done

compatibility_file="$(mktemp)"
chmod 0600 "$compatibility_file"
if ! docker run --rm \
  --network none \
  --read-only \
  --cap-drop ALL \
  --security-opt no-new-privileges:true \
  --user 10001:10001 \
  --entrypoint /bin/sh \
  "$approved_image" \
  -ec 'test -x /app/api && test -x /app/worker && test -x /app/watcher && test -x /app/matcher && test -x /app/reconciler && test -x /app/migrate && test -x /app/restore-candidate && cat /app/release-compatibility.env' \
  > "$compatibility_file"
then
  echo "Approved rollback image is incompatible with the Schema54 runtime." >&2
  echo "Rollback refused before service replacement; the current runtime was not changed." >&2
  exit 1
fi

compatibility_keys=$'schema_min_version\nschema_max_version\nschema_lease_abi\nmigration_44_sha256\nmigration_45_sha256\nmigration_46_sha256\nmigration_47_sha256\nmigration_48_sha256\nmigration_49_sha256\nmigration_50_sha256\nmigration_51_sha256\nmigration_52_sha256\nmigration_53_sha256\nmigration_54_sha256\nmigrations_tree_sha256'
w2cpay_evidence_require_schema "$compatibility_file" "$compatibility_keys" 4096 || {
  echo "Approved rollback image compatibility declaration is not canonical." >&2
  exit 1
}
[[ "$(w2cpay_evidence_value "$compatibility_file" schema_min_version)" == 54 &&
   "$(w2cpay_evidence_value "$compatibility_file" schema_max_version)" == 54 &&
   "$(w2cpay_evidence_value "$compatibility_file" schema_lease_abi)" == 1 ]] || {
  echo "Approved rollback image does not declare exact Schema54 lease compatibility." >&2
  exit 1
}

for version in {44..54}; do
  prefix="$(printf '%06d' "$version")_"
  migration_files=("$repo_dir/migrations/${prefix}"*.up.sql)
  if [[ "${#migration_files[@]}" -ne 1 || ! -f "${migration_files[0]}" ]]; then
    echo "Migration V$version is absent or ambiguous in the release checkout." >&2
    exit 1
  fi
  expected_hash="$(sha256sum "${migration_files[0]}" | awk '{print $1}')"
  declared_hash="$(w2cpay_evidence_value "$compatibility_file" "migration_${version}_sha256")"
  [[ "$declared_hash" == "$expected_hash" ]] || {
    echo "Approved rollback image migration V$version bytes differ from the release checkout." >&2
    exit 1
  }
done

expected_tree="$(
  cd "$repo_dir"
  find migrations -type f -name '*.sql' | LC_ALL=C sort |
    while IFS= read -r file; do sha256sum "$file"; done |
    sha256sum | awk '{print $1}'
)"
[[ "$approved_tree" == "$expected_tree" &&
   "$(w2cpay_evidence_value "$compatibility_file" migrations_tree_sha256)" == "$expected_tree" ]] || {
  echo "Approved rollback authority or image migration tree differs from the release checkout." >&2
  exit 1
}

# The lease process holds both the W2C operation fence and golang-migrate's
# PostgreSQL driver lock. It remains alive across tag, replacement and health
# checks, closing the clean54-check-to-start TOCTOU even for raw migrators.
schema_lease_name="w2cpay-schema54-lease-$$-$RANDOM"
[[ "$schema_lease_name" =~ ^w2cpay-schema54-lease-[1-9][0-9]*-[0-9]+$ ]] || {
  echo "Could not create a safe schema lease identity." >&2
  exit 1
}
if ! W2CPAY_IMAGE="$approved_image" "${compose[@]}" run -d --no-deps \
  --name "$schema_lease_name" migrate lease-version 54 >/dev/null; then
  echo "Could not start the Schema54 rollback lease." >&2
  exit 1
fi

lease_ready=0
lease_deadline=$((SECONDS + 30))
while (( SECONDS < lease_deadline )); do
  lease_logs="$(docker logs "$schema_lease_name" 2>&1 || true)"
  if [[ "$lease_logs" == '{"dirty":false,"lease":true,"version":54}' ]]; then
    lease_ready=1
    break
  fi
  if [[ -n "$lease_logs" ]]; then
    echo "Schema54 rollback lease returned non-canonical output." >&2
    exit 1
  fi
  lease_running="$(docker inspect --format '{{.State.Running}}' "$schema_lease_name" 2>/dev/null || true)"
  [[ "$lease_running" == true ]] || {
    echo "Schema54 rollback lease exited before readiness." >&2
    exit 1
  }
  sleep 0.5
done
(( lease_ready )) || {
  echo "Timed out waiting for the Schema54 rollback lease." >&2
  exit 1
}

# Consume the one-release authority before the first image mutation. A failed
# rollback deliberately leaves only the in-progress marker; copying or retrying
# the old approved filename cannot replay it.
mv -- "$state_file" "$in_progress_state_file"

docker image tag "$approved_image" "$rollback_tag"

rollback_started=1
W2CPAY_IMAGE="$approved_image" "${compose[@]}" \
  up -d --no-deps --no-build api worker watcher rate-ingestor matcher reconciler

deadline=$((SECONDS + 90))
while (( SECONDS < deadline )); do
  api_container="$("${compose[@]}" ps --all -q api)"
  worker_container="$("${compose[@]}" ps --all -q worker)"
  watcher_container="$("${compose[@]}" ps --all -q watcher)"
  rate_ingestor_container="$("${compose[@]}" ps --all -q rate-ingestor)"
  matcher_container="$("${compose[@]}" ps --all -q matcher)"
  reconciler_container="$("${compose[@]}" ps --all -q reconciler)"
  if [[ -z "$api_container" ||
        -z "$worker_container" ||
        -z "$watcher_container" ||
        -z "$rate_ingestor_container" ||
        -z "$matcher_container" ||
        -z "$reconciler_container" ]]; then
    echo "A required rolled-back runtime container is missing." >&2
    false
  fi
  api_health="$(docker inspect --format '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' "$api_container")"
  worker_health="$(docker inspect --format '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' "$worker_container")"
  watcher_health="$(docker inspect --format '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' "$watcher_container")"
  rate_ingestor_health="$(docker inspect --format '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' "$rate_ingestor_container")"
  matcher_health="$(docker inspect --format '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' "$matcher_container")"
  reconciler_health="$(docker inspect --format '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' "$reconciler_container")"
  if [[ "$api_health" == healthy &&
        "$worker_health" == healthy &&
        "$watcher_health" == healthy &&
        "$rate_ingestor_health" == healthy &&
        "$matcher_health" == healthy &&
        "$reconciler_health" == healthy ]]; then
    rm -f -- "$in_progress_state_file"
    rollback_started=0
    trap - ERR
    echo "Application image rollback complete. Database schema was not changed."
    exit 0
  fi
  [[ "$api_health" != unhealthy && "$api_health" != exited &&
     "$worker_health" != unhealthy && "$worker_health" != exited &&
     "$watcher_health" != unhealthy && "$watcher_health" != exited &&
     "$rate_ingestor_health" != unhealthy && "$rate_ingestor_health" != exited &&
     "$matcher_health" != unhealthy && "$matcher_health" != exited &&
     "$reconciler_health" != unhealthy && "$reconciler_health" != exited ]] || break
  sleep 2
done

echo "Rolled-back API, Worker, Watcher, Rate Ingestor, Matcher, and Reconciler did not become healthy." >&2
false
