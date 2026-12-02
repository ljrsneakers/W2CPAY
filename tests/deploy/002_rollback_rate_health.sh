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

  mkdir -p "$fixture/deploy/scripts" "$fixture/deploy/state" "$fixture/bin" "$fixture/migrations"
  chmod 0700 "$fixture/deploy/state"
  cp -- "$source_repo/deploy/scripts/rollback.sh" "$fixture/deploy/scripts/rollback.sh"
  cp -- "$source_repo/deploy/scripts/evidence-kv-lib.sh" "$fixture/deploy/scripts/evidence-kv-lib.sh"
  cp -- "$source_repo"/migrations/*.sql "$fixture/migrations/"
  chmod 0700 "$fixture/deploy/scripts/rollback.sh"
  : > "$fixture/docker-compose.yml"
  {
    printf 'schema_min_version=54\n'
    printf 'schema_max_version=54\n'
    printf 'schema_lease_abi=1\n'
    for version in {44..54}; do
      prefix="$(printf '%06d' "$version")_"
      migration_files=("$fixture/migrations/${prefix}"*.up.sql)
      [[ "${#migration_files[@]}" -eq 1 && -f "${migration_files[0]}" ]]
      printf 'migration_%s_sha256=%s\n' \
        "$version" "$(sha256sum "${migration_files[0]}" | awk '{print $1}')"
    done
    tree_hash="$(
      cd "$fixture"
      find migrations -type f -name '*.sql' | LC_ALL=C sort |
        while IFS= read -r file; do sha256sum "$file"; done |
        sha256sum | awk '{print $1}'
    )"
    printf 'migrations_tree_sha256=%s\n' "$tree_hash"
  } > "$fixture/release-compatibility.env"
  printf 'format=w2cpay-approved-rollback-v2\nrelease_authority_id=%s\nrelease_image_digest=%s\nrollback_image_digest=%s\nmigrations_tree_sha256=%s\n' \
    '2222222222222222222222222222222222222222222222222222222222222222' \
    'sha256:1111111111111111111111111111111111111111111111111111111111111111' \
    'sha256:0000000000000000000000000000000000000000000000000000000000000000' \
    "$tree_hash" \
    > "$fixture/deploy/state/approved-rollback-image.env"
  chmod 0600 "$fixture/deploy/state/approved-rollback-image.env"

  cat > "$fixture/bin/docker" <<'FAKE_DOCKER'
#!/usr/bin/env bash
set -Eeuo pipefail

: "${W2CPAY_TEST_DOCKER_LOG:?}"
printf '%s\n' "$*" >> "$W2CPAY_TEST_DOCKER_LOG"

if [[ "$1" == image && "$2" == inspect &&
      "$*" == *"--format {{.Id}} sha256:1111111111111111111111111111111111111111111111111111111111111111"* ]]; then
  printf '%s\n' 'sha256:eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee'
  exit 0
fi

if [[ "$1" == "run" &&
      "$*" == *"test -x /app/matcher"* &&
      "${W2CPAY_TEST_MATCHER_BINARY_PRESENT:-1}" != "1" ]]; then
  exit 46
fi

if [[ "$1" == "run" &&
      "$*" == *"test -x /app/reconciler"* &&
      "${W2CPAY_TEST_RECONCILER_BINARY_PRESENT:-1}" != "1" ]]; then
  exit 47
fi

if [[ "$1" == "run" &&
      "$*" == *"cat /app/release-compatibility.env"* ]]; then
  cat "$(dirname -- "$W2CPAY_TEST_DOCKER_LOG")/release-compatibility.env"
  exit 0
fi

if [[ "$*" == *" run -d --no-deps --name w2cpay-schema54-lease-"*" migrate lease-version 54"* ]]; then
  [[ "${W2CPAY_TEST_LEASE_START_FAIL:-0}" != 1 ]] || exit 48
  exit 0
fi

if [[ "$1" == logs && "$2" == w2cpay-schema54-lease-* ]]; then
  case "${W2CPAY_TEST_LEASE_MODE:-ready}" in
    ready) printf '%s\n' '{"dirty":false,"lease":true,"version":54}' ;;
    invalid) printf '%s\n' '{"dirty":true,"lease":false,"version":54}' ;;
    silent) ;;
  esac
  exit 0
fi

if [[ "$1" == rm && "$2" == -f && "$3" == w2cpay-schema54-lease-* ]]; then
  exit 0
fi

if [[ "$*" == *" up -d --no-deps --no-build api worker watcher rate-ingestor matcher reconciler"* &&
      "${W2CPAY_TEST_FAIL_UP:-0}" == "1" ]]; then
  exit 45
fi
if [[ "$*" == *" up -d --no-deps --no-build api worker watcher rate-ingestor matcher reconciler"* &&
      "${W2CPAY_IMAGE:-}" != "sha256:0000000000000000000000000000000000000000000000000000000000000000" ]]; then
  exit 49
fi

if [[ "$*" == *" ps --all -q api" ]]; then
  printf '%s\n' 'test-api-container'
  exit 0
fi
if [[ "$*" == *" ps --all -q worker" ]]; then
  printf '%s\n' 'test-worker-container'
  exit 0
fi
if [[ "$*" == *" ps --all -q watcher" ]]; then
  printf '%s\n' 'test-watcher-container'
  exit 0
fi
if [[ "$*" == *" ps --all -q rate-ingestor" ]]; then
  printf '%s\n' 'test-rate-ingestor-container'
  exit 0
fi
if [[ "$*" == *" ps --all -q matcher" ]]; then
  printf '%s\n' 'test-matcher-container'
  exit 0
fi
if [[ "$*" == *" ps --all -q reconciler" ]]; then
  printf '%s\n' 'test-reconciler-container'
  exit 0
fi
if [[ "$*" == *" stop --timeout 30 api worker watcher rate-ingestor matcher reconciler"* ]]; then
  exit 0
fi
if [[ "$1" == "inspect" && "$*" == *"{{.State.Running}}"* &&
      "$*" == *"w2cpay-schema54-lease-"* ]]; then
  [[ "${W2CPAY_TEST_LEASE_MODE:-ready}" != silent ]] && printf '%s\n' true || printf '%s\n' false
  exit 0
fi
if [[ "$1" == "inspect" && "$*" == *"{{.Image}}"* ]]; then
  printf '%s\n' "${W2CPAY_TEST_CURRENT_IMAGE_ID:-sha256:eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee}"
  exit 0
fi
if [[ "$1" == "inspect" && "$*" == *"com.w2cpay.release-authority-id"* ]]; then
  printf '%s\n' "${W2CPAY_TEST_CURRENT_AUTHORITY_ID:-2222222222222222222222222222222222222222222222222222222222222222}"
  exit 0
fi
if [[ "$1" == "inspect" &&
      "$*" == *"test-rate-ingestor-container"* ]]; then
  printf '%s\n' "${W2CPAY_TEST_RATE_HEALTH:-healthy}"
  exit 0
fi
if [[ "$1" == "inspect" &&
      "$*" == *"test-worker-container"* ]]; then
  printf '%s\n' "${W2CPAY_TEST_WORKER_HEALTH:-healthy}"
  exit 0
fi
if [[ "$1" == "inspect" &&
      "$*" == *"test-watcher-container"* ]]; then
  printf '%s\n' "${W2CPAY_TEST_WATCHER_HEALTH:-healthy}"
  exit 0
fi
if [[ "$1" == "inspect" &&
      "$*" == *"test-matcher-container"* ]]; then
  printf '%s\n' "${W2CPAY_TEST_MATCHER_HEALTH:-healthy}"
  exit 0
fi
if [[ "$1" == "inspect" &&
      "$*" == *"test-reconciler-container"* ]]; then
  printf '%s\n' "${W2CPAY_TEST_RECONCILER_HEALTH:-healthy}"
  exit 0
fi
if [[ "$1" == "inspect" ]]; then
  printf '%s\n' 'healthy'
  exit 0
fi
exit 0
FAKE_DOCKER
  chmod 0700 "$fixture/bin/docker"
  printf '%s' "$fixture"
}

success_fixture="$(make_fixture success)"
PATH="$success_fixture/bin:$PATH" \
W2CPAY_TEST_DOCKER_LOG="$success_fixture/docker.log" \
W2CPAY_ROLLBACK_CONFIRM=ROLLBACK_APPLICATION_ONLY \
  "$success_fixture/deploy/scripts/rollback.sh" \
  > "$success_fixture/stdout" 2> "$success_fixture/stderr"

if ! grep -Fq -- "test-rate-ingestor-container" "$success_fixture/docker.log" ||
   ! grep -Fq -- "test-worker-container" "$success_fixture/docker.log" ||
   ! grep -Fq -- "test-watcher-container" "$success_fixture/docker.log" ||
   ! grep -Fq -- "test-matcher-container" "$success_fixture/docker.log" ||
   ! grep -Fq -- "test-reconciler-container" "$success_fixture/docker.log" ||
   ! grep -Fq -- "Application image rollback complete" "$success_fixture/stdout" ||
   [[ -e "$success_fixture/deploy/state/approved-rollback-image.env" ]] ||
   [[ -e "$success_fixture/deploy/state/approved-rollback-image.env.in-progress" ]] ||
   [[ -e "$success_fixture/deploy/state/.update.lock" ]] ||
   ! grep -Fq -- "image inspect sha256:0000000000000000000000000000000000000000000000000000000000000000" "$success_fixture/docker.log" ||
   ! grep -Fq -- "image tag sha256:0000000000000000000000000000000000000000000000000000000000000000" "$success_fixture/docker.log"; then
  echo "SECURITY TEST FAILED: rollback did not gate on all runtime health" >&2
  exit 1
fi
lease_line="$(grep -nF -- ' migrate lease-version 54' "$success_fixture/docker.log" | head -1 | cut -d: -f1)"
tag_line="$(grep -nF -- 'image tag sha256:0000000000000000000000000000000000000000000000000000000000000000' "$success_fixture/docker.log" | head -1 | cut -d: -f1)"
up_line="$(grep -nF -- ' up -d --no-deps --no-build api worker watcher rate-ingestor matcher reconciler' "$success_fixture/docker.log" | head -1 | cut -d: -f1)"
lease_cleanup_line="$(grep -nF -- 'rm -f w2cpay-schema54-lease-' "$success_fixture/docker.log" | tail -1 | cut -d: -f1)"
if [[ -z "$lease_line" || -z "$tag_line" || -z "$up_line" || -z "$lease_cleanup_line" ]] ||
   ! (( lease_line < tag_line && tag_line < up_line && up_line < lease_cleanup_line )); then
  echo "SECURITY TEST FAILED: Schema54 lease did not span rollback mutation and health" >&2
  exit 1
fi

unapproved_fixture="$(make_fixture unapproved-legacy-state)"
rm -f -- "$unapproved_fixture/deploy/state/approved-rollback-image.env"
printf '%s\n' \
  'sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff' \
  > "$unapproved_fixture/deploy/state/previous-app-image-id"
set +e
PATH="$unapproved_fixture/bin:$PATH" \
W2CPAY_TEST_DOCKER_LOG="$unapproved_fixture/docker.log" \
W2CPAY_ROLLBACK_CONFIRM=ROLLBACK_APPLICATION_ONLY \
  "$unapproved_fixture/deploy/scripts/rollback.sh" \
  > "$unapproved_fixture/stdout" 2> "$unapproved_fixture/stderr"
unapproved_status=$?
set -e
if [[ "$unapproved_status" -eq 0 ]] ||
   [[ -s "$unapproved_fixture/docker.log" ]] ||
   ! grep -Fq -- "No safe approved rollback image state is available" "$unapproved_fixture/stderr"; then
  echo "SECURITY TEST FAILED: legacy previous-container state remained rollback authority" >&2
  exit 1
fi

schema_drift_fixture="$(make_fixture schema-drift)"
sed -i 's/schema_max_version=54/schema_max_version=55/' \
  "$schema_drift_fixture/release-compatibility.env"
set +e
PATH="$schema_drift_fixture/bin:$PATH" \
W2CPAY_TEST_DOCKER_LOG="$schema_drift_fixture/docker.log" \
W2CPAY_ROLLBACK_CONFIRM=ROLLBACK_APPLICATION_ONLY \
  "$schema_drift_fixture/deploy/scripts/rollback.sh" \
  > "$schema_drift_fixture/stdout" 2> "$schema_drift_fixture/stderr"
schema_drift_status=$?
set -e
if [[ "$schema_drift_status" -eq 0 ]] ||
   ! grep -Fq -- "does not declare exact Schema54 lease compatibility" "$schema_drift_fixture/stderr" ||
   grep -Eq -- ' image tag | up -d | stop --timeout ' "$schema_drift_fixture/docker.log"; then
  echo "SECURITY TEST FAILED: rollback accepted a non-Schema54 image declaration" >&2
  exit 1
fi

hash_drift_fixture="$(make_fixture hash-drift)"
sed -i 's/^migration_54_sha256=.*/migration_54_sha256=ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff/' \
  "$hash_drift_fixture/release-compatibility.env"
set +e
PATH="$hash_drift_fixture/bin:$PATH" \
W2CPAY_TEST_DOCKER_LOG="$hash_drift_fixture/docker.log" \
W2CPAY_ROLLBACK_CONFIRM=ROLLBACK_APPLICATION_ONLY \
  "$hash_drift_fixture/deploy/scripts/rollback.sh" \
  > "$hash_drift_fixture/stdout" 2> "$hash_drift_fixture/stderr"
hash_drift_status=$?
set -e
if [[ "$hash_drift_status" -eq 0 ]] ||
   ! grep -Fq -- "migration V54 bytes differ" "$hash_drift_fixture/stderr" ||
   grep -Eq -- ' image tag | up -d | stop --timeout ' "$hash_drift_fixture/docker.log"; then
  echo "SECURITY TEST FAILED: rollback accepted drifted migration compatibility bytes" >&2
  exit 1
fi

dirty_database_fixture="$(make_fixture dirty-database)"
set +e
PATH="$dirty_database_fixture/bin:$PATH" \
W2CPAY_TEST_DOCKER_LOG="$dirty_database_fixture/docker.log" \
W2CPAY_TEST_LEASE_MODE=invalid \
W2CPAY_ROLLBACK_CONFIRM=ROLLBACK_APPLICATION_ONLY \
  "$dirty_database_fixture/deploy/scripts/rollback.sh" \
  > "$dirty_database_fixture/stdout" 2> "$dirty_database_fixture/stderr"
dirty_database_status=$?
set -e
if [[ "$dirty_database_status" -eq 0 ]] ||
   ! grep -Fq -- "non-canonical output" "$dirty_database_fixture/stderr" ||
   grep -Eq -- ' image tag | up -d | stop --timeout ' "$dirty_database_fixture/docker.log" ||
   [[ ! -f "$dirty_database_fixture/deploy/state/approved-rollback-image.env" ]] ||
   [[ -e "$dirty_database_fixture/deploy/state/approved-rollback-image.env.in-progress" ]]; then
  echo "SECURITY TEST FAILED: dirty live database passed application rollback" >&2
  exit 1
fi

ambiguous_database_fixture="$(make_fixture ambiguous-database-result)"
set +e
PATH="$ambiguous_database_fixture/bin:$PATH" \
W2CPAY_TEST_DOCKER_LOG="$ambiguous_database_fixture/docker.log" \
W2CPAY_TEST_LEASE_MODE=invalid \
W2CPAY_ROLLBACK_CONFIRM=ROLLBACK_APPLICATION_ONLY \
  "$ambiguous_database_fixture/deploy/scripts/rollback.sh" \
  > "$ambiguous_database_fixture/stdout" 2> "$ambiguous_database_fixture/stderr"
ambiguous_database_status=$?
set -e
if [[ "$ambiguous_database_status" -eq 0 ]] ||
   ! grep -Fq -- "non-canonical output" "$ambiguous_database_fixture/stderr" ||
   grep -Eq -- ' image tag | up -d | stop --timeout ' "$ambiguous_database_fixture/docker.log"; then
  echo "SECURITY TEST FAILED: noisy database version output passed rollback" >&2
  exit 1
fi

locked_fixture="$(make_fixture deployment-lock-held)"
mkdir "$locked_fixture/deploy/state/.update.lock"
set +e
PATH="$locked_fixture/bin:$PATH" \
W2CPAY_TEST_DOCKER_LOG="$locked_fixture/docker.log" \
W2CPAY_ROLLBACK_CONFIRM=ROLLBACK_APPLICATION_ONLY \
  "$locked_fixture/deploy/scripts/rollback.sh" \
  > "$locked_fixture/stdout" 2> "$locked_fixture/stderr"
locked_status=$?
set -e
if [[ "$locked_status" -eq 0 ]] ||
   ! grep -Fq -- "Another update or rollback may be active" "$locked_fixture/stderr" ||
   [[ -s "$locked_fixture/docker.log" ]]; then
  echo "SECURITY TEST FAILED: rollback did not share update's deployment lock" >&2
  exit 1
fi

replayed_fixture="$(make_fixture replayed-consumed-authority)"
mv "$replayed_fixture/deploy/state/approved-rollback-image.env" \
  "$replayed_fixture/deploy/state/approved-rollback-image.env.in-progress"
set +e
PATH="$replayed_fixture/bin:$PATH" \
W2CPAY_TEST_DOCKER_LOG="$replayed_fixture/docker.log" \
W2CPAY_ROLLBACK_CONFIRM=ROLLBACK_APPLICATION_ONLY \
  "$replayed_fixture/deploy/scripts/rollback.sh" \
  > "$replayed_fixture/stdout" 2> "$replayed_fixture/stderr"
replayed_status=$?
set -e
if [[ "$replayed_status" -eq 0 ]] ||
   ! grep -Fq -- "already consumed" "$replayed_fixture/stderr" ||
   [[ -s "$replayed_fixture/docker.log" ]]; then
  echo "SECURITY TEST FAILED: consumed rollback authority was replayable" >&2
  exit 1
fi

target_mismatch_fixture="$(make_fixture release-target-mismatch)"
set +e
PATH="$target_mismatch_fixture/bin:$PATH" \
W2CPAY_TEST_DOCKER_LOG="$target_mismatch_fixture/docker.log" \
W2CPAY_TEST_CURRENT_IMAGE_ID=sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff \
W2CPAY_ROLLBACK_CONFIRM=ROLLBACK_APPLICATION_ONLY \
  "$target_mismatch_fixture/deploy/scripts/rollback.sh" \
  > "$target_mismatch_fixture/stdout" 2> "$target_mismatch_fixture/stderr"
target_mismatch_status=$?
set -e
if [[ "$target_mismatch_status" -eq 0 ]] ||
   ! grep -Fq -- "not the release bound" "$target_mismatch_fixture/stderr" ||
   grep -Eq -- ' migrate lease-version | image tag | up -d | stop --timeout ' "$target_mismatch_fixture/docker.log"; then
  echo "SECURITY TEST FAILED: authority from another release target was replayable" >&2
  exit 1
fi

generation_mismatch_fixture="$(make_fixture release-generation-mismatch)"
set +e
PATH="$generation_mismatch_fixture/bin:$PATH" \
W2CPAY_TEST_DOCKER_LOG="$generation_mismatch_fixture/docker.log" \
W2CPAY_TEST_CURRENT_AUTHORITY_ID=3333333333333333333333333333333333333333333333333333333333333333 \
W2CPAY_ROLLBACK_CONFIRM=ROLLBACK_APPLICATION_ONLY \
  "$generation_mismatch_fixture/deploy/scripts/rollback.sh" \
  > "$generation_mismatch_fixture/stdout" 2> "$generation_mismatch_fixture/stderr"
generation_mismatch_status=$?
set -e
if [[ "$generation_mismatch_status" -eq 0 ]] ||
   ! grep -Fq -- "different release generation authority" "$generation_mismatch_fixture/stderr" ||
   grep -Eq -- ' migrate lease-version | image tag | up -d | stop --timeout ' "$generation_mismatch_fixture/docker.log"; then
  echo "SECURITY TEST FAILED: stale authority replayed across an identical-image release generation" >&2
  exit 1
fi

development_fixture="$(make_fixture development-environment)"
set +e
PATH="$development_fixture/bin:$PATH" \
W2CPAY_TEST_DOCKER_LOG="$development_fixture/docker.log" \
W2CPAY_ENVIRONMENT=development \
W2CPAY_ROLLBACK_CONFIRM=ROLLBACK_APPLICATION_ONLY \
  "$development_fixture/deploy/scripts/rollback.sh" \
  > "$development_fixture/stdout" 2> "$development_fixture/stderr"
development_status=$?
set -e
if [[ "$development_status" -eq 0 ]] ||
   [[ -s "$development_fixture/docker.log" ]] ||
   ! grep -Fq -- "restricted to production or staging" "$development_fixture/stderr"; then
  echo "SECURITY TEST FAILED: development used production-approved rollback authority" >&2
  exit 1
fi

legacy_fixture="$(make_fixture legacy-image)"
set +e
PATH="$legacy_fixture/bin:$PATH" \
W2CPAY_TEST_DOCKER_LOG="$legacy_fixture/docker.log" \
W2CPAY_TEST_MATCHER_BINARY_PRESENT=0 \
W2CPAY_ROLLBACK_CONFIRM=ROLLBACK_APPLICATION_ONLY \
  "$legacy_fixture/deploy/scripts/rollback.sh" \
  > "$legacy_fixture/stdout" 2> "$legacy_fixture/stderr"
legacy_status=$?
set -e
if [[ "$legacy_status" -eq 0 ]] ||
   ! grep -Fq -- \
      "Approved rollback image is incompatible with the Schema54 runtime" \
     "$legacy_fixture/stderr" ||
   ! grep -Fq -- \
     "the current runtime was not changed" \
     "$legacy_fixture/stderr" ||
   grep -Fq -- " image tag " "$legacy_fixture/docker.log" ||
   grep -Fq -- " up -d " "$legacy_fixture/docker.log" ||
   grep -Fq -- " stop --timeout " "$legacy_fixture/docker.log"; then
  echo "SECURITY TEST FAILED: legacy rollback image changed the current runtime" >&2
  exit 1
fi

legacy_reconciler_fixture="$(make_fixture legacy-reconciler-image)"
set +e
PATH="$legacy_reconciler_fixture/bin:$PATH" \
W2CPAY_TEST_DOCKER_LOG="$legacy_reconciler_fixture/docker.log" \
W2CPAY_TEST_RECONCILER_BINARY_PRESENT=0 \
W2CPAY_ROLLBACK_CONFIRM=ROLLBACK_APPLICATION_ONLY \
  "$legacy_reconciler_fixture/deploy/scripts/rollback.sh" \
  > "$legacy_reconciler_fixture/stdout" 2> "$legacy_reconciler_fixture/stderr"
legacy_reconciler_status=$?
set -e
if [[ "$legacy_reconciler_status" -eq 0 ]] ||
   ! grep -Fq -- \
      "Approved rollback image is incompatible with the Schema54 runtime" \
     "$legacy_reconciler_fixture/stderr" ||
   grep -Fq -- " image tag " "$legacy_reconciler_fixture/docker.log" ||
   grep -Fq -- " up -d " "$legacy_reconciler_fixture/docker.log" ||
   grep -Fq -- " stop --timeout " "$legacy_reconciler_fixture/docker.log"; then
  echo "SECURITY TEST FAILED: rollback image without Reconciler changed the current runtime" >&2
  exit 1
fi

up_failure_fixture="$(make_fixture up-failure)"
set +e
PATH="$up_failure_fixture/bin:$PATH" \
W2CPAY_TEST_DOCKER_LOG="$up_failure_fixture/docker.log" \
W2CPAY_TEST_FAIL_UP=1 \
W2CPAY_ROLLBACK_CONFIRM=ROLLBACK_APPLICATION_ONLY \
  "$up_failure_fixture/deploy/scripts/rollback.sh" \
  > "$up_failure_fixture/stdout" 2> "$up_failure_fixture/stderr"
up_failure_status=$?
set -e
if [[ "$up_failure_status" -eq 0 ]] ||
   ! grep -Fq -- " stop --timeout 30 api worker watcher rate-ingestor matcher reconciler" \
      "$up_failure_fixture/docker.log" ||
   [[ -e "$up_failure_fixture/deploy/state/approved-rollback-image.env" ]] ||
   [[ ! -f "$up_failure_fixture/deploy/state/approved-rollback-image.env.in-progress" ]]; then
  echo "SECURITY TEST FAILED: partial rollback startup was not stopped" >&2
  exit 1
fi

failure_fixture="$(make_fixture failure)"
set +e
PATH="$failure_fixture/bin:$PATH" \
W2CPAY_TEST_DOCKER_LOG="$failure_fixture/docker.log" \
W2CPAY_TEST_RATE_HEALTH=unhealthy \
W2CPAY_ROLLBACK_CONFIRM=ROLLBACK_APPLICATION_ONLY \
  "$failure_fixture/deploy/scripts/rollback.sh" \
  > "$failure_fixture/stdout" 2> "$failure_fixture/stderr"
failure_status=$?
set -e

if [[ "$failure_status" -eq 0 ]] ||
   ! grep -Fq -- "API, Worker, Watcher, Rate Ingestor, Matcher, and Reconciler did not become healthy" \
      "$failure_fixture/stderr" ||
   ! grep -Fq -- " stop --timeout 30 api worker watcher rate-ingestor matcher reconciler" \
      "$failure_fixture/docker.log"; then
  echo "SECURITY TEST FAILED: unhealthy Rate Ingestor passed rollback" >&2
  exit 1
fi

watcher_failure_fixture="$(make_fixture watcher-failure)"
set +e
PATH="$watcher_failure_fixture/bin:$PATH" \
W2CPAY_TEST_DOCKER_LOG="$watcher_failure_fixture/docker.log" \
W2CPAY_TEST_WATCHER_HEALTH=unhealthy \
W2CPAY_ROLLBACK_CONFIRM=ROLLBACK_APPLICATION_ONLY \
  "$watcher_failure_fixture/deploy/scripts/rollback.sh" \
  > "$watcher_failure_fixture/stdout" 2> "$watcher_failure_fixture/stderr"
watcher_failure_status=$?
set -e

if [[ "$watcher_failure_status" -eq 0 ]] ||
   ! grep -Fq -- " stop --timeout 30 api worker watcher rate-ingestor matcher reconciler" \
      "$watcher_failure_fixture/docker.log"; then
  echo "SECURITY TEST FAILED: unhealthy Watcher passed rollback" >&2
  exit 1
fi

worker_failure_fixture="$(make_fixture worker-failure)"
set +e
PATH="$worker_failure_fixture/bin:$PATH" \
W2CPAY_TEST_DOCKER_LOG="$worker_failure_fixture/docker.log" \
W2CPAY_TEST_WORKER_HEALTH=unhealthy \
W2CPAY_ROLLBACK_CONFIRM=ROLLBACK_APPLICATION_ONLY \
  "$worker_failure_fixture/deploy/scripts/rollback.sh" \
  > "$worker_failure_fixture/stdout" 2> "$worker_failure_fixture/stderr"
worker_failure_status=$?
set -e

if [[ "$worker_failure_status" -eq 0 ]] ||
   ! grep -Fq -- " stop --timeout 30 api worker watcher rate-ingestor matcher reconciler" \
      "$worker_failure_fixture/docker.log"; then
  echo "SECURITY TEST FAILED: unhealthy Worker passed rollback" >&2
  exit 1
fi

matcher_failure_fixture="$(make_fixture matcher-failure)"
set +e
PATH="$matcher_failure_fixture/bin:$PATH" \
W2CPAY_TEST_DOCKER_LOG="$matcher_failure_fixture/docker.log" \
W2CPAY_TEST_MATCHER_HEALTH=unhealthy \
W2CPAY_ROLLBACK_CONFIRM=ROLLBACK_APPLICATION_ONLY \
  "$matcher_failure_fixture/deploy/scripts/rollback.sh" \
  > "$matcher_failure_fixture/stdout" 2> "$matcher_failure_fixture/stderr"
matcher_failure_status=$?
set -e

if [[ "$matcher_failure_status" -eq 0 ]] ||
   ! grep -Fq -- " stop --timeout 30 api worker watcher rate-ingestor matcher reconciler" \
      "$matcher_failure_fixture/docker.log"; then
  echo "SECURITY TEST FAILED: unhealthy Matcher passed rollback" >&2
  exit 1
fi

reconciler_failure_fixture="$(make_fixture reconciler-failure)"
set +e
PATH="$reconciler_failure_fixture/bin:$PATH" \
W2CPAY_TEST_DOCKER_LOG="$reconciler_failure_fixture/docker.log" \
W2CPAY_TEST_RECONCILER_HEALTH=unhealthy \
W2CPAY_ROLLBACK_CONFIRM=ROLLBACK_APPLICATION_ONLY \
  "$reconciler_failure_fixture/deploy/scripts/rollback.sh" \
  > "$reconciler_failure_fixture/stdout" 2> "$reconciler_failure_fixture/stderr"
reconciler_failure_status=$?
set -e

if [[ "$reconciler_failure_status" -eq 0 ]] ||
   ! grep -Fq -- " stop --timeout 30 api worker watcher rate-ingestor matcher reconciler" \
      "$reconciler_failure_fixture/docker.log"; then
  echo "SECURITY TEST FAILED: unhealthy Reconciler passed rollback" >&2
  exit 1
fi

echo "002_rollback_rate_health.sh: PASS"
