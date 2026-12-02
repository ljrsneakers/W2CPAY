#!/usr/bin/env bash

# Shared lifecycle contract for Bash Docker-backed tests. Source this file;
# never execute it directly.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  echo 'w2cpay-docker-test-lifecycle.sh must be sourced' >&2
  exit 64
fi

W2CPAY_TEST_OWNER_LABEL='w2cpay.test=true'
W2CPAY_TEST_RUN_LABEL_KEY='w2cpay.test.run'
W2CPAY_TEST_CREATED_AT_LABEL_KEY='w2cpay.test.created-at'
W2CPAY_TEST_RUN_ID=''
W2CPAY_TEST_CREATED_AT=''
W2CPAY_TEST_LABEL_ARGS=()
W2CPAY_TEST_FILTER_ARGS=()
W2CPAY_TEST_SECRET_FILES=()
W2CPAY_TEST_SECRET_VALUES=()

w2cpay_test_new_run_id() {
  local run_id=''
  if command -v openssl >/dev/null 2>&1; then
    run_id="$(openssl rand -hex 16)" || return 1
  elif [[ -r /dev/urandom ]] && command -v od >/dev/null 2>&1; then
    run_id="$(od -An -N16 -tx1 /dev/urandom | tr -d '[:space:]')" || return 1
  else
    echo 'openssl or /dev/urandom plus od is required for a random Docker test RunId' >&2
    return 1
  fi
  [[ "$run_id" =~ ^[a-f0-9]{32}$ ]] || {
    echo 'failed to generate a canonical random 32-hex Docker test RunId' >&2
    return 1
  }
  printf '%s\n' "$run_id"
}

w2cpay_test_lifecycle_init() {
  if [[ -n "${W2CPAY_TEST_RUN_ID:-}" ]]; then
    echo 'Docker test lifecycle was initialized more than once' >&2
    return 1
  fi

  W2CPAY_TEST_RUN_ID="$(w2cpay_test_new_run_id)" || return 1
  W2CPAY_TEST_CREATED_AT="$(date -u +%s)" || return 1
  [[ "$W2CPAY_TEST_CREATED_AT" =~ ^[0-9]+$ ]] || {
    echo 'failed to generate the Docker test creation timestamp' >&2
    return 1
  }

  W2CPAY_TEST_LABEL_ARGS=(
    --label "$W2CPAY_TEST_OWNER_LABEL"
    --label "${W2CPAY_TEST_RUN_LABEL_KEY}=${W2CPAY_TEST_RUN_ID}"
    --label "${W2CPAY_TEST_CREATED_AT_LABEL_KEY}=${W2CPAY_TEST_CREATED_AT}"
  )
  W2CPAY_TEST_FILTER_ARGS=(
    --filter "label=${W2CPAY_TEST_OWNER_LABEL}"
    --filter "label=${W2CPAY_TEST_RUN_LABEL_KEY}=${W2CPAY_TEST_RUN_ID}"
  )
}

w2cpay_test_docker_host_path() {
  [[ $# -eq 1 && -n "$1" ]] || {
    echo 'docker_host_path requires one non-empty path' >&2
    return 64
  }
  if command -v cygpath >/dev/null 2>&1; then
    cygpath -am "$1"
  else
    printf '%s\n' "$1"
  fi
}

w2cpay_test_register_secret_file() {
  [[ $# -eq 1 && -n "$1" ]] || {
    echo 'register_secret_file requires one non-empty path' >&2
    return 64
  }
  W2CPAY_TEST_SECRET_FILES+=("$1")
}

w2cpay_test_register_secret_value() {
  [[ $# -eq 1 && -n "$1" ]] || {
    echo 'register_secret_value requires one non-empty value' >&2
    return 64
  }
  W2CPAY_TEST_SECRET_VALUES+=("$1")
}

w2cpay_test_secure_remove_registered_files() {
  local file byte_count
  local failed=0
  for file in "${W2CPAY_TEST_SECRET_FILES[@]}"; do
    [[ -e "$file" ]] || continue
    if byte_count="$(wc -c <"$file")" && [[ "$byte_count" =~ ^[0-9]+$ ]]; then
      if (( byte_count > 0 )); then
        dd if=/dev/zero of="$file" bs=1 count="$byte_count" conv=notrunc >/dev/null 2>&1 || failed=1
      fi
    else
      failed=1
    fi
    rm -f -- "$file" || failed=1
  done
  return "$failed"
}

w2cpay_test_list_owned() {
  local kind="$1"
  local identities
  case "$kind" in
    container) identities="$(docker ps -aq --no-trunc "${W2CPAY_TEST_FILTER_ARGS[@]}")" || return 1 ;;
    network) identities="$(docker network ls -q --no-trunc "${W2CPAY_TEST_FILTER_ARGS[@]}")" || return 1 ;;
    volume) identities="$(docker volume ls -q "${W2CPAY_TEST_FILTER_ARGS[@]}")" || return 1 ;;
    image) identities="$(docker image ls -q --no-trunc "${W2CPAY_TEST_FILTER_ARGS[@]}")" || return 1 ;;
    *) echo "unsupported Docker test resource kind: $kind" >&2; return 64 ;;
  esac
  printf '%s\n' "$identities" | LC_ALL=C sort -u
}

w2cpay_test_assert_owned() {
  local kind="$1"
  local identity="$2"
  local format labels
  case "$kind" in
    container|image)
      format='{{ index .Config.Labels "w2cpay.test" }}|{{ index .Config.Labels "w2cpay.test.run" }}|{{ index .Config.Labels "w2cpay.test.created-at" }}'
      ;;
    network|volume)
      format='{{ index .Labels "w2cpay.test" }}|{{ index .Labels "w2cpay.test.run" }}|{{ index .Labels "w2cpay.test.created-at" }}'
      ;;
    *) echo "unsupported Docker test resource kind: $kind" >&2; return 64 ;;
  esac

  if ! labels="$(docker "$kind" inspect --format "$format" "$identity" 2>&1)"; then
    echo "failed to inspect Docker $kind $identity before cleanup: $labels" >&2
    return 1
  fi
  if [[ "$labels" != "true|${W2CPAY_TEST_RUN_ID}|${W2CPAY_TEST_CREATED_AT}" ]]; then
    echo "refusing to remove Docker $kind $identity: canonical ownership labels do not match run ${W2CPAY_TEST_RUN_ID}" >&2
    return 1
  fi
}

w2cpay_test_remove_owned() {
  local kind="$1"
  local identity="$2"
  local attempt
  local -a remove_command

  w2cpay_test_assert_owned "$kind" "$identity" || return 1
  case "$kind" in
    container) remove_command=(docker rm -f -v "$identity") ;;
    network) remove_command=(docker network rm "$identity") ;;
    volume) remove_command=(docker volume rm -f "$identity") ;;
    image) remove_command=(docker image rm -f "$identity") ;;
    *) echo "unsupported Docker test resource kind: $kind" >&2; return 64 ;;
  esac

  for attempt in 1 2 3; do
    if "${remove_command[@]}" >/dev/null 2>&1; then
      return 0
    fi
    (( attempt == 3 )) || sleep "$attempt"
  done
  echo "failed to remove owned Docker $kind $identity after 3 attempts" >&2
  return 1
}

w2cpay_test_cleanup_kind() {
  local kind="$1"
  local identities identity
  local failed=0
  if ! identities="$(w2cpay_test_list_owned "$kind")"; then
    echo "failed to list Docker $kind resources for exact run ${W2CPAY_TEST_RUN_ID}" >&2
    return 1
  fi
  while IFS= read -r identity; do
    [[ -n "$identity" ]] || continue
    w2cpay_test_remove_owned "$kind" "$identity" || failed=1
  done <<<"$identities"
  return "$failed"
}

w2cpay_test_assert_no_residue() {
  local kind identities identity
  local failed=0
  for kind in container network volume image; do
    if ! identities="$(w2cpay_test_list_owned "$kind")"; then
      echo "failed to inspect Docker $kind residue for exact run ${W2CPAY_TEST_RUN_ID}" >&2
      failed=1
      continue
    fi
    while IFS= read -r identity; do
      [[ -n "$identity" ]] || continue
      w2cpay_test_assert_owned "$kind" "$identity" || true
      echo "Docker test residue remains for run ${W2CPAY_TEST_RUN_ID}: ${kind}:${identity}" >&2
      failed=1
    done <<<"$identities"
  done
  return "$failed"
}

w2cpay_test_cleanup_resources() {
  local attempt kind
  for attempt in 1 2 3; do
    for kind in container network volume image; do
      w2cpay_test_cleanup_kind "$kind" || true
    done
    if w2cpay_test_assert_no_residue; then
      return 0
    fi
    (( attempt == 3 )) || sleep "$attempt"
  done
  echo "Docker cleanup left exact-label residue for run ${W2CPAY_TEST_RUN_ID} after 3 attempts" >&2
  return 1
}

w2cpay_test_redact_stream() {
  local payload secret
  payload="$(cat)"
  for secret in "${W2CPAY_TEST_SECRET_VALUES[@]}"; do
    [[ -n "$secret" ]] || continue
    payload="${payload//"$secret"/[REDACTED]}"
  done
  printf '%s\n' "$payload"
}

w2cpay_test_capture_failure_logs() {
  local identities identity
  if ! identities="$(w2cpay_test_list_owned container)"; then
    echo "failed to list containers for diagnostic run ${W2CPAY_TEST_RUN_ID}" >&2
    return 1
  fi
  while IFS= read -r identity; do
    [[ -n "$identity" ]] || continue
    if ! w2cpay_test_assert_owned container "$identity"; then
      continue
    fi
    echo "--- Docker diagnostic tail for run ${W2CPAY_TEST_RUN_ID}, container ${identity} ---" >&2
    docker logs --tail 200 "$identity" 2>&1 | w2cpay_test_redact_stream >&2 || true
  done <<<"$identities"
}

w2cpay_test_exit_trap() {
  local status=$?
  local cleanup_failed=0
  trap - EXIT INT TERM

  if (( status != 0 )); then
    w2cpay_test_capture_failure_logs || true
  fi
  w2cpay_test_cleanup_resources || cleanup_failed=1
  w2cpay_test_secure_remove_registered_files || cleanup_failed=1
  (( cleanup_failed == 0 )) || status=1
  exit "$status"
}

w2cpay_test_install_traps() {
  trap 'w2cpay_test_exit_trap' EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM
}
