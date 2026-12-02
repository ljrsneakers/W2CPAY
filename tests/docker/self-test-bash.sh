#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
helper="$root/tests/docker/w2cpay-docker-test-lifecycle.sh"
runners=(
  "$root/tests/deploy/run_m55_journal_acl.sh"
  "$root/tests/deploy/run_m55_journal_advisory_concurrency.sh"
  "$root/tests/deploy/run_m55_journal_go_integration.sh"
  "$root/tests/deploy/run_m55_locked_resolver.sh"
  "$root/tests/deploy/014_restore_isolation_postgres16_integration.sh"
  "$root/tests/deploy/015_admin_reader_readonly_grant_probe.sh"
  "$root/tests/deploy/016_runtime_login_privilege_matrix.sh"
)

fail() {
  echo "Bash Docker lifecycle self-test failed: $*" >&2
  exit 1
}

bash -n "$helper" "${runners[@]}" "$0"

# shellcheck source=w2cpay-docker-test-lifecycle.sh
source "$helper"
w2cpay_test_lifecycle_init
[[ "$W2CPAY_TEST_RUN_ID" =~ ^[a-f0-9]{32}$ ]] || fail 'RunId is not random 32-hex'
second_run_id="$(w2cpay_test_new_run_id)"
[[ "$second_run_id" =~ ^[a-f0-9]{32}$ && "$second_run_id" != "$W2CPAY_TEST_RUN_ID" ]] || \
  fail 'independent RunIds are not unique 32-hex values'
[[ ${#W2CPAY_TEST_LABEL_ARGS[@]} -eq 6 ]] || fail 'canonical label argument count is not six'
[[ "${W2CPAY_TEST_LABEL_ARGS[0]}" == '--label' && "${W2CPAY_TEST_LABEL_ARGS[1]}" == 'w2cpay.test=true' ]] || \
  fail 'owner label is not canonical'
[[ "${W2CPAY_TEST_LABEL_ARGS[3]}" == "w2cpay.test.run=${W2CPAY_TEST_RUN_ID}" ]] || \
  fail 'run label is not canonical'
[[ "${W2CPAY_TEST_LABEL_ARGS[5]}" == "w2cpay.test.created-at=${W2CPAY_TEST_CREATED_AT}" ]] || \
  fail 'created-at label is not canonical'
[[ ${#W2CPAY_TEST_FILTER_ARGS[@]} -eq 4 ]] || fail 'exact ownership filter argument count is not four'
[[ "${W2CPAY_TEST_FILTER_ARGS[1]}" == 'label=w2cpay.test=true' ]] || fail 'owner filter is not exact'
[[ "${W2CPAY_TEST_FILTER_ARGS[3]}" == "label=w2cpay.test.run=${W2CPAY_TEST_RUN_ID}" ]] || \
  fail 'run filter is not exact'

helper_source="$(cat "$helper")"
[[ "$helper_source" == *'docker rm -f -v "$identity"'* ]] || fail 'container cleanup is not rm -f -v'
[[ "$helper_source" == *'docker volume rm -f "$identity"'* ]] || fail 'volume cleanup is not forced and exact'
[[ "$helper_source" == *'docker image rm -f "$identity"'* ]] || fail 'image cleanup is not forced and exact'
[[ "$helper_source" == *'w2cpay_test_assert_owned "$kind" "$identity"'* ]] || fail 'cleanup does not re-inspect ownership'
[[ "$helper_source" == *'for attempt in 1 2 3'* ]] || fail 'cleanup retry is not bounded to three attempts'
[[ "$helper_source" == *'w2cpay_test_assert_no_residue'* ]] || fail 'cleanup does not assert exact-run residue'
[[ "$helper_source" == *'dd if=/dev/zero of="$file"'* ]] || fail 'registered secret files are not overwritten'

if grep -Eiq 'docker[[:space:]]+(system|container|network|volume)[[:space:]]+prune' "$helper" "${runners[@]}"; then
  fail 'global Docker prune is forbidden'
fi

for runner in "${runners[@]}"; do
  grep -Fq 'tests/docker/w2cpay-docker-test-lifecycle.sh"' "$runner" || \
    fail "$runner does not source the shared lifecycle"
  grep -Fq 'w2cpay_test_lifecycle_init' "$runner" || fail "$runner does not initialize a random run"
  grep -Fq 'w2cpay_test_install_traps' "$runner" || fail "$runner does not install cleanup traps"
  grep -Fq 'docker network create "${W2CPAY_TEST_LABEL_ARGS[@]}"' "$runner" || \
    fail "$runner does not create an exactly labelled network"
  grep -Fq 'docker volume create "${W2CPAY_TEST_LABEL_ARGS[@]}" "$pg_data_volume"' "$runner" || \
    fail "$runner does not create an explicitly labelled PostgreSQL data volume"
  grep -Fq 'type=volume,src=${pg_data_volume},dst=/var/lib/postgresql/data' "$runner" || \
    fail "$runner does not mount the explicit PostgreSQL data volume"
  grep -Fq 'w2cpay_test_register_secret_file' "$runner" || fail "$runner does not register secret files for wiping"
  if grep -Eq '\$\{?RANDOM' "$runner"; then fail "$runner still uses a weak RANDOM suffix"; fi
  if grep -Eq 'docker[[:space:]]+run[[:space:]]+--rm' "$runner"; then fail "$runner bypasses exact cleanup with --rm"; fi

  expected_docker_runs=2
  case "$(basename "$runner")" in
    014_restore_isolation_postgres16_integration.sh | 015_admin_reader_readonly_grant_probe.sh | 016_runtime_login_privilege_matrix.sh)
      expected_docker_runs=1
      ;;
  esac
  docker_run_count=0
  while IFS= read -r run_line; do
    [[ -n "$run_line" ]] || continue
    docker_run_count=$((docker_run_count + 1))
    [[ "$run_line" == *'"${W2CPAY_TEST_LABEL_ARGS[@]}"'* ]] || \
      fail "$runner has a docker run without canonical labels"
  done < <(grep 'docker run' "$runner")
  [[ "$docker_run_count" -eq "$expected_docker_runs" ]] || \
    fail "$runner creates an unexpected number of Docker containers"
done

echo 'W2CPay Bash Docker lifecycle syntax and static contract self-test: PASS'
