#!/usr/bin/env bash
set -Eeuo pipefail

expected_opt_in='I_UNDERSTAND_THIS_USES_ONE_DISPOSABLE_SCHEMA56_PG16_DATABASE_IN_WSL'
if [[ "${W2CPAY_RUN_SCHEMA56_HOST_AGENT_PINNED_ADMIN_SESSION_WSL_PG16_CANDIDATE:-}" != "$expected_opt_in" ]]; then
  echo 'explicit disposable Schema56 WSL PostgreSQL 16 candidate opt-in required' >&2
  exit 1
fi

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
root="$(cd -- "$script_dir/../../.." && pwd -P)"
release_source="$root/internal/platform/migration/migration.go"
if ! grep -Eq '^[[:space:]]*ReleaseSchemaMax[[:space:]]+uint[[:space:]]*=[[:space:]]*54[[:space:]]*$' "$release_source"; then
  echo 'compiled ReleaseSchemaMax is not exactly 54' >&2
  exit 1
fi

go_root='/mnt/c/Users/77986/AppData/Local/Temp/w2cpay-go1.26.5-linux'
go_bin="$go_root/bin/go"
gofmt_bin="$go_root/bin/gofmt"
if [[ ! -x "$go_bin" || ! -x "$gofmt_bin" ]]; then
  echo 'approved Go 1.26.5 Linux toolchain is unavailable' >&2
  exit 1
fi
if [[ "$($go_bin version)" != 'go version go1.26.5 linux/amd64' ]]; then
  echo 'unexpected Go toolchain version' >&2
  exit 1
fi
for command in apt-get dpkg-deb python3; do
  command -v "$command" >/dev/null 2>&1 || {
    echo "required WSL command is unavailable: $command" >&2
    exit 1
  }
done

fixture_root="$(mktemp -d /tmp/w2cpay-schema56-pg16.XXXXXXXX)"
fixture_root="$(readlink -f -- "$fixture_root")"
case "$fixture_root" in
  /tmp/w2cpay-schema56-pg16.*) ;;
  *) echo "refusing unexpected fixture path: $fixture_root" >&2; exit 1 ;;
esac

postgres_started=0
pgdata="$fixture_root/pgdata"
postgres_log="$fixture_root/postgres.log"
cleanup() {
  status=$?
  trap - EXIT INT TERM
  if [[ "$postgres_started" -eq 1 && -x "${pg_ctl_bin:-}" ]]; then
    "$pg_ctl_bin" -D "$pgdata" -m immediate -w -t 30 stop >/dev/null 2>&1 || true
  fi
  if [[ "$status" -ne 0 && -f "$postgres_log" ]]; then
    echo 'POSTGRES_DIAGNOSTIC_TAIL_BEGIN' >&2
    tail -n 200 "$postgres_log" >&2 || true
    echo 'POSTGRES_DIAGNOSTIC_TAIL_END' >&2
  fi
  case "$fixture_root" in
    /tmp/w2cpay-schema56-pg16.*) rm -rf -- "$fixture_root" ;;
    *) echo "refusing cleanup of unexpected fixture path: $fixture_root" >&2; status=1 ;;
  esac
  exit "$status"
}
trap cleanup EXIT INT TERM

mkdir -p "$fixture_root/debs" "$fixture_root/toolchain" "$fixture_root/socket" \
  "$fixture_root/tmp" "$fixture_root/go-build" \
  "$fixture_root/apt-state/lists/partial" "$fixture_root/apt-cache/archives/partial"

apt_options=(
  -o "Dir::State::Lists=$fixture_root/apt-state/lists"
  -o "Dir::Cache::Archives=$fixture_root/apt-cache/archives"
  -o "Dir::Cache::pkgcache=$fixture_root/apt-cache/pkgcache.bin"
  -o "Dir::Cache::srcpkgcache=$fixture_root/apt-cache/srcpkgcache.bin"
  -o 'Dir::State::status=/var/lib/dpkg/status'
  -o 'Debug::NoLocking=1'
  -o 'APT::Get::List-Cleanup=0'
  -o "APT::Sandbox::User=$(id -un)"
)
apt-get "${apt_options[@]}" update

(
  cd "$fixture_root/debs"
  apt-get "${apt_options[@]}" download \
    postgresql-16 \
    postgresql-client-16 \
    libpq5 \
    libllvm17t64 \
    libxslt1.1 \
    libc6 \
    libgcc-s1 \
    libstdc++6 \
    gcc-14-x86-64-linux-gnu \
    cpp-14-x86-64-linux-gnu \
    libcc1-0 \
    libgcc-14-dev \
    libgomp1 \
    libitm1 \
    libatomic1 \
    libasan8 \
    liblsan0 \
    libtsan2 \
    libubsan1 \
    libhwasan0 \
    libquadmath0 \
    libc6-dev \
    libc-dev-bin \
    linux-libc-dev \
    libcrypt-dev \
    rpcsvc-proto \
    libisl23 \
    libmpc3
)
for package in "$fixture_root"/debs/*.deb; do
  dpkg-deb -x "$package" "$fixture_root/toolchain"
done

toolchain="$fixture_root/toolchain"
if [[ ! -e "$toolchain/lib" ]]; then
  ln -s usr/lib "$toolchain/lib"
fi
if [[ ! -e "$toolchain/lib64" ]]; then
  ln -s usr/lib64 "$toolchain/lib64"
fi
gcc_bin="$toolchain/usr/bin/x86_64-linux-gnu-gcc-14"
postgres_bin="$toolchain/usr/lib/postgresql/16/bin/postgres"
initdb_bin="$toolchain/usr/lib/postgresql/16/bin/initdb"
pg_ctl_bin="$toolchain/usr/lib/postgresql/16/bin/pg_ctl"
pg_isready_bin="$toolchain/usr/lib/postgresql/16/bin/pg_isready"
psql_bin="$toolchain/usr/lib/postgresql/16/bin/psql"
createdb_bin="$toolchain/usr/lib/postgresql/16/bin/createdb"
for executable in "$gcc_bin" "$postgres_bin" "$initdb_bin" "$pg_ctl_bin" "$pg_isready_bin" "$psql_bin" "$createdb_bin"; do
  [[ -x "$executable" ]] || {
    echo "extracted PostgreSQL executable is unavailable: $executable" >&2
    exit 1
  }
done

export LD_LIBRARY_PATH="$toolchain/lib/x86_64-linux-gnu:$toolchain/usr/lib/x86_64-linux-gnu${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
export CPATH="$toolchain/usr/include:$toolchain/usr/include/x86_64-linux-gnu${CPATH:+:$CPATH}"
export LIBRARY_PATH="$toolchain/usr/lib/x86_64-linux-gnu:$toolchain/usr/lib/gcc/x86_64-linux-gnu/14${LIBRARY_PATH:+:$LIBRARY_PATH}"
export COMPILER_PATH="$toolchain/usr/lib/gcc/x86_64-linux-gnu/14${COMPILER_PATH:+:$COMPILER_PATH}"
export CC="$gcc_bin"
export CGO_CFLAGS="--sysroot=$toolchain"
export CGO_LDFLAGS="--sysroot=$toolchain"
printf 'int main(void) { return 0; }\n' | "$CC" --sysroot="$toolchain" -x c - -o "$fixture_root/compiler-probe"
"$fixture_root/compiler-probe"
if ldd "$postgres_bin" "$psql_bin" | grep -F 'not found'; then
  echo 'extracted PostgreSQL toolchain has unresolved dynamic libraries' >&2
  exit 1
fi
postgres_version="$($postgres_bin --version)"
case "$postgres_version" in
  'postgres (PostgreSQL) 16.'*) ;;
  *) echo "unexpected PostgreSQL version: $postgres_version" >&2; exit 1 ;;
esac

"$initdb_bin" -D "$pgdata" --no-locale --encoding=UTF8 \
  --auth-local=trust --auth-host=scram-sha-256 -U postgres >/dev/null
port="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()')"
"$pg_ctl_bin" -D "$pgdata" -l "$postgres_log" -w -t 120 \
  -o "-F -h 127.0.0.1 -p $port -k $fixture_root/socket -c synchronous_commit=on -c fsync=on -c full_page_writes=on -c max_prepared_transactions=0 -c password_encryption=scram-sha-256 -c track_activities=on" \
  start >/dev/null
postgres_started=1

password='fixture-wsl-schema56'
"$psql_bin" -h "$fixture_root/socket" -p "$port" -U postgres -d postgres \
  -v ON_ERROR_STOP=1 -c "ALTER ROLE postgres PASSWORD '$password'" >/dev/null
"$createdb_bin" -h "$fixture_root/socket" -p "$port" -U postgres schema56_host_admin_pin

consecutive=0
deadline=$((SECONDS + 120))
while (( SECONDS < deadline )); do
  if PGPASSWORD="$password" "$pg_isready_bin" -h 127.0.0.1 -p "$port" \
      -U postgres -d schema56_host_admin_pin >/dev/null 2>&1; then
    consecutive=$((consecutive + 1))
    if [[ "$consecutive" -ge 3 ]]; then
      break
    fi
  else
    consecutive=0
  fi
  sleep 0.25
done
if [[ "$consecutive" -lt 3 ]]; then
  echo 'WSL PostgreSQL 16 did not reach three consecutive readiness probes' >&2
  exit 1
fi

files=(
  internal/platform/migration/schema56_postgres_admin_plane_lease_held_preflight_candidate.go
  internal/platform/migration/schema56_postgres_admin_plane_lease_held_preflight_candidate_test.go
  internal/platform/migration/schema56_postgres_external_admin_plane_credential_hba_executor.go
  internal/platform/migration/schema56_postgres_external_admin_plane_host_root_candidate.go
  internal/platform/migration/schema56_postgres_external_admin_plane_host_root_candidate_test.go
  internal/platform/migration/schema56_postgres_external_admin_plane_password_null_test_support_test.go
  internal/platform/migration/schema56_postgres_external_admin_plane_protocol_wire_candidate.go
  internal/platform/migration/schema56_postgres_external_admin_plane_protocol_wire_candidate_test.go
  internal/platform/migration/schema56_postgres_external_admin_plane_protocol_controller_executor_candidate.go
  internal/platform/migration/schema56_postgres_external_admin_plane_protocol_controller_executor_candidate_contract_test.go
  internal/platform/migration/schema56_postgres_external_admin_plane_protocol_controller_executor_candidate_integration_test.go
  internal/platform/migration/schema56_postgres_external_admin_plane_protocol_controller_host_agent_candidate.go
  internal/platform/migration/schema56_postgres_external_admin_plane_protocol_controller_host_agent_candidate_test.go
  internal/platform/migration/schema56_postgres_external_admin_plane_protocol_controller_host_agent_credential_postgres_candidate.go
  internal/platform/migration/schema56_postgres_external_admin_plane_protocol_controller_host_agent_hba_fencer_postgres_candidate.go
  internal/platform/migration/schema56_postgres_external_admin_plane_protocol_controller_host_agent_credential_postgres_integration_test.go
  internal/platform/migration/schema56_postgres_external_admin_plane_protocol_controller_postgres_host_coordinator_candidate.go
  internal/platform/migration/schema56_postgres_external_admin_plane_protocol_controller_postgres_journal_candidate_contract_test.go
  internal/platform/migration/schema56_postgres_external_admin_plane_protocol_controller_root_host_authority_candidate.go
  internal/platform/migration/schema56_postgres_external_admin_plane_protocol_http_client_candidate.go
  internal/platform/migration/schema56_postgres_external_admin_plane_protocol_http_server_candidate.go
  internal/platform/migration/schema56_postgres_external_admin_plane_protocol_http_transport_candidate.go
  internal/platform/migration/schema56_postgres_external_admin_plane_protocol_http_transport_candidate_test.go
  internal/platform/migration/schema56_postgres_external_admin_plane_protocol_root_candidate.go
  internal/platform/migration/schema56_postgres_external_admin_plane_protocol_root_candidate_test.go
  internal/platform/migration/schema56_postgres_external_admin_plane_runtime_root_candidate.go
)
cd "$root"
unformatted="$($gofmt_bin -l "${files[@]}")"
if [[ -n "$unformatted" ]]; then
  echo "gofmt required: $unformatted" >&2
  exit 1
fi

export CGO_ENABLED=1
export GOFLAGS=-mod=readonly
export GOTOOLCHAIN=local
export GOPROXY='https://goproxy.cn,direct'
export GOCACHE="$fixture_root/go-build"
export TMPDIR="$fixture_root/tmp"
export W2CPAY_SCHEMA56_CONTROLLER_JOURNAL_ADMIN_DATABASE_URL="postgres://postgres:${password}@127.0.0.1:${port}/schema56_host_admin_pin?connect_timeout=5&sslmode=disable&target_session_attrs=read-write"

test_pattern='^(TestSchema56PostgresAdminPlaneLeaseHeldPreflightKeepsLeaseThroughCleanMarkerCandidate|TestSchema56PostgresAdminPlaneLeaseHeldPreflightCloseBeforeCleanFailsStoppedCandidate|TestSchema56PostgresAdminPlaneLeaseHeldPreflightTerminationFailureIsLatchedCandidate|TestSchema56PostgresExternalAdminPlaneHostRootSequencesOneExternalCoordinator|TestSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCredentialFencePG16|TestSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentRoundTripCandidate|TestSchema56PostgresExternalAdminPlaneProtocolControllerJournalProvisionerIsStandaloneLeastPrivilege|TestSchema56PostgresExternalAdminPlaneProtocolControllerPostgresExecutorIsFixedFailClosedWiring|TestSchema56PostgresExternalAdminPlaneProtocolHTTPTransportChangeAndCrashSessions|TestSchema56PostgresExternalAdminPlaneProtocolRootEnforcesExactOrder|TestSchema56PostgresExternalAdminPlaneProtocolWireBindsPinnedHostAdminSession)$'
"$go_bin" test -v -race -count=1 -timeout=90s -run "$test_pattern" ./internal/platform/migration

"$pg_ctl_bin" -D "$pgdata" -m fast -w -t 60 stop >/dev/null
postgres_started=0
case "$fixture_root" in
  /tmp/w2cpay-schema56-pg16.*) rm -rf -- "$fixture_root" ;;
  *) echo "refusing cleanup of unexpected fixture path: $fixture_root" >&2; exit 1 ;;
esac
[[ ! -e "$fixture_root" ]] || {
  echo 'WSL PostgreSQL 16 fixture residue remains' >&2
  exit 1
}
trap - EXIT INT TERM

echo "POSTGRES_VERSION=$postgres_version"
echo 'WSL_PG16_TEMP_RESIDUE=0'
echo 'SCHEMA_MAX=54'
