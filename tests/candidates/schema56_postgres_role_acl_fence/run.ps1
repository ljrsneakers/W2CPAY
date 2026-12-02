$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
Import-Module "$PSScriptRoot/../../docker/W2CPayDockerTestLifecycle.psd1" -Force

$expectedOptIn = 'I_UNDERSTAND_THIS_REVOKES_ROLES_AND_DESTROYS_ONE_DISPOSABLE_SCHEMA55_PG16_FIXTURE'
if ($env:W2CPAY_RUN_SCHEMA56_POSTGRES_ROLE_ACL_FENCE_CANDIDATE -ne $expectedOptIn) {
  throw 'Set W2CPAY_RUN_SCHEMA56_POSTGRES_ROLE_ACL_FENCE_CANDIDATE to the documented exact value.'
}

$root = (Resolve-Path "$PSScriptRoot/../../..").Path
$releaseSource = Get-Content -Raw -LiteralPath (Join-Path $root 'internal/platform/migration/migration.go')
if ($releaseSource -notmatch '(?m)^\s*ReleaseSchemaMax\s+uint\s*=\s*54\s*$') {
  throw 'compiled ReleaseSchemaMax is not exactly 54'
}

$image = 'golang@sha256:1ecb7edf62a0408027bd5729dfd6b1b8766e578e8df93995b225dfd0944eb651'
$postgresImage = 'postgres@sha256:42b8b8b29c8a4e933d88943e5b03001a78794905cf786e6e7634e9f2abd5a0d3'
$run = New-W2CTestRun -NamePrefix 'w2cpay-s56-role-acl'
$bodyError = $null
$cleanupError = $null
$testResult = $null
$postgres = $null
$postgresStarted = $false

try {
  Invoke-W2CDocker -Arguments @('image', 'inspect', $image) -Context 'verify pinned role ACL Go image' | Out-Null
  Invoke-W2CDocker -Arguments @('image', 'inspect', $postgresImage) -Context 'verify pinned role ACL PostgreSQL image' | Out-Null
  $labels = @(Get-W2CPayDockerTestLabelArguments -Run $run)
  $sourceMount = "type=bind,source=$root,target=/src,readonly"

  $moduleCache = New-W2CPayDockerTestResourceName -Run $run -Component 'gomod'
  Invoke-W2CDocker -Arguments (@('volume', 'create') + $labels + @($moduleCache)) -Context 'create role ACL module cache' | Out-Null
  $downloadName = New-W2CPayDockerTestResourceName -Run $run -Component 'download'
  $downloadArguments = @(
    'run', '--rm', '--pull=never', '--name', $downloadName,
    '--network', 'bridge', '--read-only', '--cap-drop', 'ALL',
    '--security-opt', 'no-new-privileges', '--pids-limit', '256',
    '--memory', '1g', '--cpus', '2',
    '--tmpfs', '/tmp:rw,exec,nosuid,nodev,size=536870912',
    '--mount', $sourceMount,
    '--mount', "type=volume,source=$moduleCache,target=/gomod",
    '--workdir', '/src',
    '--env', 'GOTOOLCHAIN=local', '--env', 'GOMODCACHE=/gomod',
    '--env', 'GOCACHE=/tmp/go-build', '--env', 'HOME=/tmp/home',
    '--env', 'GOPROXY=https://goproxy.cn,direct'
  ) + $labels + @($image, 'go', 'mod', 'download')
  $downloadResult = Invoke-W2CDocker -Arguments $downloadArguments -AllowedExitCodes @(0..255) -TimeoutSeconds 300 -Context 'download role ACL Go modules'
  if ($downloadResult.ExitCode -ne 0) {
    throw "role ACL module download failed: $($downloadResult.StdErr)`n$($downloadResult.StdOut)"
  }

  $network = New-W2CPayDockerTestResourceName -Run $run -Component 'net'
  $pgVolume = New-W2CPayDockerTestResourceName -Run $run -Component 'pgdata'
  $postgres = New-W2CPayDockerTestResourceName -Run $run -Component 'pg16'
  $database = 'w2cpay_m56_roleacl_' + $run.RunId.Substring(0, 12)
  $password = 'fixture-' + $run.RunId.Substring(0, 16)
  Invoke-W2CDocker -Arguments (@('network', 'create', '--internal') + $labels + @($network)) -Context 'create role ACL internal network' | Out-Null
  Invoke-W2CDocker -Arguments (@('volume', 'create') + $labels + @($pgVolume)) -Context 'create role ACL PostgreSQL data volume' | Out-Null
  Invoke-W2CDocker -TimeoutSeconds 60 -Arguments (@('run', '-d', '--pull=never', '--name', $postgres) + $labels + @(
      '--network', $network,
      '--mount', "type=bind,source=$root,target=/workspace,readonly",
      '--mount', "type=volume,source=$pgVolume,target=/var/lib/postgresql/data",
      '--pids-limit', '256', '--memory', '1g', '--memory-swap', '1g', '--cpus', '2',
      '--env', "POSTGRES_DB=$database", '--env', 'POSTGRES_USER=postgres', '--env', "POSTGRES_PASSWORD=$password",
      '--env', 'POSTGRES_INITDB_ARGS=--no-sync',
      $postgresImage, 'postgres', '-c', 'synchronous_commit=on', '-c', 'fsync=on', '-c', 'full_page_writes=on'
    )) -Context 'start dedicated role ACL PostgreSQL 16 fixture' | Out-Null
  $postgresStarted = $true

  $ready = $false
  foreach ($attempt in 1..960) {
    $probe = Invoke-W2CDocker -AllowedExitCodes @(0..255) -TimeoutSeconds 10 -Arguments @(
      'exec', '--env', "PGPASSWORD=$password", $postgres,
      'pg_isready', '-h', '127.0.0.1', '-U', 'postgres', '-d', $database
    ) -Context 'probe role ACL PostgreSQL readiness'
    if ($probe.ExitCode -eq 0) { $ready = $true; break }
    Start-Sleep -Milliseconds 250
  }
  if (-not $ready) { throw 'role ACL PostgreSQL did not become ready' }

  $migrationScript = @'
set -eu
export PGPASSWORD="$POSTGRES_PASSWORD"
psql -X -v ON_ERROR_STOP=1 -U postgres -d "$POSTGRES_DB" -c "CREATE TABLE public.schema_migrations(version bigint NOT NULL,dirty boolean NOT NULL);INSERT INTO public.schema_migrations VALUES(0,false);"
for f in /workspace/migrations/*.up.sql; do
  b="${f##*/}"; v="${b%%_*}"
  if [ "$v" -gt 55 ]; then continue; fi
  psql -X -v ON_ERROR_STOP=1 -U postgres -d "$POSTGRES_DB" -f "$f"
  psql -X -v ON_ERROR_STOP=1 -U postgres -d "$POSTGRES_DB" -c "UPDATE public.schema_migrations SET version=$v,dirty=false"
done
psql -X -v ON_ERROR_STOP=1 -U postgres -d "$POSTGRES_DB" \
  --set=target_database="$POSTGRES_DB" --set=owner_password="$POSTGRES_PASSWORD" <<'SQL'
DO $fixture$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'w2cpay_owner') THEN
    CREATE ROLE w2cpay_owner;
  END IF;
END
$fixture$;
-- The role/ACL mutation self-demotes w2cpay_owner. PostgreSQL 16 requires a
-- superuser for this exact mechanics path; production stays blocked until the
-- mutation is executed and attested by the separate external administrator.
ALTER ROLE w2cpay_owner LOGIN SUPERUSER CREATEDB CREATEROLE INHERIT
  NOREPLICATION NOBYPASSRLS CONNECTION LIMIT -1 VALID UNTIL 'infinity';
SELECT pg_catalog.format(
  'ALTER ROLE w2cpay_owner PASSWORD %L',
  :'owner_password'
) \gexec
SELECT pg_catalog.format(
  'ALTER DATABASE %I OWNER TO w2cpay_owner',
  :'target_database'
) \gexec
ALTER DATABASE postgres OWNER TO w2cpay_owner;
ALTER DATABASE template0 OWNER TO w2cpay_owner;
ALTER DATABASE template1 OWNER TO w2cpay_owner;
GRANT SELECT ON TABLE public.schema_migrations TO w2cpay_owner;
SQL
'@
  $migrationResult = Invoke-W2CDocker -TimeoutSeconds 600 -AllowedExitCodes @(0..255) -Arguments @(
    'exec', '--env', "POSTGRES_PASSWORD=$password", '--env', "POSTGRES_DB=$database",
    $postgres, 'sh', '-euc', $migrationScript
  ) -Context 'apply exact Schema55 role ACL fixture'
  if ($migrationResult.ExitCode -ne 0) {
    throw "role ACL Schema55 migration failed: $($migrationResult.StdErr)`n$($migrationResult.StdOut)"
  }

  $oidResult = Invoke-W2CDocker -TimeoutSeconds 30 -AllowedExitCodes @(0..255) -Arguments @(
    'exec', '--env', "PGPASSWORD=$password", $postgres,
    'psql', '-X', '-A', '-t', '-v', 'ON_ERROR_STOP=1', '-U', 'w2cpay_owner', '-d', 'postgres',
    '-c', "SELECT oid::bigint FROM pg_catalog.pg_database WHERE datname = '$database'"
  ) -Context 'read exact role ACL target database OID'
  $databaseOID = $oidResult.StdOut.Trim()
  if ($oidResult.ExitCode -ne 0 -or $databaseOID -notmatch '^[1-9][0-9]*$') {
    throw "role ACL target identity query failed: $($oidResult.StdErr)`n$($oidResult.StdOut)"
  }

  $testName = New-W2CPayDockerTestResourceName -Run $run -Component 'go'
  $testScript = @'
set -eu
files='internal/platform/migration/schema56_postgres_role_acl_fence.go internal/platform/migration/schema56_postgres_role_acl_fence_test.go internal/platform/migration/schema56_postgres_role_acl_fence_postgres_candidate.go internal/platform/migration/schema56_postgres_role_acl_fence_postgres_candidate_test.go internal/platform/migration/schema56_postgres_role_acl_fence_integration_test.go'
unformatted="$(gofmt -l $files)"
test -z "$unformatted" || { echo "gofmt required: $unformatted" >&2; exit 1; }
go test -race -count=1 -run '^TestSchema56PostgresRoleACLFencePostgres' ./internal/platform/migration
echo 'SCHEMA56_ROLE_ACL_FENCE_POSTGRES_UNIT_RACE_OK|1'
go test -v -race -count=1 -timeout=240s -run '^TestSchema56PostgresRoleACLFencePG16Integration$' ./internal/platform/migration
'@
  $testArguments = @(
    'run', '--rm', '--pull=never', '--name', $testName,
    '--network', $network, '--read-only', '--cap-drop', 'ALL',
    '--security-opt', 'no-new-privileges', '--pids-limit', '256',
    '--memory', '1g', '--cpus', '2',
    '--tmpfs', '/tmp:rw,exec,nosuid,nodev,size=536870912',
    '--mount', $sourceMount,
    '--mount', "type=volume,source=$moduleCache,target=/gomod,readonly",
    '--workdir', '/src', '--user', '65532:65532',
    '--env', 'CGO_ENABLED=1', '--env', 'GOFLAGS=-mod=readonly',
    '--env', 'GOTOOLCHAIN=local', '--env', 'GOMODCACHE=/gomod',
    '--env', 'GOCACHE=/tmp/go-build', '--env', 'HOME=/tmp/home',
    '--env', "W2CPAY_SCHEMA56_ROLE_ACL_TARGET_DATABASE_URL=postgres://w2cpay_owner:$password@$postgres`:5432/$database`?sslmode=disable",
    '--env', "W2CPAY_SCHEMA56_ROLE_ACL_CONTROL_DATABASE_URL=postgres://w2cpay_owner:$password@$postgres`:5432/postgres`?sslmode=disable",
    '--env', "W2CPAY_SCHEMA56_ROLE_ACL_EXPECTED_DATABASE_NAME=$database",
    '--env', "W2CPAY_SCHEMA56_ROLE_ACL_EXPECTED_DATABASE_OID=$databaseOID"
  ) + $labels + @($image, 'sh', '-ec', $testScript)
  $testResult = Invoke-W2CDocker -Arguments $testArguments -AllowedExitCodes @(0..255) -TimeoutSeconds 300 -Context 'run destructive role ACL PG16 adapter gate'
  if ($testResult.ExitCode -ne 0 -or
      $testResult.StdOut -notmatch 'SCHEMA56_ROLE_ACL_FENCE_POSTGRES_UNIT_RACE_OK\|1' -or
      $testResult.StdOut -notmatch 'SCHEMA56_ROLE_ACL_FENCE_POSTGRES_ADAPTER_PG16_RACE_OK\|1') {
    throw "role ACL PG16 adapter gate failed: $($testResult.StdErr)`n$($testResult.StdOut)"
  }
} catch {
  $bodyError = $_
  if ($postgresStarted -and $null -ne $postgres) {
    try {
      $logs = Invoke-W2CDocker -AllowedExitCodes @(0..255) -TimeoutSeconds 20 -Arguments @('logs', '--tail', '200', $postgres) -Context 'capture bounded role ACL PostgreSQL diagnostics'
      Write-Error -ErrorAction Continue (($logs.StdOut, $logs.StdErr) -join [Environment]::NewLine)
    } catch {
      Write-Error -ErrorAction Continue "role ACL PostgreSQL diagnostic capture failed: $($_.Exception.Message)"
    }
  }
} finally {
  try {
    Remove-W2CTestRunResources -Run $run
    Assert-NoW2CTestRunResidue -Run $run
  } catch {
    $cleanupError = $_
  }
  if ($null -eq $bodyError -and $null -ne $testResult) {
    [Console]::Out.Write($testResult.StdOut)
  }
  Write-Host "W2CPAY_TEST_RUN_ID=$($run.RunId)"
  if ($null -eq $cleanupError) {
    Write-Host 'DOCKER_RESIDUE=0'
  } else {
    Write-Host 'DOCKER_RESIDUE=NONZERO_OR_UNKNOWN'
  }
}

if ($null -ne $bodyError) { throw $bodyError }
if ($null -ne $cleanupError) { throw $cleanupError }
Write-Host 'SCHEMA56_ROLE_ACL_FENCE_POSTGRES_ADAPTER_PG16_RACE_OK|1'
Write-Host 'SCHEMA56_ROLE_ACL_FENCE_POSTGRES_UNIT_RACE_OK|1'
Write-Host 'H1_STATUS=OPEN'
Write-Host 'SCHEMA_MAX=54'
