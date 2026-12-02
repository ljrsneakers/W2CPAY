$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
Import-Module "$PSScriptRoot/../../docker/W2CPayDockerTestLifecycle.psd1" -Force

$expectedOptIn = 'I_UNDERSTAND_THIS_TERMINATES_CLIENTS_AND_DESTROYS_ONE_DISPOSABLE_SCHEMA55_FOUR_DATABASE_PG16_FIXTURE'
if ($env:W2CPAY_RUN_SCHEMA56_POSTGRES_CLUSTER_BACKEND_DRAIN_CANDIDATE -ne $expectedOptIn) {
  throw 'Set W2CPAY_RUN_SCHEMA56_POSTGRES_CLUSTER_BACKEND_DRAIN_CANDIDATE to the documented exact value.'
}

$root = (Resolve-Path "$PSScriptRoot/../../..").Path
$releaseSource = Get-Content -Raw -LiteralPath (Join-Path $root 'internal/platform/migration/migration.go')
if ($releaseSource -notmatch '(?m)^\s*ReleaseSchemaMax\s+uint\s*=\s*54\s*$') {
  throw 'compiled ReleaseSchemaMax is not exactly 54'
}

$image = 'golang@sha256:1ecb7edf62a0408027bd5729dfd6b1b8766e578e8df93995b225dfd0944eb651'
$postgresImage = 'postgres@sha256:42b8b8b29c8a4e933d88943e5b03001a78794905cf786e6e7634e9f2abd5a0d3'
$run = New-W2CTestRun -NamePrefix 'w2cpay-s56-cluster-drain'
$bodyError = $null
$cleanupError = $null
$testResult = $null
$postgres = $null
$postgresStarted = $false

try {
  Invoke-W2CDocker -Arguments @('image', 'inspect', $image) -Context 'verify pinned cluster-drain Go image' | Out-Null
  Invoke-W2CDocker -Arguments @('image', 'inspect', $postgresImage) -Context 'verify pinned cluster-drain PostgreSQL image' | Out-Null
  $labels = @(Get-W2CPayDockerTestLabelArguments -Run $run)
  $sourceMount = "type=bind,source=$root,target=/src,readonly"

  $moduleCache = New-W2CPayDockerTestResourceName -Run $run -Component 'gomod'
  Invoke-W2CDocker -Arguments (@('volume', 'create') + $labels + @($moduleCache)) -Context 'create cluster-drain module cache' | Out-Null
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
  $downloadResult = Invoke-W2CDocker -Arguments $downloadArguments -AllowedExitCodes @(0..255) -TimeoutSeconds 300 -Context 'download cluster-drain Go modules'
  if ($downloadResult.ExitCode -ne 0) {
    throw "cluster-drain module download failed: $($downloadResult.StdErr)`n$($downloadResult.StdOut)"
  }

  $network = New-W2CPayDockerTestResourceName -Run $run -Component 'net'
  $pgVolume = New-W2CPayDockerTestResourceName -Run $run -Component 'pgdata'
  $postgres = New-W2CPayDockerTestResourceName -Run $run -Component 'pg16'
  $database = 'w2cpay_m56_clusterdrain_' + $run.RunId.Substring(0, 12)
  $password = 'fixture-' + $run.RunId.Substring(0, 16)
  Invoke-W2CDocker -Arguments (@('network', 'create', '--internal') + $labels + @($network)) -Context 'create cluster-drain internal network' | Out-Null
  Invoke-W2CDocker -Arguments (@('volume', 'create') + $labels + @($pgVolume)) -Context 'create cluster-drain PostgreSQL data volume' | Out-Null
  Invoke-W2CDocker -TimeoutSeconds 60 -Arguments (@('run', '-d', '--pull=never', '--name', $postgres) + $labels + @(
      '--network', $network,
      '--mount', "type=bind,source=$root,target=/workspace,readonly",
      '--mount', "type=volume,source=$pgVolume,target=/var/lib/postgresql/data",
      '--pids-limit', '256', '--memory', '1g', '--memory-swap', '1g', '--cpus', '2',
      '--env', "POSTGRES_DB=$database", '--env', 'POSTGRES_USER=w2cpay_owner', '--env', "POSTGRES_PASSWORD=$password",
      '--env', 'POSTGRES_INITDB_ARGS=--no-sync',
      $postgresImage, 'postgres',
      '-c', 'synchronous_commit=on', '-c', 'fsync=on', '-c', 'full_page_writes=on',
      '-c', 'max_prepared_transactions=0', '-c', 'max_worker_processes=0',
      '-c', 'max_parallel_workers=0', '-c', 'max_parallel_maintenance_workers=0',
      '-c', 'max_wal_senders=0', '-c', 'max_replication_slots=0',
      '-c', 'autovacuum=off', '-c', 'archive_mode=off', '-c', 'track_activities=on'
    )) -Context 'start dedicated cluster-drain PostgreSQL 16 fixture' | Out-Null
  $postgresStarted = $true

  $ready = $false
  foreach ($attempt in 1..960) {
    $probe = Invoke-W2CDocker -AllowedExitCodes @(0..255) -TimeoutSeconds 10 -Arguments @(
      'exec', '--env', "PGPASSWORD=$password", $postgres,
      'pg_isready', '-h', '127.0.0.1', '-U', 'w2cpay_owner', '-d', $database
    ) -Context 'probe cluster-drain PostgreSQL readiness'
    if ($probe.ExitCode -eq 0) { $ready = $true; break }
    Start-Sleep -Milliseconds 250
  }
  if (-not $ready) { throw 'cluster-drain PostgreSQL did not become ready' }

  $migrationScript = @'
set -eu
export PGPASSWORD="$POSTGRES_PASSWORD"
psql -X -v ON_ERROR_STOP=1 -U w2cpay_owner -d "$POSTGRES_DB" -c "CREATE TABLE public.schema_migrations(version bigint NOT NULL,dirty boolean NOT NULL);INSERT INTO public.schema_migrations VALUES(0,false);"
for f in /workspace/migrations/*.up.sql; do
  b="${f##*/}"; v="${b%%_*}"
  if [ "$v" -gt 55 ]; then continue; fi
  psql -X -v ON_ERROR_STOP=1 -U w2cpay_owner -d "$POSTGRES_DB" -f "$f"
  psql -X -v ON_ERROR_STOP=1 -U w2cpay_owner -d "$POSTGRES_DB" -c "UPDATE public.schema_migrations SET version=$v,dirty=false"
done
'@
  $migrationResult = Invoke-W2CDocker -TimeoutSeconds 600 -AllowedExitCodes @(0..255) -Arguments @(
    'exec', '--env', "POSTGRES_PASSWORD=$password", '--env', "POSTGRES_DB=$database",
    $postgres, 'sh', '-euc', $migrationScript
  ) -Context 'apply exact Schema55 cluster-drain fixture'
  if ($migrationResult.ExitCode -ne 0) {
    throw "cluster-drain Schema55 migration failed: $($migrationResult.StdErr)`n$($migrationResult.StdOut)"
  }

  $oidResult = Invoke-W2CDocker -TimeoutSeconds 30 -AllowedExitCodes @(0..255) -Arguments @(
    'exec', '--env', "PGPASSWORD=$password", $postgres,
    'psql', '-X', '-A', '-t', '-v', 'ON_ERROR_STOP=1', '-U', 'w2cpay_owner', '-d', 'postgres',
    '-c', "SELECT oid::bigint FROM pg_catalog.pg_database WHERE datname = '$database'"
  ) -Context 'read exact cluster-drain target database OID'
  $databaseOID = $oidResult.StdOut.Trim()
  if ($oidResult.ExitCode -ne 0 -or $databaseOID -notmatch '^[1-9][0-9]*$') {
    throw "cluster-drain target identity query failed: $($oidResult.StdErr)`n$($oidResult.StdOut)"
  }

  $testName = New-W2CPayDockerTestResourceName -Run $run -Component 'go'
  $testScript = @'
set -eu
files='internal/platform/migration/schema56_postgres_cluster_backend_drain.go internal/platform/migration/schema56_postgres_cluster_backend_drain_test.go internal/platform/migration/schema56_postgres_cluster_backend_drain_postgres_candidate.go internal/platform/migration/schema56_postgres_cluster_backend_drain_postgres_candidate_test.go internal/platform/migration/schema56_postgres_cluster_backend_drain_integration_test.go internal/platform/migration/postgres_control_sessions.go internal/platform/migration/migration.go internal/platform/migration/postgres_lock_driver.go tests/candidates/schema56_postgres_cluster_backend_drain/run.ps1'
go_files="${files% tests/candidates/schema56_postgres_cluster_backend_drain/run.ps1}"
unformatted="$(gofmt -l $go_files)"
test -z "$unformatted" || { echo "gofmt required: $unformatted" >&2; exit 1; }
go test -race -count=1 -run '^TestSchema56PostgresClusterBackendDrainPostgres' ./internal/platform/migration
echo 'SCHEMA56_CLUSTER_BACKEND_DRAIN_POSTGRES_UNIT_RACE_OK|1'
go test -v -race -count=1 -timeout=180s -run '^TestSchema56PostgresClusterBackendDrainPG16Integration$' ./internal/platform/migration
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
    '--env', "W2CPAY_SCHEMA56_CLUSTER_DRAIN_TARGET_DATABASE_URL=postgres://w2cpay_owner:$password@$postgres`:5432/$database`?sslmode=disable",
    '--env', "W2CPAY_SCHEMA56_CLUSTER_DRAIN_CONTROL_DATABASE_URL=postgres://w2cpay_owner:$password@$postgres`:5432/postgres`?sslmode=disable",
    '--env', "W2CPAY_SCHEMA56_CLUSTER_DRAIN_EXPECTED_DATABASE_NAME=$database",
    '--env', "W2CPAY_SCHEMA56_CLUSTER_DRAIN_EXPECTED_DATABASE_OID=$databaseOID"
  ) + $labels + @($image, 'sh', '-ec', $testScript)
  $testResult = Invoke-W2CDocker -Arguments $testArguments -AllowedExitCodes @(0..255) -TimeoutSeconds 240 -Context 'run destructive cluster-drain PG16 adapter gate'
  if ($testResult.ExitCode -ne 0 -or
      $testResult.StdOut -notmatch 'SCHEMA56_CLUSTER_BACKEND_DRAIN_POSTGRES_UNIT_RACE_OK\|1' -or
      $testResult.StdOut -notmatch 'SCHEMA56_CLUSTER_BACKEND_DRAIN_POSTGRES_ADAPTER_PG16_RACE_OK\|1') {
    throw "cluster-drain PG16 adapter gate failed: $($testResult.StdErr)`n$($testResult.StdOut)"
  }
} catch {
  $bodyError = $_
  if ($postgresStarted -and $null -ne $postgres) {
    try {
      $logs = Invoke-W2CDocker -AllowedExitCodes @(0..255) -TimeoutSeconds 20 -Arguments @('logs', '--tail', '200', $postgres) -Context 'capture bounded cluster-drain PostgreSQL diagnostics'
      Write-Error -ErrorAction Continue (($logs.StdOut, $logs.StdErr) -join [Environment]::NewLine)
    } catch {
      Write-Error -ErrorAction Continue "cluster-drain PostgreSQL diagnostic capture failed: $($_.Exception.Message)"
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
Write-Host 'SCHEMA56_CLUSTER_BACKEND_DRAIN_POSTGRES_ADAPTER_PG16_RACE_OK|1'
Write-Host 'SCHEMA56_CLUSTER_BACKEND_DRAIN_POSTGRES_UNIT_RACE_OK|1'
Write-Host 'H1_STATUS=OPEN'
Write-Host 'SCHEMA_MAX=54'
