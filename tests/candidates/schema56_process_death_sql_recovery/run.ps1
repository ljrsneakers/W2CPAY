[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$expectedOptIn = 'I_UNDERSTAND_THIS_CREATES_AND_DESTROYS_TWO_ISOLATED_SCHEMA56_PG16_FIXTURES'
if ($env:W2CPAY_RUN_SCHEMA56_PROCESS_DEATH_SQL_RECOVERY -ne $expectedOptIn) {
  throw 'explicit Schema56 process-death SQL recovery PG16 opt-in required'
}

$root = (Resolve-Path (Join-Path $PSScriptRoot '..\..\..')).Path
Import-Module (Join-Path $root 'tests\docker\W2CPayDockerTestLifecycle.psd1') -Force
$goImage = 'golang@sha256:1ecb7edf62a0408027bd5729dfd6b1b8766e578e8df93995b225dfd0944eb651'
$postgresImage = 'postgres@sha256:42b8b8b29c8a4e933d88943e5b03001a78794905cf786e6e7634e9f2abd5a0d3'
$script:runID = ''

Invoke-W2CPayDockerTestScope -NamePrefix 'w2cpay-s56-sql-recovery-pg' -Body {
  param($run)

  $script:runID = $run.RunId
  $labels = @(Get-W2CPayDockerTestLabelArguments -Run $run)
  $network = New-W2CPayDockerTestResourceName -Run $run -Component 'net'
  $moduleCache = New-W2CPayDockerTestResourceName -Run $run -Component 'gomod'
  $stoppedData = New-W2CPayDockerTestResourceName -Run $run -Component 'stoppeddata'
  $targetData = New-W2CPayDockerTestResourceName -Run $run -Component 'targetdata'
  $stoppedPostgres = New-W2CPayDockerTestResourceName -Run $run -Component 'stopped55'
  $targetPostgres = New-W2CPayDockerTestResourceName -Run $run -Component 'target56'
  $password = 'fixture-' + $run.RunId

  Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments @(
    'image', 'inspect', $goImage
  ) -Context 'verify pinned SQL recovery Go image' | Out-Null
  Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments @(
    'image', 'inspect', $postgresImage
  ) -Context 'verify pinned SQL recovery PostgreSQL image' | Out-Null
  foreach ($volume in @($moduleCache, $stoppedData, $targetData)) {
    Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments (
      @('volume', 'create') + $labels + @($volume)
    ) -Context "create SQL recovery volume $volume" | Out-Null
  }
  Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments (
    @('network', 'create', '--internal') + $labels + @($network)
  ) -Context 'create isolated SQL recovery network' | Out-Null

  $sourceMount = "type=bind,source=$root,target=/src,readonly"
  $download = New-W2CPayDockerTestResourceName -Run $run -Component 'download'
  $downloadArguments = @(
    'run', '--rm', '--pull=never', '--name', $download,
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
  ) + $labels + @($goImage, 'go', 'mod', 'download')
  Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments $downloadArguments `
    -TimeoutSeconds 600 -Context 'download SQL recovery Go modules' | Out-Null

  $fixtures = @(
    [pscustomobject]@{ Container = $stoppedPostgres; Volume = $stoppedData; Database = 'stopped55'; Target = 55 },
    [pscustomobject]@{ Container = $targetPostgres; Volume = $targetData; Database = 'target56'; Target = 56 }
  )
  foreach ($fixture in $fixtures) {
    $postgresArguments = @(
      'run', '-d', '--pull=never', '--name', $fixture.Container,
      '--network', $network,
      '--mount', "type=bind,source=$root,target=/workspace,readonly",
      '--mount', "type=volume,source=$($fixture.Volume),target=/var/lib/postgresql/data",
      '--pids-limit', '256', '--memory', '2g', '--memory-swap', '2g', '--cpus', '2',
      '--env', "POSTGRES_DB=$($fixture.Database)", '--env', 'POSTGRES_USER=postgres',
      '--env', "POSTGRES_PASSWORD=$password"
    ) + $labels + @(
      $postgresImage, 'postgres', '-c', 'synchronous_commit=on', '-c', 'fsync=on',
      '-c', 'full_page_writes=on', '-c', 'max_prepared_transactions=0'
    )
    Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments $postgresArguments `
      -TimeoutSeconds 60 -Context "start isolated $($fixture.Database) PG16 fixture" | Out-Null
  }

  $migrationScript = @'
set -eu
export PGPASSWORD="$POSTGRES_PASSWORD" PGHOST=127.0.0.1 PGUSER=postgres PGDATABASE="$FIXTURE_DATABASE"
psql -X -v ON_ERROR_STOP=1 -c 'CREATE TABLE public.schema_migrations(version bigint NOT NULL,dirty boolean NOT NULL);INSERT INTO public.schema_migrations VALUES(0,false);'
for file in /workspace/migrations/*.up.sql; do
  base="${file##*/}"
  version="${base%%_*}"
  version=$((10#$version))
  [ "$version" -le "$TARGET_SCHEMA" ] || continue
  if [ "$version" -eq 56 ]; then
    psql -X -v ON_ERROR_STOP=1 -c 'UPDATE public.schema_migrations SET version=56,dirty=true'
  fi
  psql -X -v ON_ERROR_STOP=1 -f "$file"
  psql -X -v ON_ERROR_STOP=1 -c "UPDATE public.schema_migrations SET version=$version,dirty=false"
done
'@
  foreach ($fixture in $fixtures) {
    $ready = $false
    foreach ($attempt in 1..240) {
      $probe = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -AllowedExitCodes @(0, 1, 2) `
        -Arguments @(
          'exec', '--env', "PGPASSWORD=$password", $fixture.Container,
          'pg_isready', '-h', '127.0.0.1', '-U', 'postgres', '-d', $fixture.Database
        ) -Context "probe $($fixture.Database) PG16 readiness"
      if ($probe.ExitCode -eq 0) { $ready = $true; break }
      Start-Sleep -Milliseconds 250
    }
    if (-not $ready) { throw "$($fixture.Database) PG16 fixture did not become ready" }
    $migrationResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable `
      -AllowedExitCodes @(0..255) -TimeoutSeconds 600 -Arguments @(
        'exec', '--env', "POSTGRES_PASSWORD=$password",
        '--env', "FIXTURE_DATABASE=$($fixture.Database)",
        '--env', "TARGET_SCHEMA=$($fixture.Target)",
        $fixture.Container, 'sh', '-ec', $migrationScript
      ) -Context "migrate isolated $($fixture.Database) fixture"
    if ($migrationResult.ExitCode -ne 0) {
      throw "$($fixture.Database) migration failed: $($migrationResult.StdErr)`n$($migrationResult.StdOut)"
    }
  }

  $stoppedURL = "postgres://postgres:$password@$stoppedPostgres`:5432/stopped55?sslmode=disable"
  $targetURL = "postgres://postgres:$password@$targetPostgres`:5432/target56?sslmode=disable"
  $test = New-W2CPayDockerTestResourceName -Run $run -Component 'test'
  $testArguments = @(
    'run', '--rm', '--pull=never', '--name', $test, '--network', $network,
    '--read-only', '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges',
    '--pids-limit', '512', '--memory', '2g', '--memory-swap', '2g', '--cpus', '2',
    '--tmpfs', '/tmp:rw,exec,nosuid,nodev,size=1073741824',
    '--mount', $sourceMount,
    '--mount', "type=volume,source=$moduleCache,target=/gomod,readonly",
    '--workdir', '/src',
    '--env', 'CGO_ENABLED=1', '--env', 'GOFLAGS=-mod=readonly',
    '--env', 'GOTOOLCHAIN=local', '--env', 'GOMODCACHE=/gomod',
    '--env', 'GOCACHE=/tmp/go-build', '--env', 'HOME=/tmp/home',
    '--env', "W2CPAY_SCHEMA56_STOPPED55_BUSINESS_DATABASE_URL=$stoppedURL",
    '--env', "W2CPAY_SCHEMA56_TARGET56_BUSINESS_DATABASE_URL=$targetURL"
  ) + $labels + @(
    $goImage, 'go', 'test', '-race', '-count=1', '-run',
    '^TestSchema56PostgresAdminPlaneProcessDeathTargetSQLClassificationPG16$',
    '-v', './internal/platform/migration'
  )
  $testResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable `
    -AllowedExitCodes @(0..255) -TimeoutSeconds 600 -Arguments $testArguments `
    -Context 'run isolated process-death SQL recovery PG16 test'
  [Console]::Out.Write($testResult.StdOut)
  if (-not [string]::IsNullOrEmpty($testResult.StdErr)) {
    [Console]::Error.Write($testResult.StdErr)
  }
  if ($testResult.ExitCode -ne 0 -or
      $testResult.StdOut -notmatch 'SCHEMA56_POSTGRES_ADMIN_PLANE_PROCESS_DEATH_TARGET_SQL_CLASSIFICATION_PG16_OK\|1') {
    throw "process-death SQL recovery PG16 test failed with exit code $($testResult.ExitCode)"
  }
}

Write-Output "W2CPAY_TEST_RUN_ID=$script:runID"
Write-Output 'DOCKER_RESIDUE=0'
Write-Output 'SCHEMA56_POSTGRES_ADMIN_PLANE_PROCESS_DEATH_SQL_RECOVERY_PG16_OK|1'
