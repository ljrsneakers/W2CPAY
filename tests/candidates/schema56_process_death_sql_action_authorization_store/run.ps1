[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$expectedOptIn = 'I_UNDERSTAND_THIS_CREATES_AND_DESTROYS_AN_ISOLATED_SCHEMA56_SQL_ACTION_AUTHORIZATION_PG16_FIXTURE'
if ($env:W2CPAY_RUN_SCHEMA56_SQL_ACTION_AUTHORIZATION_STORE -ne $expectedOptIn) {
  throw 'explicit Schema56 SQL action authorization store PG16 opt-in required'
}

$root = (Resolve-Path (Join-Path $PSScriptRoot '..\..\..')).Path
Import-Module (Join-Path $root 'tests\docker\W2CPayDockerTestLifecycle.psd1') -Force
$goImage = 'golang@sha256:1ecb7edf62a0408027bd5729dfd6b1b8766e578e8df93995b225dfd0944eb651'
$postgresImage = 'postgres@sha256:42b8b8b29c8a4e933d88943e5b03001a78794905cf786e6e7634e9f2abd5a0d3'
$script:runID = ''

Invoke-W2CPayDockerTestScope -NamePrefix 'w2cpay-s56-sql-action-store' -Body {
  param($run)

  $script:runID = $run.RunId
  $labels = @(Get-W2CPayDockerTestLabelArguments -Run $run)
  $network = New-W2CPayDockerTestResourceName -Run $run -Component 'net'
  $moduleCache = New-W2CPayDockerTestResourceName -Run $run -Component 'gomod'
  $postgresData = New-W2CPayDockerTestResourceName -Run $run -Component 'pgdata'
  $postgres = New-W2CPayDockerTestResourceName -Run $run -Component 'pg16'
  $password = 'fixture-' + $run.RunId
  $database = 'schema56_authorization'

  Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments @(
    'image', 'inspect', $goImage
  ) -Context 'verify pinned SQL action store Go image' | Out-Null
  Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments @(
    'image', 'inspect', $postgresImage
  ) -Context 'verify pinned SQL action store PostgreSQL image' | Out-Null
  foreach ($volume in @($moduleCache, $postgresData)) {
    Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments (
      @('volume', 'create') + $labels + @($volume)
    ) -Context "create SQL action store volume $volume" | Out-Null
  }
  Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments (
    @('network', 'create', '--internal') + $labels + @($network)
  ) -Context 'create isolated SQL action store network' | Out-Null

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
    -TimeoutSeconds 600 -Context 'download SQL action store Go modules' | Out-Null

  $postgresArguments = @(
    'run', '-d', '--pull=never', '--name', $postgres,
    '--network', $network,
    '--mount', "type=bind,source=$root,target=/workspace,readonly",
    '--mount', "type=volume,source=$postgresData,target=/var/lib/postgresql/data",
    '--pids-limit', '256', '--memory', '1g', '--memory-swap', '1g', '--cpus', '2',
    '--env', "POSTGRES_DB=$database", '--env', 'POSTGRES_USER=postgres',
    '--env', "POSTGRES_PASSWORD=$password"
  ) + $labels + @(
    $postgresImage, 'postgres', '-c', 'synchronous_commit=on', '-c', 'fsync=on',
    '-c', 'full_page_writes=on', '-c', 'max_prepared_transactions=0'
  )
  Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments $postgresArguments `
    -TimeoutSeconds 60 -Context 'start isolated SQL action authorization PG16 fixture' | Out-Null

  $ready = $false
  foreach ($attempt in 1..240) {
    $probe = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -AllowedExitCodes @(0, 1, 2) `
      -Arguments @(
        'exec', '--env', "PGPASSWORD=$password", $postgres,
        'pg_isready', '-h', '127.0.0.1', '-U', 'postgres', '-d', $database
      ) -Context 'probe SQL action authorization PG16 readiness'
    if ($probe.ExitCode -eq 0) { $ready = $true; break }
    Start-Sleep -Milliseconds 250
  }
  if (-not $ready) { throw 'SQL action authorization PG16 fixture did not become ready' }

  foreach ($provisioner in @(
    '/workspace/db/provision-schema56-external-authorization.sql',
    '/workspace/db/provision-schema56-external-sql-action-authorization.sql'
  )) {
    $provision = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable `
      -AllowedExitCodes @(0..255) -TimeoutSeconds 60 -Arguments @(
        'exec', '--env', "PGPASSWORD=$password", $postgres,
        'psql', '-X', '-v', 'ON_ERROR_STOP=1', '-h', '127.0.0.1',
        '-U', 'postgres', '-d', $database, '-f', $provisioner
      ) -Context "apply SQL action authorization provisioner $provisioner"
    [Console]::Out.Write($provision.StdOut)
    if (-not [string]::IsNullOrEmpty($provision.StdErr)) { [Console]::Error.Write($provision.StdErr) }
    if ($provision.ExitCode -ne 0) { throw "provisioner failed: $provisioner" }
  }

  $adminURL = "postgres://postgres:$password@$postgres`:5432/$database`?sslmode=disable"
  $consumerURL = "$adminURL&options=-c%20role%3Dw2cpay_schema56_authorization_consumer"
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
    '--env', "W2CPAY_SCHEMA56_SQL_ACTION_AUTHORIZATION_ADMIN_DATABASE_URL=$adminURL",
    '--env', "W2CPAY_SCHEMA56_SQL_ACTION_AUTHORIZATION_CONSUMER_DATABASE_URL=$consumerURL"
  ) + $labels + @(
    $goImage, 'go', 'test', '-race', '-count=1', '-run',
    '^TestSchema56PostgresAdminPlaneProcessDeathSQLAction.*$',
    '-v', './internal/platform/migration'
  )
  $testResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable `
    -AllowedExitCodes @(0..255) -TimeoutSeconds 180 -Arguments $testArguments `
    -Context 'run process-death SQL action authorization store PG16 test'
  [Console]::Out.Write($testResult.StdOut)
  if (-not [string]::IsNullOrEmpty($testResult.StdErr)) { [Console]::Error.Write($testResult.StdErr) }
  if ($testResult.ExitCode -ne 0 -or
      $testResult.StdOut -notmatch 'SCHEMA56_POSTGRES_ADMIN_PLANE_PROCESS_DEATH_SQL_ACTION_AUTHORIZATION_STORE_PG16_OK') {
    throw "SQL action authorization store PG16 test failed with exit code $($testResult.ExitCode)"
  }
}

Write-Output "W2CPAY_TEST_RUN_ID=$script:runID"
Write-Output 'DOCKER_RESIDUE=0'
Write-Output 'SCHEMA56_POSTGRES_ADMIN_PLANE_PROCESS_DEATH_SQL_ACTION_AUTHORIZATION_STORE_PG16_OK|1'
