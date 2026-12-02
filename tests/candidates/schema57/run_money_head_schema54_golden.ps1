[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

if ($env:W2CPAY_RUN_SCHEMA57_MONEY_HEAD_GOLDEN -ne
    'I_UNDERSTAND_THIS_CREATES_AND_DESTROYS_ONE_DISPOSABLE_SCHEMA54_PG16_CONTAINER') {
  throw 'explicit disposable Schema54 money-head golden opt-in required'
}

$root = (Resolve-Path (Join-Path $PSScriptRoot '..\..\..')).Path
Import-Module (Join-Path $root 'tests\docker\W2CPayDockerTestLifecycle.psd1') -Force
$postgresImage = 'postgres@sha256:42b8b8b29c8a4e933d88943e5b03001a78794905cf786e6e7634e9f2abd5a0d3'
$migrations = @(Get-ChildItem (Join-Path $root 'migrations') -File -Filter '*.up.sql' |
  Where-Object { $_.Name -match '^(\d{6})_' -and [int]$Matches[1] -le 55 } |
  Sort-Object Name)
if ($migrations.Count -ne 55 -or $migrations[0].Name -notmatch '^000001_' -or
    $migrations[-1].Name -notmatch '^000055_') {
  throw 'exact Schema54 plus M55 outbox-repair migration set unavailable'
}

$script:moneyHeadRunId = ''
$script:moneyHeadOutput = ''

Invoke-W2CPayDockerTestScope -NamePrefix 'w2cpay-s57-money-head' -Body {
  param($run)

  $script:moneyHeadRunId = $run.RunId
  $labels = @(Get-W2CPayDockerTestLabelArguments -Run $run)
  $network = New-W2CPayDockerTestResourceName -Run $run -Component 'net'
  $volume = New-W2CPayDockerTestResourceName -Run $run -Component 'pgdata'
  $postgres = New-W2CPayDockerTestResourceName -Run $run -Component 'pg16'
  $password = 'fixture-' + $run.RunId.Substring(0, 16)
  $started = $false
  try {
    Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments @(
      'image', 'inspect', $postgresImage
    ) -Context 'verify pinned PostgreSQL image' | Out-Null
    Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments (
      @('network', 'create', '--internal') + $labels + @($network)
    ) -Context 'create Schema54 money-head network' | Out-Null
    Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments (
      @('volume', 'create') + $labels + @($volume)
    ) -Context 'create Schema54 money-head volume' | Out-Null
    Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 60 -Arguments (
      @('run', '-d', '--pull=never', '--name', $postgres) + $labels + @(
        '--network', $network,
        '--mount', "type=bind,src=$root,dst=/workspace,readonly",
        '--mount', "type=volume,src=$volume,dst=/var/lib/postgresql/data",
        '--pids-limit', '256', '--memory', '2g', '--memory-swap', '2g', '--cpus', '2',
        '-e', 'POSTGRES_DB=money_head_schema54', '-e', 'POSTGRES_USER=postgres',
        '-e', "POSTGRES_PASSWORD=$password", $postgresImage,
        'postgres', '-c', 'synchronous_commit=on', '-c', 'fsync=on',
        '-c', 'full_page_writes=on', '-c', 'max_prepared_transactions=0'
      )
    ) -Context 'start disposable Schema54 money-head PostgreSQL' | Out-Null
    $started = $true

    $ready = $false
    foreach ($attempt in 1..240) {
      $probe = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable `
        -AllowedExitCodes @(0, 1, 2) -Arguments @(
          'exec', '-e', "PGPASSWORD=$password", $postgres,
          'pg_isready', '-h', '127.0.0.1', '-U', 'postgres', '-d', 'money_head_schema54'
        ) -Context 'probe Schema54 money-head PostgreSQL readiness'
      if ($probe.ExitCode -eq 0) { $ready = $true; break }
      Start-Sleep -Milliseconds 250
    }
    if (-not $ready) { throw 'Schema54 money-head PostgreSQL did not become ready' }

    $migrationCommand = @'
set -eu
export PGPASSWORD="$POSTGRES_PASSWORD"
psql -X -v ON_ERROR_STOP=1 -U postgres -d money_head_schema54 -c "CREATE TABLE public.schema_migrations(version bigint NOT NULL,dirty boolean NOT NULL);INSERT INTO public.schema_migrations VALUES(0,false);"
for f in /workspace/migrations/*.up.sql; do
  b="${f##*/}"; v="${b%%_*}"; if [ "$v" -gt 55 ]; then continue; fi
  psql -X -v ON_ERROR_STOP=1 -U postgres -d money_head_schema54 -f "$f"
  psql -X -v ON_ERROR_STOP=1 -U postgres -d money_head_schema54 -c "UPDATE public.schema_migrations SET version=$v,dirty=false"
done
'@
    $migrationResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable `
      -TimeoutSeconds 600 -AllowedExitCodes (0..255) -Arguments @(
        'exec', '-e', "POSTGRES_PASSWORD=$password", $postgres,
        'sh', '-euc', $migrationCommand
      ) -Context 'apply exact Schema54 plus M55 repair migrations'
    if ($migrationResult.ExitCode -ne 0) {
      throw "Schema54 migration failed: $($migrationResult.StdErr)`n$($migrationResult.StdOut)"
    }

    # SQL071 intentionally retains the historical placeholder T111... display
    # address. The exact-paid codec requires the real Base58Check encoding for
    # the same canonical 0x41/0x11 bytes. Transform only the disposable stream;
    # the released fixture remains byte-for-byte unchanged.
    $fixtureCommand = @'
set -eu
export PGPASSWORD="$POSTGRES_PASSWORD"
cd /workspace/tests/sql
sed "s/T111111111111111111111111111111111/TBXSw8fM4jpQkGc6zZjsVABFpVN7UvXPdV/g;s/^ROLLBACK;$/COMMIT;/" 071_m55_authoritative_full_funding_fixture.sql |
  psql -X -v ON_ERROR_STOP=1 -U postgres -d money_head_schema54
'@
    $fixtureResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable `
      -TimeoutSeconds 300 -AllowedExitCodes (0..255) -Arguments @(
        'exec', '-e', "POSTGRES_PASSWORD=$password", $postgres,
        'sh', '-euc', $fixtureCommand
      ) -Context 'build canonical-address Schema54 money-head fixture'
    if ($fixtureResult.ExitCode -ne 0) {
      throw "Schema54 canonical-address fixture failed: $($fixtureResult.StdErr)`n$($fixtureResult.StdOut)"
    }

    $result = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable `
      -TimeoutSeconds 300 -AllowedExitCodes (0..255) -Arguments @(
        'exec', '-e', "PGPASSWORD=$password", '-w', '/workspace/tests/candidates/schema57',
        $postgres, 'psql', '-X', '-A', '-t', '-v', 'ON_ERROR_STOP=1',
        '-v', 'money_head_fixture_preloaded=1',
        '-U', 'postgres', '-d', 'money_head_schema54',
        '-f', 'money_head_schema54_golden.sql'
      ) -Context 'run Schema57 money-head Schema54 golden'
    if ($result.ExitCode -ne 0) {
      throw "Schema57 money-head golden failed: $($result.StdErr)`n$($result.StdOut)"
    }
    $script:moneyHeadOutput = $result.StdOut.Trim()
    foreach ($expected in @(
      '(?m)^V3_POST_LOCK_DECISION\|CONTAINMENT_REQUIRED\|f\|68000000-0000-7000-8000-000000000002\|[0-9a-f-]{36}\|[0-9a-f-]{36}\|f\|f\|t\|1\|0\|0\|2\|0\|0\|0\|0\|0\r?$',
	  '(?m)^V3_LEGACY_PROJECTION\|PROJECTED\|t\|t\r?$',
	  '(?m)^V3_LEGACY_PROJECTION_REPLAY\|EXISTING\|f\|t\r?$',
	  '(?m)^V3_POST_PROJECTION_DECISION\|ELIGIBLE\|t\|t\|t\|2\|0\|0\|0\|0\|0\r?$',
      '(?m)^MONEY_APPLY\|t\|t\|t\|t\|t\|t\|t\|t\|t\|t\|t\|t\|t\|t\|t\r?$',
      '(?m)^MONEY_APPLY_STATE\|PAID\|EXACT\|4\|ALLOCATED\|1\|3\|3\|1\r?$',
      '(?m)^FACADE_E2E\|APPLIED_EXACT\|t\|APPLIED_EXACT\|f\|t\|PAID\r?$',
      '(?m)^OWNER_IDENTITY_BUNDLE\|8\|t\|t\|t\|t\|t\r?$',
      '(?m)^MONEY_HEAD_CATALOG\|2\|2\r?$',
      '(?m)^PROVIDER_TOPOLOGY_CATALOG\|1\|1\r?$',
      '(?m)^V3_PROVENANCE_CATALOG\|1\|1\r?$',
      '(?m)^V3_OBSERVATION_ACTIVATION_CATALOG\|1\|1\r?$',
      '(?m)^COMMERCE_CATALOG\|1\|1\r?$',
      '(?m)^INTENT_RESERVATION_CATALOG\|1\|1\r?$',
      '(?m)^EFFECT_SETS_CATALOG\|1\|1\r?$',
      '(?m)^POST_LOCK_DECISION_CATALOG\|1\|1\r?$',
      '(?m)^MONEY_HEAD_RUNTIME_EXECUTE\|0\r?$'
    )) {
      if ($script:moneyHeadOutput -notmatch $expected) {
        throw "Schema57 money-head golden omitted expected evidence $expected"
      }
    }
  }
  catch {
    $failure = $_
    if ($started) {
      try {
        $logs = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable `
          -AllowedExitCodes (0..255) -Arguments @('logs', '--tail', '240', $postgres) `
          -Context 'capture bounded Schema54 money-head PostgreSQL logs'
        [Console]::Error.WriteLine(($logs.StdErr + "`n" + $logs.StdOut))
      }
      catch { }
    }
    throw $failure
  }
  finally {
    $password = $null
  }
}

Write-Output $script:moneyHeadOutput
Write-Output "RUN_ID=$script:moneyHeadRunId"
Write-Output 'DOCKER_RESIDUE=0'
