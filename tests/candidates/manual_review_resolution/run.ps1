[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

if ($env:W2CPAY_RUN_MANUAL_REVIEW_RESOLUTION_CANDIDATE -ne
    'I_UNDERSTAND_THIS_CREATES_AND_DESTROYS_ONE_DISPOSABLE_SCHEMA54_PG16_FIXTURE') {
  throw 'explicit disposable manual-review resolution candidate opt-in required'
}

$root = (Resolve-Path (Join-Path $PSScriptRoot '..\..\..')).Path
Import-Module (Join-Path $root 'tests\docker\W2CPayDockerTestLifecycle.psd1') -Force

$migrations = @(Get-ChildItem (Join-Path $root 'migrations') -File -Filter '*.up.sql' |
  Where-Object { $_.Name -match '^(\d{6})_' -and [int]$Matches[1] -le 54 } |
  Sort-Object Name)
if ($migrations.Count -ne 54 -or $migrations[0].Name -notmatch '^000001_' -or
    $migrations[-1].Name -notmatch '^000054_') {
  throw 'exact historical Schema54 migration set is unavailable'
}
$actualVersions = @($migrations | ForEach-Object {
  if ($_.Name -notmatch '^(\d{6})_') { throw "invalid migration name: $($_.Name)" }
  [int]$Matches[1]
})
$expectedVersions = @(1..54)
if (@(Compare-Object -ReferenceObject $expectedVersions -DifferenceObject $actualVersions).Count -ne 0) {
  throw 'historical Schema54 migrations are not the exact contiguous 000001..000054 set'
}

$script:runId = ''
$script:testOutput = ''

Invoke-W2CPayDockerTestScope -NamePrefix 'w2cpay-m5-disabled' -Body {
  param($run)

  $script:runId = $run.RunId
  $labels = @(Get-W2CPayDockerTestLabelArguments -Run $run)
  $network = New-W2CPayDockerTestResourceName -Run $run -Component 'net'
  $volume = New-W2CPayDockerTestResourceName -Run $run -Component 'pgdata'
  $postgres = New-W2CPayDockerTestResourceName -Run $run -Component 'pg16'
  $password = 'fixture-' + $run.RunId.Substring(0, 16)
  $database = 'w2cpay_m5_candidate'
  $started = $false

  try {
    Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments (
      @('network', 'create', '--internal') + $labels + @($network)
    ) -Context 'create M5 candidate network' | Out-Null
    Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments (
      @('volume', 'create') + $labels + @($volume)
    ) -Context 'create M5 candidate PostgreSQL volume' | Out-Null

    Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 60 -Arguments (
      @('run', '-d', '--name', $postgres) + $labels + @(
        '--network', $network,
        '--mount', "type=bind,src=$root,dst=/workspace,readonly",
        '--mount', "type=volume,src=$volume,dst=/var/lib/postgresql/data",
        '-e', "POSTGRES_DB=$database",
        '-e', 'POSTGRES_USER=postgres',
        '-e', "POSTGRES_PASSWORD=$password",
        'postgres:16.14-alpine3.23'
      )
    ) -Context 'start disposable M5 candidate PostgreSQL' | Out-Null
    $started = $true

    $ready = $false
    foreach ($attempt in 1..80) {
      $probe = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 10 `
        -AllowedExitCodes @(0, 1, 2) -Arguments @(
          'exec', '-e', "PGPASSWORD=$password", $postgres,
          'pg_isready', '-h', '127.0.0.1', '-U', 'postgres', '-d', $database
        ) -Context 'probe disposable M5 candidate PostgreSQL'
      if ($probe.ExitCode -eq 0) { $ready = $true; break }
      Start-Sleep -Milliseconds 250
    }
    if (-not $ready) { throw 'M5 candidate PostgreSQL did not become ready' }

    $migrationScript = @'
set -eu
psql -X -v ON_ERROR_STOP=1 -U postgres -d "$POSTGRES_DB" -c "CREATE TABLE public.schema_migrations(version bigint NOT NULL,dirty boolean NOT NULL);INSERT INTO public.schema_migrations VALUES(0,false);"
for f in /workspace/migrations/*.up.sql; do
  b="${f##*/}"
  v="${b%%_*}"
  if [ "$v" -gt 54 ]; then continue; fi
  psql -X -v ON_ERROR_STOP=1 -U postgres -d "$POSTGRES_DB" -c "UPDATE public.schema_migrations SET dirty=true"
  psql -X -v ON_ERROR_STOP=1 -U postgres -d "$POSTGRES_DB" -f "$f"
  psql -X -v ON_ERROR_STOP=1 -U postgres -d "$POSTGRES_DB" -c "UPDATE public.schema_migrations SET version=$v,dirty=false"
done
'@
    $migrationResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable `
      -TimeoutSeconds 600 -AllowedExitCodes (0..255) -Arguments @(
        'exec', '-e', "PGPASSWORD=$password", '-e', "POSTGRES_DB=$database",
        $postgres, 'sh', '-ec', $migrationScript
      ) -Context 'apply exact historical Schema54 migrations'
    if ($migrationResult.ExitCode -ne 0) {
      $detail = ($migrationResult.StdErr + "`n" + $migrationResult.StdOut).Trim()
      if ($detail.Length -gt 12000) { $detail = $detail.Substring($detail.Length - 12000) }
      throw "Schema54 migration failed: $detail"
    }

    foreach ($name in @('candidate.sql', 'contract.sql')) {
      $result = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable `
        -TimeoutSeconds 120 -AllowedExitCodes (0..255) -Arguments @(
          'exec', '-e', "PGPASSWORD=$password",
          '-w', '/workspace/tests/candidates/manual_review_resolution',
          $postgres, 'psql', '-X', '-A', '-t', '-v', 'ON_ERROR_STOP=1',
          '-U', 'postgres', '-d', $database, '-f', $name
        ) -Context "run M5 candidate $name"
      if ($result.ExitCode -ne 0) {
        $detail = ($result.StdErr + "`n" + $result.StdOut).Trim()
        if ($detail.Length -gt 12000) { $detail = $detail.Substring($detail.Length - 12000) }
        throw "M5 candidate $name failed: $detail"
      }
      if ($name -eq 'contract.sql') {
        if ($result.StdOut -notmatch '(?m)^MANUAL_REVIEW_RESOLUTION_CANDIDATE_OK\|1\r?$') {
          throw 'M5 candidate contract omitted its exact success marker'
        }
        $script:testOutput = $result.StdOut.Trim()
      }
    }
  }
  catch {
    $failure = $_
    $logs = ''
    if ($started) {
      try {
        $logResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable `
          -TimeoutSeconds 10 -AllowedExitCodes @(0, 1) -Arguments @(
            'logs', '--tail', '200', $postgres
          ) -Context 'capture bounded M5 candidate diagnostics'
        $logs = ($logResult.StdOut + "`n" + $logResult.StdErr).Replace($password, '[REDACTED]').Trim()
        if ($logs.Length -gt 12000) { $logs = $logs.Substring($logs.Length - 12000) }
      }
      catch {
        $logs = "diagnostic capture failed: $($_.Exception.Message)"
      }
    }
    throw "M5 candidate failed: $($failure.Exception.Message); bounded_logs=$logs"
  }
  finally {
    $password = $null
  }
}

Write-Output $script:testOutput
Write-Output "RUN_ID=$script:runId"
Write-Output 'DOCKER_RESIDUE=0'
