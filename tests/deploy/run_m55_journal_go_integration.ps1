param()

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

if ($env:W2CPAY_RUN_M55_JOURNAL_CONTAINER_TEST -ne 'I_UNDERSTAND_THIS_DESTROYS_THE_DISPOSABLE_CONTAINER') {
  throw 'Refusing: set W2CPAY_RUN_M55_JOURNAL_CONTAINER_TEST=I_UNDERSTAND_THIS_DESTROYS_THE_DISPOSABLE_CONTAINER'
}

$root = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
Import-Module (Join-Path $root 'tests\docker\W2CPayDockerTestLifecycle.psd1') -Force

$run = New-W2CTestRun -NamePrefix 'w2cpay-m55-journal'
$labels = @(Get-W2CPayDockerTestLabelArguments -Run $run)
$container = New-W2CPayDockerTestResourceName -Run $run -Component 'pg16'
$network = New-W2CPayDockerTestResourceName -Run $run -Component 'net'
$dataVolume = New-W2CPayDockerTestResourceName -Run $run -Component 'pgdata'
$testContainer = New-W2CPayDockerTestResourceName -Run $run -Component 'go'
$database = 'w2cpay_m55_journal_fixture'
$password = "fixture-$($run.RunId.Substring(0, 12))"
$runError = $null
$cleanupError = $null
$testStdOut = ''
$testStdErr = ''

try {
  Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments (
    @('network', 'create') + $labels + @($network)
  ) -Context 'create disposable journal network' | Out-Null
  Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments (
    @('volume', 'create') + $labels + @($dataVolume)
  ) -Context 'create disposable journal PostgreSQL data volume' | Out-Null
  Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 60 -Arguments (
    @('run', '-d', '--name', $container) + $labels + @(
      '--network', $network,
      '--mount', "type=volume,src=$dataVolume,dst=/var/lib/postgresql/data",
      '-e', "POSTGRES_DB=$database",
      '-e', 'POSTGRES_USER=postgres',
      '-e', "POSTGRES_PASSWORD=$password",
      'postgres:16.14-alpine3.23', '-c', 'w2cpay.fixture_mode=on'
    )
  ) -Context 'start disposable journal PostgreSQL' | Out-Null

  $ready = $false
  foreach ($attempt in 1..60) {
    $probe = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 10 `
      -AllowedExitCodes @(0, 1, 2) -Arguments @(
        'exec', '-e', "PGPASSWORD=$password", $container,
        'psql', '-X', '-A', '-t', '-v', 'ON_ERROR_STOP=1', '-h', '127.0.0.1',
        '-U', 'postgres', '-d', $database, '-c', 'SELECT 1'
      ) -Context 'probe disposable journal PostgreSQL'
    if ($probe.ExitCode -eq 0) { $ready = $true; break }
    Start-Sleep -Seconds 1
  }
  if (-not $ready) { throw 'Disposable PostgreSQL did not become ready' }

  $fixture = Join-Path $root 'tests\sql\081_m55_m29_v2_journal_go_integration_fixture.sql'
  Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments @(
    'cp', $fixture, "${container}:/tmp/fixture.sql"
  ) -Context 'copy journal integration fixture SQL' | Out-Null
  Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments @(
    'exec', $container, 'psql', '-v', 'ON_ERROR_STOP=1', '-U', 'postgres', '-d', $database,
    '-f', '/tmp/fixture.sql'
  ) -Context 'install journal integration fixture SQL' | Out-Null

  try {
    $testResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 600 `
      -AllowedExitCodes (0..255) -Arguments (
        @('run', '--rm', '--name', $testContainer) + $labels + @(
          '--network', $network,
          '-v', "${root}:/src",
          '-w', '/src',
          '-e', 'W2CPAY_RUN_M55_JOURNAL_INTEGRATION=1',
          '-e', "W2CPAY_TEST_M55_JOURNAL_DATABASE_URL=postgres://postgres:${password}@${container}:5432/${database}?sslmode=disable",
          'golang:1.26.5-bookworm', '/usr/local/go/bin/go', 'test',
          './internal/paymentreconcilerjournalpg',
          '-run', '^TestPostgres16JournalContractIntegration$', '-count=1', '-v'
        )
      ) -Context 'run journal integration test'
  } catch {
    throw $_.Exception.Message.Replace($password, '[REDACTED]')
  }
  $testStdOut = $testResult.StdOut.Replace($password, '[REDACTED]')
  $testStdErr = $testResult.StdErr.Replace($password, '[REDACTED]')
  if ($testResult.ExitCode -ne 0) { throw 'journal integration failed' }
}
catch {
  $runError = $_
}
finally {
  try {
    Remove-W2CTestRunResources -Run $run
    Assert-NoW2CTestRunResidue -Run $run
  } catch {
    $cleanupError = $_
  }
  $password = $null
}

if ($null -ne $runError -and ($testStdOut -or $testStdErr)) {
  $diagnostic = ($testStdOut + "`n" + $testStdErr).Trim()
  if ($diagnostic.Length -gt 12000) { $diagnostic = $diagnostic.Substring($diagnostic.Length - 12000) }
  if ($diagnostic) { [Console]::Error.WriteLine($diagnostic) }
}
if ($null -ne $runError -and $null -ne $cleanupError) {
  throw "journal integration failed: $($runError.Exception.Message); cleanup failed: $($cleanupError.Exception.Message)"
}
if ($null -ne $runError) { throw $runError }
if ($null -ne $cleanupError) { throw $cleanupError }
if ($testStdOut) { Write-Output $testStdOut.TrimEnd() }
if ($testStdErr) { [Console]::Error.Write($testStdErr) }
