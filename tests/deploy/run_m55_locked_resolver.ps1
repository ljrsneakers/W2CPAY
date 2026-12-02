$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

if ($env:W2CPAY_RUN_M55_LOCKED_RESOLVER_CONTAINER_TEST -ne 'I_UNDERSTAND_THIS_DESTROYS_THE_DISPOSABLE_CONTAINER') {
  throw 'explicit destructive disposable-container opt-in required'
}

$root = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
Import-Module (Join-Path $root 'tests\docker\W2CPayDockerTestLifecycle.psd1') -Force

$run = New-W2CTestRun -NamePrefix 'w2cpay-m55-resolver'
$labels = @(Get-W2CPayDockerTestLabelArguments -Run $run)
$container = New-W2CPayDockerTestResourceName -Run $run -Component 'pg16'
$testContainer = New-W2CPayDockerTestResourceName -Run $run -Component 'go'
$network = New-W2CPayDockerTestResourceName -Run $run -Component 'net'
$dataVolume = New-W2CPayDockerTestResourceName -Run $run -Component 'pgdata'
$database = 'w2cpay_m55_locked_resolver_fixture'
$password = "fixture-$($run.RunId.Substring(0, 12))"
$envFile = Join-Path ([IO.Path]::GetTempPath()) "w2cpay-m55-resolver-$($run.RunId).env"
$testEnvFile = Join-Path ([IO.Path]::GetTempPath()) "w2cpay-m55-resolver-test-$($run.RunId).env"
$runError = $null
$cleanupErrors = [Collections.Generic.List[string]]::new()
$testStdOut = ''
$testStdErr = ''

function Remove-W2CTestSecretFile {
  param([Parameter(Mandatory = $true)][string]$Path)

  if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return }
  $length = (Get-Item -LiteralPath $Path).Length
  [IO.File]::WriteAllBytes($Path, [byte[]]::new($length))
  Remove-Item -LiteralPath $Path -Force
}

try {
  @(
    "POSTGRES_DB=$database",
    'POSTGRES_USER=postgres',
    "POSTGRES_PASSWORD=$password"
  ) | Set-Content -LiteralPath $envFile -Encoding ascii
  @(
    'W2CPAY_RUN_M55_LOCKED_RESOLVER_INTEGRATION=1',
    "W2CPAY_TEST_M55_LOCKED_RESOLVER_DATABASE_URL=postgres://postgres:${password}@${container}:5432/${database}?sslmode=disable"
  ) | Set-Content -LiteralPath $testEnvFile -Encoding ascii

  Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments (
    @('network', 'create') + $labels + @($network)
  ) -Context 'create disposable locked-resolver network' | Out-Null
  Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments (
    @('volume', 'create') + $labels + @($dataVolume)
  ) -Context 'create disposable locked-resolver PostgreSQL data volume' | Out-Null
  Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 60 -Arguments (
    @('run', '-d', '--name', $container) + $labels + @(
      '--network', $network,
      '--mount', "type=volume,src=$dataVolume,dst=/var/lib/postgresql/data",
      '--env-file', $envFile,
      'postgres:16.14-alpine3.23', '-c', 'w2cpay.fixture_mode=locked_resolver'
    )
  ) -Context 'start disposable locked-resolver PostgreSQL' | Out-Null

  $ready = $false
  $consecutive = 0
  foreach ($attempt in 1..60) {
    $probe = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 10 `
      -AllowedExitCodes @(0, 1, 2) -Arguments @(
        'exec', '-e', "PGPASSWORD=$password", $container,
        'psql', '-X', '-A', '-t', '-v', 'ON_ERROR_STOP=1', '-h', '127.0.0.1',
        '-U', 'postgres', '-d', $database, '-c', 'SELECT 1'
      ) -Context 'probe disposable locked-resolver PostgreSQL'
    if ($probe.ExitCode -eq 0) { $consecutive++ } else { $consecutive = 0 }
    if ($consecutive -ge 3) { $ready = $true; break }
    Start-Sleep -Seconds 1
  }
  if (-not $ready) { throw 'postgres not stably ready' }

  Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments @(
    'exec', $container, 'psql', '-v', 'ON_ERROR_STOP=1', '-U', 'postgres', '-d', $database,
    '-c', 'CREATE EXTENSION pgcrypto'
  ) -Context 'install locked-resolver pgcrypto fixture' | Out-Null
  $fixture = Join-Path $root 'tests\sql\084_m55_m29_v2_locked_resolver_fixture.sql'
  Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments @(
    'cp', $fixture, "${container}:/tmp/fixture.sql"
  ) -Context 'copy locked-resolver fixture SQL' | Out-Null
  Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments @(
    'exec', $container, 'psql', '-v', 'ON_ERROR_STOP=1', '-U', 'postgres', '-d', $database,
    '-f', '/tmp/fixture.sql'
  ) -Context 'install locked-resolver fixture SQL' | Out-Null

  try {
    $testResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 600 `
      -AllowedExitCodes (0..255) -Arguments (
        @('run', '--name', $testContainer) + $labels + @(
          '--network', $network,
          '--env-file', $testEnvFile,
          '-v', "${root}:/src",
          '-w', '/src',
          'golang:1.26.5-bookworm', '/usr/local/go/bin/go', 'test', '-race',
          './internal/paymentreconcilerv2pg',
          '-run', '^TestLockedResolverPostgres16FreshSnapshot$', '-count=1', '-v'
        )
      ) -Context 'run locked-resolver integration test'
  } catch {
    throw $_.Exception.Message.Replace($password, '[REDACTED]')
  }
  $joined = $testResult.StdOut + "`n" + $testResult.StdErr
  if ($joined.Contains($password)) { throw 'secret canary appeared in test output' }
  $testStdOut = $testResult.StdOut
  $testStdErr = $testResult.StdErr
  if ($testResult.ExitCode -ne 0) { throw 'integration failed' }
}
catch {
  $runError = $_
}
finally {
  try {
    Remove-W2CTestRunResources -Run $run
    Assert-NoW2CTestRunResidue -Run $run
  } catch {
    [void]$cleanupErrors.Add($_.Exception.Message)
  }
  foreach ($secretFile in @($envFile, $testEnvFile)) {
    try { Remove-W2CTestSecretFile -Path $secretFile } catch { [void]$cleanupErrors.Add($_.Exception.Message) }
  }
  $password = $null
}

if ($null -ne $runError -and ($testStdOut -or $testStdErr)) {
  $diagnostic = ($testStdOut + "`n" + $testStdErr).Trim()
  if ($diagnostic.Length -gt 12000) { $diagnostic = $diagnostic.Substring($diagnostic.Length - 12000) }
  if ($diagnostic) { [Console]::Error.WriteLine($diagnostic) }
}
if ($null -ne $runError -and $cleanupErrors.Count -ne 0) {
  throw "locked-resolver integration failed: $($runError.Exception.Message); cleanup failed: $($cleanupErrors -join '; ')"
}
if ($null -ne $runError) { throw $runError }
if ($cleanupErrors.Count -ne 0) { throw "locked-resolver fixture cleanup failed: $($cleanupErrors -join '; ')" }
if ($testStdOut) { Write-Output $testStdOut.TrimEnd() }
if ($testStdErr) { [Console]::Error.Write($testStdErr) }
