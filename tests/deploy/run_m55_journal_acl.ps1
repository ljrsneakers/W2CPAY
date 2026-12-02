$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

if ($env:W2CPAY_RUN_M55_JOURNAL_ACL_CONTAINER_TEST -ne 'I_UNDERSTAND_THIS_DESTROYS_THE_DISPOSABLE_CONTAINER') {
  throw 'explicit disposable-container opt-in required'
}

$root = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
Import-Module (Join-Path $root 'tests\docker\W2CPayDockerTestLifecycle.psd1') -Force

$run = New-W2CTestRun -NamePrefix 'w2cpay-m55-acl'
$labels = @(Get-W2CPayDockerTestLabelArguments -Run $run)
$container = New-W2CPayDockerTestResourceName -Run $run -Component 'pg16'
$network = New-W2CPayDockerTestResourceName -Run $run -Component 'net'
$dataVolume = New-W2CPayDockerTestResourceName -Run $run -Component 'pgdata'
$testContainer = New-W2CPayDockerTestResourceName -Run $run -Component 'go'
$suffix = $run.RunId.Substring(0, 12)
$database = 'w2cpay_m55_journal_acl_fixture'
$admin = "fixture-$suffix"
$dispatcherPassword = [Guid]::NewGuid().ToString('N')
$reconcilerPassword = [Guid]::NewGuid().ToString('N')
$promoterPassword = [Guid]::NewGuid().ToString('N')
$outsiderPassword = [Guid]::NewGuid().ToString('N')
$postgresEnvFile = [IO.Path]::GetTempFileName()
$testEnvFile = [IO.Path]::GetTempFileName()
$runError = $null
$cleanupErrors = [Collections.Generic.List[string]]::new()
$rotate = $null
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
    "POSTGRES_PASSWORD=$admin"
  ) | Set-Content -LiteralPath $postgresEnvFile -Encoding ascii

  Write-Output 'MODEL ONLY: disposable PostgreSQL ACL fixture; never runtime or production'
  Write-Output "SQL083 SHA256=$((Get-FileHash (Join-Path $root 'tests\sql\083_m55_m29_v2_journal_role_acl_fixture.sql') -Algorithm SHA256).Hash)"

  Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments (
    @('network', 'create') + $labels + @($network)
  ) -Context 'create disposable ACL network' | Out-Null
  Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments (
    @('volume', 'create') + $labels + @($dataVolume)
  ) -Context 'create disposable ACL PostgreSQL data volume' | Out-Null
  Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 60 -Arguments (
    @('run', '-d', '--name', $container) + $labels + @(
      '--network', $network,
      '--mount', "type=volume,src=$dataVolume,dst=/var/lib/postgresql/data",
      '--env-file', $postgresEnvFile,
      'postgres:16.14-alpine3.23', '-c', 'w2cpay.fixture_mode=role_acl'
    )
  ) -Context 'start disposable ACL PostgreSQL' | Out-Null

  $ready = $false
  $consecutive = 0
  foreach ($attempt in 1..60) {
    $probe = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 10 `
      -AllowedExitCodes @(0, 1, 2) -Arguments @(
        'exec', '-e', "PGPASSWORD=$admin", $container,
        'psql', '-X', '-A', '-t', '-v', 'ON_ERROR_STOP=1', '-h', '127.0.0.1',
        '-U', 'postgres', '-d', $database, '-c', 'SELECT 1'
      ) -Context 'probe disposable ACL PostgreSQL'
    if ($probe.ExitCode -eq 0) { $consecutive++ } else { $consecutive = 0 }
    if ($consecutive -ge 3) { $ready = $true; break }
    Start-Sleep -Seconds 1
  }
  if (-not $ready) { throw 'postgres not ready' }

  Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments @(
    'exec', $container, 'psql', '-v', 'ON_ERROR_STOP=1', '-U', 'postgres', '-d', $database,
    '-c', 'CREATE EXTENSION pgcrypto'
  ) -Context 'install ACL pgcrypto fixture' | Out-Null
  $fixture = Join-Path $root 'tests\sql\083_m55_m29_v2_journal_role_acl_fixture.sql'
  Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments @(
    'cp', $fixture, "${container}:/tmp/fixture.sql"
  ) -Context 'copy ACL fixture SQL' | Out-Null
  Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments @(
    'exec', $container, 'psql', '-v', 'ON_ERROR_STOP=1', '-U', 'postgres', '-d', $database,
    '-f', '/tmp/fixture.sql'
  ) -Context 'install ACL fixture SQL' | Out-Null

  $rotate = "ALTER ROLE w2cpay_m55_acl_dispatcher_login PASSWORD '$dispatcherPassword';" +
    "ALTER ROLE w2cpay_m55_acl_reconciler_login PASSWORD '$reconcilerPassword';" +
    "ALTER ROLE w2cpay_m55_acl_promoter_login PASSWORD '$promoterPassword';" +
    "ALTER ROLE w2cpay_m55_acl_outsider_login PASSWORD '$outsiderPassword';"
  Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments @(
    'exec', $container, 'psql', '-v', 'ON_ERROR_STOP=1', '-U', 'postgres', '-d', $database,
    '-c', $rotate
  ) -Context 'rotate ACL fixture credentials' | Out-Null

  $version = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments @(
    'exec', $container, 'postgres', '--version'
  ) -Context 'verify ACL PostgreSQL version'
  Write-Output $version.StdOut.Trim()

  @(
    'W2CPAY_RUN_M55_JOURNAL_ACL_INTEGRATION=1',
    "W2CPAY_TEST_M55_ACL_DISPATCHER_URL=postgres://w2cpay_m55_acl_dispatcher_login:${dispatcherPassword}@${container}:5432/${database}?sslmode=disable",
    "W2CPAY_TEST_M55_ACL_RECONCILER_URL=postgres://w2cpay_m55_acl_reconciler_login:${reconcilerPassword}@${container}:5432/${database}?sslmode=disable",
    "W2CPAY_TEST_M55_ACL_PROMOTER_URL=postgres://w2cpay_m55_acl_promoter_login:${promoterPassword}@${container}:5432/${database}?sslmode=disable",
    "W2CPAY_TEST_M55_ACL_OUTSIDER_URL=postgres://w2cpay_m55_acl_outsider_login:${outsiderPassword}@${container}:5432/${database}?sslmode=disable"
  ) | Set-Content -LiteralPath $testEnvFile -Encoding ascii

  try {
    $testResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 600 `
      -AllowedExitCodes (0..255) -Arguments (
        @('run', '--rm', '--name', $testContainer) + $labels + @(
          '--network', $network,
          '--env-file', $testEnvFile,
          '-v', "${root}:/src",
          '-w', '/src',
          'golang:1.26.5-bookworm', '/usr/local/go/bin/go', 'test',
          './internal/paymentreconcilerjournalpg',
          '-run', '^TestPostgres16JournalNonSuperuserACL$', '-count=1', '-v'
        )
      ) -Context 'run ACL integration test'
  } catch {
    $message = $_.Exception.Message
    foreach ($secret in @($dispatcherPassword, $reconcilerPassword, $promoterPassword, $outsiderPassword, $admin)) {
      $message = $message.Replace($secret, '[REDACTED]')
    }
    throw $message
  }
  $joined = ($testResult.StdOut + "`n" + $testResult.StdErr)
  foreach ($secret in @($dispatcherPassword, $reconcilerPassword, $promoterPassword, $outsiderPassword, $admin)) {
    if ($joined.Contains($secret)) { throw 'secret appeared in test output' }
  }
  $testStdOut = $testResult.StdOut
  $testStdErr = $testResult.StdErr
  if ($testResult.ExitCode -ne 0) { throw 'ACL integration failed' }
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
  foreach ($secretFile in @($postgresEnvFile, $testEnvFile)) {
    try { Remove-W2CTestSecretFile -Path $secretFile } catch { [void]$cleanupErrors.Add($_.Exception.Message) }
  }
  $dispatcherPassword = $reconcilerPassword = $promoterPassword = $outsiderPassword = $admin = $rotate = $null
}

if ($null -ne $runError -and ($testStdOut -or $testStdErr)) {
  $diagnostic = ($testStdOut + "`n" + $testStdErr).Trim()
  if ($diagnostic.Length -gt 12000) { $diagnostic = $diagnostic.Substring($diagnostic.Length - 12000) }
  if ($diagnostic) { [Console]::Error.WriteLine($diagnostic) }
}
if ($null -ne $runError -and $cleanupErrors.Count -ne 0) {
  throw "ACL integration failed: $($runError.Exception.Message); cleanup failed: $($cleanupErrors -join '; ')"
}
if ($null -ne $runError) { throw $runError }
if ($cleanupErrors.Count -ne 0) { throw "ACL fixture cleanup failed: $($cleanupErrors -join '; ')" }
if ($testStdOut) { Write-Output $testStdOut.TrimEnd() }
if ($testStdErr) { [Console]::Error.Write($testStdErr) }
