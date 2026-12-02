param()

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

function Test-ExactOutputLine {
  param(
    [Parameter(Mandatory = $true)][string]$Text,
    [Parameter(Mandatory = $true)][string]$Expected
  )
  return @(($Text -split "`r?`n") | Where-Object { $_.Trim() -ceq $Expected }).Count -eq 1
}

function Get-BoundedDiagnosticText {
  param([AllowEmptyString()][string]$Text, [int]$MaximumCharacters = 8192)
  if ([string]::IsNullOrEmpty($Text)) { return '' }
  return $Text.Substring(0, [Math]::Min($Text.Length, $MaximumCharacters))
}

if ($env:W2CPAY_RUN_SCHEMA56_PROJECTION_TEST -ne 'I_UNDERSTAND_THIS_CREATES_AND_DESTROYS_A_DISPOSABLE_PG16_FIXTURE') {
  throw 'explicit disposable Schema56 projection test opt-in required'
}

$root = (Resolve-Path (Join-Path $PSScriptRoot '..\..\..')).Path
Import-Module (Join-Path $root 'tests\docker\W2CPayDockerTestLifecycle.psd1') -Force

$run = New-W2CTestRun -NamePrefix 'w2cpay-s56-proj'
$labels = @(Get-W2CPayDockerTestLabelArguments -Run $run)
$network = New-W2CPayDockerTestResourceName -Run $run -Component 'net'
$volume = New-W2CPayDockerTestResourceName -Run $run -Component 'pgdata'
$postgres = New-W2CPayDockerTestResourceName -Run $run -Component 'pg16'
$database = 'w2cpay_schema56_projection'
$password = 'fixture-' + $run.RunId.Substring(0, 16)
$runError = $null
$cleanupError = $null
$output = ''
$transactionOutput = ''
$publicTransactionOutput = ''
$legacyOutput = ''
$diagnostics = ''
$sqlDiagnostics = ''

try {
  Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments (
    @('network', 'create', '--internal') + $labels + @($network)
  ) -Context 'create Schema56 projection network' | Out-Null
  Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments (
    @('volume', 'create') + $labels + @($volume)
  ) -Context 'create Schema56 projection volume' | Out-Null
  Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 60 -Arguments (
    @('run', '-d', '--name', $postgres) + $labels + @(
      '--network', $network,
      '--mount', "type=volume,src=$volume,dst=/var/lib/postgresql/data",
      '-e', "POSTGRES_DB=$database",
      '-e', 'POSTGRES_USER=postgres',
      '-e', "POSTGRES_PASSWORD=$password",
      'postgres:16.14-alpine3.23'
    )
  ) -Context 'start Schema56 projection PostgreSQL' | Out-Null

  $ready = $false
  foreach ($attempt in 1..60) {
    $probe = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 10 `
      -AllowedExitCodes @(0, 1, 2) -Arguments @(
        'exec', '-e', "PGPASSWORD=$password", $postgres,
        'psql', '-X', '-A', '-t', '-v', 'ON_ERROR_STOP=1',
        '-U', 'postgres', '-d', $database, '-c', 'SELECT 1'
      ) -Context 'probe Schema56 projection PostgreSQL'
    if ($probe.ExitCode -eq 0 -and $probe.StdOut.Trim() -eq '1') {
      $ready = $true
      break
    }
    Start-Sleep -Seconds 1
  }
  if (-not $ready) { throw 'Schema56 projection PostgreSQL did not become ready' }

  Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments @(
    'exec', '-e', "PGPASSWORD=$password", $postgres,
    'psql', '-X', '-v', 'ON_ERROR_STOP=1', '-U', 'postgres', '-d', $database,
    '-c', 'CREATE EXTENSION pgcrypto WITH SCHEMA public'
  ) -Context 'install disposable pgcrypto fixture' | Out-Null

  $sql = Join-Path $PSScriptRoot 'allocation_projection_golden.sql'
  Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments @(
    'cp', $sql, "${postgres}:/tmp/allocation_projection_golden.sql"
  ) -Context 'copy Schema56 allocation golden SQL' | Out-Null

  $result = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 60 `
    -AllowedExitCodes (0..255) -Arguments @(
      'exec', '-e', "PGPASSWORD=$password", $postgres,
      'psql', '-X', '-A', '-t', '-v', 'ON_ERROR_STOP=1', '-U', 'postgres',
      '-d', $database, '-f', '/tmp/allocation_projection_golden.sql'
    ) -Context 'run Schema56 allocation projection golden'
  $output = $result.StdOut.Trim()
  if ($result.ExitCode -ne 0 -or -not (Test-ExactOutputLine -Text $output -Expected 'SCHEMA56_ALLOCATION_PROJECTION_GOLDEN_OK|1')) {
    $sqlDiagnostics = Get-BoundedDiagnosticText ((
      $result.StdOut, $result.StdErr
    ) -join [Environment]::NewLine)
    throw 'Schema56 allocation projection golden failed'
  }

  $transactionSQL = Join-Path $PSScriptRoot 'transaction_projection_golden.sql'
  Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments @(
    'cp', $transactionSQL, "${postgres}:/tmp/transaction_projection_golden.sql"
  ) -Context 'copy Schema56 transaction projection golden SQL' | Out-Null

  $transactionResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 60 `
    -AllowedExitCodes (0..255) -Arguments @(
      'exec', '-e', "PGPASSWORD=$password", $postgres,
      'psql', '-X', '-A', '-t', '-v', 'ON_ERROR_STOP=1', '-U', 'postgres',
      '-d', $database, '-f', '/tmp/transaction_projection_golden.sql'
    ) -Context 'run Schema56 transaction projection golden'
  $transactionOutput = $transactionResult.StdOut.Trim()
  if ($transactionResult.ExitCode -ne 0 -or -not (Test-ExactOutputLine -Text $transactionOutput -Expected 'SCHEMA56_TRANSACTION_PROJECTION_GOLDEN_OK|1')) {
    $sqlDiagnostics = Get-BoundedDiagnosticText ((
      $transactionResult.StdOut, $transactionResult.StdErr
    ) -join [Environment]::NewLine)
    throw 'Schema56 transaction projection golden failed'
  }

  $publicTransactionSQL = Join-Path $PSScriptRoot 'public_transaction_projection_golden.sql'
  Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments @(
    'cp', $publicTransactionSQL, "${postgres}:/tmp/public_transaction_projection_golden.sql"
  ) -Context 'copy Schema56 public transaction projection golden SQL' | Out-Null

  $publicTransactionResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 60 `
    -AllowedExitCodes (0..255) -Arguments @(
      'exec', '-e', "PGPASSWORD=$password", $postgres,
      'psql', '-X', '-A', '-t', '-v', 'ON_ERROR_STOP=1', '-U', 'postgres',
      '-d', $database, '-f', '/tmp/public_transaction_projection_golden.sql'
    ) -Context 'run Schema56 public transaction projection golden'
  $publicTransactionOutput = $publicTransactionResult.StdOut.Trim()
  if ($publicTransactionResult.ExitCode -ne 0 -or -not (Test-ExactOutputLine -Text $publicTransactionOutput -Expected 'SCHEMA56_PUBLIC_TRANSACTION_PROJECTION_GOLDEN_OK|1')) {
    $sqlDiagnostics = Get-BoundedDiagnosticText ((
      $publicTransactionResult.StdOut, $publicTransactionResult.StdErr
    ) -join [Environment]::NewLine)
    throw 'Schema56 public transaction projection golden failed'
  }

  $legacySQL = Join-Path $PSScriptRoot 'legacy_payload_golden.sql'
  Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments @(
    'cp', $legacySQL, "${postgres}:/tmp/legacy_payload_golden.sql"
  ) -Context 'copy Schema56 legacy payload golden SQL' | Out-Null

  $legacyResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 60 `
    -AllowedExitCodes (0..255) -Arguments @(
      'exec', '-e', "PGPASSWORD=$password", $postgres,
      'psql', '-X', '-A', '-t', '-v', 'ON_ERROR_STOP=1', '-U', 'postgres',
      '-d', $database, '-f', '/tmp/legacy_payload_golden.sql'
    ) -Context 'run Schema56 legacy payload golden'
  $legacyOutput = $legacyResult.StdOut.Trim()
  if ($legacyResult.ExitCode -ne 0 -or -not (Test-ExactOutputLine -Text $legacyOutput -Expected 'SCHEMA56_LEGACY_PAYLOAD_GOLDEN_OK|1')) {
    $sqlDiagnostics = Get-BoundedDiagnosticText ((
      $legacyResult.StdOut, $legacyResult.StdErr
    ) -join [Environment]::NewLine)
    throw 'Schema56 legacy payload golden failed'
  }
}
catch {
  $runError = $_
  try {
    $logResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable `
      -TimeoutSeconds 15 -AllowedExitCodes (0..255) -Arguments @(
        'logs', '--tail', '200', $postgres
      ) -Context 'capture bounded Schema56 projection PostgreSQL diagnostics'
    $diagnostics = (($sqlDiagnostics, $logResult.StdOut, $logResult.StdErr) -join [Environment]::NewLine).Trim()
  }
  catch {
    $diagnostics = "diagnostic capture failed: $($_.Exception.Message)"
  }
}
finally {
  try {
    Remove-W2CTestRunResources -Run $run
    Assert-NoW2CTestRunResidue -Run $run
  }
  catch {
    $cleanupError = $_
  }
  $password = $null
}

if ($output) { Write-Output $output }
if ($transactionOutput) { Write-Output $transactionOutput }
if ($publicTransactionOutput) { Write-Output $publicTransactionOutput }
if ($legacyOutput) { Write-Output $legacyOutput }
if ($diagnostics) { Write-Error -ErrorAction Continue $diagnostics }
Write-Output "RUN_ID=$($run.RunId)"
if ($null -ne $runError -and $null -ne $cleanupError) {
  throw "projection test failed: $($runError.Exception.Message); cleanup failed: $($cleanupError.Exception.Message)"
}
if ($null -ne $runError) { throw $runError }
if ($null -ne $cleanupError) { throw $cleanupError }
