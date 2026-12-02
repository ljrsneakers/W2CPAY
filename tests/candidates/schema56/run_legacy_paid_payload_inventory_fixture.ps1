param()

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

if ($env:W2CPAY_RUN_SCHEMA56_LEGACY_INVENTORY_TEST -ne 'I_UNDERSTAND_THIS_CREATES_AND_DESTROYS_A_DISPOSABLE_PG16_FIXTURE') {
  throw 'explicit disposable Schema56 legacy inventory test opt-in required'
}

$root = (Resolve-Path (Join-Path $PSScriptRoot '..\..\..')).Path
Import-Module (Join-Path $root 'tests\docker\W2CPayDockerTestLifecycle.psd1') -Force

$run = New-W2CTestRun -NamePrefix 'w2cpay-s56-inv'
$labels = @(Get-W2CPayDockerTestLabelArguments -Run $run)
$network = New-W2CPayDockerTestResourceName -Run $run -Component 'net'
$volume = New-W2CPayDockerTestResourceName -Run $run -Component 'pgdata'
$postgres = New-W2CPayDockerTestResourceName -Run $run -Component 'pg16'
$database = 'w2cpay_schema56_legacy_inventory'
$password = 'fixture-' + $run.RunId.Substring(0, 16)
$runError = $null
$cleanupError = $null
$output = ''
$diagnostics = ''

try {
  Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments (
    @('network', 'create', '--internal') + $labels + @($network)
  ) -Context 'create Schema56 legacy inventory network' | Out-Null
  Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments (
    @('volume', 'create') + $labels + @($volume)
  ) -Context 'create Schema56 legacy inventory volume' | Out-Null
  Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 60 -Arguments (
    @('run', '-d', '--name', $postgres) + $labels + @(
      '--network', $network,
      '--mount', "type=volume,src=$volume,dst=/var/lib/postgresql/data",
      '-e', "POSTGRES_DB=$database",
      '-e', 'POSTGRES_USER=postgres',
      '-e', "POSTGRES_PASSWORD=$password",
      'postgres:16.14-alpine3.23'
    )
  ) -Context 'start Schema56 legacy inventory PostgreSQL' | Out-Null

  $ready = $false
  foreach ($attempt in 1..60) {
    $probe = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 10 `
      -AllowedExitCodes @(0, 1, 2) -Arguments @(
        'exec', '-e', "PGPASSWORD=$password", $postgres,
        'psql', '-X', '-A', '-t', '-v', 'ON_ERROR_STOP=1',
        '-U', 'postgres', '-d', $database, '-c', 'SELECT 1'
      ) -Context 'probe Schema56 legacy inventory PostgreSQL'
    if ($probe.ExitCode -eq 0 -and $probe.StdOut.Trim() -eq '1') {
      $ready = $true
      break
    }
    Start-Sleep -Seconds 1
  }
  if (-not $ready) { throw 'Schema56 legacy inventory PostgreSQL did not become ready' }

  $fixtureSQL = Join-Path $PSScriptRoot 'legacy_paid_payload_inventory_fixture.sql'
  $inventorySQL = Join-Path $PSScriptRoot 'legacy_paid_payload_inventory.sql'
  Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments @(
    'cp', $fixtureSQL, "${postgres}:/tmp/legacy_paid_payload_inventory_fixture.sql"
  ) -Context 'copy Schema56 legacy inventory fixture SQL' | Out-Null
  Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments @(
    'cp', $inventorySQL, "${postgres}:/tmp/legacy_paid_payload_inventory.sql"
  ) -Context 'copy Schema56 legacy inventory SQL' | Out-Null

  Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 60 -Arguments @(
    'exec', '-e', "PGPASSWORD=$password", $postgres,
    'psql', '-X', '-v', 'ON_ERROR_STOP=1', '-U', 'postgres', '-d', $database,
    '-f', '/tmp/legacy_paid_payload_inventory_fixture.sql'
  ) -Context 'load Schema56 legacy inventory fixture' | Out-Null

  $result = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 60 `
    -AllowedExitCodes (0..255) -Arguments @(
      'exec', '-e', "PGPASSWORD=$password", $postgres,
      'psql', '-X', '--csv', '-q', '-v', 'ON_ERROR_STOP=1', '-U', 'postgres',
      '-d', $database, '-f', '/tmp/legacy_paid_payload_inventory.sql'
    ) -Context 'run Schema56 legacy paid payload inventory'
  $output = $result.StdOut.Trim()
  if ($result.ExitCode -ne 0) { throw 'Schema56 legacy paid payload inventory SQL failed' }

  $rows = @(ConvertFrom-Csv -InputObject $output)
  if ($rows.Count -ne 5) {
    throw "legacy inventory returned $($rows.Count) rows; expected 5"
  }
  $byEvent = @{}
  foreach ($row in $rows) { $byEvent[[string]$row.event_id] = $row }

  function Assert-InventoryRow {
    param(
      [Parameter(Mandatory = $true)][string]$EventId,
      [Parameter(Mandatory = $true)][string]$PayloadShape,
      [Parameter(Mandatory = $true)][string]$MaterializationStatus,
      [Parameter(Mandatory = $true)][string]$HardReject,
      [Parameter(Mandatory = $true)][string]$RequiresLegacyBranch
    )
    if (-not $byEvent.ContainsKey($EventId)) { throw "missing inventory row $EventId" }
    $row = $byEvent[$EventId]
    if ([string]$row.payload_shape -cne $PayloadShape -or
        [string]$row.materialization_status -cne $MaterializationStatus -or
        [string]$row.hard_reject -cne $HardReject -or
        [string]$row.requires_legacy_branch -cne $RequiresLegacyBranch) {
      throw "unexpected inventory classification for $EventId"
    }
    return $row
  }

  [void](Assert-InventoryRow `
    -EventId 'evt_56000000000000000000000000000101' `
    -PayloadShape 'PRE_M35_EXACT' -MaterializationStatus 'MATERIALIZED_EXACT' `
    -HardReject 'f' -RequiresLegacyBranch 't')
  [void](Assert-InventoryRow `
    -EventId 'evt_56000000000000000000000000000102' `
    -PayloadShape 'M35_PATCHED_EXACT' -MaterializationStatus 'MATERIALIZED_EXACT' `
    -HardReject 'f' -RequiresLegacyBranch 'f')
  $unknown = Assert-InventoryRow `
    -EventId 'evt_56000000000000000000000000000103' `
    -PayloadShape 'UNKNOWN_PATCHED_LIKE' -MaterializationStatus 'UNMATERIALIZED' `
    -HardReject 't' -RequiresLegacyBranch 'f'
  if ([string]$unknown.extra_keys_vs_m35 -cne '{unexpected}') {
    throw 'unknown payload did not report the unexpected key'
  }
  $badType = Assert-InventoryRow `
    -EventId 'evt_56000000000000000000000000000104' `
    -PayloadShape 'UNKNOWN_PRE_M35_LIKE' -MaterializationStatus 'UNMATERIALIZED' `
    -HardReject 't' -RequiresLegacyBranch 'f'
  if ([string]$badType.type_errors -cne '{event_index}') {
    throw 'bad payload type did not report event_index'
  }
  [void](Assert-InventoryRow `
    -EventId 'evt_56000000000000000000000000000105' `
    -PayloadShape 'M35_PATCHED_EXACT' `
    -MaterializationStatus 'REJECT_PUBLISHED_WITHOUT_WEBHOOK_EVENT' `
    -HardReject 't' -RequiresLegacyBranch 'f')
}
catch {
  $runError = $_
  try {
    $logResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable `
      -TimeoutSeconds 15 -AllowedExitCodes (0..255) -Arguments @(
        'logs', '--tail', '200', $postgres
      ) -Context 'capture bounded Schema56 legacy inventory PostgreSQL diagnostics'
    $diagnostics = (($logResult.StdOut, $logResult.StdErr) -join [Environment]::NewLine).Trim()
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
if ($diagnostics) { Write-Error -ErrorAction Continue $diagnostics }
Write-Output "RUN_ID=$($run.RunId)"
if ($null -ne $runError -and $null -ne $cleanupError) {
  throw "legacy inventory fixture failed: $($runError.Exception.Message); cleanup failed: $($cleanupError.Exception.Message)"
}
if ($null -ne $runError) { throw $runError }
if ($null -ne $cleanupError) { throw $cleanupError }
Write-Output 'SCHEMA56_LEGACY_PAID_PAYLOAD_INVENTORY_FIXTURE_OK|1'
