[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$modulePath = Join-Path $PSScriptRoot 'W2CPayDockerTestLifecycle.psd1'
$files = @(
  (Join-Path $PSScriptRoot 'W2CPayDockerTestLifecycle.psm1'),
  $modulePath,
  (Join-Path $PSScriptRoot 'W2CPayPostgresTestFixture.psm1'),
  (Join-Path $PSScriptRoot 'W2CPayPostgresTestFixture.psd1'),
  (Join-Path $PSScriptRoot 'clear-stale.ps1'),
  $PSCommandPath
)

foreach ($file in $files) {
  $tokens = $null
  $errors = $null
  [void][Management.Automation.Language.Parser]::ParseFile($file, [ref]$tokens, [ref]$errors)
  if ($errors.Count -ne 0) {
    throw "PowerShell syntax validation failed for $file`: $($errors.Message -join '; ')"
  }
}

Import-Module $modulePath -Force
Import-Module (Join-Path $PSScriptRoot 'W2CPayPostgresTestFixture.psd1') -Force
$first = New-W2CTestRun
$second = New-W2CTestRun
if ($first.RunId -cnotmatch '^[a-f0-9]{32}$' -or $first.RunId -ceq $second.RunId) {
  throw 'run ID uniqueness/format contract failed'
}
if ($first.LabelArgs.Count -ne 6 -or $first.LabelFilter.Count -ne 2) {
  throw 'stable run API did not expose LabelArgs/LabelFilter'
}

$labels = @(Get-W2CPayDockerTestLabelArguments -Run $first)
foreach ($expected in @('w2cpay.test=true', "w2cpay.test.run=$($first.RunId)", "w2cpay.test.created-at=$($first.CreatedAtUnix)")) {
  if ($labels -cnotcontains $expected) { throw "missing lifecycle label: $expected" }
}

$canonicalCreatedAtUnix = ([DateTimeOffset]$first.CreatedAt).ToUnixTimeSeconds()
$first.OwnerLabel = 'w2cpay.test=false'
$first.RunLabel = 'w2cpay.test.run=00000000000000000000000000000000'
$first.CreatedAtLabel = 'w2cpay.test.created-at=0'
$first.CreatedAtUnix = 0
$first.LabelArgs = @('--label', 'w2cpay.test=false')
$labels = @(Get-W2CPayDockerTestLabelArguments -Run $first)
foreach ($expected in @('w2cpay.test=true', "w2cpay.test.run=$($first.RunId)", "w2cpay.test.created-at=$canonicalCreatedAtUnix")) {
  if ($labels -cnotcontains $expected) { throw "canonical lifecycle label was affected by mutable derived fields: $expected" }
}
foreach ($forbidden in @('w2cpay.test=false', 'w2cpay.test.run=00000000000000000000000000000000', 'w2cpay.test.created-at=0')) {
  if ($labels -ccontains $forbidden) { throw "mutable derived lifecycle label was trusted: $forbidden" }
}

$name = New-W2CPayDockerTestResourceName -Run $first -Component 'pg16'
if ($name.Length -gt 63 -or $name -cnotmatch '^w2cpay-test-pg16-[a-f0-9]{12}$') {
  throw "resource naming contract failed: $name"
}

$invalidRejected = $false
try { [void](New-W2CTestRun -RunId 'not-a-run-id') } catch { $invalidRejected = $true }
if (-not $invalidRejected) { throw 'invalid run ID was accepted' }

$source = Get-Content -Raw (Join-Path $PSScriptRoot 'W2CPayDockerTestLifecycle.psm1')
if ($source -match '(?i)docker\s+(system|container|network|volume)\s+prune') {
  throw 'global Docker prune command is forbidden in the lifecycle utility'
}
if (-not $source.Contains('{{json .State.Running}}')) {
  throw 'stale cleanup does not inspect the authoritative Docker container running state'
}
$staleCommand = Get-Command Remove-W2CStaleTestResources
if (-not $staleCommand.Parameters.ContainsKey('IncludeRunningRuns')) {
  throw 'stale cleanup API does not expose the explicit running-run override'
}
$clearStaleCommand = Get-Command (Join-Path $PSScriptRoot 'clear-stale.ps1')
if (-not $clearStaleCommand.Parameters.ContainsKey('IncludeRunningRuns')) {
  throw 'clear-stale.ps1 does not expose the explicit running-run override'
}

$postgresSource = Get-Content -Raw (Join-Path $PSScriptRoot 'W2CPayPostgresTestFixture.psm1')
foreach ($required in @(
  'postgres:16.14-alpine3.23',
  "'--internal'",
  'POSTGRES_INITDB_ARGS=--auth-host=scram-sha-256',
  'Assert-W2CTestMigrationResourceBoundary',
  "'container', 'inspect'",
  "'network', 'inspect'",
  "'image', 'inspect'",
  '[Diagnostics.Stopwatch]::StartNew()',
  "'logs', '--tail'",
  'readiness exceeded the ${TimeoutSeconds}s total deadline',
  'exited before readiness'
)) {
  if (-not $postgresSource.Contains($required)) { throw "PostgreSQL fixture contract is missing: $required" }
}
if ($postgresSource.Contains('foreach ($attempt in 1..90)')) {
  throw 'PostgreSQL readiness still uses multiplied per-attempt deadlines'
}
foreach ($command in @('New-W2CTestPostgres', 'Build-W2CTestMigrationImage', 'Invoke-W2CTestMigration')) {
  if ($null -eq (Get-Command $command -ErrorAction SilentlyContinue)) { throw "PostgreSQL fixture API is missing: $command" }
}

$migrationDockerfile = Get-Content -Raw (Join-Path $PSScriptRoot 'Dockerfile.migrate')
foreach ($required in @('ARG TARGETOS=linux', 'ARG TARGETARCH=amd64', 'GOOS="${TARGETOS}"', 'GOARCH="${TARGETARCH}"')) {
  if (-not $migrationDockerfile.Contains($required)) { throw "migration image target-platform contract is missing: $required" }
}
if ($migrationDockerfile -match 'GOARCH=amd64\s+go build') {
  throw 'migration image hard-codes an amd64 binary independently of the target platform'
}
$postgresCommand = Get-Command New-W2CTestPostgres
if (-not $postgresCommand.Parameters.ContainsKey('ReadinessTimeoutSeconds')) {
  throw 'PostgreSQL fixture API does not expose the single readiness deadline'
}
$fixtureManifest = Test-ModuleManifest (Join-Path $PSScriptRoot 'W2CPayPostgresTestFixture.psd1')
if ($fixtureManifest.Version -ne [version]'1.1.0') {
  throw "unexpected PostgreSQL fixture module version: $($fixtureManifest.Version)"
}

$currentPowerShell = (Get-Process -Id $PID).Path
$timeoutStopwatch = [Diagnostics.Stopwatch]::StartNew()
$timeoutError = $null
try {
  [void](Invoke-W2CPayDockerCommand -DockerExecutable $currentPowerShell -Arguments @(
    '-NoLogo', '-NoProfile', '-NonInteractive', '-Command',
    "[Console]::Out.WriteLine('w2cpay-timeout-marker'); [Console]::Out.Flush(); Start-Sleep -Seconds 30"
  ) -TimeoutSeconds 1 -Context 'bounded output timeout self-test')
} catch {
  $timeoutError = $_
} finally {
  $timeoutStopwatch.Stop()
}
if ($null -eq $timeoutError) { throw 'bounded output timeout self-test unexpectedly completed' }
if ($timeoutError.Exception.Message -notmatch 'bounded output timeout self-test exceeded the 1s deadline' -or
    $timeoutError.Exception.Message -notmatch 'w2cpay-timeout-marker') {
  throw "bounded output timeout diagnostic was incomplete: $($timeoutError.Exception.Message)"
}
if ($timeoutStopwatch.Elapsed.TotalSeconds -gt 25) {
  throw "bounded output timeout path exceeded its maximum diagnostic window: $($timeoutStopwatch.Elapsed)"
}

$lifecycleModule = Get-Module W2CPayDockerTestLifecycle
if ($null -eq $lifecycleModule) { throw 'lifecycle module was not loaded for stale cleanup self-test' }
$activeRunId = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
$stoppedRunId = 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb'
$staleCreatedAtUnix = [DateTimeOffset]::UtcNow.AddDays(-2).ToUnixTimeSeconds()
& $lifecycleModule {
  param($ActiveRunId, $StoppedRunId, $CreatedAtUnix)

  $script:staleCleanupCalls = [Collections.Generic.List[string]]::new()
  $script:staleSelfTestResources = @(
    [pscustomobject]@{
      Kind = 'container'; Identity = 'self-test-active'; RunId = $ActiveRunId
      CreatedAtUnix = [string]$CreatedAtUnix; Running = $true; Labels = @{}
    },
    [pscustomobject]@{
      Kind = 'network'; Identity = 'self-test-active-network'; RunId = $ActiveRunId
      CreatedAtUnix = [string]$CreatedAtUnix; Running = $false; Labels = @{}
    },
    [pscustomobject]@{
      Kind = 'container'; Identity = 'self-test-stopped'; RunId = $StoppedRunId
      CreatedAtUnix = [string]$CreatedAtUnix; Running = $false; Labels = @{}
    }
  )

  function script:Get-W2CPayDockerTestResources {
    param(
      [AllowNull()][string]$RunId,
      [string]$DockerExecutable = 'docker',
      [int]$TimeoutSeconds = 30
    )
    if ([string]::IsNullOrEmpty($RunId)) { return $script:staleSelfTestResources }
    return @($script:staleSelfTestResources | Where-Object { $_.RunId -ceq $RunId })
  }

  function script:Invoke-W2CPayDockerTestCleanup {
    param([string]$RunId, [string]$DockerExecutable = 'docker')
    [void]$script:staleCleanupCalls.Add($RunId)
  }

  function script:Assert-W2CPayDockerTestNoResidue {
    param([string]$RunId, [string]$DockerExecutable = 'docker', [int]$TimeoutSeconds = 30)
  }
} $activeRunId $stoppedRunId $staleCreatedAtUnix

$defaultSweep = @(Remove-W2CStaleTestResources -MinimumAgeMinutes 5 -Apply -Confirm:$false `
  -DockerExecutable 'self-test-docker')
$defaultActive = $defaultSweep | Where-Object { $_.RunId -ceq $activeRunId } | Select-Object -First 1
$defaultStopped = $defaultSweep | Where-Object { $_.RunId -ceq $stoppedRunId } | Select-Object -First 1
if ($null -eq $defaultActive -or $defaultActive.Action -cne 'SKIPPED' -or
    $defaultActive.Reason -cne 'active_running_container' -or $defaultActive.RunningContainers -ne 1) {
  throw 'default stale cleanup did not skip the complete run containing a running container'
}
if ($null -eq $defaultStopped -or $defaultStopped.Action -cne 'REMOVED') {
  throw 'default stale cleanup did not retain normal removal behavior for a stopped stale run'
}
$defaultCleanupCalls = @(& $lifecycleModule { $script:staleCleanupCalls.ToArray() })
if ($defaultCleanupCalls -ccontains $activeRunId -or $defaultCleanupCalls -cnotcontains $stoppedRunId) {
  throw 'default stale cleanup invoked removal for the wrong run set'
}

& $lifecycleModule { $script:staleCleanupCalls.Clear() }
$overrideSweep = @(Remove-W2CStaleTestResources -MinimumAgeMinutes 5 -IncludeRunningRuns `
  -Apply -Confirm:$false -DockerExecutable 'self-test-docker')
$overrideActive = $overrideSweep | Where-Object { $_.RunId -ceq $activeRunId } | Select-Object -First 1
$overrideCleanupCalls = @(& $lifecycleModule { $script:staleCleanupCalls.ToArray() })
if ($null -eq $overrideActive -or $overrideActive.Action -cne 'REMOVED' -or
    $overrideCleanupCalls -cnotcontains $activeRunId) {
  throw 'IncludeRunningRuns did not explicitly include the active stale run'
}

# Restore the real lifecycle functions before the independent cleanup diagnostics below.
Import-Module $modulePath -Force
$lifecycleModule = Get-Module W2CPayDockerTestLifecycle
if ($null -eq $lifecycleModule) { throw 'lifecycle module was not loaded for cleanup diagnostic self-test' }
& $lifecycleModule {
  $script:cleanupOwnershipAttempts = 0
  $script:cleanupRemovalAttempts = 0

  function script:Get-W2CPayDockerTestResourceIDs {
    param(
      [string]$Kind,
      [AllowNull()][string]$RunId,
      [string]$DockerExecutable,
      [int]$TimeoutSeconds = 30
    )
    if ($Kind -ceq 'container') { return @('self-test-inspect', 'self-test-remove') }
    return @()
  }

  function script:Assert-W2CPayDockerTestResourceOwnership {
    param(
      [string]$Kind,
      [string]$Identity,
      [string]$RunId,
      [string]$DockerExecutable,
      [int]$TimeoutSeconds = 30
    )
    if ($Identity -ceq 'self-test-inspect') {
      $script:cleanupOwnershipAttempts++
      throw "simulated ownership failure attempt $($script:cleanupOwnershipAttempts)"
    }
    return $true
  }

  function script:Invoke-W2CPayDockerCommand {
    param(
      [string[]]$Arguments,
      [int]$TimeoutSeconds = 30,
      [string]$DockerExecutable = 'docker',
      [int[]]$AllowedExitCodes = @(0),
      [string]$Context = 'Docker command'
    )
    $script:cleanupRemovalAttempts++
    throw "simulated removal failure for $($Arguments[-1]) attempt $($script:cleanupRemovalAttempts)"
  }
}

$cleanupError = $null
try {
  Invoke-W2CPayDockerTestCleanup -RunId $second.RunId -DockerExecutable 'self-test-docker' `
    -MaxAttempts 3 -InitialDelayMilliseconds 50 -CommandTimeoutSeconds 1
} catch {
  $cleanupError = $_
}
if ($null -eq $cleanupError) { throw 'cleanup diagnostic self-test unexpectedly completed' }
foreach ($expected in @(
  'cleanup failed after 3 attempts',
  '[container:self-test-inspect] attempt=3; simulated ownership failure attempt 3',
  '[container:self-test-remove] attempt=3; simulated removal failure for self-test-remove attempt 3'
)) {
  if (-not $cleanupError.Exception.Message.Contains($expected)) {
    throw "cleanup diagnostic self-test is missing '$expected': $($cleanupError.Exception.Message)"
  }
}

Write-Host 'W2CPay Docker/PostgreSQL lifecycle syntax and pure-contract self-test: PASS'
