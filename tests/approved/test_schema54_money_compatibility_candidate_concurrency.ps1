[CmdletBinding()]
param(
  [ValidatePattern('^[a-f0-9]{32}$')]
  [string]$RunId = ([Guid]::NewGuid().ToString('N').ToLowerInvariant()),
  [switch]$InjectForeignLabelVolume
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$runner = (Resolve-Path (Join-Path $PSScriptRoot 'run_schema54_money_compatibility_candidate.ps1')).Path
$blockJSON = '{"status":"BLOCKED","code":"DISCOVERY_V3_MATCHER_V2_INCOMPATIBLE"}'
$blockLine = $blockJSON + [Environment]::NewLine
$label = "w2cpay.schema54.money.compatibility=$RunId"
$network = "w2cpay-schema54-money-compat-net-$RunId"
$volume = "w2cpay-schema54-money-compat-pg-$RunId"
$foreignVolume = "w2cpay-schema54-money-compat-foreign-$RunId"
$postgres = "w2cpay-schema54-money-compat-postgres-$RunId"
$migrateContainer = "w2cpay-schema54-money-compat-migrate-$RunId"
$candidateContainer = "w2cpay-schema54-money-compat-candidate-$RunId"
$builderProbeContainer = "w2cpay-schema54-money-compat-builder-$RunId"
$toolsImage = "w2cpay-schema54-money-compatibility-tools:$RunId"
$temporaryBase = [IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd('\')
$lockRoot = Join-Path $temporaryBase "w2cpay-schema54-money-compat-lock-$RunId"
$evidenceRoot = Join-Path $temporaryBase "w2cpay-schema54-money-compat-evidence-$RunId"
$buildRoot = Join-Path $temporaryBase "w2cpay-schema54-money-compat-build-$RunId"

function Invoke-Docker([string[]]$Arguments) {
  $psi = [Diagnostics.ProcessStartInfo]::new()
  $psi.FileName = 'docker'
  $psi.UseShellExecute = $false
  $psi.CreateNoWindow = $true
  $psi.RedirectStandardOutput = $true
  $psi.RedirectStandardError = $true
  foreach ($argument in $Arguments) { [void]$psi.ArgumentList.Add($argument) }
  $process = [Diagnostics.Process]::new()
  $process.StartInfo = $psi
  [void]$process.Start()
  $stdoutTask = $process.StandardOutput.ReadToEndAsync()
  $stderrTask = $process.StandardError.ReadToEndAsync()
  if (-not $process.WaitForExit(30000)) {
    try { $process.Kill($true) } catch {}
    [void]$process.WaitForExit(5000)
    throw 'Docker query timed out'
  }
  return [pscustomobject]@{
    ExitCode = $process.ExitCode
    Stdout = $stdoutTask.GetAwaiter().GetResult().Trim()
    Stderr = $stderrTask.GetAwaiter().GetResult().Trim()
  }
}

function Start-RunnerProcess {
  $psi = [Diagnostics.ProcessStartInfo]::new()
  $psi.FileName = 'pwsh'
  $psi.UseShellExecute = $false
  $psi.CreateNoWindow = $true
  $psi.RedirectStandardOutput = $true
  $psi.RedirectStandardError = $true
  foreach ($argument in @('-NoLogo', '-NoProfile', '-NonInteractive', '-File', $runner, '-RunId', $RunId)) {
    [void]$psi.ArgumentList.Add($argument)
  }
  $process = [Diagnostics.Process]::new()
  $process.StartInfo = $psi
  [void]$process.Start()
  return [pscustomobject]@{
    Process = $process
    StdoutTask = $process.StandardOutput.ReadToEndAsync()
    StderrTask = $process.StandardError.ReadToEndAsync()
  }
}

function Complete-RunnerProcess($Handle, [int]$TimeoutMilliseconds) {
  if (-not $Handle.Process.WaitForExit($TimeoutMilliseconds)) {
    try { $Handle.Process.Kill($true) } catch {}
    [void]$Handle.Process.WaitForExit(5000)
    throw "runner process did not exit within $TimeoutMilliseconds ms"
  }
  return [pscustomobject]@{
    ExitCode = $Handle.Process.ExitCode
    Stdout = $Handle.StdoutTask.GetAwaiter().GetResult()
    Stderr = $Handle.StderrTask.GetAwaiter().GetResult()
  }
}

function Assert-NoInitialResidue {
  foreach ($path in @($lockRoot, $evidenceRoot, $buildRoot)) {
    if (Test-Path -LiteralPath $path) { throw "initial RunId temp residue: $path" }
  }
  $queries = @(
    @('ps', '-aq', '--filter', "label=$label"),
    @('network', 'ls', '-q', '--filter', "label=$label"),
    @('volume', 'ls', '-q', '--filter', "label=$label"),
    @('image', 'ls', '-q', '--filter', "label=$label"),
    @('image', 'ls', '-q', $toolsImage),
    @('container', 'ls', '-aq', '--filter', "name=^/${postgres}$"),
    @('container', 'ls', '-aq', '--filter', "name=^/${migrateContainer}$"),
    @('container', 'ls', '-aq', '--filter', "name=^/${candidateContainer}$"),
    @('container', 'ls', '-aq', '--filter', "name=^/${builderProbeContainer}$"),
    @('network', 'ls', '-q', '--filter', "name=^${network}$"),
    @('volume', 'ls', '-q', '--filter', "name=^${volume}$"),
    @('volume', 'ls', '-q', '--filter', "name=^${foreignVolume}$")
  )
  foreach ($query in $queries) {
    $result = Invoke-Docker $query
    if ($result.ExitCode -ne 0) { throw "initial Docker residue query failed: $($result.Stderr)" }
    if (-not [string]::IsNullOrWhiteSpace($result.Stdout)) { throw 'initial exact-label/tag Docker residue exists' }
  }
}

function Get-ObjectIdentity([string]$Kind, [string]$Name) {
  $format = if ($Kind -ceq 'network') { '{{.Id}}' } else { '{{.Name}}|{{.Mountpoint}}|{{.CreatedAt}}' }
  $result = Invoke-Docker @($Kind, 'inspect', '--format', $format, $Name)
  if ($result.ExitCode -ne 0) { return $null }
  return $result.Stdout
}

function Wait-ForOwnedResources($PrimaryHandle) {
  $deadline = [DateTime]::UtcNow.AddMinutes(10)
  while ([DateTime]::UtcNow -lt $deadline) {
    if ($PrimaryHandle.Process.HasExited) { throw 'primary runner exited before creating owned Docker resources' }
    $networkIdentity = Get-ObjectIdentity 'network' $network
    $volumeIdentity = Get-ObjectIdentity 'volume' $volume
    if ($networkIdentity -and $volumeIdentity -and
        (Test-Path -LiteralPath $lockRoot) -and
        (Test-Path -LiteralPath $evidenceRoot) -and
        (Test-Path -LiteralPath $buildRoot)) {
      return [pscustomobject]@{Network=$networkIdentity;Volume=$volumeIdentity}
    }
    Start-Sleep -Milliseconds 250
  }
  throw 'primary runner did not expose its owned resources within ten minutes'
}

function Assert-FinalResidueZero {
  foreach ($path in @($lockRoot, $evidenceRoot, $buildRoot)) {
    if (Test-Path -LiteralPath $path) { throw "final RunId temp residue: $path" }
  }
  $queries = @(
    @('ps', '-aq', '--filter', "label=$label"),
    @('network', 'ls', '-q', '--filter', "label=$label"),
    @('volume', 'ls', '-q', '--filter', "label=$label"),
    @('image', 'ls', '-q', '--filter', "label=$label"),
    @('image', 'ls', '-q', $toolsImage),
    @('container', 'ls', '-aq', '--filter', "name=^/${postgres}$"),
    @('container', 'ls', '-aq', '--filter', "name=^/${migrateContainer}$"),
    @('container', 'ls', '-aq', '--filter', "name=^/${candidateContainer}$"),
    @('container', 'ls', '-aq', '--filter', "name=^/${builderProbeContainer}$"),
    @('network', 'ls', '-q', '--filter', "name=^${network}$"),
    @('volume', 'ls', '-q', '--filter', "name=^${volume}$"),
    @('volume', 'ls', '-q', '--filter', "name=^${foreignVolume}$")
  )
  foreach ($query in $queries) {
    $result = Invoke-Docker $query
    if ($result.ExitCode -ne 0) { throw "final Docker residue query failed: $($result.Stderr)" }
    if (-not [string]::IsNullOrWhiteSpace($result.Stdout)) { throw 'final exact-label/tag Docker residue exists' }
  }
}

Assert-NoInitialResidue
$primaryHandle = Start-RunnerProcess
$primaryResult = $null
$foreignCreated = $false
try {
  $before = Wait-ForOwnedResources $primaryHandle
  $foreignBefore = $null
  if ($InjectForeignLabelVolume) {
    $createForeign = Invoke-Docker @('volume', 'create', '--label', $label, $foreignVolume)
    if ($createForeign.ExitCode -ne 0 -or $createForeign.Stdout -cne $foreignVolume) {
      throw "foreign labeled volume fixture creation failed: $($createForeign.Stderr)"
    }
    $foreignCreated = $true
    $foreignBefore = Get-ObjectIdentity 'volume' $foreignVolume
    if (-not $foreignBefore) { throw 'foreign labeled volume fixture has no identity' }
  }
  $contenderHandle = Start-RunnerProcess
  $contenderResult = Complete-RunnerProcess $contenderHandle 60000
  if ($contenderResult.ExitCode -ne 4 -or $contenderResult.Stdout -cne $blockLine) {
    throw 'same-RunId contender did not fail closed with exact BLOCKED output'
  }
  if ($contenderResult.Stderr -notmatch '(?m)^stage=cleanup\r?$') {
    throw 'same-RunId contender did not run its non-owning cleanup branch'
  }
  if ($primaryHandle.Process.HasExited) { throw 'primary runner exited before post-contender ownership comparison' }
  $afterNetwork = Get-ObjectIdentity 'network' $network
  $afterVolume = Get-ObjectIdentity 'volume' $volume
  if ($afterNetwork -cne $before.Network -or $afterVolume -cne $before.Volume) {
    throw 'same-RunId contender changed primary-owned Docker identities'
  }
  foreach ($path in @($lockRoot, $evidenceRoot, $buildRoot)) {
    if (-not (Test-Path -LiteralPath $path)) { throw "contender removed primary-owned path: $path" }
  }
  $primaryResult = Complete-RunnerProcess $primaryHandle 900000
  $expectedPrimaryExit = if ($InjectForeignLabelVolume) { 5 } else { 3 }
  if ($primaryResult.ExitCode -ne $expectedPrimaryExit -or $primaryResult.Stdout -cne $blockLine) {
    throw "primary runner exit is $($primaryResult.ExitCode), want deny-only $expectedPrimaryExit"
  }
  foreach ($stage in @('preflight','image_identity','tools_build','postgres_start','migrate','read_only_evidence','candidate_deny_only','cleanup')) {
    if ($primaryResult.Stderr -notmatch "(?m)^stage=$stage\r?$") { throw "primary runner omitted stage $stage" }
  }
  $foreignPreserved = $null
  if ($InjectForeignLabelVolume) {
    $foreignAfter = Get-ObjectIdentity 'volume' $foreignVolume
    $foreignPreserved = $foreignAfter -ceq $foreignBefore
    if (-not $foreignPreserved) { throw 'runner deleted or changed the post-preflight foreign labeled volume' }
    $removeForeign = Invoke-Docker @('volume', 'rm', $foreignVolume)
    if ($removeForeign.ExitCode -ne 0) { throw "foreign labeled volume fixture cleanup failed: $($removeForeign.Stderr)" }
    $foreignCreated = $false
  }
  Assert-FinalResidueZero
  [ordered]@{
    run_id = $RunId
    injection_mode = [bool]$InjectForeignLabelVolume
    primary_exit = $expectedPrimaryExit
    contender_exit = 4
    stdout_exact_block = $true
    owned_docker_identity_preserved = $true
    owned_paths_preserved = $true
    foreign_labeled_volume_preserved = $foreignPreserved
    final_residue = 0
  } | ConvertTo-Json -Compress
} finally {
  if (-not $primaryHandle.Process.HasExited) {
    if (-not $primaryHandle.Process.WaitForExit(900000)) {
      try { $primaryHandle.Process.Kill($true) } catch {}
      [void]$primaryHandle.Process.WaitForExit(5000)
    }
  }
  if ($foreignCreated) {
    $foreignIdentity = Get-ObjectIdentity 'volume' $foreignVolume
    if ($foreignIdentity) {
      $removeForeign = Invoke-Docker @('volume', 'rm', $foreignVolume)
      if ($removeForeign.ExitCode -ne 0) { throw "foreign fixture final cleanup failed: $($removeForeign.Stderr)" }
    }
  }
}
