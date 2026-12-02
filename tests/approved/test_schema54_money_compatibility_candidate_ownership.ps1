[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$root = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$dockerLifecycleModule = Join-Path $root 'tests\docker\W2CPayDockerTestLifecycle.psd1'
Import-Module -Name $dockerLifecycleModule -Force -ErrorAction Stop
$runner = (Resolve-Path (Join-Path $PSScriptRoot 'run_schema54_money_compatibility_candidate.ps1')).Path
$temporaryBase = [IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd('\')
$blockJSON = '{"status":"BLOCKED","code":"DISCOVERY_V3_MATCHER_V2_INCOMPATIBLE"}'
$blockLine = $blockJSON + [Environment]::NewLine

function New-TestScope {
  $runId = [Guid]::NewGuid().ToString('N').ToLowerInvariant()
  if ($runId -notmatch '^[a-f0-9]{32}$') { throw 'generated RunId is invalid' }
  return [pscustomobject]@{
    RunId = $runId
    Label = "w2cpay.schema54.money.compatibility=$runId"
    Network = "w2cpay-schema54-money-compat-net-$runId"
    Volume = "w2cpay-schema54-money-compat-pg-$runId"
    NetworkIdentity = $null
    VolumeIdentity = $null
    Lock = Join-Path $temporaryBase "w2cpay-schema54-money-compat-lock-$runId"
    Evidence = Join-Path $temporaryBase "w2cpay-schema54-money-compat-evidence-$runId"
    Build = Join-Path $temporaryBase "w2cpay-schema54-money-compat-build-$runId"
  }
}

function Assert-SafeTestPath([string]$Path, [string]$RunId) {
  $full = [IO.Path]::GetFullPath($Path)
  if ([IO.Path]::GetDirectoryName($full).TrimEnd('\') -cne $temporaryBase) {
    throw "unsafe test path parent: $full"
  }
  if ([IO.Path]::GetFileName($full) -notmatch "^w2cpay-schema54-money-compat-(lock|evidence|build)-$RunId$") {
    throw "unsafe test path leaf: $full"
  }
}

function New-SentinelDirectory([string]$Path, [string]$RunId) {
  Assert-SafeTestPath $Path $RunId
  if (Test-Path -LiteralPath $Path) { throw "test path already exists: $Path" }
  [void](New-Item -ItemType Directory -Path $Path -ErrorAction Stop)
  [IO.File]::WriteAllText((Join-Path $Path 'sentinel.txt'), $RunId)
}

function Test-Sentinel([string]$Path, [string]$RunId) {
  $sentinel = Join-Path $Path 'sentinel.txt'
  return (Test-Path -LiteralPath $sentinel) -and
    ([IO.File]::ReadAllText($sentinel) -ceq $RunId)
}

function Remove-SentinelDirectory([string]$Path, [string]$RunId) {
  Assert-SafeTestPath $Path $RunId
  if (-not (Test-Path -LiteralPath $Path)) { return }
  $sentinel = Join-Path $Path 'sentinel.txt'
  if (Test-Path -LiteralPath $sentinel) { [IO.File]::Delete($sentinel) }
  if (@(Get-ChildItem -LiteralPath $Path -Force).Count -ne 0) {
    throw "refusing to remove nonempty unexpected test directory: $Path"
  }
  [IO.Directory]::Delete($Path, $false)
}

function Invoke-Docker([string[]]$Arguments, [string]$Context) {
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
    throw "$Context timed out"
  }
  $result = [pscustomobject]@{
    ExitCode = $process.ExitCode
    Stdout = $stdoutTask.GetAwaiter().GetResult()
    Stderr = $stderrTask.GetAwaiter().GetResult()
  }
  if ($result.ExitCode -ne 0) {
    throw "$Context failed (exit $($result.ExitCode)): $($result.Stderr.Trim())"
  }
  return $result
}

function Test-DockerObject([string]$Kind, [string]$Name) {
  $psi = [Diagnostics.ProcessStartInfo]::new()
  $psi.FileName = 'docker'
  $psi.UseShellExecute = $false
  $psi.CreateNoWindow = $true
  $psi.RedirectStandardOutput = $true
  $psi.RedirectStandardError = $true
  foreach ($argument in @($Kind, 'inspect', $Name)) { [void]$psi.ArgumentList.Add($argument) }
  $process = [Diagnostics.Process]::new()
  $process.StartInfo = $psi
  [void]$process.Start()
  $stdoutTask = $process.StandardOutput.ReadToEndAsync()
  $stderrTask = $process.StandardError.ReadToEndAsync()
  if (-not $process.WaitForExit(30000)) {
    try { $process.Kill($true) } catch {}
    [void]$process.WaitForExit(5000)
    throw "inspect test $Kind timed out"
  }
  [void]$stdoutTask.GetAwaiter().GetResult()
  $stderr = $stderrTask.GetAwaiter().GetResult()
  if ($process.ExitCode -eq 0) { return $true }
  $notFound = if ($Kind -ceq 'network') {
    $stderr -match '(?i)(no such network|network .* not found)'
  } else {
    $stderr -match '(?i)(no such volume|volume .* not found)'
  }
  if (-not $notFound) { throw "inspect test $Kind failed: $($stderr.Trim())" }
  return $false
}

function Get-DockerObjectIdentity([string]$Kind, [string]$Name) {
  $format = if ($Kind -ceq 'network') {
    '{{.Id}}|{{.Name}}|{{json .Labels}}'
  } else {
    '{{.Name}}|{{.Mountpoint}}|{{.CreatedAt}}|{{json .Labels}}'
  }
  $result = Invoke-Docker @($Kind, 'inspect', '--format', $format, $Name) "inspect test $Kind"
  return $result.Stdout.Trim()
}

function Get-DockerObjectIdentityKey([string]$Kind, [string]$Identity) {
  if ([string]::IsNullOrWhiteSpace($Identity)) { return $null }
  $separator = $Identity.IndexOf('|')
  if ($separator -le 0) { throw "recorded test $Kind identity is malformed" }
  $key = $Identity.Substring(0, $separator)
  if ($Kind -ceq 'network') {
    if ($key -notmatch '^[a-f0-9]{64}$') { throw 'recorded test network ID is malformed' }
  } elseif ($Kind -ceq 'volume') {
    if ($key -notmatch '^w2cpay-schema54-money-compat-pg-[a-f0-9]{32}$') {
      throw 'recorded test volume name is malformed'
    }
  } else {
    throw "unsupported test Docker object kind: $Kind"
  }
  return $key
}

function Invoke-Runner([string]$RunId) {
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
  $stdoutTask = $process.StandardOutput.ReadToEndAsync()
  $stderrTask = $process.StandardError.ReadToEndAsync()
  if (-not $process.WaitForExit(120000)) {
    try { $process.Kill($true) } catch {}
    [void]$process.WaitForExit(5000)
    throw 'negative runner invocation timed out'
  }
  return [pscustomobject]@{
    ExitCode = $process.ExitCode
    Stdout = $stdoutTask.GetAwaiter().GetResult()
    Stderr = $stderrTask.GetAwaiter().GetResult()
  }
}

function Assert-BlockedFailure($Result, [string]$Context) {
  if ($Result.ExitCode -ne 4) { throw "$Context exit is $($Result.ExitCode), want 4" }
  if ($Result.Stdout -cne $blockLine) { throw "$Context stdout is not the exact BLOCKED line" }
  if ($Result.Stderr -notmatch '(?m)^stage=cleanup\r?$') { throw "$Context did not reach cleanup" }
}

function New-TestDockerObjects($Scope) {
  if (Test-DockerObject 'network' $Scope.Network) { throw 'test network unexpectedly exists' }
  if (Test-DockerObject 'volume' $Scope.Volume) { throw 'test volume unexpectedly exists' }
  [void](Invoke-Docker @('network', 'create', '--label', $Scope.Label, $Scope.Network) 'create test network')
  $Scope.NetworkIdentity = Get-DockerObjectIdentity 'network' $Scope.Network
  try {
    [void](Invoke-Docker @('volume', 'create', '--label', $Scope.Label, $Scope.Volume) 'create test volume')
    $Scope.VolumeIdentity = Get-DockerObjectIdentity 'volume' $Scope.Volume
  } catch {
    $createError = $_
    try { Remove-TestDockerObjects $Scope } catch {
      throw "test Docker fixture creation failed: $($createError.Exception.Message); rollback failed: $($_.Exception.Message)"
    }
    throw $createError
  }
}

function Assert-NoTestDockerObjects($Scope) {
  $lastRemaining = @()
  $consecutiveEmptySnapshots = 0
  foreach ($attempt in 1..5) {
    $remaining = [Collections.Generic.List[string]]::new()
    foreach ($descriptor in @(
      [pscustomobject]@{ Kind='network'; Name=$Scope.Network; Identity=$Scope.NetworkIdentity },
      [pscustomobject]@{ Kind='volume'; Name=$Scope.Volume; Identity=$Scope.VolumeIdentity }
    )) {
      if (Test-DockerObject $descriptor.Kind $descriptor.Name) {
        [void]$remaining.Add("$($descriptor.Kind):name:$($descriptor.Name)")
      }
      $identityKey = Get-DockerObjectIdentityKey $descriptor.Kind $descriptor.Identity
      if ($null -ne $identityKey -and $identityKey -cne $descriptor.Name -and
          (Test-DockerObject $descriptor.Kind $identityKey)) {
        [void]$remaining.Add("$($descriptor.Kind):identity:$identityKey")
      }
    }
    try {
      Assert-NoW2CTestRunResidue -RunId $Scope.RunId
    } catch {
      [void]$remaining.Add("canonical-run:$($Scope.RunId):$($_.Exception.Message)")
    }
    $lastRemaining = @($remaining)
    if ($lastRemaining.Count -eq 0) {
      $consecutiveEmptySnapshots++
      if ($consecutiveEmptySnapshots -ge 3) { return }
    } else {
      $consecutiveEmptySnapshots = 0
    }
    if ($attempt -lt 5) { Start-Sleep -Milliseconds 750 }
  }
  $detail = if ($lastRemaining.Count) { $lastRemaining -join '; ' } else { 'no residue, but fewer than three consecutive empty snapshots' }
  throw "test scope Docker residue remains after bounded verification (empty_snapshots=$consecutiveEmptySnapshots/3): $detail"
}

function Remove-TestDockerObjects($Scope) {
  $errors = [Collections.Generic.List[string]]::new()
  foreach ($descriptor in @(
    [pscustomobject]@{ Kind='network'; Name=$Scope.Network; Identity=$Scope.NetworkIdentity; Remove=@('network','rm',$Scope.Network) },
    [pscustomobject]@{ Kind='volume'; Name=$Scope.Volume; Identity=$Scope.VolumeIdentity; Remove=@('volume','rm',$Scope.Volume) }
  )) {
    try {
      if (-not (Test-DockerObject $descriptor.Kind $descriptor.Name)) { continue }
      if ([string]::IsNullOrWhiteSpace([string]$descriptor.Identity)) {
        throw "refusing to remove unrecorded exact-name $($descriptor.Kind): $($descriptor.Name)"
      }
      $actualIdentity = Get-DockerObjectIdentity $descriptor.Kind $descriptor.Name
      if ($actualIdentity -cne [string]$descriptor.Identity) {
        throw "refusing to remove replaced $($descriptor.Kind) $($descriptor.Name): exact identity changed"
      }
      [void](Invoke-Docker $descriptor.Remove "remove exact recorded test $($descriptor.Kind)")
    } catch {
      [void]$errors.Add($_.Exception.Message)
    }
  }

  # A failed child runner must not hide canonical residue. Preserve the first
  # assertion failure so the test still fails, then reclaim only resources
  # selected by the canonical owner+RunId labels with inspect verification.
  # The foreign/unlabelled collision fixtures above do not carry those labels.
  try {
    Assert-NoW2CTestRunResidue -RunId $Scope.RunId
  } catch {
    [void]$errors.Add("child runner left canonical Docker residue: $($_.Exception.Message)")
    try {
      Remove-W2CTestRunResources -RunId $Scope.RunId
      Assert-NoW2CTestRunResidue -RunId $Scope.RunId
    } catch {
      [void]$errors.Add("canonical RunId residue cleanup failed: $($_.Exception.Message)")
    }
  }

  try { Assert-NoTestDockerObjects $Scope } catch { [void]$errors.Add($_.Exception.Message) }
  if ($errors.Count) {
    throw ($errors -join ' | ')
  }
}

function Invoke-TestScope([scriptblock]$Body) {
  $scope = New-TestScope
  $testError = $null
  $cleanupErrors = [Collections.Generic.List[string]]::new()
  try {
    & $Body $scope
  } catch {
    $testError = $_
  } finally {
    try { Remove-TestDockerObjects $scope } catch { [void]$cleanupErrors.Add($_.Exception.Message) }
    foreach ($path in @($scope.Lock, $scope.Evidence, $scope.Build)) {
      try { Remove-SentinelDirectory $path $scope.RunId } catch { [void]$cleanupErrors.Add($_.Exception.Message) }
    }
    try { Assert-NoTestDockerObjects $scope } catch { [void]$cleanupErrors.Add($_.Exception.Message) }
  }

  if ($null -ne $testError -and $cleanupErrors.Count) {
    throw "ownership test failed: $($testError.Exception.Message); cleanup failed: $($cleanupErrors -join ' | ')"
  }
  if ($null -ne $testError) { throw $testError }
  if ($cleanupErrors.Count) { throw "ownership test cleanup failed: $($cleanupErrors -join ' | ')" }
}

$results = [Collections.Generic.List[object]]::new()

Invoke-TestScope {
  param($scope)
  New-TestDockerObjects $scope
  foreach ($path in @($scope.Lock, $scope.Evidence, $scope.Build)) {
    New-SentinelDirectory $path $scope.RunId
  }
  $result = Invoke-Runner $scope.RunId
  Assert-BlockedFailure $result 'existing lock collision'
  $sentinelsPreserved = (Test-Sentinel $scope.Lock $scope.RunId) -and
    (Test-Sentinel $scope.Evidence $scope.RunId) -and
    (Test-Sentinel $scope.Build $scope.RunId)
  $networkPreserved = Test-DockerObject 'network' $scope.Network
  $volumePreserved = Test-DockerObject 'volume' $scope.Volume
  if (-not $sentinelsPreserved -or -not $networkPreserved -or -not $volumePreserved) {
    throw 'existing lock collision modified resources it did not own'
  }
  [void]$results.Add([ordered]@{scenario='existing_lock';exit=4;sentinels_preserved=$true;docker_preserved=$true})
}

Invoke-TestScope {
  param($scope)
  New-TestDockerObjects $scope
  $result = Invoke-Runner $scope.RunId
  Assert-BlockedFailure $result 'pre-existing Docker collision'
  if (-not (Test-DockerObject 'network' $scope.Network) -or
      -not (Test-DockerObject 'volume' $scope.Volume) -or
      (Test-Path -LiteralPath $scope.Lock)) {
    throw 'pre-existing Docker collision was cleaned or left a runner lock'
  }
  [void]$results.Add([ordered]@{scenario='preexisting_docker';exit=4;docker_preserved=$true;lock_released=$true})
}

Invoke-TestScope {
  param($scope)
  [void](Invoke-Docker @('network', 'create', $scope.Network) 'create unlabeled test network')
  $scope.NetworkIdentity = Get-DockerObjectIdentity 'network' $scope.Network
  try {
    [void](Invoke-Docker @('volume', 'create', $scope.Volume) 'create unlabeled test volume')
    $scope.VolumeIdentity = Get-DockerObjectIdentity 'volume' $scope.Volume
  } catch {
    $createError = $_
    try { Remove-TestDockerObjects $scope } catch {
      throw "unlabeled fixture creation failed: $($createError.Exception.Message); rollback failed: $($_.Exception.Message)"
    }
    throw $createError
  }
  $networkBefore = Get-DockerObjectIdentity 'network' $scope.Network
  $volumeBefore = Get-DockerObjectIdentity 'volume' $scope.Volume
  $result = Invoke-Runner $scope.RunId
  Assert-BlockedFailure $result 'unlabeled exact-name Docker collision'
  $networkAfter = Get-DockerObjectIdentity 'network' $scope.Network
  $volumeAfter = Get-DockerObjectIdentity 'volume' $scope.Volume
  if ($networkAfter -cne $networkBefore -or $volumeAfter -cne $volumeBefore -or
      (Test-Path -LiteralPath $scope.Lock) -or
      (Test-Path -LiteralPath $scope.Evidence) -or
      (Test-Path -LiteralPath $scope.Build)) {
    throw 'unlabeled exact-name Docker collision was adopted, changed, or left runner paths'
  }
  [void]$results.Add([ordered]@{scenario='unlabeled_exact_name_docker';exit=4;identities_preserved=$true;runner_paths_absent=$true})
}

Invoke-TestScope {
  param($scope)
  [void](Invoke-Docker @('volume', 'create', $scope.Volume) 'create unlabeled volume-only fixture')
  $scope.VolumeIdentity = Get-DockerObjectIdentity 'volume' $scope.Volume
  $volumeBefore = Get-DockerObjectIdentity 'volume' $scope.Volume
  $result = Invoke-Runner $scope.RunId
  Assert-BlockedFailure $result 'unlabeled exact-name volume-only collision'
  $volumeAfter = Get-DockerObjectIdentity 'volume' $scope.Volume
  if ($volumeAfter -cne $volumeBefore -or
      (Test-Path -LiteralPath $scope.Lock) -or
      (Test-Path -LiteralPath $scope.Evidence) -or
      (Test-Path -LiteralPath $scope.Build) -or
      (Test-DockerObject 'network' $scope.Network)) {
    throw 'unlabeled exact-name volume-only collision was adopted, changed, or created runner resources'
  }
  [void]$results.Add([ordered]@{scenario='unlabeled_exact_name_volume_only';exit=4;volume_identity_preserved=$true;network_absent=$true;runner_paths_absent=$true})
}

Invoke-TestScope {
  param($scope)
  New-SentinelDirectory $scope.Evidence $scope.RunId
  $result = Invoke-Runner $scope.RunId
  Assert-BlockedFailure $result 'pre-existing evidence collision'
  if (-not (Test-Sentinel $scope.Evidence $scope.RunId) -or
      (Test-Path -LiteralPath $scope.Lock) -or
      (Test-Path -LiteralPath $scope.Build)) {
    throw 'pre-existing evidence collision modified unowned paths or left owned paths'
  }
  [void]$results.Add([ordered]@{scenario='preexisting_evidence';exit=4;evidence_preserved=$true;lock_released=$true})
}

Invoke-TestScope {
  param($scope)
  New-SentinelDirectory $scope.Build $scope.RunId
  $result = Invoke-Runner $scope.RunId
  Assert-BlockedFailure $result 'pre-existing build collision'
  if (-not (Test-Sentinel $scope.Build $scope.RunId) -or
      (Test-Path -LiteralPath $scope.Lock) -or
      (Test-Path -LiteralPath $scope.Evidence)) {
    throw 'pre-existing build collision modified the unowned build path or left owned paths'
  }
  [void]$results.Add([ordered]@{scenario='preexisting_build';exit=4;build_preserved=$true;owned_evidence_removed=$true;lock_released=$true})
}

# Reaching this point proves that every scenario's exact identity cleanup and
# canonical RunId no-residue assertion completed successfully.
$results | ConvertTo-Json -Compress
