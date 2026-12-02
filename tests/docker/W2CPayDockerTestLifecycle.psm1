Set-StrictMode -Version Latest

$script:OwnerLabelKey = 'w2cpay.test'
$script:OwnerLabelValue = 'true'
$script:RunLabelKey = 'w2cpay.test.run'
$script:CreatedAtLabelKey = 'w2cpay.test.created-at'
$script:RunIdPattern = '^[a-f0-9]{32}$'

function Assert-W2CPayDockerTestRunId {
  param([Parameter(Mandatory = $true)][string]$RunId)

  if ($RunId -cnotmatch $script:RunIdPattern) {
    throw "invalid W2CPay Docker test run ID: $RunId"
  }
}

function Get-W2CPayDockerErrorDetail {
  param([AllowEmptyString()][string]$Text)

  $value = $Text.Trim()
  if ($value.Length -gt 1200) { return $value.Substring(0, 1200) + '...' }
  if ($value.Length -eq 0) { return 'no diagnostic output' }
  return $value
}

function Receive-W2CPayDockerCommandOutput {
  param(
    [Parameter(Mandatory = $true)][Threading.Tasks.Task[string]]$StdOutTask,
    [Parameter(Mandatory = $true)][Threading.Tasks.Task[string]]$StdErrTask,
    [ValidateRange(1, 30000)][int]$TimeoutMilliseconds = 5000
  )

  $combined = [Threading.Tasks.Task]::WhenAll(
    [Threading.Tasks.Task[]]@($StdOutTask, $StdErrTask)
  )
  $waitError = $null
  $completed = $false
  try {
    $completed = $combined.Wait($TimeoutMilliseconds)
  } catch {
    $waitError = $_.Exception.GetBaseException().Message
  }

  $stdout = ''
  $stderr = ''
  if ($StdOutTask.Status -eq [Threading.Tasks.TaskStatus]::RanToCompletion) {
    $stdout = $StdOutTask.GetAwaiter().GetResult()
  }
  if ($StdErrTask.Status -eq [Threading.Tasks.TaskStatus]::RanToCompletion) {
    $stderr = $StdErrTask.GetAwaiter().GetResult()
  }

  $readDiagnostics = [Collections.Generic.List[string]]::new()
  if ($null -ne $waitError) { [void]$readDiagnostics.Add("wait_error=$waitError") }
  if ($StdOutTask.IsFaulted) {
    [void]$readDiagnostics.Add("stdout_error=$($StdOutTask.Exception.GetBaseException().Message)")
  } elseif ($StdOutTask.IsCanceled) {
    [void]$readDiagnostics.Add('stdout_error=cancelled')
  }
  if ($StdErrTask.IsFaulted) {
    [void]$readDiagnostics.Add("stderr_error=$($StdErrTask.Exception.GetBaseException().Message)")
  } elseif ($StdErrTask.IsCanceled) {
    [void]$readDiagnostics.Add('stderr_error=cancelled')
  }

  return [pscustomobject]@{
    Completed = $completed -and
      $StdOutTask.Status -eq [Threading.Tasks.TaskStatus]::RanToCompletion -and
      $StdErrTask.Status -eq [Threading.Tasks.TaskStatus]::RanToCompletion
    StdOut = $stdout
    StdErr = $stderr
    StdOutStatus = [string]$StdOutTask.Status
    StdErrStatus = [string]$StdErrTask.Status
    Diagnostic = $readDiagnostics -join '; '
  }
}

function Invoke-W2CPayDockerCommand {
  [CmdletBinding()]
  param(
    [Parameter(Mandatory = $true)][ValidateNotNullOrEmpty()][string[]]$Arguments,
    [ValidateRange(1, 600)][int]$TimeoutSeconds = 30,
    [ValidateNotNullOrEmpty()][string]$DockerExecutable = 'docker',
    [int[]]$AllowedExitCodes = @(0),
    [ValidateNotNullOrEmpty()][string]$Context = 'Docker command'
  )

  $startInfo = [Diagnostics.ProcessStartInfo]::new()
  $startInfo.FileName = $DockerExecutable
  $startInfo.UseShellExecute = $false
  $startInfo.CreateNoWindow = $true
  $startInfo.RedirectStandardOutput = $true
  $startInfo.RedirectStandardError = $true
  foreach ($argument in $Arguments) { [void]$startInfo.ArgumentList.Add($argument) }

  $process = [Diagnostics.Process]::new()
  $process.StartInfo = $startInfo
  try {
    if (-not $process.Start()) { throw "$Context could not start Docker" }
    $stdoutTask = $process.StandardOutput.ReadToEndAsync()
    $stderrTask = $process.StandardError.ReadToEndAsync()
    if (-not $process.WaitForExit($TimeoutSeconds * 1000)) {
      $killError = $null
      try { $process.Kill($true) } catch { $killError = $_.Exception.Message }
      $terminated = $process.WaitForExit(15000)
      $output = Receive-W2CPayDockerCommandOutput -StdOutTask $stdoutTask -StdErrTask $stderrTask `
        -TimeoutMilliseconds 5000
      $detail = Get-W2CPayDockerErrorDetail ($output.StdErr + "`n" + $output.StdOut)
      $terminationDiagnostic = if ($terminated) { 'terminated=true' } else { 'terminated=false_after_15s' }
      $killDiagnostic = if ($null -eq $killError) { 'kill_error=none' } else { "kill_error=$killError" }
      $readDiagnostic = "stdout_status=$($output.StdOutStatus); stderr_status=$($output.StdErrStatus)"
      if (-not [string]::IsNullOrEmpty($output.Diagnostic)) {
        $readDiagnostic += "; $($output.Diagnostic)"
      }
      throw "$Context exceeded the ${TimeoutSeconds}s deadline; $terminationDiagnostic; $killDiagnostic; $readDiagnostic; output=$detail"
    }

    $output = Receive-W2CPayDockerCommandOutput -StdOutTask $stdoutTask -StdErrTask $stderrTask `
      -TimeoutMilliseconds 5000
    if (-not $output.Completed) {
      $detail = Get-W2CPayDockerErrorDetail ($output.StdErr + "`n" + $output.StdOut)
      throw "$Context exited but output drain exceeded the 5s deadline; stdout_status=$($output.StdOutStatus); stderr_status=$($output.StdErrStatus); read_diagnostic=$($output.Diagnostic); output=$detail"
    }
    $stdout = $output.StdOut
    $stderr = $output.StdErr
    if ($AllowedExitCodes -notcontains $process.ExitCode) {
      $detail = Get-W2CPayDockerErrorDetail ($stderr + "`n" + $stdout)
      throw "$Context failed with Docker exit code $($process.ExitCode): $detail"
    }

    return [pscustomobject]@{
      ExitCode = $process.ExitCode
      StdOut = $stdout
      StdErr = $stderr
    }
  } finally {
    $process.Dispose()
  }
}

function New-W2CPayDockerTestRun {
  [CmdletBinding()]
  param(
    [string]$RunId = ([Guid]::NewGuid().ToString('N').ToLowerInvariant()),
    [ValidateNotNullOrEmpty()][string]$DockerExecutable = 'docker',
    [ValidatePattern('^[a-z0-9][a-z0-9-]{0,30}$')][string]$NamePrefix = 'w2cpay-test'
  )

  Assert-W2CPayDockerTestRunId $RunId
  $createdAt = [DateTimeOffset]::UtcNow
  $ownerLabel = "$($script:OwnerLabelKey)=$($script:OwnerLabelValue)"
  $runLabel = "$($script:RunLabelKey)=$RunId"
  $createdAtLabel = "$($script:CreatedAtLabelKey)=$($createdAt.ToUnixTimeSeconds())"
  return [pscustomobject]@{
    PSTypeName = 'W2CPay.DockerTestRun'
    RunId = $RunId
    CreatedAt = $createdAt
    CreatedAtUnix = $createdAt.ToUnixTimeSeconds()
    OwnerLabel = $ownerLabel
    RunLabel = $runLabel
    CreatedAtLabel = $createdAtLabel
    LabelArgs = @('--label', $ownerLabel, '--label', $runLabel, '--label', $createdAtLabel)
    LabelFilter = @("label=$ownerLabel", "label=$runLabel")
    DockerExecutable = $DockerExecutable
    NamePrefix = $NamePrefix
  }
}

function Assert-W2CPayDockerTestRunContext {
  param([Parameter(Mandatory = $true)]$Run)

  if ($null -eq $Run.RunId -or $null -eq $Run.DockerExecutable -or $null -eq $Run.CreatedAt) {
    throw 'invalid W2CPay Docker test run context'
  }
  Assert-W2CPayDockerTestRunId ([string]$Run.RunId)
  try {
    [void][DateTimeOffset]$Run.CreatedAt
  } catch {
    throw 'invalid W2CPay Docker test run creation timestamp'
  }
}

function Get-W2CPayDockerTestLabelArguments {
  [CmdletBinding()]
  param([Parameter(Mandatory = $true)]$Run)

  Assert-W2CPayDockerTestRunContext $Run
  $runId = [string]$Run.RunId
  $createdAtUnix = ([DateTimeOffset]$Run.CreatedAt).ToUnixTimeSeconds()
  return @(
    '--label', "$($script:OwnerLabelKey)=$($script:OwnerLabelValue)",
    '--label', "$($script:RunLabelKey)=$runId",
    '--label', "$($script:CreatedAtLabelKey)=$createdAtUnix"
  )
}

function New-W2CPayDockerTestResourceName {
  [CmdletBinding()]
  param(
    [Parameter(Mandatory = $true)]$Run,
    [Parameter(Mandatory = $true)][ValidatePattern('^[a-z0-9][a-z0-9-]{0,30}$')][string]$Component
  )

  Assert-W2CPayDockerTestRunContext $Run
  $name = "$($Run.NamePrefix)-$Component-$($Run.RunId.Substring(0, 12))"
  if ($name.Length -gt 63) { throw "Docker test resource name exceeds 63 characters: $name" }
  return $name
}

function Get-W2CPayDockerTestResourceIDs {
  param(
    [Parameter(Mandatory = $true)][ValidateSet('container', 'network', 'volume', 'image')][string]$Kind,
    [AllowNull()][string]$RunId,
    [Parameter(Mandatory = $true)][string]$DockerExecutable,
    [int]$TimeoutSeconds = 30
  )

  $arguments = switch ($Kind) {
    'container' { @('ps', '-aq', '--no-trunc') }
    'network' { @('network', 'ls', '-q', '--no-trunc') }
    'volume' { @('volume', 'ls', '-q') }
    'image' { @('image', 'ls', '-q', '--no-trunc') }
  }
  $arguments += @('--filter', "label=$($script:OwnerLabelKey)=$($script:OwnerLabelValue)")
  if (-not [string]::IsNullOrEmpty($RunId)) {
    Assert-W2CPayDockerTestRunId $RunId
    $arguments += @('--filter', "label=$($script:RunLabelKey)=$RunId")
  }

  $result = Invoke-W2CPayDockerCommand -DockerExecutable $DockerExecutable -Arguments $arguments `
    -TimeoutSeconds $TimeoutSeconds -Context "list W2CPay Docker test $Kind resources"
  return @($result.StdOut -split '\r?\n' | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne '' } | Sort-Object -Unique)
}

function Get-W2CPayDockerTestResourceLabels {
  param(
    [Parameter(Mandatory = $true)][ValidateSet('container', 'network', 'volume', 'image')][string]$Kind,
    [Parameter(Mandatory = $true)][string]$Identity,
    [Parameter(Mandatory = $true)][string]$DockerExecutable,
    [int]$TimeoutSeconds = 30,
    [switch]$AllowNotFound
  )

  $arguments = switch ($Kind) {
    'container' { @('container', 'inspect', '--format', '{{json .Config.Labels}}', $Identity) }
    'network' { @('network', 'inspect', '--format', '{{json .Labels}}', $Identity) }
    'volume' { @('volume', 'inspect', '--format', '{{json .Labels}}', $Identity) }
    'image' { @('image', 'inspect', '--format', '{{json .Config.Labels}}', $Identity) }
  }
  $result = Invoke-W2CPayDockerCommand -DockerExecutable $DockerExecutable -Arguments $arguments `
    -TimeoutSeconds $TimeoutSeconds -AllowedExitCodes @(0, 1) `
    -Context "inspect W2CPay Docker test $Kind $Identity"
  if ($result.ExitCode -ne 0) {
    $detail = ($result.StdErr + "`n" + $result.StdOut).Trim()
    if ($AllowNotFound -and $detail -match '(?i)(no such (container|network|volume|image)|network\s+.+\s+not found)') {
      return $null
    }
    throw "inspect W2CPay Docker test $Kind $Identity failed: $(Get-W2CPayDockerErrorDetail $detail)"
  }
  try {
    $labels = $result.StdOut.Trim() | ConvertFrom-Json -AsHashtable -Depth 8
  } catch {
    throw "Docker $Kind $Identity returned malformed labels"
  }
  if ($null -eq $labels) { return @{} }
  return $labels
}

function Get-W2CPayDockerTestContainerRunning {
  param(
    [Parameter(Mandatory = $true)][string]$Identity,
    [Parameter(Mandatory = $true)][string]$DockerExecutable,
    [int]$TimeoutSeconds = 30,
    [switch]$AllowNotFound
  )

  $result = Invoke-W2CPayDockerCommand -DockerExecutable $DockerExecutable `
    -Arguments @('container', 'inspect', '--format', '{{json .State.Running}}', $Identity) `
    -TimeoutSeconds $TimeoutSeconds -AllowedExitCodes @(0, 1) `
    -Context "inspect W2CPay Docker test container state $Identity"
  if ($result.ExitCode -ne 0) {
    $detail = ($result.StdErr + "`n" + $result.StdOut).Trim()
    if ($AllowNotFound -and $detail -match '(?i)(no such (container|object)|container\s+.+\s+not found)') {
      return $null
    }
    throw "inspect W2CPay Docker test container state $Identity failed: $(Get-W2CPayDockerErrorDetail $detail)"
  }

  switch -CaseSensitive ($result.StdOut.Trim()) {
    'true' { return $true }
    'false' { return $false }
    default { throw "Docker container $Identity returned malformed running state" }
  }
}

function Assert-W2CPayDockerTestResourceOwnership {
  param(
    [Parameter(Mandatory = $true)][ValidateSet('container', 'network', 'volume', 'image')][string]$Kind,
    [Parameter(Mandatory = $true)][string]$Identity,
    [Parameter(Mandatory = $true)][string]$RunId,
    [Parameter(Mandatory = $true)][string]$DockerExecutable,
    [int]$TimeoutSeconds = 30
  )

  $labels = Get-W2CPayDockerTestResourceLabels -Kind $Kind -Identity $Identity `
    -DockerExecutable $DockerExecutable -TimeoutSeconds $TimeoutSeconds -AllowNotFound
  if ($null -eq $labels) { return $false }
  if (-not $labels.ContainsKey($script:OwnerLabelKey) -or
      [string]$labels[$script:OwnerLabelKey] -cne $script:OwnerLabelValue -or
      -not $labels.ContainsKey($script:RunLabelKey) -or
      [string]$labels[$script:RunLabelKey] -cne $RunId) {
    throw "refusing to remove Docker $Kind $Identity because its ownership labels do not match run $RunId"
  }
  return $true
}

function Get-W2CPayDockerTestResources {
  [CmdletBinding()]
  param(
    [AllowNull()][string]$RunId,
    [ValidateNotNullOrEmpty()][string]$DockerExecutable = 'docker',
    [ValidateRange(1, 120)][int]$TimeoutSeconds = 30
  )

  if (-not [string]::IsNullOrEmpty($RunId)) { Assert-W2CPayDockerTestRunId $RunId }
  foreach ($kind in @('container', 'network', 'volume', 'image')) {
    $identities = @(Get-W2CPayDockerTestResourceIDs -Kind $kind -RunId $RunId `
      -DockerExecutable $DockerExecutable -TimeoutSeconds $TimeoutSeconds)
    foreach ($identity in $identities) {
      $labels = Get-W2CPayDockerTestResourceLabels -Kind $kind -Identity $identity `
        -DockerExecutable $DockerExecutable -TimeoutSeconds $TimeoutSeconds -AllowNotFound
      if ($null -eq $labels) { continue }
      $running = $false
      if ($kind -ceq 'container') {
        $running = Get-W2CPayDockerTestContainerRunning -Identity $identity `
          -DockerExecutable $DockerExecutable -TimeoutSeconds $TimeoutSeconds -AllowNotFound
        if ($null -eq $running) { continue }
      }
      [pscustomobject]@{
        Kind = $kind
        Identity = $identity
        RunId = if ($labels.ContainsKey($script:RunLabelKey)) { [string]$labels[$script:RunLabelKey] } else { $null }
        CreatedAtUnix = if ($labels.ContainsKey($script:CreatedAtLabelKey)) { [string]$labels[$script:CreatedAtLabelKey] } else { $null }
        Running = [bool]$running
        Labels = $labels
      }
    }
  }
}

function Assert-W2CPayDockerTestNoResidue {
  [CmdletBinding()]
  param(
    [Parameter(Mandatory = $true)][string]$RunId,
    [ValidateNotNullOrEmpty()][string]$DockerExecutable = 'docker',
    [ValidateRange(1, 120)][int]$TimeoutSeconds = 30
  )

  Assert-W2CPayDockerTestRunId $RunId
  $residue = [Collections.Generic.List[string]]::new()
  foreach ($kind in @('container', 'network', 'volume', 'image')) {
    $identities = @(Get-W2CPayDockerTestResourceIDs -Kind $kind -RunId $RunId `
      -DockerExecutable $DockerExecutable -TimeoutSeconds $TimeoutSeconds)
    foreach ($identity in $identities) { [void]$residue.Add("${kind}:$identity") }
  }
  if ($residue.Count -ne 0) {
    throw "W2CPay Docker test run $RunId left resources: $($residue -join ', ')"
  }
}

function Invoke-W2CPayDockerTestCleanup {
  [CmdletBinding()]
  param(
    [Parameter(Mandatory = $true)][string]$RunId,
    [ValidateNotNullOrEmpty()][string]$DockerExecutable = 'docker',
    [ValidateRange(3, 20)][int]$MaxAttempts = 12,
    [ValidateRange(50, 5000)][int]$InitialDelayMilliseconds = 250,
    [ValidateRange(1, 120)][int]$CommandTimeoutSeconds = 30
  )

  Assert-W2CPayDockerTestRunId $RunId
  $consecutiveEmptySnapshots = 0
  $lastErrors = [Collections.Generic.Dictionary[string, string]]::new([StringComparer]::Ordinal)
  $lastRemaining = @()
  $snapshotComplete = $false
  foreach ($attempt in 1..$MaxAttempts) {
    $containers = $null
    try {
      $containers = @(Get-W2CPayDockerTestResourceIDs -Kind container -RunId $RunId `
        -DockerExecutable $DockerExecutable -TimeoutSeconds $CommandTimeoutSeconds)
      [void]$lastErrors.Remove('inventory:container')
    } catch {
      $lastErrors['inventory:container'] = "attempt=$attempt; $(Get-W2CPayDockerErrorDetail $_.Exception.Message)"
    }

    if ($null -ne $containers) {
      foreach ($identity in $containers) {
        $resourceKey = "container:$identity"
        try {
          $owned = Assert-W2CPayDockerTestResourceOwnership -Kind container -Identity $identity -RunId $RunId `
            -DockerExecutable $DockerExecutable -TimeoutSeconds $CommandTimeoutSeconds
          if ($owned) {
            [void](Invoke-W2CPayDockerCommand -DockerExecutable $DockerExecutable `
              -Arguments @('rm', '-f', '-v', $identity) -AllowedExitCodes @(0) `
              -TimeoutSeconds $CommandTimeoutSeconds -Context "remove W2CPay Docker test container $identity")
          }
          [void]$lastErrors.Remove($resourceKey)
        } catch {
          $lastErrors[$resourceKey] = "attempt=$attempt; $(Get-W2CPayDockerErrorDetail $_.Exception.Message)"
        }
      }
    }

    $containersAfterRemoval = $null
    try {
      $containersAfterRemoval = @(Get-W2CPayDockerTestResourceIDs -Kind container -RunId $RunId `
        -DockerExecutable $DockerExecutable -TimeoutSeconds $CommandTimeoutSeconds)
      [void]$lastErrors.Remove('inventory:container')
    } catch {
      $lastErrors['inventory:container'] = "attempt=$attempt; $(Get-W2CPayDockerErrorDetail $_.Exception.Message)"
    }

    if ($null -ne $containersAfterRemoval -and $containersAfterRemoval.Count -eq 0) {
      foreach ($kind in @('network', 'volume', 'image')) {
        $identities = $null
        try {
          $identities = @(Get-W2CPayDockerTestResourceIDs -Kind $kind -RunId $RunId `
            -DockerExecutable $DockerExecutable -TimeoutSeconds $CommandTimeoutSeconds)
          [void]$lastErrors.Remove("inventory:$kind")
        } catch {
          $lastErrors["inventory:$kind"] = "attempt=$attempt; $(Get-W2CPayDockerErrorDetail $_.Exception.Message)"
        }
        if ($null -eq $identities) { continue }
        foreach ($identity in $identities) {
          $resourceKey = "${kind}:$identity"
          try {
            $owned = Assert-W2CPayDockerTestResourceOwnership -Kind $kind -Identity $identity -RunId $RunId `
              -DockerExecutable $DockerExecutable -TimeoutSeconds $CommandTimeoutSeconds
            if ($owned) {
              $removeArguments = switch ($kind) {
                'network' { @('network', 'rm', $identity) }
                'volume' { @('volume', 'rm', '-f', $identity) }
                'image' { @('image', 'rm', '-f', $identity) }
              }
              [void](Invoke-W2CPayDockerCommand -DockerExecutable $DockerExecutable `
                -Arguments $removeArguments -AllowedExitCodes @(0) `
                -TimeoutSeconds $CommandTimeoutSeconds -Context "remove W2CPay Docker test $kind $identity")
            }
            [void]$lastErrors.Remove($resourceKey)
          } catch {
            $lastErrors[$resourceKey] = "attempt=$attempt; $(Get-W2CPayDockerErrorDetail $_.Exception.Message)"
          }
        }
      }
    }

    $snapshotComplete = $true
    $remaining = [Collections.Generic.List[string]]::new()
    foreach ($kind in @('container', 'network', 'volume', 'image')) {
      try {
        $identities = @(Get-W2CPayDockerTestResourceIDs -Kind $kind -RunId $RunId `
          -DockerExecutable $DockerExecutable -TimeoutSeconds $CommandTimeoutSeconds)
        [void]$lastErrors.Remove("inventory:$kind")
        foreach ($identity in $identities) { [void]$remaining.Add("${kind}:$identity") }
      } catch {
        $snapshotComplete = $false
        $lastErrors["inventory:$kind"] = "attempt=$attempt; $(Get-W2CPayDockerErrorDetail $_.Exception.Message)"
      }
    }
    $lastRemaining = @($remaining)

    $remainingSet = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($resourceKey in $lastRemaining) {
      [void]$remainingSet.Add($resourceKey)
      if (-not $lastErrors.ContainsKey($resourceKey)) {
        $lastErrors[$resourceKey] = "attempt=$attempt; resource remained after a cleanup request without a Docker error"
      }
    }
    foreach ($resourceKey in @($lastErrors.Keys)) {
      if (-not $resourceKey.StartsWith('inventory:', [StringComparison]::Ordinal) -and
          -not $remainingSet.Contains($resourceKey)) {
        [void]$lastErrors.Remove($resourceKey)
      }
    }

    if ($snapshotComplete -and $lastRemaining.Count -eq 0) {
      $consecutiveEmptySnapshots++
      if ($consecutiveEmptySnapshots -ge 3) { return }
    } else {
      $consecutiveEmptySnapshots = 0
    }
    if ($attempt -lt $MaxAttempts) {
      $delay = if ($snapshotComplete -and $lastRemaining.Count -eq 0) {
        [Math]::Max(750, $InitialDelayMilliseconds)
      } else {
        [Math]::Min(5000, $InitialDelayMilliseconds * $attempt)
      }
      Start-Sleep -Milliseconds $delay
    }
  }

  $remainingDiagnostic = if ($snapshotComplete) {
    if ($lastRemaining.Count -eq 0) { 'none' } else { $lastRemaining -join ', ' }
  } else {
    if ($lastRemaining.Count -eq 0) { 'unknown_due_to_inventory_errors' } else { ($lastRemaining -join ', ') + ', plus inventory-unavailable kinds' }
  }
  $errorDiagnostic = @(
    $lastErrors.GetEnumerator() |
      Sort-Object Key |
      ForEach-Object { "[$($_.Key)] $($_.Value)" }
  ) -join '; '
  if ([string]::IsNullOrEmpty($errorDiagnostic)) { $errorDiagnostic = 'none' }
  throw "W2CPay Docker test run $RunId cleanup failed after $MaxAttempts attempts; consecutive_empty_snapshots=$consecutiveEmptySnapshots; remaining=$remainingDiagnostic; last_errors=$errorDiagnostic"
}

function Invoke-W2CPayDockerTestScope {
  [CmdletBinding()]
  param(
    [Parameter(Mandatory = $true)][scriptblock]$Body,
    [ValidateNotNullOrEmpty()][string]$DockerExecutable = 'docker',
    [ValidatePattern('^[a-z0-9][a-z0-9-]{0,30}$')][string]$NamePrefix = 'w2cpay-test'
  )

  $run = New-W2CPayDockerTestRun -DockerExecutable $DockerExecutable -NamePrefix $NamePrefix
  $runError = $null
  $cleanupError = $null
  try {
    & $Body $run
  } catch {
    $runError = $_
  } finally {
    try {
      Invoke-W2CPayDockerTestCleanup -RunId $run.RunId -DockerExecutable $run.DockerExecutable
      Assert-W2CPayDockerTestNoResidue -RunId $run.RunId -DockerExecutable $run.DockerExecutable
    } catch {
      $cleanupError = $_
    }
  }

  if ($null -ne $runError -and $null -ne $cleanupError) {
    throw "Docker test failed: $($runError.Exception.Message); cleanup also failed: $($cleanupError.Exception.Message)"
  }
  if ($null -ne $runError) { throw $runError }
  if ($null -ne $cleanupError) { throw $cleanupError }
}

function New-W2CTestRun {
  [CmdletBinding()]
  param(
    [string]$RunId = ([Guid]::NewGuid().ToString('N').ToLowerInvariant()),
    [ValidateNotNullOrEmpty()][string]$DockerExecutable = 'docker',
    [ValidatePattern('^[a-z0-9][a-z0-9-]{0,30}$')][string]$NamePrefix = 'w2cpay-test'
  )

  return New-W2CPayDockerTestRun -RunId $RunId -DockerExecutable $DockerExecutable -NamePrefix $NamePrefix
}

function Invoke-W2CDocker {
  [CmdletBinding()]
  param(
    [Parameter(Mandatory = $true)][ValidateNotNullOrEmpty()][string[]]$Arguments,
    [ValidateRange(1, 600)][int]$TimeoutSeconds = 30,
    [ValidateNotNullOrEmpty()][string]$DockerExecutable = 'docker',
    [int[]]$AllowedExitCodes = @(0),
    [ValidateNotNullOrEmpty()][string]$Context = 'Docker command'
  )

  return Invoke-W2CPayDockerCommand -Arguments $Arguments -TimeoutSeconds $TimeoutSeconds `
    -DockerExecutable $DockerExecutable -AllowedExitCodes $AllowedExitCodes -Context $Context
}

function Remove-W2CTestRunResources {
  [CmdletBinding()]
  param(
    [Parameter(Mandatory = $true, ParameterSetName = 'ByRun')][object]$Run,
    [Parameter(Mandatory = $true, ParameterSetName = 'ById')][string]$RunId,
    [Parameter(ParameterSetName = 'ById')][ValidateNotNullOrEmpty()][string]$DockerExecutable = 'docker',
    [ValidateRange(3, 20)][int]$MaxAttempts = 12,
    [ValidateRange(50, 5000)][int]$InitialDelayMilliseconds = 250,
    [ValidateRange(1, 120)][int]$CommandTimeoutSeconds = 30
  )

  if ($PSCmdlet.ParameterSetName -ceq 'ByRun') {
    Assert-W2CPayDockerTestRunContext $Run
    $RunId = [string]$Run.RunId
    $DockerExecutable = [string]$Run.DockerExecutable
  }
  Invoke-W2CPayDockerTestCleanup -RunId $RunId -DockerExecutable $DockerExecutable `
    -MaxAttempts $MaxAttempts -InitialDelayMilliseconds $InitialDelayMilliseconds `
    -CommandTimeoutSeconds $CommandTimeoutSeconds
}

function Assert-NoW2CTestRunResidue {
  [CmdletBinding()]
  param(
    [Parameter(Mandatory = $true, ParameterSetName = 'ByRun')][object]$Run,
    [Parameter(Mandatory = $true, ParameterSetName = 'ById')][string]$RunId,
    [Parameter(ParameterSetName = 'ById')][ValidateNotNullOrEmpty()][string]$DockerExecutable = 'docker',
    [ValidateRange(1, 120)][int]$TimeoutSeconds = 30
  )

  if ($PSCmdlet.ParameterSetName -ceq 'ByRun') {
    Assert-W2CPayDockerTestRunContext $Run
    $RunId = [string]$Run.RunId
    $DockerExecutable = [string]$Run.DockerExecutable
  }
  Assert-W2CPayDockerTestNoResidue -RunId $RunId -DockerExecutable $DockerExecutable -TimeoutSeconds $TimeoutSeconds
}

function Remove-W2CStaleTestResources {
  [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
  param(
    [ValidateRange(5, 525600)][int]$MinimumAgeMinutes = 1440,
    [AllowNull()][string]$RunId,
    [switch]$IncludeUndated,
    [switch]$IncludeRunningRuns,
    [switch]$Apply,
    [ValidateNotNullOrEmpty()][string]$DockerExecutable = 'docker'
  )

  $resources = @(Get-W2CPayDockerTestResources -RunId $RunId -DockerExecutable $DockerExecutable)
  $now = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
  $cutoff = $now - ($MinimumAgeMinutes * 60L)
  foreach ($group in @($resources | Group-Object RunId)) {
    $candidateRunId = [string]$group.Name
    if ($candidateRunId -cnotmatch $script:RunIdPattern) {
      [pscustomobject]@{ RunId = $candidateRunId; Action = 'SKIPPED'; Reason = 'missing_or_invalid_run_label'; Resources = $group.Count }
      continue
    }

    $runningContainers = @(
      foreach ($resource in $group.Group) {
        if ([string]$resource.Kind -cne 'container') { continue }
        $runningProperty = $resource.PSObject.Properties['Running']
        if ($null -ne $runningProperty -and $runningProperty.Value -is [bool] -and $runningProperty.Value) {
          $resource
        }
      }
    )
    if ($runningContainers.Count -gt 0 -and -not $IncludeRunningRuns) {
      [pscustomobject]@{
        RunId = $candidateRunId
        Action = 'SKIPPED'
        Reason = 'active_running_container'
        Resources = $group.Count
        RunningContainers = $runningContainers.Count
      }
      continue
    }

    $timestamps = [Collections.Generic.List[long]]::new()
    $undated = $false
    foreach ($resource in $group.Group) {
      $parsed = 0L
      if ([string]::IsNullOrWhiteSpace([string]$resource.CreatedAtUnix) -or
          -not [long]::TryParse([string]$resource.CreatedAtUnix, [ref]$parsed)) {
        $undated = $true
      } else {
        [void]$timestamps.Add($parsed)
      }
    }
    if ($undated -and -not $IncludeUndated) {
      [pscustomobject]@{ RunId = $candidateRunId; Action = 'SKIPPED'; Reason = 'undated_requires_IncludeUndated'; Resources = $group.Count }
      continue
    }

    # The youngest resource protects the whole run from stale collection.
    $youngest = if ($timestamps.Count -gt 0) { [long](($timestamps | Measure-Object -Maximum).Maximum) } else { 0L }
    if ($youngest -gt $cutoff) { continue }
    $ageMinutes = if ($youngest -eq 0) { $null } else { [long][Math]::Floor(($now - $youngest) / 60) }
    $summary = [ordered]@{
      RunId = $candidateRunId
      Action = if ($Apply) { 'REMOVE' } else { 'DRY_RUN' }
      Reason = if ($youngest -eq 0) { 'explicitly_included_undated' } else { 'older_than_cutoff' }
      AgeMinutes = $ageMinutes
      Containers = @($group.Group | Where-Object Kind -eq 'container').Count
      Networks = @($group.Group | Where-Object Kind -eq 'network').Count
      Volumes = @($group.Group | Where-Object Kind -eq 'volume').Count
      Images = @($group.Group | Where-Object Kind -eq 'image').Count
      RunningContainers = $runningContainers.Count
    }
    if ($Apply -and $PSCmdlet.ShouldProcess("W2CPay Docker test run $candidateRunId", 'remove exact-label containers, networks, volumes, and images')) {
      Invoke-W2CPayDockerTestCleanup -RunId $candidateRunId -DockerExecutable $DockerExecutable
      Assert-W2CPayDockerTestNoResidue -RunId $candidateRunId -DockerExecutable $DockerExecutable
      $summary.Action = 'REMOVED'
    }
    [pscustomobject]$summary
  }
}

Export-ModuleMember -Function @(
  'New-W2CTestRun',
  'Invoke-W2CDocker',
  'Remove-W2CTestRunResources',
  'Assert-NoW2CTestRunResidue',
  'Remove-W2CStaleTestResources',
  'New-W2CPayDockerTestRun',
  'Get-W2CPayDockerTestLabelArguments',
  'New-W2CPayDockerTestResourceName',
  'Invoke-W2CPayDockerCommand',
  'Get-W2CPayDockerTestResources',
  'Invoke-W2CPayDockerTestCleanup',
  'Assert-W2CPayDockerTestNoResidue',
  'Invoke-W2CPayDockerTestScope'
)
