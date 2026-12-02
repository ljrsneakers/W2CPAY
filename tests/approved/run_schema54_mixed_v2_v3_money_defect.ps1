[CmdletBinding()]
param(
  [Parameter(Mandatory = $true)]
  [ValidatePattern('^[a-f0-9]{32}$')]
  [string]$RunId
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$root = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$reproducedJSON = '{"status":"BLOCKED","code":"SCHEMA54_V2_EXACT_OUTBOX_BINDING_DRIFT_REPRODUCED","wiring":"UNWIRED","production_readiness":"NOT_PRODUCTION_READY"}'
$testFailedJSON = '{"status":"BLOCKED","code":"SCHEMA54_V2_EXACT_OUTBOX_BINDING_DRIFT_EVIDENCE_TEST_FAILED","wiring":"UNWIRED","production_readiness":"NOT_PRODUCTION_READY"}'
$cleanupFailedJSON = '{"status":"BLOCKED","code":"SCHEMA54_V2_EXACT_OUTBOX_BINDING_DRIFT_EVIDENCE_CLEANUP_FAILED","wiring":"UNWIRED","production_readiness":"NOT_PRODUCTION_READY"}'
$markerPrefix = 'M56_G1_RESULT|'
$markerABI = 'schema54_mixed_v2_v3_money_defect_blocked_by_v2_outbox_binding_v1'
$labelKey = 'w2cpay.m56.g1.mixed-money-defect'
$label = "$labelKey=$RunId"
$ownerLabelKey = 'w2cpay.m56.g1.mixed-money-defect.owner'
$ownerToken = [Guid]::NewGuid().ToString('N')
$ownerLabel = "$ownerLabelKey=$ownerToken"
$testOwnerLabelKey = 'w2cpay.test'
$testOwnerLabelValue = 'true'
$testOwnerLabel = "$testOwnerLabelKey=$testOwnerLabelValue"
$testRunLabelKey = 'w2cpay.test.run'
$testRunLabel = "$testRunLabelKey=$RunId"
$testCreatedAtLabelKey = 'w2cpay.test.created-at'
$testCreatedAtUnix = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
$testCreatedAtLabel = "$testCreatedAtLabelKey=$testCreatedAtUnix"
$postgresTag = 'postgres:16.14-alpine3.23'
$postgresRepository = 'postgres'
$builderTag = 'golang:1.26.5-bookworm'
$builderRepository = 'golang'
$toolsImage = "w2cpay-m56-g1-tools:$RunId"
$database = 'w2cpay_m56_g1'
$publicPassword = 'M56G1TestOnlySchema54Password2026'
$temporaryBase = [IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd('\')
$lockRoot = Join-Path $temporaryBase "w2cpay-m56-g1-lock-$RunId"
$evidenceRoot = Join-Path $temporaryBase "w2cpay-m56-g1-evidence-$RunId"
$buildRoot = Join-Path $temporaryBase "w2cpay-m56-g1-build-$RunId"
$evidenceMigrations = Join-Path $evidenceRoot 'migrations'
$evidenceSQL = Join-Path $evidenceRoot 'sql'
$evidenceRunner = Join-Path $evidenceRoot 'run_schema54_mixed_v2_v3_money_defect.ps1'
$evidenceManifest = Join-Path $evidenceRoot 'evidence-manifest.tsv'
$buildManifest = Join-Path $buildRoot 'build-manifest.tsv'
$inlineDockerfile = Join-Path $buildRoot 'Dockerfile.m56-g1-tools'
$workspaceRunner = $PSCommandPath
$workspaceSQL049 = Join-Path $root 'tests\sql\049_production_activation_attestation.sql'
$workspaceSQL071 = Join-Path $root 'tests\sql\071_m55_authoritative_full_funding_fixture.sql'
$workspaceSQL087 = Join-Path $root 'tests\sql\087_m56_schema54_mixed_v2_v3_money_defect.sql'
$script:evidenceFingerprint = $null
$script:evidenceFileCount = 0
$script:buildFingerprint = $null
$script:buildFileCount = 0
$script:toolsImageID = $null
$script:runLockOwned = $false
$script:cleanupAuthorized = $false
$script:evidenceRootCreated = $false
$script:buildRootCreated = $false
$script:trackedContainers = [Collections.Generic.List[object]]::new()
$script:trackedNetworks = [Collections.Generic.List[object]]::new()
$script:trackedVolumes = [Collections.Generic.List[object]]::new()
$script:diagnostics = [Collections.Generic.List[string]]::new()
$exitCode = 4

function Write-Stage([string]$Name) {
  [Console]::Error.WriteLine("stage=$Name")
  [Console]::Error.Flush()
}

function Add-Diagnostic([string]$Message) {
  if ([string]::IsNullOrWhiteSpace($Message)) { return }
  $clean = ($Message -replace '[\r\n]+', ' ').Trim()
  $clean = $clean.Replace($publicPassword, '[REDACTED]')
  $clean = [regex]::Replace(
    $clean,
    'postgres(?:ql)?://[^\s@]+@',
    'postgres://[REDACTED]@',
    [Text.RegularExpressions.RegexOptions]::IgnoreCase
  )
  if ($clean.Length -gt 1024) { $clean = $clean.Substring(0, 1024) }
  [void]$script:diagnostics.Add($clean)
}

function Get-LowerSHA256([string]$Path) {
  if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
    throw "required file missing: $Path"
  }
  return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

function Get-UTF8SHA256([string]$Text) {
  $sha = [Security.Cryptography.SHA256]::Create()
  try {
    $bytes = [Text.UTF8Encoding]::new($false, $true).GetBytes($Text)
    return [Convert]::ToHexString($sha.ComputeHash($bytes)).ToLowerInvariant()
  } finally {
    $sha.Dispose()
  }
}

function Assert-RegularNonLink([string]$Path, [string]$Context) {
  if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
    throw "$Context is missing"
  }
  $item = Get-Item -LiteralPath $Path -Force
  if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
    throw "$Context must not be a link/reparse point"
  }
}

function Invoke-ProcessBounded {
  param(
    [Parameter(Mandatory = $true)][string]$FileName,
    [Parameter(Mandatory = $true)][string[]]$Arguments,
    [Parameter(Mandatory = $true)][int]$TimeoutSeconds,
    [AllowNull()][string]$InputText = $null
  )
  $startInfo = [Diagnostics.ProcessStartInfo]::new()
  $startInfo.FileName = $FileName
  $startInfo.UseShellExecute = $false
  $startInfo.CreateNoWindow = $true
  $startInfo.RedirectStandardOutput = $true
  $startInfo.RedirectStandardError = $true
  $startInfo.StandardOutputEncoding = [Text.UTF8Encoding]::new($false, $true)
  $startInfo.StandardErrorEncoding = [Text.UTF8Encoding]::new($false, $true)
  if ($null -ne $InputText) {
    $startInfo.RedirectStandardInput = $true
    $startInfo.StandardInputEncoding = [Text.UTF8Encoding]::new($false, $true)
  }
  foreach ($argument in $Arguments) { [void]$startInfo.ArgumentList.Add($argument) }
  $native = [Diagnostics.Process]::new()
  $native.StartInfo = $startInfo
  try {
    if (-not $native.Start()) { throw "failed to start $FileName" }
    $stdoutTask = $native.StandardOutput.ReadToEndAsync()
    $stderrTask = $native.StandardError.ReadToEndAsync()
    if ($null -ne $InputText) {
      $native.StandardInput.Write($InputText)
      $native.StandardInput.Close()
    }
    if (-not $native.WaitForExit($TimeoutSeconds * 1000)) {
      try { $native.Kill($true) } catch { }
      if (-not $native.WaitForExit(30000)) {
        throw "$FileName did not exit after process-tree kill"
      }
      throw "$FileName exceeded ${TimeoutSeconds}s"
    }
    return [pscustomobject]@{
      ExitCode = $native.ExitCode
      Stdout = $stdoutTask.GetAwaiter().GetResult()
      Stderr = $stderrTask.GetAwaiter().GetResult()
    }
  } finally {
    $native.Dispose()
  }
}

function Invoke-Docker(
  [string[]]$Arguments,
  [int]$TimeoutSeconds = 30,
  [AllowNull()][string]$InputText = $null
) {
  return Invoke-ProcessBounded -FileName 'docker' -Arguments $Arguments `
    -TimeoutSeconds $TimeoutSeconds -InputText $InputText
}

function Assert-ExitZero($Result, [string]$Context) {
  if ($null -eq $Result -or $Result.ExitCode -ne 0) {
    $code = if ($null -eq $Result) { 'NO_RESULT' } else { [string]$Result.ExitCode }
    $detail = if ($null -eq $Result) { '' } else { $Result.Stderr.Trim() }
    throw "$Context failed exit=$code $detail"
  }
}

function Get-DockerIDs([string[]]$Arguments, [string]$Context) {
  $result = Invoke-Docker -Arguments $Arguments -TimeoutSeconds 30
  Assert-ExitZero $result $Context
  return @(($result.Stdout -split "`n") | ForEach-Object { $_.Trim() } | Where-Object { $_ })
}

function Get-SingleDockerInspectObject([string[]]$Arguments, [string]$Context) {
  $result = Invoke-Docker -Arguments $Arguments -TimeoutSeconds 30
  Assert-ExitZero $result $Context
  if ($result.Stderr.Length -ne 0) { throw "$Context produced stderr" }
  try { $objects = @($result.Stdout | ConvertFrom-Json) } catch {
    throw "$Context returned invalid JSON"
  }
  if ($objects.Count -ne 1 -or $null -eq $objects[0]) {
    throw "$Context did not return exactly one object"
  }
  return $objects[0]
}

function Get-DockerLabelValue($Labels, [string]$Key) {
  if ($null -eq $Labels) { return $null }
  $property = $Labels.PSObject.Properties[$Key]
  if ($null -eq $property -or $null -eq $property.Value) { return $null }
  return [string]$property.Value
}

function Assert-OwnerLabels($Labels, [string]$Context) {
  if ((Get-DockerLabelValue $Labels $labelKey) -cne $RunId -or
      (Get-DockerLabelValue $Labels $ownerLabelKey) -cne $ownerToken -or
      (Get-DockerLabelValue $Labels $testOwnerLabelKey) -cne $testOwnerLabelValue -or
      (Get-DockerLabelValue $Labels $testRunLabelKey) -cne $RunId -or
      (Get-DockerLabelValue $Labels $testCreatedAtLabelKey) -cne [string]$testCreatedAtUnix) {
    throw "$Context ownership labels do not belong to this process"
  }
}

function Get-ClusterNames([int]$ClusterIndex) {
  if ($ClusterIndex -notin @(1, 2)) { throw 'cluster index must be 1 or 2' }
  $suffix = if ($ClusterIndex -eq 1) { 'a' } else { 'b' }
  return [pscustomobject]@{
    Network = "w2cpay-m56-g1-net-$suffix-$RunId"
    Volume = "w2cpay-m56-g1-pg-$suffix-$RunId"
    Postgres = "w2cpay-m56-g1-postgres-$suffix-$RunId"
    Migrate = "w2cpay-m56-g1-migrate-$suffix-$RunId"
  }
}

function Get-ExpectedContainerNames {
  $names = [Collections.Generic.List[string]]::new()
  foreach ($clusterIndex in 1..2) {
    $cluster = Get-ClusterNames $clusterIndex
    [void]$names.Add($cluster.Postgres)
    [void]$names.Add($cluster.Migrate)
  }
  [void]$names.Add("w2cpay-m56-g1-builder-$RunId")
  return $names.ToArray()
}

function Get-ExactNamedObjects {
  param(
    [Parameter(Mandatory = $true)][string[]]$Arguments,
    [Parameter(Mandatory = $true)][string[]]$ExpectedNames,
    [Parameter(Mandatory = $true)][string]$Context
  )
  $expected = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
  foreach ($name in $ExpectedNames) { [void]$expected.Add($name) }
  $result = Invoke-Docker -Arguments $Arguments -TimeoutSeconds 30
  Assert-ExitZero $result $Context
  $matches = [Collections.Generic.List[object]]::new()
  foreach ($rawLine in ($result.Stdout -split "`n")) {
    $line = $rawLine.TrimEnd("`r")
    if (-not $line) { continue }
    $separator = $line.IndexOf('|')
    if ($separator -le 0 -or $separator -ne $line.LastIndexOf('|') -or
        $separator -eq ($line.Length - 1)) {
      throw "$Context returned malformed identity/name row"
    }
    $identity = $line.Substring(0, $separator)
    $name = $line.Substring($separator + 1)
    if ($expected.Contains($name)) {
      [void]$matches.Add([pscustomobject]@{ Identity = $identity; Name = $name })
    }
  }
  return $matches.ToArray()
}

function Assert-NoExactResources {
  $expectedNetworks = @((Get-ClusterNames 1).Network, (Get-ClusterNames 2).Network)
  $expectedVolumes = @((Get-ClusterNames 1).Volume, (Get-ClusterNames 2).Volume)
  $left = [Collections.Generic.List[string]]::new()
  foreach ($value in Get-DockerIDs @('ps', '-aq', '--filter', "label=$label") 'list labeled containers') {
    [void]$left.Add("container-label:$value")
  }
  foreach ($value in Get-DockerIDs @('network', 'ls', '-q', '--filter', "label=$label") 'list labeled networks') {
    [void]$left.Add("network-label:$value")
  }
  foreach ($value in Get-DockerIDs @('volume', 'ls', '-q', '--filter', "label=$label") 'list labeled volumes') {
    [void]$left.Add("volume-label:$value")
  }
  foreach ($value in Get-DockerIDs @('image', 'ls', '-q', '--filter', "label=$label") 'list labeled images') {
    [void]$left.Add("image-label:$value")
  }
  foreach ($value in Get-DockerIDs @('image', 'ls', '-q', $toolsImage) 'list tools tag') {
    [void]$left.Add("image-tag:$value")
  }
  foreach ($match in Get-ExactNamedObjects `
      -Arguments @('ps', '-a', '--no-trunc', '--format', '{{.ID}}|{{.Names}}') `
      -ExpectedNames (Get-ExpectedContainerNames) -Context 'list exact containers') {
    [void]$left.Add("container-name:$($match.Identity)@$($match.Name)")
  }
  foreach ($match in Get-ExactNamedObjects `
      -Arguments @('network', 'ls', '--no-trunc', '--format', '{{.ID}}|{{.Name}}') `
      -ExpectedNames $expectedNetworks -Context 'list exact networks') {
    [void]$left.Add("network-name:$($match.Identity)@$($match.Name)")
  }
  foreach ($match in Get-ExactNamedObjects `
      -Arguments @('volume', 'ls', '--format', '{{.Name}}|{{.Name}}') `
      -ExpectedNames $expectedVolumes -Context 'list exact volumes') {
    [void]$left.Add("volume-name:$($match.Name)")
  }
  if ($left.Count -ne 0) { throw "Docker residue/pre-existing resources: $($left -join ',')" }
}

function Acquire-RunLock {
  [void](New-Item -ItemType Directory -Path $lockRoot -ErrorAction Stop)
  $script:runLockOwned = $true
}

function Assert-ContainerIdentity([string]$Identity, [string]$ExpectedName) {
  if ($Identity -notmatch '^[a-f0-9]{64}$') { throw "$ExpectedName container ID is invalid" }
  $object = Get-SingleDockerInspectObject @('container', 'inspect', $Identity) "inspect $ExpectedName"
  if ([string]$object.Id -cne $Identity -or [string]$object.Name -cne "/$ExpectedName") {
    throw "$ExpectedName container identity/name mismatch"
  }
  Assert-OwnerLabels $object.Config.Labels $ExpectedName
}

function Assert-NetworkIdentity([string]$Identity, [string]$ExpectedName) {
  if ($Identity -notmatch '^[a-f0-9]{64}$') { throw "$ExpectedName network ID is invalid" }
  $object = Get-SingleDockerInspectObject @('network', 'inspect', $Identity) "inspect $ExpectedName"
  if ([string]$object.Id -cne $Identity -or [string]$object.Name -cne $ExpectedName -or
      $object.Internal -ne $true) {
    throw "$ExpectedName network identity/name/internal mismatch"
  }
  Assert-OwnerLabels $object.Labels $ExpectedName
}

function Assert-VolumeIdentity([string]$ExpectedName) {
  $object = Get-SingleDockerInspectObject @('volume', 'inspect', $ExpectedName) "inspect $ExpectedName"
  if ([string]$object.Name -cne $ExpectedName) { throw "$ExpectedName volume name mismatch" }
  Assert-OwnerLabels $object.Labels $ExpectedName
}

function Assert-ToolsImageIdentity([string]$Identity) {
  if ($Identity -notmatch '^sha256:[a-f0-9]{64}$') { throw 'tools image ID is invalid' }
  $object = Get-SingleDockerInspectObject @('image', 'inspect', $Identity) 'inspect tools image'
  $repoTags = @($object.RepoTags)
  if ([string]$object.Id -cne $Identity -or $repoTags.Count -ne 1 -or
      $repoTags[0] -cne $toolsImage) {
    throw 'tools image identity/tag mismatch'
  }
  Assert-OwnerLabels $object.Config.Labels 'tools image'
}

function Test-IdentityPresent([string[]]$Arguments, [string]$Identity, [string]$Context) {
  return @(Get-DockerIDs $Arguments $Context | Where-Object { $_ -ceq $Identity }).Count -ne 0
}

function Remove-OwnedExactContainers {
  $matches = @(Get-ExactNamedObjects `
      -Arguments @('ps', '-a', '--no-trunc', '--format', '{{.ID}}|{{.Names}}') `
      -ExpectedNames (Get-ExpectedContainerNames) -Context 'list cleanup exact containers')
  foreach ($match in $matches) {
    Assert-ContainerIdentity $match.Identity $match.Name
    $result = Invoke-Docker @('rm', '-f', '-v', $match.Identity) 60
    Assert-ExitZero $result "remove exact container $($match.Name)"
  }
}

function Remove-OwnedExactNetworks {
  $expectedNetworks = @((Get-ClusterNames 1).Network, (Get-ClusterNames 2).Network)
  $matches = @(Get-ExactNamedObjects `
      -Arguments @('network', 'ls', '--no-trunc', '--format', '{{.ID}}|{{.Name}}') `
      -ExpectedNames $expectedNetworks -Context 'list cleanup exact networks')
  foreach ($match in $matches) {
    Assert-NetworkIdentity $match.Identity $match.Name
    $result = Invoke-Docker @('network', 'rm', $match.Identity) 60
    Assert-ExitZero $result "remove exact network $($match.Name)"
  }
}

function Remove-OwnedExactVolumes {
  $expectedVolumes = @((Get-ClusterNames 1).Volume, (Get-ClusterNames 2).Volume)
  $matches = @(Get-ExactNamedObjects `
      -Arguments @('volume', 'ls', '--format', '{{.Name}}|{{.Name}}') `
      -ExpectedNames $expectedVolumes -Context 'list cleanup exact volumes')
  foreach ($match in $matches) {
    Assert-VolumeIdentity $match.Name
    $result = Invoke-Docker @('volume', 'rm', '-f', $match.Name) 60
    Assert-ExitZero $result "remove exact volume $($match.Name)"
  }
}

function Remove-OwnedExactToolsImage {
  $identities = @(Get-DockerIDs `
      @('image', 'ls', '-q', '--no-trunc', $toolsImage) 'list cleanup exact tools tag' |
      Sort-Object -Unique)
  if ($identities.Count -eq 0) { return }
  if ($identities.Count -ne 1) { throw 'exact tools tag resolved to multiple image identities' }
  Assert-ToolsImageIdentity $identities[0]
  $result = Invoke-Docker @('image', 'rm', $identities[0]) 90
  Assert-ExitZero $result 'remove exact tools image'
}

function Remove-TrackedResources {
  $errors = [Collections.Generic.List[string]]::new()
  foreach ($entry in @($script:trackedContainers)) {
    try {
      if (Test-IdentityPresent @('ps', '-aq', '--no-trunc') $entry.Identity 'list cleanup containers') {
        Assert-ContainerIdentity $entry.Identity $entry.Name
        $result = Invoke-Docker @('rm', '-f', '-v', $entry.Identity) 60
        Assert-ExitZero $result "remove $($entry.Name)"
      }
    } catch { [void]$errors.Add($_.Exception.Message) }
  }
  try { Remove-OwnedExactContainers } catch { [void]$errors.Add($_.Exception.Message) }
  foreach ($entry in @($script:trackedNetworks)) {
    try {
      if (Test-IdentityPresent @('network', 'ls', '-q', '--no-trunc') $entry.Identity 'list cleanup networks') {
        Assert-NetworkIdentity $entry.Identity $entry.Name
        $result = Invoke-Docker @('network', 'rm', $entry.Identity) 60
        Assert-ExitZero $result "remove $($entry.Name)"
      }
    } catch { [void]$errors.Add($_.Exception.Message) }
  }
  try { Remove-OwnedExactNetworks } catch { [void]$errors.Add($_.Exception.Message) }
  foreach ($entry in @($script:trackedVolumes)) {
    try {
      $matches = @(Get-ExactNamedObjects `
          -Arguments @('volume', 'ls', '--format', '{{.Name}}|{{.Name}}') `
          -ExpectedNames @($entry.Name) -Context 'list cleanup volumes')
      if ($matches.Count -ne 0) {
        Assert-VolumeIdentity $entry.Name
        $result = Invoke-Docker @('volume', 'rm', '-f', $entry.Name) 60
        Assert-ExitZero $result "remove $($entry.Name)"
      }
    } catch { [void]$errors.Add($_.Exception.Message) }
  }
  try { Remove-OwnedExactVolumes } catch { [void]$errors.Add($_.Exception.Message) }
  if ($script:toolsImageID) {
    try {
      if (Test-IdentityPresent @('image', 'ls', '-aq', '--no-trunc') $script:toolsImageID 'list cleanup images') {
        Assert-ToolsImageIdentity $script:toolsImageID
        $result = Invoke-Docker @('image', 'rm', $script:toolsImageID) 90
        Assert-ExitZero $result 'remove tools image'
      }
    } catch { [void]$errors.Add($_.Exception.Message) }
  }
  try { Remove-OwnedExactToolsImage } catch { [void]$errors.Add($_.Exception.Message) }
  try { Assert-NoExactResources } catch { [void]$errors.Add($_.Exception.Message) }
  if ($errors.Count -ne 0) { throw ($errors -join ' | ') }
}

function Remove-RunDirectory([string]$Path, [string]$ExpectedLeaf) {
  if (-not (Test-Path -LiteralPath $Path)) { return }
  $resolved = [IO.Path]::GetFullPath($Path).TrimEnd('\')
  if ([IO.Path]::GetDirectoryName($resolved) -cne $temporaryBase -or
      [IO.Path]::GetFileName($resolved) -cne $ExpectedLeaf) {
    throw "refusing to remove unexpected run directory: $resolved"
  }
  Get-ChildItem -LiteralPath $resolved -File -Recurse -Force | ForEach-Object {
    if ($_.IsReadOnly) { $_.IsReadOnly = $false }
  }
  Remove-Item -LiteralPath $resolved -Recurse -Force
}

function Write-CanonicalLines([string]$Path, [string[]]$Lines) {
  if ($Lines.Count -eq 0) { throw "manifest has no lines: $Path" }
  $ordered = [string[]]$Lines.Clone()
  [Array]::Sort($ordered, [StringComparer]::Ordinal)
  if (($ordered -join "`n") -cne ($Lines -join "`n")) {
    throw "manifest input is not ordinal sorted: $Path"
  }
  for ($index = 1; $index -lt $ordered.Count; $index++) {
    if ([StringComparer]::Ordinal.Compare($ordered[$index - 1], $ordered[$index]) -ge 0) {
      throw "manifest contains duplicate/non-increasing entries: $Path"
    }
  }
  [IO.File]::WriteAllText(
    $Path,
    (($Lines -join "`n") + "`n"),
    [Text.UTF8Encoding]::new($false, $true)
  )
}

function Set-TreeReadOnly([string]$Path) {
  $files = @(Get-ChildItem -LiteralPath $Path -File -Recurse -Force)
  if ($files.Count -eq 0) { throw "snapshot has no files: $Path" }
  foreach ($file in $files) { $file.IsReadOnly = $true }
}

function Get-TreeFingerprint([string]$Base) {
  $lines = [Collections.Generic.List[string]]::new()
  $files = @(Get-ChildItem -LiteralPath $Base -File -Recurse -Force | Sort-Object FullName)
  foreach ($file in $files) {
    if (-not $file.IsReadOnly) { throw "snapshot contains writable file: $($file.FullName)" }
    $relative = $file.FullName.Substring($Base.Length).TrimStart('\').Replace('\', '/')
    [void]$lines.Add("$relative`t$(Get-LowerSHA256 $file.FullName)")
  }
  return [pscustomobject]@{
    Count = $files.Count
    SHA256 = Get-UTF8SHA256 ($lines -join "`n")
  }
}

function Assert-SnapshotsUnchanged([string]$Context) {
  $evidence = Get-TreeFingerprint $evidenceRoot
  $build = Get-TreeFingerprint $buildRoot
  if ($evidence.Count -ne $script:evidenceFileCount -or
      $evidence.SHA256 -cne $script:evidenceFingerprint) {
    throw "$Context evidence snapshot changed"
  }
  if ($build.Count -ne $script:buildFileCount -or
      $build.SHA256 -cne $script:buildFingerprint) {
    throw "$Context build snapshot changed"
  }
}

function New-EvidenceSnapshot {
  if (Test-Path -LiteralPath $evidenceRoot) { throw 'evidence RunId path already exists' }
  [void](New-Item -ItemType Directory -Path $evidenceRoot -ErrorAction Stop)
  $script:evidenceRootCreated = $true
  [void](New-Item -ItemType Directory -Path $evidenceMigrations)
  [void](New-Item -ItemType Directory -Path $evidenceSQL)
  foreach ($source in @($workspaceRunner, $workspaceSQL049, $workspaceSQL071, $workspaceSQL087)) {
    Assert-RegularNonLink $source "evidence source $source"
  }
  Copy-Item -LiteralPath $workspaceRunner -Destination $evidenceRunner
  Copy-Item -LiteralPath $workspaceSQL049 -Destination (Join-Path $evidenceSQL '049_production_activation_attestation.sql')
  Copy-Item -LiteralPath $workspaceSQL071 -Destination (Join-Path $evidenceSQL '071_m55_authoritative_full_funding_fixture.sql')
  Copy-Item -LiteralPath $workspaceSQL087 -Destination (Join-Path $evidenceSQL '087_m56_schema54_mixed_v2_v3_money_defect.sql')

  $migrations = @(Get-ChildItem (Join-Path $root 'migrations') -File -Filter '*.up.sql' |
    Where-Object { $_.Name -match '^([0-9]{6})_' -and [int]$Matches[1] -le 54 } |
    Sort-Object Name)
  if ($migrations.Count -ne 54) { throw "migration count is $($migrations.Count), want 54" }
  for ($index = 0; $index -lt 54; $index++) {
    $prefix = '{0:D6}_' -f ($index + 1)
    if (-not $migrations[$index].Name.StartsWith($prefix, [StringComparison]::Ordinal)) {
      throw "missing or unordered migration $prefix"
    }
    Assert-RegularNonLink $migrations[$index].FullName "migration $prefix"
    Copy-Item -LiteralPath $migrations[$index].FullName `
      -Destination (Join-Path $evidenceMigrations $migrations[$index].Name)
  }

  $members = [string[]]@(Get-ChildItem -LiteralPath $evidenceRoot -File -Recurse |
    Where-Object { $_.FullName -cne $evidenceManifest } |
    ForEach-Object { $_.FullName.Substring($evidenceRoot.Length).TrimStart('\').Replace('\', '/') })
  [Array]::Sort($members, [StringComparer]::Ordinal)
  $manifestLines = [Collections.Generic.List[string]]::new()
  foreach ($relative in $members) {
    [void]$manifestLines.Add("$relative`t$(Get-LowerSHA256 (Join-Path $evidenceRoot $relative.Replace('/', '\')))")
  }
  Write-CanonicalLines $evidenceManifest $manifestLines.ToArray()
  Set-TreeReadOnly $evidenceRoot
  $state = Get-TreeFingerprint $evidenceRoot
  if ($state.Count -ne 59) { throw "evidence snapshot file count is $($state.Count), want 59" }
  $script:evidenceFileCount = $state.Count
  $script:evidenceFingerprint = $state.SHA256
}

function New-BuildSnapshot {
  if (Test-Path -LiteralPath $buildRoot) { throw 'build RunId path already exists' }
  [void](New-Item -ItemType Directory -Path $buildRoot -ErrorAction Stop)
  $script:buildRootCreated = $true
  $sources = [Collections.Generic.List[string]]::new()
  foreach ($relative in @('go.mod', 'go.sum')) {
    $source = Join-Path $root $relative
    Assert-RegularNonLink $source "build source $relative"
    [void]$sources.Add($source)
  }
  foreach ($directory in @('cmd', 'internal', 'pkg')) {
    foreach ($file in Get-ChildItem (Join-Path $root $directory) -File -Filter '*.go' -Recurse) {
      Assert-RegularNonLink $file.FullName "build source $($file.FullName)"
      [void]$sources.Add($file.FullName)
    }
  }
  $orderedSources = @($sources | Sort-Object -Unique)
  if ($orderedSources.Count -lt 100) { throw 'build source closure is unexpectedly small' }
  foreach ($source in $orderedSources) {
    $relative = $source.Substring($root.Length).TrimStart('\')
    $destination = Join-Path $buildRoot $relative
    $destinationDirectory = Split-Path -Parent $destination
    if (-not (Test-Path -LiteralPath $destinationDirectory)) {
      [void](New-Item -ItemType Directory -Path $destinationDirectory -Force)
    }
    Copy-Item -LiteralPath $source -Destination $destination
  }

  $dockerfileText = @'
ARG GO_BUILD_IMAGE
FROM ${GO_BUILD_IMAGE} AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download && go mod verify
COPY . .
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o /out/migrate ./cmd/migrate
FROM scratch
COPY --from=build /out/migrate /migrate
USER 65532:65532
ENTRYPOINT ["/migrate"]
'@
  $dockerfileText = $dockerfileText.Replace("`r`n", "`n").TrimEnd("`r", "`n") + "`n"
  [IO.File]::WriteAllText($inlineDockerfile, $dockerfileText, [Text.UTF8Encoding]::new($false, $true))

  $members = [string[]]@(Get-ChildItem -LiteralPath $buildRoot -File -Recurse |
    Where-Object { $_.FullName -cne $buildManifest } |
    ForEach-Object { $_.FullName.Substring($buildRoot.Length).TrimStart('\').Replace('\', '/') })
  [Array]::Sort($members, [StringComparer]::Ordinal)
  $manifestLines = [Collections.Generic.List[string]]::new()
  foreach ($relative in $members) {
    [void]$manifestLines.Add("$relative`t$(Get-LowerSHA256 (Join-Path $buildRoot $relative.Replace('/', '\')))")
  }
  Write-CanonicalLines $buildManifest $manifestLines.ToArray()
  Set-TreeReadOnly $buildRoot
  $state = Get-TreeFingerprint $buildRoot
  if ($state.Count -ne ($members.Count + 1)) { throw 'build snapshot cardinality mismatch' }
  $script:buildFileCount = $state.Count
  $script:buildFingerprint = $state.SHA256
}

function Get-OCIImageIdentity([string]$Tag, [string]$Repository, [string]$Context) {
  $indexResult = Invoke-Docker @('image', 'inspect', $Tag) 30
  Assert-ExitZero $indexResult "$Context index inspect"
  $index = @($indexResult.Stdout | ConvertFrom-Json)[0]
  if ($index.Descriptor.mediaType -notmatch 'image.index' -or
      [string]$index.Descriptor.digest -notmatch '^sha256:[a-f0-9]{64}$') {
    throw "$Context tag is not a pinned local OCI index"
  }
  $platformResult = Invoke-Docker @('image', 'inspect', '--platform', 'linux/amd64', $Tag) 30
  Assert-ExitZero $platformResult "$Context platform inspect"
  $platform = @($platformResult.Stdout | ConvertFrom-Json)[0]
  if ($platform.Descriptor.mediaType -notmatch 'image.manifest' -or
      [string]$platform.Descriptor.digest -notmatch '^sha256:[a-f0-9]{64}$' -or
      $platform.Os -cne 'linux' -or $platform.Architecture -cne 'amd64') {
    throw "$Context linux/amd64 manifest identity is invalid"
  }
  return [pscustomobject]@{
    OCIIndex = [string]$index.Descriptor.digest
    Platform = [string]$platform.Descriptor.digest
    Reference = "$Repository@$([string]$platform.Descriptor.digest)"
  }
}

function Wait-PostgresReady([string]$ContainerName) {
  $consecutive = 0
  foreach ($attempt in 1..90) {
    $result = Invoke-Docker @(
      'exec', '-e', "PGPASSWORD=$publicPassword", $ContainerName,
      'pg_isready', '-h', '127.0.0.1', '-U', 'postgres', '-d', $database
    ) 10
    if ($result.ExitCode -eq 0) { $consecutive++ } else { $consecutive = 0 }
    if ($consecutive -ge 3) { return }
    Start-Sleep -Milliseconds 750
  }
  throw "$ContainerName did not become stably ready"
}

function Invoke-PSQLCommand(
  [string]$ContainerName,
  [string]$Command,
  [int]$TimeoutSeconds = 60
) {
  $result = Invoke-Docker @(
    'exec', '-e', "PGPASSWORD=$publicPassword", $ContainerName,
    'psql', '-X', '-A', '-t', '-q', '-v', 'ON_ERROR_STOP=1',
    '-h', '127.0.0.1', '-U', 'postgres', '-d', $database,
    '-c', $Command
  ) $TimeoutSeconds
  Assert-ExitZero $result 'psql command'
  if ($result.Stderr.Length -ne 0) { throw "psql command emitted stderr: $($result.Stderr.Trim())" }
  return $result.Stdout
}

function Invoke-PSQLScript(
  [string]$ContainerName,
  [string]$Script,
  [int]$TimeoutSeconds = 120
) {
  $result = Invoke-Docker @(
    'exec', '-i', '-e', "PGPASSWORD=$publicPassword", $ContainerName,
    'psql', '-X', '-A', '-t', '-q', '-v', 'ON_ERROR_STOP=1',
    '-h', '127.0.0.1', '-U', 'postgres', '-d', $database,
    '-f', '-'
  ) $TimeoutSeconds $Script
  Assert-ExitZero $result 'psql script'
  if ($result.Stderr.Length -ne 0) { throw "psql script emitted stderr: $($result.Stderr.Trim())" }
  return $result.Stdout
}

function Invoke-PSQLFile(
  [string]$ContainerName,
  [string]$ContainerPath,
  [int]$TimeoutSeconds = 240
) {
  $result = Invoke-Docker @(
    'exec', '-e', "PGPASSWORD=$publicPassword", $ContainerName,
    'psql', '-X', '-A', '-t', '-q', '-v', 'ON_ERROR_STOP=1',
    '-h', '127.0.0.1', '-U', 'postgres', '-d', $database,
    '-f', $ContainerPath
  ) $TimeoutSeconds
  Assert-ExitZero $result "psql file $ContainerPath"
  if ($ContainerPath -ceq '/evidence/sql/087_m56_schema54_mixed_v2_v3_money_defect.sql') {
    if ($result.Stderr.Contains("`r") -or
        -not $result.Stderr.EndsWith("`n", [StringComparison]::Ordinal)) {
      throw 'SQL087 expected stderr is not LF canonical'
    }
    $stderrLines = @($result.Stderr.Substring(0, $result.Stderr.Length - 1) -split "`n")
    $expectedStderrLines = @(
      'psql:/evidence/sql/049_production_activation_attestation.sql:39: ERROR:  activation attestation is absent, stale, revoked, or mismatched',
      'CONTEXT:  PL/pgSQL function verify_production_activation_v1(uuid,bytea,bytea) line 14 at RAISE'
    )
    if ($stderrLines.Count -ne 2 -or
        $stderrLines[0] -cne $expectedStderrLines[0] -or
        $stderrLines[1] -cne $expectedStderrLines[1]) {
      throw "SQL087 emitted unknown stderr: $($result.Stderr.Trim())"
    }
    $errorCount = @($stderrLines | Where-Object {
        $_ -match '(?:^|:\s)ERROR:\s'
      }).Count
    if ($errorCount -ne 1 -or
        $result.Stderr -match '(?m)(?:^|:\s)(?:WARNING|FATAL|PANIC|NOTICE):\s') {
      throw 'SQL087 stderr severity contract drifted'
    }
  } elseif ($result.Stderr.Length -ne 0) {
    throw "psql file emitted stderr: $($result.Stderr.Trim())"
  }
  return $result.Stdout
}

function Get-DatabaseFingerprint([string]$ContainerName) {
  $fingerprintSQL = @'
CREATE TEMP TABLE m56_g1_fingerprints (
  object_type text NOT NULL,
  object_name text NOT NULL,
  row_count bigint NOT NULL,
  sha256 text NOT NULL
);

BEGIN READ ONLY;

DO $fingerprint$
DECLARE
  relation_row record;
  relation_count bigint;
  relation_sha256 text;
BEGIN
  FOR relation_row IN
    SELECT namespace.nspname AS schema_name, relation.relname AS relation_name
    FROM pg_catalog.pg_class AS relation
    JOIN pg_catalog.pg_namespace AS namespace ON namespace.oid = relation.relnamespace
    WHERE relation.relkind IN ('r', 'p', 'm', 'S')
      AND namespace.nspname <> 'information_schema'
      AND namespace.nspname !~ '^pg_'
    ORDER BY namespace.nspname COLLATE "C", relation.relname COLLATE "C"
  LOOP
    EXECUTE format(
      'SELECT count(*), encode(public.digest(convert_to(coalesce(string_agg(to_jsonb(row_value)::text, E''\n'' ORDER BY to_jsonb(row_value)::text COLLATE "C"), ''''), ''UTF8''), ''sha256''), ''hex'') FROM %I.%I AS row_value',
      relation_row.schema_name,
      relation_row.relation_name
    ) INTO relation_count, relation_sha256;
    INSERT INTO m56_g1_fingerprints (object_type, object_name, row_count, sha256)
    VALUES ('RELATION', relation_row.schema_name || '.' || relation_row.relation_name,
            relation_count, relation_sha256);
  END LOOP;
END
$fingerprint$;

INSERT INTO m56_g1_fingerprints (object_type, object_name, row_count, sha256)
SELECT
  'CATALOG',
  'roles_memberships_settings_default_acl_policies',
  count(*),
  encode(public.digest(convert_to(coalesce(string_agg(value, E'\n' ORDER BY value COLLATE "C"), ''), 'UTF8'), 'sha256'), 'hex')
FROM (
  SELECT 'role|' || to_jsonb(role_row)::text AS value
  FROM (
    SELECT rolname, rolsuper, rolinherit, rolcreaterole, rolcreatedb, rolcanlogin,
           rolreplication, rolconnlimit, rolvaliduntil::text,
           rolbypassrls
    FROM pg_catalog.pg_roles
    WHERE rolname !~ '^pg_'
  ) AS role_row
  UNION ALL
  SELECT 'membership|' || to_jsonb(membership_row)::text
  FROM (
    SELECT granted.rolname AS granted_role, member.rolname AS member_role,
           grantor.rolname AS grantor_role, membership.admin_option
    FROM pg_catalog.pg_auth_members AS membership
    JOIN pg_catalog.pg_roles AS granted ON granted.oid = membership.roleid
    JOIN pg_catalog.pg_roles AS member ON member.oid = membership.member
    JOIN pg_catalog.pg_roles AS grantor ON grantor.oid = membership.grantor
    WHERE granted.rolname !~ '^pg_' OR member.rolname !~ '^pg_'
  ) AS membership_row
  UNION ALL
  SELECT 'setting|' || to_jsonb(setting_row)::text
  FROM (
    SELECT coalesce(database.datname, '') AS database_name,
           coalesce(role_value.rolname, '') AS role_name,
           setting.setconfig
    FROM pg_catalog.pg_db_role_setting AS setting
    LEFT JOIN pg_catalog.pg_database AS database ON database.oid = setting.setdatabase
    LEFT JOIN pg_catalog.pg_roles AS role_value ON role_value.oid = setting.setrole
  ) AS setting_row
  UNION ALL
  SELECT 'default_acl|' || to_jsonb(default_acl_row)::text
  FROM (
    SELECT owner_role.rolname AS owner_role, coalesce(namespace.nspname, '') AS schema_name,
           default_acl.defaclobjtype, default_acl.defaclacl::text AS acl
    FROM pg_catalog.pg_default_acl AS default_acl
    JOIN pg_catalog.pg_roles AS owner_role ON owner_role.oid = default_acl.defaclrole
    LEFT JOIN pg_catalog.pg_namespace AS namespace ON namespace.oid = default_acl.defaclnamespace
  ) AS default_acl_row
  UNION ALL
  SELECT 'policy|' || to_jsonb(policy_row)::text
  FROM (
    SELECT schemaname, tablename, policyname, permissive, roles, cmd, qual, with_check
    FROM pg_catalog.pg_policies
    WHERE schemaname <> 'information_schema' AND schemaname !~ '^pg_'
  ) AS policy_row
) AS catalog_values;

SELECT object_type || '|' || object_name || '|' || row_count::text || '|' || sha256
FROM m56_g1_fingerprints
ORDER BY object_type COLLATE "C", object_name COLLATE "C";
COMMIT;
'@
  $document = Invoke-PSQLScript $ContainerName $fingerprintSQL 180
  if ($document.Contains("`r") -or -not $document.EndsWith("`n", [StringComparison]::Ordinal)) {
    throw 'database fingerprint is not LF canonical'
  }
  $lines = @($document.Substring(0, $document.Length - 1) -split "`n")
  $relationLines = @($lines | Where-Object { $_.StartsWith('RELATION|', [StringComparison]::Ordinal) })
  $catalogLines = @($lines | Where-Object { $_.StartsWith('CATALOG|', [StringComparison]::Ordinal) })
  if ($relationLines.Count -lt 25 -or $catalogLines.Count -ne 1 -or
      $lines.Count -ne ($relationLines.Count + $catalogLines.Count)) {
    throw 'database fingerprint membership is incomplete or malformed'
  }
  foreach ($line in $lines) {
    if ($line -notmatch '^(RELATION|CATALOG)\|[^|]+\|[0-9]+\|[a-f0-9]{64}$') {
      throw "malformed database fingerprint line: $line"
    }
  }
  return [pscustomobject]@{
    Document = $document
    SHA256 = Get-UTF8SHA256 $document
    RelationCount = $relationLines.Count
  }
}

function Get-CanonicalMarker([string]$Output) {
  if ($Output.Contains("`r")) { throw 'SQL087 output contains CR bytes' }
  $markerLines = @(($Output -split "`n") | Where-Object {
      $_.StartsWith($markerPrefix, [StringComparison]::Ordinal)
    })
  if ($markerLines.Count -ne 1) { throw "SQL087 marker count is $($markerLines.Count), want 1" }
  $line = $markerLines[0]
  $payload = $line.Substring($markerPrefix.Length)
  if (-not $payload.StartsWith("{`"abi`":`"$markerABI`",", [StringComparison]::Ordinal) -or
      -not $payload.EndsWith('}', [StringComparison]::Ordinal) -or $payload.Contains("`n")) {
    throw 'SQL087 marker is not the fixed one-line ABI object'
  }
  try { $document = $payload | ConvertFrom-Json } catch { throw 'SQL087 marker JSON is invalid' }
  $required = [ordered]@{
    abi = $markerABI
    pure_v3_exact = 'UNALLOCATED_INVOICE_NOT_PAID'
    v2_exact_control = 'DEFERRED_CONSTRAINT_REJECTED'
    v2_exact_constraint_sqlstate = '23514'
    v2_exact_constraint_reason = 'OUTBOX_PAYLOAD_BINDING_DRIFT'
    mixed_v2_v3_witness = 'NOT_REACHED_V2_EXACT_NONCOMMITTABLE'
    post_attempt_money_residue = 'ZERO'
    conclusion = 'BLOCKED'
    v3_money_path = 'UNWIRED'
    production_readiness = 'NOT_PRODUCTION_READY'
  }
  $actualProperties = @($document.PSObject.Properties)
  $requiredEntries = @($required.GetEnumerator())
  if ($actualProperties.Count -ne $requiredEntries.Count) {
    throw 'SQL087 marker property cardinality drifted'
  }
  for ($index = 0; $index -lt $requiredEntries.Count; $index++) {
    $property = $actualProperties[$index]
    $entry = $requiredEntries[$index]
    if ($property.Name -cne [string]$entry.Key -or
        $property.Value -isnot [string] -or
        [string]$property.Value -cne [string]$entry.Value) {
      throw "SQL087 marker field $($entry.Key) is missing, reordered, mistyped or drifted"
    }
  }
  $forbidden = @('HTTP_ACK', 'HTTP_DELIVERED', 'WEBHOOK_ACKNOWLEDGED')
  foreach ($token in $forbidden) {
    if ($payload.Contains($token, [StringComparison]::OrdinalIgnoreCase)) {
      throw "SQL087 marker makes forbidden external delivery claim: $token"
    }
  }
  return $line
}

function Assert-Schema54Boundary([string]$ContainerName) {
  $boundary = Invoke-PSQLCommand $ContainerName `
    "SELECT current_setting('server_version_num')||'|'||version||'|'||dirty||'|'||pg_is_in_recovery() FROM public.schema_migrations" 30
  if ($boundary.Trim() -cne '160014|54|false|false') {
    throw "$ContainerName is not exact clean PG16.14 Schema54 primary"
  }
}

function Remove-Cluster([int]$ClusterIndex) {
  $cluster = Get-ClusterNames $ClusterIndex
  $containerEntries = @($script:trackedContainers | Where-Object { $_.Name -ceq $cluster.Postgres })
  foreach ($entry in $containerEntries) {
    if (Test-IdentityPresent @('ps', '-aq', '--no-trunc') $entry.Identity 'list cluster containers') {
      Assert-ContainerIdentity $entry.Identity $entry.Name
      $result = Invoke-Docker @('rm', '-f', '-v', $entry.Identity) 60
      Assert-ExitZero $result "remove $($entry.Name)"
    }
  }
  $networkEntries = @($script:trackedNetworks | Where-Object { $_.Name -ceq $cluster.Network })
  foreach ($entry in $networkEntries) {
    if (Test-IdentityPresent @('network', 'ls', '-q', '--no-trunc') $entry.Identity 'list cluster networks') {
      Assert-NetworkIdentity $entry.Identity $entry.Name
      $result = Invoke-Docker @('network', 'rm', $entry.Identity) 60
      Assert-ExitZero $result "remove $($entry.Name)"
    }
  }
  $volumeMatches = @(Get-ExactNamedObjects `
      -Arguments @('volume', 'ls', '--format', '{{.Name}}|{{.Name}}') `
      -ExpectedNames @($cluster.Volume) -Context 'list cluster volume')
  if ($volumeMatches.Count -ne 0) {
    Assert-VolumeIdentity $cluster.Volume
    $result = Invoke-Docker @('volume', 'rm', '-f', $cluster.Volume) 60
    Assert-ExitZero $result "remove $($cluster.Volume)"
  }
}

function Invoke-FreshCluster(
  [int]$ClusterIndex,
  $PostgresIdentity
) {
  $cluster = Get-ClusterNames $ClusterIndex
  Write-Stage "cluster_${ClusterIndex}_create"
  $networkResult = Invoke-Docker @(
    'network', 'create', '--internal', '--label', $label, '--label', $ownerLabel,
    '--label', $testOwnerLabel, '--label', $testRunLabel, '--label', $testCreatedAtLabel,
    $cluster.Network
  ) 30
  Assert-ExitZero $networkResult "create $($cluster.Network)"
  if ($networkResult.Stderr.Length -ne 0) { throw 'network create emitted stderr' }
  $networkID = $networkResult.Stdout.Trim()
  if ($networkID -notmatch '^[a-f0-9]{64}$') { throw 'network create returned an invalid ID' }
  [void]$script:trackedNetworks.Add([pscustomobject]@{ Identity = $networkID; Name = $cluster.Network })
  Assert-NetworkIdentity $networkID $cluster.Network

  $volumeResult = Invoke-Docker @(
    'volume', 'create', '--label', $label, '--label', $ownerLabel,
    '--label', $testOwnerLabel, '--label', $testRunLabel, '--label', $testCreatedAtLabel,
    $cluster.Volume
  ) 30
  Assert-ExitZero $volumeResult "create $($cluster.Volume)"
  if ($volumeResult.Stdout.Trim() -cne $cluster.Volume -or $volumeResult.Stderr.Length -ne 0) {
    throw 'volume create returned unexpected output'
  }
  [void]$script:trackedVolumes.Add([pscustomobject]@{ Name = $cluster.Volume })
  Assert-VolumeIdentity $cluster.Volume

  $postgresResult = Invoke-Docker @(
    'run', '-d', '--name', $cluster.Postgres, '--label', $label, '--label', $ownerLabel,
    '--label', $testOwnerLabel, '--label', $testRunLabel, '--label', $testCreatedAtLabel,
    '--network', $networkID, '--network-alias', 'postgres',
    '--cpus', '1.0', '--memory', '768m', '--memory-swap', '768m',
    '--pids-limit', '256', '--shm-size', '128m',
    '-e', "POSTGRES_PASSWORD=$publicPassword", '-e', "POSTGRES_DB=$database",
    '-v', "$($cluster.Volume):/var/lib/postgresql/data",
    '-v', "${evidenceRoot}:/evidence:ro",
    $PostgresIdentity.Reference,
    '-c', 'max_prepared_transactions=0', '-c', 'listen_addresses=*'
  ) 60
  Assert-ExitZero $postgresResult "start $($cluster.Postgres)"
  if ($postgresResult.Stderr.Length -ne 0) { throw 'postgres create emitted stderr' }
  $postgresID = $postgresResult.Stdout.Trim()
  if ($postgresID -notmatch '^[a-f0-9]{64}$') { throw 'postgres create returned an invalid ID' }
  [void]$script:trackedContainers.Add([pscustomobject]@{ Identity = $postgresID; Name = $cluster.Postgres })
  Assert-ContainerIdentity $postgresID $cluster.Postgres
  Wait-PostgresReady $cluster.Postgres

  Write-Stage "cluster_${ClusterIndex}_migrate"
  $migrationResult = Invoke-Docker @(
    'run', '--rm', '--name', $cluster.Migrate, '--label', $label, '--label', $ownerLabel,
    '--label', $testOwnerLabel, '--label', $testRunLabel, '--label', $testCreatedAtLabel,
    '--network', $networkID, '--cpus', '1.0', '--memory', '512m',
    '--memory-swap', '512m', '--pids-limit', '128',
    '-v', "${evidenceRoot}:/evidence:ro",
    '-e', 'W2CPAY_ENVIRONMENT=test',
    '-e', "W2CPAY_DATABASE_URL=postgres://postgres:${publicPassword}@postgres:5432/${database}?sslmode=disable",
    '-e', 'W2CPAY_MIGRATIONS_DIR=/evidence/migrations',
    $script:toolsImageID, 'up'
  ) 300
  Assert-ExitZero $migrationResult "migrate cluster $ClusterIndex to Schema54"
  Assert-Schema54Boundary $cluster.Postgres

  Write-Stage "cluster_${ClusterIndex}_baseline"
  $baseline = Get-DatabaseFingerprint $cluster.Postgres
  Write-Stage "cluster_${ClusterIndex}_sql087"
  $fixtureOutput = Invoke-PSQLFile $cluster.Postgres '/evidence/sql/087_m56_schema54_mixed_v2_v3_money_defect.sql' 300
  $marker = Get-CanonicalMarker $fixtureOutput
  Assert-Schema54Boundary $cluster.Postgres
  Write-Stage "cluster_${ClusterIndex}_post_rollback"
  $postRollback = Get-DatabaseFingerprint $cluster.Postgres
  if ($baseline.Document -cne $postRollback.Document -or
      $baseline.SHA256 -cne $postRollback.SHA256 -or
      $baseline.RelationCount -ne $postRollback.RelationCount) {
    throw "cluster $ClusterIndex retained database residue after SQL087 rollback"
  }
  Add-Diagnostic "cluster=$ClusterIndex relation_count=$($baseline.RelationCount) baseline_post_sha256=$($baseline.SHA256) rollback_residue=0"
  Assert-SnapshotsUnchanged "cluster $ClusterIndex post-fixture"
  Remove-Cluster $ClusterIndex
  return [pscustomobject]@{
    Marker = $marker
    BaselineDocument = $baseline.Document
    BaselineSHA256 = $baseline.SHA256
  }
}

try {
  Acquire-RunLock
  Write-Stage 'preflight'
  Assert-NoExactResources
  $script:cleanupAuthorized = $true
  New-EvidenceSnapshot
  New-BuildSnapshot
  Assert-SnapshotsUnchanged 'post-snapshot'

  Write-Stage 'image_identity'
  $postgresIdentity = Get-OCIImageIdentity $postgresTag $postgresRepository 'PostgreSQL'
  $builderIdentity = Get-OCIImageIdentity $builderTag $builderRepository 'Go builder'
  if ($postgresIdentity.Platform -ceq $postgresIdentity.OCIIndex -or
      $builderIdentity.Platform -ceq $builderIdentity.OCIIndex) {
    throw 'OCI index/platform identity separation failed'
  }
  $builderProbeName = "w2cpay-m56-g1-builder-$RunId"
  $versionProbe = Invoke-Docker @(
    'run', '--rm', '--name', $builderProbeName, '--label', $label, '--label', $ownerLabel,
    '--label', $testOwnerLabel, '--label', $testRunLabel, '--label', $testCreatedAtLabel,
    '--network', 'none', '--read-only', '--cap-drop', 'ALL',
    '--security-opt', 'no-new-privileges', '--cpus', '0.5',
    '--memory', '128m', '--memory-swap', '128m', '--pids-limit', '32',
    $builderIdentity.Reference, 'go', 'version'
  ) 30
  Assert-ExitZero $versionProbe 'Go toolchain probe'
  if ($versionProbe.Stdout.Trim() -cne 'go version go1.26.5 linux/amd64' -or
      $versionProbe.Stderr.Length -ne 0) {
    throw 'Go toolchain identity drifted'
  }

  Write-Stage 'tools_build'
  $buildResult = Invoke-Docker @(
    'build', '--pull=false', '--platform', 'linux/amd64',
    '--label', $label, '--label', $ownerLabel,
    '--label', $testOwnerLabel, '--label', $testRunLabel, '--label', $testCreatedAtLabel,
    '--build-arg', "GO_BUILD_IMAGE=$($builderIdentity.Reference)",
    '-f', $inlineDockerfile, '-t', $toolsImage, $buildRoot
  ) 600
  Assert-ExitZero $buildResult 'build migration tools image'
  $imageIDResult = Invoke-Docker @('image', 'inspect', '--format', '{{.Id}}', $toolsImage) 30
  Assert-ExitZero $imageIDResult 'inspect migration tools image ID'
  $script:toolsImageID = $imageIDResult.Stdout.Trim()
  Assert-ToolsImageIdentity $script:toolsImageID
  Assert-SnapshotsUnchanged 'post-build'

  $clusterOne = Invoke-FreshCluster 1 $postgresIdentity
  $clusterTwo = Invoke-FreshCluster 2 $postgresIdentity
  if ($clusterOne.Marker -cne $clusterTwo.Marker) {
    throw 'SQL087 canonical markers differ across the two fresh clusters'
  }
  $clusterOneRelations = @(($clusterOne.BaselineDocument -split "`n") |
    Where-Object { $_.StartsWith('RELATION|', [StringComparison]::Ordinal) } |
    ForEach-Object { $_ -replace '\|[a-f0-9]{64}$', '' })
  $clusterTwoRelations = @(($clusterTwo.BaselineDocument -split "`n") |
    Where-Object { $_.StartsWith('RELATION|', [StringComparison]::Ordinal) } |
    ForEach-Object { $_ -replace '\|[a-f0-9]{64}$', '' })
  if (($clusterOneRelations -join "`n") -cne ($clusterTwoRelations -join "`n")) {
    throw 'fresh Schema54 relation names or row counts differ across clusters'
  }
  Assert-SnapshotsUnchanged 'post-double-cluster'
  $exitCode = 3
  Add-Diagnostic "abi=$markerABI fresh_clusters=2 canonical_marker=BYTE_IDENTICAL relation_shape=BYTE_IDENTICAL v2_exact_outbox_binding_drift_reproduced=true mixed_v2_v3_witness=NOT_REACHED_V2_EXACT_NONCOMMITTABLE wiring=UNWIRED production_readiness=NOT_PRODUCTION_READY external_http_webhook_ack=NOT_PROVEN"
} catch {
  $exitCode = 4
  Add-Diagnostic $_.Exception.Message
} finally {
  Write-Stage 'cleanup'
  if ($script:cleanupAuthorized) {
    try {
      Remove-TrackedResources
    } catch {
      $exitCode = 5
      Add-Diagnostic "Docker cleanup failed: $($_.Exception.Message)"
    }
  }
  if ($script:evidenceRootCreated) {
    try {
      Remove-RunDirectory $evidenceRoot "w2cpay-m56-g1-evidence-$RunId"
    } catch {
      $exitCode = 5
      Add-Diagnostic "evidence cleanup failed: $($_.Exception.Message)"
    }
  }
  if ($script:buildRootCreated) {
    try {
      Remove-RunDirectory $buildRoot "w2cpay-m56-g1-build-$RunId"
    } catch {
      $exitCode = 5
      Add-Diagnostic "build cleanup failed: $($_.Exception.Message)"
    }
  }
  if ($script:runLockOwned) {
    try {
      Remove-RunDirectory $lockRoot "w2cpay-m56-g1-lock-$RunId"
      $script:runLockOwned = $false
    } catch {
      $exitCode = 5
      Add-Diagnostic "RunId lock cleanup failed: $($_.Exception.Message)"
    }
  }
}

foreach ($diagnostic in $script:diagnostics) {
  [Console]::Error.WriteLine("diagnostic=$diagnostic")
}
[Console]::Error.Flush()
$resultJSON = switch ($exitCode) {
  3 { $reproducedJSON }
  5 { $cleanupFailedJSON }
  default { $testFailedJSON }
}
[Console]::Out.WriteLine($resultJSON)
[Console]::Out.Flush()
exit $exitCode
