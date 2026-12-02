[CmdletBinding()]
param(
  [Parameter(Mandatory = $true)]
  [ValidatePattern('^[a-f0-9]{32}$')]
  [string]$RunId
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$root = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$blockCode = 'DISCOVERY_V3_MATCHER_V2_INCOMPATIBLE'
$blockJSON = '{"status":"BLOCKED","code":"DISCOVERY_V3_MATCHER_V2_INCOMPATIBLE"}'
$labelKey = 'w2cpay.schema54.money.compatibility'
$label = "$labelKey=$RunId"
$ownerLabelKey = 'w2cpay.schema54.money.compatibility.owner'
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
$network = "w2cpay-schema54-money-compat-net-$RunId"
$volume = "w2cpay-schema54-money-compat-pg-$RunId"
$postgres = "w2cpay-schema54-money-compat-postgres-$RunId"
$migrateContainer = "w2cpay-schema54-money-compat-migrate-$RunId"
$candidateContainer = "w2cpay-schema54-money-compat-candidate-$RunId"
$builderProbeContainer = "w2cpay-schema54-money-compat-builder-$RunId"
$toolsImage = "w2cpay-schema54-money-compatibility-tools:$RunId"
$temporaryBase = [IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd('\')
$lockRoot = Join-Path $temporaryBase "w2cpay-schema54-money-compat-lock-$RunId"
$evidenceRoot = Join-Path $temporaryBase "w2cpay-schema54-money-compat-evidence-$RunId"
$buildRoot = Join-Path $temporaryBase "w2cpay-schema54-money-compat-build-$RunId"
$evidenceMigrations = Join-Path $evidenceRoot 'migrations'
$evidenceRuntime = Join-Path $evidenceRoot 'runtime'
$evidenceCompatibilitySQL = Join-Path $evidenceRoot 'schema54_v2_v3_money_compatibility_negative.sql'
$evidenceSQL086 = Join-Path $evidenceRoot '086_m55_schema54_legacy_manifest.sql'
$evidenceRunner = Join-Path $evidenceRoot 'run_schema54_money_compatibility_candidate.ps1'
$evidenceMigrationsManifest = Join-Path $evidenceRoot 'migrations.tsv'
$evidenceRuntimeManifest = Join-Path $evidenceRoot 'runtime-source.tsv'
$buildManifest = Join-Path $buildRoot 'build-manifest.tsv'
$inlineDockerfile = Join-Path $buildRoot 'Dockerfile.m56-money-compatibility-tools'
$workspaceCompatibilitySQL = Join-Path $root 'tests\sql\schema54_v2_v3_money_compatibility_negative.sql'
$workspaceSQL086 = Join-Path $root 'tests\sql\086_m55_schema54_legacy_manifest.sql'
$workspaceRunner = $PSCommandPath
$database = 'w2cpay_schema54_money_compatibility'
$publicPassword = 'Schema54MoneyCompatibilityTestOnly2026'
$postgresTag = 'postgres:16.14-alpine3.23'
$postgresRepository = 'postgres'
$builderTag = 'golang:1.26.5-bookworm'
$builderRepository = 'golang'
$goToolchainVersion = 'go1.26.5'
$script:evidenceFingerprint = $null
$script:evidenceFileCount = 0
$script:buildFingerprint = $null
$script:buildFileCount = 0
$script:buildManifestCount = 0
$script:toolsImageID = $null
$script:networkID = $null
$script:postgresID = $null
$script:volumeOwned = $false
$script:diagnostics = [Collections.Generic.List[string]]::new()
$script:runLockOwned = $false
$script:dockerCleanupAuthorized = $false
$script:evidenceRootCreated = $false
$script:buildRootCreated = $false
$exitCode = 4

$runtimeSourcePaths = @(
  'cmd/discovery-promoter/main.go',
  'cmd/matcher/main.go',
  'cmd/reconciler/main.go',
  'deploy/discovery/start-discovery-role.sh',
  'deploy/discovery/start-production-discovery.sh',
  'deploy/discovery/verify-payment-matcher-compatibility.sh',
  'deploy/scripts/production-release-gate.sh',
  'docker-compose.yml',
  'internal/discoverypromoter/promoter.go',
  'internal/m55startupgate/gate.go',
  'internal/m55startupgate/types.go',
  'internal/paymentmatcherpg/postgres.go',
  'internal/paymentmodel/model.go',
  'internal/paymentreconcilerjournalpg/postgres.go',
  'internal/paymentreconcilerpg/postgres.go',
  'internal/paymentreconcilerv2pg/postgres.go',
  'internal/platform/process/discovery_promoter.go',
  'internal/platform/process/matcher.go',
  'internal/platform/process/reconciler.go',
  'internal/v3funding/digest.go',
  'internal/v3funding/validator.go'
)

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
  foreach ($argument in $Arguments) {
    [void]$startInfo.ArgumentList.Add($argument)
  }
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

function Invoke-Docker([string[]]$Arguments, [int]$TimeoutSeconds = 30, [AllowNull()][string]$InputText = $null) {
  return Invoke-ProcessBounded -FileName 'docker' -Arguments $Arguments -TimeoutSeconds $TimeoutSeconds -InputText $InputText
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

function Get-DockerExactNamedObjects {
  param(
    [Parameter(Mandatory = $true)][string[]]$Arguments,
    [Parameter(Mandatory = $true)][string[]]$ExpectedNames,
    [Parameter(Mandatory = $true)][string]$Context
  )
  $expected = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
  foreach ($name in $ExpectedNames) {
    if ([string]::IsNullOrWhiteSpace($name) -or -not $expected.Add($name)) {
      throw "$Context expected names are invalid/non-unique"
    }
  }
  $result = Invoke-Docker -Arguments $Arguments -TimeoutSeconds 30
  Assert-ExitZero $result $Context
  $matches = [Collections.Generic.List[string]]::new()
  foreach ($rawLine in ($result.Stdout -split "`n")) {
    $line = $rawLine.TrimEnd("`r")
    if ($line.Length -eq 0) { continue }
    $separator = $line.IndexOf('|')
    if ($separator -le 0 -or $separator -ne $line.LastIndexOf('|') -or
        $separator -eq ($line.Length - 1)) {
      throw "$Context returned a malformed identity/name row"
    }
    $identity = $line.Substring(0, $separator)
    $name = $line.Substring($separator + 1)
    if ($expected.Contains($name)) { [void]$matches.Add("$identity@$name") }
  }
  return $matches.ToArray()
}

function Get-SingleDockerInspectObject([string[]]$Arguments, [string]$Context) {
  $result = Invoke-Docker -Arguments $Arguments -TimeoutSeconds 30
  Assert-ExitZero $result $Context
  if ($result.Stderr.Length -ne 0) { throw "$Context produced stderr" }
  try {
    $objects = @($result.Stdout | ConvertFrom-Json)
  } catch {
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

function Assert-RunOwnerLabels($Labels, [string]$Context) {
  if ((Get-DockerLabelValue $Labels $labelKey) -cne $RunId -or
      (Get-DockerLabelValue $Labels $ownerLabelKey) -cne $ownerToken -or
      (Get-DockerLabelValue $Labels $testOwnerLabelKey) -cne $testOwnerLabelValue -or
      (Get-DockerLabelValue $Labels $testRunLabelKey) -cne $RunId -or
      (Get-DockerLabelValue $Labels $testCreatedAtLabelKey) -cne [string]$testCreatedAtUnix) {
    throw "$Context RunId/owner-token labels do not belong to this process"
  }
}

function Assert-ExactNetworkIdentity([string]$NetworkID) {
  if ($NetworkID -notmatch '^[a-f0-9]{64}$') {
    throw 'created network did not return an exact 64-hex identity'
  }
  $networkObject = Get-SingleDockerInspectObject @('network', 'inspect', $NetworkID) 'inspect created network identity'
  if ([string]$networkObject.Id -cne $NetworkID -or
      [string]$networkObject.Name -cne $network -or
      $networkObject.Internal -ne $true) {
    throw 'created network identity/name/internal verification failed'
  }
  Assert-RunOwnerLabels $networkObject.Labels 'created network'
}

function Assert-ExactVolumeIdentity([string]$VolumeName) {
  if ($VolumeName -cne $volume) {
    throw 'created volume did not return the exact requested name'
  }
  $volumeObject = Get-SingleDockerInspectObject @('volume', 'inspect', $VolumeName) 'inspect created volume identity'
  if ([string]$volumeObject.Name -cne $volume) {
    throw 'created volume name verification failed'
  }
  Assert-RunOwnerLabels $volumeObject.Labels 'created volume'
}

function Assert-ExactContainerIdentity([string]$ContainerID, [string]$ExpectedName) {
  if ($ContainerID -notmatch '^[a-f0-9]{64}$') {
    throw "created container $ExpectedName did not return an exact 64-hex identity"
  }
  $containerObject = Get-SingleDockerInspectObject @('container', 'inspect', $ContainerID) "inspect created container $ExpectedName"
  if ([string]$containerObject.Id -cne $ContainerID -or
      [string]$containerObject.Name -cne "/$ExpectedName") {
    throw "created container $ExpectedName identity/name verification failed"
  }
  Assert-RunOwnerLabels $containerObject.Config.Labels "created container $ExpectedName"
}

function Assert-ExactToolsImageIdentity([string]$ImageID) {
  if ($ImageID -notmatch '^sha256:[a-f0-9]{64}$') {
    throw 'tools image ID is invalid'
  }
  $imageObject = Get-SingleDockerInspectObject @('image', 'inspect', $ImageID) 'inspect created tools image'
  $repoTags = @($imageObject.RepoTags)
  if ([string]$imageObject.Id -cne $ImageID -or
      $repoTags.Count -ne 1 -or $repoTags[0] -cne $toolsImage) {
    throw 'tools image identity/tag verification failed'
  }
  Assert-RunOwnerLabels $imageObject.Config.Labels 'created tools image'
}

function Assert-NoExactResources {
  $left = @(
    @(Get-DockerIDs @('ps', '-aq', '--filter', "label=$label") 'list labeled containers')
    @(Get-DockerIDs @('network', 'ls', '-q', '--filter', "label=$label") 'list labeled networks')
    @(Get-DockerIDs @('volume', 'ls', '-q', '--filter', "label=$label") 'list labeled volumes')
    @(Get-DockerIDs @('image', 'ls', '-q', '--filter', "label=$label") 'list labeled images')
    @(Get-DockerIDs @('image', 'ls', '-q', $toolsImage) 'list tools image tag')
    @(Get-DockerExactNamedObjects `
        -Arguments @('ps', '-a', '--no-trunc', '--format', '{{.ID}}|{{.Names}}') `
        -ExpectedNames @($postgres, $migrateContainer, $candidateContainer, $builderProbeContainer) `
        -Context 'list exact-name containers')
    @(Get-DockerExactNamedObjects `
        -Arguments @('network', 'ls', '--no-trunc', '--format', '{{.ID}}|{{.Name}}') `
        -ExpectedNames @($network) `
        -Context 'list exact-name network')
    @(Get-DockerExactNamedObjects `
        -Arguments @('volume', 'ls', '--format', '{{.Name}}|{{.Name}}') `
        -ExpectedNames @($volume) `
        -Context 'list exact-name volume')
  )
  if (@($left | Where-Object { $_ }).Count -ne 0) {
    throw "exact-label/tag Docker residue: $($left -join ',')"
  }
}

function Acquire-RunLock {
  # New-Item without -Force performs the operating-system directory create.  A
  # concurrent or stale exact-RunId lock therefore fails before this process is
  # allowed to inspect, create, or clean any RunId-scoped Docker resources.
  [void](New-Item -ItemType Directory -Path $lockRoot -ErrorAction Stop)
  $script:runLockOwned = $true
}

function Test-DockerIdentityPresent {
  param(
    [Parameter(Mandatory = $true)][string[]]$Arguments,
    [Parameter(Mandatory = $true)][string]$Identity,
    [Parameter(Mandatory = $true)][string]$Context
  )
  $identities = Get-DockerIDs $Arguments $Context
  return @($identities | Where-Object { $_ -ceq $Identity }).Count -ne 0
}

function Remove-OwnedRecordedContainer([AllowNull()][string]$ContainerID, [string]$ExpectedName) {
  if ([string]::IsNullOrWhiteSpace($ContainerID)) { return }
  if (-not (Test-DockerIdentityPresent @('ps', '-aq', '--no-trunc') $ContainerID 'list cleanup container identities')) {
    return
  }
  Assert-ExactContainerIdentity $ContainerID $ExpectedName
  $result = Invoke-Docker -Arguments @('rm', '-f', '-v', $ContainerID) -TimeoutSeconds 60
  Assert-ExitZero $result "remove recorded container $ExpectedName"
}

function Remove-OwnedExactContainers {
  $matches = @(Get-DockerExactNamedObjects `
      -Arguments @('ps', '-a', '--no-trunc', '--format', '{{.ID}}|{{.Names}}') `
      -ExpectedNames @($postgres, $migrateContainer, $candidateContainer, $builderProbeContainer) `
      -Context 'list cleanup exact-name containers')
  $errors = [Collections.Generic.List[string]]::new()
  foreach ($match in $matches) {
    try {
      $separator = $match.IndexOf('@')
      if ($separator -le 0 -or $separator -eq ($match.Length - 1)) {
        throw 'cleanup exact-name container row is malformed'
      }
      $containerID = $match.Substring(0, $separator)
      $containerName = $match.Substring($separator + 1)
      Assert-ExactContainerIdentity $containerID $containerName
      $result = Invoke-Docker -Arguments @('rm', '-f', '-v', $containerID) -TimeoutSeconds 60
      Assert-ExitZero $result "remove owned exact-name container $containerName"
    } catch {
      [void]$errors.Add($_.Exception.Message)
    }
  }
  if ($errors.Count) { throw ($errors -join '; ') }
}

function Remove-OwnedRecordedNetwork {
  if ([string]::IsNullOrWhiteSpace($script:networkID)) { return }
  if (-not (Test-DockerIdentityPresent @('network', 'ls', '-q', '--no-trunc') $script:networkID 'list cleanup network identities')) {
    return
  }
  Assert-ExactNetworkIdentity $script:networkID
  $result = Invoke-Docker -Arguments @('network', 'rm', $script:networkID) -TimeoutSeconds 60
  Assert-ExitZero $result 'remove recorded network'
}

function Remove-OwnedVolume {
  if (-not $script:volumeOwned) { return }
  $matches = @(Get-DockerExactNamedObjects `
      -Arguments @('volume', 'ls', '--format', '{{.Name}}|{{.Name}}') `
      -ExpectedNames @($volume) `
      -Context 'list cleanup exact-name volume')
  if (-not $matches.Count) { return }
  if ($matches.Count -ne 1) { throw 'cleanup exact-name volume identity is not unique' }
  Assert-ExactVolumeIdentity $volume
  $result = Invoke-Docker -Arguments @('volume', 'rm', '-f', $volume) -TimeoutSeconds 60
  Assert-ExitZero $result 'remove owned exact-name volume'
}

function Assert-OwnedToolsImageID([string]$ImageID) {
  if ($ImageID -notmatch '^sha256:[a-f0-9]{64}$') { throw 'recorded tools image ID is invalid' }
  $imageObject = Get-SingleDockerInspectObject @('image', 'inspect', $ImageID) 'inspect recorded tools image'
  $repoTags = @($imageObject.RepoTags)
  if ([string]$imageObject.Id -cne $ImageID -or
      $repoTags.Count -ne 1 -or $repoTags[0] -cne $toolsImage) {
    throw 'recorded tools image identity/tag drifted'
  }
  Assert-RunOwnerLabels $imageObject.Config.Labels 'recorded tools image'
}

function Remove-OwnedRecordedToolsImage {
  if ([string]::IsNullOrWhiteSpace($script:toolsImageID)) { return }
  if (-not (Test-DockerIdentityPresent @('image', 'ls', '-aq', '--no-trunc') $script:toolsImageID 'list cleanup image identities')) {
    return
  }
  Assert-OwnedToolsImageID $script:toolsImageID
  # Do not force removal: Docker must atomically reject the ID if a concurrent
  # actor attached another tag after the exact RepoTags ownership check.
  $result = Invoke-Docker -Arguments @('image', 'rm', $script:toolsImageID) -TimeoutSeconds 90
  Assert-ExitZero $result 'remove recorded tools image'
}

function Remove-ExactResources {
  # Deletion is deliberately identity-scoped.  The public RunId label and tag
  # remain discovery signals only, so post-preflight foreign injections fail
  # the final residue assertion without becoming cleanup targets.
  $lastError = $null
  foreach ($attempt in 1..3) {
    $errors = [Collections.Generic.List[string]]::new()
    foreach ($step in @(
      { Remove-OwnedRecordedContainer $script:postgresID $postgres },
      { Remove-OwnedExactContainers },
      { Remove-OwnedRecordedNetwork },
      { Remove-OwnedVolume },
      { Remove-OwnedRecordedToolsImage },
      { Assert-NoExactResources }
    )) {
      try { & $step } catch { [void]$errors.Add($_.Exception.Message) }
    }
    if (-not $errors.Count) { return }
    $lastError = [InvalidOperationException]::new($errors -join ' | ')
    if ($attempt -lt 3) { Start-Sleep -Seconds 1 }
  }
  throw $lastError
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

function Set-TreeReadOnly([string]$Path) {
  $files = @(Get-ChildItem -LiteralPath $Path -File -Recurse -Force)
  if (-not $files.Count) { throw "snapshot has no files: $Path" }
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

function Write-CanonicalLines([string]$Path, [string[]]$Lines) {
  if (-not $Lines.Count) { throw "manifest has no lines: $Path" }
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

function New-EvidenceSnapshot {
  if (Test-Path -LiteralPath $evidenceRoot) { throw 'evidence RunId path already exists' }
  [void](New-Item -ItemType Directory -Path $evidenceRoot -ErrorAction Stop)
  # Ownership is recorded only after this process successfully creates the
  # exact snapshot root; a pre-existing or raced path is never cleanup-eligible.
  $script:evidenceRootCreated = $true
  [void](New-Item -ItemType Directory -Path $evidenceMigrations)
  [void](New-Item -ItemType Directory -Path $evidenceRuntime)
  foreach ($source in @($workspaceCompatibilitySQL, $workspaceSQL086, $workspaceRunner)) {
    Assert-RegularNonLink $source "evidence source $source"
  }
  Copy-Item -LiteralPath $workspaceCompatibilitySQL -Destination $evidenceCompatibilitySQL
  Copy-Item -LiteralPath $workspaceSQL086 -Destination $evidenceSQL086
  Copy-Item -LiteralPath $workspaceRunner -Destination $evidenceRunner

  $migrations = @(Get-ChildItem (Join-Path $root 'migrations') -File -Filter '*.up.sql' |
    Where-Object { $_.Name -match '^([0-9]{6})_' -and [int]$Matches[1] -le 54 } |
    Sort-Object Name)
  if ($migrations.Count -ne 54) { throw "migration count is $($migrations.Count), want 54" }
  $migrationLines = [Collections.Generic.List[string]]::new()
  for ($index = 0; $index -lt 54; $index++) {
    $prefix = '{0:D6}_' -f ($index + 1)
    if (-not $migrations[$index].Name.StartsWith($prefix, [StringComparison]::Ordinal)) {
      throw "missing or unordered migration $prefix"
    }
    Assert-RegularNonLink $migrations[$index].FullName "migration $prefix"
    $destination = Join-Path $evidenceMigrations $migrations[$index].Name
    Copy-Item -LiteralPath $migrations[$index].FullName -Destination $destination
    [void]$migrationLines.Add("$($migrations[$index].Name)`t$(Get-LowerSHA256 $destination)")
  }
  Write-CanonicalLines $evidenceMigrationsManifest $migrationLines.ToArray()

  $orderedRuntime = [string[]]$runtimeSourcePaths.Clone()
  [Array]::Sort($orderedRuntime, [StringComparer]::Ordinal)
  $runtimeUnique = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
  foreach ($runtimePath in $runtimeSourcePaths) { [void]$runtimeUnique.Add($runtimePath) }
  if ($runtimeSourcePaths.Count -ne 21 -or
      ($runtimeSourcePaths -join "`n") -cne ($orderedRuntime -join "`n") -or
      $runtimeUnique.Count -ne 21) {
    throw 'runtime source membership is not exact sorted unique 21'
  }
  $runtimeLines = [Collections.Generic.List[string]]::new()
  foreach ($relative in $runtimeSourcePaths) {
    $source = Join-Path $root $relative.Replace('/', '\')
    Assert-RegularNonLink $source "runtime source $relative"
    $destination = Join-Path $evidenceRuntime $relative.Replace('/', '\')
    $destinationDirectory = Split-Path -Parent $destination
    if (-not (Test-Path -LiteralPath $destinationDirectory)) {
      [void](New-Item -ItemType Directory -Path $destinationDirectory -Force)
    }
    Copy-Item -LiteralPath $source -Destination $destination
    [void]$runtimeLines.Add("$relative`t$(Get-LowerSHA256 $destination)")
  }
  Write-CanonicalLines $evidenceRuntimeManifest $runtimeLines.ToArray()
  Set-TreeReadOnly $evidenceRoot
  $state = Get-TreeFingerprint $evidenceRoot
  if ($state.Count -ne 80) { throw "evidence snapshot file count is $($state.Count), want 80" }
  $script:evidenceFileCount = $state.Count
  $script:evidenceFingerprint = $state.SHA256
}

function New-BuildSnapshot {
  if (Test-Path -LiteralPath $buildRoot) { throw 'build RunId path already exists' }
  [void](New-Item -ItemType Directory -Path $buildRoot -ErrorAction Stop)
  # As above, the cleanup flag proves creation by this process, not merely that
  # a same-named directory was observed during preflight.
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
  if ($orderedSources.Count -le 10) { throw 'build source closure is unexpectedly small' }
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
RUN test -z "$(gofmt -l internal/fundingcompatgate/*.go cmd/schema54-money-compatibility-candidate/*.go)" && \
    go vet ./internal/fundingcompatgate ./cmd/schema54-money-compatibility-candidate && \
    go test -race ./internal/fundingcompatgate ./cmd/schema54-money-compatibility-candidate
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o /out/schema54-money-compatibility-candidate ./cmd/schema54-money-compatibility-candidate && \
    CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o /out/migrate ./cmd/migrate
FROM scratch
COPY --from=build /out/schema54-money-compatibility-candidate /schema54-money-compatibility-candidate
COPY --from=build /out/migrate /migrate
USER 65532:65532
ENTRYPOINT ["/schema54-money-compatibility-candidate"]
'@
  $dockerfileText = $dockerfileText.Replace("`r`n", "`n").TrimEnd("`r", "`n") + "`n"
  [IO.File]::WriteAllText($inlineDockerfile, $dockerfileText, [Text.UTF8Encoding]::new($false, $true))

  $manifestMembers = [string[]]@(Get-ChildItem -LiteralPath $buildRoot -File -Recurse |
    Where-Object { $_.FullName -cne $buildManifest } |
    ForEach-Object {
      $_.FullName.Substring($buildRoot.Length).TrimStart('\').Replace('\', '/')
    })
  [Array]::Sort($manifestMembers, [StringComparer]::Ordinal)
  $manifestLines = [Collections.Generic.List[string]]::new()
  foreach ($relative in $manifestMembers) {
    [void]$manifestLines.Add("$relative`t$(Get-LowerSHA256 (Join-Path $buildRoot $relative.Replace('/', '\')))")
  }
  Write-CanonicalLines $buildManifest $manifestLines.ToArray()
  $script:buildManifestCount = $manifestLines.Count
  Set-TreeReadOnly $buildRoot
  $state = Get-TreeFingerprint $buildRoot
  if ($state.Count -ne ($script:buildManifestCount + 1)) {
    throw 'build snapshot/manifest cardinality mismatch'
  }
  $script:buildFileCount = $state.Count
  $script:buildFingerprint = $state.SHA256
}

function Get-OCIImageIdentity([string]$Tag, [string]$Repository, [string]$Context) {
  $indexResult = Invoke-Docker -Arguments @('image', 'inspect', $Tag) -TimeoutSeconds 30
  Assert-ExitZero $indexResult "$Context index inspect"
  $index = @($indexResult.Stdout | ConvertFrom-Json)[0]
  if ($index.Descriptor.mediaType -notmatch 'image.index' -or
      [string]$index.Descriptor.digest -notmatch '^sha256:[a-f0-9]{64}$') {
    throw "$Context tag is not a pinned local OCI index"
  }
  $platformResult = Invoke-Docker -Arguments @('image', 'inspect', '--platform', 'linux/amd64', $Tag) -TimeoutSeconds 30
  Assert-ExitZero $platformResult "$Context platform inspect"
  $platform = @($platformResult.Stdout | ConvertFrom-Json)[0]
  if ($platform.Descriptor.mediaType -notmatch 'image.manifest' -or
      [string]$platform.Descriptor.digest -notmatch '^sha256:[a-f0-9]{64}$' -or
      $platform.Os -cne 'linux' -or $platform.Architecture -cne 'amd64' -or
      $platform.Descriptor.digest -ceq $index.Descriptor.digest) {
    throw "$Context linux/amd64 manifest identity is invalid"
  }
  return [pscustomobject]@{
    OCIIndex = [string]$index.Descriptor.digest
    Platform = [string]$platform.Descriptor.digest
    OS = [string]$platform.Os
    Architecture = [string]$platform.Architecture
    Variant = if ($null -eq $platform.Variant) { '' } else { [string]$platform.Variant }
    Reference = "$Repository@$([string]$platform.Descriptor.digest)"
  }
}

function Wait-PostgresReady {
  $consecutive = 0
  foreach ($attempt in 1..90) {
    $result = Invoke-Docker -Arguments @(
      'exec', '-e', "PGPASSWORD=$publicPassword", $postgres,
      'pg_isready', '-h', '127.0.0.1', '-U', 'postgres', '-d', $database
    ) -TimeoutSeconds 10
    if ($result.ExitCode -eq 0) { $consecutive++ } else { $consecutive = 0 }
    if ($consecutive -ge 3) { return }
    Start-Sleep -Milliseconds 750
  }
  throw 'PostgreSQL did not become stably ready'
}

function Invoke-PSQLFile([string]$ContainerPath, [int]$TimeoutSeconds = 90) {
  $result = Invoke-Docker -Arguments @(
    'exec', '-e', "PGPASSWORD=$publicPassword", $postgres,
    'psql', '-X', '-A', '-t', '-q', '-v', 'ON_ERROR_STOP=1',
    '-h', '127.0.0.1', '-U', 'postgres', '-d', $database,
    '-f', $ContainerPath
  ) -TimeoutSeconds $TimeoutSeconds
  Assert-ExitZero $result "psql file $ContainerPath"
  if ($result.Stderr.Length -ne 0) {
    throw "psql file emitted stderr: $ContainerPath"
  }
  return $result.Stdout
}

function Assert-CanonicalQueryDocument([string]$Document) {
  $byteCount = [Text.UTF8Encoding]::new($false, $true).GetByteCount($Document)
  if ($byteCount -le 2 -or $byteCount -gt (2 * 1024 * 1024)) {
    throw "compatibility JSON size is invalid: $byteCount"
  }
  if ($Document.Contains("`r") -or -not $Document.EndsWith("`n", [StringComparison]::Ordinal)) {
    throw 'compatibility JSON is not LF-canonical'
  }
  $withoutFinalLF = $Document.Substring(0, $Document.Length - 1)
  if ($withoutFinalLF.Contains("`n") -or
      -not $withoutFinalLF.StartsWith('{"abi":"schema54_v2_v3_money_compatibility_evidence_v1",', [StringComparison]::Ordinal) -or
      -not $withoutFinalLF.EndsWith('}', [StringComparison]::Ordinal)) {
    throw 'compatibility JSON is not one canonical object line'
  }
}

function Get-ManifestCollectionSHA([string]$Path) {
  $raw = [IO.File]::ReadAllText($Path, [Text.UTF8Encoding]::new($false, $true))
  if ($raw.Contains("`r") -or -not $raw.EndsWith("`n", [StringComparison]::Ordinal)) {
    throw "manifest is not canonical: $Path"
  }
  return Get-UTF8SHA256 $raw.Substring(0, $raw.Length - 1)
}

function Invoke-Candidate([string]$Document, $PostgresIdentity, $BuilderIdentity) {
  $arguments = [Collections.Generic.List[string]]::new()
  foreach ($argument in @(
    'run', '--rm', '-i', '--name', $candidateContainer, '--label', $label,
    '--label', $ownerLabel,
    '--label', $testOwnerLabel, '--label', $testRunLabel, '--label', $testCreatedAtLabel,
    '--network', 'none', '--read-only', '--cap-drop', 'ALL',
    '--security-opt', 'no-new-privileges', '--cpus', '1.0',
    '--memory', '256m', '--memory-swap', '256m', '--pids-limit', '64',
    '--user', '65532:65532',
    '-v', "${evidenceRoot}:/evidence:ro",
    '-v', "${buildRoot}:/build:ro",
    $script:toolsImageID,
    '-compatibility-sql', '/evidence/schema54_v2_v3_money_compatibility_negative.sql',
    '-sql086', '/evidence/086_m55_schema54_legacy_manifest.sql',
    '-runner', '/evidence/run_schema54_money_compatibility_candidate.ps1',
    '-migrations-manifest', '/evidence/migrations.tsv',
    '-build-manifest', '/build/build-manifest.tsv',
    '-runtime-source-manifest', '/evidence/runtime-source.tsv',
    '-postgres-oci-index-digest', $PostgresIdentity.OCIIndex,
    '-postgres-platform-manifest-digest', $PostgresIdentity.Platform,
    '-postgres-os', $PostgresIdentity.OS,
    '-postgres-architecture', $PostgresIdentity.Architecture,
    '-builder-oci-index-digest', $BuilderIdentity.OCIIndex,
    '-builder-platform-manifest-digest', $BuilderIdentity.Platform,
    '-builder-os', $BuilderIdentity.OS,
    '-builder-architecture', $BuilderIdentity.Architecture,
    '-tools-image-id', $script:toolsImageID,
    '-go-toolchain-version', $goToolchainVersion
  )) { [void]$arguments.Add([string]$argument) }
  if ($PostgresIdentity.Variant) {
    [void]$arguments.Add('-postgres-variant'); [void]$arguments.Add($PostgresIdentity.Variant)
  }
  if ($BuilderIdentity.Variant) {
    [void]$arguments.Add('-builder-variant'); [void]$arguments.Add($BuilderIdentity.Variant)
  }
  return Invoke-Docker -Arguments $arguments.ToArray() -TimeoutSeconds 60 -InputText $Document
}

function Assert-CandidateReport($Result) {
  if ($Result.ExitCode -ne 3) {
    throw "candidate exit is $($Result.ExitCode), want deny-only 3"
  }
  if ($Result.Stderr.Length -ne 0) { throw 'valid candidate emitted stderr' }
  if ($Result.Stdout.Contains("`r") -or -not $Result.Stdout.EndsWith("`n", [StringComparison]::Ordinal)) {
    throw 'candidate report is not LF-canonical'
  }
  $lines = @($Result.Stdout.Substring(0, $Result.Stdout.Length - 1) -split "`n")
  if ($lines.Count -ne 17) { throw "candidate report line count is $($lines.Count), want 17" }
  $fixed = @(
    'status=BLOCKED_CANDIDATE_NOT_APPROVED',
    'decision=BLOCK',
    "code=$blockCode",
    'abi=schema54_v2_v3_money_compatibility_evidence_v1'
  )
  for ($index = 0; $index -lt $fixed.Count; $index++) {
    if ($lines[$index] -cne $fixed[$index]) { throw "candidate fixed line $index drifted" }
  }
  $digestLines = [ordered]@{
    4 = 'member_sha256'
    5 = 'facts_sha256'
    6 = 'compatibility_sql_sha256'
    7 = 'sql086_sha256'
    8 = 'migrations_sha256'
    10 = 'runner_sha256'
    11 = 'build_manifest_sha256'
    13 = 'runtime_source_manifest_sha256'
    15 = 'evidence_sha256'
  }
  foreach ($entry in $digestLines.GetEnumerator()) {
    if ($lines[[int]$entry.Key] -notmatch "^$([regex]::Escape($entry.Value))=[a-f0-9]{64}$") {
      throw "candidate digest line $($entry.Key) is invalid"
    }
  }
  if ($lines[9] -cne 'migration_files=54' -or
      $lines[12] -cne "build_files=$($script:buildManifestCount)" -or
      $lines[14] -cne 'runtime_source_files=21' -or
      $lines[16] -cne 'external_trust=UNAVAILABLE') {
    throw 'candidate count/trust lines drifted'
  }
  $expectedHashes = @{
    compatibility_sql_sha256 = Get-LowerSHA256 $evidenceCompatibilitySQL
    sql086_sha256 = Get-LowerSHA256 $evidenceSQL086
    runner_sha256 = Get-LowerSHA256 $evidenceRunner
    migrations_sha256 = Get-ManifestCollectionSHA $evidenceMigrationsManifest
    build_manifest_sha256 = Get-ManifestCollectionSHA $buildManifest
    runtime_source_manifest_sha256 = Get-ManifestCollectionSHA $evidenceRuntimeManifest
  }
  foreach ($line in $lines) {
    if ($line -match '^([a-z_]+)=([a-f0-9]{64})$' -and $expectedHashes.ContainsKey($Matches[1])) {
      if ($Matches[2] -cne $expectedHashes[$Matches[1]]) {
        throw "candidate hash mismatch: $($Matches[1])"
      }
    }
  }
  if ($Result.Stdout -match '(?m)^(status=(PASS|APPROVED)|decision=(ALLOW|COMPATIBLE)|activation=ENABLED)$') {
    throw 'candidate report contains a forbidden release token'
  }
}

try {
  Acquire-RunLock
  Write-Stage 'preflight'
  Assert-NoExactResources
  # Label/tag cleanup is authorized only while holding the atomic RunId lock
  # and only after proving that no exact resources predated this invocation.
  $script:dockerCleanupAuthorized = $true
  New-EvidenceSnapshot
  New-BuildSnapshot
  Assert-SnapshotsUnchanged 'post-snapshot'

  Write-Stage 'image_identity'
  $postgresIdentity = Get-OCIImageIdentity $postgresTag $postgresRepository 'PostgreSQL'
  $builderIdentity = Get-OCIImageIdentity $builderTag $builderRepository 'Go builder'
  $versionProbe = Invoke-Docker -Arguments @(
    'run', '--rm', '--name', $builderProbeContainer, '--label', $label,
    '--label', $ownerLabel,
    '--label', $testOwnerLabel, '--label', $testRunLabel, '--label', $testCreatedAtLabel,
    '--network', 'none', '--read-only', '--cap-drop', 'ALL',
    '--security-opt', 'no-new-privileges', '--cpus', '0.5',
    '--memory', '128m', '--memory-swap', '128m', '--pids-limit', '32',
    $builderIdentity.Reference, 'go', 'version'
  ) -TimeoutSeconds 30
  Assert-ExitZero $versionProbe 'Go toolchain probe'
  if ($versionProbe.Stdout.Trim() -cne 'go version go1.26.5 linux/amd64' -or $versionProbe.Stderr.Length -ne 0) {
    throw 'Go toolchain identity drifted'
  }

  Write-Stage 'tools_build'
  $buildResult = Invoke-Docker -Arguments @(
    'build', '--pull=false', '--platform', 'linux/amd64',
    '--label', $label, '--label', $ownerLabel,
    '--label', $testOwnerLabel, '--label', $testRunLabel, '--label', $testCreatedAtLabel,
    '--build-arg', "GO_BUILD_IMAGE=$($builderIdentity.Reference)",
    '-f', $inlineDockerfile, '-t', $toolsImage, $buildRoot
  ) -TimeoutSeconds 600
  Assert-ExitZero $buildResult 'tools image build'
  $imageIDResult = Invoke-Docker -Arguments @('image', 'inspect', '--format', '{{.Id}}', $toolsImage) -TimeoutSeconds 30
  Assert-ExitZero $imageIDResult 'tools image ID inspect'
  $script:toolsImageID = $imageIDResult.Stdout.Trim()
  Assert-ExactToolsImageIdentity $script:toolsImageID
  Assert-SnapshotsUnchanged 'post-build'

  Write-Stage 'postgres_start'
  $networkResult = Invoke-Docker -Arguments @(
    'network', 'create', '--internal', '--label', $label, '--label', $ownerLabel,
    '--label', $testOwnerLabel, '--label', $testRunLabel, '--label', $testCreatedAtLabel,
    $network
  ) -TimeoutSeconds 30
  Assert-ExitZero $networkResult 'create internal network'
  if ($networkResult.Stderr.Length -ne 0) { throw 'create internal network produced stderr' }
  $networkID = $networkResult.Stdout.Trim()
  $script:networkID = $networkID
  Assert-ExactNetworkIdentity $networkID
  $volumeResult = Invoke-Docker -Arguments @(
    'volume', 'create', '--label', $label, '--label', $ownerLabel,
    '--label', $testOwnerLabel, '--label', $testRunLabel, '--label', $testCreatedAtLabel,
    $volume
  ) -TimeoutSeconds 30
  Assert-ExitZero $volumeResult 'create PostgreSQL volume'
  if ($volumeResult.Stderr.Length -ne 0) { throw 'create PostgreSQL volume produced stderr' }
  $volumeName = $volumeResult.Stdout.Trim()
  # Docker volume create may adopt an already raced same-name volume.  Verify
  # the returned name and process-random owner label before the first mount.
  Assert-ExactVolumeIdentity $volumeName
  $script:volumeOwned = $true
  $postgresResult = Invoke-Docker -Arguments @(
    'run', '-d', '--name', $postgres, '--label', $label,
    '--label', $ownerLabel,
    '--label', $testOwnerLabel, '--label', $testRunLabel, '--label', $testCreatedAtLabel,
    '--network', $networkID, '--network-alias', 'postgres',
    '--cpus', '1.0', '--memory', '768m', '--memory-swap', '768m',
    '--pids-limit', '256', '--shm-size', '128m',
    '-e', "POSTGRES_PASSWORD=$publicPassword", '-e', "POSTGRES_DB=$database",
    '-v', "${volumeName}:/var/lib/postgresql/data",
    '-v', "${evidenceRoot}:/evidence:ro",
    $postgresIdentity.Reference,
    '-c', 'max_prepared_transactions=0', '-c', 'listen_addresses=*'
  ) -TimeoutSeconds 60
  Assert-ExitZero $postgresResult 'start PostgreSQL'
  if ($postgresResult.Stderr.Length -ne 0) { throw 'start PostgreSQL produced stderr' }
  $script:postgresID = $postgresResult.Stdout.Trim()
  Assert-ExactContainerIdentity $script:postgresID $postgres
  Wait-PostgresReady

  Write-Stage 'migrate'
  $migrationResult = Invoke-Docker -Arguments @(
    'run', '--rm', '--name', $migrateContainer, '--label', $label,
    '--label', $ownerLabel,
    '--label', $testOwnerLabel, '--label', $testRunLabel, '--label', $testCreatedAtLabel,
    '--network', $networkID, '--cpus', '1.0', '--memory', '512m',
    '--memory-swap', '512m', '--pids-limit', '128',
    '-v', "${evidenceRoot}:/evidence:ro",
    '-e', 'W2CPAY_ENVIRONMENT=test',
    '-e', "W2CPAY_DATABASE_URL=postgres://postgres:${publicPassword}@postgres:5432/${database}?sslmode=disable",
    '-e', 'W2CPAY_MIGRATIONS_DIR=/evidence/migrations',
    '--entrypoint', '/migrate', $script:toolsImageID, 'up'
  ) -TimeoutSeconds 300
  Assert-ExitZero $migrationResult 'apply exact migrations 001..054'

  $boundaryResult = Invoke-Docker -Arguments @(
    'exec', '-e', "PGPASSWORD=$publicPassword", $postgres,
    'psql', '-X', '-A', '-t', '-q', '-v', 'ON_ERROR_STOP=1',
    '-h', '127.0.0.1', '-U', 'postgres', '-d', $database,
    '-c', "SELECT current_setting('server_version_num')||'|'||version||'|'||dirty||'|'||pg_is_in_recovery() FROM public.schema_migrations"
  ) -TimeoutSeconds 30
  Assert-ExitZero $boundaryResult 'exact Schema54 boundary'
  if ($boundaryResult.Stdout.Trim() -cne '160014|54|false|false' -or $boundaryResult.Stderr.Length -ne 0) {
    throw 'database is not exact clean PG16.14 Schema54 primary'
  }

  Write-Stage 'read_only_evidence'
  $legacy1 = Invoke-PSQLFile '/evidence/086_m55_schema54_legacy_manifest.sql' 120
  $legacy2 = Invoke-PSQLFile '/evidence/086_m55_schema54_legacy_manifest.sql' 120
  if ($legacy1 -cne $legacy2 -or [string]::IsNullOrWhiteSpace($legacy1)) {
    throw 'SQL086 double-read is not byte-identical/nonempty'
  }
  $document1 = Invoke-PSQLFile '/evidence/schema54_v2_v3_money_compatibility_negative.sql' 120
  $document2 = Invoke-PSQLFile '/evidence/schema54_v2_v3_money_compatibility_negative.sql' 120
  Assert-CanonicalQueryDocument $document1
  Assert-CanonicalQueryDocument $document2
  if ($document1 -cne $document2) { throw 'compatibility JSON double-read differs' }
  Assert-SnapshotsUnchanged 'pre-candidate'

  Write-Stage 'candidate_deny_only'
  $candidate1 = Invoke-Candidate $document1 $postgresIdentity $builderIdentity
  Assert-CandidateReport $candidate1
  $candidate2 = Invoke-Candidate $document1 $postgresIdentity $builderIdentity
  Assert-CandidateReport $candidate2
  if ($candidate1.ExitCode -ne $candidate2.ExitCode -or
      $candidate1.Stdout -cne $candidate2.Stdout -or
      $candidate1.Stderr -cne $candidate2.Stderr) {
    throw 'candidate double-read result differs'
  }
  Assert-SnapshotsUnchanged 'post-candidate'
  $exitCode = 3
  Add-Diagnostic 'deny-only candidate evidence generated; external trust remains unavailable'
} catch {
  $exitCode = 4
  Add-Diagnostic $_.Exception.Message
} finally {
  Write-Stage 'cleanup'
  if ($script:dockerCleanupAuthorized) {
    try {
      Remove-ExactResources
    } catch {
      $exitCode = 5
      Add-Diagnostic "Docker cleanup failed: $($_.Exception.Message)"
    }
  }
  if ($script:evidenceRootCreated) {
    try {
      Remove-RunDirectory $evidenceRoot "w2cpay-schema54-money-compat-evidence-$RunId"
    } catch {
      $exitCode = 5
      Add-Diagnostic "evidence snapshot cleanup failed: $($_.Exception.Message)"
    }
  }
  if ($script:buildRootCreated) {
    try {
      Remove-RunDirectory $buildRoot "w2cpay-schema54-money-compat-build-$RunId"
    } catch {
      $exitCode = 5
      Add-Diagnostic "build snapshot cleanup failed: $($_.Exception.Message)"
    }
  }
  # The lock is deliberately last: no competing same-RunId invocation can
  # acquire ownership while this process still has authorized cleanup pending.
  if ($script:runLockOwned) {
    try {
      Remove-RunDirectory $lockRoot "w2cpay-schema54-money-compat-lock-$RunId"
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
[Console]::Out.WriteLine($blockJSON)
[Console]::Out.Flush()
exit $exitCode
