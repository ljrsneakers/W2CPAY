[CmdletBinding()]
param(
  [Parameter(Mandatory = $true)]
  [ValidatePattern('^[a-f0-9]{32}$')]
  [string]$RunId
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$root = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$verifiedJSON = '{"status":"VERIFIED","code":"SCHEMA55_V28_OUTBOX_BINDING_REPAIR_VERIFIED","wiring":"MIGRATION_PATH_PRESENT_RELEASE_BLOCKED","production_readiness":"NOT_PRODUCTION_READY"}'
$testFailedJSON = '{"status":"BLOCKED","code":"SCHEMA55_V28_OUTBOX_BINDING_REPAIR_TEST_FAILED","wiring":"MIGRATION_PATH_PRESENT_RELEASE_BLOCKED","production_readiness":"NOT_PRODUCTION_READY"}'
$cleanupFailedJSON = '{"status":"BLOCKED","code":"SCHEMA55_V28_OUTBOX_BINDING_REPAIR_CLEANUP_FAILED","wiring":"MIGRATION_PATH_PRESENT_RELEASE_BLOCKED","production_readiness":"NOT_PRODUCTION_READY"}'
$markerPrefix = 'M56_G2_RESULT|'
$markerABI = 'schema55_v28_outbox_funding_binding_repair_commit_v3'
$labelKey = 'w2cpay.m56.g2.v28-outbox-repair'
$label = "$labelKey=$RunId"
$ownerLabelKey = 'w2cpay.m56.g2.v28-outbox-repair.owner'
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
$builderTag = 'golang:1.26.5-bookworm'
$toolsImage = "w2cpay-m56-g2-tools:$RunId"
$database = 'w2cpay_m56_g2'
$publicPassword = 'M56G2TestOnlySchema55Password2026'
$temporaryBase = [IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd('\')
$lockRoot = Join-Path $temporaryBase "w2cpay-m56-g2-lock-$RunId"
$evidenceRoot = Join-Path $temporaryBase "w2cpay-m56-g2-evidence-$RunId"
$buildRoot = Join-Path $temporaryBase "w2cpay-m56-g2-build-$RunId"
$evidenceSQL = Join-Path $evidenceRoot 'sql'
$evidenceMigrations = Join-Path $evidenceRoot 'migrations'
$evidenceManifest = Join-Path $evidenceRoot 'evidence-manifest.tsv'
$buildManifest = Join-Path $buildRoot 'build-manifest.tsv'
$inlineDockerfile = Join-Path $buildRoot 'Dockerfile.m56-g2-tools'
$workspaceRunner = $PSCommandPath
$workspaceSQL049 = Join-Path $root 'tests\sql\049_production_activation_attestation.sql'
$workspaceSQL071 = Join-Path $root 'tests\sql\071_m55_authoritative_full_funding_fixture.sql'
$workspaceSQL088 = Join-Path $root 'tests\sql\088_m56_g2_v28_outbox_binding_repair_commit.sql'
$workspaceV56Up = Join-Path $root 'tests\fixtures\migrations\000056_m56_g2_concurrent_down_noop.up.sql'
$workspaceV56Down = Join-Path $root 'tests\fixtures\migrations\000056_m56_g2_concurrent_down_noop.down.sql'
$script:evidenceFingerprint = $null
$script:evidenceFileCount = 0
$script:buildFingerprint = $null
$script:buildFileCount = 0
$script:toolsImageID = $null
$script:runLockOwned = $false
$script:cleanupAuthorized = $false
$script:evidenceRootCreated = $false
$script:buildRootCreated = $false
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

function Assert-QuietSuccess($Result, [string]$Context) {
  if ($null -eq $Result -or $Result.ExitCode -ne 0) {
    $code = if ($null -eq $Result) { 'NO_RESULT' } else { [string]$Result.ExitCode }
    $detail = if ($null -eq $Result) { '' } else { $Result.Stderr.Trim() }
    throw "$Context failed exit=$code $detail"
  }
  if ($Result.Stderr.Length -ne 0) {
    throw "$Context emitted unknown stderr: $($Result.Stderr.Trim())"
  }
}

function Get-DockerIDs([string[]]$Arguments, [string]$Context) {
  $result = Invoke-Docker $Arguments 30
  Assert-QuietSuccess $result $Context
  return @(($result.Stdout -split "`n") | ForEach-Object { $_.Trim() } | Where-Object { $_ })
}

function Get-SingleInspectObject([string[]]$Arguments, [string]$Context) {
  $result = Invoke-Docker $Arguments 30
  Assert-QuietSuccess $result $Context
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

function Get-Cluster([ValidateSet('a', 'b', 'c')][string]$Path) {
  return [pscustomobject]@{
    Path = $Path
    Network = "w2cpay-m56-g2-net-$Path-$RunId"
    Volume = "w2cpay-m56-g2-pg-$Path-$RunId"
    Postgres = "w2cpay-m56-g2-postgres-$Path-$RunId"
  }
}

function Get-ExpectedContainerNames {
  $names = [Collections.Generic.List[string]]::new()
  foreach ($path in @('a', 'b', 'c')) {
    [void]$names.Add((Get-Cluster $path).Postgres)
  }
  foreach ($name in @(
      'migrate-a-full',
      'migrate-b-v54', 'migrate-b-v55', 'migrate-b-down',
      'migration-test-b', 'concurrent-down-b',
      'migrate-c-v34', 'migrate-c-v35', 'migrate-c-v54', 'migrate-c-v55',
      'builder-probe')) {
    [void]$names.Add("w2cpay-m56-g2-$name-$RunId")
  }
  return $names.ToArray()
}

function Assert-NoRunResources {
  $left = [Collections.Generic.List[string]]::new()
  foreach ($kind in @('container', 'network', 'volume', 'image')) {
    $arguments = switch ($kind) {
      'container' { @('ps', '-aq', '--filter', "label=$label") }
      'network' { @('network', 'ls', '-q', '--filter', "label=$label") }
      'volume' { @('volume', 'ls', '-q', '--filter', "label=$label") }
      'image' { @('image', 'ls', '-q', '--filter', "label=$label") }
    }
    foreach ($identity in Get-DockerIDs $arguments "list labeled $kind resources") {
      [void]$left.Add("$kind-label:$identity")
    }
  }
  foreach ($identity in Get-DockerIDs @('image', 'ls', '-q', $toolsImage) 'list exact tools tag') {
    [void]$left.Add("image-tag:$identity")
  }
  $containerRows = Invoke-Docker @('ps', '-a', '--no-trunc', '--format', '{{.ID}}|{{.Names}}') 30
  Assert-QuietSuccess $containerRows 'list exact container names'
  $expectedContainers = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
  foreach ($name in Get-ExpectedContainerNames) { [void]$expectedContainers.Add($name) }
  foreach ($line in ($containerRows.Stdout -split "`n")) {
    $parts = $line.Trim().Split('|')
    if ($parts.Count -eq 2 -and $expectedContainers.Contains($parts[1])) {
      [void]$left.Add("container-name:$line")
    }
  }
  foreach ($path in @('a', 'b', 'c')) {
    $cluster = Get-Cluster $path
    foreach ($kind in @('network', 'volume')) {
      $arguments = if ($kind -ceq 'network') {
        @('network', 'ls', '-q', '--filter', "name=^$([regex]::Escape($cluster.Network))$")
      } else {
        @('volume', 'ls', '-q', '--filter', "name=^$([regex]::Escape($cluster.Volume))$")
      }
      foreach ($identity in Get-DockerIDs $arguments "list exact $kind $path") {
        [void]$left.Add("$kind-name:$identity")
      }
    }
  }
  if ($left.Count -ne 0) { throw "Docker residue/pre-existing resources: $($left -join ',')" }
}

function Assert-ContainerIdentity([string]$Identity, [string]$ExpectedName) {
  if ($Identity -notmatch '^[a-f0-9]{64}$') { throw "$ExpectedName container ID is invalid" }
  $object = Get-SingleInspectObject @('container', 'inspect', $Identity) "inspect $ExpectedName"
  if ([string]$object.Id -cne $Identity -or [string]$object.Name -cne "/$ExpectedName") {
    throw "$ExpectedName container identity/name mismatch"
  }
  Assert-OwnerLabels $object.Config.Labels $ExpectedName
}

function Assert-NetworkIdentity([string]$Identity, [string]$ExpectedName) {
  if ($Identity -notmatch '^[a-f0-9]{64}$') { throw "$ExpectedName network ID is invalid" }
  $object = Get-SingleInspectObject @('network', 'inspect', $Identity) "inspect $ExpectedName"
  if ([string]$object.Id -cne $Identity -or [string]$object.Name -cne $ExpectedName -or
      $object.Internal -ne $true) {
    throw "$ExpectedName network identity/name/internal mismatch"
  }
  Assert-OwnerLabels $object.Labels $ExpectedName
}

function Assert-VolumeIdentity([string]$ExpectedName) {
  $object = Get-SingleInspectObject @('volume', 'inspect', $ExpectedName) "inspect $ExpectedName"
  if ([string]$object.Name -cne $ExpectedName) { throw "$ExpectedName volume name mismatch" }
  Assert-OwnerLabels $object.Labels $ExpectedName
}

function Assert-ToolsImageIdentity([string]$Identity) {
  if ($Identity -notmatch '^sha256:[a-f0-9]{64}$') { throw 'tools image ID is invalid' }
  $object = Get-SingleInspectObject @('image', 'inspect', $Identity) 'inspect tools image'
  if ([string]$object.Id -cne $Identity -or -not (@($object.RepoTags) -ccontains $toolsImage)) {
    throw 'tools image identity/tag mismatch'
  }
  Assert-OwnerLabels $object.Config.Labels 'tools image'
}

function Remove-OwnedRunResources {
  $errors = [Collections.Generic.List[string]]::new()
  try {
    foreach ($identity in Get-DockerIDs @('ps', '-aq', '--no-trunc', '--filter', "label=$label") 'list cleanup containers') {
      try {
        $object = Get-SingleInspectObject @('container', 'inspect', $identity) 'inspect cleanup container'
        Assert-OwnerLabels $object.Config.Labels "container $identity"
        $result = Invoke-Docker @('rm', '-f', '-v', $identity) 90
        Assert-QuietSuccess $result "remove container $identity"
      } catch { [void]$errors.Add($_.Exception.Message) }
    }
    foreach ($identity in Get-DockerIDs @('network', 'ls', '-q', '--no-trunc', '--filter', "label=$label") 'list cleanup networks') {
      try {
        $object = Get-SingleInspectObject @('network', 'inspect', $identity) 'inspect cleanup network'
        Assert-OwnerLabels $object.Labels "network $identity"
        $result = Invoke-Docker @('network', 'rm', $identity) 60
        Assert-QuietSuccess $result "remove network $identity"
      } catch { [void]$errors.Add($_.Exception.Message) }
    }
    foreach ($name in Get-DockerIDs @('volume', 'ls', '-q', '--filter', "label=$label") 'list cleanup volumes') {
      try {
        $object = Get-SingleInspectObject @('volume', 'inspect', $name) 'inspect cleanup volume'
        Assert-OwnerLabels $object.Labels "volume $name"
        $result = Invoke-Docker @('volume', 'rm', '-f', $name) 60
        Assert-QuietSuccess $result "remove volume $name"
      } catch { [void]$errors.Add($_.Exception.Message) }
    }
    foreach ($identity in Get-DockerIDs @('image', 'ls', '-q', '--no-trunc', '--filter', "label=$label") 'list cleanup images') {
      try {
        Assert-ToolsImageIdentity $identity
        $result = Invoke-Docker @('image', 'rm', $identity) 120
        Assert-QuietSuccess $result "remove image $identity"
      } catch { [void]$errors.Add($_.Exception.Message) }
    }
    try { Assert-NoRunResources } catch { [void]$errors.Add($_.Exception.Message) }
  } catch { [void]$errors.Add($_.Exception.Message) }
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
  if (Test-Path -LiteralPath $resolved) { throw "run directory remains: $resolved" }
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

function Copy-MigrationSet([string]$Name, [int]$MaximumVersion) {
  $destination = Join-Path $evidenceMigrations $Name
  [void](New-Item -ItemType Directory -Path $destination)
  foreach ($version in 1..$MaximumVersion) {
    $prefix = '{0:D6}_' -f $version
    foreach ($suffix in @('.up.sql', '.down.sql')) {
      $matches = @(Get-ChildItem -LiteralPath (Join-Path $root 'migrations') -File |
        Where-Object { $_.Name.StartsWith($prefix, [StringComparison]::Ordinal) -and
          $_.Name.EndsWith($suffix, [StringComparison]::Ordinal) })
      if ($matches.Count -ne 1) { throw "$Name requires exactly one $prefix*$suffix" }
      Assert-RegularNonLink $matches[0].FullName "$Name migration $prefix$suffix"
      Copy-Item -LiteralPath $matches[0].FullName -Destination $destination
    }
  }
  $copied = @(Get-ChildItem -LiteralPath $destination -File)
  if ($copied.Count -ne (2 * $MaximumVersion)) {
    throw "$Name copied migration cardinality drifted"
  }
}

function New-EvidenceSnapshot {
  if (Test-Path -LiteralPath $evidenceRoot) { throw 'evidence RunId path already exists' }
  $workspaceUps = @(Get-ChildItem -LiteralPath (Join-Path $root 'migrations') -File -Filter '*.up.sql')
  $workspaceDowns = @(Get-ChildItem -LiteralPath (Join-Path $root 'migrations') -File -Filter '*.down.sql')
  if ($workspaceUps.Count -ne 55 -or $workspaceDowns.Count -ne 55) {
    throw "workspace migration tree is not exact 55 up/55 down: up=$($workspaceUps.Count) down=$($workspaceDowns.Count)"
  }
  [void](New-Item -ItemType Directory -Path $evidenceRoot -ErrorAction Stop)
  $script:evidenceRootCreated = $true
  [void](New-Item -ItemType Directory -Path $evidenceSQL)
  [void](New-Item -ItemType Directory -Path $evidenceMigrations)
  foreach ($source in @(
      $workspaceRunner, $workspaceSQL049, $workspaceSQL071, $workspaceSQL088,
      $workspaceV56Up, $workspaceV56Down
    )) {
    Assert-RegularNonLink $source "evidence source $source"
  }
  Copy-Item -LiteralPath $workspaceRunner -Destination (Join-Path $evidenceRoot 'run_schema55_v28_outbox_binding_repair.ps1')
  Copy-Item -LiteralPath $workspaceSQL049 -Destination (Join-Path $evidenceSQL '049_production_activation_attestation.sql')
  Copy-Item -LiteralPath $workspaceSQL071 -Destination (Join-Path $evidenceSQL '071_m55_authoritative_full_funding_fixture.sql')
  Copy-Item -LiteralPath $workspaceSQL088 -Destination (Join-Path $evidenceSQL '088_m56_g2_v28_outbox_binding_repair_commit.sql')
  Copy-MigrationSet 'v34' 34
  Copy-MigrationSet 'v35' 35
  Copy-MigrationSet 'v54' 54
  Copy-MigrationSet 'full' 55
  Copy-MigrationSet 'v56' 55
  Copy-Item -LiteralPath $workspaceV56Up,$workspaceV56Down `
    -Destination (Join-Path $evidenceMigrations 'v56')
  if (@(Get-ChildItem -LiteralPath (Join-Path $evidenceMigrations 'v56') -File).Count -ne 112) {
    throw 'v56 concurrent-down migration fixture cardinality drifted'
  }

  $members = [string[]]@(Get-ChildItem -LiteralPath $evidenceRoot -File -Recurse |
    Where-Object { $_.FullName -cne $evidenceManifest } |
    ForEach-Object { $_.FullName.Substring($evidenceRoot.Length).TrimStart('\').Replace('\', '/') })
  [Array]::Sort($members, [StringComparer]::Ordinal)
  $manifestLines = [Collections.Generic.List[string]]::new()
  foreach ($relative in $members) {
    $path = Join-Path $evidenceRoot $relative.Replace('/', '\')
    [void]$manifestLines.Add("$relative`t$(Get-LowerSHA256 $path)")
  }
  Write-CanonicalLines $evidenceManifest $manifestLines.ToArray()
  Set-TreeReadOnly $evidenceRoot
  $state = Get-TreeFingerprint $evidenceRoot
  if ($state.Count -ne ($members.Count + 1)) { throw 'evidence snapshot cardinality mismatch' }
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
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go test -c -trimpath -o /out/migration.test ./internal/platform/migration
FROM scratch
COPY --from=build /out/migrate /migrate
COPY --from=build /out/migration.test /migration.test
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
    $path = Join-Path $buildRoot $relative.Replace('/', '\')
    [void]$manifestLines.Add("$relative`t$(Get-LowerSHA256 $path)")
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
  Assert-QuietSuccess $indexResult "$Context index inspect"
  try { $index = @($indexResult.Stdout | ConvertFrom-Json)[0] } catch {
    throw "$Context index inspect returned invalid JSON"
  }
  if ($index.Descriptor.mediaType -notmatch 'image.index' -or
      [string]$index.Descriptor.digest -notmatch '^sha256:[a-f0-9]{64}$') {
    throw "$Context tag is not a pinned local OCI index"
  }
  $platformResult = Invoke-Docker @('image', 'inspect', '--platform', 'linux/amd64', $Tag) 30
  Assert-QuietSuccess $platformResult "$Context platform inspect"
  try { $platform = @($platformResult.Stdout | ConvertFrom-Json)[0] } catch {
    throw "$Context platform inspect returned invalid JSON"
  }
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
    if ($result.Stderr.Length -ne 0) {
      throw "pg_isready emitted unknown stderr: $($result.Stderr.Trim())"
    }
    if ($result.ExitCode -eq 0) { $consecutive++ } else { $consecutive = 0 }
    if ($consecutive -ge 3) { return }
    Start-Sleep -Milliseconds 750
  }
  throw "$ContainerName did not become stably ready"
}

function Invoke-PSQLCommand([string]$ContainerName, [string]$Command, [int]$TimeoutSeconds = 60) {
  $result = Invoke-Docker @(
    'exec', '-e', "PGPASSWORD=$publicPassword", $ContainerName,
    'psql', '-X', '-A', '-t', '-q', '-v', 'ON_ERROR_STOP=1',
    '-h', '127.0.0.1', '-U', 'postgres', '-d', $database, '-c', $Command
  ) $TimeoutSeconds
  Assert-QuietSuccess $result 'psql command'
  return $result.Stdout
}

function Invoke-PSQLScript(
  [string]$ContainerName,
  [string]$Script,
  [int]$TimeoutSeconds = 180,
  [switch]$AllowKnownDownRefusal
) {
  $result = Invoke-Docker @(
    'exec', '-i', '-e', "PGPASSWORD=$publicPassword", $ContainerName,
    'psql', '-X', '-A', '-t', '-q', '-v', 'ON_ERROR_STOP=1',
    '-h', '127.0.0.1', '-U', 'postgres', '-d', $database, '-f', '-'
  ) $TimeoutSeconds $Script
  if ($result.ExitCode -ne 0) {
    throw "psql script failed exit=$($result.ExitCode): $($result.Stderr.Trim())"
  }
  if ($AllowKnownDownRefusal) {
    $expected = @(
      'psql:/evidence/migrations/full/000055_v28_outbox_binding_repair.down.sql:8: ERROR:  migration 55 is intentionally irreversible: reverting the V28 outbox binding repair would restore a known non-committable settlement path',
      'CONTEXT:  PL/pgSQL function inline_code_block line 3 at RAISE'
    ) -join "`n"
    if ($result.Stderr.Replace("`r`n", "`n").TrimEnd("`n") -cne $expected) {
      throw "direct down emitted unknown stderr: $($result.Stderr.Trim())"
    }
  } elseif ($result.Stderr.Length -ne 0) {
    throw "psql script emitted unknown stderr: $($result.Stderr.Trim())"
  }
  return $result.Stdout
}

function Invoke-RepairFixture([string]$ContainerName) {
  [void](Invoke-PSQLCommand $ContainerName `
    "COMMENT ON DATABASE $database IS 'w2cpay-m56-g2-disposable:$RunId'" 30)
  $result = Invoke-Docker @(
    'exec', '-e', "PGPASSWORD=$publicPassword", $ContainerName,
    'psql', '-X', '-A', '-t', '-q', '-v', 'ON_ERROR_STOP=1',
    '-v', "m56_g2_run_id=$RunId",
    '-h', '127.0.0.1', '-U', 'postgres', '-d', $database,
    '-f', '/evidence/sql/088_m56_g2_v28_outbox_binding_repair_commit.sql'
  ) 360
  if ($result.ExitCode -ne 0) {
    throw "SQL088 failed exit=$($result.ExitCode): $($result.Stderr.Trim())"
  }
  $expectedStderr = @(
    'psql:/evidence/sql/049_production_activation_attestation.sql:39: ERROR:  activation attestation is absent, stale, revoked, or mismatched',
    'CONTEXT:  PL/pgSQL function verify_production_activation_v1(uuid,bytea,bytea) line 14 at RAISE'
  ) -join "`n"
  if ($result.Stderr.Replace("`r`n", "`n").TrimEnd("`n") -cne $expectedStderr) {
    throw "SQL088 emitted unknown stderr: $($result.Stderr.Trim())"
  }
  Assert-DurableRepairCommit $ContainerName
  return $result.Stdout
}

function Assert-DurableRepairCommit([string]$ContainerName) {
  $result = Invoke-PSQLCommand $ContainerName @'
WITH repaired_invoice AS (
  SELECT invoice.id
  FROM payments.invoices AS invoice
  JOIN payments.payment_intents AS intent
    ON intent.id=invoice.payment_intent_id
  WHERE intent.external_order_id='ORDER-SQL071'
    AND invoice.status='PAID'
    AND invoice.funding_outcome='EXACT'
    AND NOT invoice.review_required
), durable_proof AS (
  SELECT
    (SELECT count(*) FROM repaired_invoice) AS invoice_count,
    (SELECT count(*)
     FROM payments.payment_allocations AS allocation
     JOIN repaired_invoice ON repaired_invoice.id=allocation.invoice_id
     WHERE allocation.match_contract_version=1
       AND allocation.status='CONFIRMED') AS allocation_count,
    (SELECT count(*)
     FROM infra.outbox_events AS outbox
     JOIN repaired_invoice
       ON outbox.aggregate_type='INVOICE'
      AND outbox.aggregate_id=repaired_invoice.id
     WHERE outbox.event_type IN(
       'payment.detected','payment.confirming','payment.paid'
     )
       AND outbox.payload->>'funding_outcome'='EXACT') AS outbox_count,
    (SELECT count(*)
     FROM chain.blockchain_transactions
     WHERE txid=repeat('8',64)
       AND event_index=0
       AND match_status='ALLOCATED') AS allocated_transaction_count
)
SELECT invoice_count||'|'||allocation_count||'|'||outbox_count||'|'||
       allocated_transaction_count
FROM durable_proof
'@ 30
  if ($result.Trim() -cne '1|1|3|1') {
    throw 'new-connection durable repair proof drifted'
  }
}

function Get-CanonicalMarker([string]$Output) {
  if ($Output.Contains("`r")) { throw 'SQL088 output contains CR bytes' }
  $markerLines = @(($Output -split "`n") | Where-Object {
      $_.StartsWith($markerPrefix, [StringComparison]::Ordinal)
    })
  if ($markerLines.Count -ne 1) { throw "SQL088 marker count is $($markerLines.Count), want 1" }
  $line = $markerLines[0]
  $payload = $line.Substring($markerPrefix.Length)
  try { $document = $payload | ConvertFrom-Json } catch { throw 'SQL088 marker JSON is invalid' }
  $required = [ordered]@{
    abi = $markerABI
    v2_exact_commit = 'REPAIR_VERIFIED'
    matcher_replay = 'IDEMPOTENT_0_0_0'
    v3_original_fact = 'UNMATCHED'
    mixed_money_risk = 'BLOCKED_TWO_EXACT_FACTS_2X_EXPECTED'
    m52_cumulative_matcher = 'DISABLED_55000'
    m29_v2 = 'ABSENT'
    conclusion = 'REPAIR_VERIFIED'
    production_wiring = 'MIGRATION_PATH_PRESENT_RELEASE_BLOCKED'
    production_readiness = 'NOT_PRODUCTION_READY'
  }
  $properties = @($document.PSObject.Properties)
  $entries = @($required.GetEnumerator())
  if ($properties.Count -ne $entries.Count) { throw 'SQL088 marker property cardinality drifted' }
  for ($index = 0; $index -lt $entries.Count; $index++) {
    if ($properties[$index].Name -cne [string]$entries[$index].Key -or
        $properties[$index].Value -isnot [string] -or
        [string]$properties[$index].Value -cne [string]$entries[$index].Value) {
      throw "SQL088 marker field $($entries[$index].Key) drifted"
    }
  }
  return $line
}

function Assert-Schema55Boundary([string]$ContainerName) {
  $boundary = Invoke-PSQLCommand $ContainerName @'
SELECT current_setting('server_version_num') || '|' || version || '|' || dirty || '|' || pg_is_in_recovery()
FROM public.schema_migrations
'@ 30
  if ($boundary.Trim() -cne '160014|55|false|false') {
    throw "$ContainerName is not exact clean PG16.14 Schema55 primary"
  }
}

function Assert-SchemaVersion([string]$ContainerName, [int]$Version) {
  $actual = Invoke-PSQLCommand $ContainerName 'SELECT version::text||''|''||dirty::text FROM public.schema_migrations' 30
  if ($actual.Trim() -cne "$Version|false") {
    throw "$ContainerName is not exact clean Schema$Version"
  }
}

function Assert-Schema55CatalogABI([string]$ContainerName) {
  $script = @'
DO $abi$
DECLARE
  target regprocedure := 'payments.assert_v28_invoice_funding_v1()'::regprocedure;
  writer regprocedure := 'payments.record_v28_exact_transition_facts_v1(uuid,character varying,uuid,uuid,character varying,character varying)'::regprocedure;
  target_definition text := replace(pg_get_functiondef(target), E'\r\n', E'\n');
  writer_definition text := replace(pg_get_functiondef(writer), E'\r\n', E'\n');
  trigger_definition text;
  expected_fragment text := E'        ''status'', NEW.status,\n        ''funding_outcome'', NEW.funding_outcome,\n        ''invoice_version'', NEW.invoice_version,';
  old_fragment text := E'        ''status'', NEW.status,\n        ''invoice_version'', NEW.invoice_version,';
  writer_fragment text := E'        ''status'', v_invoice.status,\n        ''funding_outcome'', v_invoice.funding_outcome,\n        ''invoice_version'', v_invoice.invoice_version,';
  denied_role text;
BEGIN
  SELECT replace(pg_get_triggerdef(t.oid,true),E'\r\n',E'\n')
  INTO STRICT trigger_definition
  FROM pg_trigger t
  WHERE t.tgrelid='payments.invoices'::regclass
    AND t.tgname='ct_assert_v28_invoice_funding'
    AND NOT t.tgisinternal;

  IF strpos(target_definition,E'\r')<>0
     OR strpos(target_definition,old_fragment)<>0
     OR (length(target_definition)-length(replace(target_definition,expected_fragment,'')))/length(expected_fragment)<>1
     OR strpos(writer_definition,E'\r')<>0
     OR (length(writer_definition)-length(replace(writer_definition,writer_fragment,'')))/length(writer_fragment)<>1
     OR encode(digest(convert_to(target_definition,'UTF8'),'sha256'),'hex')
        <>'d1a596db6769fb622f45c0738364b3db92b6105601a61a48a37d963b9993862c'
     OR encode(digest(convert_to(writer_definition,'UTF8'),'sha256'),'hex')
        <>'8a01ee024245fbe218acb35b00de232064b06969c5b1f169a21d8dac3a590fb2'
     OR encode(digest(convert_to(trigger_definition,'UTF8'),'sha256'),'hex')
        <>'b3ab00c13b773f5d8cdc6e62aa08584274223601f5955c91c880f2a7fc92b389'
  THEN RAISE EXCEPTION 'Schema55 V28 repair body ABI drifted'; END IF;

  IF NOT EXISTS (
    SELECT 1
    FROM pg_proc p
    JOIN pg_roles r ON r.oid=p.proowner
    JOIN pg_language l ON l.oid=p.prolang
    WHERE p.oid=target::oid AND r.rolname='w2cpay_state_owner'
      AND l.lanname='plpgsql'
      AND p.prosecdef AND p.provolatile='v' AND p.proparallel='u'
      AND p.prokind='f' AND p.pronargs=0 AND p.prorettype='trigger'::regtype
      AND cardinality(p.proconfig)=4
      AND p.proconfig @> ARRAY[
        'search_path=pg_catalog, payments, chain, infra, pg_temp',
        'TimeZone=UTC','row_security=on','DateStyle=ISO, YMD'
      ]::text[]
      AND p.proacl::text=
        '{w2cpay_state_owner=X/w2cpay_state_owner,w2cpay_table_owner=X/w2cpay_state_owner}'
  ) THEN RAISE EXCEPTION 'Schema55 V28 assertion function catalog ABI drifted'; END IF;

  IF NOT EXISTS (
    SELECT 1
    FROM pg_proc p JOIN pg_roles r ON r.oid=p.proowner
    WHERE p.oid=writer::oid AND r.rolname='w2cpay_state_owner'
      AND p.proacl::text='{w2cpay_state_owner=X/w2cpay_state_owner}'
  ) THEN RAISE EXCEPTION 'Schema55 V28 writer owner or ACL drifted'; END IF;

  IF NOT EXISTS (
    SELECT 1 FROM pg_trigger t
    WHERE t.tgrelid='payments.invoices'::regclass
      AND t.tgname='ct_assert_v28_invoice_funding'
      AND t.tgfoid=target::oid AND t.tgdeferrable AND t.tginitdeferred
      AND NOT t.tgisinternal AND t.tgenabled='O' AND t.tgconstraint<>0
  ) THEN RAISE EXCEPTION 'Schema55 V28 deferred trigger ABI drifted'; END IF;

  FOREACH denied_role IN ARRAY ARRAY[
    'w2cpay_api','w2cpay_worker','w2cpay_watcher','w2cpay_auth',
    'w2cpay_bootstrap','w2cpay_rate_ingestor','w2cpay_finality_attestor',
    'w2cpay_readonly','w2cpay_backup','w2cpay_matcher'
  ] LOOP
    IF has_function_privilege(denied_role,target,'EXECUTE') THEN
      RAISE EXCEPTION 'unexpected assertion EXECUTE for %',denied_role;
    END IF;
  END LOOP;

  IF has_schema_privilege('w2cpay_state_owner','payments','CREATE') THEN
    RAISE EXCEPTION 'temporary payments CREATE privilege leaked';
  END IF;
  IF to_regprocedure('payments.process_finalized_tron_cumulative_matches_v2(integer)') IS NULL
     OR strpos(pg_get_functiondef('payments.process_finalized_tron_cumulative_matches_v2(integer)'::regprocedure),
               'M52 cumulative matcher capability is not activated')=0
     OR to_regprocedure('payments.process_paid_reconciliation_v2(integer)') IS NOT NULL
     OR to_regprocedure('payments.process_paid_reconciliation_v2(uuid,integer)') IS NOT NULL
     OR EXISTS(
       SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
       WHERE n.nspname='payments' AND p.proname='process_paid_reconciliation_v2'
     )
  THEN RAISE EXCEPTION 'disabled successor capability boundary drifted'; END IF;
END
$abi$;
SELECT 'M56_G2_CATALOG_ABI|OK';
'@
  $output = Invoke-PSQLScript $ContainerName $script 90
  if ($output.Trim() -cne 'M56_G2_CATALOG_ABI|OK') {
    throw 'Schema55 catalog ABI output drifted'
  }
}

function Get-DatabaseFingerprint([string]$ContainerName) {
  $script = @'
CREATE TEMP TABLE m56_g2_fingerprints(
  object_type text NOT NULL,
  object_name text NOT NULL,
  row_count bigint NOT NULL,
  sha256 text NOT NULL
);
BEGIN READ ONLY;
DO $fingerprint$
DECLARE r record; c bigint; h text;
BEGIN
  FOR r IN
    SELECT n.nspname AS schema_name,p.relname AS relation_name
    FROM pg_class p JOIN pg_namespace n ON n.oid=p.relnamespace
    WHERE p.relkind IN ('r','p','m','S')
      AND n.nspname<>'information_schema' AND n.nspname!~'^pg_'
    ORDER BY n.nspname COLLATE "C",p.relname COLLATE "C"
  LOOP
    EXECUTE format(
      'SELECT count(*),encode(public.digest(convert_to(coalesce(string_agg(to_jsonb(v)::text,E''\n'' ORDER BY to_jsonb(v)::text COLLATE "C"),''''),''UTF8''),''sha256''),''hex'') FROM %I.%I v',
      r.schema_name,r.relation_name
    ) INTO c,h;
    INSERT INTO m56_g2_fingerprints VALUES('RELATION',r.schema_name||'.'||r.relation_name,c,h);
  END LOOP;
END
$fingerprint$;
INSERT INTO m56_g2_fingerprints
SELECT 'CATALOG','v28_function_trigger_acl',count(*),
 encode(public.digest(convert_to(coalesce(string_agg(value,E'\n' ORDER BY value COLLATE "C"),''),'UTF8'),'sha256'),'hex')
FROM (
  SELECT 'function|'||to_jsonb(x)::text AS value FROM (
    SELECT p.oid::regprocedure::text AS signature,r.rolname AS owner,p.proacl::text,
           p.prosecdef,p.provolatile,p.proparallel,p.proconfig,
           pg_get_functiondef(p.oid) AS definition
    FROM pg_proc p JOIN pg_roles r ON r.oid=p.proowner
    WHERE p.oid IN (
      'payments.assert_v28_invoice_funding_v1()'::regprocedure,
      'payments.record_v28_exact_transition_facts_v1(uuid,character varying,uuid,uuid,character varying,character varying)'::regprocedure
    )
  ) x
  UNION ALL
  SELECT 'trigger|'||to_jsonb(x)::text FROM (
    SELECT t.tgname,t.tgrelid::regclass::text,t.tgfoid::regprocedure::text,
           t.tgdeferrable,t.tginitdeferred,t.tgenabled,t.tgisinternal,
           pg_get_triggerdef(t.oid,true) AS definition
    FROM pg_trigger t
    WHERE t.tgname='ct_assert_v28_invoice_funding'
      AND t.tgrelid='payments.invoices'::regclass
  ) x
  UNION ALL
  SELECT 'schema_acl|'||to_jsonb(x)::text FROM (
    SELECT n.nspname,r.rolname AS owner,n.nspacl::text
    FROM pg_namespace n JOIN pg_roles r ON r.oid=n.nspowner
    WHERE n.nspname='payments'
  ) x
) values_to_hash;
SELECT object_type||'|'||object_name||'|'||row_count||'|'||sha256
FROM m56_g2_fingerprints
ORDER BY object_type COLLATE "C",object_name COLLATE "C";
COMMIT;
'@
  $document = Invoke-PSQLScript $ContainerName $script 240
  if ($document.Contains("`r") -or -not $document.EndsWith("`n", [StringComparison]::Ordinal)) {
    throw 'database fingerprint is not LF canonical'
  }
  $lines = @($document.Substring(0, $document.Length - 1) -split "`n")
  $relations = @($lines | Where-Object { $_.StartsWith('RELATION|', [StringComparison]::Ordinal) })
  $catalog = @($lines | Where-Object { $_.StartsWith('CATALOG|', [StringComparison]::Ordinal) })
  if ($relations.Count -lt 25 -or $catalog.Count -ne 1 -or
      $lines.Count -ne ($relations.Count + $catalog.Count)) {
    throw 'database fingerprint membership is incomplete'
  }
  foreach ($line in $lines) {
    if ($line -notmatch '^(RELATION|CATALOG)\|[^|]+\|[0-9]+\|[a-f0-9]{64}$') {
      throw "malformed database fingerprint row: $line"
    }
  }
  return [pscustomobject]@{
    Document = $document
    SHA256 = Get-UTF8SHA256 $document
    RelationCount = $relations.Count
  }
}

function New-Cluster([string]$Path, $PostgresIdentity) {
  $cluster = Get-Cluster $Path
  $networkResult = Invoke-Docker @(
    'network', 'create', '--internal', '--label', $label, '--label', $ownerLabel,
    '--label', $testOwnerLabel, '--label', $testRunLabel, '--label', $testCreatedAtLabel,
    $cluster.Network
  ) 30
  Assert-QuietSuccess $networkResult "create $($cluster.Network)"
  $networkID = $networkResult.Stdout.Trim()
  Assert-NetworkIdentity $networkID $cluster.Network

  $volumeResult = Invoke-Docker @(
    'volume', 'create', '--label', $label, '--label', $ownerLabel,
    '--label', $testOwnerLabel, '--label', $testRunLabel, '--label', $testCreatedAtLabel,
    $cluster.Volume
  ) 30
  Assert-QuietSuccess $volumeResult "create $($cluster.Volume)"
  if ($volumeResult.Stdout.Trim() -cne $cluster.Volume) { throw 'volume create output drifted' }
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
  Assert-QuietSuccess $postgresResult "start $($cluster.Postgres)"
  $postgresID = $postgresResult.Stdout.Trim()
  Assert-ContainerIdentity $postgresID $cluster.Postgres
  Wait-PostgresReady $cluster.Postgres
  return [pscustomobject]@{
    Cluster = $cluster
    NetworkID = $networkID
  }
}

function Invoke-MigrateUp($State, [string]$Directory, [string]$Name, [int]$ExpectedVersion) {
  $containerName = "w2cpay-m56-g2-$Name-$RunId"
  $result = Invoke-Docker @(
    'run', '--rm', '--name', $containerName, '--label', $label, '--label', $ownerLabel,
    '--label', $testOwnerLabel, '--label', $testRunLabel, '--label', $testCreatedAtLabel,
    '--network', $State.NetworkID, '--cpus', '1.0', '--memory', '512m',
    '--memory-swap', '512m', '--pids-limit', '128',
    '-v', "${evidenceRoot}:/evidence:ro",
    '-e', 'W2CPAY_ENVIRONMENT=test',
    '-e', "W2CPAY_DATABASE_URL=postgres://postgres:${publicPassword}@postgres:5432/${database}?sslmode=disable",
    '-e', "W2CPAY_MIGRATIONS_DIR=/evidence/migrations/$Directory",
    $script:toolsImageID, 'up'
  ) 360
  Assert-QuietSuccess $result "migrate $Name"
  Assert-SchemaVersion $State.Cluster.Postgres $ExpectedVersion
}

function Assert-TypedCMDDownRefusal($State) {
  $name = "w2cpay-m56-g2-migrate-b-down-$RunId"
  $result = Invoke-Docker @(
    'run', '--rm', '--name', $name, '--label', $label, '--label', $ownerLabel,
    '--label', $testOwnerLabel, '--label', $testRunLabel, '--label', $testCreatedAtLabel,
    '--network', $State.NetworkID, '--cpus', '1.0', '--memory', '512m',
    '--memory-swap', '512m', '--pids-limit', '128',
    '-v', "${evidenceRoot}:/evidence:ro",
    '-e', 'W2CPAY_ENVIRONMENT=test', '-e', 'W2CPAY_ALLOW_MIGRATION_DOWN=true',
    '-e', "W2CPAY_DATABASE_URL=postgres://postgres:${publicPassword}@postgres:5432/${database}?sslmode=disable",
    '-e', 'W2CPAY_MIGRATIONS_DIR=/evidence/migrations/full',
    $script:toolsImageID, 'down', '1'
  ) 90
  if ($result.ExitCode -ne 1 -or $result.Stdout.Length -ne 0) {
    throw 'cmd/migrate down 1 did not return the exact refusal process contract'
  }
  $stderrLines = @(($result.Stderr.Replace("`r`n", "`n").TrimEnd("`n")) -split "`n")
  if ($stderrLines.Count -ne 1) { throw 'cmd/migrate down 1 emitted unknown stderr lines' }
  try { $event = $stderrLines[0] | ConvertFrom-Json } catch {
    throw 'cmd/migrate down 1 stderr is not JSON'
  }
  $properties = @($event.PSObject.Properties)
  if ($properties.Count -ne 3 -or $properties[0].Name -cne 'time' -or
      $properties[1].Name -cne 'level' -or $properties[2].Name -cne 'msg' -or
      [string]$event.level -cne 'ERROR' -or [string]$event.msg -cne 'migration failed') {
    throw 'cmd/migrate down 1 stderr JSON drifted'
  }
  $timestamp = [DateTimeOffset]::MinValue
  if (-not [DateTimeOffset]::TryParse([string]$event.time, [ref]$timestamp)) {
    throw 'cmd/migrate down 1 timestamp is invalid'
  }
  Assert-Schema55Boundary $State.Cluster.Postgres

  $testName = "w2cpay-m56-g2-migration-test-b-$RunId"
  $typedTest = Invoke-Docker @(
    'run', '--rm', '--name', $testName, '--label', $label, '--label', $ownerLabel,
    '--label', $testOwnerLabel, '--label', $testRunLabel, '--label', $testCreatedAtLabel,
    '--network', $State.NetworkID, '--cpus', '1.0', '--memory', '512m',
    '--memory-swap', '512m', '--pids-limit', '128',
    '-v', "$(Join-Path $evidenceMigrations 'full'):/migrations:ro",
    '-e', "W2CPAY_TEST_V55_OUTBOX_REPAIR_DATABASE_URL=postgres://postgres:${publicPassword}@postgres:5432/${database}?sslmode=disable",
    '--entrypoint', '/migration.test', $script:toolsImageID,
    '-test.v', '-test.run', '^TestV55OutboxBindingRepairDownPreflightPreservesCleanVersion$'
  ) 120
  Assert-QuietSuccess $typedTest 'typed V55 rollback refusal integration test'
  if ($typedTest.Stdout -notmatch '(?m)^--- PASS: TestV55OutboxBindingRepairDownPreflightPreservesCleanVersion ' -or
      $typedTest.Stdout -match '(?m)^(?:--- FAIL:|FAIL\s*$)') {
    throw 'typed V55 rollback refusal test output drifted'
  }
  Assert-Schema55Boundary $State.Cluster.Postgres

  $concurrentName = "w2cpay-m56-g2-concurrent-down-b-$RunId"
  $concurrentTest = Invoke-Docker @(
    'run', '--rm', '--name', $concurrentName, '--label', $label, '--label', $ownerLabel,
    '--label', $testOwnerLabel, '--label', $testRunLabel, '--label', $testCreatedAtLabel,
    '--network', $State.NetworkID, '--cpus', '1.0', '--memory', '512m',
    '--memory-swap', '512m', '--pids-limit', '128',
    '-v', "$(Join-Path $evidenceMigrations 'v56'):/migrations:ro",
    '-e', "W2CPAY_TEST_V55_CONCURRENT_DOWN_DATABASE_URL=postgres://postgres:${publicPassword}@postgres:5432/${database}?sslmode=disable",
    '-e', 'W2CPAY_TEST_V55_CONCURRENT_DOWN_MIGRATIONS_DIR=/migrations',
    '--entrypoint', '/migration.test', $script:toolsImageID,
    '-test.v', '-test.run', '^TestV55ConcurrentDownSerializesBeforeIrreversibleBoundary$'
  ) 180
  Assert-QuietSuccess $concurrentTest 'serialized V55 concurrent-down integration test'
  if ($concurrentTest.Stdout -notmatch '(?m)^--- PASS: TestV55ConcurrentDownSerializesBeforeIrreversibleBoundary ' -or
      $concurrentTest.Stdout -match '(?m)^(?:--- FAIL:|FAIL\s*$)') {
    throw 'serialized V55 concurrent-down test output drifted'
  }
  Assert-Schema55Boundary $State.Cluster.Postgres
}

function Assert-DirectSQLDownRefusal($State) {
  $container = $State.Cluster.Postgres
  $before = Get-DatabaseFingerprint $container
  $script = @'
\set ON_ERROR_STOP on
BEGIN;
\set ON_ERROR_STOP off
\i /evidence/migrations/full/000055_v28_outbox_binding_repair.down.sql
\set captured_sqlstate :SQLSTATE
\set ON_ERROR_STOP on
ROLLBACK;
SELECT 'M56_G2_DIRECT_DOWN|' || :'captured_sqlstate';
'@
  $output = Invoke-PSQLScript $container $script 60 -AllowKnownDownRefusal
  if ($output.Trim() -cne 'M56_G2_DIRECT_DOWN|55000') {
    throw 'direct V55 down did not expose SQLSTATE 55000'
  }
  Assert-Schema55Boundary $container
  $after = Get-DatabaseFingerprint $container
  if ($before.Document -cne $after.Document -or $before.SHA256 -cne $after.SHA256 -or
      $before.RelationCount -ne $after.RelationCount) {
    throw 'direct V55 down refusal changed database data or catalog state'
  }
}

function Remove-Cluster($State) {
  $containerIDs = @(Get-DockerIDs @('ps', '-aq', '--no-trunc', '--filter', "name=^$([regex]::Escape($State.Cluster.Postgres))$") 'list cluster postgres')
  foreach ($identity in $containerIDs) {
    Assert-ContainerIdentity $identity $State.Cluster.Postgres
    $result = Invoke-Docker @('rm', '-f', '-v', $identity) 90
    Assert-QuietSuccess $result "remove $($State.Cluster.Postgres)"
  }
  $networkIDs = @(Get-DockerIDs @('network', 'ls', '-q', '--no-trunc', '--filter', "name=^$([regex]::Escape($State.Cluster.Network))$") 'list cluster network')
  foreach ($identity in $networkIDs) {
    Assert-NetworkIdentity $identity $State.Cluster.Network
    $result = Invoke-Docker @('network', 'rm', $identity) 60
    Assert-QuietSuccess $result "remove $($State.Cluster.Network)"
  }
  $volumes = @(Get-DockerIDs @('volume', 'ls', '-q', '--filter', "name=^$([regex]::Escape($State.Cluster.Volume))$") 'list cluster volume')
  foreach ($name in $volumes) {
    Assert-VolumeIdentity $name
    $result = Invoke-Docker @('volume', 'rm', '-f', $name) 60
    Assert-QuietSuccess $result "remove $name"
  }
}

function Invoke-PathA($PostgresIdentity) {
  Write-Stage 'path_a_fresh_1_to_55'
  $state = New-Cluster 'a' $PostgresIdentity
  Invoke-MigrateUp $state 'full' 'migrate-a-full' 55
  Assert-Schema55Boundary $state.Cluster.Postgres
  Assert-Schema55CatalogABI $state.Cluster.Postgres
  $marker = Get-CanonicalMarker (Invoke-RepairFixture $state.Cluster.Postgres)
  Assert-Schema55Boundary $state.Cluster.Postgres
  Assert-Schema55CatalogABI $state.Cluster.Postgres
  Assert-SnapshotsUnchanged 'path A'
  Remove-Cluster $state
  return $marker
}

function Invoke-PathB($PostgresIdentity) {
  Write-Stage 'path_b_schema54_direct_55_upgrade'
  $state = New-Cluster 'b' $PostgresIdentity
  Invoke-MigrateUp $state 'v54' 'migrate-b-v54' 54
  Invoke-MigrateUp $state 'full' 'migrate-b-v55' 55
  Assert-Schema55Boundary $state.Cluster.Postgres
  Assert-Schema55CatalogABI $state.Cluster.Postgres
  $marker = Get-CanonicalMarker (Invoke-RepairFixture $state.Cluster.Postgres)
  Assert-Schema55CatalogABI $state.Cluster.Postgres
  Assert-TypedCMDDownRefusal $state
  Assert-DirectSQLDownRefusal $state
  Assert-Schema55CatalogABI $state.Cluster.Postgres
  Assert-SnapshotsUnchanged 'path B'
  Remove-Cluster $state
  return $marker
}

function Invoke-PathC($PostgresIdentity) {
  Write-Stage 'path_c_schema34_35_54_55_staged_upgrade'
  $state = New-Cluster 'c' $PostgresIdentity
  Invoke-MigrateUp $state 'v34' 'migrate-c-v34' 34
  Invoke-MigrateUp $state 'v35' 'migrate-c-v35' 35
  Invoke-MigrateUp $state 'v54' 'migrate-c-v54' 54
  Invoke-MigrateUp $state 'full' 'migrate-c-v55' 55
  Assert-Schema55Boundary $state.Cluster.Postgres
  Assert-Schema55CatalogABI $state.Cluster.Postgres
  $marker = Get-CanonicalMarker (Invoke-RepairFixture $state.Cluster.Postgres)
  Assert-Schema55Boundary $state.Cluster.Postgres
  Assert-Schema55CatalogABI $state.Cluster.Postgres
  Assert-SnapshotsUnchanged 'path C'
  Remove-Cluster $state
  return $marker
}

try {
  [void](New-Item -ItemType Directory -Path $lockRoot -ErrorAction Stop)
  $script:runLockOwned = $true
  Write-Stage 'preflight'
  Assert-NoRunResources
  $script:cleanupAuthorized = $true
  New-EvidenceSnapshot
  New-BuildSnapshot
  Assert-SnapshotsUnchanged 'post-snapshot'

  Write-Stage 'fixed_image_identity'
  $postgresIdentity = Get-OCIImageIdentity $postgresTag 'postgres' 'PostgreSQL'
  $builderIdentity = Get-OCIImageIdentity $builderTag 'golang' 'Go builder'
  if ($postgresIdentity.Platform -ceq $postgresIdentity.OCIIndex -or
      $builderIdentity.Platform -ceq $builderIdentity.OCIIndex) {
    throw 'OCI index/platform identity separation failed'
  }
  $probeName = "w2cpay-m56-g2-builder-probe-$RunId"
  $probe = Invoke-Docker @(
    'run', '--rm', '--name', $probeName, '--label', $label, '--label', $ownerLabel,
    '--label', $testOwnerLabel, '--label', $testRunLabel, '--label', $testCreatedAtLabel,
    '--network', 'none', '--read-only', '--cap-drop', 'ALL',
    '--security-opt', 'no-new-privileges', '--cpus', '0.5',
    '--memory', '128m', '--memory-swap', '128m', '--pids-limit', '32',
    $builderIdentity.Reference, 'go', 'version'
  ) 30
  Assert-QuietSuccess $probe 'Go toolchain probe'
  if ($probe.Stdout.Trim() -cne 'go version go1.26.5 linux/amd64') {
    throw 'Go toolchain identity drifted'
  }

  Write-Stage 'build_tools_image'
  $buildResult = Invoke-Docker @(
    'build', '--quiet', '--pull=false', '--platform', 'linux/amd64',
    '--label', $label, '--label', $ownerLabel,
    '--label', $testOwnerLabel, '--label', $testRunLabel, '--label', $testCreatedAtLabel,
    '--build-arg', "GO_BUILD_IMAGE=$($builderIdentity.Reference)",
    '-f', $inlineDockerfile, '-t', $toolsImage, $buildRoot
  ) 900
  Assert-QuietSuccess $buildResult 'build migration tools image'
  $imageResult = Invoke-Docker @('image', 'inspect', '--format', '{{.Id}}', $toolsImage) 30
  Assert-QuietSuccess $imageResult 'inspect migration tools image ID'
  $script:toolsImageID = $imageResult.Stdout.Trim()
  Assert-ToolsImageIdentity $script:toolsImageID
  Assert-SnapshotsUnchanged 'post-build'

  $markerA = Invoke-PathA $postgresIdentity
  $markerB = Invoke-PathB $postgresIdentity
  $markerC = Invoke-PathC $postgresIdentity
  if ($markerA -cne $markerB -or $markerA -cne $markerC) {
    throw 'Schema55 canonical markers differ across install/upgrade paths'
  }
  Assert-SnapshotsUnchanged 'post-three-paths'
  $exitCode = 0
  Add-Diagnostic "abi=$markerABI paths=FRESH_1_55,SCHEMA54_55,SCHEMA34_35_54_55 markers=BYTE_IDENTICAL evidence_files=$script:evidenceFileCount evidence_sha256=$script:evidenceFingerprint build_files=$script:buildFileCount build_sha256=$script:buildFingerprint cmd_down=TYPED_REFUSAL concurrent_down=SERIALIZED_56_55_THEN_V55_REFUSAL idle_timeout_fence=50MS_SURVIVED direct_down=SQLSTATE_55000 rollback_residue=0 wiring=MIGRATION_PATH_PRESENT_RELEASE_BLOCKED default_migrate_up=DISCOVERS_SCHEMA55 production_readiness=NOT_PRODUCTION_READY"
} catch {
  $exitCode = 4
  Add-Diagnostic $_.Exception.Message
} finally {
  Write-Stage 'cleanup'
  if ($script:cleanupAuthorized) {
    try {
      Remove-OwnedRunResources
      Add-Diagnostic 'cleanup_docker_residue=0'
    } catch {
      $exitCode = 5
      Add-Diagnostic "Docker cleanup failed: $($_.Exception.Message)"
    }
  }
  if ($script:evidenceRootCreated) {
    try {
      Remove-RunDirectory $evidenceRoot "w2cpay-m56-g2-evidence-$RunId"
      Add-Diagnostic 'cleanup_evidence_tempdir_residue=0'
    } catch {
      $exitCode = 5
      Add-Diagnostic "evidence cleanup failed: $($_.Exception.Message)"
    }
  }
  if ($script:buildRootCreated) {
    try {
      Remove-RunDirectory $buildRoot "w2cpay-m56-g2-build-$RunId"
      Add-Diagnostic 'cleanup_build_tempdir_residue=0'
    } catch {
      $exitCode = 5
      Add-Diagnostic "build cleanup failed: $($_.Exception.Message)"
    }
  }
  if ($script:runLockOwned) {
    try {
      Remove-RunDirectory $lockRoot "w2cpay-m56-g2-lock-$RunId"
      $script:runLockOwned = $false
      Add-Diagnostic 'cleanup_lock_tempdir_residue=0'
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
  0 { $verifiedJSON }
  5 { $cleanupFailedJSON }
  default { $testFailedJSON }
}
[Console]::Out.WriteLine($resultJSON)
[Console]::Out.Flush()
exit $exitCode
