[CmdletBinding()]
param(
  [Parameter(Mandatory = $true)]
  [ValidatePattern('^[a-f0-9]{32}$')]
  [string]$RunId
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$root = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$dockerLifecycleModule = Join-Path $root 'tests\docker\W2CPayDockerTestLifecycle.psd1'
Import-Module -Name $dockerLifecycleModule -Force -ErrorAction Stop
$label = "w2cpay.schema54.count=$RunId"
$testOwnerLabelKey = 'w2cpay.test'
$testOwnerLabelValue = 'true'
$testOwnerLabel = "$testOwnerLabelKey=$testOwnerLabelValue"
$testRunLabelKey = 'w2cpay.test.run'
$testRunLabel = "$testRunLabelKey=$RunId"
$testCreatedAtLabelKey = 'w2cpay.test.created-at'
$testCreatedAtUnix = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
$testCreatedAtLabel = "$testCreatedAtLabelKey=$testCreatedAtUnix"
$network = "w2cpay-schema54-count-net-$RunId"
$toolsImage = "w2cpay-schema54-evidence-tools:$RunId"
$snapshotRoot = Join-Path ([IO.Path]::GetTempPath()) "w2cpay-schema54-snapshot-$RunId"
$snapshotMigrations = Join-Path $snapshotRoot 'migrations'
$snapshotManifest = Join-Path $snapshotRoot 'migrations.tsv'
$snapshotQuery = Join-Path $snapshotRoot 'schema54_object_count_evidence_v1.sql'
$snapshotSQL086 = Join-Path $snapshotRoot '086_m55_schema54_legacy_manifest.sql'
$buildSnapshotRoot = Join-Path ([IO.Path]::GetTempPath()) "w2cpay-schema54-build-snapshot-$RunId"
$buildSnapshotDockerfile = Join-Path $buildSnapshotRoot 'tests\approved\Dockerfile.schema54-evidence-tools'
$publicPassword = 'Schema54PublicSCRAMTestOnly2026'
$database = 'w2cpay_schema54_evidence'
$postgresImage = 'postgres:16.14-alpine3.23'
$golangBuildImage = 'golang:1.26.5-bookworm'
$golangBuildRepository = 'golang'
$workspaceQuery = Join-Path $root 'tests\sql\schema54_object_count_evidence_v1.sql'
$workspaceSQL086 = Join-Path $root 'tests\sql\086_m55_schema54_legacy_manifest.sql'
$dockerfile = Join-Path $root 'tests\approved\Dockerfile.schema54-evidence-tools'
$script:activePostgres = $null
$script:activeDigests = $null
$script:snapshotFingerprint = $null
$script:buildSnapshotFingerprint = $null
$script:buildSnapshotFileCount = 0
$script:toolsImageID = $null
$querySHA256 = $null
$sql086SHA256 = $null
$maxCatalogDocumentBytes = 2 * 1024 * 1024
$maxCatalogEnvelopeBytes = 4 * 1024 * 1024

function Write-Stage([string]$Name) {
  [Console]::Out.WriteLine("stage=$Name")
  [Console]::Out.Flush()
}

Write-Stage 'entry'

function Get-LowerSHA256([string]$path) {
  return (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
}

function Get-UTF8SHA256([string]$text) {
  $sha = [Security.Cryptography.SHA256]::Create()
  try {
    return [Convert]::ToHexString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($text))).ToLowerInvariant()
  } finally { $sha.Dispose() }
}

function Invoke-DockerBounded([string[]]$Arguments, [int]$TimeoutSeconds = 15) {
  $startInfo = [Diagnostics.ProcessStartInfo]::new()
  $startInfo.FileName = 'docker'
  $startInfo.UseShellExecute = $false
  $startInfo.CreateNoWindow = $true
  $startInfo.RedirectStandardOutput = $true
  $startInfo.RedirectStandardError = $true
  foreach ($argument in $Arguments) { [void]$startInfo.ArgumentList.Add($argument) }
  $native = [Diagnostics.Process]::new()
  $native.StartInfo = $startInfo
  if (-not $native.Start()) { throw 'failed to start bounded Docker client' }
  $stdoutTask = $native.StandardOutput.ReadToEndAsync()
  $stderrTask = $native.StandardError.ReadToEndAsync()
  if (-not $native.WaitForExit($TimeoutSeconds * 1000)) {
    try { $native.Kill($true) } catch { }
    if (-not $native.WaitForExit(30000)) {
      throw "Docker client did not exit within 30 seconds after tree kill: $($Arguments -join ' ')"
    }
    throw "Docker client exceeded ${TimeoutSeconds}s: $($Arguments -join ' ')"
  }
  return [pscustomobject]@{
    ExitCode = $native.ExitCode
    Stdout = $stdoutTask.GetAwaiter().GetResult()
    Stderr = $stderrTask.GetAwaiter().GetResult()
  }
}

function Assert-DockerSuccess($result, [string]$context) {
  if ($null -eq $result -or $result.ExitCode -ne 0) {
    $code = if ($null -eq $result) { 'NO_RESULT' } else { [string]$result.ExitCode }
    $detail = if ($null -eq $result) { '' } else { $result.Stderr.Trim() }
    throw "$context failed exit=$code`: $detail"
  }
}

function Get-DockerIDs([string[]]$Arguments, [string]$context) {
  $result = Invoke-DockerBounded $Arguments
  Assert-DockerSuccess $result $context
  return @(($result.Stdout -split "`r?`n") | Where-Object { $_ })
}

function Invoke-DockerCleanupChecked([string[]]$Arguments, [string]$context) {
  $result = Invoke-DockerBounded $Arguments 30
  Assert-DockerSuccess $result $context
}

function Assert-NoExactResources {
  Assert-NoW2CTestRunResidue -RunId $RunId
}

function Remove-ExactResources {
  Remove-W2CTestRunResources -RunId $RunId
  Assert-NoExactResources
}

function Assert-CanonicalResourceOwnership(
  [ValidateSet('container','volume')][string]$kind,
  [string]$identity
) {
  $inspectArguments = switch ($kind) {
    'container' { @('container','inspect','--format','{{json .Config.Labels}}',$identity) }
    'volume' { @('volume','inspect','--format','{{json .Labels}}',$identity) }
  }
  $result = Invoke-DockerBounded $inspectArguments 30
  Assert-DockerSuccess $result "inspect cluster $kind $identity before cleanup"
  try {
    $labels = $result.Stdout.Trim() | ConvertFrom-Json -AsHashtable -Depth 8 -ErrorAction Stop
  } catch {
    throw "cluster $kind $identity returned malformed labels before cleanup"
  }
  if ($null -eq $labels -or
      -not $labels.ContainsKey($testOwnerLabelKey) -or
      [string]$labels[$testOwnerLabelKey] -cne $testOwnerLabelValue -or
      -not $labels.ContainsKey($testRunLabelKey) -or
      [string]$labels[$testRunLabelKey] -cne $RunId -or
      -not $labels.ContainsKey($testCreatedAtLabelKey) -or
      [string]$labels[$testCreatedAtLabelKey] -cne [string]$testCreatedAtUnix) {
    throw "refusing to remove cluster $kind $identity because canonical ownership labels do not match run $RunId"
  }
}

function Remove-ClusterResources([string]$postgres, [string]$migrateContainer, [string]$volume) {
  foreach ($name in @($migrateContainer, $postgres)) {
    $ids = Get-DockerIDs @('ps', '-aq', '--filter', "name=^/${name}$") "list cluster container $name"
    foreach ($id in $ids) {
      Assert-CanonicalResourceOwnership container $id
      Invoke-DockerCleanupChecked @('rm', '-f', '-v', $id) "remove cluster container $name"
    }
  }
  $volumeIDs = Get-DockerIDs @('volume', 'ls', '-q', '--filter', "name=^${volume}$") "list cluster volume $volume"
  foreach ($id in $volumeIDs) {
    Assert-CanonicalResourceOwnership volume $id
    Invoke-DockerCleanupChecked @('volume', 'rm', '-f', $id) "remove cluster volume $volume"
  }
}

function Get-TreeFingerprint([string]$base, [string[]]$paths) {
  $lines = New-Object System.Collections.Generic.List[string]
  foreach ($path in @($paths | Sort-Object)) {
    $resolved = (Resolve-Path -LiteralPath $path).Path
    $relative = $resolved.Substring($base.Length).TrimStart('\').Replace('\','/')
    [void]$lines.Add("$relative`t$(Get-LowerSHA256 $resolved)")
  }
  return Get-UTF8SHA256 ($lines -join "`n")
}

function Set-TreeFilesReadOnly([string]$treeRoot) {
  $files = @(Get-ChildItem -LiteralPath $treeRoot -File -Recurse)
  if (-not $files.Count) { throw "snapshot tree has no files: $treeRoot" }
  foreach ($file in $files) {
    [IO.File]::SetAttributes($file.FullName, ($file.Attributes -bor [IO.FileAttributes]::ReadOnly))
  }
}

function Get-ReadOnlyTreeFiles([string]$treeRoot, [int]$expectedCount, [string]$context) {
  if (-not (Test-Path -LiteralPath $treeRoot -PathType Container)) { throw "$context root is missing" }
  $files = @(Get-ChildItem -LiteralPath $treeRoot -File -Recurse | Sort-Object FullName)
  if ($files.Count -ne $expectedCount) { throw "$context file cardinality is $($files.Count), want $expectedCount" }
  $writable = @($files | Where-Object { -not $_.IsReadOnly })
  if ($writable.Count) { throw "$context contains writable snapshot files: $($writable.FullName -join ',')" }
  return @($files | Select-Object -ExpandProperty FullName)
}

function Get-SnapshotFingerprint {
  $files = Get-ReadOnlyTreeFiles $snapshotRoot 57 'evidence snapshot'
  return Get-TreeFingerprint $snapshotRoot $files
}

function Assert-SnapshotUnchanged([string]$context) {
  if (-not $script:snapshotFingerprint) { throw "$context snapshot fingerprint was never established" }
  $actual = Get-SnapshotFingerprint
  if ($actual -cne $script:snapshotFingerprint) { throw "$context RunId snapshot bytes changed" }
}

function New-RunSnapshot {
  if (Test-Path -LiteralPath $snapshotRoot) { throw 'RunId snapshot path already exists' }
  [void](New-Item -ItemType Directory -Path $snapshotMigrations)
  $sourceMigrations = @(Get-ChildItem (Join-Path $root 'migrations') -File -Filter '*.up.sql' |
    Where-Object { $_.Name -match '^(\d{6})_' -and [int]$Matches[1] -le 54 } |
    Sort-Object Name)
  if ($sourceMigrations.Count -ne 54) { throw "001..054 migration cardinality is $($sourceMigrations.Count)" }
  for ($i = 0; $i -lt 54; $i++) {
    $want = '{0:D6}_' -f ($i + 1)
    if (-not $sourceMigrations[$i].Name.StartsWith($want, [StringComparison]::Ordinal)) { throw "missing or unordered migration $want" }
    Copy-Item -LiteralPath $sourceMigrations[$i].FullName -Destination (Join-Path $snapshotMigrations $sourceMigrations[$i].Name)
  }
  Copy-Item -LiteralPath $workspaceQuery -Destination $snapshotQuery
  Copy-Item -LiteralPath $workspaceSQL086 -Destination $snapshotSQL086
  $snapshotFiles = @(Get-ChildItem -LiteralPath $snapshotMigrations -File | Sort-Object Name)
  $manifestLines = New-Object System.Collections.Generic.List[string]
  foreach ($file in $snapshotFiles) { [void]$manifestLines.Add("$($file.Name)`t$(Get-LowerSHA256 $file.FullName)") }
  [IO.File]::WriteAllText($snapshotManifest, (($manifestLines -join "`n") + "`n"), [Text.UTF8Encoding]::new($false))
  Set-TreeFilesReadOnly $snapshotRoot
  $script:snapshotFingerprint = Get-SnapshotFingerprint
}

function Get-BuildSnapshotFingerprint {
  if ($script:buildSnapshotFileCount -le 4) { throw 'build snapshot file cardinality was never established' }
  $files = Get-ReadOnlyTreeFiles $buildSnapshotRoot $script:buildSnapshotFileCount 'build snapshot'
  return Get-TreeFingerprint $buildSnapshotRoot $files
}

function Assert-BuildSnapshotUnchanged([string]$context) {
  if (-not $script:buildSnapshotFingerprint) { throw "$context build snapshot fingerprint was never established" }
  $actual = Get-BuildSnapshotFingerprint
  if ($actual -cne $script:buildSnapshotFingerprint) { throw "$context RunId build snapshot bytes changed" }
}

function New-BuildSnapshot {
  if (Test-Path -LiteralPath $buildSnapshotRoot) { throw 'RunId build snapshot path already exists' }
  [void](New-Item -ItemType Directory -Path $buildSnapshotRoot)
  $sources = New-Object System.Collections.Generic.List[string]
  foreach ($path in @($dockerfile,(Join-Path $root '.dockerignore'),(Join-Path $root 'go.mod'),(Join-Path $root 'go.sum'))) {
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw "build input missing: $path" }
    [void]$sources.Add((Resolve-Path -LiteralPath $path).Path)
  }
  foreach ($directory in @('cmd','internal','pkg')) {
    $sourceDirectory = Join-Path $root $directory
    if (-not (Test-Path -LiteralPath $sourceDirectory -PathType Container)) { throw "build source directory missing: $directory" }
    foreach ($file in Get-ChildItem -LiteralPath $sourceDirectory -File -Filter '*.go' -Recurse) { [void]$sources.Add($file.FullName) }
  }
  $orderedSources = @($sources | Sort-Object -Unique)
  if ($orderedSources.Count -le 4) { throw 'build snapshot has no Go source files' }
  foreach ($source in $orderedSources) {
    $relative = $source.Substring($root.Length).TrimStart('\')
    $destination = Join-Path $buildSnapshotRoot $relative
    $destinationDirectory = Split-Path -Parent $destination
    if (-not (Test-Path -LiteralPath $destinationDirectory)) { [void](New-Item -ItemType Directory -Path $destinationDirectory -Force) }
    Copy-Item -LiteralPath $source -Destination $destination
  }
  $script:buildSnapshotFileCount = $orderedSources.Count
  Set-TreeFilesReadOnly $buildSnapshotRoot
  $script:buildSnapshotFingerprint = Get-BuildSnapshotFingerprint
}

function Get-OCIImageIdentity([string]$image, [string]$displayName) {
  $indexRaw = @(docker image inspect $image 2>&1)
  if ($LASTEXITCODE -ne 0) { throw "$displayName image inspect failed: $($indexRaw -join ' ')" }
  $index = (($indexRaw -join "`n") | ConvertFrom-Json)[0]
  if ($index.Descriptor.mediaType -notmatch 'image.index' -or $index.Descriptor.digest -notmatch '^sha256:[a-f0-9]{64}$') { throw "local $displayName image is not an OCI index identity" }
  $platformRaw = @(docker image inspect --platform linux/amd64 $image 2>&1)
  if ($LASTEXITCODE -ne 0) { throw "$displayName platform inspect failed: $($platformRaw -join ' ')" }
  $platform = (($platformRaw -join "`n") | ConvertFrom-Json)[0]
  if ($platform.Descriptor.mediaType -notmatch 'image.manifest' -or $platform.Descriptor.digest -notmatch '^sha256:[a-f0-9]{64}$' -or $platform.Os -ne 'linux' -or $platform.Architecture -ne 'amd64') { throw "local $displayName linux/amd64 platform identity is invalid" }
  if ($index.Descriptor.digest -eq $platform.Descriptor.digest) { throw 'OCI index and platform manifest digests unexpectedly coincide' }
  return [pscustomobject]@{
    Index = [string]$index.Descriptor.digest
    Platform = [string]$platform.Descriptor.digest
    OS = [string]$platform.Os
    Architecture = [string]$platform.Architecture
    Variant = if ($platform.Variant) { [string]$platform.Variant } else { '' }
  }
}

function Invoke-SQL([string]$sql) {
  $lines = @(docker exec -e "PGPASSWORD=$publicPassword" $script:activePostgres psql -X -qAt -v ON_ERROR_STOP=1 -h 127.0.0.1 -U postgres -d $database -c $sql 2>&1)
  if ($LASTEXITCODE -ne 0) { throw "SQL command failed: $((@($lines | Select-Object -Last 8)) -join ' ')" }
}

function Assert-ExactJSONKeys([Collections.IDictionary]$Object,[string[]]$Expected,[string]$Context) {
  $actual = @($Object.Keys | ForEach-Object { [string]$_ })
  if ($actual.Count -ne $Expected.Count -or @($Expected | Where-Object { -not ($actual -ccontains $_) }).Count) {
    throw "$Context keys are not exact"
  }
}

function Assert-NoDuplicateJSONProperties([System.Text.Json.JsonElement]$Element,[string]$Context,[int]$Depth) {
  if ($Depth -gt 64) { throw "$Context exceeds structural depth limit" }
  if ($Element.ValueKind -eq [System.Text.Json.JsonValueKind]::Object) {
    $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($property in $Element.EnumerateObject()) {
      if (-not $seen.Add($property.Name)) { throw "$Context contains duplicate object properties" }
      Assert-NoDuplicateJSONProperties $property.Value $Context ($Depth + 1)
    }
  }
  elseif ($Element.ValueKind -eq [System.Text.Json.JsonValueKind]::Array) {
    foreach ($item in $Element.EnumerateArray()) {
      Assert-NoDuplicateJSONProperties $item $Context ($Depth + 1)
    }
  }
}

function Assert-StrictJSONStructure([string]$JSON,[int]$MaximumBytes,[string]$Context) {
  $bytes = [Text.Encoding]::UTF8.GetByteCount($JSON)
  if ($bytes -lt 2 -or $bytes -gt $MaximumBytes) { throw "$Context byte limit violated" }
  $document = $null
  try {
    $options = [System.Text.Json.JsonDocumentOptions]::new()
    $options.AllowTrailingCommas = $false
    $options.CommentHandling = [System.Text.Json.JsonCommentHandling]::Disallow
    $options.MaxDepth = 64
    $document = [System.Text.Json.JsonDocument]::Parse($JSON,$options)
    Assert-NoDuplicateJSONProperties $document.RootElement $Context 0
  }
  catch {
    throw "$Context structural parse failed"
  }
  finally {
    if ($null -ne $document) { $document.Dispose() }
  }
}

function Assert-SortedStringArray($Value,[int]$MaximumCount,[string]$Context) {
  if ($Value -isnot [Collections.IList] -or $Value -is [string]) { throw "$Context is not an array" }
  $items = @($Value)
  if ($items.Count -gt $MaximumCount) { throw "$Context exceeds item limit" }
  $previous = $null
  foreach ($item in $items) {
    if ($item -isnot [string] -or [string]::IsNullOrEmpty($item) -or $item.Length -gt 4096 -or
        $item -match '[\x00-\x1F\x7F]') { throw "$Context contains an invalid string" }
    if ($null -ne $previous -and [StringComparer]::Ordinal.Compare($previous,$item) -ge 0) {
      throw "$Context is not strictly sorted and unique"
    }
    $previous = $item
  }
}

function Parse-CatalogDocument([string]$JSON) {
  Assert-StrictJSONStructure $JSON $maxCatalogDocumentBytes 'catalog document'
  try {
    $document = $JSON | ConvertFrom-Json -AsHashtable -NoEnumerate -ErrorAction Stop
  }
  catch {
    throw 'catalog document JSON decode failed'
  }
  if ($document -isnot [Collections.IDictionary]) { throw 'catalog document is not an object' }
  Assert-ExactJSONKeys $document @('abi','server_version_num','schema_version','schema_dirty','counts','missing','extra','members') 'catalog document'
  if ($document['abi'] -isnot [string] -or $document['abi'] -cne 'schema54_object_count_evidence_v1' -or
      (($document['server_version_num'] -isnot [int]) -and ($document['server_version_num'] -isnot [long])) -or
      (($document['schema_version'] -isnot [int]) -and ($document['schema_version'] -isnot [long])) -or
      $document['schema_dirty'] -isnot [bool] -or $document['server_version_num'] -ne 160014 -or
      $document['schema_version'] -ne 54 -or $document['schema_dirty']) {
    throw 'catalog document fixed boundary is invalid'
  }
  if ($document['counts'] -isnot [Collections.IDictionary]) { throw 'catalog document counts is not an object' }
  Assert-ExactJSONKeys $document['counts'] @('functions','relations','triggers','extensions','overloads','members') 'catalog document counts'
  foreach ($key in @('functions','relations','triggers','extensions','overloads','members')) {
    $value = $document['counts'][$key]
    if ((($value -isnot [int]) -and ($value -isnot [long])) -or $value -lt 0 -or $value -gt 75) {
      throw "catalog document counts.$key is invalid"
    }
  }
  foreach ($side in @('missing','extra')) {
    if ($document[$side] -isnot [Collections.IDictionary]) { throw "catalog document $side is not an object" }
    Assert-ExactJSONKeys $document[$side] @('functions','relations','triggers','extensions','overloads') "catalog document $side"
    foreach ($family in @('functions','relations','triggers','extensions','overloads')) {
      Assert-SortedStringArray $document[$side][$family] 512 "catalog document $side.$family"
    }
  }
  Assert-SortedStringArray $document['members'] 75 'catalog document members'
  if (@($document['members']).Count -ne $document['counts']['members']) { throw 'catalog document member count is inconsistent' }
  return $document
}

function New-FamilyExpectations {
  param(
    [string[]]$Functions = @(),
    [string[]]$Relations = @(),
    [string[]]$Triggers = @(),
    [string[]]$Extensions = @(),
    [string[]]$Overloads = @()
  )
  return @{
    functions=@($Functions); relations=@($Relations); triggers=@($Triggers)
    extensions=@($Extensions); overloads=@($Overloads)
  }
}

function Assert-ExpectedFamilies([Collections.IDictionary]$Actual,[Collections.IDictionary]$Expected,[string]$Context) {
  $keys = @('functions','relations','triggers','extensions','overloads')
  Assert-ExactJSONKeys $Actual $keys "$Context actual"
  Assert-ExactJSONKeys $Expected $keys "$Context expected"
  foreach ($key in $keys) {
    $actualItems = @($Actual[$key])
    $expectedItems = @($Expected[$key])
    if ($actualItems.Count -ne $expectedItems.Count) { throw "$Context $key cardinality mismatch" }
    for ($index = 0; $index -lt $actualItems.Count; $index++) {
      if ($actualItems[$index] -cne $expectedItems[$index]) { throw "$Context $key identity mismatch" }
    }
  }
}

function Invoke-CatalogQuery([bool]$allowReject) {
  $lines = @(docker exec -e "PGPASSWORD=$publicPassword" $script:activePostgres psql -X -qAt -v ON_ERROR_STOP=1 -h 127.0.0.1 -U postgres -d $database -f '/evidence/schema54_object_count_evidence_v1.sql' 2>&1)
  $code = $LASTEXITCODE
  $diagnosticParts = @($lines | Select-Object -Last 8 | ForEach-Object {
    $raw = [string]$_
    if ($raw.Length -gt 256) { $raw = '...[tail]' + $raw.Substring($raw.Length - 256) }
    ConvertTo-Json -Compress -InputObject $raw
  })
  $diagnostic = if ($diagnosticParts.Count) { $diagnosticParts -join ' | ' } else { '<empty>' }
  if ($diagnostic.Length -gt 2048) {
    $prefix = '...[truncated]'
    $diagnostic = $prefix + $diagnostic.Substring($diagnostic.Length - (2048 - $prefix.Length))
  }
  if ($code -ne 0) {
    throw "catalog transport command failed exit=$code output_tail=$diagnostic"
  }
  $records = @($lines | ForEach-Object { ([string]$_).Trim() } | Where-Object { $_.Length -gt 0 })
  if ($records.Count -ne 1) { throw "catalog transport envelope line cardinality is $($records.Count) output_tail=$diagnostic" }
  Assert-StrictJSONStructure $records[0] $maxCatalogEnvelopeBytes 'catalog transport envelope'
  try {
    $envelope = $records[0] | ConvertFrom-Json -AsHashtable -NoEnumerate -ErrorAction Stop
  } catch {
    throw "catalog transport envelope parse failed output_tail=$diagnostic"
  }
  if ($envelope -isnot [Collections.IDictionary]) { throw "catalog transport envelope is not an object output_tail=$diagnostic" }
  $expectedKeys = @('transport','accepted','document_json')
  $actualKeys = @($envelope.Keys | ForEach-Object { [string]$_ })
  if ($actualKeys.Count -ne $expectedKeys.Count -or @($expectedKeys | Where-Object { -not ($actualKeys -ccontains $_) }).Count) {
    throw "catalog transport envelope keys are not exact output_tail=$diagnostic"
  }
  if ($envelope['transport'] -isnot [string] -or $envelope['transport'] -cne 'schema54_catalog_transport_v1') {
    throw "catalog transport envelope constant is invalid output_tail=$diagnostic"
  }
  if ($envelope['accepted'] -isnot [bool]) { throw "catalog transport envelope accepted type is invalid output_tail=$diagnostic" }
  if ($envelope['document_json'] -isnot [string]) { throw "catalog transport envelope document_json type is invalid output_tail=$diagnostic" }
  if ([string]::IsNullOrWhiteSpace($envelope['document_json'])) { throw "catalog transport envelope document_json is empty output_tail=$diagnostic" }
  $document = Parse-CatalogDocument $envelope['document_json']
  if (-not $envelope['accepted']) {
    if ($allowReject) { return [pscustomobject]@{ Rejected = $true; JSON = $envelope['document_json']; Document = $document } }
    throw "catalog transport envelope rejected positive boundary output_tail=$diagnostic"
  }
  return [pscustomobject]@{ Rejected = $false; JSON = $envelope['document_json']; Document = $document }
}

function Get-SQL086Digests {
  $lines = @(docker exec -e "PGPASSWORD=$publicPassword" $script:activePostgres psql -X -qAt -F '|' -v ON_ERROR_STOP=1 -h 127.0.0.1 -U postgres -d $database -f '/evidence/086_m55_schema54_legacy_manifest.sql' 2>&1)
  if ($LASTEXITCODE -ne 0) { throw "SQL086 rejected clean Schema54: $((@($lines | Select-Object -Last 10)) -join ' ')" }
  $rows = @($lines | Where-Object { $_ -match '^(M29_V1|M52_STUB|M29_M34_EXPLICIT_V1|AUTH_CLOSURE_V1)\|' })
  if ($rows.Count -ne 4) { throw "SQL086 digest row cardinality is $($rows.Count)" }
  $digests = @{}
  foreach ($row in $rows) {
    $parts = ([string]$row).Split([char]'|')
    switch ($parts[0]) {
      'M29_V1' { if ($parts.Count -ne 3) { throw 'M29_V1 digest arity changed' }; $digests['M29_V1.catalog_sha256']=$parts[1]; $digests['M29_V1.acl_sha256']=$parts[2] }
      'M52_STUB' { if ($parts.Count -ne 3) { throw 'M52_STUB digest arity changed' }; $digests['M52_STUB.catalog_sha256']=$parts[1]; $digests['M52_STUB.acl_sha256']=$parts[2] }
      'M29_M34_EXPLICIT_V1' { if ($parts.Count -ne 2) { throw 'M29_M34_EXPLICIT_V1 digest arity changed' }; $digests['M29_M34_EXPLICIT_V1.catalog_sha256']=$parts[1] }
      'AUTH_CLOSURE_V1' { if ($parts.Count -ne 2) { throw 'AUTH_CLOSURE_V1 digest arity changed' }; $digests['AUTH_CLOSURE_V1.acl_sha256']=$parts[1] }
    }
  }
  if ($digests.Count -ne 6 -or @($digests.Values | Where-Object { $_ -notmatch '^[a-f0-9]{64}$' }).Count) { throw 'SQL086 exact six digest values are invalid' }
  return ,$digests
}

function Assert-DigestMapsEqual([hashtable]$expected, [hashtable]$actual, [string]$context) {
  $keys = @('AUTH_CLOSURE_V1.acl_sha256','M29_M34_EXPLICIT_V1.catalog_sha256','M29_V1.acl_sha256','M29_V1.catalog_sha256','M52_STUB.acl_sha256','M52_STUB.catalog_sha256')
  if ($expected.Count -ne 6 -or $actual.Count -ne 6) { throw "$context SQL086 digest cardinality changed" }
  foreach ($key in $keys) { if ($expected[$key] -cne $actual[$key]) { throw "$context SQL086 digest $key changed" } }
}

function Invoke-Candidate([string]$json, [hashtable]$digests, $imageIdentity) {
  if ($script:toolsImageID -notmatch '^sha256:[a-f0-9]{64}$') { throw 'immutable tools image ID was not established' }
  $dockerArgs = @(
    'run','--rm','-i','--network','none','--label',$label,
    '--label',$testOwnerLabel,'--label',$testRunLabel,'--label',$testCreatedAtLabel,
    '--cpus','0.5','--memory','256m','--memory-swap','256m','--pids-limit','64',
    '-v',"${snapshotRoot}:/evidence:ro",$script:toolsImageID,
    '--query-sha256',(Get-LowerSHA256 $snapshotQuery),'--sql086-sha256',(Get-LowerSHA256 $snapshotSQL086),
    '--migrations-manifest','/evidence/migrations.tsv','--oci-index-digest',$imageIdentity.Index,
    '--platform-manifest-digest',$imageIdentity.Platform,'--os',$imageIdentity.OS,'--architecture',$imageIdentity.Architecture,
    '--digest-auth-closure-acl',$digests['AUTH_CLOSURE_V1.acl_sha256'],
    '--digest-m29-m34-explicit-catalog',$digests['M29_M34_EXPLICIT_V1.catalog_sha256'],
    '--digest-m29-acl',$digests['M29_V1.acl_sha256'],'--digest-m29-catalog',$digests['M29_V1.catalog_sha256'],
    '--digest-m52-stub-acl',$digests['M52_STUB.acl_sha256'],'--digest-m52-stub-catalog',$digests['M52_STUB.catalog_sha256']
  )
  if ($imageIdentity.Variant) { $dockerArgs += @('--variant',$imageIdentity.Variant) }
  $lines = @($json | docker @dockerArgs 2>&1)
  if ($LASTEXITCODE -ne 0) { throw "candidate CLI rejected positive evidence: $((@($lines | Select-Object -Last 8)) -join ' ')" }
  if ($lines.Count -ne 6 -or $lines[0] -ne 'status=CANDIDATE_NOT_APPROVED') { throw 'candidate CLI output contract changed' }
  return (($lines -join "`n") + "`n")
}

function Test-ReversibleMutation(
  [string]$name,[string]$mutateSQL,[string]$restoreSQL,[string]$baseline,$imageIdentity,
  [hashtable]$expectedMissing,[hashtable]$expectedExtra
) {
  $baselineDigests = @{}
  foreach ($key in $script:activeDigests.Keys) { $baselineDigests[$key]=$script:activeDigests[$key] }
  $mutated = $false
  try {
    Invoke-SQL $mutateSQL
    $mutated = $true
    $outcome = Invoke-CatalogQuery $true
    if (-not $outcome.Rejected) { throw "$name mutation returned accepted=true" }
    Assert-ExpectedFamilies $outcome.Document['missing'] $expectedMissing "$name missing"
    Assert-ExpectedFamilies $outcome.Document['extra'] $expectedExtra "$name extra"
  } finally {
    if ($mutated) { Invoke-SQL $restoreSQL }
  }
  $restoredDigests = Get-SQL086Digests
  Assert-DigestMapsEqual $baselineDigests $restoredDigests $name
  $script:activeDigests = $restoredDigests
  $restored = Invoke-Candidate (Invoke-CatalogQuery $false).JSON $script:activeDigests $imageIdentity
  if ($restored -cne $baseline) { throw "$name restoration is not byte-identical" }
  Write-Host "mutation=$name psql_exit=0 transport=STRICT accepted=false missing_extra=EXACT candidate_restoration=BYTE_IDENTICAL sql086_restoration=BYTE_IDENTICAL"
}

function Invoke-FreshCluster([int]$round,[bool]$runMutations,$imageIdentity) {
  $postgres = "w2cpay-schema54-count-pg-$RunId-$round"
  $volume = "w2cpay-schema54-count-data-$RunId-$round"
  $migrateContainer = "w2cpay-schema54-count-migrate-$RunId-$round"
  $script:activePostgres = $postgres
  try {
    docker volume create --label $label --label $testOwnerLabel --label $testRunLabel --label $testCreatedAtLabel $volume | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "round $round volume creation failed" }
    $reference = "postgres@$($imageIdentity.Index)"
    $pgArgs = @('run','-d','--name',$postgres,'--label',$label,
      '--label',$testOwnerLabel,'--label',$testRunLabel,'--label',$testCreatedAtLabel,
      '--platform','linux/amd64','--network',$network,
      '--cpus','1.0','--memory','768m','--memory-swap','768m','--pids-limit','256','--shm-size','128m',
      '-v',"${volume}:/var/lib/postgresql/data",'-v',"${snapshotRoot}:/evidence:ro",'-e',"POSTGRES_DB=$database",'-e','POSTGRES_USER=postgres',
      '-e',"POSTGRES_PASSWORD=$publicPassword",'-e','POSTGRES_INITDB_ARGS=--auth-host=scram-sha-256 --auth-local=scram-sha-256',
      $reference,'-c','ssl=off','-c','password_encryption=scram-sha-256','-c','max_connections=30')
    $containerID = @(docker @pgArgs 2>&1)
    if ($LASTEXITCODE -ne 0) { throw "round $round PostgreSQL creation failed: $($containerID -join ' ')" }
    $ready=$false;$consecutive=0
    foreach ($attempt in 1..90) {
      docker exec -e "PGPASSWORD=$publicPassword" $postgres pg_isready -h 127.0.0.1 -U postgres -d $database 2>$null | Out-Null
      if ($LASTEXITCODE -eq 0) { $consecutive++ } else { $consecutive=0 }
      if ($consecutive -ge 3) { $ready=$true;break }
      Start-Sleep -Milliseconds 750
    }
    if (-not $ready) { throw "round $round PostgreSQL did not become ready" }
    $migrationArgs = @('run','--rm','--name',$migrateContainer,'--label',$label,
      '--label',$testOwnerLabel,'--label',$testRunLabel,'--label',$testCreatedAtLabel,
      '--network',$network,
      '--cpus','1.0','--memory','512m','--memory-swap','512m','--pids-limit','128','-v',"${snapshotRoot}:/evidence:ro",
      '-e','W2CPAY_ENVIRONMENT=test','-e',"W2CPAY_DATABASE_URL=postgres://postgres:${publicPassword}@${postgres}:5432/${database}?sslmode=disable",
      '-e','W2CPAY_MIGRATIONS_DIR=/evidence/migrations','--entrypoint','/migrate',$script:toolsImageID,'up')
    $migrationOutput = @(docker @migrationArgs 2>&1)
    if ($LASTEXITCODE -ne 0) { throw "round $round migration failed: $((@($migrationOutput | Select-Object -Last 12)) -join ' ')" }
    $boundary = @(docker exec -e "PGPASSWORD=$publicPassword" $postgres psql -X -qAt -h 127.0.0.1 -U postgres -d $database -c "SELECT current_setting('server_version_num')||'|'||version||'|'||dirty||'|'||pg_is_in_recovery() FROM public.schema_migrations" 2>&1)
    if ($LASTEXITCODE -ne 0 -or ($boundary -join '').Trim() -ne '160014|54|false|false') { throw "round $round exact boundary mismatch: $($boundary -join ' ')" }
    $script:activeDigests = Get-SQL086Digests
    $q1=Invoke-CatalogQuery $false;$q2=Invoke-CatalogQuery $false
    if ($q1.JSON -cne $q2.JSON) { throw "round $round positive query is not byte-identical" }
    $candidate1=Invoke-Candidate $q1.JSON $script:activeDigests $imageIdentity
    $candidate2=Invoke-Candidate $q2.JSON $script:activeDigests $imageIdentity
    if ($candidate1 -cne $candidate2) { throw "round $round candidate is not byte-identical" }
    if ($runMutations) {
      $functionMutate=@'
BEGIN;
ALTER FUNCTION payments.build_paid_reconciliation_history_v1(uuid) RENAME TO build_paid_reconciliation_history_v1_schema54_original;
CREATE FUNCTION payments.build_paid_reconciliation_history_v1(uuid) RETURNS jsonb LANGUAGE sql STABLE AS $body$ SELECT jsonb_build_object('candidate', $1) $body$;
COMMIT;
'@
      $functionRestore=@'
BEGIN;
DROP FUNCTION payments.build_paid_reconciliation_history_v1(uuid);
ALTER FUNCTION payments.build_paid_reconciliation_history_v1_schema54_original(uuid) RENAME TO build_paid_reconciliation_history_v1;
COMMIT;
'@
      $extraFunctionMutate=@'
BEGIN;
CREATE FUNCTION payments.build_paid_reconciliation_history_v1(text) RETURNS jsonb LANGUAGE sql STABLE AS $body$ SELECT jsonb_build_object('candidate', $1) $body$;
ALTER FUNCTION payments.build_paid_reconciliation_history_v1(text) OWNER TO w2cpay_state_owner;
COMMIT;
'@
      $extraFunctionRestore='DROP FUNCTION payments.build_paid_reconciliation_history_v1(text)'
      $ambientFunctionMutate=@'
BEGIN;
DROP TRIGGER trg_invoices_guard_insert ON payments.invoices;
CREATE TRIGGER trg_invoices_guard_insert BEFORE INSERT ON payments.invoices FOR EACH ROW EXECUTE FUNCTION payments.initialize_invoice_aggregate();
COMMIT;
'@
      $ambientFunctionRestore=@'
BEGIN;
DROP TRIGGER trg_invoices_guard_insert ON payments.invoices;
CREATE TRIGGER trg_invoices_guard_insert BEFORE INSERT ON payments.invoices FOR EACH ROW EXECUTE FUNCTION payments.guard_invoice_insert();
COMMIT;
'@

      $none = New-FamilyExpectations
      $functionReplacementMissing = New-FamilyExpectations -Functions @('payments.build_paid_reconciliation_history_v1(uuid)')
      $functionOverloadExtra = New-FamilyExpectations -Functions @('payments.build_paid_reconciliation_history_v1(text)')
      $relationRenameMissing = New-FamilyExpectations -Relations @('chain.chain_activation_impacted_invoices_v1')
      $wrongSchemaExtra = New-FamilyExpectations -Relations @('audit.chain_activation_impacted_invoices_v1')
      $selectedDisabledMissing = New-FamilyExpectations -Triggers @('infra.outbox_events.contained_paid_outbox_fence')
      $unknownTriggerExtra = New-FamilyExpectations -Triggers @('payments.invoices.schema54_candidate_extra_trigger')
      $extensionSchemaMissing = New-FamilyExpectations -Extensions @('pgcrypto') -Overloads @('pgcrypto-required')
      $extensionSchemaExtra = New-FamilyExpectations -Extensions @('E|pgcrypto|version=1.3|owner=postgres|schema=chain') -Overloads @(
        'chain.digest(bytea, text)','chain.digest(text, text)','chain.gen_random_bytes(integer)'
      )
      $overloadMembershipMissing = New-FamilyExpectations -Overloads @('pgcrypto-required')
      $ambientDropMissing = New-FamilyExpectations -Triggers @('payments.manual_review_cases.runtime_disposition_truncate_fence')
      $ambientRenameMissing = New-FamilyExpectations -Triggers @('infra.outbox_events.runtime_disposition_fence')
      $ambientRenameExtra = New-FamilyExpectations -Triggers @('infra.outbox_events.schema54_candidate_ambient_renamed')
      $ambientDisabledMissing = New-FamilyExpectations -Triggers @('payments.payment_reconciliation_findings.runtime_disposition_fence')
      $ambientFunctionMissing = New-FamilyExpectations -Triggers @('payments.invoices.trg_invoices_guard_insert')

      Test-ReversibleMutation 'functions-same-count-replacement' $functionMutate $functionRestore $candidate1 $imageIdentity $functionReplacementMissing $none
      Test-ReversibleMutation 'functions-extra-overload' $extraFunctionMutate $extraFunctionRestore $candidate1 $imageIdentity $none $functionOverloadExtra
      Test-ReversibleMutation 'relations-rename' 'ALTER TABLE chain.chain_activation_impacted_invoices_v1 RENAME TO chain_activation_impacted_invoices_v1_schema54_mutated' 'ALTER TABLE chain.chain_activation_impacted_invoices_v1_schema54_mutated RENAME TO chain_activation_impacted_invoices_v1' $candidate1 $imageIdentity $relationRenameMissing $none
      Test-ReversibleMutation 'relations-wrong-schema-same-basename' 'CREATE TABLE audit.chain_activation_impacted_invoices_v1 (schema54_candidate bigint)' 'DROP TABLE audit.chain_activation_impacted_invoices_v1' $candidate1 $imageIdentity $none $wrongSchemaExtra
      Test-ReversibleMutation 'triggers-disable' 'ALTER TABLE infra.outbox_events DISABLE TRIGGER contained_paid_outbox_fence' 'ALTER TABLE infra.outbox_events ENABLE TRIGGER contained_paid_outbox_fence' $candidate1 $imageIdentity $selectedDisabledMissing $none
      Test-ReversibleMutation 'triggers-extra-on-expected-relation' 'CREATE TRIGGER schema54_candidate_extra_trigger BEFORE INSERT ON payments.invoices FOR EACH ROW EXECUTE FUNCTION payments.guard_invoice_protected_update()' 'DROP TRIGGER schema54_candidate_extra_trigger ON payments.invoices' $candidate1 $imageIdentity $none $unknownTriggerExtra
      Test-ReversibleMutation 'extension-schema-identity' 'ALTER EXTENSION pgcrypto SET SCHEMA chain' 'ALTER EXTENSION pgcrypto SET SCHEMA public' $candidate1 $imageIdentity $extensionSchemaMissing $extensionSchemaExtra
      Test-ReversibleMutation 'overload-membership' 'ALTER EXTENSION pgcrypto DROP FUNCTION public.digest(bytea,text)' 'ALTER EXTENSION pgcrypto ADD FUNCTION public.digest(bytea,text)' $candidate1 $imageIdentity $overloadMembershipMissing $none
      Test-ReversibleMutation 'ambient-trigger-drop' 'DROP TRIGGER runtime_disposition_truncate_fence ON payments.manual_review_cases' 'CREATE TRIGGER runtime_disposition_truncate_fence BEFORE TRUNCATE ON payments.manual_review_cases FOR EACH STATEMENT EXECUTE FUNCTION infra.guard_money_path_disposition_v1()' $candidate1 $imageIdentity $ambientDropMissing $none
      Test-ReversibleMutation 'ambient-trigger-rename' 'ALTER TRIGGER runtime_disposition_fence ON infra.outbox_events RENAME TO schema54_candidate_ambient_renamed' 'ALTER TRIGGER schema54_candidate_ambient_renamed ON infra.outbox_events RENAME TO runtime_disposition_fence' $candidate1 $imageIdentity $ambientRenameMissing $ambientRenameExtra
      Test-ReversibleMutation 'ambient-trigger-disable' 'ALTER TABLE payments.payment_reconciliation_findings DISABLE TRIGGER runtime_disposition_fence' 'ALTER TABLE payments.payment_reconciliation_findings ENABLE TRIGGER runtime_disposition_fence' $candidate1 $imageIdentity $ambientDisabledMissing $none
      Test-ReversibleMutation 'ambient-trigger-function-identity' $ambientFunctionMutate $ambientFunctionRestore $candidate1 $imageIdentity $ambientFunctionMissing $none
    }
    Write-Host "fresh_cluster_round=$round positive_repeatability=BYTE_IDENTICAL"
    return $candidate1
  } finally {
    $script:activePostgres=$null
    Remove-ClusterResources $postgres $migrateContainer $volume
  }
}

try {
  foreach ($path in @($workspaceQuery,$workspaceSQL086,$dockerfile)) { if (-not (Test-Path -LiteralPath $path)) { throw "required input missing: $path" } }
  Write-Stage 'evidence_snapshot_start'
  New-RunSnapshot
  Write-Stage 'evidence_snapshot_done'
  Write-Stage 'build_snapshot_start'
  New-BuildSnapshot
  Write-Stage 'build_snapshot_done'
  Write-Stage 'image_identity_start'
  $identity=Get-OCIImageIdentity $postgresImage 'PostgreSQL'
  $builderIdentity=Get-OCIImageIdentity $golangBuildImage 'Go builder'
  Write-Stage 'image_identity_done'
  $builderReference="$golangBuildRepository@$($builderIdentity.Platform)"
  Write-Stage 'tools_build_start'
  docker build --progress=plain --file $buildSnapshotDockerfile --build-arg "GO_BUILD_IMAGE=$builderReference" --tag $toolsImage --label $label --label $testOwnerLabel --label $testRunLabel --label $testCreatedAtLabel $buildSnapshotRoot 2>&1 |
    ForEach-Object {
      [Console]::Out.WriteLine([string]$_)
      [Console]::Out.Flush()
    }
  if ($LASTEXITCODE -ne 0) { throw "test tools image build failed exit=$LASTEXITCODE" }
  $toolsInspect=Invoke-DockerBounded @('image','inspect','--format','{{.Id}}',$toolsImage)
  Assert-DockerSuccess $toolsInspect 'inspect immutable tools image ID'
  $toolsIDs=@(($toolsInspect.Stdout -split "`r?`n") | Where-Object { $_ })
  if ($toolsIDs.Count -ne 1 -or $toolsIDs[0] -notmatch '^sha256:[a-f0-9]{64}$') { throw 'built tools image did not resolve to one immutable image ID' }
  $script:toolsImageID=$toolsIDs[0]
  Assert-BuildSnapshotUnchanged 'post-build'
  Assert-SnapshotUnchanged 'post-build'
  Write-Stage 'tools_build_done'
  docker network create --internal --label $label --label $testOwnerLabel --label $testRunLabel --label $testCreatedAtLabel $network | Out-Null
  if ($LASTEXITCODE -ne 0) { throw 'internal disposable network creation failed' }
  Write-Stage 'cluster1_start'
  $first=Invoke-FreshCluster 1 $true $identity
  Write-Stage 'cluster1_done'
  Write-Stage 'cluster2_start'
  $second=Invoke-FreshCluster 2 $false $identity
  Write-Stage 'cluster2_done'
  if ($first -cne $second) { throw 'two fresh Schema54 clusters produced different candidate bytes' }
  Write-Stage 'pre_success'
  Assert-BuildSnapshotUnchanged 'pre-success'
  Assert-SnapshotUnchanged 'pre-success'
  $querySHA256 = Get-LowerSHA256 $snapshotQuery
  $sql086SHA256 = Get-LowerSHA256 $snapshotSQL086
} finally {
  Write-Stage 'cleanup_start'
  $finalError=$null
  try { Remove-ExactResources } catch { $finalError=$_ }
  try {
    foreach ($snapshot in @(
      [pscustomobject]@{ Path=$snapshotRoot; Kind='evidence' },
      [pscustomobject]@{ Path=$buildSnapshotRoot; Kind='build' }
    )) {
      if (Test-Path -LiteralPath $snapshot.Path) {
        if ($snapshot.Kind -eq 'evidence' -and $script:snapshotFingerprint) { Assert-SnapshotUnchanged 'finally' }
        if ($snapshot.Kind -eq 'build' -and $script:buildSnapshotFingerprint) { Assert-BuildSnapshotUnchanged 'finally' }
        $resolved=(Resolve-Path -LiteralPath $snapshot.Path).Path
        $expected=[IO.Path]::GetFullPath($snapshot.Path)
        if ($resolved -cne $expected -or -not $resolved.StartsWith([IO.Path]::GetFullPath([IO.Path]::GetTempPath()),[StringComparison]::OrdinalIgnoreCase)) { throw "refusing unexpected $($snapshot.Kind) snapshot cleanup target" }
        Remove-Item -LiteralPath $resolved -Recurse -Force
      }
    }
    if ((Test-Path -LiteralPath $snapshotRoot) -or (Test-Path -LiteralPath $buildSnapshotRoot)) { throw 'RunId snapshot cleanup failed' }
  } catch { if (-not $finalError) { $finalError=$_ } }
  if ($finalError) { throw $finalError }
  Write-Stage 'cleanup_done'
}

# Success is intentionally emitted only after exact, inspect-verified Docker
# cleanup and the independent no-residue assertion have both completed.
[Console]::Out.Write($first)
foreach ($key in @('AUTH_CLOSURE_V1.acl_sha256','M29_M34_EXPLICIT_V1.catalog_sha256','M29_V1.acl_sha256','M29_V1.catalog_sha256','M52_STUB.acl_sha256','M52_STUB.catalog_sha256')) { Write-Host "sql086_digest[$key]=$($script:activeDigests[$key])" }
Write-Host 'schema54_object_count_evidence_v1=PASS'
Write-Host "snapshot_sha256=$($script:snapshotFingerprint)"
Write-Host "build_snapshot_sha256=$($script:buildSnapshotFingerprint)"
Write-Host "build_snapshot_files=$($script:buildSnapshotFileCount)"
Write-Host "query_sha256=$querySHA256"
Write-Host "sql086_sha256=$sql086SHA256"
Write-Host "oci_index_digest=$($identity.Index)"
Write-Host "platform_manifest_digest=$($identity.Platform)"
Write-Host "builder_oci_index_digest=$($builderIdentity.Index)"
Write-Host "builder_platform_manifest_digest=$($builderIdentity.Platform)"
Write-Host "tools_image_id=$($script:toolsImageID)"
Write-Host 'inventory_scope=selected_security_critical_75 identity_neighborhood_only=true full_schema_closure=false'
Write-Host 'execution_scope=core_child_direct parent_supervisor_dynamic_verified=false'
Write-Host 'counts=31/23/17/1/3 members=75 sorted_unique=true scope=selected_identity_neighborhood'
Write-Host 'mutation_contract=12 semantic_rejection=accepted_false strict_missing_extra=exact'
Write-Host 'ambient_trigger_boundary=relation_name+trigger_name+tgenabled_O+function_identity trigger_definition_semantics_bound=false p1=timing_events_level_when_not_bound'
Write-Host 'status=CANDIDATE_NOT_APPROVED activation=none'
Write-Host 'TEST-ONLY AUTH: fixed public SCRAM credential on an unpublished internal Docker network; ssl=off; this is explicitly NOT TLS evidence'
