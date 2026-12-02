[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

if ($env:W2CPAY_RUN_SCHEMA54_SELECTED_TRIGGER_DIAGNOSTIC -ne 'I_UNDERSTAND_THIS_CREATES_AND_DESTROYS_ONE_DISPOSABLE_SCHEMA54_CLUSTER') {
  throw 'explicit disposable Schema54 selected-trigger diagnostic opt-in required'
}

$root = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$dockerLifecycleModule = Join-Path $root 'tests\docker\W2CPayDockerTestLifecycle.psd1'
Import-Module -Name $dockerLifecycleModule -Force -ErrorAction Stop
$runId = [Guid]::NewGuid().ToString('N')
$label = "w2cpay.schema54.triggerdiag=$runId"
$testOwnerLabelKey = 'w2cpay.test'
$testOwnerLabelValue = 'true'
$testOwnerLabel = "$testOwnerLabelKey=$testOwnerLabelValue"
$testRunLabelKey = 'w2cpay.test.run'
$testRunLabel = "$testRunLabelKey=$runId"
$testCreatedAtLabelKey = 'w2cpay.test.created-at'
$testCreatedAtUnix = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
$testCreatedAtLabel = "$testCreatedAtLabelKey=$testCreatedAtUnix"
$network = "w2cpay-schema54-triggerdiag-net-$runId"
$postgres = "w2cpay-schema54-triggerdiag-pg-$runId"
$migrationContainer = "w2cpay-schema54-triggerdiag-migrate-$runId"
$dataVolume = "w2cpay-schema54-triggerdiag-data-$runId"
$database = 'w2cpay_schema54_triggerdiag'
$postgresReference = 'postgres:16.14-alpine3.23'
$expectedPostgresImageID = 'sha256:42b8b8b29c8a4e933d88943e5b03001a78794905cf786e6e7634e9f2abd5a0d3'
$migrationReference = 'w2pay-v60-m55-reference-candidate:20260802-r1'
$expectedMigrationImageID = 'sha256:1b4962e9cf1ecc3a54d589ce3fbd9692bf852e70577fb562c8559c40671a8b67'
$snapshotRoot = Join-Path ([IO.Path]::GetTempPath()) "w2cpay-schema54-triggerdiag-snapshot-$runId"
$snapshotMigrations = Join-Path $snapshotRoot 'migrations'
$snapshotQuery = Join-Path $snapshotRoot 'schema54_selected_trigger_neighborhood_diagnostic.sql'
$snapshotManifest = Join-Path $snapshotRoot 'migrations.tsv'
$workspaceQuery = Join-Path $root 'tests\sql\schema54_selected_trigger_neighborhood_diagnostic.sql'
$expectedSnapshotFileCount = 110
$maxDiagnosticBytes = 64 * 1024
$capturedJSON = $null
$capturedJSONSHA256 = $null
$capturedJSONBytes = 0
$snapshotFingerprint = $null
$migrationCollectionSHA256 = $null
$querySHA256 = $null
$postgresImageID = $null
$migrationImageID = $null
$runError = $null
$cleanupError = $null
$residual = $null

function Get-LowerSHA256File([string]$Path) {
  return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

function Get-UTF8SHA256([string]$Value) {
  return [Convert]::ToHexString(
    [Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($Value))
  ).ToLowerInvariant()
}

function Get-BoundedEscapedTail([string]$Stdout,[string]$Stderr) {
  $parts = @(($Stderr + "`n" + $Stdout) -split "`r?`n" | Select-Object -Last 8 | ForEach-Object {
    $raw = [string]$_
    if ($raw.Length -gt 256) { $raw = '...[tail]' + $raw.Substring($raw.Length - 256) }
    ConvertTo-Json -Compress -InputObject $raw
  })
  $tail = if ($parts.Count) { $parts -join ' | ' } else { '<empty>' }
  if ($tail.Length -gt 2048) {
    $prefix = '...[truncated]'
    $tail = $prefix + $tail.Substring($tail.Length - (2048 - $prefix.Length))
  }
  return $tail
}

function Invoke-DockerBounded([string[]]$Arguments,[int]$TimeoutSeconds = 30) {
  if ($TimeoutSeconds -lt 1 -or $TimeoutSeconds -gt 600) { throw 'invalid Docker timeout' }
  $startInfo = [Diagnostics.ProcessStartInfo]::new()
  $startInfo.FileName = 'docker'
  $startInfo.UseShellExecute = $false
  $startInfo.CreateNoWindow = $true
  $startInfo.RedirectStandardOutput = $true
  $startInfo.RedirectStandardError = $true
  $strictUTF8 = [Text.UTF8Encoding]::new($false,$true)
  $startInfo.StandardOutputEncoding = $strictUTF8
  $startInfo.StandardErrorEncoding = $strictUTF8
  foreach ($argument in $Arguments) { [void]$startInfo.ArgumentList.Add($argument) }
  $process = [Diagnostics.Process]::new()
  $process.StartInfo = $startInfo
  try {
    if (-not $process.Start()) { throw 'failed to start bounded Docker client' }
    $stdoutTask = $process.StandardOutput.ReadToEndAsync()
    $stderrTask = $process.StandardError.ReadToEndAsync()
    if (-not $process.WaitForExit($TimeoutSeconds * 1000)) {
      try { $process.Kill($true) } catch { }
      if (-not $process.WaitForExit(30000)) { throw 'Docker client remained alive 30 seconds after tree kill' }
      $stdout = $stdoutTask.GetAwaiter().GetResult()
      $stderr = $stderrTask.GetAwaiter().GetResult()
      throw "Docker client exceeded ${TimeoutSeconds}s output_tail=$(Get-BoundedEscapedTail $stdout $stderr)"
    }
    return [pscustomobject]@{
      ExitCode = $process.ExitCode
      Stdout = $stdoutTask.GetAwaiter().GetResult()
      Stderr = $stderrTask.GetAwaiter().GetResult()
    }
  }
  finally {
    $process.Dispose()
  }
}

function Assert-DockerSuccess($Result,[string]$Context) {
  if ($null -eq $Result -or $Result.ExitCode -ne 0) {
    $code = if ($null -eq $Result) { 'NO_RESULT' } else { [string]$Result.ExitCode }
    $stdout = if ($null -eq $Result) { '' } else { [string]$Result.Stdout }
    $stderr = if ($null -eq $Result) { '' } else { [string]$Result.Stderr }
    throw "$Context failed exit=$code output_tail=$(Get-BoundedEscapedTail $stdout $stderr)"
  }
}

function Resolve-FrozenLinuxAMD64Image([string]$Reference,[string]$ExpectedID,[string]$Context) {
  if ($ExpectedID -notmatch '^sha256:[a-f0-9]{64}$') { throw "$Context expected image ID is invalid" }
  $result = Invoke-DockerBounded @(
    'image','inspect','--format','{{.Id}}|{{.Os}}|{{.Architecture}}',$Reference
  ) 30
  Assert-DockerSuccess $result "inspect $Context"
  if (-not [string]::IsNullOrEmpty($result.Stderr)) {
    throw "$Context inspect wrote stderr output_tail=$(Get-BoundedEscapedTail $result.Stdout $result.Stderr)"
  }
  $line = $result.Stdout
  if ($line.EndsWith("`r`n",[StringComparison]::Ordinal)) {
    $line = $line.Substring(0,$line.Length - 2)
  }
  elseif ($line.EndsWith("`n",[StringComparison]::Ordinal)) {
    $line = $line.Substring(0,$line.Length - 1)
  }
  $expectedLine = "$ExpectedID|linux|amd64"
  if ($line.Contains("`r") -or $line.Contains("`n") -or $line -cne $expectedLine) {
    throw "$Context immutable identity/OS/architecture mismatch"
  }
  return $ExpectedID
}

function Get-DockerIDs([string[]]$Arguments,[string]$Context) {
  $result = Invoke-DockerBounded $Arguments 20
  Assert-DockerSuccess $result $Context
  $ids = @(($result.Stdout -split "`r?`n") | Where-Object { $_ })
  if ($ids.Count -gt 128 -or @($ids | Where-Object { $_ -notmatch '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,254}$' }).Count) {
    throw "$Context returned invalid Docker resource identifiers"
  }
  return @($ids)
}

function Get-ResidualCounts {
  $containers = @(Get-DockerIDs @('ps','-aq','--filter',"label=$label") 'list exact-label containers')
  $networks = @(Get-DockerIDs @('network','ls','-q','--filter',"label=$label") 'list exact-label networks')
  $volumes = @(Get-DockerIDs @('volume','ls','-q','--filter',"label=$label") 'list exact-label volumes')
  return [pscustomobject]@{
    Containers = $containers.Count
    Networks = $networks.Count
    Volumes = $volumes.Count
  }
}

function Assert-ZeroResidual($Counts,[string]$Context) {
  if ($null -eq $Counts -or $Counts.Containers -ne 0 -or $Counts.Networks -ne 0 -or
      $Counts.Volumes -ne 0) {
    if ($null -eq $Counts) { throw "$Context residual counts unavailable" }
    throw "$Context residual containers=$($Counts.Containers) networks=$($Counts.Networks) volumes=$($Counts.Volumes)"
  }
}

function Invoke-DockerCleanupChecked([string[]]$Arguments,[string]$Context) {
  $result = Invoke-DockerBounded $Arguments 45
  Assert-DockerSuccess $result $Context
}

function Remove-ExactResources {
  Remove-W2CTestRunResources -RunId $runId
  Assert-NoW2CTestRunResidue -RunId $runId
}

function Get-SnapshotFingerprint {
  if (-not (Test-Path -LiteralPath $snapshotRoot -PathType Container)) { throw 'diagnostic snapshot root is missing' }
  $files = @(Get-ChildItem -LiteralPath $snapshotRoot -Recurse -File | Sort-Object FullName)
  if ($files.Count -ne $expectedSnapshotFileCount) {
    throw "diagnostic snapshot file cardinality is $($files.Count), want $expectedSnapshotFileCount"
  }
  $lines = New-Object System.Collections.Generic.List[string]
  foreach ($file in $files) {
    $relative = $file.FullName.Substring($snapshotRoot.Length).TrimStart('\').Replace('\','/')
    [void]$lines.Add("$relative`t$(Get-LowerSHA256File $file.FullName)")
  }
  return Get-UTF8SHA256 ($lines -join "`n")
}

function Assert-SnapshotUnchanged([string]$Context) {
  $files = @(Get-ChildItem -LiteralPath $snapshotRoot -Recurse -File)
  if ($files.Count -ne $expectedSnapshotFileCount) { throw "$Context snapshot cardinality changed" }
  if (@($files | Where-Object { -not $_.IsReadOnly }).Count) { throw "$Context snapshot contains writable files" }
  $actual = Get-SnapshotFingerprint
  if ($actual -cne $snapshotFingerprint) { throw "$Context snapshot fingerprint changed" }
}

function New-ReadOnlySnapshot {
  if (Test-Path -LiteralPath $snapshotRoot) { throw 'refusing pre-existing RunId snapshot path' }
  if (-not (Test-Path -LiteralPath $workspaceQuery -PathType Leaf)) { throw 'diagnostic SQL source is missing' }
  [void](New-Item -ItemType Directory -Path $snapshotMigrations)
  $ups = @(Get-ChildItem (Join-Path $root 'migrations') -File -Filter '*.up.sql' |
    Where-Object { $_.Name -match '^(\d{6})_' -and [int]$Matches[1] -le 54 } | Sort-Object Name)
  $downs = @(Get-ChildItem (Join-Path $root 'migrations') -File -Filter '*.down.sql' |
    Where-Object { $_.Name -match '^(\d{6})_' -and [int]$Matches[1] -le 54 } | Sort-Object Name)
  if ($ups.Count -ne 54 -or $downs.Count -ne 54) { throw '001..054 up/down migration cardinality changed' }
  for ($index = 0; $index -lt 54; $index++) {
    $prefix = '{0:D6}_' -f ($index + 1)
    if (-not $ups[$index].Name.StartsWith($prefix,[StringComparison]::Ordinal) -or
        -not $downs[$index].Name.StartsWith($prefix,[StringComparison]::Ordinal)) {
      throw "missing or unordered migration $prefix"
    }
  }
  $sources = @($ups) + @($downs) | Sort-Object Name
  $manifestLines = New-Object System.Collections.Generic.List[string]
  foreach ($source in $sources) {
    $sha256 = Get-LowerSHA256File $source.FullName
    [void]$manifestLines.Add("$($source.Name)`t$sha256")
    Copy-Item -LiteralPath $source.FullName -Destination (Join-Path $snapshotMigrations $source.Name)
  }
  $manifestBody = $manifestLines -join "`n"
  $script:migrationCollectionSHA256 = Get-UTF8SHA256 $manifestBody
  [IO.File]::WriteAllText($snapshotManifest,($manifestBody + "`n"),[Text.UTF8Encoding]::new($false))
  Copy-Item -LiteralPath $workspaceQuery -Destination $snapshotQuery
  $script:querySHA256 = Get-LowerSHA256File $snapshotQuery
  $files = @(Get-ChildItem -LiteralPath $snapshotRoot -Recurse -File)
  if ($files.Count -ne $expectedSnapshotFileCount) { throw 'new diagnostic snapshot cardinality changed' }
  foreach ($file in $files) {
    [IO.File]::SetAttributes($file.FullName,($file.Attributes -bor [IO.FileAttributes]::ReadOnly))
  }
  $script:snapshotFingerprint = Get-SnapshotFingerprint
  Assert-SnapshotUnchanged 'new'
}

function Remove-Snapshot {
  if (-not (Test-Path -LiteralPath $snapshotRoot)) { return }
  $resolved = (Resolve-Path -LiteralPath $snapshotRoot).Path
  $expected = [IO.Path]::GetFullPath($snapshotRoot)
  $tempRoot = [IO.Path]::GetFullPath([IO.Path]::GetTempPath())
  if ($resolved -cne $expected -or -not $resolved.StartsWith($tempRoot,[StringComparison]::OrdinalIgnoreCase)) {
    throw 'refusing unexpected diagnostic snapshot cleanup target'
  }
  Remove-Item -LiteralPath $resolved -Recurse -Force
  if (Test-Path -LiteralPath $snapshotRoot) { throw 'diagnostic snapshot cleanup failed' }
}

function Assert-ExactKeys([Collections.IDictionary]$Object,[string[]]$Expected,[string]$Context) {
  $actual = @($Object.Keys | ForEach-Object { [string]$_ })
  if ($actual.Count -ne $Expected.Count -or @($Expected | Where-Object { -not ($actual -ccontains $_) }).Count) {
    throw "$Context keys are not exact"
  }
}

function Assert-JSONInteger($Value,[string]$Context) {
  if (($Value -isnot [int]) -and ($Value -isnot [long])) { throw "$Context is not an integer" }
}

function Assert-NoDuplicateJSONProperties(
  [System.Text.Json.JsonElement]$Element,
  [string]$Context,
  [int]$Depth
) {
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

function Assert-SortedTriggerItems($Value,[string]$Context,[int]$MaximumCount) {
  if ($Value -isnot [Collections.IList] -or $Value -is [string]) { throw "$Context is not an array" }
  $items = @($Value)
  if ($items.Count -gt $MaximumCount) { throw "$Context exceeds item limit" }
  $previous = $null
  foreach ($item in $items) {
    if ($item -isnot [Collections.IDictionary]) { throw "$Context item is not an object" }
    Assert-ExactKeys $item @('relation','name','tgenabled','function_identity') "$Context item"
    foreach ($key in @('relation','name','tgenabled','function_identity')) {
      if ($item[$key] -isnot [string] -or [string]::IsNullOrEmpty($item[$key]) -or $item[$key].Length -gt 1024 -or
          $item[$key] -match '[\x00-\x1F\x7F]') { throw "$Context item $key is invalid" }
    }
    if ($item['relation'] -notmatch '^(infra\.outbox_events|payments\.(invoices|manual_review_cases|payment_reconciliation_findings))$') {
      throw "$Context item relation is outside the selected neighborhood"
    }
    if ($item['name'] -notmatch '^[A-Za-z_][A-Za-z0-9_]{0,62}$') { throw "$Context item name is invalid" }
    if ($item['tgenabled'] -notmatch '^(O|D|R|A|MISSING)$') { throw "$Context item tgenabled is invalid" }
    $sortKey = $item['relation'] + [char]0 + $item['name'] + [char]0 + $item['tgenabled'] + [char]0 + $item['function_identity']
    if ($null -ne $previous -and [StringComparer]::Ordinal.Compare($previous,$sortKey) -ge 0) {
      throw "$Context is not strictly sorted and unique"
    }
    $previous = $sortKey
  }
}

function Parse-DiagnosticJSON([string]$Stdout,[string]$Stderr) {
  if (-not [string]::IsNullOrEmpty($Stderr)) {
    throw "diagnostic SQL wrote stderr output_tail=$(Get-BoundedEscapedTail $Stdout $Stderr)"
  }
  $bytes = [Text.Encoding]::UTF8.GetByteCount($Stdout)
  if ($bytes -lt 2 -or $bytes -gt ($maxDiagnosticBytes + 2)) { throw 'diagnostic transport byte limit violated' }
  $line = $Stdout
  if ($line.EndsWith("`r`n",[StringComparison]::Ordinal)) {
    $line = $line.Substring(0,$line.Length - 2)
  }
  elseif ($line.EndsWith("`n",[StringComparison]::Ordinal)) {
    $line = $line.Substring(0,$line.Length - 1)
  }
  if ([string]::IsNullOrEmpty($line) -or $line.Contains("`r") -or $line.Contains("`n")) {
    throw 'diagnostic transport is not exactly one line'
  }
  $lineBytes = [Text.Encoding]::UTF8.GetByteCount($line)
  if ($lineBytes -gt $maxDiagnosticBytes) { throw 'diagnostic JSON exceeds byte limit' }
  $jsonDocument = $null
  try {
    try {
      $documentOptions = [System.Text.Json.JsonDocumentOptions]::new()
      $documentOptions.AllowTrailingCommas = $false
      $documentOptions.CommentHandling = [System.Text.Json.JsonCommentHandling]::Disallow
      $documentOptions.MaxDepth = 64
      $jsonDocument = [System.Text.Json.JsonDocument]::Parse($line,$documentOptions)
    }
    catch {
      throw "diagnostic JSON structural parse failed output_tail=$(Get-BoundedEscapedTail $line '')"
    }
    Assert-NoDuplicateJSONProperties $jsonDocument.RootElement 'diagnostic JSON' 0
  }
  finally {
    if ($null -ne $jsonDocument) { $jsonDocument.Dispose() }
  }
  try {
    $payload = $line | ConvertFrom-Json -AsHashtable -NoEnumerate -ErrorAction Stop
  }
  catch {
    throw "diagnostic JSON parse failed output_tail=$(Get-BoundedEscapedTail $line '')"
  }
  if ($payload -isnot [Collections.IDictionary]) { throw 'diagnostic JSON is not an object' }
  Assert-ExactKeys $payload @(
    'transport','server_version_num','schema_version','schema_dirty','in_recovery',
    'expected_count','matched_count','missing','extra'
  ) 'diagnostic JSON'
  if ($payload['transport'] -isnot [string] -or
      $payload['transport'] -cne 'schema54_selected_trigger_neighborhood_diagnostic_v1') {
    throw 'diagnostic transport constant is invalid'
  }
  foreach ($key in @('server_version_num','schema_version','expected_count','matched_count')) {
    Assert-JSONInteger $payload[$key] "diagnostic $key"
  }
  if ($payload['schema_dirty'] -isnot [bool] -or $payload['in_recovery'] -isnot [bool]) {
    throw 'diagnostic boundary booleans are invalid'
  }
  if ($payload['server_version_num'] -ne 160014 -or $payload['schema_version'] -ne 54 -or
      $payload['schema_dirty'] -or $payload['in_recovery']) {
    throw 'diagnostic exact Schema54 boundary is invalid'
  }
  if ($payload['expected_count'] -ne 17 -or $payload['matched_count'] -lt 0 -or
      $payload['matched_count'] -gt 17) { throw 'diagnostic trigger counts are invalid' }
  Assert-SortedTriggerItems $payload['missing'] 'diagnostic missing' 17
  Assert-SortedTriggerItems $payload['extra'] 'diagnostic extra' 256
  if ($payload['matched_count'] + @($payload['missing']).Count -ne $payload['expected_count']) {
    throw 'diagnostic matched/missing count relation is invalid'
  }
  return [pscustomobject]@{ Line=$line; Bytes=$lineBytes; Payload=$payload }
}

try {
  $preexisting = Get-ResidualCounts
  Assert-ZeroResidual $preexisting 'pre-run'
  New-ReadOnlySnapshot

  $postgresImageID = Resolve-FrozenLinuxAMD64Image $postgresReference $expectedPostgresImageID 'frozen PostgreSQL reference image'
  $migrationImageID = Resolve-FrozenLinuxAMD64Image $migrationReference $expectedMigrationImageID 'frozen migration reference image'
  Assert-SnapshotUnchanged 'post-reference-inspect'

  $networkCreate = Invoke-DockerBounded @(
    'network','create','--internal','--label',$label,
    '--label',$testOwnerLabel,'--label',$testRunLabel,'--label',$testCreatedAtLabel,$network
  ) 30
  Assert-DockerSuccess $networkCreate 'create internal diagnostic network'
  $volumeCreate = Invoke-DockerBounded @(
    'volume','create','--label',$label,
    '--label',$testOwnerLabel,'--label',$testRunLabel,'--label',$testCreatedAtLabel,$dataVolume
  ) 30
  Assert-DockerSuccess $volumeCreate 'create diagnostic data volume'
  $postgresRun = Invoke-DockerBounded @(
    'run','-d','--name',$postgres,'--label',$label,
    '--label',$testOwnerLabel,'--label',$testRunLabel,'--label',$testCreatedAtLabel,
    '--platform','linux/amd64','--network',$network,
    '--cpus','1.0','--memory','768m','--memory-swap','768m','--pids-limit','256','--shm-size','128m',
    '-v',"${dataVolume}:/var/lib/postgresql/data",'-v',"${snapshotRoot}:/diagnostic:ro",
    '-e',"POSTGRES_DB=$database",'-e','POSTGRES_USER=postgres','-e','POSTGRES_HOST_AUTH_METHOD=trust',
    $postgresImageID,'-c','ssl=off','-c','max_connections=20'
  ) 60
  Assert-DockerSuccess $postgresRun 'start disposable PostgreSQL'

  $ready = $false
  $consecutiveReady = 0
  foreach ($attempt in 1..90) {
    $probe = Invoke-DockerBounded @('exec',$postgres,'pg_isready','-U','postgres','-d',$database) 10
    if ($probe.ExitCode -eq 0) { $consecutiveReady++ } else { $consecutiveReady = 0 }
    if ($consecutiveReady -ge 3) { $ready = $true; break }
    Start-Sleep -Milliseconds 750
  }
  if (-not $ready) { throw 'disposable PostgreSQL did not become consecutively ready' }

  Assert-SnapshotUnchanged 'pre-migrate'
  $migrate = Invoke-DockerBounded @(
    'run','--rm','--name',$migrationContainer,'--label',$label,
    '--label',$testOwnerLabel,'--label',$testRunLabel,'--label',$testCreatedAtLabel,
    '--platform','linux/amd64','--network',$network,
    '--cpus','1.0','--memory','512m','--memory-swap','512m','--pids-limit','128',
    '--cap-drop','ALL','--security-opt','no-new-privileges','-v',"${snapshotRoot}:/diagnostic:ro",
    '-e','W2CPAY_ENVIRONMENT=test',
    '-e',"W2CPAY_DATABASE_URL=postgres://postgres@${postgres}:5432/${database}?sslmode=disable",
    '-e','W2CPAY_MIGRATIONS_DIR=/diagnostic/migrations','--entrypoint','/app/migrate',$migrationImageID,'up'
  ) 300
  Assert-DockerSuccess $migrate 'apply Schema54 migrations'
  Assert-SnapshotUnchanged 'post-migrate'

  $query = Invoke-DockerBounded @(
    'exec',$postgres,'psql','-X','-qAt','-v','ON_ERROR_STOP=1','-U','postgres','-d',$database,
    '-f','/diagnostic/schema54_selected_trigger_neighborhood_diagnostic.sql'
  ) 60
  Assert-DockerSuccess $query 'run selected-trigger diagnostic SQL'
  Assert-SnapshotUnchanged 'post-query'
  $parsed = Parse-DiagnosticJSON $query.Stdout $query.Stderr
  $capturedJSON = $parsed.Line
  $capturedJSONBytes = $parsed.Bytes
  $capturedJSONSHA256 = Get-UTF8SHA256 $capturedJSON
}
catch {
  $runError = $_
}
finally {
  try { Remove-ExactResources } catch { $cleanupError = $_ }
  try {
    if (Test-Path -LiteralPath $snapshotRoot) {
      if ($snapshotFingerprint) { Assert-SnapshotUnchanged 'finally' }
      Remove-Snapshot
    }
  }
  catch {
    if ($null -eq $cleanupError) { $cleanupError = $_ }
  }
  try {
    $residual = Get-ResidualCounts
    Assert-ZeroResidual $residual 'final independent check'
  }
  catch {
    if ($null -eq $cleanupError) { $cleanupError = $_ }
  }
}

if ($null -ne $runError -and $null -ne $cleanupError) {
  throw "diagnostic run failed: $($runError.Exception.Message); cleanup failed: $($cleanupError.Exception.Message)"
}
if ($null -ne $runError) { throw $runError }
if ($null -ne $cleanupError) { throw $cleanupError }
if ([string]::IsNullOrEmpty($capturedJSON) -or $null -eq $residual) { throw 'diagnostic capture was not retained after cleanup' }

[Console]::Out.WriteLine($capturedJSON)
[Console]::Out.WriteLine("diagnostic_json_bytes=$capturedJSONBytes")
[Console]::Out.WriteLine("diagnostic_json_sha256=$capturedJSONSHA256")
[Console]::Out.WriteLine("diagnostic_query_sha256=$querySHA256")
[Console]::Out.WriteLine("migrations_001_054_collection_sha256=$migrationCollectionSHA256 files=108")
[Console]::Out.WriteLine("snapshot_sha256=$snapshotFingerprint files=$expectedSnapshotFileCount")
[Console]::Out.WriteLine("postgres_reference=$postgresReference image_id=$postgresImageID os=linux arch=amd64")
[Console]::Out.WriteLine("migration_reference=$migrationReference image_id=$migrationImageID os=linux arch=amd64")
[Console]::Out.WriteLine("run_id=$runId label=$label")
[Console]::Out.WriteLine("cleanup_residual containers=$($residual.Containers) networks=$($residual.Networks) volumes=$($residual.Volumes) snapshot_paths=0")
[Console]::Out.WriteLine('DIAGNOSTIC_CAPTURED_NOT_EVIDENCE activation=none')
[Console]::Out.WriteLine('TEST-ONLY AUTH: one unpublished internal Docker network uses trust authentication; this is not TLS evidence and must never be used in production')
