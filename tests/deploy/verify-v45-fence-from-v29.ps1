param([switch]$CleanStaleTestResources)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$root = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$lifecycleModule = Join-Path $root 'tests\docker\W2CPayDockerTestLifecycle.psd1'
$postgresModule = Join-Path $root 'tests\docker\W2CPayPostgresTestFixture.psd1'
Import-Module $lifecycleModule -Force
Import-Module $postgresModule -Force

$expectedV29MigrationCollectionSHA256 = 'a90b4555dc6ec15f2aa16186375ee992215763cada1775bc6fb102e0be8368da'
$expectedV45MigrationCollectionSHA256 = 'e96d916e563c4bfd8584d0d8f6ac1e7357f19c3fcca94d03b9b70a6f120f8dad'
$behaviorSQLSource = Join-Path $root 'tests\sql\045_v29_v45_executable_fence.sql'

function Get-LowerSHA256File {
  param([Parameter(Mandatory = $true)][string]$Path)

  return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

function Get-UTF8SHA256 {
  param([Parameter(Mandatory = $true)][AllowEmptyString()][string]$Value)

  return [Convert]::ToHexString(
    [Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($Value))
  ).ToLowerInvariant()
}

function Get-FrozenMigrationCollectionEvidence {
  param([Parameter(Mandatory = $true)][ValidateRange(1, 999999)][int]$MaximumVersion)

  $migrationDirectory = Join-Path $root 'migrations'
  $selected = [Collections.Generic.List[object]]::new()
  foreach ($file in @(Get-ChildItem -LiteralPath $migrationDirectory -File -Filter '*.sql')) {
    $prefix = [regex]::Match($file.Name, '^(?<version>[0-9]{6})_')
    if (-not $prefix.Success -or [int]$prefix.Groups['version'].Value -gt $MaximumVersion) { continue }
    $shape = [regex]::Match($file.Name, '^(?<version>[0-9]{6})_.+\.(?<direction>up|down)\.sql$')
    if (-not $shape.Success) {
      throw "migration $($file.Name) is inside the frozen range but has an invalid name"
    }
    [void]$selected.Add([pscustomobject]@{
      File = $file
      Version = [int]$shape.Groups['version'].Value
      Direction = $shape.Groups['direction'].Value
    })
  }

  if ($selected.Count -ne ($MaximumVersion * 2)) {
    throw "frozen migration 001..$('{0:D3}' -f $MaximumVersion) cardinality is $($selected.Count), want $($MaximumVersion * 2)"
  }
  foreach ($version in 1..$MaximumVersion) {
    $versionFiles = @($selected | Where-Object Version -eq $version)
    $ups = @($versionFiles | Where-Object Direction -ceq 'up')
    $downs = @($versionFiles | Where-Object Direction -ceq 'down')
    if ($ups.Count -ne 1 -or $downs.Count -ne 1) {
      throw "frozen migration $('{0:D6}' -f $version) does not have exactly one up/down pair"
    }
    $upStem = $ups[0].File.Name.Substring(0, $ups[0].File.Name.Length - '.up.sql'.Length)
    $downStem = $downs[0].File.Name.Substring(0, $downs[0].File.Name.Length - '.down.sql'.Length)
    if ($upStem -cne $downStem) {
      throw "frozen migration $('{0:D6}' -f $version) up/down names do not share one stem"
    }
  }

  $orderedNames = [string[]]@($selected | ForEach-Object { $_.File.Name })
  [Array]::Sort($orderedNames, [StringComparer]::Ordinal)
  $byName = [Collections.Generic.Dictionary[string, object]]::new([StringComparer]::Ordinal)
  foreach ($entry in $selected) { $byName.Add($entry.File.Name, $entry.File) }
  $lines = [Collections.Generic.List[string]]::new()
  foreach ($name in $orderedNames) {
    [void]$lines.Add("$name`t$(Get-LowerSHA256File -Path $byName[$name].FullName)")
  }
  $body = $lines -join "`n"
  return [pscustomobject]@{
    MaximumVersion = $MaximumVersion
    FileCount = $orderedNames.Count
    CollectionSHA256 = Get-UTF8SHA256 -Value $body
  }
}

function Assert-FrozenMigrationCollection {
  param(
    [Parameter(Mandatory = $true)][int]$MaximumVersion,
    [Parameter(Mandatory = $true)][ValidatePattern('^[a-f0-9]{64}$')][string]$ExpectedSHA256
  )

  $evidence = Get-FrozenMigrationCollectionEvidence -MaximumVersion $MaximumVersion
  if ($evidence.CollectionSHA256 -cne $ExpectedSHA256) {
    throw "frozen migration 001..$('{0:D3}' -f $MaximumVersion) collection drift: $($evidence.CollectionSHA256), want $ExpectedSHA256"
  }
  return $evidence
}

$v29MigrationEvidence = Assert-FrozenMigrationCollection -MaximumVersion 29 `
  -ExpectedSHA256 $expectedV29MigrationCollectionSHA256
$v45MigrationEvidence = Assert-FrozenMigrationCollection -MaximumVersion 45 `
  -ExpectedSHA256 $expectedV45MigrationCollectionSHA256
if (-not (Test-Path -LiteralPath $behaviorSQLSource -PathType Leaf)) {
  throw "V45 executable behavior fence is missing: $behaviorSQLSource"
}
$behaviorSQLSHA256 = Get-LowerSHA256File -Path $behaviorSQLSource

if ($CleanStaleTestResources) {
  Remove-W2CStaleTestResources -MinimumAgeMinutes 1440 -Apply -Confirm:$false |
    ForEach-Object { Write-Host "stale_test_cleanup run_id=$($_.RunId) action=$($_.Action)" }
}

$run = New-W2CTestRun -NamePrefix 'w2cpay-v45-fence'
$network = $null
$source = $null
$target = $null
$migrationImage = $null
$dumpVolume = $null
$runError = $null
$cleanupError = $null
$testPassed = $false
$resultsDirectory = Join-Path $root "test-results\v29-v45-fence\$($run.RunId)"

function Invoke-FixturePsql {
  param(
    [Parameter(Mandatory = $true)]$Fixture,
    [Parameter(Mandatory = $true)][string]$SQL,
    [ValidateRange(1, 120)][int]$TimeoutSeconds = 30
  )

  $result = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds $TimeoutSeconds -Arguments @(
    'exec', '-e', "PGPASSWORD=$($Fixture.Password)", $Fixture.Container,
    'psql', '-X', '-A', '-t', '-v', 'ON_ERROR_STOP=1', '-h', '127.0.0.1',
    '-U', $Fixture.User, '-d', $Fixture.Database, '-c', $SQL
  ) -Context "execute fixture SQL in $($Fixture.Container)"
  return $result.StdOut.Trim()
}

try {
  Write-Host "Frozen-byte V29 to V45 executable migration fence run_id=$($run.RunId)"
  Write-Host "frozen_migrations_001_029_collection_sha256=$($v29MigrationEvidence.CollectionSHA256) files=$($v29MigrationEvidence.FileCount)"
  Write-Host "frozen_migrations_001_045_collection_sha256=$($v45MigrationEvidence.CollectionSHA256) files=$($v45MigrationEvidence.FileCount)"
  Write-Host "v45_executable_behavior_sql_sha256=$behaviorSQLSHA256"
  $network = New-W2CTestInternalNetwork -Run $run -Component 'net'
  $migrationImage = Build-W2CTestMigrationImage -Run $run -RepositoryRoot $root
  $postBuildV45Evidence = Assert-FrozenMigrationCollection -MaximumVersion 45 `
    -ExpectedSHA256 $expectedV45MigrationCollectionSHA256
  if ($postBuildV45Evidence.CollectionSHA256 -cne $v45MigrationEvidence.CollectionSHA256) {
    throw 'frozen migration collection changed while the migration image was built'
  }
  $source = New-W2CTestPostgres -Run $run -Network $network -Component 'source-pg16' -Database 'w2cpay'
  $target = New-W2CTestPostgres -Run $run -Network $network -Component 'target-pg16' -Database 'w2cpay'

  # Both clusters must receive migrations 1..29 so their cluster-global roles
  # and role settings are identical before the database-level dump/restore.
  Invoke-W2CTestMigration -Run $run -Postgres $source -MigrationImage $migrationImage -TargetVersion 29 -Component 'source-migrate29'
  Invoke-W2CTestMigration -Run $run -Postgres $target -MigrationImage $migrationImage -TargetVersion 29 -Component 'target-migrate29'

  # Recreate only the target database. Cluster-global roles from clean V29 are
  # intentionally retained so pg_restore never invents or aliases ownership.
  Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments @(
    'exec', '-e', "PGPASSWORD=$($target.Password)", $target.Container,
    'dropdb', '-h', '127.0.0.1', '-U', $target.User, '--force', '--if-exists', $target.Database
  ) -Context 'drop disposable V29 target database' | Out-Null
  Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments @(
    'exec', '-e', "PGPASSWORD=$($target.Password)", $target.Container,
    'createdb', '-h', '127.0.0.1', '-U', $target.User, $target.Database
  ) -Context 'recreate disposable V29 target database' | Out-Null

  $dumpVolume = New-W2CPayDockerTestResourceName -Run $run -Component 'v29-dump'
  $labels = @(Get-W2CPayDockerTestLabelArguments -Run $run)
  Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments (
    @('volume', 'create') + $labels + @($dumpVolume)
  ) -Context 'create disposable V29 dump volume' | Out-Null

  $cloneHelper = New-W2CPayDockerTestResourceName -Run $run -Component 'clone'
  Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 180 -Arguments (
    @('run', '--rm', '--name', $cloneHelper) + $labels + @(
      '--network', $network,
      '--mount', "type=volume,src=$dumpVolume,dst=/dump",
      '-e', "PGPASSWORD=$($source.Password)",
      '-e', "SOURCE_HOST=$($source.Container)",
      '-e', "TARGET_HOST=$($target.Container)",
      '-e', "DATABASE=$($source.Database)",
      $source.Image,
      'sh', '-euc',
      'pg_dump -h "$SOURCE_HOST" -U postgres -d "$DATABASE" --format=custom --file=/dump/v29.dump; pg_restore -h "$TARGET_HOST" -U postgres -d "$DATABASE" --single-transaction --exit-on-error /dump/v29.dump'
    )
  ) -Context 'clone exact V29 database through a bounded helper' | Out-Null

  Assert-W2CTestSchemaVersion -Run $run -Postgres $source -ExpectedVersion 29
  Assert-W2CTestSchemaVersion -Run $run -Postgres $target -ExpectedVersion 29
  Invoke-W2CTestMigration -Run $run -Postgres $target -MigrationImage $migrationImage -TargetVersion 45 -Component 'target-migrate45'
  Assert-W2CTestSchemaVersion -Run $run -Postgres $source -ExpectedVersion 29

  $m46Sentinel = Invoke-FixturePsql -Fixture $target -SQL "SELECT (to_regclass('infra.runtime_disposition_v1') IS NULL)::text"
  if ($m46Sentinel -cne 'true') { throw 'V46 sentinel exists in the exact clean V45 target' }

  $behaviorContainerPath = '/tmp/w2cpay-v45-executable-fence.sql'
  Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments @(
    'cp', $behaviorSQLSource, ("{0}:{1}" -f $target.Container, $behaviorContainerPath)
  ) -Context 'copy V45 executable behavior fence' | Out-Null
  $behaviorResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 180 -Arguments @(
    'exec', '-e', "PGPASSWORD=$($target.Password)", $target.Container,
    'psql', '-X', '-v', 'ON_ERROR_STOP=1', '-h', '127.0.0.1',
    '-U', $target.User, '-d', $target.Database, '-f', $behaviorContainerPath
  ) -Context 'execute V45 allow/deny behavior fence'
  if (-not $behaviorResult.StdOut.Contains('V45 V29-to-V45 executable allow/deny fence: PASS')) {
    throw 'V45 executable behavior fence did not emit its terminal PASS marker'
  }
  Assert-W2CTestSchemaVersion -Run $run -Postgres $target -ExpectedVersion 45
  $postBehaviorV45Evidence = Assert-FrozenMigrationCollection -MaximumVersion 45 `
    -ExpectedSHA256 $expectedV45MigrationCollectionSHA256
  if ($postBehaviorV45Evidence.CollectionSHA256 -cne $v45MigrationEvidence.CollectionSHA256) {
    throw 'frozen migration collection changed during executable behavior verification'
  }
  $testPassed = $true
}
catch {
  $runError = $_
  New-Item -ItemType Directory -Force -Path $resultsDirectory | Out-Null
  Set-Content -LiteralPath (Join-Path $resultsDirectory 'failure.txt') -Encoding utf8 -Value @(
    "run_id=$($run.RunId)",
    "failed_at=$([DateTimeOffset]::UtcNow.ToString('o'))",
    "error=$($_.Exception.Message)"
  )
  foreach ($fixture in @($source, $target) | Where-Object { $null -ne $_ }) {
    try {
      $logs = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments @('logs', '--tail', '400', $fixture.Container) `
        -AllowedExitCodes @(0, 1) -Context "collect PostgreSQL logs for $($fixture.Container)"
      Set-Content -LiteralPath (Join-Path $resultsDirectory "$($fixture.Container).log") -Encoding utf8 -Value ($logs.StdOut + $logs.StdErr)
    } catch {}
  }
}
finally {
  try {
    Remove-W2CTestRunResources -Run $run
    Assert-NoW2CTestRunResidue -Run $run
  } catch {
    $cleanupError = $_
  }
}

if ($null -ne $runError -and $null -ne $cleanupError) {
  throw "V29 to V45 fence failed: $($runError.Exception.Message); cleanup failed: $($cleanupError.Exception.Message)"
}
if ($null -ne $runError) { throw $runError }
if ($null -ne $cleanupError) { throw $cleanupError }
if (-not $testPassed) { throw 'V29 to V45 fence ended without a verified result' }

Write-Output (
  "Frozen-byte V29 to V45 executable migration fence: PASS run_id=$($run.RunId) " +
  "migrations_001_029_sha256=$($v29MigrationEvidence.CollectionSHA256) " +
  "migrations_001_045_sha256=$($v45MigrationEvidence.CollectionSHA256) " +
  "behavior_sql_sha256=$behaviorSQLSHA256"
)
