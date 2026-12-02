Set-StrictMode -Version Latest

$script:PostgresImage = 'postgres:16.14-alpine3.23'
$script:ExpectedServerVersionNum = '160014'
$script:OwnerLabelKey = 'w2cpay.test'
$script:OwnerLabelValue = 'true'
$script:RunLabelKey = 'w2cpay.test.run'
$script:CreatedAtLabelKey = 'w2cpay.test.created-at'
$script:ReadinessProbeIntervalMilliseconds = 750
$script:DiagnosticLogTailLines = 160
$script:DiagnosticLogMaximumCharacters = 12000

function ConvertTo-W2CTestBoundedDiagnostic {
  param(
    [AllowNull()][string]$Text,
    [ValidateRange(128, 65536)][int]$MaximumCharacters = $script:DiagnosticLogMaximumCharacters
  )

  if ([string]::IsNullOrWhiteSpace($Text)) { return '[no diagnostic output]' }
  $value = $Text.Trim()
  if ($value.Length -le $MaximumCharacters) { return $value }
  return "[truncated to last $MaximumCharacters characters]`n$($value.Substring($value.Length - $MaximumCharacters))"
}

function Test-W2CTestInspectNotFound {
  param([AllowNull()][string]$Text)

  return [string]$Text -match '(?i)(no such (container|network|volume|image|object)|network\s+.+\s+not found|no such volume)'
}

function Get-W2CTestDockerResourceLabels {
  param(
    [Parameter(Mandatory = $true)][ValidateSet('container', 'network', 'volume', 'image')][string]$Kind,
    [Parameter(Mandatory = $true)][ValidateNotNullOrEmpty()][string]$Identity,
    [Parameter(Mandatory = $true)]$Run,
    [ValidateRange(1, 120)][int]$TimeoutSeconds = 30
  )

  $arguments = switch ($Kind) {
    'container' { @('container', 'inspect', '--format', '{{json .Config.Labels}}', $Identity) }
    'network' { @('network', 'inspect', '--format', '{{json .Labels}}', $Identity) }
    'volume' { @('volume', 'inspect', '--format', '{{json .Labels}}', $Identity) }
    'image' { @('image', 'inspect', '--format', '{{json .Config.Labels}}', $Identity) }
  }
  $result = Invoke-W2CDocker -DockerExecutable $Run.DockerExecutable -TimeoutSeconds $TimeoutSeconds `
    -Arguments $arguments -Context "inspect disposable $Kind $Identity ownership"
  try {
    $labels = $result.StdOut.Trim() | ConvertFrom-Json -AsHashtable -Depth 8
  } catch {
    throw "disposable $Kind $Identity returned malformed ownership labels"
  }
  if ($null -eq $labels -or $labels -isnot [Collections.IDictionary]) {
    throw "disposable $Kind $Identity has no ownership labels"
  }
  return $labels
}

function Assert-W2CTestDockerResourceOwnedByRun {
  param(
    [Parameter(Mandatory = $true)][ValidateSet('container', 'network', 'volume', 'image')][string]$Kind,
    [Parameter(Mandatory = $true)][ValidateNotNullOrEmpty()][string]$Identity,
    [Parameter(Mandatory = $true)]$Run,
    [ValidateNotNullOrEmpty()][string]$Stage = 'fixture boundary',
    [ValidateRange(1, 120)][int]$TimeoutSeconds = 30
  )

  $labels = Get-W2CTestDockerResourceLabels -Kind $Kind -Identity $Identity -Run $Run -TimeoutSeconds $TimeoutSeconds
  try {
    $canonicalCreatedAtUnix = ([DateTimeOffset]$Run.CreatedAt).ToUnixTimeSeconds()
  } catch {
    throw "$Stage received an invalid test run creation timestamp"
  }
  $expected = [ordered]@{
    $script:OwnerLabelKey = $script:OwnerLabelValue
    $script:RunLabelKey = [string]$Run.RunId
    $script:CreatedAtLabelKey = [string]$canonicalCreatedAtUnix
  }
  foreach ($entry in $expected.GetEnumerator()) {
    if (-not $labels.Contains($entry.Key) -or [string]$labels[$entry.Key] -cne [string]$entry.Value) {
      throw "$Stage rejected disposable $Kind $Identity because label $($entry.Key) does not match run $($Run.RunId)"
    }
  }
}

function Assert-W2CTestDockerResourceAbsent {
  param(
    [Parameter(Mandatory = $true)][ValidateSet('container', 'network', 'volume', 'image')][string]$Kind,
    [Parameter(Mandatory = $true)][ValidateNotNullOrEmpty()][string]$Identity,
    [Parameter(Mandatory = $true)]$Run,
    [ValidateRange(1, 120)][int]$TimeoutSeconds = 30
  )

  $arguments = switch ($Kind) {
    'container' { @('container', 'inspect', '--format', '{{json .Config.Labels}}', $Identity) }
    'network' { @('network', 'inspect', '--format', '{{json .Labels}}', $Identity) }
    'volume' { @('volume', 'inspect', '--format', '{{json .Labels}}', $Identity) }
    'image' { @('image', 'inspect', '--format', '{{json .Config.Labels}}', $Identity) }
  }
  $result = Invoke-W2CDocker -DockerExecutable $Run.DockerExecutable -TimeoutSeconds $TimeoutSeconds `
    -AllowedExitCodes @(0, 1) -Arguments $arguments -Context "verify disposable $Kind $Identity is absent"
  if ($result.ExitCode -eq 0) {
    throw "refusing to create disposable $Kind $Identity because that exact identity already exists"
  }
  $detail = ($result.StdErr + "`n" + $result.StdOut).Trim()
  if (-not (Test-W2CTestInspectNotFound $detail)) {
    throw "could not prove disposable $Kind $Identity is absent: $(ConvertTo-W2CTestBoundedDiagnostic -Text $detail -MaximumCharacters 1200)"
  }
}

function Assert-W2CTestPostgresResourceBoundary {
  param(
    [Parameter(Mandatory = $true)]$Run,
    [Parameter(Mandatory = $true)]$Postgres,
    [Parameter(Mandatory = $true)][ValidateNotNullOrEmpty()][string]$Stage,
    [ValidateRange(1, 120)][int]$TimeoutSeconds = 30
  )

  foreach ($property in @('Container', 'Network', 'Volume')) {
    if ([string]::IsNullOrWhiteSpace([string]$Postgres.$property)) {
      throw "$Stage received an invalid PostgreSQL fixture without $property"
    }
  }
  Assert-W2CTestDockerResourceOwnedByRun -Kind container -Identity ([string]$Postgres.Container) `
    -Run $Run -Stage $Stage -TimeoutSeconds $TimeoutSeconds
  Assert-W2CTestDockerResourceOwnedByRun -Kind network -Identity ([string]$Postgres.Network) `
    -Run $Run -Stage $Stage -TimeoutSeconds $TimeoutSeconds
  Assert-W2CTestDockerResourceOwnedByRun -Kind volume -Identity ([string]$Postgres.Volume) `
    -Run $Run -Stage $Stage -TimeoutSeconds $TimeoutSeconds
}

function Assert-W2CTestMigrationResourceBoundary {
  param(
    [Parameter(Mandatory = $true)]$Run,
    [Parameter(Mandatory = $true)]$Postgres,
    [Parameter(Mandatory = $true)][ValidateNotNullOrEmpty()][string]$MigrationImage,
    [Parameter(Mandatory = $true)][ValidateNotNullOrEmpty()][string]$Stage,
    [ValidateRange(1, 120)][int]$TimeoutSeconds = 30
  )

  Assert-W2CTestPostgresResourceBoundary -Run $Run -Postgres $Postgres -Stage $Stage -TimeoutSeconds $TimeoutSeconds
  Assert-W2CTestDockerResourceOwnedByRun -Kind image -Identity $MigrationImage `
    -Run $Run -Stage $Stage -TimeoutSeconds $TimeoutSeconds
}

function Get-W2CTestContainerState {
  param(
    [Parameter(Mandatory = $true)]$Run,
    [Parameter(Mandatory = $true)][ValidateNotNullOrEmpty()][string]$Container,
    [ValidateRange(1, 120)][int]$TimeoutSeconds = 5
  )

  $result = Invoke-W2CDocker -DockerExecutable $Run.DockerExecutable -TimeoutSeconds $TimeoutSeconds `
    -Arguments @('container', 'inspect', '--format', '{{json .State}}', $Container) `
    -Context "inspect disposable PostgreSQL state for $Container"
  try {
    $state = $result.StdOut.Trim() | ConvertFrom-Json -AsHashtable -Depth 8
  } catch {
    throw "disposable PostgreSQL $Container returned malformed state"
  }
  if ($null -eq $state -or $state -isnot [Collections.IDictionary] -or
      -not $state.Contains('Status') -or -not $state.Contains('Running')) {
    throw "disposable PostgreSQL $Container returned incomplete state"
  }
  return [pscustomobject]@{
    Status = [string]$state['Status']
    Running = [bool]$state['Running']
    ExitCode = if ($state.Contains('ExitCode')) { [int]$state['ExitCode'] } else { -1 }
    OOMKilled = if ($state.Contains('OOMKilled')) { [bool]$state['OOMKilled'] } else { $false }
    Error = if ($state.Contains('Error')) { ConvertTo-W2CTestBoundedDiagnostic -Text ([string]$state['Error']) -MaximumCharacters 1200 } else { '[none]' }
  }
}

function Get-W2CTestPostgresLogDiagnostic {
  param(
    [Parameter(Mandatory = $true)]$Run,
    [Parameter(Mandatory = $true)][ValidateNotNullOrEmpty()][string]$Container,
    [AllowNull()][string]$SensitiveValue
  )

  try {
    $result = Invoke-W2CDocker -DockerExecutable $Run.DockerExecutable -TimeoutSeconds 5 `
      -AllowedExitCodes @(0, 1) -Arguments @('logs', '--tail', $script:DiagnosticLogTailLines.ToString(), $Container) `
      -Context "collect bounded disposable PostgreSQL logs for $Container"
    $text = ($result.StdOut + "`n" + $result.StdErr).Trim()
    if (-not [string]::IsNullOrEmpty($SensitiveValue)) { $text = $text.Replace($SensitiveValue, '[REDACTED]') }
    return ConvertTo-W2CTestBoundedDiagnostic -Text $text
  } catch {
    return "[bounded log collection failed: $(ConvertTo-W2CTestBoundedDiagnostic -Text $_.Exception.Message -MaximumCharacters 1200)]"
  }
}

function Get-W2CTestRemainingCommandTimeout {
  param(
    [Parameter(Mandatory = $true)][Diagnostics.Stopwatch]$Clock,
    [Parameter(Mandatory = $true)][ValidateRange(1, 600)][int]$DeadlineSeconds,
    # Docker Desktop can briefly exceed five seconds while another test image
    # is building. Keep each probe bounded without turning transient daemon
    # contention into a false readiness failure; the outer deadline remains
    # authoritative.
    [ValidateRange(1, 30)][int]$MaximumSeconds = 10
  )

  $remaining = $DeadlineSeconds - $Clock.Elapsed.TotalSeconds
  if ($remaining -le 0) { return 0 }
  return [int][Math]::Max(1, [Math]::Min($MaximumSeconds, [Math]::Ceiling($remaining)))
}

function Wait-W2CTestPostgresReady {
  param(
    [Parameter(Mandatory = $true)]$Run,
    [Parameter(Mandatory = $true)][ValidateNotNullOrEmpty()][string]$Container,
    [Parameter(Mandatory = $true)][ValidateNotNullOrEmpty()][string]$Password,
    [Parameter(Mandatory = $true)][ValidateNotNullOrEmpty()][string]$Database,
    [ValidateRange(5, 300)][int]$TimeoutSeconds = 90
  )

  $clock = [Diagnostics.Stopwatch]::StartNew()
  $consecutiveReady = 0
  $lastProbe = 'not_attempted'
  $lastState = $null
  while ($clock.Elapsed.TotalSeconds -lt $TimeoutSeconds) {
    $commandTimeout = Get-W2CTestRemainingCommandTimeout -Clock $clock -DeadlineSeconds $TimeoutSeconds
    if ($commandTimeout -eq 0) { break }
    Assert-W2CTestDockerResourceOwnedByRun -Kind container -Identity $Container -Run $Run `
      -Stage 'PostgreSQL readiness' -TimeoutSeconds $commandTimeout

    $commandTimeout = Get-W2CTestRemainingCommandTimeout -Clock $clock -DeadlineSeconds $TimeoutSeconds
    if ($commandTimeout -eq 0) { break }
    $lastState = Get-W2CTestContainerState -Run $Run -Container $Container -TimeoutSeconds $commandTimeout
    if (-not $lastState.Running -and $lastState.Status -in @('exited', 'dead', 'removing')) {
      $logs = Get-W2CTestPostgresLogDiagnostic -Run $Run -Container $Container -SensitiveValue $Password
      throw "disposable PostgreSQL exited before readiness: container=$Container status=$($lastState.Status) exit_code=$($lastState.ExitCode) oom_killed=$($lastState.OOMKilled) error=$($lastState.Error); bounded_logs=`n$logs"
    }

    if ($lastState.Running) {
      $commandTimeout = Get-W2CTestRemainingCommandTimeout -Clock $clock -DeadlineSeconds $TimeoutSeconds
      if ($commandTimeout -eq 0) { break }
      $probe = Invoke-W2CDocker -DockerExecutable $Run.DockerExecutable -TimeoutSeconds $commandTimeout `
        -AllowedExitCodes @(0, 1, 2) -Arguments @(
          'exec', '-e', "PGPASSWORD=$Password", $Container,
          'pg_isready', '-h', '127.0.0.1', '-U', 'postgres', '-d', $Database
        ) -Context "probe disposable PostgreSQL $Container"
      $lastProbe = "exit_$($probe.ExitCode)"
      if ($probe.ExitCode -eq 0 -and $clock.Elapsed.TotalSeconds -le $TimeoutSeconds) {
        $consecutiveReady++
      } else {
        $consecutiveReady = 0
      }
      if ($consecutiveReady -ge 3) { return }
    } else {
      $lastProbe = "container_$($lastState.Status)"
      $consecutiveReady = 0
    }

    $remainingMilliseconds = [int][Math]::Floor(($TimeoutSeconds - $clock.Elapsed.TotalSeconds) * 1000)
    if ($remainingMilliseconds -gt 0) {
      Start-Sleep -Milliseconds ([Math]::Min($script:ReadinessProbeIntervalMilliseconds, $remainingMilliseconds))
    }
  }

  $stateSummary = if ($null -eq $lastState) {
    'state=unavailable'
  } else {
    "status=$($lastState.Status) running=$($lastState.Running) exit_code=$($lastState.ExitCode) oom_killed=$($lastState.OOMKilled) error=$($lastState.Error)"
  }
  $logs = Get-W2CTestPostgresLogDiagnostic -Run $Run -Container $Container -SensitiveValue $Password
  throw "disposable PostgreSQL readiness exceeded the ${TimeoutSeconds}s total deadline: container=$Container $stateSummary last_probe=$lastProbe; bounded_logs=`n$logs"
}

function New-W2CTestInternalNetwork {
  [CmdletBinding()]
  param(
    [Parameter(Mandatory = $true)]$Run,
    [ValidatePattern('^[a-z0-9][a-z0-9-]{0,30}$')][string]$Component = 'net'
  )

  $name = New-W2CPayDockerTestResourceName -Run $Run -Component $Component
  $labels = @(Get-W2CPayDockerTestLabelArguments -Run $Run)
  Assert-W2CTestDockerResourceAbsent -Kind network -Identity $name -Run $Run
  Invoke-W2CDocker -DockerExecutable $Run.DockerExecutable -Arguments (
    @('network', 'create', '--internal') + $labels + @($name)
  ) -Context "create disposable internal network $name" | Out-Null
  Assert-W2CTestDockerResourceOwnedByRun -Kind network -Identity $name -Run $Run -Stage 'network creation'
  return $name
}

function Build-W2CTestMigrationImage {
  [CmdletBinding()]
  param(
    [Parameter(Mandatory = $true)]$Run,
    [Parameter(Mandatory = $true)][string]$RepositoryRoot
  )

  $root = (Resolve-Path -LiteralPath $RepositoryRoot).Path
  $dockerfile = Join-Path $root 'tests\docker\Dockerfile.migrate'
  if (-not (Test-Path -LiteralPath $dockerfile -PathType Leaf)) {
    throw "test migration Dockerfile is missing: $dockerfile"
  }

  $repository = New-W2CPayDockerTestResourceName -Run $Run -Component 'migrate'
  $image = "${repository}:local"
  $labels = @(Get-W2CPayDockerTestLabelArguments -Run $Run)
  Assert-W2CTestDockerResourceAbsent -Kind image -Identity $image -Run $Run
  Invoke-W2CDocker -DockerExecutable $Run.DockerExecutable -TimeoutSeconds 600 -Arguments (
    @('build', '--pull=false') + $labels + @('--tag', $image, '--file', $dockerfile, $root)
  ) -Context "build disposable migration image $image" | Out-Null
  Assert-W2CTestDockerResourceOwnedByRun -Kind image -Identity $image -Run $Run -Stage 'migration image build'
  return $image
}

function New-W2CTestPostgres {
  [CmdletBinding()]
  param(
    [Parameter(Mandatory = $true)]$Run,
    [Parameter(Mandatory = $true)][string]$Network,
    [Parameter(Mandatory = $true)][ValidatePattern('^[a-z0-9][a-z0-9-]{0,30}$')][string]$Component,
    [ValidatePattern('^[a-z][a-z0-9_]{0,30}$')][string]$Database = 'w2cpay',
    [ValidateRange(5, 300)][int]$ReadinessTimeoutSeconds = 90
  )

  $container = New-W2CPayDockerTestResourceName -Run $Run -Component $Component
  $volume = New-W2CPayDockerTestResourceName -Run $Run -Component "$Component-data"
  $password = "PUBLIC_TEST_ONLY_$($Run.RunId)"
  $labels = @(Get-W2CPayDockerTestLabelArguments -Run $Run)

  Assert-W2CTestDockerResourceOwnedByRun -Kind network -Identity $Network -Run $Run -Stage 'PostgreSQL creation precondition'
  Assert-W2CTestDockerResourceAbsent -Kind container -Identity $container -Run $Run
  Assert-W2CTestDockerResourceAbsent -Kind volume -Identity $volume -Run $Run

  Invoke-W2CDocker -DockerExecutable $Run.DockerExecutable -Arguments (
    @('volume', 'create') + $labels + @($volume)
  ) -Context "create disposable PostgreSQL volume $volume" | Out-Null
  Assert-W2CTestDockerResourceOwnedByRun -Kind volume -Identity $volume -Run $Run -Stage 'PostgreSQL volume creation'

  Invoke-W2CDocker -DockerExecutable $Run.DockerExecutable -TimeoutSeconds 60 -Arguments (
    @('run', '-d', '--name', $container) + $labels + @(
      '--network', $Network,
      '--mount', "type=volume,src=$volume,dst=/var/lib/postgresql/data",
      '--cpus', '1.0',
      '--memory', '768m',
      '--memory-swap', '768m',
      '--pids-limit', '256',
      '--shm-size', '128m',
      '-e', "POSTGRES_DB=$Database",
      '-e', 'POSTGRES_USER=postgres',
      '-e', "POSTGRES_PASSWORD=$password",
      '-e', 'POSTGRES_INITDB_ARGS=--auth-host=scram-sha-256',
      $script:PostgresImage,
      '-c', 'password_encryption=scram-sha-256',
      '-c', 'max_connections=50'
    )
  ) -Context "start disposable PostgreSQL $container" | Out-Null

  $postgres = [pscustomobject]@{
    Container = $container
    Volume = $volume
    Network = $Network
    Database = $Database
    User = 'postgres'
    Password = $password
    Image = $script:PostgresImage
  }
  Assert-W2CTestPostgresResourceBoundary -Run $Run -Postgres $postgres -Stage 'PostgreSQL container creation'
  Wait-W2CTestPostgresReady -Run $Run -Container $container -Password $password -Database $Database `
    -TimeoutSeconds $ReadinessTimeoutSeconds

  $version = Invoke-W2CDocker -DockerExecutable $Run.DockerExecutable -Arguments @(
    'exec', '-e', "PGPASSWORD=$password", $container,
    'psql', '-X', '-A', '-t', '-v', 'ON_ERROR_STOP=1', '-h', '127.0.0.1',
    '-U', 'postgres', '-d', $Database, '-c', 'SHOW server_version_num'
  ) -Context "verify PostgreSQL version for $container"
  if ($version.StdOut.Trim() -cne $script:ExpectedServerVersionNum) {
    throw "unexpected PostgreSQL version for ${container}: $($version.StdOut.Trim())"
  }

  $hostTrust = Invoke-W2CDocker -DockerExecutable $Run.DockerExecutable -Arguments @(
    'exec', '-e', "PGPASSWORD=$password", $container,
    'psql', '-X', '-A', '-t', '-v', 'ON_ERROR_STOP=1', '-h', '127.0.0.1',
    '-U', 'postgres', '-d', $Database, '-c',
    "SELECT count(*) FROM pg_hba_file_rules WHERE type LIKE 'host%' AND auth_method='trust' AND error IS NULL"
  ) -Context "verify PostgreSQL host authentication for $container"
  if ($hostTrust.StdOut.Trim() -cne '0') {
    throw "disposable PostgreSQL host authentication contains trust rules: $container"
  }

  Assert-W2CTestPostgresResourceBoundary -Run $Run -Postgres $postgres -Stage 'PostgreSQL creation postcondition'
  return $postgres
}

function Invoke-W2CTestMigration {
  [CmdletBinding()]
  param(
    [Parameter(Mandatory = $true)]$Run,
    [Parameter(Mandatory = $true)]$Postgres,
    [Parameter(Mandatory = $true)][string]$MigrationImage,
    # The compiled migrate binary is the authority for the release ceiling and
    # rejects candidate-only versions unless their separate command is used.
    [Parameter(Mandatory = $true)][ValidateRange(1, 2147483647)][int]$TargetVersion,
    [ValidatePattern('^[a-z0-9][a-z0-9-]{0,30}$')][string]$Component = 'migrate-run'
  )

  $name = New-W2CPayDockerTestResourceName -Run $Run -Component $Component
  $labels = @(Get-W2CPayDockerTestLabelArguments -Run $Run)
  $databaseURL = "postgres://$($Postgres.User):$($Postgres.Password)@$($Postgres.Container):5432/$($Postgres.Database)?sslmode=disable"
  Assert-W2CTestDockerResourceAbsent -Kind container -Identity $name -Run $Run
  Assert-W2CTestMigrationResourceBoundary -Run $Run -Postgres $Postgres -MigrationImage $MigrationImage `
    -Stage 'migration precondition'

  $migrationError = $null
  $postBoundaryError = $null
  try {
    Invoke-W2CDocker -DockerExecutable $Run.DockerExecutable -TimeoutSeconds 300 -Arguments (
      @('run', '--rm', '--name', $name) + $labels + @(
        '--network', $Postgres.Network,
        '-e', 'W2CPAY_ENVIRONMENT=test',
        '-e', "W2CPAY_DATABASE_URL=$databaseURL",
        '-e', 'W2CPAY_MIGRATIONS_DIR=/app/migrations',
        $MigrationImage, 'up-to', $TargetVersion.ToString()
      )
    ) -Context "migrate $($Postgres.Container) to schema $TargetVersion" | Out-Null
  } catch {
    $migrationError = $_
  }
  try {
    Assert-W2CTestMigrationResourceBoundary -Run $Run -Postgres $Postgres -MigrationImage $MigrationImage `
      -Stage 'migration attempt postcondition'
  } catch {
    $postBoundaryError = $_
  }
  if ($null -ne $migrationError -and $null -ne $postBoundaryError) {
    throw "migration failed: $($migrationError.Exception.Message); resource postcondition failed: $($postBoundaryError.Exception.Message)"
  }
  if ($null -ne $migrationError) { throw $migrationError }
  if ($null -ne $postBoundaryError) { throw $postBoundaryError }

  Assert-W2CTestSchemaVersion -Run $Run -Postgres $Postgres -ExpectedVersion $TargetVersion
  Assert-W2CTestMigrationResourceBoundary -Run $Run -Postgres $Postgres -MigrationImage $MigrationImage `
    -Stage 'migration verification postcondition'
}

function Assert-W2CTestSchemaVersion {
  [CmdletBinding()]
  param(
    [Parameter(Mandatory = $true)]$Run,
    [Parameter(Mandatory = $true)]$Postgres,
    [Parameter(Mandatory = $true)][ValidateRange(1, 2147483647)][int]$ExpectedVersion
  )

  $result = Invoke-W2CDocker -DockerExecutable $Run.DockerExecutable -Arguments @(
    'exec', '-e', "PGPASSWORD=$($Postgres.Password)", $Postgres.Container,
    'psql', '-X', '-A', '-t', '-v', 'ON_ERROR_STOP=1', '-h', '127.0.0.1',
    '-U', $Postgres.User, '-d', $Postgres.Database, '-c',
    "SELECT version::text || ':' || dirty::text FROM public.schema_migrations"
  ) -Context "verify schema version for $($Postgres.Container)"
  $expected = "${ExpectedVersion}:false"
  if ($result.StdOut.Trim() -cne $expected) {
    throw "unexpected schema state for $($Postgres.Container): $($result.StdOut.Trim()), want $expected"
  }
}

Export-ModuleMember -Function @(
  'New-W2CTestInternalNetwork',
  'Build-W2CTestMigrationImage',
  'New-W2CTestPostgres',
  'Invoke-W2CTestMigration',
  'Assert-W2CTestSchemaVersion'
)
