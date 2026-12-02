$ErrorActionPreference = 'Stop'

$destructiveOptIn = 'I_UNDERSTAND_THIS_DESTROYS_DISPOSABLE_M55_RECOVERY_FIXTURES'
if ($env:W2CPAY_RUN_M55_STARTUP_RECOVERY_CONTAINER_TEST -ne $destructiveOptIn) {
  throw 'explicit destructive disposable physical-standby opt-in required'
}

$root = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
Import-Module (Join-Path $root 'tests\docker\W2CPayDockerTestLifecycle.psd1') -Force
$supervisedChild = $env:W2CPAY_M55_RECOVERY_SUPERVISED_CHILD -eq '1'
$runId = if ($supervisedChild) { $env:W2CPAY_M55_RECOVERY_SUPERVISED_RUN_ID } else { [Guid]::NewGuid().ToString('N') }
if ($runId -notmatch '^[0-9a-f]{32}$') { throw 'invalid recovery-run canonical run ID' }
$suffix = if ($supervisedChild) { $env:W2CPAY_M55_RECOVERY_SUPERVISED_SUFFIX } else { $runId.Substring(0, 12) }
if ($suffix -notmatch '^[0-9a-f]{12}$' -or $suffix -cne $runId.Substring(0, 12)) { throw 'invalid recovery-run resource suffix' }
$testCreatedAtUnix = if ($supervisedChild) { [long]$env:W2CPAY_M55_RECOVERY_SUPERVISED_CREATED_AT_UNIX } else { [DateTimeOffset]::UtcNow.ToUnixTimeSeconds() }
if ($testCreatedAtUnix -le 0) { throw 'invalid recovery-run creation timestamp' }
$testOwnerLabel = 'w2cpay.test=true'
$testRunLabel = "w2cpay.test.run=$runId"
$testCreatedAtLabel = "w2cpay.test.created-at=$testCreatedAtUnix"

$primary = "w2cpay-m55-recovery-primary-$suffix"
$standby = "w2cpay-m55-recovery-standby-$suffix"
$basebackup = "w2cpay-m55-recovery-basebackup-$suffix"
$goPrimary = "w2cpay-m55-recovery-primary-test-$suffix"
$goStandby = "w2cpay-m55-recovery-standby-test-$suffix"
$network = "w2cpay-m55-recovery-net-$suffix"
$certVolume = "w2cpay-m55-recovery-certs-$suffix"
$primaryVolume = "w2cpay-m55-recovery-primary-data-$suffix"
$standbyVolume = "w2cpay-m55-recovery-standby-data-$suffix"
$builderImage = "w2cpay-m55-recovery-builder:$suffix"
$testImage = "w2cpay-m55-recovery-test:$suffix"
$runLabel = "w2cpay.m55.recovery-run=$runId"
$database = 'w2cpay_m55_three_pool_startup_fixture'
$dockerfile = Join-Path $root 'tests\deploy\Dockerfile.m55-startup-gate-test'

function Invoke-NativeStep {
  param(
    [Parameter(Mandatory = $true)][string]$FilePath,
    [Parameter(Mandatory = $true)][string[]]$Arguments,
    [Parameter(Mandatory = $true)][ValidateRange(1, 600)][int]$TimeoutSeconds,
    [switch]$Capture
  )

  $start = [System.Diagnostics.ProcessStartInfo]::new()
  $start.FileName = $FilePath
  $start.UseShellExecute = $false
  $start.CreateNoWindow = $true
  foreach ($argument in $Arguments) { [void]$start.ArgumentList.Add($argument) }
  if ($Capture) {
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
  }

  $process = [System.Diagnostics.Process]::new()
  $process.StartInfo = $start
  if (-not $process.Start()) { throw "failed to start bounded step: $FilePath" }
  try {
    if ($Capture) {
      $stdoutTask = $process.StandardOutput.ReadToEndAsync()
      $stderrTask = $process.StandardError.ReadToEndAsync()
    }
    if (-not $process.WaitForExit($TimeoutSeconds * 1000)) {
      $process.Kill($true)
      [void]$process.WaitForExit(15000)
      throw "bounded step exceeded ${TimeoutSeconds}s: $FilePath"
    }
    $stdout = if ($Capture) { $stdoutTask.GetAwaiter().GetResult() } else { '' }
    $stderr = if ($Capture) { $stderrTask.GetAwaiter().GetResult() } else { '' }
    return [pscustomobject]@{ ExitCode = $process.ExitCode; StdOut = $stdout; StdErr = $stderr }
  } finally {
    $process.Dispose()
  }
}

function Invoke-DockerStep {
  param(
    [Parameter(Mandatory = $true)][string[]]$Arguments,
    [ValidateRange(1, 600)][int]$TimeoutSeconds = 30,
    [switch]$Capture,
    [int[]]$AllowedExitCodes = @(0)
  )
  $result = Invoke-NativeStep -FilePath 'docker' -Arguments $Arguments -TimeoutSeconds $TimeoutSeconds -Capture:$Capture
  if ($AllowedExitCodes -notcontains $result.ExitCode) {
    $detail = if ($Capture) { $result.StdErr.Trim() } else { 'see inherited Docker output' }
    throw "Docker step failed with exit $($result.ExitCode): $detail"
  }
  return $result
}

function Remove-RecoveryRunResources {
  Remove-W2CTestRunResources -RunId $runId -CommandTimeoutSeconds 30
}

function Assert-NoRecoveryRunResidue {
  Assert-NoW2CTestRunResidue -RunId $runId -TimeoutSeconds 30
}

if (-not $supervisedChild) {
  $child = $null
  try {
    $start = [System.Diagnostics.ProcessStartInfo]::new()
    $start.FileName = (Get-Process -Id $PID).Path
    $start.UseShellExecute = $false
    [void]$start.ArgumentList.Add('-NoLogo')
    [void]$start.ArgumentList.Add('-NoProfile')
    [void]$start.ArgumentList.Add('-NonInteractive')
    [void]$start.ArgumentList.Add('-File')
    [void]$start.ArgumentList.Add($MyInvocation.MyCommand.Path)
    $start.Environment['W2CPAY_M55_RECOVERY_SUPERVISED_CHILD'] = '1'
    $start.Environment['W2CPAY_M55_RECOVERY_SUPERVISED_RUN_ID'] = $runId
    $start.Environment['W2CPAY_M55_RECOVERY_SUPERVISED_SUFFIX'] = $suffix
    $start.Environment['W2CPAY_M55_RECOVERY_SUPERVISED_CREATED_AT_UNIX'] = [string]$testCreatedAtUnix
    $child = [System.Diagnostics.Process]::Start($start)
    if (-not $child.WaitForExit(900000)) {
      $child.Kill($true)
      [void]$child.WaitForExit(30000)
      throw 'M55 physical-standby runner exceeded hard 15-minute wall clock'
    }
    if ($child.ExitCode -ne 0) { throw "M55 physical-standby child failed with exit code $($child.ExitCode)" }
  } finally {
    Remove-RecoveryRunResources
    Assert-NoRecoveryRunResidue
    if ($null -ne $child) { $child.Dispose() }
  }
  Write-Host 'M55 physical-standby rejection matrix PASS (PUBLIC TEST ONLY; REJECT/unwired candidate remains; cleanup verified; zero canonical residue)'
  return
}

# Fixed public values are scoped to disposable test containers and are never
# production secrets. No credential material is written to the host filesystem.
$publicAdmin = 'PUBLIC_TEST_ONLY_recovery_admin_2026'
$publicDispatcher = 'PUBLIC_TEST_ONLY_recovery_dispatcher_2026'
$publicReconciler = 'PUBLIC_TEST_ONLY_recovery_reconciler_2026'
$publicPromoter = 'PUBLIC_TEST_ONLY_recovery_promoter_2026'
$publicWrong = 'PUBLIC_TEST_ONLY_recovery_wrong_2026'
$replicationRole = "m55_repl_$suffix"
$replicationPassword = "PUBLIC_TEST_ONLY_repl_${runId}_2026"
$replicationSlot = "m55_slot_$suffix"
$replicationApplication = "m55_recovery_$suffix"

function ConvertTo-M55GateDiagnostic {
  param(
    [AllowNull()][AllowEmptyString()][string]$Text,
    [ValidateRange(256, 16384)][int]$MaximumCharacters = 4000
  )

  $value = [string]$Text
  foreach ($credential in @(
    $publicAdmin, $publicDispatcher, $publicReconciler, $publicPromoter,
    $publicWrong, $replicationPassword
  )) {
    if (-not [string]::IsNullOrEmpty($credential)) { $value = $value.Replace($credential, '[REDACTED]') }
  }
  $value = [regex]::Replace($value, '(?i)(postgres(?:ql)?://[^:\s/@]+:)[^@\s/]+(@)', '$1[REDACTED]$2')
  $value = [regex]::Replace($value, '(?im)((?:password|pgpassword|secret|token)\s*[=:]\s*)[^\s,;]+', '$1[REDACTED]')
  $value = (@($value -split '\r?\n' | Where-Object {
    $_ -notmatch '^\s*(?:---\s+PASS:|PASS\s*$)'
  }) -join "`n").Trim()
  if ($value.Length -gt $MaximumCharacters) {
    $truncationMarker = '...[truncated]'
    $value = $value.Substring(0, $MaximumCharacters - $truncationMarker.Length) + $truncationMarker
  }
  if ($value.Length -eq 0) { return 'no diagnostic output' }
  return $value
}

function Wait-PostgresReady {
  param([Parameter(Mandatory = $true)][string]$Container)
  $consecutive = 0
  foreach ($attempt in 1..60) {
    $probe = Invoke-NativeStep -FilePath 'docker' -Arguments @('exec', $Container, 'pg_isready', '-U', 'postgres', '-d', $database) -TimeoutSeconds 8 -Capture
    if ($probe.ExitCode -eq 0) { $consecutive++ } else { $consecutive = 0 }
    if ($consecutive -ge 3) { return }
    Start-Sleep -Seconds 1
  }
  throw "$Container did not become stably ready"
}

function Wait-TLSMainServerReady {
  param(
    [Parameter(Mandatory = $true)][string]$HostName,
    [Parameter(Mandatory = $true)][string]$Password
  )
  $consecutive = 0
  foreach ($attempt in 1..60) {
    $probe = Invoke-NativeStep -FilePath 'docker' -Arguments @(
      'run', '--rm', '--label', $runLabel,
      '--label', $testOwnerLabel, '--label', $testRunLabel, '--label', $testCreatedAtLabel,
      '--cpus', '0.5', '--memory', '256m', '--memory-swap', '256m', '--pids-limit', '64',
      '--network', $network, '-v', "${certVolume}:/certs:ro",
      '-e', "PGPASSWORD=$Password", '-e', 'PGCONNECT_TIMEOUT=5',
      '-e', 'PGOPTIONS=-c statement_timeout=5000 -c lock_timeout=2000',
      'postgres:16.14-alpine3.23', 'psql',
      "host=$HostName port=5432 dbname=$database user=postgres sslmode=verify-full sslrootcert=/certs/ca.crt connect_timeout=5",
      '-X', '-v', 'ON_ERROR_STOP=1', '-At', '-c',
      "SELECT current_setting('server_version_num') || '|' || (SELECT s.ssl::text FROM pg_catalog.pg_stat_ssl s WHERE s.pid=pg_catalog.pg_backend_pid());"
    ) -TimeoutSeconds 20 -Capture
    if ($probe.ExitCode -eq 0 -and $probe.StdOut.Trim() -eq '160014|true') { $consecutive++ } else { $consecutive = 0 }
    if ($consecutive -ge 3) { return }
    Start-Sleep -Seconds 1
  }
  throw "$HostName did not become stably ready through verify-full TCP"
}

function Invoke-LocalSQL {
  param(
    [Parameter(Mandatory = $true)][string]$Container,
    [Parameter(Mandatory = $true)][string]$SQL,
    [int]$TimeoutSeconds = 20
  )
  $result = Invoke-DockerStep -Arguments @(
    'exec', '-e', 'PGOPTIONS=-c statement_timeout=10000 -c lock_timeout=3000',
    $Container, 'psql', '-X', '-v', 'ON_ERROR_STOP=1', '-At', '-U', 'postgres', '-d', $database, '-c', $SQL
  ) -TimeoutSeconds $TimeoutSeconds -Capture
  return $result.StdOut.Trim()
}

function Invoke-TLSCredentialProbe {
  param(
    [Parameter(Mandatory = $true)][string]$HostName,
    [Parameter(Mandatory = $true)][string]$User,
    [Parameter(Mandatory = $true)][string]$Password,
    [Parameter(Mandatory = $true)][bool]$ShouldSucceed,
    [string]$ExpectedOutput = ''
  )
  $result = Invoke-NativeStep -FilePath 'docker' -Arguments @(
    'run', '--rm', '--label', $runLabel,
    '--label', $testOwnerLabel, '--label', $testRunLabel, '--label', $testCreatedAtLabel,
    '--cpus', '0.5', '--memory', '256m', '--memory-swap', '256m', '--pids-limit', '64',
    '--network', $network, '-v', "${certVolume}:/certs:ro",
    '-e', "PGPASSWORD=$Password", '-e', 'PGCONNECT_TIMEOUT=5',
    '-e', 'PGOPTIONS=-c statement_timeout=10000 -c lock_timeout=3000',
    'postgres:16.14-alpine3.23', 'psql',
    "host=$HostName port=5432 dbname=$database user=$User sslmode=verify-full sslrootcert=/certs/ca.crt connect_timeout=5",
    '-X', '-v', 'ON_ERROR_STOP=1', '-At', '-c',
    "SELECT s.ssl::text || '|' || pg_catalog.pg_is_in_recovery()::text FROM pg_catalog.pg_stat_ssl s WHERE s.pid=pg_catalog.pg_backend_pid();"
  ) -TimeoutSeconds 25 -Capture
  $succeeded = $result.ExitCode -eq 0
  if ($succeeded -ne $ShouldSucceed) { throw "verify-full/SCRAM credential outcome mismatch for $User on $HostName" }
  if ($ShouldSucceed -and $ExpectedOutput -ne '' -and $result.StdOut.Trim() -ne $ExpectedOutput) {
    throw "unexpected verify-full facts for $User on $HostName"
  }
}

function Invoke-GateContainer {
  param(
    [Parameter(Mandatory = $true)][string]$ContainerName,
    [Parameter(Mandatory = $true)][string]$HostName,
    [Parameter(Mandatory = $true)][string]$DatabaseOID,
    [Parameter(Mandatory = $true)][string]$SystemIdentifier,
    [Parameter(Mandatory = $true)][string]$Timeline,
    [Parameter(Mandatory = $true)][string]$TestName,
    [string]$RecoveryOptIn = ''
  )
  $arguments = @(
    'run', '--name', $ContainerName, '--label', $runLabel,
    '--label', $testOwnerLabel, '--label', $testRunLabel, '--label', $testCreatedAtLabel,
    '--cpus', '1.0', '--memory', '512m', '--memory-swap', '512m', '--pids-limit', '128',
    '--network', $network, '-v', "${certVolume}:/run-fixture-certs:ro",
    '-e', 'GOPROXY=off', '-e', 'GOMAXPROCS=2',
    '-e', 'W2CPAY_RUN_M55_STARTUP_GATE_INTEGRATION=1',
    '-e', "W2CPAY_M55_GATE_HOST=$HostName",
    '-e', "W2CPAY_M55_GATE_DATABASE=$database",
    '-e', "W2CPAY_M55_GATE_DATABASE_OID=$DatabaseOID",
    '-e', "W2CPAY_M55_GATE_SYSTEM_ID=$SystemIdentifier",
    '-e', "W2CPAY_M55_GATE_TIMELINE=$Timeline",
    '-e', 'W2CPAY_M55_GATE_CLUSTER_ID=85000000000070008000000000000001',
    '-e', 'W2CPAY_M55_GATE_CATALOG_DIGEST=ce3c4ca6191909956e8afbcc2da1adabc37a31d76bb932dfb7cd00f4ef995c8d',
    '-e', 'W2CPAY_M55_GATE_ACL_DIGEST=370e5231cb2cbd4b25c58a1129d32cc543328dd4332cd45282e41c04f7507513',
    '-e', "W2CPAY_M55_GATE_DISPATCHER_PASSWORD=$publicDispatcher",
    '-e', "W2CPAY_M55_GATE_RECONCILER_PASSWORD=$publicReconciler",
    '-e', "W2CPAY_M55_GATE_PROMOTER_PASSWORD=$publicPromoter",
    '-e', 'W2CPAY_M55_GATE_CA_FILE=/run-fixture-certs/ca.crt'
  )
  if ($RecoveryOptIn -ne '') {
    $arguments += @('-e', "W2CPAY_RUN_M55_STARTUP_RECOVERY_NEGATIVE_INTEGRATION=$RecoveryOptIn")
  }
  $arguments += @($testImage, "-test.run=^${TestName}$", '-test.count=1', '-test.timeout=240s', '-test.v')
  try {
    $result = Invoke-DockerStep -Arguments $arguments -TimeoutSeconds 270 -Capture -AllowedExitCodes (0..255)
  } catch {
    $diagnostic = ConvertTo-M55GateDiagnostic -Text $_.Exception.Message
    throw "gate container $TestName failed: $diagnostic"
  }
  if ($result.ExitCode -ne 0) {
    $diagnostic = ConvertTo-M55GateDiagnostic -Text ($result.StdErr + "`n" + $result.StdOut)
    throw "gate container $TestName failed with exit code $($result.ExitCode): $diagnostic"
  }
}

try {
  Write-Host 'M55 PUBLIC TEST ONLY: building isolated physical-standby negative fixture'

  Invoke-DockerStep -Arguments @('build', '--target', 'builder', '--label', 'w2cpay.fixture=PUBLIC_TEST_ONLY', '--label', $runLabel, '--label', $testOwnerLabel, '--label', $testRunLabel, '--label', $testCreatedAtLabel, '-t', $builderImage, '-f', $dockerfile, $root) -TimeoutSeconds 300 | Out-Null
  Invoke-DockerStep -Arguments @('build', '--label', 'w2cpay.fixture=PUBLIC_TEST_ONLY', '--label', $runLabel, '--label', $testOwnerLabel, '--label', $testRunLabel, '--label', $testCreatedAtLabel, '-t', $testImage, '-f', $dockerfile, $root) -TimeoutSeconds 300 | Out-Null

  Invoke-DockerStep -Arguments @('network', 'create', '--internal', '--label', $runLabel, '--label', $testOwnerLabel, '--label', $testRunLabel, '--label', $testCreatedAtLabel, $network) -TimeoutSeconds 30 | Out-Null
  foreach ($volumeName in @($certVolume, $primaryVolume, $standbyVolume)) {
    Invoke-DockerStep -Arguments @('volume', 'create', '--label', $runLabel, '--label', $testOwnerLabel, '--label', $testRunLabel, '--label', $testCreatedAtLabel, $volumeName) -TimeoutSeconds 30 | Out-Null
  }

  $networkResult = Invoke-DockerStep -Arguments @('network', 'inspect', '--format', '{{(index .IPAM.Config 0).Subnet}}', $network) -TimeoutSeconds 20 -Capture
  $networkSubnet = $networkResult.StdOut.Trim()
  $subnetParts = $networkSubnet.Split('/')
  $parsedAddress = $null
  if ($subnetParts.Count -ne 2 -or
      -not [System.Net.IPAddress]::TryParse($subnetParts[0], [ref]$parsedAddress) -or
      $parsedAddress.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetwork -or
      [int]$subnetParts[1] -lt 8 -or [int]$subnetParts[1] -gt 30) {
    throw "unexpected internal Docker IPv4 subnet: $networkSubnet"
  }

  $certificateScript = @'
set -eu
cd /certs
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=W2CPay PUBLIC TEST ONLY recovery CA" -keyout ca.key -out ca.crt >/dev/null 2>&1
for item in "primary:$PRIMARY_HOST" "standby:$STANDBY_HOST"; do
  prefix=${item%%:*}
  host=${item#*:}
  openssl req -newkey rsa:2048 -nodes -subj "/CN=$host" -addext "subjectAltName=DNS:$host" -keyout "$prefix.key" -out "$prefix.csr" >/dev/null 2>&1
  printf "subjectAltName=DNS:%s\nextendedKeyUsage=serverAuth\n" "$host" > "$prefix.cnf"
  openssl x509 -req -in "$prefix.csr" -CA ca.crt -CAkey ca.key -CAcreateserial -days 2 -extfile "$prefix.cnf" -out "$prefix.crt" >/dev/null 2>&1
done
printf "%s:5432:replication:%s:%s\n" "$PRIMARY_HOST" "$REPLICATION_ROLE" "$REPLICATION_PASSWORD" > replication.pgpass
chown 70:70 ca.crt primary.crt primary.key standby.crt standby.key replication.pgpass
chmod 600 primary.key standby.key replication.pgpass
chmod 644 ca.crt primary.crt standby.crt
'@
  Invoke-DockerStep -Arguments @(
    'run', '--rm', '--label', $runLabel, '--network', 'none',
    '--label', $testOwnerLabel, '--label', $testRunLabel, '--label', $testCreatedAtLabel,
    '--cpus', '0.5', '--memory', '256m', '--memory-swap', '256m', '--pids-limit', '64',
    '-v', "${certVolume}:/certs",
    '-e', "PRIMARY_HOST=$primary", '-e', "STANDBY_HOST=$standby",
    '-e', "REPLICATION_ROLE=$replicationRole", '-e', "REPLICATION_PASSWORD=$replicationPassword",
    'golang:1.26.5-bookworm', 'sh', '-ec', $certificateScript
  ) -TimeoutSeconds 90 | Out-Null

  Invoke-DockerStep -Arguments @(
    'run', '-d', '--name', $primary, '--label', $runLabel,
    '--label', $testOwnerLabel, '--label', $testRunLabel, '--label', $testCreatedAtLabel,
    '--cpus', '1.0', '--memory', '768m', '--memory-swap', '768m', '--pids-limit', '256', '--shm-size', '128m',
    '--network', $network, '-v', "${certVolume}:/certs:ro", '-v', "${primaryVolume}:/var/lib/postgresql/data",
    '-e', "POSTGRES_DB=$database", '-e', 'POSTGRES_USER=postgres', '-e', "POSTGRES_PASSWORD=$publicAdmin",
    '-e', 'POSTGRES_INITDB_ARGS=--auth-host=scram-sha-256',
    'postgres:16.14-alpine3.23',
    '-c', 'w2cpay.fixture_mode=three_pool_startup',
    '-c', 'ssl=on', '-c', 'ssl_cert_file=/certs/primary.crt', '-c', 'ssl_key_file=/certs/primary.key',
    '-c', 'password_encryption=scram-sha-256', '-c', 'wal_level=replica',
    '-c', 'max_wal_senders=4', '-c', 'max_replication_slots=4', '-c', 'wal_keep_size=64MB',
    '-c', 'max_connections=40'
  ) -TimeoutSeconds 45 | Out-Null
  Wait-PostgresReady -Container $primary
  Wait-TLSMainServerReady -HostName $primary -Password $publicAdmin
  Write-Host 'M55 recovery fixture stage: primary ready'

  if ((Invoke-LocalSQL -Container $primary -SQL "SELECT current_setting('server_version_num') || '|' || current_setting('ssl') || '|' || pg_catalog.pg_is_in_recovery()::text") -ne '160014|on|false') {
    throw 'primary version/TLS/recovery identity is not exact'
  }

  $fixture = Join-Path $root 'tests\sql\085_m55_three_pool_startup_gate_fixture.sql'
  Invoke-DockerStep -Arguments @('cp', $fixture, "${primary}:/tmp/m55-fixture.sql") -TimeoutSeconds 30 | Out-Null
  # Capture SQL085's compile PASS marker rather than forwarding it from the
  # child before the supervisor has completed exact cleanup.
  Invoke-DockerStep -Arguments @('exec', $primary, 'psql', '-X', '-v', 'ON_ERROR_STOP=1', '-U', 'postgres', '-d', $database, '-f', '/tmp/m55-fixture.sql') -TimeoutSeconds 90 -Capture | Out-Null
  Write-Host 'M55 recovery fixture stage: SQL085 installed'

  $roleSQL = "ALTER ROLE w2cpay_m55_dispatcher_login PASSWORD '$publicDispatcher'; ALTER ROLE w2cpay_m55_reconciler_login PASSWORD '$publicReconciler'; ALTER ROLE w2cpay_m55_primary_promoter_login PASSWORD '$publicPromoter';"
  [void](Invoke-LocalSQL -Container $primary -SQL $roleSQL)

  $primaryHBA = (Invoke-LocalSQL -Container $primary -SQL "SELECT count(*) FILTER (WHERE type LIKE 'host%' AND auth_method='trust' AND error IS NULL), count(*) FILTER (WHERE type LIKE 'host%' AND auth_method='scram-sha-256' AND error IS NULL), count(*) FILTER (WHERE error IS NOT NULL) FROM pg_catalog.pg_hba_file_rules")
  $primaryHBAParts = $primaryHBA.Split('|')
  if ($primaryHBAParts.Count -ne 3 -or $primaryHBAParts[0] -ne '0' -or [int]$primaryHBAParts[1] -lt 1 -or $primaryHBAParts[2] -ne '0') {
    throw "primary host authentication is not clean SCRAM: $primaryHBA"
  }

  Invoke-TLSCredentialProbe -HostName $primary -User 'w2cpay_m55_dispatcher_login' -Password $publicDispatcher -ShouldSucceed $true -ExpectedOutput 'true|false'
  Invoke-TLSCredentialProbe -HostName $primary -User 'w2cpay_m55_reconciler_login' -Password $publicReconciler -ShouldSucceed $true -ExpectedOutput 'true|false'
  Invoke-TLSCredentialProbe -HostName $primary -User 'w2cpay_m55_primary_promoter_login' -Password $publicPromoter -ShouldSucceed $true -ExpectedOutput 'true|false'
  Invoke-TLSCredentialProbe -HostName $primary -User 'w2cpay_m55_dispatcher_login' -Password $publicWrong -ShouldSucceed $false
  Invoke-TLSCredentialProbe -HostName $primary -User 'w2cpay_m55_dispatcher_login' -Password $publicReconciler -ShouldSucceed $false

  $primaryFacts = (Invoke-LocalSQL -Container $primary -SQL "SELECT d.oid::bigint || '|' || (pg_catalog.pg_control_system()).system_identifier || '|' || (pg_catalog.pg_control_checkpoint()).timeline_id FROM pg_catalog.pg_database d WHERE d.datname=pg_catalog.current_database()").Split('|')
  if ($primaryFacts.Count -ne 3) { throw 'primary physical identity query failed' }
  Invoke-GateContainer -ContainerName $goPrimary -HostName $primary -DatabaseOID $primaryFacts[0] -SystemIdentifier $primaryFacts[1] -Timeline $primaryFacts[2] -TestName 'TestPostgres16ThreePoolStartupGate'
  Write-Host 'M55 recovery fixture stage: primary full gate passed'

  $recoveryFixtureSQL = "CREATE ROLE $replicationRole LOGIN REPLICATION NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS PASSWORD '$replicationPassword'; CREATE SCHEMA m55_recovery_fixture AUTHORIZATION postgres; REVOKE ALL ON SCHEMA m55_recovery_fixture FROM PUBLIC; CREATE TABLE m55_recovery_fixture.replay_evidence(nonce text PRIMARY KEY, created_at timestamptz NOT NULL DEFAULT pg_catalog.clock_timestamp()); REVOKE ALL ON m55_recovery_fixture.replay_evidence FROM PUBLIC;"
  [void](Invoke-LocalSQL -Container $primary -SQL $recoveryFixtureSQL)

  $hbaScript = @'
set -eu
hba="$PGDATA/pg_hba.conf"
tmp="$PGDATA/pg_hba.conf.m55"
printf "hostssl replication %s %s scram-sha-256\nhostnossl replication all 0.0.0.0/0 reject\n" "$REPLICATION_ROLE" "$REPLICATION_SUBNET" > "$tmp"
cat "$hba" >> "$tmp"
chown postgres:postgres "$tmp"
chmod 600 "$tmp"
mv "$tmp" "$hba"
'@
  Invoke-DockerStep -Arguments @('exec', '-e', "REPLICATION_ROLE=$replicationRole", '-e', "REPLICATION_SUBNET=$networkSubnet", $primary, 'sh', '-ec', $hbaScript) -TimeoutSeconds 30 | Out-Null
  if ((Invoke-LocalSQL -Container $primary -SQL 'SELECT pg_catalog.pg_reload_conf()') -ne 't') { throw 'primary HBA reload failed' }

  $replicationHBA = Invoke-LocalSQL -Container $primary -SQL "SELECT count(*) FILTER (WHERE line_number=1 AND type='hostssl' AND 'replication'=ANY(database) AND '$replicationRole'=ANY(user_name) AND address=host('$networkSubnet'::cidr) AND netmask=host(netmask('$networkSubnet'::cidr)) AND auth_method='scram-sha-256' AND error IS NULL), count(*) FILTER (WHERE line_number=2 AND type='hostnossl' AND 'replication'=ANY(database) AND auth_method='reject' AND error IS NULL), count(*) FILTER (WHERE type LIKE 'host%' AND auth_method='trust' AND error IS NULL), count(*) FILTER (WHERE error IS NOT NULL) FROM pg_catalog.pg_hba_file_rules"
  if ($replicationHBA -ne '1|1|0|0') { throw "exact TLS/SCRAM replication HBA proof failed: $replicationHBA" }
  [void](Invoke-LocalSQL -Container $primary -SQL 'CHECKPOINT')

  $basebackupScript = @'
set -eu
chown 70:70 /var/lib/postgresql/data
chmod 700 /var/lib/postgresql/data
exec su-exec postgres timeout 180s pg_basebackup -D /var/lib/postgresql/data -R -X stream -C -S "$REPLICATION_SLOT" --checkpoint=fast -d "host=$PRIMARY_HOST port=5432 user=$REPLICATION_ROLE sslmode=verify-full sslrootcert=/certs/ca.crt passfile=/certs/replication.pgpass application_name=$REPLICATION_APPLICATION connect_timeout=5"
'@
  Invoke-DockerStep -Arguments @(
    'run', '--name', $basebackup, '--label', $runLabel,
    '--label', $testOwnerLabel, '--label', $testRunLabel, '--label', $testCreatedAtLabel,
    '--cpus', '0.75', '--memory', '512m', '--memory-swap', '512m', '--pids-limit', '128',
    '--network', $network, '-v', "${certVolume}:/certs:ro", '-v', "${standbyVolume}:/var/lib/postgresql/data",
    '-e', "PRIMARY_HOST=$primary", '-e', "REPLICATION_ROLE=$replicationRole",
    '-e', "REPLICATION_SLOT=$replicationSlot", '-e', "REPLICATION_APPLICATION=$replicationApplication",
    'postgres:16.14-alpine3.23', 'sh', '-ec', $basebackupScript
  ) -TimeoutSeconds 210 | Out-Null
  Write-Host 'M55 recovery fixture stage: verify-full pg_basebackup completed'

  Invoke-DockerStep -Arguments @(
    'run', '-d', '--name', $standby, '--label', $runLabel,
    '--label', $testOwnerLabel, '--label', $testRunLabel, '--label', $testCreatedAtLabel,
    '--cpus', '1.0', '--memory', '768m', '--memory-swap', '768m', '--pids-limit', '256', '--shm-size', '128m',
    '--network', $network, '-v', "${certVolume}:/certs:ro", '-v', "${standbyVolume}:/var/lib/postgresql/data",
    'postgres:16.14-alpine3.23',
    '-c', 'w2cpay.fixture_mode=three_pool_startup', '-c', 'hot_standby=on',
    '-c', 'ssl=on', '-c', 'ssl_cert_file=/certs/standby.crt', '-c', 'ssl_key_file=/certs/standby.key',
    '-c', 'password_encryption=scram-sha-256', '-c', 'max_connections=40'
  ) -TimeoutSeconds 45 | Out-Null
  Wait-PostgresReady -Container $standby
  Wait-TLSMainServerReady -HostName $standby -Password $publicAdmin
  Write-Host 'M55 recovery fixture stage: standby ready'

  $streaming = $false
  foreach ($attempt in 1..120) {
    $sender = Invoke-LocalSQL -Container $primary -SQL "SELECT count(*) FROM pg_catalog.pg_stat_replication WHERE usename='$replicationRole' AND application_name='$replicationApplication' AND state='streaming'"
    $receiver = Invoke-LocalSQL -Container $standby -SQL "SELECT (pg_catalog.pg_last_wal_receive_lsn() IS NOT NULL AND pg_catalog.pg_last_wal_replay_lsn() IS NOT NULL)::text"
    if ($sender -eq '1' -and $receiver -eq 'true') { $streaming = $true; break }
    Start-Sleep -Seconds 1
  }
  if (-not $streaming) { throw 'physical standby never reached exact streaming state' }
  Write-Host 'M55 recovery fixture stage: physical streaming proven'

  $nonce = "replay_${suffix}_$([Guid]::NewGuid().ToString('N').Substring(0, 12))"
  [void](Invoke-LocalSQL -Container $primary -SQL "INSERT INTO m55_recovery_fixture.replay_evidence(nonce) VALUES ('$nonce')")
  $targetLSN = Invoke-LocalSQL -Container $primary -SQL 'SELECT pg_catalog.pg_current_wal_flush_lsn()'
  if ($targetLSN -notmatch '^[0-9A-F]+/[0-9A-F]+$') { throw "invalid primary WAL target: $targetLSN" }

  $replayed = $false
  foreach ($attempt in 1..120) {
    $proof = Invoke-LocalSQL -Container $standby -SQL "SELECT (pg_catalog.pg_last_wal_replay_lsn() >= '$targetLSN'::pg_lsn AND EXISTS(SELECT 1 FROM m55_recovery_fixture.replay_evidence WHERE nonce='$nonce'))::text"
    if ($proof -eq 'true') { $replayed = $true; break }
    Start-Sleep -Seconds 1
  }
  if (-not $replayed) { throw 'random fixture nonce did not physically replay'
  }
  Write-Host 'M55 recovery fixture stage: random WAL nonce replayed'

  $standbyFacts = (Invoke-LocalSQL -Container $standby -SQL "SELECT current_setting('server_version_num') || '|' || current_setting('ssl') || '|' || pg_catalog.pg_is_in_recovery()::text || '|' || current_setting('transaction_read_only') || '|' || (pg_catalog.pg_control_system()).system_identifier || '|' || (pg_catalog.pg_control_checkpoint()).timeline_id || '|' || (SELECT oid::bigint FROM pg_catalog.pg_database WHERE datname=pg_catalog.current_database()) || '|' || (pg_catalog.pg_last_wal_receive_lsn() IS NOT NULL)::text || '|' || (pg_catalog.pg_last_wal_replay_lsn() >= '$targetLSN'::pg_lsn)::text").Split('|')
  if ($standbyFacts.Count -ne 9 -or
      $standbyFacts[0] -ne '160014' -or $standbyFacts[1] -ne 'on' -or
      $standbyFacts[2] -ne 'true' -or $standbyFacts[3] -ne 'on' -or
      $standbyFacts[4] -ne $primaryFacts[1] -or $standbyFacts[5] -ne $primaryFacts[2] -or
      $standbyFacts[6] -ne $primaryFacts[0] -or $standbyFacts[7] -ne 'true' -or $standbyFacts[8] -ne 'true') {
    throw "standby physical identity/replay proof mismatch: $($standbyFacts -join '|')"
  }

  $standbyHBA = Invoke-LocalSQL -Container $standby -SQL "SELECT count(*) FILTER (WHERE type LIKE 'host%' AND auth_method='trust' AND error IS NULL), count(*) FILTER (WHERE type LIKE 'host%' AND auth_method='scram-sha-256' AND error IS NULL), count(*) FILTER (WHERE error IS NOT NULL) FROM pg_catalog.pg_hba_file_rules"
  $standbyHBAParts = $standbyHBA.Split('|')
  if ($standbyHBAParts.Count -ne 3 -or $standbyHBAParts[0] -ne '0' -or [int]$standbyHBAParts[1] -lt 1 -or $standbyHBAParts[2] -ne '0') {
    throw "standby host authentication is not clean SCRAM: $standbyHBA"
  }

  Invoke-TLSCredentialProbe -HostName $standby -User 'w2cpay_m55_dispatcher_login' -Password $publicDispatcher -ShouldSucceed $true -ExpectedOutput 'true|true'
  Invoke-TLSCredentialProbe -HostName $standby -User 'w2cpay_m55_reconciler_login' -Password $publicReconciler -ShouldSucceed $true -ExpectedOutput 'true|true'
  Invoke-TLSCredentialProbe -HostName $standby -User 'w2cpay_m55_primary_promoter_login' -Password $publicPromoter -ShouldSucceed $true -ExpectedOutput 'true|true'
  Invoke-TLSCredentialProbe -HostName $standby -User 'w2cpay_m55_dispatcher_login' -Password $publicWrong -ShouldSucceed $false
  Invoke-TLSCredentialProbe -HostName $standby -User 'w2cpay_m55_dispatcher_login' -Password $publicReconciler -ShouldSucceed $false

  Invoke-GateContainer -ContainerName $goStandby -HostName $standby -DatabaseOID $primaryFacts[0] -SystemIdentifier $primaryFacts[1] -Timeline $primaryFacts[2] -TestName 'TestPostgres16PhysicalStandbyStartupGateRejected' -RecoveryOptIn 'I_UNDERSTAND_THIS_REQUIRES_A_DISPOSABLE_PHYSICAL_STANDBY'

} catch {
  foreach ($failedContainer in @($standby, $primary)) {
    try {
      $failureLog = Invoke-DockerStep -Arguments @('logs', '--tail', '120', $failedContainer) -TimeoutSeconds 20 -Capture -AllowedExitCodes @(0, 1)
      if ($failureLog.StdOut.Trim() -ne '') {
        $diagnostic = ConvertTo-M55GateDiagnostic -Text $failureLog.StdOut -MaximumCharacters 2000
        Write-Host "--- $failedContainer stdout (bounded/redacted) ---`n$diagnostic"
      }
      if ($failureLog.StdErr.Trim() -ne '') {
        $diagnostic = ConvertTo-M55GateDiagnostic -Text $failureLog.StdErr -MaximumCharacters 2000
        Write-Host "--- $failedContainer stderr (bounded/redacted) ---`n$diagnostic"
      }
    } catch {}
  }
  throw
} finally {
  Remove-RecoveryRunResources
  Assert-NoRecoveryRunResidue
}
