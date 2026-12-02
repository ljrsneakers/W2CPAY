$ErrorActionPreference = 'Stop'
if ($env:W2CPAY_RUN_M55_STARTUP_GATE_CONTAINER_TEST -ne 'I_UNDERSTAND_THIS_DESTROYS_THE_DISPOSABLE_CONTAINER') { throw 'explicit destructive disposable-container opt-in required' }

$root = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
Import-Module (Join-Path $root 'tests\docker\W2CPayDockerTestLifecycle.psd1') -Force
$supervisedChild = $env:W2CPAY_M55_GATE_SUPERVISED_CHILD -eq '1'
$runId = if ($supervisedChild) { $env:W2CPAY_M55_GATE_SUPERVISED_RUN_ID } else { [Guid]::NewGuid().ToString('N') }
if ($runId -notmatch '^[0-9a-f]{32}$') { throw 'invalid supervised canonical run ID' }
$suffix = if ($supervisedChild) { $env:W2CPAY_M55_GATE_SUPERVISED_SUFFIX } else { $runId.Substring(0, 12) }
if ($suffix -notmatch '^[0-9a-f]{12}$' -or $suffix -cne $runId.Substring(0, 12)) { throw 'invalid supervised resource suffix' }
$testCreatedAtUnix = if ($supervisedChild) { [long]$env:W2CPAY_M55_GATE_SUPERVISED_CREATED_AT_UNIX } else { [DateTimeOffset]::UtcNow.ToUnixTimeSeconds() }
if ($testCreatedAtUnix -le 0) { throw 'invalid supervised test creation timestamp' }
$testOwnerLabel = 'w2cpay.test=true'
$testRunLabel = "w2cpay.test.run=$runId"
$testCreatedAtLabel = "w2cpay.test.created-at=$testCreatedAtUnix"
$pg = "w2cpay-m55-gate-pg16-$suffix"
$go = "w2cpay-m55-gate-test-$suffix"
$net = "w2cpay-m55-gate-net-$suffix"
$certVolume = "w2cpay-m55-gate-cert-$suffix"
$dataVolume = "w2cpay-m55-gate-data-$suffix"
$builderImage = "w2cpay-m55-gate-builder:$suffix"
$testImage = "w2cpay-m55-gate-test:$suffix"
$db = 'w2cpay_m55_three_pool_startup_fixture'
$dockerfile = Join-Path $root 'tests\deploy\Dockerfile.m55-startup-gate-test'
$runLabel = "w2cpay.m55.startup-run=$runId"

# A parent process owns the hard wall-clock bound. If a Docker client wedges,
# the parent terminates the exact child process tree and removes only resources
# carrying this run's random suffix/label. The child retains its own finally for
# ordinary success and failure paths.
if (-not $supervisedChild) {
  $process = $null
  try {
    $start = [System.Diagnostics.ProcessStartInfo]::new()
    $start.FileName = (Get-Process -Id $PID).Path
    $start.UseShellExecute = $false
    [void]$start.ArgumentList.Add('-NoLogo')
    [void]$start.ArgumentList.Add('-NoProfile')
    [void]$start.ArgumentList.Add('-NonInteractive')
    [void]$start.ArgumentList.Add('-File')
    [void]$start.ArgumentList.Add($MyInvocation.MyCommand.Path)
    $start.Environment['W2CPAY_M55_GATE_SUPERVISED_CHILD'] = '1'
    $start.Environment['W2CPAY_M55_GATE_SUPERVISED_RUN_ID'] = $runId
    $start.Environment['W2CPAY_M55_GATE_SUPERVISED_SUFFIX'] = $suffix
    $start.Environment['W2CPAY_M55_GATE_SUPERVISED_CREATED_AT_UNIX'] = [string]$testCreatedAtUnix
    $process = [System.Diagnostics.Process]::Start($start)
    if (-not $process.WaitForExit(720000)) {
      $process.Kill($true)
      [void]$process.WaitForExit(30000)
      throw 'M55 startup gate runner exceeded hard 12-minute deadline'
    }
    if ($process.ExitCode -ne 0) { throw "M55 startup gate supervised child failed with exit code $($process.ExitCode)" }
  } finally {
    # This also covers hard-timeout leftovers: every deletion is selected by
    # the canonical owner/run labels and re-verified with Docker inspect.
    Remove-W2CTestRunResources -RunId $runId
    Assert-NoW2CTestRunResidue -RunId $runId
  }
  Write-Host 'M55 three-pool startup gate runner PASS (cleanup verified; zero canonical residue)'
  return
}

# These are deliberately public, fixed disposable-fixture credentials. They
# are not secrets and MUST NEVER be reused outside this test runner.
$publicAdmin = 'PUBLIC_TEST_ONLY_admin_2026'
$publicDispatcher = 'PUBLIC_TEST_ONLY_dispatcher_2026'
$publicReconciler = 'PUBLIC_TEST_ONLY_reconciler_2026'
$publicPromoter = 'PUBLIC_TEST_ONLY_promoter_2026'
$publicWrong = 'PUBLIC_TEST_ONLY_wrong_credential_2026'

function ConvertTo-M55GateDiagnostic {
  param(
    [AllowNull()][AllowEmptyString()][string]$Text,
    [ValidateRange(256, 16384)][int]$MaximumCharacters = 4000
  )

  $value = [string]$Text
  foreach ($credential in @($publicAdmin, $publicDispatcher, $publicReconciler, $publicPromoter, $publicWrong)) {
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

function Invoke-M55CapturedGateDocker {
  param(
    [Parameter(Mandatory = $true)][string[]]$Arguments,
    [Parameter(Mandatory = $true)][string]$Context
  )

  try {
    $result = Invoke-W2CDocker -Arguments $Arguments -TimeoutSeconds 600 `
      -AllowedExitCodes (0..255) -Context $Context
  } catch {
    $diagnostic = ConvertTo-M55GateDiagnostic -Text $_.Exception.Message
    throw "$Context failed: $diagnostic"
  }
  if ($result.ExitCode -ne 0) {
    $diagnostic = ConvertTo-M55GateDiagnostic -Text ($result.StdErr + "`n" + $result.StdOut)
    throw "$Context failed with exit code $($result.ExitCode): $diagnostic"
  }
}

function Invoke-PsqlCredentialCheck {
  param([string]$User, [string]$Password, [bool]$ShouldSucceed)
  docker run --rm --label $runLabel --label $testOwnerLabel --label $testRunLabel --label $testCreatedAtLabel --cpus 0.5 --memory 256m --memory-swap 256m --pids-limit 64 --network $net -v "${certVolume}:/run-fixture-certs:ro" -e "PGPASSWORD=$Password" postgres:16.14-alpine3.23 psql "host=$pg port=5432 dbname=$db user=$User sslmode=verify-full sslrootcert=/run-fixture-certs/ca.crt" -v ON_ERROR_STOP=1 -Atc 'SELECT 1' 2>$null | Out-Null
  $succeeded = $LASTEXITCODE -eq 0
  if ($succeeded -ne $ShouldSucceed) { throw "PUBLIC TEST ONLY credential outcome mismatch for $User" }
}

try {
  Write-Host 'M55 PUBLIC TEST ONLY credentials: fixed disposable fixture values; never production secrets'

  # Build while ordinary Docker networking is available. The resulting test
  # binary needs no module proxy or package network on the internal test net.
  docker build --target builder --label 'w2cpay.fixture=PUBLIC_TEST_ONLY' --label $runLabel --label $testOwnerLabel --label $testRunLabel --label $testCreatedAtLabel -t $builderImage -f $dockerfile $root | Out-Null
  if ($LASTEXITCODE -ne 0) { throw 'PUBLIC TEST ONLY builder image failed' }
  docker build --label 'w2cpay.fixture=PUBLIC_TEST_ONLY' --label $runLabel --label $testOwnerLabel --label $testRunLabel --label $testCreatedAtLabel -t $testImage -f $dockerfile $root | Out-Null
  if ($LASTEXITCODE -ne 0) { throw 'PUBLIC TEST ONLY test image failed' }

  docker network create --internal --label $runLabel --label $testOwnerLabel --label $testRunLabel --label $testCreatedAtLabel $net | Out-Null
  docker volume create --label $runLabel --label $testOwnerLabel --label $testRunLabel --label $testCreatedAtLabel $certVolume | Out-Null
  docker volume create --label $runLabel --label $testOwnerLabel --label $testRunLabel --label $testCreatedAtLabel $dataVolume | Out-Null

  # postgres already contains openssl. Certificate material never touches the
  # host filesystem and the hostname SAN is the exact random container name.
  docker run --rm --label $runLabel --label $testOwnerLabel --label $testRunLabel --label $testCreatedAtLabel --cpus 0.5 --memory 256m --memory-swap 256m --pids-limit 64 -v "${certVolume}:/certs" -e "CERT_HOST=$pg" golang:1.26.5-bookworm sh -ec 'cd /certs; openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=W2CPay PUBLIC TEST ONLY CA" -keyout ca.key -out ca.crt >/dev/null 2>&1; openssl req -newkey rsa:2048 -nodes -subj "/CN=$CERT_HOST" -addext "subjectAltName=DNS:$CERT_HOST" -keyout server.key -out server.csr >/dev/null 2>&1; printf "subjectAltName=DNS:%s\nextendedKeyUsage=serverAuth\n" "$CERT_HOST" > ext.cnf; openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 2 -extfile ext.cnf -out server.crt >/dev/null 2>&1; chown 70:70 server.key server.crt ca.crt; chmod 600 server.key'
  if ($LASTEXITCODE -ne 0) { throw 'PUBLIC TEST ONLY TLS fixture generation failed' }

  docker run -d --name $pg --label $runLabel --label $testOwnerLabel --label $testRunLabel --label $testCreatedAtLabel --cpus 1.0 --memory 768m --memory-swap 768m --pids-limit 256 --shm-size 128m --network $net -v "${certVolume}:/certs:ro" -v "${dataVolume}:/var/lib/postgresql/data" -e "POSTGRES_DB=$db" -e 'POSTGRES_USER=postgres' -e "POSTGRES_PASSWORD=$publicAdmin" -e 'POSTGRES_INITDB_ARGS=--auth-host=scram-sha-256' postgres:16.14-alpine3.23 -c w2cpay.fixture_mode=three_pool_startup -c ssl=on -c ssl_cert_file=/certs/server.crt -c ssl_key_file=/certs/server.key -c password_encryption=scram-sha-256 -c max_connections=40 | Out-Null
  if ($LASTEXITCODE -ne 0) { throw 'PUBLIC TEST ONLY postgres start failed' }

  $ready = $false
  $consecutive = 0
  foreach ($attempt in 1..60) {
    docker exec $pg pg_isready -U postgres -d $db 2>$null | Out-Null
    if ($LASTEXITCODE -eq 0) { $consecutive++ } else { $consecutive = 0 }
    if ($consecutive -ge 3) { $ready = $true; break }
    Start-Sleep 1
  }
  if (-not $ready) { throw 'PUBLIC TEST ONLY postgres not stably ready' }
  if ($env:W2CPAY_M55_GATE_TEST_INJECT_FAILURE_AFTER_START -eq '1') { throw 'PUBLIC TEST ONLY injected failure after start' }

  $fixture = Join-Path $root 'tests\sql\085_m55_three_pool_startup_gate_fixture.sql'
  docker cp $fixture "${pg}:/tmp/fixture.sql"
  if ($LASTEXITCODE -ne 0) { throw 'fixture copy failed' }
  # SQL085 includes its own compile PASS marker; keep it inside the child so
  # the supervisor remains the only process that publishes final success.
  docker exec $pg psql -v ON_ERROR_STOP=1 -U postgres -d $db -f /tmp/fixture.sql | Out-Null
  if ($LASTEXITCODE -ne 0) { throw 'fixture SQL failed' }

  $roleSQL = "ALTER ROLE w2cpay_m55_dispatcher_login PASSWORD '$publicDispatcher'; ALTER ROLE w2cpay_m55_reconciler_login PASSWORD '$publicReconciler'; ALTER ROLE w2cpay_m55_primary_promoter_login PASSWORD '$publicPromoter';"
  $roleSQL | docker exec -i $pg psql -v ON_ERROR_STOP=1 -U postgres -d $db | Out-Null
  if ($LASTEXITCODE -ne 0) { throw 'PUBLIC TEST ONLY role credential setup failed' }

  $hostTrust = (docker exec $pg psql -At -U postgres -d $db -c "SELECT count(*) FROM pg_hba_file_rules WHERE type LIKE 'host%' AND auth_method='trust' AND error IS NULL").Trim()
  $hostScram = (docker exec $pg psql -At -U postgres -d $db -c "SELECT count(*) FROM pg_hba_file_rules WHERE type LIKE 'host%' AND auth_method='scram-sha-256' AND error IS NULL").Trim()
  if ($hostTrust -ne '0' -or [int]$hostScram -lt 1) { throw "host authentication is not explicit SCRAM (trust=$hostTrust scram=$hostScram)" }
  Write-Host "M55 PUBLIC TEST ONLY pg_hba proof: host trust=$hostTrust host scram=$hostScram"

  Invoke-PsqlCredentialCheck 'w2cpay_m55_dispatcher_login' $publicWrong $false
  Invoke-PsqlCredentialCheck 'w2cpay_m55_dispatcher_login' $publicReconciler $false
  Invoke-PsqlCredentialCheck 'w2cpay_m55_reconciler_login' $publicWrong $false
  Invoke-PsqlCredentialCheck 'w2cpay_m55_reconciler_login' $publicPromoter $false
  Invoke-PsqlCredentialCheck 'w2cpay_m55_primary_promoter_login' $publicWrong $false
  Invoke-PsqlCredentialCheck 'w2cpay_m55_primary_promoter_login' $publicDispatcher $false

  $facts = (docker exec $pg psql -At -U postgres -d $db -c "SELECT d.oid::bigint,(pg_control_system()).system_identifier,(pg_control_checkpoint()).timeline_id FROM pg_database d WHERE d.datname=current_database()").Trim().Split('|')
  $gateArguments = @(
    'run', '--name', $go,
    '--label', $runLabel, '--label', $testOwnerLabel, '--label', $testRunLabel, '--label', $testCreatedAtLabel,
    '--cpus', '1.0', '--memory', '512m', '--memory-swap', '512m', '--pids-limit', '128',
    '--network', $net, '-v', "${certVolume}:/run-fixture-certs:ro",
    '-e', 'GOPROXY=off', '-e', 'W2CPAY_RUN_M55_STARTUP_GATE_INTEGRATION=1',
    '-e', "W2CPAY_M55_GATE_HOST=$pg", '-e', "W2CPAY_M55_GATE_DATABASE=$db",
    '-e', "W2CPAY_M55_GATE_DATABASE_OID=$($facts[0])", '-e', "W2CPAY_M55_GATE_SYSTEM_ID=$($facts[1])",
    '-e', "W2CPAY_M55_GATE_TIMELINE=$($facts[2])",
    '-e', 'W2CPAY_M55_GATE_CLUSTER_ID=85000000000070008000000000000001',
    '-e', 'W2CPAY_M55_GATE_CATALOG_DIGEST=ce3c4ca6191909956e8afbcc2da1adabc37a31d76bb932dfb7cd00f4ef995c8d',
    '-e', 'W2CPAY_M55_GATE_ACL_DIGEST=370e5231cb2cbd4b25c58a1129d32cc543328dd4332cd45282e41c04f7507513',
    '-e', "W2CPAY_M55_GATE_DISPATCHER_PASSWORD=$publicDispatcher",
    '-e', "W2CPAY_M55_GATE_RECONCILER_PASSWORD=$publicReconciler",
    '-e', "W2CPAY_M55_GATE_PROMOTER_PASSWORD=$publicPromoter",
    '-e', 'W2CPAY_M55_GATE_CA_FILE=/run-fixture-certs/ca.crt',
    $testImage, '-test.run=^TestPostgres16ThreePoolStartupGate$', '-test.count=1', '-test.v'
  )
  Invoke-M55CapturedGateDocker -Arguments $gateArguments -Context 'PUBLIC TEST ONLY startup gate container'
} finally {
  Remove-W2CTestRunResources -RunId $runId
  Assert-NoW2CTestRunResidue -RunId $runId
}
