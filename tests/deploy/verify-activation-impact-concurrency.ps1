param(
  [ValidateRange(10, 120)][int]$ConcurrentTimeoutSeconds = 45,
  [switch]$CleanStaleTestResources
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$root = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$lifecycleModule = Join-Path $root 'tests\docker\W2CPayDockerTestLifecycle.psd1'
$postgresModule = Join-Path $root 'tests\docker\W2CPayPostgresTestFixture.psd1'
Import-Module $lifecycleModule -Force
Import-Module $postgresModule -Force

if ($CleanStaleTestResources) {
  Remove-W2CStaleTestResources -MinimumAgeMinutes 1440 -Apply -Confirm:$false |
    ForEach-Object { Write-Host "stale_test_cleanup run_id=$($_.RunId) action=$($_.Action)" }
}

$run = New-W2CTestRun -NamePrefix 'w2cpay-impact'
$network = $null
$postgres = $null
$migrationImage = $null
$runError = $null
$cleanupError = $null
$resultsDirectory = Join-Path $root "test-results\activation-impact\$($run.RunId)"

function Invoke-FixturePsql {
  param(
    [Parameter(Mandatory = $true)][string]$SQL,
    [ValidateRange(1, 120)][int]$TimeoutSeconds = 30
  )

  $result = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds $TimeoutSeconds -Arguments @(
    'exec', '-e', "PGPASSWORD=$($postgres.Password)", $postgres.Container,
    'psql', '-X', '-A', '-t', '-q', '-v', 'ON_ERROR_STOP=1', '-h', '127.0.0.1',
    '-U', $postgres.User, '-d', $postgres.Database, '-c', $SQL
  ) -Context 'execute activation-impact fixture SQL'
  return $result.StdOut.Trim()
}

function Invoke-ConcurrentPsql {
  param(
    [Parameter(Mandatory = $true)][string]$SQL,
    [Parameter(Mandatory = $true)][string]$Context,
    [Parameter(Mandatory = $true)][string]$GateSQL,
    [Parameter(Mandatory = $true)][ValidatePattern('^[a-z0-9-]{8,96}$')][string]$GateMarker,
    [Parameter(Mandatory = $true)][ValidatePattern('^[a-z0-9-]{8,96}$')][string]$WorkerMarker
  )

  $jobs = @()
  $gateJob = $null
  $gatePID = $null
  $deadline = [DateTimeOffset]::UtcNow.AddSeconds($ConcurrentTimeoutSeconds)
  try {
    $gateJob = Start-Job -ScriptBlock {
      param($docker, $container, $password, $database, $sql)
      $output = @(& $docker exec -e "PGPASSWORD=$password" $container `
        psql -X -A -t -q -v ON_ERROR_STOP=1 -h 127.0.0.1 -U postgres -d $database -c $sql 2>&1)
      [pscustomobject]@{
        ExitCode = $LASTEXITCODE
        Output = ($output -join "`n").Trim()
      }
    } -ArgumentList $run.DockerExecutable, $postgres.Container, $postgres.Password, $postgres.Database, $GateSQL

    while ([DateTimeOffset]::UtcNow -lt $deadline) {
      $gatePIDText = Invoke-FixturePsql -TimeoutSeconds 5 -SQL "SELECT coalesce(max(pid),0)::text FROM pg_stat_activity WHERE pid<>pg_backend_pid() AND datname=current_database() AND query LIKE '%$GateMarker%' AND wait_event='PgSleep'"
      if ($gatePIDText -match '^[1-9][0-9]*$') {
        $gatePID = [int]$gatePIDText
        break
      }
      if ($gateJob.State -eq 'Completed' -or $gateJob.State -eq 'Failed' -or $gateJob.State -eq 'Stopped') {
        $gateResult = @($gateJob | Receive-Job -Keep)
        throw "$Context lock gate exited before becoming ready: $($gateResult.Output -join '; ')"
      }
      Start-Sleep -Milliseconds 100
    }
    if ($null -eq $gatePID) { throw "$Context lock gate did not become ready" }

    foreach ($ordinal in 1..2) {
      $jobs += Start-Job -ScriptBlock {
        param($docker, $container, $password, $database, $sql, $index)
        $output = @(& $docker exec -e "PGPASSWORD=$password" $container `
          psql -X -A -t -q -v ON_ERROR_STOP=1 -h 127.0.0.1 -U postgres -d $database -c $sql 2>&1)
        [pscustomobject]@{
          Index = $index
          ExitCode = $LASTEXITCODE
          Output = ($output -join "`n").Trim()
        }
      } -ArgumentList $run.DockerExecutable, $postgres.Container, $postgres.Password, $postgres.Database, $SQL, $ordinal
    }

    $observedWaiters = 0
    while ([DateTimeOffset]::UtcNow -lt $deadline) {
      $waiterText = Invoke-FixturePsql -TimeoutSeconds 5 -SQL "SELECT count(*)::text FROM pg_stat_activity WHERE pid<>pg_backend_pid() AND datname=current_database() AND query LIKE '%$WorkerMarker%' AND wait_event_type='Lock'"
      if ($waiterText -match '^[0-9]+$') { $observedWaiters = [int]$waiterText }
      if ($observedWaiters -eq 2) { break }
      if (@($jobs | Where-Object State -in @('Completed', 'Failed', 'Stopped')).Count -gt 0) {
        throw "$Context worker exited before both sessions reached the lock gate"
      }
      Start-Sleep -Milliseconds 100
    }
    if ($observedWaiters -ne 2) {
      throw "$Context did not prove two simultaneous lock waiters (observed=$observedWaiters)"
    }

    $terminated = Invoke-FixturePsql -TimeoutSeconds 5 -SQL "SELECT pg_terminate_backend($gatePID)::text"
    if ($terminated -cne 'true') { throw "$Context could not release lock gate backend $gatePID" }
    $gatePID = $null

    $remainingSeconds = [Math]::Max(1, [int][Math]::Ceiling(($deadline - [DateTimeOffset]::UtcNow).TotalSeconds))
    $completed = @($jobs | Wait-Job -Timeout $remainingSeconds)
    if ($completed.Count -ne 2 -or @($jobs | Where-Object State -ne 'Completed').Count -ne 0) {
      $jobs | Where-Object State -eq 'Running' | Stop-Job -ErrorAction SilentlyContinue
      throw "$Context exceeded the ${ConcurrentTimeoutSeconds}s deadline"
    }

    $results = @($jobs | Receive-Job)
    if ($results.Count -ne 2) { throw "$Context returned $($results.Count) results, want 2" }
    foreach ($result in $results) {
      if ($result.ExitCode -ne 0) {
        throw "$Context worker $($result.Index) failed with exit $($result.ExitCode): $($result.Output)"
      }
    }
    return @($results | Sort-Object Index)
  }
  finally {
    if ($null -ne $gatePID) {
      try { Invoke-FixturePsql -TimeoutSeconds 5 -SQL "SELECT pg_terminate_backend($gatePID)::text" | Out-Null } catch {}
    }
    $jobs | Where-Object State -eq 'Running' | Stop-Job -ErrorAction SilentlyContinue
    $jobs | Remove-Job -Force -ErrorAction SilentlyContinue
    if ($null -ne $gateJob) {
      $gateJob | Where-Object State -eq 'Running' | Stop-Job -ErrorAction SilentlyContinue
      $gateJob | Remove-Job -Force -ErrorAction SilentlyContinue
    }
  }
}

try {
  Write-Host "Activation-impact concurrency run_id=$($run.RunId)"
  $network = New-W2CTestInternalNetwork -Run $run -Component 'net'
  $migrationImage = Build-W2CTestMigrationImage -Run $run -RepositoryRoot $root
  $postgres = New-W2CTestPostgres -Run $run -Network $network -Component 'pg16' -Database 'w2cpay'
  Invoke-W2CTestMigration -Run $run -Postgres $postgres -MigrationImage $migrationImage -TargetVersion 45 -Component 'migrate45'

  $m46Sentinel = Invoke-FixturePsql -SQL "SELECT (to_regclass('infra.runtime_disposition_v1') IS NULL)::text"
  if ($m46Sentinel -cne 'true') { throw 'V46 sentinel exists in the exact clean V45 fixture' }

  Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments @(
    'exec', $postgres.Container, 'mkdir', '-p', '/tmp/w2cpay-sql'
  ) -Context 'create activation-impact SQL fixture directory' | Out-Null
  foreach ($fileName in @(
    '049_production_activation_attestation.sql',
    '050_activation_revocation_health.sql',
    '051_activation_retroactive_impact_concurrency_setup.sql'
  )) {
    $source = Join-Path $root "tests\sql\$fileName"
    if (-not (Test-Path -LiteralPath $source -PathType Leaf)) { throw "fixture SQL is missing: $source" }
    Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments @(
      'cp', $source, "$($postgres.Container):/tmp/w2cpay-sql/$fileName"
    ) -Context "copy activation-impact SQL $fileName" | Out-Null
  }

  Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 180 -Arguments @(
    'exec', '-e', "PGPASSWORD=$($postgres.Password)", $postgres.Container,
    'psql', '-X', '-v', 'ON_ERROR_STOP=1', '-v', 'sql051_continue=1',
    '-h', '127.0.0.1', '-U', $postgres.User, '-d', $postgres.Database,
    '-f', '/tmp/w2cpay-sql/051_activation_retroactive_impact_concurrency_setup.sql'
  ) -Context 'install committed SQL051 activation-impact concurrency prerequisites' | Out-Null

  $identity = (Invoke-FixturePsql -SQL @'
SELECT concat_ws('|',
  (SELECT count(*) FROM chain.chain_production_activation_attestations_v1),
  (SELECT count(*) FROM chain.chain_activation_impact_assessments_v1),
  (SELECT max(id::text) FROM chain.chain_production_activation_attestations_v1));
'@).Split('|')
  if ($identity.Count -ne 3 -or $identity[0] -cne '1' -or $identity[1] -cne '0' -or
      $identity[2] -notmatch '^[0-9a-f-]{36}$') {
    throw "unexpected activation-impact fixture identity: $($identity -join '|')"
  }
  $attestationID = $identity[2]

  $createGateMarker = "w2cpay-create-gate-$($run.RunId)"
  $createWorkerMarker = "w2cpay-create-worker-$($run.RunId)"
  $createGateSQL = "/*$createGateMarker*/ SELECT pg_advisory_lock(hashtextextended('W2CPAY_IMPACT|$attestationID',0)); SELECT pg_sleep(30);"
  $createSQL = "/*$createWorkerMarker*/ SET statement_timeout='15s'; SET lock_timeout='10s'; SET SESSION AUTHORIZATION sql051_assessor; SELECT assessment_id FROM chain.create_revoked_activation_impact_assessment_v1('$attestationID',0,1000000,'independent retrospective impact evidence',decode(repeat('53',32),'hex'),decode(repeat('54',32),'hex'));"
  $created = @(Invoke-ConcurrentPsql -SQL $createSQL -Context 'concurrent first impact assessment creation' `
    -GateSQL $createGateSQL -GateMarker $createGateMarker -WorkerMarker $createWorkerMarker)
  $createdIDs = @($created.Output | Sort-Object -Unique)
  if ($createdIDs.Count -ne 1 -or $createdIDs[0] -notmatch '^[0-9a-f-]{36}$') {
    throw "concurrent first assessment creation mismatch: $($created.Output -join ',')"
  }
  $assessmentID = $createdIDs[0]

  $createdState = Invoke-FixturePsql -SQL "SELECT concat_ws('|',count(*),max(id::text),max(status::text),(SELECT count(*) FROM audit.audit_logs WHERE resource_type='ACTIVATION_IMPACT' AND resource_id='$assessmentID')) FROM chain.chain_activation_impact_assessments_v1"
  if ($createdState -cne "1|$assessmentID|PENDING_APPROVAL|0") {
    throw "activation-impact first-create state mismatch: $createdState"
  }
  $replayedID = Invoke-FixturePsql -SQL $createSQL
  if ($replayedID -cne $assessmentID) { throw "post-commit assessment replay mismatch: $replayedID" }

  $approveGateMarker = "w2cpay-approve-gate-$($run.RunId)"
  $approveWorkerMarker = "w2cpay-approve-worker-$($run.RunId)"
  $approveGateSQL = "/*$approveGateMarker*/ BEGIN; SELECT id FROM chain.chain_activation_impact_assessments_v1 WHERE id='$assessmentID' FOR UPDATE; SELECT pg_sleep(30); ROLLBACK;"
  $approveSQL = "/*$approveWorkerMarker*/ SET statement_timeout='15s'; SET lock_timeout='10s'; SET SESSION AUTHORIZATION sql051_approver; SELECT assessment_id FROM chain.approve_revoked_activation_impact_v1('$assessmentID','APPROVE','independent containment approval evidence',decode(repeat('55',32),'hex'),decode(repeat('56',32),'hex'));"
  $approved = @(Invoke-ConcurrentPsql -SQL $approveSQL -Context 'concurrent first impact approval' `
    -GateSQL $approveGateSQL -GateMarker $approveGateMarker -WorkerMarker $approveWorkerMarker)
  if (@($approved.Output | Sort-Object -Unique).Count -ne 1 -or $approved[0].Output -cne $assessmentID) {
    throw "concurrent first approval mismatch: $($approved.Output -join ',')"
  }

  $finalState = Invoke-FixturePsql -SQL "SELECT concat_ws('|',count(*),max(id::text),max(attestation_id::text),max(status::text),(SELECT count(*) FROM audit.audit_logs WHERE resource_type='ACTIVATION_IMPACT' AND resource_id='$assessmentID' AND action='activation.impact.contained')) FROM chain.chain_activation_impact_assessments_v1"
  if ($finalState -cne "1|$assessmentID|$attestationID|CONTAINED|1") {
    throw "activation-impact final state mismatch: $finalState"
  }
  Assert-W2CTestSchemaVersion -Run $run -Postgres $postgres -ExpectedVersion 45
  $successMessage = "Production activation impact concurrent first-write assessment/approval: PASS run_id=$($run.RunId)"
}
catch {
  $runError = $_
  New-Item -ItemType Directory -Force -Path $resultsDirectory | Out-Null
  Set-Content -LiteralPath (Join-Path $resultsDirectory 'failure.txt') -Encoding utf8 -Value @(
    "run_id=$($run.RunId)",
    "failed_at=$([DateTimeOffset]::UtcNow.ToString('o'))",
    "error=$($_.Exception.Message)"
  )
  if ($null -ne $postgres) {
    try {
      $logs = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments @('logs', '--tail', '400', $postgres.Container) `
        -AllowedExitCodes @(0, 1) -Context 'collect activation-impact PostgreSQL logs'
      Set-Content -LiteralPath (Join-Path $resultsDirectory 'postgres.log') -Encoding utf8 -Value ($logs.StdOut + $logs.StdErr)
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
  throw "activation-impact test failed: $($runError.Exception.Message); cleanup failed: $($cleanupError.Exception.Message)"
}
if ($null -ne $runError) { throw $runError }
if ($null -ne $cleanupError) { throw $cleanupError }
Write-Output $successMessage
