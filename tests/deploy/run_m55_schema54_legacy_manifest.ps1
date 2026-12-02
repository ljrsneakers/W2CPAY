$ErrorActionPreference = 'Stop'
if ($env:W2CPAY_RUN_M55_SCHEMA54_LEGACY_MANIFEST -ne 'I_UNDERSTAND_THIS_CREATES_AND_DESTROYS_A_DISPOSABLE_SCHEMA54_CLUSTER') {
  throw 'explicit disposable Schema54 manifest opt-in required'
}

$root = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
Import-Module (Join-Path $root 'tests\docker\W2CPayDockerTestLifecycle.psd1') -Force
$runId = [Guid]::NewGuid().ToString('N')
if ($runId -notmatch '^[0-9a-f]{32}$') { throw 'invalid Schema54 manifest canonical run ID' }
$suffix = $runId.Substring(0, 12)
$testOwnerLabel = 'w2cpay.test=true'
$testRunLabel = "w2cpay.test.run=$runId"
$testCreatedAtUnix = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
$testCreatedAtLabel = "w2cpay.test.created-at=$testCreatedAtUnix"
$network = "w2cpay-m55-legacy-net-$suffix"
$postgres = "w2cpay-m55-legacy-pg16-$suffix"
$migration = "w2cpay-m55-legacy-migrate-run-$suffix"
$dataVolume = "w2cpay-m55-legacy-data-$suffix"
$image = "w2cpay-m55-legacy-migrate:$suffix"
$database = "w2cpay_m55_legacy_$suffix"
$output = New-Object System.Collections.Generic.List[string]
$pgcryptoMembershipDropped = $false
$m45TriggerDisabled = $false
$m45OriginalCost = $null
$m45NoTruncateDisabled = $false
$m45ImpactedInvoicesRlsEnabled = $false
$m45ImpactAssessmentsRlsEnabled = $false
$m45ImpactedInvoicesOriginalRls = $null
$m45ImpactAssessmentsOriginalRls = $null

try {
  $historical = @(Get-ChildItem (Join-Path $root 'migrations') -File -Filter '*.up.sql' | Where-Object { $_.Name -match '^(\d{6})_' -and [int]$Matches[1] -le 54 } | Sort-Object Name)
  $versions = @($historical | ForEach-Object { [int]$_.Name.Substring(0,6) })
  $missing = @(1..54 | Where-Object { $_ -notin $versions })
  $duplicates = @($versions | Group-Object | Where-Object Count -ne 1 | ForEach-Object Name)
  if ($historical.Count -ne 54 -or $missing.Count -or $duplicates.Count) { throw "historical migration set mismatch missing=$($missing -join ',') duplicate=$($duplicates -join ',')" }
  $hashLines = @($historical | ForEach-Object { "$($_.Name)`t$((Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant())" }) -join "`n"
  $sha = [Security.Cryptography.SHA256]::Create()
  try { $migrationSetSha256 = [Convert]::ToHexString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($hashLines))).ToLowerInvariant() } finally { $sha.Dispose() }
  docker network create --internal --label $testOwnerLabel --label $testRunLabel --label $testCreatedAtLabel $network | Out-Null
  if ($LASTEXITCODE -ne 0) { throw 'disposable network creation failed' }
  docker volume create --label $testOwnerLabel --label $testRunLabel --label $testCreatedAtLabel $dataVolume | Out-Null
  if ($LASTEXITCODE -ne 0) { throw 'disposable data volume creation failed' }
  # Test-only trust is limited to this random internal Docker network, which
  # publishes no host port and is destroyed in finally. This runner proves only
  # Schema54 catalog evidence, not TLS or SCRAM. Never copy this authentication
  # mode to development, staging, or production.
  docker run -d --name $postgres --label $testOwnerLabel --label $testRunLabel --label $testCreatedAtLabel --network $network -v "${dataVolume}:/var/lib/postgresql/data" -e "POSTGRES_DB=$database" -e POSTGRES_USER=postgres -e POSTGRES_HOST_AUTH_METHOD=trust postgres:16.14-alpine3.23 | Out-Null
  if ($LASTEXITCODE -ne 0) { throw 'disposable PostgreSQL creation failed' }
  $ready = $false
  $consecutiveReady = 0
  foreach ($attempt in 1..60) {
    docker exec $postgres pg_isready -U postgres -d $database 2>$null | Out-Null
    if ($LASTEXITCODE -eq 0) { $consecutiveReady++ } else { $consecutiveReady = 0 }
    if ($consecutiveReady -ge 3) { $ready = $true; break }
    Start-Sleep -Seconds 1
  }
  if (-not $ready) { throw 'disposable PostgreSQL did not become ready' }

  docker build --quiet --label $testOwnerLabel --label $testRunLabel --label $testCreatedAtLabel --tag $image $root | Out-Null
  if ($LASTEXITCODE -ne 0) { throw 'migration image build failed' }
  docker run --name $migration --label $testOwnerLabel --label $testRunLabel --label $testCreatedAtLabel --network $network -e W2CPAY_ENVIRONMENT=test -e "W2CPAY_DATABASE_URL=postgres://postgres@${postgres}:5432/${database}?sslmode=disable" -e W2CPAY_MIGRATIONS_DIR=/app/migrations --entrypoint /app/migrate $image up-to 54 | Out-Null
  if ($LASTEXITCODE -ne 0) { throw 'Schema54 migrations failed' }

  $version = (docker exec $postgres psql -X -At -U postgres -d $database -c "SELECT version::text||':'||dirty::text FROM public.schema_migrations").Trim()
  if ($version -ne '54:false') { throw "unexpected migration state: $version" }
  foreach ($file in @('076_m55_m29_abi_baseline.sql','077_m55_m29_v2_absence_baseline.sql','079_m55_m29_v2_caller_journal_absence_baseline.sql','086_m55_schema54_legacy_manifest.sql')) {
    $source = Join-Path $root "tests\sql\$file"
    docker cp $source "${postgres}:/tmp/$file" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "copy failed: $file" }
    $lines = docker exec $postgres psql -X -v ON_ERROR_STOP=1 -U postgres -d $database -f "/tmp/$file" 2>&1
    if ($LASTEXITCODE -ne 0) {
      $bounded = (($lines | Select-Object -Last 12) -join ' ')
      throw "SQL evidence failed: $file ($bounded)"
    }
    foreach ($line in $lines) { $output.Add([string]$line) }
  }
  $baselineRun = @(docker exec $postgres psql -X -At -v ON_ERROR_STOP=1 -U postgres -d $database -f '/tmp/086_m55_schema54_legacy_manifest.sql' 2>&1)
  if ($LASTEXITCODE -ne 0) { throw 'canonical positive SQL086 execution failed' }
  $baseline086 = @($baselineRun | Where-Object { $_ -match '^(M29_V1|M52_STUB|M29_M34_EXPLICIT_V1|AUTH_CLOSURE_V1)\|' })
  if ($baseline086.Count -ne 4) { throw 'canonical positive SQL086 digest cardinality mismatch' }
  $repeat086 = @(docker exec $postgres psql -X -At -v ON_ERROR_STOP=1 -U postgres -d $database -f '/tmp/086_m55_schema54_legacy_manifest.sql' 2>&1)
  if ($LASTEXITCODE -ne 0) { throw 'second positive SQL086 execution failed' }
  $repeatDigests = @($repeat086 | Where-Object { $_ -match '^(M29_V1|M52_STUB|M29_M34_EXPLICIT_V1|AUTH_CLOSURE_V1)\|' })
  if (($baseline086 -join "`n") -cne ($repeatDigests -join "`n")) { throw 'SQL086 positive repeatability mismatch' }

  docker exec $postgres psql -X -At -v ON_ERROR_STOP=1 -U postgres -d $database -c 'ALTER EXTENSION pgcrypto DROP FUNCTION public.digest(bytea,text)' | Out-Null
  if ($LASTEXITCODE -ne 0) { throw 'pgcrypto membership mutation setup failed' }
  $pgcryptoMembershipDropped = $true
  $pgcryptoMutation = @(docker exec $postgres psql -X -At -v ON_ERROR_STOP=1 -U postgres -d $database -f '/tmp/086_m55_schema54_legacy_manifest.sql' 2>&1)
  if ($LASTEXITCODE -eq 0) { throw 'pgcrypto missing-membership mutation escaped SQL086' }
  docker exec $postgres psql -X -At -v ON_ERROR_STOP=1 -U postgres -d $database -c 'ALTER EXTENSION pgcrypto ADD FUNCTION public.digest(bytea,text)' | Out-Null
  if ($LASTEXITCODE -ne 0) { throw 'pgcrypto membership mutation restore failed' }
  $pgcryptoMembershipDropped = $false
  $pgcryptoRestored = @(docker exec $postgres psql -X -At -v ON_ERROR_STOP=1 -U postgres -d $database -f '/tmp/086_m55_schema54_legacy_manifest.sql' 2>&1)
  if ($LASTEXITCODE -ne 0) { throw 'pgcrypto restored SQL086 execution failed' }
  $pgcryptoRestoredDigests = @($pgcryptoRestored | Where-Object { $_ -match '^(M29_V1|M52_STUB|M29_M34_EXPLICIT_V1|AUTH_CLOSURE_V1)\|' })
  if (($baseline086 -join "`n") -cne ($pgcryptoRestoredDigests -join "`n")) { throw 'pgcrypto membership restoration mismatch' }

  docker exec $postgres psql -X -At -v ON_ERROR_STOP=1 -U postgres -d $database -c 'ALTER TABLE infra.outbox_events DISABLE TRIGGER contained_paid_outbox_fence' | Out-Null
  if ($LASTEXITCODE -ne 0) { throw 'M45 outbox trigger mutation setup failed' }
  $m45TriggerDisabled = $true
  $m45TriggerMutation = @(docker exec $postgres psql -X -At -v ON_ERROR_STOP=1 -U postgres -d $database -f '/tmp/086_m55_schema54_legacy_manifest.sql' 2>&1)
  if ($LASTEXITCODE -ne 0) { throw 'M45 outbox trigger mutation manifest failed unexpectedly' }
  $baselineClosure = @($baseline086 | Where-Object { $_ -match '^M29_M34_EXPLICIT_V1\|' })
  $m45TriggerDigest = @($m45TriggerMutation | Where-Object { $_ -match '^M29_M34_EXPLICIT_V1\|' })
  if (($m45TriggerDigest -join "`n") -ceq ($baselineClosure -join "`n")) { throw 'M45 outbox trigger mutation escaped manifest' }
  docker exec $postgres psql -X -At -v ON_ERROR_STOP=1 -U postgres -d $database -c 'ALTER TABLE infra.outbox_events ENABLE TRIGGER contained_paid_outbox_fence' | Out-Null
  if ($LASTEXITCODE -ne 0) { throw 'M45 outbox trigger mutation restore failed' }
  $m45TriggerDisabled = $false

  $m45OriginalCost = (docker exec $postgres psql -X -At -v ON_ERROR_STOP=1 -U postgres -d $database -c "SELECT procost::text FROM pg_catalog.pg_proc WHERE oid='chain.guard_contained_paid_outbox_v1()'::regprocedure").Trim()
  docker exec $postgres psql -X -At -v ON_ERROR_STOP=1 -U postgres -d $database -c 'ALTER FUNCTION chain.guard_contained_paid_outbox_v1() COST 98765' | Out-Null
  if ($LASTEXITCODE -ne 0) { throw 'M45 guard metadata mutation setup failed' }
  $m45GuardMutation = @(docker exec $postgres psql -X -At -v ON_ERROR_STOP=1 -U postgres -d $database -f '/tmp/086_m55_schema54_legacy_manifest.sql' 2>&1)
  if ($LASTEXITCODE -ne 0) { throw 'M45 guard metadata mutation manifest failed unexpectedly' }
  $m45GuardDigest = @($m45GuardMutation | Where-Object { $_ -match '^M29_M34_EXPLICIT_V1\|' })
  if (($m45GuardDigest -join "`n") -ceq ($baselineClosure -join "`n")) { throw 'M45 guard metadata mutation escaped manifest' }
  docker exec $postgres psql -X -At -v ON_ERROR_STOP=1 -U postgres -d $database -c "ALTER FUNCTION chain.guard_contained_paid_outbox_v1() COST $m45OriginalCost" | Out-Null
  if ($LASTEXITCODE -ne 0) { throw 'M45 guard metadata mutation restore failed' }
  $m45OriginalCost = $null
  $m45Restored = @(docker exec $postgres psql -X -At -v ON_ERROR_STOP=1 -U postgres -d $database -f '/tmp/086_m55_schema54_legacy_manifest.sql' 2>&1)
  if ($LASTEXITCODE -ne 0) { throw 'M45 restored SQL086 execution failed' }
  $m45RestoredDigests = @($m45Restored | Where-Object { $_ -match '^(M29_V1|M52_STUB|M29_M34_EXPLICIT_V1|AUTH_CLOSURE_V1)\|' })
  if (($baseline086 -join "`n") -cne ($m45RestoredDigests -join "`n")) { throw 'M45 mutation restoration mismatch' }

  docker exec $postgres psql -X -At -v ON_ERROR_STOP=1 -U postgres -d $database -c 'ALTER TABLE infra.outbox_events DISABLE TRIGGER contained_paid_outbox_no_truncate' | Out-Null
  if ($LASTEXITCODE -ne 0) { throw 'M45 no-truncate mutation setup failed' }
  $m45NoTruncateDisabled = $true
  $m45NoTruncateMutation = @(docker exec $postgres psql -X -At -v ON_ERROR_STOP=1 -U postgres -d $database -f '/tmp/086_m55_schema54_legacy_manifest.sql' 2>&1)
  if ($LASTEXITCODE -ne 0) { throw 'M45 no-truncate mutation manifest failed unexpectedly' }
  $m45NoTruncateDigest = @($m45NoTruncateMutation | Where-Object { $_ -match '^M29_M34_EXPLICIT_V1\|' })
  if (($m45NoTruncateDigest -join "`n") -ceq ($baselineClosure -join "`n")) { throw 'M45 no-truncate mutation escaped manifest' }
  docker exec $postgres psql -X -At -v ON_ERROR_STOP=1 -U postgres -d $database -c 'ALTER TABLE infra.outbox_events ENABLE TRIGGER contained_paid_outbox_no_truncate' | Out-Null
  if ($LASTEXITCODE -ne 0) { throw 'M45 no-truncate mutation restore failed' }
  $m45NoTruncateDisabled = $false
  $m45NoTruncateRestored = @(docker exec $postgres psql -X -At -v ON_ERROR_STOP=1 -U postgres -d $database -f '/tmp/086_m55_schema54_legacy_manifest.sql' 2>&1)
  if ($LASTEXITCODE -ne 0) { throw 'M45 no-truncate restored SQL086 failed' }
  $m45NoTruncateRestoredDigests = @($m45NoTruncateRestored | Where-Object { $_ -match '^(M29_V1|M52_STUB|M29_M34_EXPLICIT_V1|AUTH_CLOSURE_V1)\|' })
  if (($baseline086 -join "`n") -cne ($m45NoTruncateRestoredDigests -join "`n")) { throw 'M45 no-truncate restoration mismatch' }

  $m45ImpactedInvoicesOriginalRls = (docker exec $postgres psql -X -At -v ON_ERROR_STOP=1 -U postgres -d $database -c "SELECT relrowsecurity::text FROM pg_catalog.pg_class WHERE oid='chain.chain_activation_impacted_invoices_v1'::regclass").Trim()
  if ($m45ImpactedInvoicesOriginalRls -notin @('true','false')) { throw 'M45 impacted-invoices original RLS state query failed' }
  docker exec $postgres psql -X -At -v ON_ERROR_STOP=1 -U postgres -d $database -c 'ALTER TABLE chain.chain_activation_impacted_invoices_v1 ENABLE ROW LEVEL SECURITY' | Out-Null
  if ($LASTEXITCODE -ne 0) { throw 'M45 impacted-invoices RLS mutation setup failed' }
  $m45ImpactedInvoicesRlsEnabled = $true
  $m45InvoicesRlsMutation = @(docker exec $postgres psql -X -At -v ON_ERROR_STOP=1 -U postgres -d $database -f '/tmp/086_m55_schema54_legacy_manifest.sql' 2>&1)
  if ($LASTEXITCODE -ne 0) { throw 'M45 impacted-invoices RLS mutation manifest failed unexpectedly' }
  $m45InvoicesRlsDigest = @($m45InvoicesRlsMutation | Where-Object { $_ -match '^M29_M34_EXPLICIT_V1\|' })
  if (($m45InvoicesRlsDigest -join "`n") -ceq ($baselineClosure -join "`n")) { throw 'M45 impacted-invoices RLS mutation escaped manifest' }
  $m45ImpactedInvoicesRestore = if ($m45ImpactedInvoicesOriginalRls -eq 'true') { 'ENABLE' } else { 'DISABLE' }
  docker exec $postgres psql -X -At -v ON_ERROR_STOP=1 -U postgres -d $database -c "ALTER TABLE chain.chain_activation_impacted_invoices_v1 $m45ImpactedInvoicesRestore ROW LEVEL SECURITY" | Out-Null
  if ($LASTEXITCODE -ne 0) { throw 'M45 impacted-invoices RLS mutation restore failed' }
  $m45ImpactedInvoicesRlsEnabled = $false
  $m45ImpactedInvoicesOriginalRls = $null
  $m45InvoicesRlsRestored = @(docker exec $postgres psql -X -At -v ON_ERROR_STOP=1 -U postgres -d $database -f '/tmp/086_m55_schema54_legacy_manifest.sql' 2>&1)
  if ($LASTEXITCODE -ne 0) { throw 'M45 impacted-invoices RLS restored SQL086 failed' }
  $m45InvoicesRlsRestoredDigests = @($m45InvoicesRlsRestored | Where-Object { $_ -match '^(M29_V1|M52_STUB|M29_M34_EXPLICIT_V1|AUTH_CLOSURE_V1)\|' })
  if (($baseline086 -join "`n") -cne ($m45InvoicesRlsRestoredDigests -join "`n")) { throw 'M45 impacted-invoices RLS restoration mismatch' }

  $m45ImpactAssessmentsOriginalRls = (docker exec $postgres psql -X -At -v ON_ERROR_STOP=1 -U postgres -d $database -c "SELECT relrowsecurity::text FROM pg_catalog.pg_class WHERE oid='chain.chain_activation_impact_assessments_v1'::regclass").Trim()
  if ($m45ImpactAssessmentsOriginalRls -notin @('true','false')) { throw 'M45 impact-assessments original RLS state query failed' }
  docker exec $postgres psql -X -At -v ON_ERROR_STOP=1 -U postgres -d $database -c 'ALTER TABLE chain.chain_activation_impact_assessments_v1 ENABLE ROW LEVEL SECURITY' | Out-Null
  if ($LASTEXITCODE -ne 0) { throw 'M45 impact-assessments RLS mutation setup failed' }
  $m45ImpactAssessmentsRlsEnabled = $true
  $m45AssessmentsRlsMutation = @(docker exec $postgres psql -X -At -v ON_ERROR_STOP=1 -U postgres -d $database -f '/tmp/086_m55_schema54_legacy_manifest.sql' 2>&1)
  if ($LASTEXITCODE -ne 0) { throw 'M45 impact-assessments RLS mutation manifest failed unexpectedly' }
  $m45AssessmentsRlsDigest = @($m45AssessmentsRlsMutation | Where-Object { $_ -match '^M29_M34_EXPLICIT_V1\|' })
  if (($m45AssessmentsRlsDigest -join "`n") -ceq ($baselineClosure -join "`n")) { throw 'M45 impact-assessments RLS mutation escaped manifest' }
  $m45ImpactAssessmentsRestore = if ($m45ImpactAssessmentsOriginalRls -eq 'true') { 'ENABLE' } else { 'DISABLE' }
  docker exec $postgres psql -X -At -v ON_ERROR_STOP=1 -U postgres -d $database -c "ALTER TABLE chain.chain_activation_impact_assessments_v1 $m45ImpactAssessmentsRestore ROW LEVEL SECURITY" | Out-Null
  if ($LASTEXITCODE -ne 0) { throw 'M45 impact-assessments RLS mutation restore failed' }
  $m45ImpactAssessmentsRlsEnabled = $false
  $m45ImpactAssessmentsOriginalRls = $null
  $m45AssessmentsRlsRestored = @(docker exec $postgres psql -X -At -v ON_ERROR_STOP=1 -U postgres -d $database -f '/tmp/086_m55_schema54_legacy_manifest.sql' 2>&1)
  if ($LASTEXITCODE -ne 0) { throw 'M45 impact-assessments RLS restored SQL086 failed' }
  $m45AssessmentsRlsRestoredDigests = @($m45AssessmentsRlsRestored | Where-Object { $_ -match '^(M29_V1|M52_STUB|M29_M34_EXPLICIT_V1|AUTH_CLOSURE_V1)\|' })
  if (($baseline086 -join "`n") -cne ($m45AssessmentsRlsRestoredDigests -join "`n")) { throw 'M45 impact-assessments RLS restoration mismatch' }

  docker exec $postgres psql -X -At -v ON_ERROR_STOP=1 -U postgres -d $database -c 'ALTER TABLE payments.invoices DISABLE TRIGGER trg_invoice_sync_fulfillment_manual_review' | Out-Null
  if ($LASTEXITCODE -ne 0) { throw 'M34 trigger mutation setup failed' }
  $triggerMutation = @(docker exec $postgres psql -X -At -v ON_ERROR_STOP=1 -U postgres -d $database -f '/tmp/086_m55_schema54_legacy_manifest.sql' 2>&1)
  if ($LASTEXITCODE -ne 0) { throw 'M34 trigger mutation manifest failed unexpectedly' }
  $triggerDigest = @($triggerMutation | Where-Object { $_ -match '^M29_M34_EXPLICIT_V1\|' })
  if (($triggerDigest -join "`n") -ceq ($baselineClosure -join "`n")) { throw 'M34 trigger enabled-state mutation escaped manifest' }
  docker exec $postgres psql -X -At -v ON_ERROR_STOP=1 -U postgres -d $database -c 'ALTER TABLE payments.invoices ENABLE TRIGGER trg_invoice_sync_fulfillment_manual_review' | Out-Null
  if ($LASTEXITCODE -ne 0) { throw 'M34 trigger mutation restore failed' }

  $originalCost = (docker exec $postgres psql -X -At -v ON_ERROR_STOP=1 -U postgres -d $database -c "SELECT procost::text FROM pg_catalog.pg_proc WHERE oid='payments.build_paid_reconciliation_history_v1(uuid)'::regprocedure").Trim()
  docker exec $postgres psql -X -At -v ON_ERROR_STOP=1 -U postgres -d $database -c "ALTER FUNCTION payments.build_paid_reconciliation_history_v1(uuid) COST 98765" | Out-Null
  if ($LASTEXITCODE -ne 0) { throw 'helper metadata mutation setup failed' }
  $helperMutation = @(docker exec $postgres psql -X -At -v ON_ERROR_STOP=1 -U postgres -d $database -f '/tmp/086_m55_schema54_legacy_manifest.sql' 2>&1)
  if ($LASTEXITCODE -ne 0) { throw 'helper mutation manifest failed unexpectedly' }
  $helperDigest = @($helperMutation | Where-Object { $_ -match '^M29_M34_EXPLICIT_V1\|' })
  if (($helperDigest -join "`n") -ceq ($baselineClosure -join "`n")) { throw 'helper metadata mutation escaped manifest' }
  docker exec $postgres psql -X -At -v ON_ERROR_STOP=1 -U postgres -d $database -c "ALTER FUNCTION payments.build_paid_reconciliation_history_v1(uuid) COST $originalCost" | Out-Null
  if ($LASTEXITCODE -ne 0) { throw 'helper mutation restore failed' }
  $restored086 = @(docker exec $postgres psql -X -At -v ON_ERROR_STOP=1 -U postgres -d $database -f '/tmp/086_m55_schema54_legacy_manifest.sql' 2>&1)
  if ($LASTEXITCODE -ne 0) { throw 'restored SQL086 execution failed' }
  $restoredDigests = @($restored086 | Where-Object { $_ -match '^(M29_V1|M52_STUB|M29_M34_EXPLICIT_V1|AUTH_CLOSURE_V1)\|' })
  if (($baseline086 -join "`n") -cne ($restoredDigests -join "`n")) { throw 'SQL086 mutation restoration mismatch' }
}
finally {
  if ($m45ImpactAssessmentsRlsEnabled -and $m45ImpactAssessmentsOriginalRls -and (docker ps --filter "name=^/${postgres}$" -q)) {
    $restore = if ($m45ImpactAssessmentsOriginalRls -eq 'true') { 'ENABLE' } else { 'DISABLE' }
    docker exec $postgres psql -X -At -v ON_ERROR_STOP=1 -U postgres -d $database -c "ALTER TABLE chain.chain_activation_impact_assessments_v1 $restore ROW LEVEL SECURITY" 2>$null | Out-Null
    $m45ImpactAssessmentsRlsEnabled = $false
  }
  if ($m45ImpactedInvoicesRlsEnabled -and $m45ImpactedInvoicesOriginalRls -and (docker ps --filter "name=^/${postgres}$" -q)) {
    $restore = if ($m45ImpactedInvoicesOriginalRls -eq 'true') { 'ENABLE' } else { 'DISABLE' }
    docker exec $postgres psql -X -At -v ON_ERROR_STOP=1 -U postgres -d $database -c "ALTER TABLE chain.chain_activation_impacted_invoices_v1 $restore ROW LEVEL SECURITY" 2>$null | Out-Null
    $m45ImpactedInvoicesRlsEnabled = $false
  }
  if ($m45NoTruncateDisabled -and (docker ps --filter "name=^/${postgres}$" -q)) {
    docker exec $postgres psql -X -At -v ON_ERROR_STOP=1 -U postgres -d $database -c 'ALTER TABLE infra.outbox_events ENABLE TRIGGER contained_paid_outbox_no_truncate' 2>$null | Out-Null
    $m45NoTruncateDisabled = $false
  }
  if ($m45OriginalCost -and (docker ps --filter "name=^/${postgres}$" -q)) {
    docker exec $postgres psql -X -At -v ON_ERROR_STOP=1 -U postgres -d $database -c "ALTER FUNCTION chain.guard_contained_paid_outbox_v1() COST $m45OriginalCost" 2>$null | Out-Null
    $m45OriginalCost = $null
  }
  if ($m45TriggerDisabled -and (docker ps --filter "name=^/${postgres}$" -q)) {
    docker exec $postgres psql -X -At -v ON_ERROR_STOP=1 -U postgres -d $database -c 'ALTER TABLE infra.outbox_events ENABLE TRIGGER contained_paid_outbox_fence' 2>$null | Out-Null
    $m45TriggerDisabled = $false
  }
  if ($pgcryptoMembershipDropped -and (docker ps --filter "name=^/${postgres}$" -q)) {
    docker exec $postgres psql -X -At -v ON_ERROR_STOP=1 -U postgres -d $database -c 'ALTER EXTENSION pgcrypto ADD FUNCTION public.digest(bytea,text)' 2>$null | Out-Null
    $pgcryptoMembershipDropped = $false
  }
  Remove-W2CTestRunResources -RunId $runId
  Assert-NoW2CTestRunResidue -RunId $runId
}

$output | Where-Object { $_ -match 'PASS|M29_V1|M52_STUB|M29_M34_EXPLICIT_V1|AUTH_CLOSURE_V1|catalog_sha256|acl_sha256|^-+' } | ForEach-Object { Write-Host $_ }
Write-Host "Schema54 legacy manifest runner PASS resource_suffix=$suffix schema=54"
Write-Host "Schema54 historical migrations 001..054 collection_sha256=$migrationSetSha256 files=54"
Write-Host 'SQL086 repeatability and trigger/helper mutation detection: PASS'
Write-Host 'SQL086 pgcrypto membership negative mutation and restoration: PASS'
Write-Host 'SQL086 M45 guard metadata/outbox trigger mutation and restoration: PASS'
Write-Host 'SQL086 M45 no-truncate binding and containment RLS mutations/restorations: PASS'
Write-Host 'TEST-ONLY AUTH: internal unpublished Docker network uses POSTGRES_HOST_AUTH_METHOD=trust; this is not TLS/SCRAM evidence and must never be used in production'
