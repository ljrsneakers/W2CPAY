[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$a19OptIn = $env:W2CPAY_RUN_EXACT_PAID_COMPLETE_MONEY_PREFIX_A19_CANDIDATE -eq
  'I_UNDERSTAND_THIS_CREATES_AND_DESTROYS_ONE_DISPOSABLE_SCHEMA54_COMPLETE_MONEY_PREFIX_PG16_FIXTURE'
$a20OptIn = $env:W2CPAY_RUN_EXACT_PAID_AUTHORITY_MONEY_PREFIX_A20_CANDIDATE -eq
  'I_UNDERSTAND_THIS_CREATES_AND_DESTROYS_ONE_DISPOSABLE_SCHEMA54_AUTHORITY_MONEY_PREFIX_PG16_FIXTURE'
$a21OptIn = $env:W2CPAY_RUN_EXACT_PAID_STORED_CONSUMED_A21_CANDIDATE -eq
  'I_UNDERSTAND_THIS_CREATES_AND_DESTROYS_ONE_DISPOSABLE_SCHEMA54_STORED_CONSUMED_PG16_FIXTURE'
$a22OptIn = $env:W2CPAY_RUN_EXACT_PAID_BUSINESS_ROOT_HANDLE_A22_CANDIDATE -eq
  'I_UNDERSTAND_THIS_CREATES_AND_DESTROYS_ONE_DISPOSABLE_SCHEMA54_BUSINESS_ROOT_HANDLE_PG16_FIXTURE'
$a23OptIn = $env:W2CPAY_RUN_EXACT_PAID_POST_LOCK_SOURCE_PROJECTOR_A23_CANDIDATE -eq
  'I_UNDERSTAND_THIS_CREATES_AND_DESTROYS_ONE_DISPOSABLE_SCHEMA54_POST_LOCK_SOURCE_PROJECTOR_PG16_FIXTURE'
$a24OptIn = $env:W2CPAY_RUN_EXACT_PAID_POST_LOCK_EVIDENCE_SUPPLEMENT_A24_CANDIDATE -eq
  'I_UNDERSTAND_THIS_CREATES_AND_DESTROYS_ONE_DISPOSABLE_SCHEMA54_POST_LOCK_EVIDENCE_SUPPLEMENT_PG16_FIXTURE'
$a25OptIn = $env:W2CPAY_RUN_EXACT_PAID_POST_LOCK_AUTHORITY_REREAD_A25_CANDIDATE -eq
  'I_UNDERSTAND_THIS_CREATES_AND_DESTROYS_ONE_DISPOSABLE_SCHEMA54_POST_LOCK_AUTHORITY_REREAD_PG16_FIXTURE'
if (-not $a19OptIn -and -not $a20OptIn -and -not $a21OptIn -and -not $a22OptIn -and -not $a23OptIn -and -not $a24OptIn -and -not $a25OptIn) {
  throw 'explicit disposable exact-paid complete-money-prefix A19 Schema54 candidate opt-in required'
}

$root = (Resolve-Path (Join-Path $PSScriptRoot '..\..\..')).Path
Import-Module (Join-Path $root 'tests\docker\W2CPayDockerTestLifecycle.psd1') -Force
$releaseSource = Get-Content -Raw -LiteralPath (Join-Path $root 'internal\platform\migration\migration.go')
if ($releaseSource -notmatch '(?m)^\s*ReleaseSchemaMax\s+uint\s*=\s*54\s*$') { throw 'compiled ReleaseSchemaMax is not exactly 54' }
$migrations = @(Get-ChildItem (Join-Path $root 'migrations') -File -Filter '*.up.sql' |
  Where-Object { $_.Name -match '^(\d{6})_' -and [int]$Matches[1] -le 54 } | Sort-Object Name)
$versions = @($migrations | ForEach-Object { [int]$_.Name.Substring(0, 6) })
if ($migrations.Count -ne 54 -or @(1..54 | Where-Object { $_ -notin $versions }).Count -ne 0 -or
    @($versions | Group-Object | Where-Object Count -ne 1).Count -ne 0) {
  throw 'exact historical Schema54 migration set is unavailable'
}

$postgresImage = 'postgres@sha256:42b8b8b29c8a4e933d88943e5b03001a78794905cf786e6e7634e9f2abd5a0d3'
$goImage = 'golang@sha256:1ecb7edf62a0408027bd5729dfd6b1b8766e578e8df93995b225dfd0944eb651'
$script:runId = ''
$script:output = ''

Invoke-W2CPayDockerTestScope -NamePrefix 'w2cpay-money-prefix-a19' -Body {
  param($run)
  $script:runId = $run.RunId
  $labels = @(Get-W2CPayDockerTestLabelArguments -Run $run)
  $network = New-W2CPayDockerTestResourceName -Run $run -Component 'net'
  $pgVolume = New-W2CPayDockerTestResourceName -Run $run -Component 'pgdata'
  $moduleCache = New-W2CPayDockerTestResourceName -Run $run -Component 'gomod'
  $postgres = New-W2CPayDockerTestResourceName -Run $run -Component 'pg16'
  $goDownload = New-W2CPayDockerTestResourceName -Run $run -Component 'go-download'
  $goTest = New-W2CPayDockerTestResourceName -Run $run -Component 'go-test'
  $database = 'exact_paid_money_prefix_a19'
  $password = 'fixture-' + $run.RunId.Substring(0, 16)
  $postgresStarted = $false
  try {
    Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments @('image','inspect',$postgresImage) -Context 'verify pinned PostgreSQL exact-paid A19 image' | Out-Null
    Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments @('image','inspect',$goImage) -Context 'verify pinned Go exact-paid A19 image' | Out-Null
    Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments (@('volume','create') + $labels + @($moduleCache)) -Context 'create disposable exact-paid A19 Go module cache' | Out-Null
    $downloadResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 600 -AllowedExitCodes (0..255) -Arguments (
      @('run','--rm','--pull=never','--name',$goDownload) + $labels + @(
        '--network','bridge','--read-only','--cap-drop','ALL','--security-opt','no-new-privileges','--pids-limit','256',
        '--memory','1g','--memory-swap','1g','--cpus','2','--tmpfs','/tmp:rw,exec,nosuid,nodev,size=536870912',
        '--mount',"type=bind,src=$root,dst=/workspace,readonly",'--workdir','/workspace','--mount',"type=volume,src=$moduleCache,dst=/gomod",
        '-e','CGO_ENABLED=0','-e','GOFLAGS=-mod=readonly','-e','GOTOOLCHAIN=local','-e','GOMODCACHE=/gomod','-e','GOCACHE=/tmp/go-build','-e','HOME=/tmp/home',
        $goImage,'sh','-euc','mkdir -p /tmp/home /tmp/go-build; go mod download; go mod verify'
      )) -Context 'preload disposable exact-paid A19 Go module cache'
    if ($downloadResult.ExitCode -ne 0) { throw "exact-paid A19 Go module preload failed: $($downloadResult.StdErr)`n$($downloadResult.StdOut)" }

    Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments (@('network','create','--internal') + $labels + @($network)) -Context 'create exact-paid A19 internal test network' | Out-Null
    Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments (@('volume','create') + $labels + @($pgVolume)) -Context 'create exact-paid A19 PostgreSQL data volume' | Out-Null
    Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 60 -Arguments (
      @('run','-d','--pull=never','--name',$postgres) + $labels + @(
        '--network',$network,'--mount',"type=bind,src=$root,dst=/workspace,readonly",'--mount',"type=volume,src=$pgVolume,dst=/var/lib/postgresql/data",
        '--pids-limit','256','--memory','1g','--memory-swap','1g','--cpus','2','-e',"POSTGRES_DB=$database",'-e','POSTGRES_USER=postgres','-e',"POSTGRES_PASSWORD=$password",
        $postgresImage,'postgres','-c','synchronous_commit=on','-c','fsync=on','-c','full_page_writes=on'
      )) -Context 'start disposable exact-paid A19 Schema54 PostgreSQL' | Out-Null
    $postgresStarted = $true
    $ready = $false
    foreach ($attempt in 1..240) {
      $probe = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 10 -AllowedExitCodes @(0,1,2) -Arguments @(
        'exec','-e',"PGPASSWORD=$password",$postgres,'pg_isready','-h','127.0.0.1','-U','postgres','-d',$database
      ) -Context 'probe exact-paid A19 PostgreSQL readiness'
      if ($probe.ExitCode -eq 0) { $ready = $true; break }
      Start-Sleep -Milliseconds 250
    }
    if (-not $ready) { throw 'exact-paid A19 PostgreSQL did not become ready' }

    $migrateCommand = @'
set -eu
export PGPASSWORD="$POSTGRES_PASSWORD"
psql -X -v ON_ERROR_STOP=1 -U postgres -d exact_paid_money_prefix_a19 -c "CREATE TABLE public.schema_migrations(version bigint NOT NULL,dirty boolean NOT NULL);INSERT INTO public.schema_migrations VALUES(0,false);"
for file in /workspace/migrations/*.up.sql; do
  base="${file##*/}"; version="${base%%_*}"; if [ "$version" -gt 54 ]; then continue; fi
  psql -X -v ON_ERROR_STOP=1 -U postgres -d exact_paid_money_prefix_a19 -f "$file"
  psql -X -v ON_ERROR_STOP=1 -U postgres -d exact_paid_money_prefix_a19 -c "UPDATE public.schema_migrations SET version=$version,dirty=false"
done
cd /workspace/tests/sql
sed "s/infra.uuid_v7() AS invoice_id/'28000000-0000-7000-8000-000000000601'::uuid AS invoice_id/;s/T111111111111111111111111111111111/TBXSw8fM4jpQkGc6zZjsVABFpVN7UvXPdV/g;s/^ROLLBACK;$/COMMIT;/" 071_m55_authoritative_full_funding_fixture.sql | psql -X -v ON_ERROR_STOP=1 -U postgres -d exact_paid_money_prefix_a19
psql -X -v ON_ERROR_STOP=1 -U postgres -d postgres -c "REVOKE TEMPORARY ON DATABASE exact_paid_money_prefix_a19 FROM PUBLIC"
for file in \
  /workspace/tests/candidates/finality_anchor_exact_ledger_pg_v2/candidate.sql \
  /workspace/tests/candidates/finality_anchor_witness_intent_pg_v2/candidate.sql \
  /workspace/tests/candidates/finality_anchor_witness_intent_pg_v2/contract.sql \
  /workspace/tests/candidates/finality_anchor_witness_dispatch_pg_v2/candidate.sql \
  /workspace/tests/candidates/finality_anchor_witness_dispatch_pg_v2/contract.sql \
  /workspace/tests/candidates/finality_anchor_witness_dispatch_fence_pg_v2/candidate.sql \
  /workspace/tests/candidates/finality_anchor_witness_dispatch_fence_pg_v2/contract.sql
do
  psql -X -v ON_ERROR_STOP=1 -U postgres -d exact_paid_money_prefix_a19 -f "$file"
done
'@
    $migrationResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 600 -AllowedExitCodes (0..255) -Arguments @(
      'exec','-e',"POSTGRES_PASSWORD=$password",$postgres,'sh','-euc',$migrateCommand
    ) -Context 'apply Schema54 and legal full-funding fixture for A19'
    if ($migrationResult.ExitCode -ne 0) { throw "exact-paid A19 Schema54/full-funding fixture failed: $($migrationResult.StdErr)`n$($migrationResult.StdOut)" }
    $version = (Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments @(
      'exec','-e',"PGPASSWORD=$password",$postgres,'psql','-X','-A','-t','-v','ON_ERROR_STOP=1','-U','postgres','-d',$database,'-c','SELECT version::text||''|''||dirty::text FROM public.schema_migrations'
    ) -Context 'verify exact-paid A19 Schema54 migration state').StdOut.Trim()
    if ($version -ne '54|false') { throw "unexpected exact-paid A19 migration state: $version" }

    $adminDSN = "postgres://postgres:$password@$postgres`:5432/$database`?sslmode=disable"
    $dispatcherDSN = "postgres://w2cpay_fa_witness_dispatch_fence_pg_v2_dispatcher_a:candidate-fenced-dispatcher-a-only@$postgres`:5432/$database`?sslmode=disable"
    $consumerDSN = "postgres://w2cpay_fa_witness_dispatch_fence_pg_v2_consumer_a:candidate-fence-consumer-a-only@$postgres`:5432/$database`?sslmode=disable"
	$workflowRuntimeDSN = "postgres://w2cpay_fa_witness_workflow_authority_pg_v2_runtime_a:workflow-authority-candidate-runtime-a@$postgres`:5432/$database`?sslmode=disable"
    $seedResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 180 -AllowedExitCodes (0..255) -Arguments (
      @('run','--rm','--pull=never','--name',$goTest) + $labels + @(
        '--network',$network,'--read-only','--cap-drop','ALL','--security-opt','no-new-privileges','--pids-limit','256',
        '--memory','1536m','--memory-swap','1536m','--cpus','3','--tmpfs','/tmp:rw,exec,nosuid,nodev,size=536870912',
        '--mount',"type=bind,src=$root,dst=/workspace,readonly",'--workdir','/workspace','--mount',"type=volume,src=$moduleCache,dst=/gomod,readonly",
        '--user','65532:65532','-e','CGO_ENABLED=1','-e','GOFLAGS=-mod=readonly','-e','GOTOOLCHAIN=local','-e','GOMODCACHE=/gomod','-e','GOCACHE=/tmp/go-build','-e','HOME=/tmp/home',
        '-e',"W2CPAY_WITNESS_DISPATCH_FENCE_PG_V2_ADMIN_DSN=$adminDSN",
        '-e',"W2CPAY_WITNESS_DISPATCH_FENCE_PG_V2_DISPATCHER_DSN=$dispatcherDSN",
        '-e',"W2CPAY_WITNESS_DISPATCH_FENCE_PG_V2_CONSUMER_DSN=$consumerDSN",
        $goImage,'sh','-euc','mkdir -p /tmp/home /tmp/go-build; go test -v -count=1 -timeout=120s ./internal/finalityanchorwitnessdispatchfencepgv2 -run ^TestRealPGKnownArmArmedCallbackExistingAndWriterBarrierV2$'
      )) -Context 'seed reviewed exact-paid A20 intent and ARMED fence prerequisite'
    if ($seedResult.ExitCode -ne 0) { throw "exact-paid A20 intent/fence seed failed: $($seedResult.StdErr)`n$($seedResult.StdOut)" }
    $propagateCommand = @'
set -eu
export PGPASSWORD="$POSTGRES_PASSWORD"
for file in \
  /workspace/tests/candidates/finality_anchor_witness_credential_rotation_pg_v2/candidate.sql \
  /workspace/tests/candidates/finality_anchor_witness_credential_rotation_pg_v2/contract.sql \
  /workspace/tests/candidates/finality_anchor_witness_admission_pg_v2/candidate.sql \
  /workspace/tests/candidates/finality_anchor_witness_admission_pg_v2/store_authority_candidate.sql \
  /workspace/tests/candidates/finality_anchor_witness_admission_pg_v2/store_authority_contract.sql \
  /workspace/tests/candidates/finality_anchor_witness_admission_pg_v2/contract.sql \
  /workspace/tests/candidates/finality_anchor_witness_workflow_authority_pg_v2/candidate.sql \
  /workspace/tests/candidates/finality_anchor_witness_workflow_authority_pg_v2/contract.sql \
  /workspace/tests/candidates/finality_anchor_witness_admission_pg_v2/exact_paid_carrier_candidate_a_contract.sql
do
  psql -X -v ON_ERROR_STOP=1 -U postgres -d exact_paid_money_prefix_a19 -f "$file"
done
awk 'BEGIN { version_hits=0 } index($0,"int8send(7)") { version_hits++; if (version_hits==2) sub(/int8send\(7\)/,"int8send(1)") } /^ROLLBACK;$/ { print "COMMIT;"; exit } { print }' /workspace/tests/candidates/finality_anchor_witness_admission_pg_v2/exact_paid_carrier_candidate_a_propagation.sql | psql -X -v ON_ERROR_STOP=1 -U postgres -d exact_paid_money_prefix_a19
'@
    $propagateResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 180 -AllowedExitCodes (0..255) -Arguments @(
      'exec','-e',"POSTGRES_PASSWORD=$password",$postgres,'sh','-euc',$propagateCommand
    ) -Context 'commit reviewed exact-paid Candidate-A authority propagation fixture'
    if ($propagateResult.ExitCode -ne 0) { throw "exact-paid A20 Candidate-A propagation failed: $($propagateResult.StdErr)`n$($propagateResult.StdOut)" }
    $a21SeedResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 180 -AllowedExitCodes (0..255) -Arguments (
      @('run','--rm','--pull=never','--name',$goTest) + $labels + @(
        '--network',$network,'--read-only','--cap-drop','ALL','--security-opt','no-new-privileges','--pids-limit','256',
        '--memory','1536m','--memory-swap','1536m','--cpus','3','--tmpfs','/tmp:rw,exec,nosuid,nodev,size=536870912',
        '--mount',"type=bind,src=$root,dst=/workspace,readonly",'--workdir','/workspace','--mount',"type=volume,src=$moduleCache,dst=/gomod,readonly",
        '--user','65532:65532','-e','CGO_ENABLED=1','-e','GOFLAGS=-mod=readonly','-e','GOTOOLCHAIN=local','-e','GOMODCACHE=/gomod','-e','GOCACHE=/tmp/go-build','-e','HOME=/tmp/home',
        '-e',"W2CPAY_WITNESS_DISPATCH_FENCE_PG_V2_ADMIN_DSN=$adminDSN",
        '-e',"W2CPAY_WITNESS_DISPATCH_FENCE_PG_V2_DISPATCHER_DSN=$dispatcherDSN",
        '-e',"W2CPAY_WITNESS_DISPATCH_FENCE_PG_V2_CONSUMER_DSN=$consumerDSN",
        '-e','W2CPAY_WITNESS_DISPATCH_FENCE_PG_V2_CONSUMPTION_READY=1',
        '-e','W2CPAY_EXACT_PAID_A21_CANONICAL_FIXTURE=1',
        $goImage,'sh','-euc','mkdir -p /tmp/home /tmp/go-build; go test -v -count=1 -timeout=120s ./internal/finalityanchorwitnessdispatchfencepgv2 -run ^TestRealPGExactPaidCanonicalA21PrerequisiteV2$'
      )) -Context 'seed canonical exact-paid A21 StoredConsumption and CONSUMED fence prerequisite'
    if ($a21SeedResult.ExitCode -ne 0 -or $a21SeedResult.StdOut -notmatch 'FINALITY_AUTHORITY_EXACT_PAID_A21_CANONICAL_FIXTURE_OK\|1') {
      throw "exact-paid A21 canonical fixture seed failed: $($a21SeedResult.StdErr)`n$($a21SeedResult.StdOut)"
    }
	$a22ReadSeamCommand = @'
set -eu
export PGPASSWORD="$POSTGRES_PASSWORD"
psql -X -v ON_ERROR_STOP=1 -U postgres -d exact_paid_money_prefix_a19 <<'SQL'
GRANT USAGE ON SCHEMA
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2,
  w2cpay_finality_anchor_witness_intent_pg_v2,
  w2cpay_finality_anchor_witness_admission_pg_v2,
  w2cpay_finality_anchor_witness_dispatch_fence_pg_v2,
  chain, pricing, wallet, merchant, payments, webhook, infra, fulfillment
TO w2cpay_fa_witness_workflow_authority_pg_v2_runtime_a;
GRANT SELECT, UPDATE ON ALL TABLES IN SCHEMA
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2,
  w2cpay_finality_anchor_witness_intent_pg_v2,
  w2cpay_finality_anchor_witness_admission_pg_v2,
  w2cpay_finality_anchor_witness_dispatch_fence_pg_v2,
  chain, pricing, wallet, merchant, payments, webhook, infra, fulfillment
TO w2cpay_fa_witness_workflow_authority_pg_v2_runtime_a;
GRANT EXECUTE ON FUNCTION
  chain.payment_fact_has_conflict_v1(uuid,uuid,uuid),
  payments.compute_finalized_exact_match_evidence_v1(uuid,uuid,uuid,uuid,uuid,uuid)
TO w2cpay_fa_witness_workflow_authority_pg_v2_runtime_a;
SQL
'@
	$a22ReadSeamResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 60 -AllowedExitCodes (0..255) -Arguments @(
	  'exec','-e',"POSTGRES_PASSWORD=$password",$postgres,'sh','-euc',$a22ReadSeamCommand
	) -Context 'install disposable A22 row-lock proof seam'
	if ($a22ReadSeamResult.ExitCode -ne 0) {
	  throw "exact-paid A22 disposable row-lock proof seam failed: $($a22ReadSeamResult.StdErr)`n$($a22ReadSeamResult.StdOut)"
	}
$a29LegacyDiscoverySeedCommand = @'
set -eu
export PGPASSWORD="$POSTGRES_PASSWORD"
psql -X -v ON_ERROR_STOP=1 -U postgres -d exact_paid_money_prefix_a19 <<'SQL'
BEGIN;
SET LOCAL ROLE w2cpay_table_owner;

INSERT INTO chain.chain_discovery_cohorts (
  id, chain_asset_id, scanner_name,
  source_a_provider_group_id, source_a_provider_group_config_version,
  source_b_provider_group_id, source_b_provider_group_config_version,
  independence_evidence_sha256, independence_checked_at,
  independence_valid_until, status, config_version
) VALUES (
  '72000000-0000-7000-8000-000000000201',
  '68000000-0000-7000-8000-000000000002',
  'TRON_USDT_DUAL_RECEIPTS_V2',
  '49100000-0000-7000-8000-00000000000a', 1,
  '49100000-0000-7000-8000-00000000000b', 1,
  decode(repeat('ab',32),'hex'),
  statement_timestamp() - interval '1 day',
  statement_timestamp() + interval '30 days',
  'ACTIVE', 1
);

UPDATE chain.chain_scan_cursors
SET discovery_cohort_id = '72000000-0000-7000-8000-000000000201',
    discovery_cohort_config_version = 1,
    version = version + 1,
    updated_at = clock_timestamp()
WHERE chain_asset_id = '68000000-0000-7000-8000-000000000002'
  AND scanner_name = 'TRON_USDT_DUAL_RECEIPTS_V2';

INSERT INTO chain.chain_dual_discovery_batches (
  batch_id, cursor_id, chain_asset_id, lease_generation,
  discovery_cohort_id, discovery_cohort_config_version,
  independence_evidence_sha256, independence_checked_at,
  independence_valid_until, network_identity,
  scan_from_block, scan_through_block, manifest_block_count,
  source_a_provider_group_id, source_a_provider_group_config_version,
  source_a_operator_key_snapshot, source_a_trust_domain_snapshot,
  source_a_provider_id, source_a_provider_config_version,
  source_a_endpoint_id, source_a_endpoint_config_version,
  source_a_endpoint_authority_snapshot,
  source_a_latest_block, source_a_latest_block_hash,
  source_a_solidified_block, source_a_solidified_block_hash,
  source_a_event_count, source_a_observation_fingerprint_sha256,
  source_b_provider_group_id, source_b_provider_group_config_version,
  source_b_operator_key_snapshot, source_b_trust_domain_snapshot,
  source_b_provider_id, source_b_provider_config_version,
  source_b_endpoint_id, source_b_endpoint_config_version,
  source_b_endpoint_authority_snapshot,
  source_b_latest_block, source_b_latest_block_hash,
  source_b_solidified_block, source_b_solidified_block_hash,
  source_b_event_count, source_b_observation_fingerprint_sha256,
  union_event_count, shared_event_count,
  source_a_only_event_count, source_b_only_event_count,
  diverged_block_count, inserted_transaction_count,
  replayed_transaction_count, initialized_probe_count,
  outcome_status, comparison_status, committed_next_block_number,
  replay_scope_fingerprint_sha256, comparison_fingerprint_sha256,
  batch_fingerprint_sha256, recorded_at
) VALUES (
  '72000000-0000-7000-8000-000000000203',
  (SELECT id FROM chain.chain_scan_cursors
   WHERE chain_asset_id = '68000000-0000-7000-8000-000000000002'
     AND scanner_name = 'TRON_USDT_DUAL_RECEIPTS_V2'),
  '68000000-0000-7000-8000-000000000002', 1,
  '72000000-0000-7000-8000-000000000201', 1,
  decode(repeat('ab',32),'hex'),
  statement_timestamp() - interval '1 day',
  statement_timestamp() + interval '30 days',
  'TRON/mainnet#7000000/00000000006acfc007dc3ec1d8022c1388268ce7bbd836015558103ee4fb75b5',
  98000000, 98000000, 1,
  '49100000-0000-7000-8000-00000000000a', 1,
  'sql049-a', 'a.sql049.invalid',
  '68000000-0000-7000-8000-00000000001a', 1,
  '68000000-0000-7000-8000-00000000002a', 1,
  'a.sql071.invalid:443',
  98000020, '0000000005d75c94' || repeat('c1',24),
  98000008, '0000000005d75c88' || repeat('d1',24),
  1, decode(repeat('a1',32),'hex'),
  '49100000-0000-7000-8000-00000000000b', 1,
  'sql049-b', 'b.sql049.invalid',
  '68000000-0000-7000-8000-00000000001b', 1,
  '68000000-0000-7000-8000-00000000002b', 1,
  'b.sql071.invalid:443',
  98000020, '0000000005d75c94' || repeat('c2',24),
  98000008, '0000000005d75c88' || repeat('d2',24),
  1, decode(repeat('b1',32),'hex'),
  1, 1, 0, 0, 0, 0, 1, 0,
  'COMMITTED', 'AGREED', 98000001,
  decode(repeat('c1',32),'hex'),
  decode(repeat('d1',32),'hex'),
  decode(repeat('e1',32),'hex'),
  statement_timestamp()
);

WITH transaction_state AS (
  SELECT *
  FROM chain.blockchain_transactions
  WHERE txid = repeat('6',64) AND event_index = 0
), source AS (
  SELECT * FROM (VALUES
    ('A'::char(1),
     '49100000-0000-7000-8000-00000000000a'::uuid,
     'sql049-a'::varchar, 'a.sql049.invalid'::varchar,
     '68000000-0000-7000-8000-00000000001a'::uuid,
     '68000000-0000-7000-8000-00000000002a'::uuid,
     'a.sql071.invalid:443'::varchar,
     98000020::bigint,
     ('0000000005d75c94' || repeat('c1',24))::char(64),
     98000008::bigint,
     ('0000000005d75c88' || repeat('d1',24))::char(64),
     decode(repeat('a3',32),'hex')),
    ('B'::char(1),
     '49100000-0000-7000-8000-00000000000b'::uuid,
     'sql049-b'::varchar, 'b.sql049.invalid'::varchar,
     '68000000-0000-7000-8000-00000000001b'::uuid,
     '68000000-0000-7000-8000-00000000002b'::uuid,
     'b.sql071.invalid:443'::varchar,
     98000020::bigint,
     ('0000000005d75c94' || repeat('c2',24))::char(64),
     98000008::bigint,
     ('0000000005d75c88' || repeat('d2',24))::char(64),
     decode(repeat('b3',32),'hex'))
  ) AS value(
    source_slot, provider_group_id, operator_key_snapshot,
    trust_domain_snapshot, provider_id, endpoint_id,
    endpoint_authority_snapshot, provider_latest_block,
    provider_latest_block_hash, provider_solidified_block,
    provider_solidified_block_hash, observation_fingerprint_sha256
  )
)
INSERT INTO chain.chain_dual_discovery_block_observations (
  batch_id, source_slot,
  provider_group_id, provider_group_config_version,
  operator_key_snapshot, trust_domain_snapshot,
  provider_id, provider_config_version,
  endpoint_id, endpoint_config_version,
  endpoint_authority_snapshot,
  provider_latest_block, provider_latest_block_hash,
  provider_solidified_block, provider_solidified_block_hash,
  block_number, block_hash, parent_block_hash, block_timestamp,
  transaction_count, receipt_count, page_count, complete,
  event_set_fingerprint_sha256, comparison_status,
  raw_response_digest_sha256, observation_fingerprint_sha256
)
SELECT
  '72000000-0000-7000-8000-000000000203', source.source_slot,
  source.provider_group_id, 1,
  source.operator_key_snapshot, source.trust_domain_snapshot,
  source.provider_id, 1, source.endpoint_id, 1,
  source.endpoint_authority_snapshot,
  source.provider_latest_block, source.provider_latest_block_hash,
  source.provider_solidified_block, source.provider_solidified_block_hash,
  transaction_state.block_number, transaction_state.block_hash,
  '0000000005d75c7f' || repeat('ee',24),
  transaction_state.block_timestamp,
  1, 1, 1, true,
  decode(repeat('71',32),'hex'), 'AGREED',
  decode(repeat('72',32),'hex'),
  source.observation_fingerprint_sha256
FROM transaction_state CROSS JOIN source;

WITH transaction_state AS (
  SELECT *
  FROM chain.blockchain_transactions
  WHERE txid = repeat('6',64) AND event_index = 0
), source AS (
  SELECT * FROM (VALUES
    ('A'::char(1),
     '49100000-0000-7000-8000-00000000000a'::uuid,
     'sql049-a'::varchar, 'a.sql049.invalid'::varchar,
     '68000000-0000-7000-8000-00000000001a'::uuid,
     '68000000-0000-7000-8000-00000000002a'::uuid,
     'a.sql071.invalid:443'::varchar,
     decode(repeat('a2',32),'hex')),
    ('B'::char(1),
     '49100000-0000-7000-8000-00000000000b'::uuid,
     'sql049-b'::varchar, 'b.sql049.invalid'::varchar,
     '68000000-0000-7000-8000-00000000001b'::uuid,
     '68000000-0000-7000-8000-00000000002b'::uuid,
     'b.sql071.invalid:443'::varchar,
     decode(repeat('b2',32),'hex'))
  ) AS value(
    source_slot, provider_group_id, operator_key_snapshot,
    trust_domain_snapshot, provider_id, endpoint_id,
    endpoint_authority_snapshot, observation_fingerprint_sha256
  )
)
INSERT INTO chain.chain_dual_discovery_event_observations (
  batch_id, source_slot, blockchain_transaction_id,
  provider_group_id, provider_group_config_version,
  operator_key_snapshot, trust_domain_snapshot,
  provider_id, provider_config_version,
  endpoint_id, endpoint_config_version,
  endpoint_authority_snapshot,
  txid, event_index, block_number, block_hash, block_timestamp,
  token_contract, token_contract_canonical,
  from_address, to_address,
  from_address_canonical, to_address_canonical,
  amount_atomic, raw_response_digest_sha256,
  fact_fingerprint_sha256, observation_fingerprint_sha256
)
SELECT
  '72000000-0000-7000-8000-000000000203', source.source_slot,
  transaction_state.id,
  source.provider_group_id, 1,
  source.operator_key_snapshot, source.trust_domain_snapshot,
  source.provider_id, 1, source.endpoint_id, 1,
  source.endpoint_authority_snapshot,
  transaction_state.txid, transaction_state.event_index,
  transaction_state.block_number, transaction_state.block_hash,
  transaction_state.block_timestamp,
  transaction_state.token_contract,
  decode('41a614f803b6fd780986a42c78ec9c7f77e6ded13c','hex'),
  transaction_state.from_address, transaction_state.to_address,
  transaction_state.from_address_canonical,
  transaction_state.to_address_canonical,
  transaction_state.amount_atomic,
  decode(repeat('73',32),'hex'),
  transaction_state.discovery_event_fingerprint_sha256,
  source.observation_fingerprint_sha256
FROM transaction_state CROSS JOIN source;

INSERT INTO chain.chain_dual_discovery_event_decisions (
  batch_id, blockchain_transaction_id, txid, event_index,
  observation_status,
  source_a_observation_fingerprint_sha256,
  source_b_observation_fingerprint_sha256,
  fact_fingerprint_sha256, created_at
)
SELECT
  '72000000-0000-7000-8000-000000000203',
  transaction_state.id, transaction_state.txid,
  transaction_state.event_index, 'SHARED',
  decode(repeat('a2',32),'hex'),
  decode(repeat('b2',32),'hex'),
  transaction_state.discovery_event_fingerprint_sha256,
  statement_timestamp()
FROM chain.blockchain_transactions AS transaction_state
WHERE transaction_state.txid = repeat('6',64)
  AND transaction_state.event_index = 0;

DO $assert$
BEGIN
  IF (SELECT count(*) FROM chain.chain_dual_discovery_event_decisions
      WHERE batch_id = '72000000-0000-7000-8000-000000000203') <> 1
  THEN
    RAISE EXCEPTION 'A29 legacy discovery event fixture is incomplete';
  END IF;
END
$assert$;
COMMIT;
SQL
'@
	$a29LegacyDiscoverySeedResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 60 -AllowedExitCodes (0..255) -Arguments @(
	  'exec','-e',"POSTGRES_PASSWORD=$password",$postgres,'sh','-euc',$a29LegacyDiscoverySeedCommand
	) -Context 'seed disposable A29 V28 legacy dual-discovery evidence'
	if ($a29LegacyDiscoverySeedResult.ExitCode -ne 0) {
	  throw "exact-paid A29 disposable legacy discovery seed failed: $($a29LegacyDiscoverySeedResult.StdErr)`n$($a29LegacyDiscoverySeedResult.StdOut)"
	}
$goCommand = @'
set -eu
mkdir -p /tmp/home /tmp/go-build
unformatted="$(gofmt -l internal/finalityanchorwitnessconsumptionassemblyv2/*.go)"
if [ -n "$unformatted" ]; then echo "gofmt required: $unformatted" >&2; exit 1; fi
go test -v -race -count=1 -timeout=600s ./internal/finalityanchorwitnessconsumptionassemblyv2
'@
    $goResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 600 -AllowedExitCodes (0..255) -Arguments (
      @('run','--rm','--pull=never','--name',$goTest) + $labels + @(
        '--network',$network,'--read-only','--cap-drop','ALL','--security-opt','no-new-privileges','--pids-limit','256',
        '--memory','2g','--memory-swap','2g','--cpus','3','--tmpfs','/tmp:rw,exec,nosuid,nodev,size=1073741824',
        '--mount',"type=bind,src=$root,dst=/workspace,readonly",'--workdir','/workspace','--mount',"type=volume,src=$moduleCache,dst=/gomod,readonly",
        '-e','CGO_ENABLED=1','-e','GOFLAGS=-mod=readonly','-e','GOTOOLCHAIN=local','-e','GOMODCACHE=/gomod','-e','GOCACHE=/tmp/go-build','-e','HOME=/tmp/home',
        '-e',"W2CPAY_EXACT_PAID_COMPLETE_MONEY_PREFIX_A19_ADMIN_DSN=$adminDSN",
        '-e',"W2CPAY_EXACT_PAID_AUTHORITY_MONEY_PREFIX_A20_ADMIN_DSN=$adminDSN",
        '-e',"W2CPAY_EXACT_PAID_STORED_CONSUMED_A21_ADMIN_DSN=$adminDSN",
		'-e',"W2CPAY_EXACT_PAID_BUSINESS_ROOT_HANDLE_A22_RUNTIME_DSN=$workflowRuntimeDSN",
		'-e',"W2CPAY_EXACT_PAID_BUSINESS_ROOT_HANDLE_A22_ADMIN_DSN=$adminDSN",
		'-e',"W2CPAY_EXACT_PAID_POST_LOCK_SOURCE_PROJECTOR_A23_RUNTIME_DSN=$workflowRuntimeDSN",
		'-e',"W2CPAY_EXACT_PAID_POST_LOCK_EVIDENCE_SUPPLEMENT_A24_RUNTIME_DSN=$workflowRuntimeDSN",
		'-e',"W2CPAY_EXACT_PAID_POST_LOCK_AUTHORITY_REREAD_A25_RUNTIME_DSN=$workflowRuntimeDSN",
		'-e',"W2CPAY_EXACT_PAID_POST_LOCK_MONEY_HEAD_REREAD_A25_RUNTIME_DSN=$workflowRuntimeDSN",
		'-e',"W2CPAY_EXACT_PAID_POST_LOCK_DISCOVERY_ACTIVATION_REREAD_A25_RUNTIME_DSN=$workflowRuntimeDSN",
		'-e',"W2CPAY_EXACT_PAID_POST_LOCK_COMMERCE_INVOICE_REREAD_A25_RUNTIME_DSN=$workflowRuntimeDSN",
		'-e',"W2CPAY_EXACT_PAID_POST_LOCK_ALLOCATION_EFFECT_REREAD_A25_RUNTIME_DSN=$workflowRuntimeDSN",
		'-e',"W2CPAY_EXACT_PAID_POST_LOCK_COLLISION_SETS_A25_RUNTIME_DSN=$workflowRuntimeDSN",
		'-e',"W2CPAY_EXACT_PAID_POST_LOCK_COMPLETE_REREAD_A25_RUNTIME_DSN=$workflowRuntimeDSN",
		'-e',"W2CPAY_EXACT_PAID_POST_LOCK_SOURCE_PROJECTOR_A23_A25_RUNTIME_DSN=$workflowRuntimeDSN",
		'-e',"W2CPAY_EXACT_PAID_POST_LOCK_OWNER_CLOCK_A26_RUNTIME_DSN=$workflowRuntimeDSN",
		'-e',"W2CPAY_EXACT_PAID_OWNER_IDENTITY_BUNDLE_A27_RUNTIME_DSN=$workflowRuntimeDSN",
		'-e',"W2CPAY_EXACT_PAID_OWNER_IDENTITY_GENERATOR_A28_RUNTIME_DSN=$workflowRuntimeDSN",
        $goImage,'sh','-euc',$goCommand
      )) -Context 'run exact-paid A19 static, race and real PG16 evidence'
    if ($goResult.ExitCode -ne 0) { throw "exact-paid A19 Go/PG16 proof failed: $($goResult.StdErr)`n$($goResult.StdOut)" }
    $script:output = $goResult.StdOut + "`n" + $goResult.StdErr
  } catch {
    $failure = $_
    if ($postgresStarted) {
      try {
        $logs = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 20 -AllowedExitCodes (0..255) -Arguments @('logs','--tail','300',$postgres) -Context 'capture bounded exact-paid A19 PostgreSQL diagnostics'
        [Console]::Error.WriteLine(($logs.StdErr + "`n" + $logs.StdOut))
      } catch { [Console]::Error.WriteLine("exact-paid A19 PostgreSQL diagnostic capture failed: $($_.Exception.Message)") }
    }
    throw $failure
  }
}

if ($script:output -notmatch 'FINALITY_AUTHORITY_EXACT_PAID_COMPLETE_MONEY_PREFIX_A19_PG16_OK\|1') {
  throw 'exact-paid A19 PG16 marker missing'
}
if ($script:output -notmatch 'FINALITY_AUTHORITY_EXACT_PAID_AUTHORITY_MONEY_PREFIX_A20_PG16_OK\|1') {
  throw 'exact-paid A20 PG16 marker missing'
}
if ($script:output -notmatch 'FINALITY_AUTHORITY_EXACT_PAID_STORED_CONSUMED_A21_PG16_OK\|1') {
  throw 'exact-paid A21 PG16 marker missing'
}
if ($script:output -notmatch 'FINALITY_AUTHORITY_EXACT_PAID_BUSINESS_ROOT_HANDLE_A22_PG16_OK\|1') {
  throw 'exact-paid A22 PG16 marker missing'
}
if ($script:output -notmatch 'FINALITY_AUTHORITY_EXACT_PAID_POST_LOCK_SOURCE_PROJECTOR_A23_PG16_OK\|1') {
  throw 'exact-paid A23 PG16 marker missing'
}
if ($script:output -notmatch 'FINALITY_AUTHORITY_EXACT_PAID_POST_LOCK_EVIDENCE_SUPPLEMENT_A24_PG16_OK\|1') {
  throw 'exact-paid A24 PG16 marker missing'
}
if ($script:output -notmatch 'FINALITY_AUTHORITY_EXACT_PAID_POST_LOCK_AUTHORITY_REREAD_A25_PG16_OK\|1') {
  throw 'exact-paid A25 PG16 marker missing'
}
if ($script:output -notmatch 'FINALITY_AUTHORITY_EXACT_PAID_POST_LOCK_MONEY_HEAD_A4_A7_REREAD_A25_PG16_OK\|1') {
  throw 'exact-paid A25 A4-A7 money-head reread marker missing'
}
if ($script:output -notmatch 'FINALITY_AUTHORITY_EXACT_PAID_POST_LOCK_DISCOVERY_ACTIVATION_A8_A10_REREAD_A25_PG16_OK\|1') {
  throw 'exact-paid A25 A8-A10 discovery/activation reread marker missing'
}
if ($script:output -notmatch 'FINALITY_AUTHORITY_EXACT_PAID_V28_LEGACY_DISCOVERY_A29_PG16_OK\|1') {
  throw 'exact-paid A29 V28 legacy discovery marker missing'
}
if ($script:output -notmatch 'FINALITY_AUTHORITY_EXACT_PAID_POST_LOCK_COMMERCE_INVOICE_A11_A13_REREAD_A25_PG16_OK\|1') {
  throw 'exact-paid A25 A11-A13 commerce/invoice reread marker missing'
}
if ($script:output -notmatch 'FINALITY_AUTHORITY_EXACT_PAID_POST_LOCK_ALLOCATION_EFFECT_A14_A15_REREAD_A25_PG16_OK\|1') {
  throw 'exact-paid A25 A14-A15 allocation/effect reread marker missing'
}
if ($script:output -notmatch 'FINALITY_AUTHORITY_EXACT_PAID_POST_LOCK_COLLISION_SETS_A25_PG16_OK\|1') {
  throw 'exact-paid A25 competing-activation and target-generation collision marker missing'
}
if ($script:output -notmatch 'FINALITY_AUTHORITY_EXACT_PAID_FINAL_POST_LOCK_REREAD_A25_PG16_OK\|1') {
  throw 'exact-paid complete final post-lock reread A25 marker missing'
}
if ($script:output -notmatch 'FINALITY_AUTHORITY_EXACT_PAID_POST_LOCK_SOURCE_PROJECTOR_A23_A25_CUTOVER_PG16_OK\|1') {
  throw 'exact-paid A23 complete-A25 input cutover marker missing'
}
if ($script:output -notmatch 'FINALITY_AUTHORITY_EXACT_PAID_POST_LOCK_OWNER_CLOCK_A26_PG16_OK\|1') {
  throw 'exact-paid one post-lock owner clock A26 marker missing'
}
if ($script:output -notmatch 'FINALITY_AUTHORITY_EXACT_PAID_OWNER_IDENTITY_BUNDLE_A27_PG16_OK\|1') {
  throw 'exact-paid owner identity bundle A27 marker missing'
}
if ($script:output -notmatch 'FINALITY_AUTHORITY_EXACT_PAID_OWNER_IDENTITY_GENERATOR_A28_PG16_OK\|1') {
  throw 'exact-paid owner identity generator A28 marker missing'
}
if ($script:output -notmatch 'FINALITY_AUTHORITY_EXACT_PAID_GENERATION_MATERIALIZER_A30_PG16_OK\|1') {
  throw 'exact-paid A30 generation materializer marker missing'
}
if ($script:output -notmatch 'FINALITY_AUTHORITY_EXACT_PAID_WHOLE_TRANSACTION_RETRY_A31_PG16_OK\|1') {
  throw 'exact-paid A31 whole-transaction retry marker missing'
}
if ($script:output -notmatch 'FINALITY_AUTHORITY_EXACT_PAID_AUTHORITATIVE_CONSUMPTION_JOIN_A32_PG16_OK\|1') {
  throw 'exact-paid A32 authoritative consumption join marker missing'
}
if ($script:output -notmatch 'FINALITY_AUTHORITY_EXACT_PAID_INVOCATION_OUTCOME_A33_OK\|1') {
  throw 'exact-paid A33 invocation outcome marker missing'
}
if ($script:output -notmatch 'FINALITY_AUTHORITY_EXACT_PAID_COMPLETE_AND_APPLY_RECEIPT_BRIDGE_A34_OK\|1') {
  throw 'exact-paid A34 CompleteAndApply receipt bridge marker missing'
}
if ($script:output -notmatch 'FINALITY_AUTHORITY_EXACT_PAID_OWNER_DERIVED_MECHANICS_A35_OK\|1') {
  throw 'exact-paid A35 owner-derived mechanics marker missing'
}
if ($script:output -notmatch 'FINALITY_AUTHORITY_EXACT_PAID_OWNER_PROVISIONER_DERIVED_MECHANICS_A36_OK\|1') {
  throw 'exact-paid A36 owner provisioner derived-mechanics marker missing'
}
if ($script:output -notmatch 'FINALITY_AUTHORITY_EXACT_PAID_OWNER_SOURCE_ROW_LOADER_PROJECTION_A37_OK\|1') {
  throw 'exact-paid A37 owner-source row-loader projection marker missing'
}
if ($script:output -notmatch 'FINALITY_AUTHORITY_EXACT_PAID_SQL_FACADE_RESULT_BRIDGE_A38_OK\|1') {
  throw 'exact-paid A38 SQL facade result bridge marker missing'
}
if ($script:output -notmatch 'FINALITY_AUTHORITY_EXACT_PAID_SQL_FACADE_TRANSACTION_FINALIZER_A39_OK\|1') {
  throw 'exact-paid A39 SQL facade transaction finalizer marker missing'
}
if ($script:output -notmatch 'FINALITY_AUTHORITY_EXACT_PAID_SQL_FACADE_INVOCATION_RESOLUTION_A40_OK\|1') {
  throw 'exact-paid A40 SQL facade invocation resolution marker missing'
}
if ($script:output -notmatch 'FINALITY_AUTHORITY_EXACT_PAID_SQL_FACADE_PROCESS_INVOCATION_IDENTITY_A41_OK\|1') {
  throw 'exact-paid A41 SQL facade process invocation identity marker missing'
}
if ($script:output -notmatch 'FINALITY_AUTHORITY_EXACT_PAID_COMPLETE_AND_APPLY_INVOCATION_BRIDGE_A42_OK\|1') {
  throw 'exact-paid A42 CompleteAndApply invocation bridge marker missing'
}
if ($script:output -notmatch 'FINALITY_AUTHORITY_EXACT_PAID_SQL_FACADE_SINGLE_INVOCATION_DRIVER_A43_OK\|1') {
  throw 'exact-paid A43 SQL facade single invocation driver marker missing'
}
if ($script:output -notmatch 'FINALITY_AUTHORITY_EXACT_PAID_SQL_FACADE_EXPLICIT_RESOLUTION_DRIVER_A44_OK\|1') {
  throw 'exact-paid A44 SQL facade explicit resolution driver marker missing'
}
if ($script:output -notmatch 'FINALITY_AUTHORITY_EXACT_PAID_SQL_FACADE_UNKNOWN_CONVERGENCE_DRIVER_A45_OK\|1') {
  throw 'exact-paid A45 SQL facade unknown convergence driver marker missing'
}
if ($script:output -notmatch 'FINALITY_AUTHORITY_EXACT_PAID_SQL_FACADE_LIFECYCLE_DRIVER_A46_OK\|1') {
  throw 'exact-paid A46 SQL facade lifecycle driver marker missing'
}
if ($script:output -notmatch 'FINALITY_AUTHORITY_EXACT_PAID_CANDIDATE_CHAIN_CLOSURE_A47_OK\|1') {
  throw 'exact-paid A47 candidate chain closure marker missing'
}
Write-Output $script:output
Write-Host "W2CPAY_TEST_RUN_ID=$($script:runId)"
Write-Host 'DOCKER_RESIDUE=0'
Write-Host 'H1_FINALITY_AUTHORITY_EXACT_PAID_COMPLETE_MONEY_PREFIX_A19_CANDIDATE_OK|1'
Write-Host 'H1_COMPLETE_MONEY_PREFIX=A19_TEST_ONLY_A4_A15_COMPLETE_MONEY_PREFIX_V1'
Write-Host 'H1_FINALITY_AUTHORITY_EXACT_PAID_RAW_AUTHORITY_MONEY_PREFIX_A20_CANDIDATE_OK|1'
Write-Host 'H1_RAW_AUTHORITY_MONEY_PREFIX=A20_TEST_ONLY_A2_A3_A19_RAW_AUTHORITY_MONEY_PREFIX_V1'
Write-Host 'H1_FINALITY_AUTHORITY_EXACT_PAID_STORED_CONSUMED_A21_CANDIDATE_OK|1'
Write-Host 'H1_STORED_CONSUMED_SOURCE=A21_TEST_ONLY_A20_RAW_TO_CANONICAL_STORED_CONSUMED_V1'
Write-Host 'H1_FINALITY_AUTHORITY_EXACT_PAID_BUSINESS_ROOT_HANDLE_A22_CANDIDATE_OK|1'
Write-Host 'H1_BUSINESS_ROOT_BINDING=A22_TEST_ONLY_SESSION_USER_RUNTIME_BINDING_V1'
Write-Host 'H1_EFFECT_HANDLE_SOURCE=A22_TEST_ONLY_BINDING_PLUS_A2_EFFECT_V1'
Write-Host 'H1_SEALED_AUTHORITY_ANCHOR=A22_TEST_ONLY_HANDLE_PLUS_A21_STORED_CONSUMED_V1'
Write-Host 'H1_FINALITY_AUTHORITY_EXACT_PAID_POST_LOCK_SOURCE_PROJECTOR_A23_CANDIDATE_OK|1'
Write-Host 'H1_FINAL_POST_LOCK_PROJECTOR=A23_TEST_ONLY_A25_COMPLETE_RAW_TO_SOURCE_PROJECTION_V2'
Write-Host 'H1_FINALITY_AUTHORITY_EXACT_PAID_POST_LOCK_EVIDENCE_SUPPLEMENT_A24_CANDIDATE_OK|1'
Write-Host 'H1_POST_LOCK_EVIDENCE_SUPPLEMENT=A24_TEST_ONLY_NO_RELOCK_QUORUM_CONTRADICTION_REVOCATION_V1'
Write-Host 'H1_A25_AUTHORITY_REREAD_SLICE_VERIFIED|1'
Write-Host 'H1_A25_MONEY_HEAD_A4_A7_REREAD_SLICE_VERIFIED|1'
Write-Host 'H1_A25_DISCOVERY_ACTIVATION_A8_A10_REREAD_SLICE_VERIFIED|1'
Write-Host 'H1_FINALITY_AUTHORITY_EXACT_PAID_V28_LEGACY_DISCOVERY_A29_CANDIDATE_OK|1'
Write-Host 'H1_V28_LEGACY_DISCOVERY_SOURCE=A29_TEST_ONLY_V28_LEGACY_DISCOVERY_BATCH_EVENT_RAW_ABI_V1'
Write-Host 'H1_A25_COMMERCE_INVOICE_A11_A13_REREAD_SLICE_VERIFIED|1'
Write-Host 'H1_A25_ALLOCATIONS_EFFECT_SUFFIX_A14_A15_REREAD_SLICE_VERIFIED|1'
Write-Host 'H1_A25_COMPETING_ACTIVATION_TARGET_GENERATION_COLLISION_REREAD_SLICE_VERIFIED|1'
Write-Host 'H1_FINALITY_AUTHORITY_EXACT_PAID_FINAL_POST_LOCK_REREAD_A25_CANDIDATE_OK|1'
Write-Host 'H1_A25_PROGRESS=SEALED_COMPLETE_NO_RELOCK_RAW_RESULT'
Write-Host 'H1_FINAL_POST_LOCK_REREAD=A25_TEST_ONLY_COMPLETE_NO_RELOCK_RAW_RESULT_V1'
Write-Host 'H1_A23_INPUT=A25_TEST_ONLY_COMPLETE_NO_RELOCK_RAW_RESULT_V1'
Write-Host 'H1_A23_A25_INPUT_CUTOVER_VERIFIED|1'
Write-Host 'H1_FINALITY_AUTHORITY_EXACT_PAID_POST_LOCK_OWNER_CLOCK_A26_CANDIDATE_OK|1'
Write-Host 'H1_POST_LOCK_OWNER_CLOCK=A26_TEST_ONLY_ONE_POST_LOCK_DATABASE_OWNER_CLOCK_V1'
Write-Host 'H1_FINALITY_AUTHORITY_EXACT_PAID_OWNER_IDENTITY_BUNDLE_A27_CANDIDATE_OK|1'
Write-Host 'H1_OWNER_IDENTITY_BUNDLE=A27_TEST_ONLY_OWNER_IDENTITY_BUNDLE_SHAPE_AND_REPLAY_V1'
Write-Host 'H1_FINALITY_AUTHORITY_EXACT_PAID_OWNER_IDENTITY_GENERATOR_A28_CANDIDATE_OK|1'
Write-Host 'H1_OWNER_GENERATED_IDENTITIES=A28_TEST_ONLY_ONE_QUERY_CRYPTOGRAPHIC_OWNER_IDENTITIES_V1'
Write-Host 'H1_OWNER_IDENTITY_RANDOM_SOURCE=PG_CATALOG_GEN_RANDOM_UUID_PLUS_PGCRYPTO_GEN_RANDOM_BYTES'
Write-Host 'H1_FINALITY_AUTHORITY_EXACT_PAID_GENERATION_MATERIALIZER_A30_CANDIDATE_OK|1'
Write-Host 'H1_EXACT_PAID_GENERATION_MATERIALIZER=A30_TEST_ONLY_A25_A28_TO_FROZEN_V28_GROUPED_PLAN_V1'
Write-Host 'H1_FINALITY_AUTHORITY_EXACT_PAID_WHOLE_TRANSACTION_RETRY_A31_CANDIDATE_OK|1'
Write-Host 'H1_WHOLE_TRANSACTION_RETRY=A31_TEST_ONLY_FRESH_SERIALIZABLE_ATTEMPT_DISCARD_V1'
Write-Host 'H1_FINALITY_AUTHORITY_EXACT_PAID_AUTHORITATIVE_CONSUMPTION_JOIN_A32_CANDIDATE_OK|1'
Write-Host 'H1_EXACT_PAID_AUTHORITATIVE_CONSUMPTION_JOIN=A32_TEST_ONLY_A25_A30_FRESH_REPLAY_CONFORMANCE_V1'
Write-Host 'H1_FINALITY_AUTHORITY_EXACT_PAID_INVOCATION_OUTCOME_A33_CANDIDATE_OK|1'
Write-Host 'H1_EXACT_PAID_INVOCATION_OUTCOME=A33_TEST_ONLY_A31_COMMIT_UNKNOWN_NEW_INVOCATION_A32_REPLAY_V1'
Write-Host 'H1_FINALITY_AUTHORITY_EXACT_PAID_COMPLETE_AND_APPLY_RECEIPT_BRIDGE_A34_CANDIDATE_OK|1'
Write-Host 'H1_COMPLETE_AND_APPLY_RECEIPT_BRIDGE=A34_TEST_ONLY_SINGLE_COMPLETE_AND_APPLY_SEALED_RECEIPT_VARIANT_V1'
Write-Host 'H1_FINALITY_AUTHORITY_EXACT_PAID_OWNER_DERIVED_MECHANICS_A35_CANDIDATE_OK|1'
Write-Host 'H1_OWNER_DERIVED_MECHANICS=A35_TEST_ONLY_EFFECT_SCOPED_CODE_OWNED_GENERIC_MECHANICS_V1'
Write-Host 'H1_FINALITY_AUTHORITY_EXACT_PAID_OWNER_PROVISIONER_DERIVED_MECHANICS_A36_CANDIDATE_OK|1'
Write-Host 'H1_OWNER_PROVISIONER_DERIVED_MECHANICS=A36_TEST_ONLY_A35_DERIVED_MECHANICS_OWNER_PROVISIONER_BINDING_V1'
Write-Host 'H1_FINALITY_AUTHORITY_EXACT_PAID_OWNER_SOURCE_ROW_LOADER_PROJECTION_A37_CANDIDATE_OK|1'
Write-Host 'H1_OWNER_SOURCE_ROW_LOADER_PROJECTION=A37_TEST_ONLY_A2_RAW_A35_DERIVED_OWNER_SOURCE_PROJECTION_V1'
Write-Host 'H1_FINALITY_AUTHORITY_EXACT_PAID_SQL_FACADE_RESULT_BRIDGE_A38_CANDIDATE_OK|1'
Write-Host 'H1_SQL_FACADE_RESULT_BRIDGE=A38_TEST_ONLY_LITERAL_FACADE_ROW_ABI_TO_A34_SEALED_EXACT_RESULT_V1'
Write-Host 'H1_FINALITY_AUTHORITY_EXACT_PAID_SQL_FACADE_TRANSACTION_FINALIZER_A39_CANDIDATE_OK|1'
Write-Host 'H1_SQL_FACADE_TRANSACTION_FINALIZER=A39_TEST_ONLY_A38_EXPLICIT_TRANSACTION_FINALIZATION_V1'
Write-Host 'H1_FINALITY_AUTHORITY_EXACT_PAID_SQL_FACADE_INVOCATION_RESOLUTION_A40_CANDIDATE_OK|1'
Write-Host 'H1_SQL_FACADE_INVOCATION_RESOLUTION=A40_TEST_ONLY_A39_DISTINCT_INVOCATION_EXACT_REPLAY_RESOLUTION_V1'
Write-Host 'H1_FINALITY_AUTHORITY_EXACT_PAID_SQL_FACADE_PROCESS_INVOCATION_IDENTITY_A41_CANDIDATE_OK|1'
Write-Host 'H1_SQL_FACADE_PROCESS_INVOCATION_IDENTITY=A41_TEST_ONLY_CRYPTOGRAPHIC_PROCESS_OWNED_INVOCATION_IDENTITIES_V1'
Write-Host 'H1_FINALITY_AUTHORITY_EXACT_PAID_COMPLETE_AND_APPLY_INVOCATION_BRIDGE_A42_CANDIDATE_OK|1'
Write-Host 'H1_COMPLETE_AND_APPLY_INVOCATION_BRIDGE=A42_TEST_ONLY_A40_FINALIZED_INVOCATION_TO_SINGLE_A34_OUTCOME_V1'
Write-Host 'H1_FINALITY_AUTHORITY_EXACT_PAID_SQL_FACADE_SINGLE_INVOCATION_DRIVER_A43_CANDIDATE_OK|1'
Write-Host 'H1_SQL_FACADE_SINGLE_INVOCATION_DRIVER=A43_TEST_ONLY_A39_A41_A42_ONE_FACADE_TRANSACTION_DRIVER_V1'
Write-Host 'H1_FINALITY_AUTHORITY_EXACT_PAID_SQL_FACADE_EXPLICIT_RESOLUTION_DRIVER_A44_CANDIDATE_OK|1'
Write-Host 'H1_SQL_FACADE_EXPLICIT_RESOLUTION_DRIVER=A44_TEST_ONLY_A43_UNKNOWN_A39_A41_A42_EXPLICIT_ONE_REPLAY_TRANSACTION_V1'
Write-Host 'H1_FINALITY_AUTHORITY_EXACT_PAID_SQL_FACADE_UNKNOWN_CONVERGENCE_DRIVER_A45_CANDIDATE_OK|1'
Write-Host 'H1_SQL_FACADE_UNKNOWN_CONVERGENCE_DRIVER=A45_TEST_ONLY_A43_UNKNOWN_ONE_A39_TRANSACTION_FRESH_REPLAY_OR_NEW_UNKNOWN_HEAD_V1'
Write-Host 'H1_FINALITY_AUTHORITY_EXACT_PAID_SQL_FACADE_LIFECYCLE_DRIVER_A46_CANDIDATE_OK|1'
Write-Host 'H1_SQL_FACADE_LIFECYCLE_DRIVER=A46_TEST_ONLY_A43_INITIAL_A45_CONVERGENCE_SINGLE_OPAQUE_CONTINUATION_SURFACE_V1'
Write-Host 'H1_SQL_FACADE_EXPLICIT_RESOLUTION_DRIVER_A44=SUPERSEDED_BY_A45_A46'
Write-Host 'H1_FINALITY_AUTHORITY_EXACT_PAID_CANDIDATE_CHAIN_CLOSURE_A47_CANDIDATE_OK|1'
Write-Host 'H1_EXACT_PAID_CANDIDATE_CHAIN_CLOSURE=A47_TEST_ONLY_A34_A46_WORKFLOW_CALL_CHAIN_CLOSED_PRODUCTION_UNASSIGNED_V1'
Write-Host 'H1_CANDIDATE_WORKFLOW_CALL_CHAIN_STATUS=CLOSED'
Write-Host 'H1_AUTHORITATIVE_CONSUMPTION_JOIN=ABSENT'
Write-Host 'H1_PRODUCTION_WORKFLOW_AUTHORITY=ABSENT'
Write-Host 'H1_STATUS=OPEN'
Write-Host 'SCHEMA_MAX=54'
