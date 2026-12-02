$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
Import-Module "$PSScriptRoot/../../docker/W2CPayDockerTestLifecycle.psd1" -Force

$expectedOptIn = 'I_UNDERSTAND_THIS_REVOKES_ROLES_AND_DESTROYS_ONE_DISPOSABLE_SCHEMA55_PG16_FIXTURE'
if ($env:W2CPAY_RUN_SCHEMA56_POSTGRES_STOP_CHAIN_COMPOSER_PG16_CANDIDATE -ne $expectedOptIn) {
  throw 'Set W2CPAY_RUN_SCHEMA56_POSTGRES_STOP_CHAIN_COMPOSER_PG16_CANDIDATE to the documented exact value.'
}

$root = (Resolve-Path "$PSScriptRoot/../../..").Path
$releaseSource = Get-Content -Raw -LiteralPath (Join-Path $root 'internal/platform/migration/migration.go')
if ($releaseSource -notmatch '(?m)^\s*ReleaseSchemaMax\s+uint\s*=\s*54\s*$') {
  throw 'compiled ReleaseSchemaMax is not exactly 54'
}

$image = 'golang@sha256:1ecb7edf62a0408027bd5729dfd6b1b8766e578e8df93995b225dfd0944eb651'
$postgresImage = 'postgres@sha256:42b8b8b29c8a4e933d88943e5b03001a78794905cf786e6e7634e9f2abd5a0d3'
$run = New-W2CTestRun -NamePrefix 'w2cpay-s56-stopchain-pg16'
$bodyError = $null
$cleanupError = $null
$testResult = $null
$postgres = $null
$postgresStarted = $false

try {
  Invoke-W2CDocker -Arguments @('image', 'inspect', $image) -Context 'verify pinned stop-chain Go image' | Out-Null
  Invoke-W2CDocker -Arguments @('image', 'inspect', $postgresImage) -Context 'verify pinned stop-chain PostgreSQL image' | Out-Null
  $labels = @(Get-W2CPayDockerTestLabelArguments -Run $run)
  $sourceMount = "type=bind,source=$root,target=/src,readonly"

  $moduleCache = New-W2CPayDockerTestResourceName -Run $run -Component 'gomod'
  Invoke-W2CDocker -Arguments (@('volume', 'create') + $labels + @($moduleCache)) -Context 'create stop-chain PG16 module cache' | Out-Null
  $downloadName = New-W2CPayDockerTestResourceName -Run $run -Component 'download'
  $downloadArguments = @(
    'run', '--rm', '--pull=never', '--name', $downloadName,
    '--network', 'bridge', '--read-only', '--cap-drop', 'ALL',
    '--security-opt', 'no-new-privileges', '--pids-limit', '256',
    '--memory', '1g', '--cpus', '2',
    '--tmpfs', '/tmp:rw,exec,nosuid,nodev,size=536870912',
    '--mount', $sourceMount,
    '--mount', "type=volume,source=$moduleCache,target=/gomod",
    '--workdir', '/src',
    '--env', 'GOTOOLCHAIN=local', '--env', 'GOMODCACHE=/gomod',
    '--env', 'GOCACHE=/tmp/go-build', '--env', 'HOME=/tmp/home',
    '--env', 'GOPROXY=https://goproxy.cn,direct'
  ) + $labels + @($image, 'go', 'mod', 'download')
  $downloadResult = Invoke-W2CDocker -Arguments $downloadArguments -AllowedExitCodes @(0..255) -TimeoutSeconds 300 -Context 'download stop-chain PG16 Go modules'
  if ($downloadResult.ExitCode -ne 0) {
    throw "stop-chain PG16 module download failed: $($downloadResult.StdErr)`n$($downloadResult.StdOut)"
  }

  $network = New-W2CPayDockerTestResourceName -Run $run -Component 'net'
  $pgVolume = New-W2CPayDockerTestResourceName -Run $run -Component 'pgdata'
  $postgres = New-W2CPayDockerTestResourceName -Run $run -Component 'pg16'
  $database = 'w2cpay_m56_stopchain_' + $run.RunId.Substring(0, 12)
  $password = 'fixture-' + $run.RunId.Substring(0, 16)
  Invoke-W2CDocker -Arguments (@('network', 'create', '--internal') + $labels + @($network)) -Context 'create stop-chain internal network' | Out-Null
  Invoke-W2CDocker -Arguments (@('volume', 'create') + $labels + @($pgVolume)) -Context 'create stop-chain PostgreSQL data volume' | Out-Null
  Invoke-W2CDocker -TimeoutSeconds 60 -Arguments (@('run', '-d', '--pull=never', '--name', $postgres) + $labels + @(
      '--network', $network,
      '--mount', "type=bind,source=$root,target=/workspace,readonly",
      '--mount', "type=volume,source=$pgVolume,target=/var/lib/postgresql/data",
      '--pids-limit', '256', '--memory', '1g', '--memory-swap', '1g', '--cpus', '2',
      '--env', "POSTGRES_DB=$database", '--env', 'POSTGRES_USER=postgres', '--env', "POSTGRES_PASSWORD=$password",
      '--env', 'POSTGRES_INITDB_ARGS=--no-sync',
      $postgresImage, 'postgres',
      '-c', 'synchronous_commit=on', '-c', 'fsync=on', '-c', 'full_page_writes=on',
      '-c', 'max_prepared_transactions=0', '-c', 'max_worker_processes=0',
      '-c', 'max_parallel_workers=0', '-c', 'max_parallel_maintenance_workers=0',
      '-c', 'max_wal_senders=0', '-c', 'max_replication_slots=0',
      '-c', 'autovacuum=off', '-c', 'archive_mode=off', '-c', 'track_activities=on'
    )) -Context 'start dedicated stop-chain PostgreSQL 16 fixture' | Out-Null
  $postgresStarted = $true

  $ready = $false
  foreach ($attempt in 1..960) {
    $probe = Invoke-W2CDocker -AllowedExitCodes @(0..255) -TimeoutSeconds 10 -Arguments @(
      'exec', '--env', "PGPASSWORD=$password", $postgres,
      'pg_isready', '-h', '127.0.0.1', '-U', 'postgres', '-d', $database
    ) -Context 'probe stop-chain PostgreSQL readiness'
    if ($probe.ExitCode -eq 0) { $ready = $true; break }
    Start-Sleep -Milliseconds 250
  }
  if (-not $ready) { throw 'stop-chain PostgreSQL did not become ready' }

  $migrationScript = @'
set -eu
export PGPASSWORD="$POSTGRES_PASSWORD"
psql -X -v ON_ERROR_STOP=1 -U postgres -d "$POSTGRES_DB" -c "CREATE TABLE public.schema_migrations(version bigint NOT NULL,dirty boolean NOT NULL);INSERT INTO public.schema_migrations VALUES(0,false);"
for f in /workspace/migrations/*.up.sql; do
  b="${f##*/}"; v="${b%%_*}"
  if [ "$v" -gt 54 ]; then continue; fi
  psql -X -v ON_ERROR_STOP=1 -U postgres -d "$POSTGRES_DB" -f "$f"
  psql -X -v ON_ERROR_STOP=1 -U postgres -d "$POSTGRES_DB" -c "UPDATE public.schema_migrations SET version=$v,dirty=false"
done
psql -X -v ON_ERROR_STOP=1 -U postgres -d "$POSTGRES_DB" <<'RESTORE_SQL'
GRANT SELECT ON public.schema_migrations TO w2cpay_table_owner;
CREATE ROLE schema56_stopchain_marker LOGIN IN ROLE w2cpay_restore_marker;
CREATE ROLE schema56_stopchain_verifier LOGIN IN ROLE w2cpay_restore_verifier;
CREATE ROLE schema56_stopchain_approver LOGIN IN ROLE w2cpay_restore_approver;
SET ROLE w2cpay_table_owner;
INSERT INTO auth.users(id,username,email,password_hash,two_factor_enabled) VALUES
  ('56000000-0000-7000-8000-000000000001','schema56_stopchain_marker','schema56-stopchain-marker@example.invalid',repeat('m',32),true),
  ('56000000-0000-7000-8000-000000000002','schema56_stopchain_verifier','schema56-stopchain-verifier@example.invalid',repeat('v',32),true),
  ('56000000-0000-7000-8000-000000000003','schema56_stopchain_approver','schema56-stopchain-approver@example.invalid',repeat('a',32),true);
INSERT INTO infra.restore_principals_v1(login_role_name,user_id,duty,identity_sha256) VALUES
  ('schema56_stopchain_marker','56000000-0000-7000-8000-000000000001','MARKER',decode(repeat('a1',32),'hex')),
  ('schema56_stopchain_verifier','56000000-0000-7000-8000-000000000002','VERIFIER',decode(repeat('a2',32),'hex')),
  ('schema56_stopchain_approver','56000000-0000-7000-8000-000000000003','APPROVER',decode(repeat('a3',32),'hex'));
RESET ROLE;

SET SESSION AUTHORIZATION schema56_stopchain_marker;
SELECT * FROM infra.mark_restore_candidate_v2(
  '56000000-0000-7000-8000-000000000010','PRODUCTION_RESTORE',
  'schema56-stopchain-schema54-backup',statement_timestamp()-interval '10 seconds',
  statement_timestamp()-interval '5 seconds',60,60,1000,
  'Schema56 stop-chain complete Schema54 restore evidence',
  decode(repeat('a4',32),'hex'),decode(repeat('a5',32),'hex'));
DO $stage$
DECLARE remaining bigint:=1; built integer;
BEGIN
  WHILE remaining>0 LOOP
    SELECT result_staged_domains,result_remaining_domains INTO built,remaining
    FROM infra.stage_restore_manifest_v2_next_v1('56000000-0000-7000-8000-000000000010',24);
    IF built=0 AND remaining>0 THEN RAISE EXCEPTION 'restore staging stalled'; END IF;
  END LOOP;
END
$stage$;
DO $build$
DECLARE remaining bigint:=1; built integer;
BEGIN
  WHILE remaining>0 LOOP
    SELECT result_built,result_remaining INTO built,remaining
    FROM infra.build_restore_manifest_v2_next_v1('56000000-0000-7000-8000-000000000010',1000);
    IF built=0 AND remaining>0 THEN RAISE EXCEPTION 'restore manifest build stalled'; END IF;
  END LOOP;
END
$build$;
SELECT * FROM infra.finalize_restore_manifest_v2_v1('56000000-0000-7000-8000-000000000010');
RESET SESSION AUTHORIZATION;

SET SESSION AUTHORIZATION schema56_stopchain_verifier;
SELECT result_verification_id AS verification_id
FROM infra.verify_restore_manifest_v2_v1(
  '56000000-0000-7000-8000-000000000010',
  decode(repeat('a6',32),'hex'),decode(repeat('a7',32),'hex')) \gset
RESET SESSION AUTHORIZATION;

-- Historical fixture only: the shipped approval function was upgraded from
-- schema 47 to 48 but never advanced to 49..54. Reproduce its exact append and
-- generation transition so the production Schema55 audit, rather than this
-- setup SQL, remains the authority that accepts or rejects the evidence.
SET ROLE w2cpay_table_owner;
DO $historical_approval$
DECLARE
  unresolved bigint;
  unassessed bigint;
  generation_value bigint;
  verification_value uuid;
  reason_value text := 'Schema56 stop-chain independent restore approval';
  evidence_value bytea := decode(repeat('a8',32),'hex');
BEGIN
  SELECT result_unresolved_activation_impacts,result_unassessed_revocations
  INTO unresolved,unassessed FROM infra.restore_activation_clearance_v1();
  IF unresolved<>0 OR unassessed<>0 THEN
    RAISE EXCEPTION 'historical restore fixture is not activation-clear';
  END IF;
  UPDATE infra.runtime_disposition_v1
  SET disposition='LIVE',generation=generation+1,changed_at=statement_timestamp()
  WHERE singleton AND disposition='RESTORE_CANDIDATE'
  RETURNING generation INTO generation_value;
  IF generation_value<>3 THEN
    RAISE EXCEPTION 'historical restore fixture generation is not exact';
  END IF;
  SELECT id INTO STRICT verification_value
  FROM infra.restore_manifest_v2_verifications
  WHERE run_id='56000000-0000-7000-8000-000000000010';
  INSERT INTO infra.restore_manifest_v2_approvals(
    run_id,verification_id,approver_user_id,approver_login_role,reason,
    evidence_sha256,idempotency_key_sha256,request_fingerprint_sha256,
    resulting_generation
  ) VALUES (
    '56000000-0000-7000-8000-000000000010',verification_value,
    '56000000-0000-7000-8000-000000000003','schema56_stopchain_approver',
    reason_value,evidence_value,decode(repeat('a9',32),'hex'),
    public.digest(
      convert_to(
        '56000000-0000-7000-8000-000000000010'::uuid::text ||
        verification_value::text || reason_value,
        'UTF8'
      ) || evidence_value,
      'sha256'
    ),generation_value
  );
END
$historical_approval$;
RESET ROLE;
DROP ROLE schema56_stopchain_marker,schema56_stopchain_verifier,schema56_stopchain_approver;
RESTORE_SQL
psql -X -v ON_ERROR_STOP=1 -U postgres -d "$POSTGRES_DB" \
  -f /workspace/migrations/000055_v28_outbox_binding_repair.up.sql
psql -X -v ON_ERROR_STOP=1 -U postgres -d "$POSTGRES_DB" \
  -c "UPDATE public.schema_migrations SET version=55,dirty=false"
psql -X -v ON_ERROR_STOP=1 -U postgres -d "$POSTGRES_DB" \
  --set=target_database="$POSTGRES_DB" --set=owner_password="$POSTGRES_PASSWORD" <<'SQL'
DO $fixture$
DECLARE role_name text;
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'w2cpay_owner') THEN
    CREATE ROLE w2cpay_owner LOGIN CREATEDB CREATEROLE INHERIT;
  END IF;
  FOREACH role_name IN ARRAY ARRAY[
    'w2cpay_api_login',
    'w2cpay_worker_login',
    'w2cpay_watcher_login',
    'w2cpay_matcher_login',
    'w2cpay_reconciler_login'
  ] LOOP
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = role_name) THEN
      EXECUTE pg_catalog.format('CREATE ROLE %I LOGIN', role_name);
    END IF;
  END LOOP;
END
$fixture$;
-- The current role/ACL candidate atomically self-demotes the migration owner
-- and revokes ACLs owned by the isolated owner roles. PostgreSQL 16 does not
-- permit a non-superuser to ALTER ROLE itself, even with CREATEROLE, so this
-- disposable mechanics gate must retain the same explicit bootstrap-superuser
-- prerequisite as the dedicated role/ACL gate. Production remains blocked
-- until that privilege is moved behind the external administrator boundary.
ALTER ROLE w2cpay_owner LOGIN SUPERUSER CREATEDB CREATEROLE INHERIT
  NOREPLICATION NOBYPASSRLS CONNECTION LIMIT -1 VALID UNTIL 'infinity';
GRANT pg_read_all_settings TO w2cpay_owner
  WITH ADMIN FALSE, INHERIT TRUE, SET TRUE;
DO $admin_memberships$
DECLARE role_name text;
BEGIN
  FOREACH role_name IN ARRAY ARRAY[
    'w2cpay_state_owner', 'w2cpay_table_owner',
    'w2cpay_api', 'w2cpay_worker', 'w2cpay_watcher',
    'w2cpay_finality_attestor',
    'w2cpay_discovery_collector', 'w2cpay_discovery_aggregator',
    'w2cpay_discovery_promoter',
    'w2cpay_discovery_recovery_requester',
    'w2cpay_discovery_recovery_security',
    'w2cpay_discovery_recovery_operations',
    'w2cpay_discovery_recovery_executor',
    'w2cpay_activation_requester',
    'w2cpay_activation_security_reviewer',
    'w2cpay_activation_operations_approver',
    'w2cpay_activation_revoker',
    'w2cpay_activation_impact_assessor',
    'w2cpay_activation_impact_approver',
    'w2cpay_matcher', 'w2cpay_reconciler',
    'w2cpay_api_login', 'w2cpay_worker_login',
    'w2cpay_watcher_login', 'w2cpay_matcher_login',
    'w2cpay_reconciler_login'
  ] LOOP
    EXECUTE pg_catalog.format(
      'GRANT %I TO w2cpay_owner WITH ADMIN TRUE, INHERIT FALSE, SET FALSE',
      role_name
    );
  END LOOP;
END
$admin_memberships$;
SELECT pg_catalog.format(
  'ALTER ROLE w2cpay_owner PASSWORD %L',
  :'owner_password'
) \gexec
SELECT pg_catalog.format(
  'ALTER DATABASE %I OWNER TO w2cpay_owner',
  :'target_database'
) \gexec
ALTER DATABASE postgres OWNER TO w2cpay_owner;
ALTER DATABASE template0 OWNER TO w2cpay_owner;
ALTER DATABASE template1 OWNER TO w2cpay_owner;
GRANT SELECT ON TABLE public.schema_migrations TO w2cpay_owner;
SET ROLE w2cpay_table_owner;
GRANT USAGE ON SCHEMA
  auth, audit, chain, fulfillment, infra,
  merchant, payments, pricing, wallet, webhook
TO w2cpay_owner;
GRANT SELECT ON TABLE
  chain.chain_activation_impact_principals_v1,
  chain.chain_activation_principals_v1,
  chain.chain_activation_revoker_bindings_v1,
  chain.chain_discovery_aggregator_bindings_v3,
  chain.chain_discovery_collector_bindings_v3,
  chain.chain_discovery_promoter_bindings_v1,
  chain.chain_discovery_recovery_principals_v2,
  chain.chain_finality_attestor_principals
TO w2cpay_owner;
RESET ROLE;
SQL
'@
  $migrationResult = Invoke-W2CDocker -TimeoutSeconds 600 -AllowedExitCodes @(0..255) -Arguments @(
    'exec', '--env', "POSTGRES_PASSWORD=$password", '--env', "POSTGRES_DB=$database",
    $postgres, 'sh', '-euc', $migrationScript
  ) -Context 'apply exact Schema55 stop-chain fixture'
  if ($migrationResult.ExitCode -ne 0) {
    throw "stop-chain Schema55 migration failed: $($migrationResult.StdErr)`n$($migrationResult.StdOut)"
  }

  $oidResult = Invoke-W2CDocker -TimeoutSeconds 30 -AllowedExitCodes @(0..255) -Arguments @(
    'exec', '--env', "PGPASSWORD=$password", $postgres,
    'psql', '-X', '-A', '-t', '-v', 'ON_ERROR_STOP=1', '-U', 'w2cpay_owner', '-d', 'postgres',
    '-c', "SELECT oid::bigint FROM pg_catalog.pg_database WHERE datname = '$database'"
  ) -Context 'read exact stop-chain target database OID'
  $databaseOID = $oidResult.StdOut.Trim()
  if ($oidResult.ExitCode -ne 0 -or $databaseOID -notmatch '^[1-9][0-9]*$') {
    throw "stop-chain target identity query failed: $($oidResult.StdErr)`n$($oidResult.StdOut)"
  }

  $testName = New-W2CPayDockerTestResourceName -Run $run -Component 'go'
  $testScript = @'
set -eu
files='internal/platform/migration/schema56_postgres_admin_plane_stop_chain.go internal/platform/migration/schema56_postgres_admin_plane_stop_chain_postgres_integration_test.go internal/platform/migration/schema56_postgres_role_acl_fence_postgres_candidate.go internal/platform/migration/schema56_postgres_role_acl_fence_integration_test.go'
unformatted="$(gofmt -l $files)"
test -z "$unformatted" || { echo "gofmt required: $unformatted" >&2; exit 1; }
go test -v -race -count=1 -timeout=180s -run '^TestSchema56PostgresAdminPlaneStopChainComposerPG16$' ./internal/platform/migration
'@
  $testArguments = @(
    'run', '--rm', '--pull=never', '--name', $testName,
    '--network', $network, '--read-only', '--cap-drop', 'ALL',
    '--security-opt', 'no-new-privileges', '--pids-limit', '256',
    '--memory', '1g', '--cpus', '2',
    '--tmpfs', '/tmp:rw,exec,nosuid,nodev,size=536870912',
    '--mount', $sourceMount,
    '--mount', "type=volume,source=$moduleCache,target=/gomod,readonly",
    '--workdir', '/src', '--user', '65532:65532',
    '--env', 'CGO_ENABLED=1', '--env', 'GOFLAGS=-mod=readonly',
    '--env', 'GOTOOLCHAIN=local', '--env', 'GOMODCACHE=/gomod',
    '--env', 'GOCACHE=/tmp/go-build', '--env', 'HOME=/tmp/home',
    '--env', "W2CPAY_SCHEMA56_STOP_CHAIN_TARGET_DATABASE_URL=postgres://w2cpay_owner:$password@$postgres`:5432/$database`?sslmode=disable",
    '--env', "W2CPAY_SCHEMA56_STOP_CHAIN_HOST_ADMIN_DATABASE_URL=postgres://postgres:$password@$postgres`:5432/$database`?sslmode=disable",
    '--env', "W2CPAY_SCHEMA56_STOP_CHAIN_EXPECTED_DATABASE_NAME=$database",
    '--env', "W2CPAY_SCHEMA56_STOP_CHAIN_EXPECTED_DATABASE_OID=$databaseOID"
  ) + $labels + @($image, 'sh', '-ec', $testScript)
  $testResult = Invoke-W2CDocker -Arguments $testArguments -AllowedExitCodes @(0..255) -TimeoutSeconds 240 -Context 'run destructive stop-chain PG16 race gate'
  if ($testResult.ExitCode -ne 0 -or
      $testResult.StdOut -notmatch 'SCHEMA56_POSTGRES_STOP_CHAIN_DURABLE_STOPPED55_SOURCE_HOLD_PG16_OK\|1' -or
      $testResult.StdOut -notmatch 'SCHEMA56_POSTGRES_STOP_CHAIN_COMPOSER_PG16_RACE_OK\|1') {
    throw "stop-chain PG16 gate failed: $($testResult.StdErr)`n$($testResult.StdOut)"
  }
} catch {
  $bodyError = $_
  Write-Host "STOP_CHAIN_GATE_ERROR_BEGIN`n$($_.Exception.Message)`nSTOP_CHAIN_GATE_ERROR_END"
  if ($postgresStarted -and $null -ne $postgres) {
    try {
      $logs = Invoke-W2CDocker -AllowedExitCodes @(0..255) -TimeoutSeconds 20 -Arguments @('logs', '--tail', '200', $postgres) -Context 'capture bounded stop-chain PostgreSQL diagnostics'
      Write-Host "STOP_CHAIN_POSTGRES_DIAGNOSTICS_BEGIN`n$(($logs.StdOut, $logs.StdErr) -join [Environment]::NewLine)`nSTOP_CHAIN_POSTGRES_DIAGNOSTICS_END"
    } catch {
      Write-Warning "stop-chain PostgreSQL diagnostic capture failed: $($_.Exception.Message)"
    }
  }
} finally {
  try {
    Remove-W2CTestRunResources -Run $run
    Assert-NoW2CTestRunResidue -Run $run
  } catch {
    $cleanupError = $_
  }
}

if ($null -ne $testResult) {
  if ($testResult.StdOut) { Write-Host $testResult.StdOut.TrimEnd() }
  if ($testResult.StdErr) { Write-Host $testResult.StdErr.TrimEnd() }
}
Write-Host "W2CPAY_TEST_RUN_ID=$($run.RunId)"
Write-Host 'DOCKER_RESIDUE=0'
if ($cleanupError) { throw $cleanupError }
if ($bodyError) { throw $bodyError }
Write-Host 'SCHEMA56_POSTGRES_STOP_CHAIN_DURABLE_STOPPED55_SOURCE_HOLD_PG16_OK|1'
Write-Host 'SCHEMA56_POSTGRES_STOP_CHAIN_COMPOSER_PG16_RACE_OK|1'
Write-Host 'H1_STATUS=OPEN'
Write-Host 'SCHEMA_MAX=54'
