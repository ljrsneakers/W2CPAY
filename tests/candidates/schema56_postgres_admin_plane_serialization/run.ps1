$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
Import-Module "$PSScriptRoot/../../docker/W2CPayDockerTestLifecycle.psd1" -Force

$expectedOptIn = 'I_UNDERSTAND_THIS_IS_AN_UNREGISTERED_FAIL_STOPPED_ADMIN_PLANE_CONTRACT'
if ($env:W2CPAY_RUN_SCHEMA56_POSTGRES_ADMIN_PLANE_SERIALIZATION_CANDIDATE -ne $expectedOptIn) {
  throw 'Set W2CPAY_RUN_SCHEMA56_POSTGRES_ADMIN_PLANE_SERIALIZATION_CANDIDATE to the documented exact value.'
}

$root = (Resolve-Path "$PSScriptRoot/../../..").Path
$releaseSource = Get-Content -Raw -LiteralPath (Join-Path $root 'internal/platform/migration/migration.go')
if ($releaseSource -notmatch '(?m)^\s*ReleaseSchemaMax\s+uint\s*=\s*54\s*$') {
  throw 'compiled ReleaseSchemaMax is not exactly 54'
}

$image = 'golang@sha256:1ecb7edf62a0408027bd5729dfd6b1b8766e578e8df93995b225dfd0944eb651'
$postgresImage = 'postgres@sha256:42b8b8b29c8a4e933d88943e5b03001a78794905cf786e6e7634e9f2abd5a0d3'
$run = New-W2CTestRun -NamePrefix 'w2cpay-schema56-admin-plane'
$bodyError = $null
$cleanupError = $null
$downloadResult = $null
$testResult = $null
$pgResult = $null
$fenceResult = $null
$auditPgResult = $null
$m29Result = $null
$postgres = $null
$postgresStarted = $false
$auditPostgres = $null
$auditPostgresStarted = $false
$m29Postgres = $null
$m29PostgresStarted = $false

try {
  Invoke-W2CDocker -Arguments @('image', 'inspect', $image) -Context 'verify pinned admin-plane Go image' | Out-Null
  Invoke-W2CDocker -Arguments @('image', 'inspect', $postgresImage) -Context 'verify pinned classifier PostgreSQL image' | Out-Null
  $labels = @(Get-W2CPayDockerTestLabelArguments -Run $run)
  $moduleCache = New-W2CPayDockerTestResourceName -Run $run -Component 'gomod'
  Invoke-W2CDocker -Arguments (@('volume', 'create') + $labels + @($moduleCache)) -Context 'create admin-plane module cache' | Out-Null

  $sourceMount = "type=bind,source=$root,target=/src,readonly"
  $moduleMount = "type=volume,source=$moduleCache,target=/gomod"
  $downloadName = New-W2CPayDockerTestResourceName -Run $run -Component 'download'
  $downloadArguments = @(
    'run', '--rm', '--pull=never', '--name', $downloadName,
    '--network', 'bridge', '--read-only', '--cap-drop', 'ALL',
    '--security-opt', 'no-new-privileges', '--pids-limit', '256',
    '--memory', '1g', '--cpus', '2',
    '--tmpfs', '/tmp:rw,exec,nosuid,nodev,size=536870912',
    '--mount', $sourceMount, '--mount', $moduleMount,
    '--workdir', '/src',
    '--env', 'GOTOOLCHAIN=local', '--env', 'GOMODCACHE=/gomod',
    '--env', 'GOCACHE=/tmp/go-build', '--env', 'HOME=/tmp/home',
    '--env', 'GOPROXY=https://goproxy.cn,direct'
  ) + $labels + @($image, 'go', 'mod', 'download')
  $downloadResult = Invoke-W2CDocker -Arguments $downloadArguments -AllowedExitCodes @(0..255) -TimeoutSeconds 300 -Context 'download admin-plane Go modules'
  if ($downloadResult.ExitCode -ne 0) {
    throw "admin-plane module download failed: $($downloadResult.StdErr)`n$($downloadResult.StdOut)"
  }

  $testName = New-W2CPayDockerTestResourceName -Run $run -Component 'go'
  $script = @'
set -eu
files='internal/platform/migration/schema56_postgres_admin_plane_serialization.go internal/platform/migration/schema56_postgres_admin_plane_serialization_test.go internal/platform/migration/schema56_postgres_external_admin_plane_lease.go internal/platform/migration/schema56_postgres_external_admin_plane_lease_test.go internal/platform/migration/schema56_postgres_external_admin_plane_credential_hba_executor.go internal/platform/migration/schema56_postgres_external_admin_plane_credential_hba_executor_test.go internal/platform/migration/schema56_postgres_external_admin_plane_provider.go internal/platform/migration/schema56_postgres_external_admin_plane_provider_test.go internal/platform/migration/schema56_postgres_admin_plane_stop_chain.go internal/platform/migration/schema56_postgres_admin_plane_stop_chain_test.go internal/platform/migration/schema56_postgres_admin_plane_stop_chain_contract_test.go internal/platform/migration/schema56_postgres_admin_plane_crash_recovery.go internal/platform/migration/schema56_postgres_admin_plane_crash_recovery_test.go internal/platform/migration/schema56_postgres_admin_plane_crash_recovery_contract_test.go internal/platform/migration/schema56_postgres_admin_plane_crash_codec.go internal/platform/migration/schema56_postgres_admin_plane_crash_codec_test.go internal/platform/migration/schema56_postgres_admin_plane_crash_codec_contract_test.go internal/platform/migration/schema56_postgres_admin_plane_crash_persistence_placement.go internal/platform/migration/schema56_postgres_admin_plane_crash_persistence_placement_test.go internal/platform/migration/schema56_postgres_admin_plane_crash_persistence_placement_contract_test.go internal/platform/migration/schema56_postgres_admin_plane_crash_external_store_atomicity.go internal/platform/migration/schema56_postgres_admin_plane_crash_external_store_atomicity_test.go internal/platform/migration/schema56_postgres_admin_plane_crash_external_store_atomicity_contract_test.go internal/platform/migration/schema56_postgres_admin_plane_crash_bootstrap_timing.go internal/platform/migration/schema56_postgres_admin_plane_crash_bootstrap_timing_test.go internal/platform/migration/schema56_postgres_admin_plane_crash_bootstrap_timing_contract_test.go internal/platform/migration/schema56_postgres_admin_plane_pre_marker_bootstrap_transaction.go internal/platform/migration/schema56_postgres_admin_plane_pre_marker_bootstrap_transaction_test.go internal/platform/migration/schema56_postgres_admin_plane_pre_marker_bootstrap_transaction_contract_test.go internal/platform/migration/schema56_postgres_admin_plane_pre_marker_bootstrap_transaction_integration_test.go internal/platform/migration/schema56_postgres_admin_plane_schema55_audit_contract.go internal/platform/migration/schema56_postgres_admin_plane_schema55_audit_contract_test.go internal/platform/migration/schema56_postgres_admin_plane_schema55_audit_contract_contract_test.go internal/platform/migration/schema56_postgres_admin_plane_schema55_unallocated_authority_audit.go internal/platform/migration/schema56_postgres_admin_plane_schema55_unallocated_authority_audit_test.go internal/platform/migration/schema56_postgres_admin_plane_schema55_unallocated_authority_audit_contract_test.go internal/platform/migration/schema56_postgres_admin_plane_schema55_unallocated_authority_audit_integration_test.go internal/platform/migration/schema56_postgres_admin_plane_schema55_allocation_global_ownership_audit.go internal/platform/migration/schema56_postgres_admin_plane_schema55_allocation_global_ownership_audit_test.go internal/platform/migration/schema56_postgres_admin_plane_schema55_allocation_global_ownership_audit_contract_test.go internal/platform/migration/schema56_postgres_admin_plane_schema55_allocation_global_ownership_audit_integration_test.go internal/platform/migration/schema56_postgres_admin_plane_schema55_competing_split_authority_audit.go internal/platform/migration/schema56_postgres_admin_plane_schema55_competing_split_authority_audit_test.go internal/platform/migration/schema56_postgres_admin_plane_schema55_competing_split_authority_audit_contract_test.go internal/platform/migration/schema56_postgres_admin_plane_schema55_competing_split_authority_audit_integration_test.go internal/platform/migration/schema56_postgres_admin_plane_schema55_invoice_funding_projection_audit.go internal/platform/migration/schema56_postgres_admin_plane_schema55_invoice_funding_projection_audit_test.go internal/platform/migration/schema56_postgres_admin_plane_schema55_invoice_funding_projection_audit_contract_test.go internal/platform/migration/schema56_postgres_admin_plane_schema55_invoice_funding_projection_audit_integration_test.go internal/platform/migration/schema56_postgres_admin_plane_schema55_invoice_history_paid_generation_audit.go internal/platform/migration/schema56_postgres_admin_plane_schema55_invoice_history_paid_generation_audit_test.go internal/platform/migration/schema56_postgres_admin_plane_schema55_invoice_history_paid_generation_audit_contract_test.go internal/platform/migration/schema56_postgres_admin_plane_schema55_invoice_history_paid_generation_audit_integration_test.go internal/platform/migration/schema56_postgres_external_admin_plane_crash_owner.go internal/platform/migration/schema56_postgres_external_admin_plane_crash_owner_test.go internal/platform/migration/schema56_postgres_external_admin_plane_crash_owner_contract_test.go internal/platform/migration/schema56_postgres_admin_plane_authority_classifier.go internal/platform/migration/schema56_postgres_admin_plane_authority_classifier_test.go internal/platform/migration/schema56_postgres_admin_plane_authority_classifier_contract_test.go internal/platform/migration/schema56_postgres_admin_plane_authority_classifier_integration_test.go internal/platform/migration/schema56_postgres_admin_plane_authority_executor.go internal/platform/migration/schema56_postgres_admin_plane_authority_executor_test.go internal/platform/migration/schema56_postgres_admin_plane_authority_policy.go internal/platform/migration/schema56_postgres_admin_plane_authority_policy_test.go internal/platform/migration/schema56_postgres_admin_plane_authority_projector.go internal/platform/migration/schema56_postgres_admin_plane_authority_projector_test.go internal/platform/migration/schema56_postgres_role_acl_fence.go internal/platform/migration/schema56_postgres_role_acl_fence_test.go internal/platform/migration/schema56_postgres_role_acl_fence_integration_test.go internal/platform/migration/schema56_postgres_preflight.go internal/platform/migration/schema56_postgres_preflight_test.go'
files="$files internal/platform/migration/schema56_postgres_admin_plane_schema55_paid_outbox_effect_audit.go internal/platform/migration/schema56_postgres_admin_plane_schema55_paid_outbox_effect_audit_test.go internal/platform/migration/schema56_postgres_admin_plane_schema55_paid_outbox_effect_audit_contract_test.go internal/platform/migration/schema56_postgres_admin_plane_schema55_paid_outbox_effect_audit_integration_test.go"
files="$files internal/platform/migration/schema56_postgres_admin_plane_schema55_m29_manual_review_audit.go internal/platform/migration/schema56_postgres_admin_plane_schema55_m29_manual_review_audit_test.go internal/platform/migration/schema56_postgres_admin_plane_schema55_m29_manual_review_audit_contract_test.go internal/platform/migration/schema56_postgres_admin_plane_schema55_m29_manual_review_audit_integration_test.go"
files="$files internal/platform/migration/schema56_postgres_admin_plane_schema55_fulfillment_hold_ack_audit.go internal/platform/migration/schema56_postgres_admin_plane_schema55_fulfillment_hold_ack_audit_test.go internal/platform/migration/schema56_postgres_admin_plane_schema55_fulfillment_hold_ack_audit_contract_test.go internal/platform/migration/schema56_postgres_admin_plane_schema55_fulfillment_hold_ack_audit_integration_test.go"
files="$files internal/platform/migration/schema56_postgres_admin_plane_schema55_delivery_irreversibility_audit.go internal/platform/migration/schema56_postgres_admin_plane_schema55_delivery_irreversibility_audit_test.go internal/platform/migration/schema56_postgres_admin_plane_schema55_delivery_irreversibility_audit_contract_test.go internal/platform/migration/schema56_postgres_admin_plane_schema55_delivery_irreversibility_audit_integration_test.go"
files="$files internal/platform/migration/schema56_postgres_admin_plane_schema55_immutable_matching_window_audit.go internal/platform/migration/schema56_postgres_admin_plane_schema55_immutable_matching_window_audit_test.go internal/platform/migration/schema56_postgres_admin_plane_schema55_immutable_matching_window_audit_contract_test.go internal/platform/migration/schema56_postgres_admin_plane_schema55_immutable_matching_window_audit_integration_test.go"
files="$files internal/platform/migration/schema56_postgres_admin_plane_schema55_clean_source_catalog_audit.go internal/platform/migration/schema56_postgres_admin_plane_schema55_clean_source_catalog_audit_test.go internal/platform/migration/schema56_postgres_admin_plane_schema55_clean_source_catalog_audit_contract_test.go internal/platform/migration/schema56_postgres_admin_plane_schema55_clean_source_catalog_audit_integration_test.go"
files="$files internal/platform/migration/schema56_postgres_admin_plane_schema55_v2_authoritative_transfer_audit.go internal/platform/migration/schema56_postgres_admin_plane_schema55_v2_authoritative_transfer_audit_test.go internal/platform/migration/schema56_postgres_admin_plane_schema55_v2_authoritative_transfer_audit_contract_test.go internal/platform/migration/schema56_postgres_admin_plane_schema55_v2_authoritative_transfer_audit_integration_test.go"
files="$files internal/platform/migration/schema56_postgres_admin_plane_schema55_v3_authority_audit.go internal/platform/migration/schema56_postgres_admin_plane_schema55_v3_authority_audit_test.go internal/platform/migration/schema56_postgres_admin_plane_schema55_v3_authority_audit_contract_test.go internal/platform/migration/schema56_postgres_admin_plane_schema55_v3_authority_audit_integration_test.go"
files="$files internal/platform/migration/schema56_postgres_admin_plane_schema55_business_fingerprint.go internal/platform/migration/schema56_postgres_admin_plane_schema55_business_fingerprint_test.go internal/platform/migration/schema56_postgres_admin_plane_schema55_business_fingerprint_contract_test.go internal/platform/migration/schema56_postgres_admin_plane_schema55_business_fingerprint_integration_test.go"
files="$files internal/platform/migration/schema56_postgres_admin_plane_schema55_restore_activation_mapping.go internal/platform/migration/schema56_postgres_admin_plane_schema55_restore_activation_mapping_test.go internal/platform/migration/schema56_postgres_admin_plane_schema55_restore_activation_mapping_contract_test.go"
files="$files internal/platform/migration/schema56_postgres_database_connection_fence_postgres_candidate.go internal/platform/migration/schema56_postgres_database_connection_fence_postgres_candidate_test.go internal/platform/migration/schema56_postgres_database_connection_fence_integration_test.go"
files="$files internal/platform/migration/postgres_lock_driver.go internal/platform/migration/postgres_lock_driver_test.go internal/platform/migration/postgres_control_sessions_test.go"
files="$files internal/platform/migration/schema56_postgres_admin_plane_process_death_sql_recovery.go internal/platform/migration/schema56_postgres_admin_plane_process_death_sql_recovery_test.go"
files="$files internal/platform/migration/schema56_postgres_admin_plane_process_death_sql_action_authorization.go internal/platform/migration/schema56_postgres_admin_plane_process_death_sql_action_authorization_test.go internal/platform/migration/schema56_postgres_admin_plane_process_death_sql_action_authorization_contract_test.go"
files="$files internal/platform/migration/schema56_postgres_admin_plane_process_death_sql_action_authorization_provisioning_contract_test.go"
files="$files internal/platform/migration/schema56_postgres_admin_plane_process_death_sql_action_authorization_postgres_store.go internal/platform/migration/schema56_postgres_admin_plane_process_death_sql_action_authorization_postgres_store_test.go internal/platform/migration/schema56_postgres_admin_plane_process_death_sql_action_authorization_postgres_store_contract_test.go"
files="$files internal/platform/migration/schema56_postgres_admin_plane_process_death_sql_action_authorization_postgres_store_integration_test.go"
files="$files internal/platform/migration/schema56_postgres_admin_plane_process_death_sql_action_coordinator.go internal/platform/migration/schema56_postgres_admin_plane_process_death_sql_action_coordinator_test.go internal/platform/migration/schema56_postgres_admin_plane_process_death_sql_action_coordinator_contract_test.go"
files="$files internal/platform/migration/schema56_postgres_admin_plane_process_death_sql_action_executor.go internal/platform/migration/schema56_postgres_admin_plane_process_death_sql_action_executor_test.go internal/platform/migration/schema56_postgres_admin_plane_process_death_sql_action_executor_contract_test.go"
unformatted="$(gofmt -l $files)"
if [ -n "$unformatted" ]; then
  echo "gofmt required: $unformatted" >&2
  exit 1
fi
profile=/tmp/schema56-admin-plane.cover
go test -race -count=1 -run '^(TestSchema56Postgres(AdminPlane|ExternalAdminPlane|RoleACLFence).*|TestSchema56DatabaseConnectionFencePostgres.*|TestSchema56InventoryQueriesBindExactCatalogObjects|TestSchema56ProtectedDrainTimeoutHardClosesPhysicalConnection|TestBoundedPostgresLockDriverCloseHardCutsOffStuckUpstreamCall)$' -covermode=atomic -coverprofile="$profile" ./internal/platform/migration
  for target in schema56_postgres_admin_plane_serialization.go schema56_postgres_external_admin_plane_lease.go schema56_postgres_external_admin_plane_credential_hba_executor.go schema56_postgres_external_admin_plane_provider.go schema56_postgres_admin_plane_stop_chain.go schema56_postgres_admin_plane_crash_recovery.go schema56_postgres_admin_plane_crash_codec.go schema56_postgres_admin_plane_crash_persistence_placement.go schema56_postgres_admin_plane_crash_external_store_atomicity.go schema56_postgres_admin_plane_crash_bootstrap_timing.go schema56_postgres_admin_plane_pre_marker_bootstrap_transaction.go schema56_postgres_admin_plane_schema55_audit_contract.go schema56_postgres_admin_plane_schema55_unallocated_authority_audit.go schema56_postgres_admin_plane_schema55_allocation_global_ownership_audit.go schema56_postgres_admin_plane_schema55_competing_split_authority_audit.go schema56_postgres_admin_plane_schema55_invoice_funding_projection_audit.go schema56_postgres_admin_plane_schema55_invoice_history_paid_generation_audit.go schema56_postgres_admin_plane_schema55_m29_manual_review_audit.go schema56_postgres_admin_plane_schema55_fulfillment_hold_ack_audit.go schema56_postgres_admin_plane_schema55_delivery_irreversibility_audit.go schema56_postgres_admin_plane_schema55_immutable_matching_window_audit.go schema56_postgres_admin_plane_schema55_clean_source_catalog_audit.go schema56_postgres_admin_plane_schema55_v2_authoritative_transfer_audit.go schema56_postgres_admin_plane_schema55_v3_authority_audit.go schema56_postgres_admin_plane_schema55_business_fingerprint.go schema56_postgres_admin_plane_schema55_restore_activation_mapping.go schema56_postgres_external_admin_plane_crash_owner.go schema56_postgres_admin_plane_authority_classifier.go schema56_postgres_admin_plane_authority_executor.go schema56_postgres_admin_plane_authority_policy.go schema56_postgres_admin_plane_authority_projector.go; do
  coverage="$(awk -v target="$target:" '
    NR > 1 && index($1, target) > 0 {
      total += $2
      if ($3 > 0) covered += $2
    }
    END {
      if (total == 0) exit 2
      printf "%.1f", 100 * covered / total
    }
  ' "$profile")"
  printf 'SCHEMA56_POSTGRES_ADMIN_PLANE_FILE_COVERAGE|%s|%s%%\n' "$target" "$coverage"
  awk -v coverage="$coverage" 'BEGIN {
    if (coverage + 0 < 80) exit 1
  }'
done
target=schema56_postgres_admin_plane_schema55_paid_outbox_effect_audit.go
coverage="$(awk -v target="$target:" '
  NR > 1 && index($1, target) > 0 { total += $2; if ($3 > 0) covered += $2 }
  END { if (total == 0) exit 2; printf "%.1f", 100 * covered / total }
' "$profile")"
printf 'SCHEMA56_POSTGRES_ADMIN_PLANE_FILE_COVERAGE|%s|%s%%\n' "$target" "$coverage"
awk -v coverage="$coverage" 'BEGIN { if (coverage + 0 < 80) exit 1 }'
'@
  $testArguments = @(
    'run', '--rm', '--pull=never', '--name', $testName,
    '--network', 'none', '--read-only', '--cap-drop', 'ALL',
    '--security-opt', 'no-new-privileges', '--pids-limit', '256',
    '--memory', '1g', '--cpus', '2',
    '--tmpfs', '/tmp:rw,exec,nosuid,nodev,size=536870912',
    '--mount', $sourceMount,
    '--mount', "type=volume,source=$moduleCache,target=/gomod,readonly",
    '--workdir', '/src', '--user', '65532:65532',
    '--env', 'CGO_ENABLED=1', '--env', 'GOFLAGS=-mod=readonly',
    '--env', 'GOTOOLCHAIN=local', '--env', 'GOMODCACHE=/gomod',
    '--env', 'GOCACHE=/tmp/go-build', '--env', 'HOME=/tmp/home'
  ) + $labels + @($image, 'sh', '-ec', $script)
  $testResult = Invoke-W2CDocker -Arguments $testArguments -AllowedExitCodes @(0..255) -TimeoutSeconds 480 -Context 'run admin-plane candidate tests'
  if ($testResult.ExitCode -ne 0) {
    throw "admin-plane test container failed: $($testResult.StdErr)`n$($testResult.StdOut)"
  }

  $network = New-W2CPayDockerTestResourceName -Run $run -Component 'net'
  $pgVolume = New-W2CPayDockerTestResourceName -Run $run -Component 'pgdata'
  $postgres = New-W2CPayDockerTestResourceName -Run $run -Component 'pg16'
  $password = 'fixture-' + $run.RunId.Substring(0, 16)
  # The sealed connection/admission/drain fixture is intentionally bound to
  # this exact database identity; the container/network/volume remain random
  # run-owned resources.
  $database = 'w2cpay_fence'
  Invoke-W2CDocker -Arguments (@('network', 'create', '--internal') + $labels + @($network)) -Context 'create classifier PostgreSQL network' | Out-Null
  Invoke-W2CDocker -Arguments (@('volume', 'create') + $labels + @($pgVolume)) -Context 'create classifier PostgreSQL data volume' | Out-Null
  Invoke-W2CDocker -TimeoutSeconds 60 -Arguments (@('run', '-d', '--pull=never', '--name', $postgres) + $labels + @(
      '--network', $network,
      '--mount', "type=bind,source=$root,target=/workspace,readonly",
      '--mount', "type=volume,source=$pgVolume,target=/var/lib/postgresql/data",
      '--pids-limit', '256', '--memory', '1g', '--memory-swap', '1g', '--cpus', '2',
      '--env', "POSTGRES_DB=$database", '--env', 'POSTGRES_USER=postgres', '--env', "POSTGRES_PASSWORD=$password",
      '--env', 'POSTGRES_INITDB_ARGS=--no-sync',
      $postgresImage, 'postgres', '-c', 'synchronous_commit=on', '-c', 'fsync=on', '-c', 'full_page_writes=on'
    )) -Context 'start classifier PostgreSQL 16 fixture' | Out-Null
  $postgresStarted = $true
  $ready = $false
  foreach ($attempt in 1..960) {
    $probe = Invoke-W2CDocker -AllowedExitCodes (0..255) -TimeoutSeconds 10 -Arguments @(
      'exec', '--env', "PGPASSWORD=$password", $postgres, 'pg_isready', '-h', '127.0.0.1', '-U', 'postgres', '-d', $database
    ) -Context 'probe classifier PostgreSQL readiness'
    if ($probe.ExitCode -eq 0) { $ready = $true; break }
    Start-Sleep -Milliseconds 250
  }
  if (-not $ready) { throw 'classifier PostgreSQL did not become ready' }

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
psql -X -v ON_ERROR_STOP=1 -U postgres -d "$POSTGRES_DB" <<'SQL'
DO $fixture$
DECLARE role_name text;
BEGIN
  FOREACH role_name IN ARRAY ARRAY[
    'w2cpay_owner',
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
SQL
'@
  $migrationResult = Invoke-W2CDocker -TimeoutSeconds 600 -AllowedExitCodes (0..255) -Arguments @(
    'exec', '--env', "POSTGRES_PASSWORD=$password", '--env', "POSTGRES_DB=$database", $postgres,
    'sh', '-euc', $migrationScript
  ) -Context 'apply exact Schema54 for classifier fixture'
  if ($migrationResult.ExitCode -ne 0) {
    throw "classifier Schema54 migration failed: $($migrationResult.StdErr)`n$($migrationResult.StdOut)"
  }

  $pgName = New-W2CPayDockerTestResourceName -Run $run -Component 'pgtest'
  $pgScript = @'
set -eu
gofmt_output="$(gofmt -l internal/platform/migration/postgres_lock_driver_test.go internal/platform/migration/schema56_postgres_admin_plane_authority_classifier_integration_test.go internal/platform/migration/schema56_postgres_admin_plane_pre_marker_bootstrap_transaction_integration_test.go internal/platform/migration/schema56_postgres_admin_plane_schema55_unallocated_authority_audit_integration_test.go internal/platform/migration/schema56_postgres_admin_plane_schema55_allocation_global_ownership_audit_integration_test.go internal/platform/migration/schema56_postgres_admin_plane_schema55_competing_split_authority_audit_integration_test.go internal/platform/migration/schema56_postgres_admin_plane_schema55_invoice_funding_projection_audit_integration_test.go internal/platform/migration/schema56_postgres_admin_plane_schema55_invoice_history_paid_generation_audit_integration_test.go internal/platform/migration/schema56_postgres_admin_plane_schema55_paid_outbox_effect_audit_integration_test.go internal/platform/migration/schema56_postgres_admin_plane_schema55_m29_manual_review_audit_integration_test.go internal/platform/migration/schema56_postgres_admin_plane_schema55_fulfillment_hold_ack_audit_integration_test.go internal/platform/migration/schema56_postgres_admin_plane_schema55_delivery_irreversibility_audit_integration_test.go internal/platform/migration/schema56_postgres_admin_plane_schema55_immutable_matching_window_audit_integration_test.go internal/platform/migration/schema56_postgres_admin_plane_schema55_clean_source_catalog_audit_integration_test.go internal/platform/migration/schema56_postgres_admin_plane_schema55_v2_authoritative_transfer_audit_integration_test.go internal/platform/migration/schema56_postgres_admin_plane_schema55_v3_authority_audit_integration_test.go internal/platform/migration/schema56_postgres_admin_plane_authority_executor.go internal/platform/migration/schema56_postgres_admin_plane_authority_executor_test.go internal/platform/migration/schema56_postgres_admin_plane_authority_projector.go internal/platform/migration/schema56_postgres_admin_plane_authority_projector_test.go)"
test -z "$gofmt_output" || { echo "gofmt required: $gofmt_output" >&2; exit 1; }
go test -v -race -count=1 -timeout=120s -run '^(TestBoundedPostgresLockDriverHardCutoffPG16|TestSchema56PostgresAdminPlaneAuthorityClassifierPG16LiveCatalog|TestSchema56PostgresAdminPlanePreMarkerBootstrapPG16TransactionMechanics|TestSchema56PostgresAdminPlaneUnallocatedAuthorityAuditPG16QueryABI|TestSchema56PostgresAdminPlaneAllocationOwnershipAuditPG16EmptyABI|TestSchema56PostgresAdminPlaneCompetingSplitAuthorityAuditPG16QueryABI|TestSchema56PostgresAdminPlaneInvoiceFundingProjectionAuditPG16QueryABI|TestSchema56PostgresAdminPlaneInvoiceHistoryPaidGenerationAuditPG16QueryABI|TestSchema56PostgresAdminPlanePaidOutboxEffectAuditPG16QueryABI|TestSchema56PostgresAdminPlaneM29ManualReviewAuditPG16QueryABI|TestSchema56PostgresAdminPlaneFulfillmentHoldACKAuditPG16QueryABI|TestSchema56PostgresAdminPlaneFulfillmentHoldACKAuditPG16PositiveEvidence|TestSchema56PostgresAdminPlaneDeliveryIrreversibilityAuditPG16QueryABI|TestSchema56PostgresAdminPlaneDeliveryIrreversibilityAuditPG16Positive|TestSchema56PostgresAdminPlaneImmutableMatchingWindowAuditPG16QueryABI|TestSchema56PostgresAdminPlaneImmutableMatchingWindowAuditPG16Positive|TestSchema56PostgresAdminPlaneCleanSourceCatalogAuditPG16Clean54Refuses|TestSchema56PostgresAdminPlaneV2AuthoritativeTransferAuditPG16QueryABI|TestSchema56PostgresAdminPlaneV3AuthorityAuditPG16QueryABI)$' ./internal/platform/migration
'@
  $pgArguments = @(
    'run', '--rm', '--pull=never', '--name', $pgName,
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
    '--env', "W2CPAY_SCHEMA56_AUTHORITY_CLASSIFIER_DATABASE_URL=postgres://postgres:$password@$postgres`:5432/$database`?sslmode=disable",
    '--env', "W2CPAY_TEST_MIGRATION_LOCK_DATABASE_URL=postgres://postgres:$password@$postgres`:5432/$database`?sslmode=disable"
  ) + $labels + @($image, 'sh', '-ec', $pgScript)
  $pgResult = Invoke-W2CDocker -Arguments $pgArguments -AllowedExitCodes @(0..255) -TimeoutSeconds 180 -Context 'run live PG16 authority classifier test'
  if ($pgResult.ExitCode -ne 0 -or
      $pgResult.StdOut -notmatch 'SCHEMA56_POSTGRES_MIGRATION_DRIVER_PHYSICAL_CUTOFF_PG16_OK\|1' -or
      $pgResult.StdOut -notmatch 'SCHEMA56_POSTGRES_ADMIN_PLANE_AUTHORITY_CLASSIFIER_PG16_OK\|1' -or
	  $pgResult.StdOut -notmatch 'SCHEMA56_POSTGRES_ADMIN_PLANE_TARGET_DATABASE_OWNER_POLICY_PG16_OK\|1' -or
	  $pgResult.StdOut -notmatch 'SCHEMA56_POSTGRES_ADMIN_PLANE_DATABASE_ACL_GRAPH_POLICY_PG16_OK\|1' -or
	  $pgResult.StdOut -notmatch 'SCHEMA56_POSTGRES_ADMIN_PLANE_EXTENSION_INVENTORY_POLICY_PG16_OK\|1' -or
	  $pgResult.StdOut -notmatch 'SCHEMA56_POSTGRES_ADMIN_PLANE_TABLESPACE_INVENTORY_POLICY_PG16_OK\|1' -or
	  $pgResult.StdOut -notmatch 'SCHEMA56_POSTGRES_ADMIN_PLANE_LANGUAGE_INVENTORY_POLICY_PG16_OK\|1' -or
	  $pgResult.StdOut -notmatch 'SCHEMA56_POSTGRES_ADMIN_PLANE_TYPE_INVENTORY_POLICY_PG16_OK\|1' -or
	  $pgResult.StdOut -notmatch 'SCHEMA56_POSTGRES_ADMIN_PLANE_ROLE_MEMBERSHIP_GRAPH_POLICY_PG16_OK\|1' -or
	  $pgResult.StdOut -notmatch 'SCHEMA56_POSTGRES_ADMIN_PLANE_VIEW_OWNER_GRAPH_POLICY_PG16_OK\|1' -or
	  $pgResult.StdOut -notmatch 'SCHEMA56_POSTGRES_ADMIN_PLANE_VIEW_ACL_GRAPH_POLICY_PG16_OK\|1' -or
	  $pgResult.StdOut -notmatch 'SCHEMA56_POSTGRES_ADMIN_PLANE_DEFAULT_ACL_GRAPH_POLICY_PG16_OK\|1' -or
	  $pgResult.StdOut -notmatch 'SCHEMA56_POSTGRES_ADMIN_PLANE_NONWRITER_ROLE_SETTING_POLICY_PG16_OK\|1' -or
	  $pgResult.StdOut -notmatch 'SCHEMA56_POSTGRES_ADMIN_PLANE_RETAINED_ROLE_ATTRIBUTE_POLICY_PG16_OK\|1' -or
	  $pgResult.StdOut -notmatch 'SCHEMA56_POSTGRES_ADMIN_PLANE_RLS_POLICY_ZERO_PG16_OK\|1' -or
	  $pgResult.StdOut -notmatch 'SCHEMA56_POSTGRES_ADMIN_PLANE_SCHEMA_OWNER_GRAPH_POLICY_PG16_OK\|1' -or
	  $pgResult.StdOut -notmatch 'SCHEMA56_POSTGRES_ADMIN_PLANE_SCHEMA_ACL_GRAPH_POLICY_PG16_OK\|1' -or
	  $pgResult.StdOut -notmatch 'SCHEMA56_POSTGRES_ADMIN_PLANE_CLASSIFIED_ROLE_SETTING_POLICY_PG16_OK\|1' -or
      $pgResult.StdOut -notmatch 'SCHEMA56_POSTGRES_ADMIN_PLANE_OBJECT_CLASSES_PG16_OK\|1' -or
      $pgResult.StdOut -notmatch 'SCHEMA56_POSTGRES_ADMIN_PLANE_LIVE_RELATION_OWNER_POLICY_PG16_OK\|1' -or
      $pgResult.StdOut -notmatch 'SCHEMA56_POSTGRES_ADMIN_PLANE_PROTECTED_FUNCTION_EXECUTION_POLICY_PG16_OK\|1' -or
	  $pgResult.StdOut -notmatch 'SCHEMA56_POSTGRES_ADMIN_PLANE_PROTECTED_FUNCTION_GRAPH_ACL_POLICY_PG16_OK\|1' -or
	  $pgResult.StdOut -notmatch 'SCHEMA56_POSTGRES_ADMIN_PLANE_PROTECTED_FUNCTION_OWNER_GRAPH_POLICY_PG16_OK\|1' -or
	  $pgResult.StdOut -notmatch 'SCHEMA56_POSTGRES_ADMIN_PLANE_PROTECTED_FUNCTION_INVENTORY_POLICY_PG16_OK\|1' -or
	  $pgResult.StdOut -notmatch 'SCHEMA56_POSTGRES_ADMIN_PLANE_APPLICATION_FUNCTION_AUTHORITY_POLICY_PG16_OK\|1' -or
      $pgResult.StdOut -notmatch 'SCHEMA56_POSTGRES_ADMIN_PLANE_PROTECTED_RELATION_ACL_POLICY_PG16_OK\|1' -or
      $pgResult.StdOut -notmatch 'SCHEMA56_POSTGRES_ADMIN_PLANE_APPLICATION_RELATION_ACL_POLICY_PG16_OK\|1' -or
	  $pgResult.StdOut -notmatch 'SCHEMA56_POSTGRES_ADMIN_PLANE_PROTECTED_COLUMN_ACL_POLICY_PG16_OK\|1' -or
	  $pgResult.StdOut -notmatch 'SCHEMA56_POSTGRES_ADMIN_PLANE_APPLICATION_COLUMN_ACL_POLICY_PG16_OK\|1' -or
      $pgResult.StdOut -notmatch 'SCHEMA56_POSTGRES_ADMIN_PLANE_OTHER_DATABASE_SETTING_PG16_OK\|1' -or
	  $pgResult.StdOut -notmatch 'SCHEMA56_POSTGRES_ADMIN_PLANE_STOPPED_GRAPH_PROJECTOR_PG16_OK\|1' -or
	  $pgResult.StdOut -notmatch 'SCHEMA56_POSTGRES_ADMIN_PLANE_RAW_ROWS_CODE_OWNED_POLICY_PG16_OK\|1' -or
	  $pgResult.StdOut -notmatch 'SCHEMA56_POSTGRES_ADMIN_PLANE_PINNED_C1_AUTHORITY_EXECUTOR_PG16_OK\|1' -or
	  $pgResult.StdOut -notmatch 'SCHEMA56_POSTGRES_ADMIN_PLANE_PRE_MARKER_BOOTSTRAP_TRANSACTION_PG16_OK\|1' -or
	  $pgResult.StdOut -notmatch 'SCHEMA56_POSTGRES_ADMIN_PLANE_UNALLOCATED_POSITIVE_AUTHORITY_AUDIT_PG16_OK\|1' -or
	  $pgResult.StdOut -notmatch 'SCHEMA56_POSTGRES_ADMIN_PLANE_ALLOCATION_GLOBAL_OWNERSHIP_AUDIT_PG16_OK\|1' -or
	  $pgResult.StdOut -notmatch 'SCHEMA56_POSTGRES_ADMIN_PLANE_COMPETING_SPLIT_AUTHORITY_AUDIT_PG16_OK\|1' -or
	  $pgResult.StdOut -notmatch 'SCHEMA56_POSTGRES_ADMIN_PLANE_INVOICE_FUNDING_PROJECTION_AUDIT_PG16_OK\|1' -or
	  $pgResult.StdOut -notmatch 'SCHEMA56_POSTGRES_ADMIN_PLANE_INVOICE_HISTORY_PAID_GENERATION_AUDIT_PG16_OK\|1' -or
	  $pgResult.StdOut -notmatch 'SCHEMA56_POSTGRES_ADMIN_PLANE_PAID_OUTBOX_EFFECT_AUDIT_PG16_OK\|1' -or
	  $pgResult.StdOut -notmatch 'SCHEMA56_POSTGRES_ADMIN_PLANE_M29_MANUAL_REVIEW_AUDIT_PG16_OK\|1' -or
	  $pgResult.StdOut -notmatch 'SCHEMA56_POSTGRES_ADMIN_PLANE_FULFILLMENT_HOLD_ACK_AUDIT_PG16_OK\|1' -or
	  $pgResult.StdOut -notmatch 'SCHEMA56_POSTGRES_ADMIN_PLANE_FULFILLMENT_HOLD_ACK_AUDIT_POSITIVE_PG16_OK\|1' -or
	  $pgResult.StdOut -notmatch 'SCHEMA56_POSTGRES_ADMIN_PLANE_DELIVERY_IRREVERSIBILITY_AUDIT_PG16_OK\|1' -or
	  $pgResult.StdOut -notmatch 'SCHEMA56_POSTGRES_ADMIN_PLANE_DELIVERY_IRREVERSIBILITY_AUDIT_POSITIVE_PG16_OK\|1' -or
	  $pgResult.StdOut -notmatch 'SCHEMA56_POSTGRES_ADMIN_PLANE_IMMUTABLE_MATCHING_WINDOW_AUDIT_PG16_OK\|1' -or
	  $pgResult.StdOut -notmatch 'SCHEMA56_POSTGRES_ADMIN_PLANE_IMMUTABLE_MATCHING_WINDOW_AUDIT_POSITIVE_PG16_OK\|1' -or
	  $pgResult.StdOut -notmatch 'SCHEMA56_POSTGRES_ADMIN_PLANE_CLEAN_SOURCE_CATALOG_AUDIT_CLEAN54_REFUSAL_PG16_OK\|1' -or
	  $pgResult.StdOut -notmatch 'SCHEMA56_POSTGRES_ADMIN_PLANE_V2_AUTHORITATIVE_TRANSFER_AUDIT_PG16_OK\|1' -or
	  $pgResult.StdOut -notmatch 'SCHEMA56_POSTGRES_ADMIN_PLANE_V3_AUTHORITY_AUDIT_PG16_OK\|1') {
    throw "live PG16 classifier test failed: $($pgResult.StdErr)`n$($pgResult.StdOut)"
  }

  # Reuse the suite-owned PostgreSQL fixture, but reset it only after every
  # clean54 classifier case has completed. The fence test is destructive and
  # therefore runs last against this database: it advances only the disposable
  # marker to clean55, aligns database/login ownership, and leaves admission
  # durably disabled.
  $fenceOwnerPassword = 'owner-' + $run.RunId.Substring(0, 16)
  $fenceResetScript = @'
set -eu
export PGPASSWORD="$POSTGRES_PASSWORD"
psql -X -v ON_ERROR_STOP=1 -U postgres -d postgres \
  -v target_database="$POSTGRES_DB" -v owner_password="$OWNER_PASSWORD" <<'SQL'
ALTER ROLE w2cpay_owner PASSWORD :'owner_password';
ALTER DATABASE :"target_database" OWNER TO w2cpay_owner;
SQL
psql -X -v ON_ERROR_STOP=1 -U postgres -d "$POSTGRES_DB" \
  -c 'UPDATE public.schema_migrations SET version=55,dirty=false; ALTER TABLE public.schema_migrations OWNER TO w2cpay_owner'
'@
  $fenceResetResult = Invoke-W2CDocker -TimeoutSeconds 60 -AllowedExitCodes (0..255) -Arguments @(
    'exec', '--env', "POSTGRES_PASSWORD=$password", '--env', "POSTGRES_DB=$database",
    '--env', "OWNER_PASSWORD=$fenceOwnerPassword", $postgres, 'sh', '-euc', $fenceResetScript
  ) -Context 'reset classifier fixture to dedicated clean55 connection-fence state'
  if ($fenceResetResult.ExitCode -ne 0) {
    throw "connection-fence fixture reset failed: $($fenceResetResult.StdErr)`n$($fenceResetResult.StdOut)"
  }
  $fenceOIDResult = Invoke-W2CDocker -TimeoutSeconds 30 -AllowedExitCodes (0..255) -Arguments @(
    'exec', '--env', "PGPASSWORD=$password", $postgres,
    'psql', '-X', '-A', '-t', '-v', 'ON_ERROR_STOP=1', '-U', 'postgres', '-d', 'postgres',
    '-c', "SELECT oid::bigint FROM pg_catalog.pg_database WHERE datname = '$database'"
  ) -Context 'read exact disposable connection-fence database OID'
  $fenceDatabaseOID = $fenceOIDResult.StdOut.Trim()
  if ($fenceOIDResult.ExitCode -ne 0 -or $fenceDatabaseOID -notmatch '^[1-9][0-9]*$') {
    throw "connection-fence database identity query failed: $($fenceOIDResult.StdErr)`n$($fenceOIDResult.StdOut)"
  }

  $fenceName = New-W2CPayDockerTestResourceName -Run $run -Component 'fence'
  $fenceScript = @'
set -eu
gofmt_output="$(gofmt -l internal/platform/migration/schema56_postgres_database_connection_fence_postgres_candidate.go internal/platform/migration/schema56_postgres_database_connection_fence_postgres_candidate_test.go internal/platform/migration/schema56_postgres_database_connection_fence_integration_test.go)"
test -z "$gofmt_output" || { echo "gofmt required: $gofmt_output" >&2; exit 1; }
go test -v -race -count=1 -timeout=90s -run '^TestSchema56DatabaseConnectionFencePG16Integration$' ./internal/platform/migration
'@
  $fenceArguments = @(
    'run', '--rm', '--pull=never', '--name', $fenceName,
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
    '--env', "W2CPAY_SCHEMA56_FENCE_TARGET_DATABASE_URL=postgres://w2cpay_owner:$fenceOwnerPassword@$postgres`:5432/$database`?sslmode=disable",
    '--env', "W2CPAY_SCHEMA56_FENCE_CONTROL_DATABASE_URL=postgres://w2cpay_owner:$fenceOwnerPassword@$postgres`:5432/postgres`?sslmode=disable",
    '--env', "W2CPAY_SCHEMA56_FENCE_EXPECTED_DATABASE_NAME=$database",
    '--env', "W2CPAY_SCHEMA56_FENCE_EXPECTED_DATABASE_OID=$fenceDatabaseOID"
  ) + $labels + @($image, 'sh', '-ec', $fenceScript)
  $fenceResult = Invoke-W2CDocker -Arguments $fenceArguments -AllowedExitCodes @(0..255) -TimeoutSeconds 120 -Context 'run destructive connection-fence adapter test last'
  if ($fenceResult.ExitCode -ne 0 -or
      $fenceResult.StdOut -notmatch 'SCHEMA56_DATABASE_CONNECTION_FENCE_POSTGRES_ADAPTER_PG16_RACE_OK\|1') {
    throw "live PG16 connection-fence adapter test failed: $($fenceResult.StdErr)`n$($fenceResult.StdOut)"
  }

  # SQL031 is a committed V28 fixture whose exact matcher assumptions are
  # intentionally rejected by later migrations. Use a separately owned PG16
  # cluster migrated to exact V29, which is the migration-isolation boundary
  # required for a real positive V29 reconciliation witness.
  $m29Database = 'w2cpay_m29_audit'
  $m29PostgresVolume = New-W2CPayDockerTestResourceName -Run $run -Component 'm29pgdata'
  $m29Postgres = New-W2CPayDockerTestResourceName -Run $run -Component 'm29pg16'
  Invoke-W2CDocker -Arguments (@('volume', 'create') + $labels + @($m29PostgresVolume)) -Context 'create M29 PostgreSQL data volume' | Out-Null
  Invoke-W2CDocker -TimeoutSeconds 60 -Arguments (@('run', '-d', '--pull=never', '--name', $m29Postgres) + $labels + @(
      '--network', $network,
      '--mount', "type=bind,source=$root,target=/workspace,readonly",
      '--mount', "type=volume,source=$m29PostgresVolume,target=/var/lib/postgresql/data",
      '--pids-limit', '256', '--memory', '1g', '--memory-swap', '1g', '--cpus', '2',
      '--env', "POSTGRES_DB=$m29Database", '--env', 'POSTGRES_USER=postgres', '--env', "POSTGRES_PASSWORD=$password",
      '--env', 'POSTGRES_INITDB_ARGS=--no-sync',
      $postgresImage, 'postgres', '-c', 'synchronous_commit=on', '-c', 'fsync=on', '-c', 'full_page_writes=on'
    )) -Context 'start exact V29 PostgreSQL 16 fixture' | Out-Null
  $m29PostgresStarted = $true
  $m29Ready = $false
  foreach ($attempt in 1..960) {
    $m29Probe = Invoke-W2CDocker -AllowedExitCodes (0..255) -TimeoutSeconds 10 -Arguments @(
      'exec', '--env', "PGPASSWORD=$password", $m29Postgres,
      'pg_isready', '-h', '127.0.0.1', '-U', 'postgres', '-d', $m29Database
    ) -Context 'probe exact V29 PostgreSQL readiness'
    if ($m29Probe.ExitCode -eq 0) { $m29Ready = $true; break }
    Start-Sleep -Milliseconds 250
  }
  if (-not $m29Ready) { throw 'exact V29 PostgreSQL did not become ready' }
  $m29MigrationScript = @'
set -eu
export PGPASSWORD="$POSTGRES_PASSWORD"
psql -X -v ON_ERROR_STOP=1 -U postgres -d "$M29_DATABASE" -c "CREATE TABLE public.schema_migrations(version bigint NOT NULL,dirty boolean NOT NULL);INSERT INTO public.schema_migrations VALUES(0,false);"
for f in /workspace/migrations/*.up.sql; do
  b="${f##*/}"; v="${b%%_*}"
  if [ "$v" -gt 29 ]; then continue; fi
  psql -X -v ON_ERROR_STOP=1 -U postgres -d "$M29_DATABASE" -f "$f"
  psql -X -v ON_ERROR_STOP=1 -U postgres -d "$M29_DATABASE" -c "UPDATE public.schema_migrations SET version=$v,dirty=false"
done
psql -X -A -t -q -v ON_ERROR_STOP=1 -U postgres -d "$M29_DATABASE" -f /workspace/tests/sql/031_finalized_payment_matcher_security.sql
psql -X -A -t -q -v ON_ERROR_STOP=1 -U postgres -d "$M29_DATABASE" -f /workspace/tests/sql/034_paid_payment_reconciliation_security.sql
'@
  $m29FixtureResult = Invoke-W2CDocker -TimeoutSeconds 600 -AllowedExitCodes (0..255) -Arguments @(
    'exec', '--env', "POSTGRES_PASSWORD=$password", '--env', "M29_DATABASE=$m29Database",
    $m29Postgres, 'sh', '-euc', $m29MigrationScript
  ) -Context 'apply exact V29 and committed V28 fixture for M29 audit'
  if ($m29FixtureResult.ExitCode -ne 0 -or
      $m29FixtureResult.StdOut -notmatch 'v28 finalized Matcher security passed' -or
      $m29FixtureResult.StdOut -notmatch 'v29 paid payment reconciliation security passed') {
    throw "M29 positive fixture failed: $($m29FixtureResult.StdErr)`n$($m29FixtureResult.StdOut)"
  }
  $m29Name = New-W2CPayDockerTestResourceName -Run $run -Component 'm29audit'
  $m29Script = @'
set -eu
gofmt_output="$(gofmt -l internal/platform/migration/schema56_postgres_admin_plane_schema55_m29_manual_review_audit.go internal/platform/migration/schema56_postgres_admin_plane_schema55_m29_manual_review_audit_integration_test.go)"
test -z "$gofmt_output" || { echo "gofmt required: $gofmt_output" >&2; exit 1; }
go test -v -race -count=1 -timeout=60s -run '^TestSchema56PostgresAdminPlaneM29ManualReviewAuditPG16Positive$' ./internal/platform/migration
'@
  $m29Arguments = @(
    'run', '--rm', '--pull=never', '--name', $m29Name,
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
    '--env', "W2CPAY_SCHEMA56_M29_DATABASE_URL=postgres://postgres:$password@$m29Postgres`:5432/$m29Database`?sslmode=disable"
  ) + $labels + @($image, 'sh', '-ec', $m29Script)
  $m29Result = Invoke-W2CDocker -Arguments $m29Arguments -AllowedExitCodes @(0..255) -TimeoutSeconds 120 -Context 'run positive M29 authority audit test'
  if ($m29Result.ExitCode -ne 0 -or
      $m29Result.StdOut -notmatch 'SCHEMA56_POSTGRES_ADMIN_PLANE_M29_MANUAL_REVIEW_AUDIT_POSITIVE_PG16_OK\|1') {
    throw "positive M29 authority audit failed: $($m29Result.StdErr)`n$($m29Result.StdOut)"
  }

  # SQL088 requires exact clean Schema55 and performs committed fixture writes.
  # Migrations create cluster-global roles, so a second database in the
  # classifier cluster is not isolated. This migration-specific scenario uses
  # a second random, run-owned PostgreSQL fixture and explicit data volume.
  $auditDatabase = 'w2cpay_m56_g2'
  $auditCleanDatabase = 'w2cpay_m56_g2_clean'
  $auditPostgresVolume = New-W2CPayDockerTestResourceName -Run $run -Component 'auditpgdata'
  $auditPostgres = New-W2CPayDockerTestResourceName -Run $run -Component 'auditpg16'
  Invoke-W2CDocker -Arguments (@('volume', 'create') + $labels + @($auditPostgresVolume)) -Context 'create SQL088 PostgreSQL data volume' | Out-Null
  Invoke-W2CDocker -TimeoutSeconds 60 -Arguments (@('run', '-d', '--pull=never', '--name', $auditPostgres) + $labels + @(
      '--network', $network,
      '--mount', "type=bind,source=$root,target=/workspace,readonly",
      '--mount', "type=volume,source=$auditPostgresVolume,target=/var/lib/postgresql/data",
      '--pids-limit', '256', '--memory', '1g', '--memory-swap', '1g', '--cpus', '2',
      '--env', "POSTGRES_DB=$auditDatabase", '--env', 'POSTGRES_USER=postgres', '--env', "POSTGRES_PASSWORD=$password",
      '--env', 'POSTGRES_INITDB_ARGS=--no-sync',
      $postgresImage, 'postgres', '-c', 'synchronous_commit=on', '-c', 'fsync=on', '-c', 'full_page_writes=on'
    )) -Context 'start SQL088 PostgreSQL 16 fixture' | Out-Null
  $auditPostgresStarted = $true
  $auditReady = $false
  foreach ($attempt in 1..960) {
    $auditProbe = Invoke-W2CDocker -AllowedExitCodes (0..255) -TimeoutSeconds 10 -Arguments @(
      'exec', '--env', "PGPASSWORD=$password", $auditPostgres,
      'pg_isready', '-h', '127.0.0.1', '-U', 'postgres', '-d', $auditDatabase
    ) -Context 'probe SQL088 PostgreSQL readiness'
    if ($auditProbe.ExitCode -eq 0) { $auditReady = $true; break }
    Start-Sleep -Milliseconds 250
  }
  if (-not $auditReady) { throw 'SQL088 PostgreSQL did not become ready' }
  $auditMigrationScript = @'
set -eu
export PGPASSWORD="$POSTGRES_PASSWORD"
psql -X -v ON_ERROR_STOP=1 -U postgres -d "$AUDIT_DATABASE" -c "CREATE TABLE public.schema_migrations(version bigint NOT NULL,dirty boolean NOT NULL);INSERT INTO public.schema_migrations VALUES(0,false);"
for f in /workspace/migrations/*.up.sql; do
  b="${f##*/}"; v="${b%%_*}"
  if [ "$v" -gt 55 ]; then continue; fi
  psql -X -v ON_ERROR_STOP=1 -U postgres -d "$AUDIT_DATABASE" -f "$f"
  psql -X -v ON_ERROR_STOP=1 -U postgres -d "$AUDIT_DATABASE" -c "UPDATE public.schema_migrations SET version=$v,dirty=false"
done
psql -X -v ON_ERROR_STOP=1 -U postgres -d postgres -c "CREATE DATABASE $AUDIT_CLEAN_DATABASE TEMPLATE $AUDIT_DATABASE"
psql -X -v ON_ERROR_STOP=1 -U postgres -d postgres -c "COMMENT ON DATABASE $AUDIT_DATABASE IS 'w2cpay-m56-g2-disposable:$W2CPAY_TEST_RUN_ID'"
psql -X -v ON_ERROR_STOP=1 -U postgres -d postgres -c "COMMENT ON DATABASE $AUDIT_CLEAN_DATABASE IS 'w2cpay-m56-g2-clean-disposable:$W2CPAY_TEST_RUN_ID'"
'@
  $auditMigrationResult = Invoke-W2CDocker -TimeoutSeconds 600 -AllowedExitCodes (0..255) -Arguments @(
    'exec', '--env', "POSTGRES_PASSWORD=$password", '--env', "AUDIT_DATABASE=$auditDatabase",
    '--env', "AUDIT_CLEAN_DATABASE=$auditCleanDatabase",
    '--env', "W2CPAY_TEST_RUN_ID=$($run.RunId)", $auditPostgres, 'sh', '-euc', $auditMigrationScript
  ) -Context 'apply exact Schema55 for SQL088 audit fixture'
  if ($auditMigrationResult.ExitCode -ne 0) {
    throw "SQL088 Schema55 migration failed: $($auditMigrationResult.StdErr)`n$($auditMigrationResult.StdOut)"
  }
  $sql088Result = Invoke-W2CDocker -TimeoutSeconds 360 -AllowedExitCodes (0..255) -Arguments @(
    'exec', '--env', "PGPASSWORD=$password", $auditPostgres,
    'psql', '-X', '-A', '-t', '-q', '-v', 'ON_ERROR_STOP=1',
    '-v', "m56_g2_run_id=$($run.RunId)", '-h', '127.0.0.1', '-U', 'postgres',
    '-d', $auditDatabase, '-f', '/workspace/tests/sql/088_m56_g2_v28_outbox_binding_repair_commit.sql'
  ) -Context 'load committed SQL088 audit fixture'
  $normalizedSQL088Error = $sql088Result.StdErr.Replace("`r`n", "`n").TrimEnd("`n")
  $expectedSQL088Error = @(
    'psql:/workspace/tests/sql/049_production_activation_attestation.sql:39: ERROR:  activation attestation is absent, stale, revoked, or mismatched',
    'CONTEXT:  PL/pgSQL function verify_production_activation_v1(uuid,bytea,bytea) line 14 at RAISE'
  ) -join "`n"
  if ($sql088Result.ExitCode -ne 0 -or
      $sql088Result.StdOut -notmatch 'M56_G2_RESULT\|\{"abi":"schema55_v28_outbox_funding_binding_repair_commit_v3"' -or
      $normalizedSQL088Error -cne $expectedSQL088Error) {
    throw "committed SQL088 fixture failed: $($sql088Result.StdErr)`n$($sql088Result.StdOut)"
  }

  $auditPgName = New-W2CPayDockerTestResourceName -Run $run -Component 'auditpg'
  $auditPgScript = @'
set -eu
gofmt_output="$(gofmt -l internal/platform/migration/schema56_postgres_admin_plane_schema55_unallocated_authority_audit.go internal/platform/migration/schema56_postgres_admin_plane_schema55_unallocated_authority_audit_integration_test.go internal/platform/migration/schema56_postgres_admin_plane_schema55_allocation_global_ownership_audit.go internal/platform/migration/schema56_postgres_admin_plane_schema55_allocation_global_ownership_audit_integration_test.go internal/platform/migration/schema56_postgres_admin_plane_schema55_competing_split_authority_audit.go internal/platform/migration/schema56_postgres_admin_plane_schema55_competing_split_authority_audit_integration_test.go internal/platform/migration/schema56_postgres_admin_plane_schema55_invoice_funding_projection_audit.go internal/platform/migration/schema56_postgres_admin_plane_schema55_invoice_funding_projection_audit_integration_test.go internal/platform/migration/schema56_postgres_admin_plane_schema55_invoice_history_paid_generation_audit.go internal/platform/migration/schema56_postgres_admin_plane_schema55_invoice_history_paid_generation_audit_integration_test.go internal/platform/migration/schema56_postgres_admin_plane_schema55_paid_outbox_effect_audit.go internal/platform/migration/schema56_postgres_admin_plane_schema55_paid_outbox_effect_audit_integration_test.go internal/platform/migration/schema56_postgres_admin_plane_schema55_m29_manual_review_audit.go internal/platform/migration/schema56_postgres_admin_plane_schema55_m29_manual_review_audit_integration_test.go internal/platform/migration/schema56_postgres_admin_plane_schema55_fulfillment_hold_ack_audit.go internal/platform/migration/schema56_postgres_admin_plane_schema55_fulfillment_hold_ack_audit_integration_test.go internal/platform/migration/schema56_postgres_admin_plane_schema55_delivery_irreversibility_audit.go internal/platform/migration/schema56_postgres_admin_plane_schema55_delivery_irreversibility_audit_integration_test.go internal/platform/migration/schema56_postgres_admin_plane_schema55_immutable_matching_window_audit.go internal/platform/migration/schema56_postgres_admin_plane_schema55_immutable_matching_window_audit_integration_test.go internal/platform/migration/schema56_postgres_admin_plane_schema55_clean_source_catalog_audit.go internal/platform/migration/schema56_postgres_admin_plane_schema55_clean_source_catalog_audit_integration_test.go internal/platform/migration/schema56_postgres_admin_plane_schema55_v2_authoritative_transfer_audit.go internal/platform/migration/schema56_postgres_admin_plane_schema55_v2_authoritative_transfer_audit_integration_test.go internal/platform/migration/schema56_postgres_admin_plane_schema55_v3_authority_audit.go internal/platform/migration/schema56_postgres_admin_plane_schema55_v3_authority_audit_integration_test.go internal/platform/migration/schema56_postgres_admin_plane_schema55_business_fingerprint.go internal/platform/migration/schema56_postgres_admin_plane_schema55_business_fingerprint_integration_test.go)"
test -z "$gofmt_output" || { echo "gofmt required: $gofmt_output" >&2; exit 1; }
go test -v -race -count=1 -timeout=90s -run '^TestSchema56PostgresAdminPlane(UnallocatedAuthorityAuditPG16SQL088CommittedV3|AllocationOwnershipAuditPG16SQL088CommittedV1|CompetingSplitAuthorityAuditPG16SQL088Committed|InvoiceFundingProjectionAuditPG16SQL088Committed|InvoiceHistoryPaidGenerationAuditPG16SQL088Committed|PaidOutboxEffectAuditPG16SQL088Committed|M29ManualReviewAuditPG16SQL088Empty|FulfillmentHoldACKAuditPG16SQL088Committed|DeliveryIrreversibilityAuditPG16SQL088Committed|ImmutableMatchingWindowAuditPG16SQL088Committed|CleanSourceCatalogAuditPG16SQL088Committed|V2AuthoritativeTransferAuditPG16SQL088Committed|V3AuthorityAuditPG16SQL088Committed|Schema55BusinessFingerprintPG16CleanSchema55|Schema55BusinessFingerprintPG16SQL088Refuses)$' ./internal/platform/migration
'@
  $auditPgArguments = @(
    'run', '--rm', '--pull=never', '--name', $auditPgName,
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
    '--env', "W2CPAY_SCHEMA56_SQL088_DATABASE_URL=postgres://postgres:$password@$auditPostgres`:5432/$auditDatabase`?sslmode=disable",
    '--env', "W2CPAY_SCHEMA56_SCHEMA55_CLEAN_DATABASE_URL=postgres://postgres:$password@$auditPostgres`:5432/$auditCleanDatabase`?sslmode=disable"
  ) + $labels + @($image, 'sh', '-ec', $auditPgScript)
  # The inner Go gate keeps its 90s test deadline. Allow additional bounded
  # time here for a cold race-enabled compile on Docker Desktop before that
  # deadline starts producing test output.
  $auditPgResult = Invoke-W2CDocker -Arguments $auditPgArguments -AllowedExitCodes @(0..255) -TimeoutSeconds 240 -Context 'run committed SQL088 authority audit test'
  if ($auditPgResult.ExitCode -ne 0 -or
      $auditPgResult.StdOut -notmatch 'SCHEMA56_POSTGRES_ADMIN_PLANE_UNALLOCATED_POSITIVE_AUTHORITY_AUDIT_SQL088_PG16_OK\|1' -or
      $auditPgResult.StdOut -notmatch 'SCHEMA56_POSTGRES_ADMIN_PLANE_ALLOCATION_GLOBAL_OWNERSHIP_AUDIT_SQL088_PG16_OK\|1' -or
      $auditPgResult.StdOut -notmatch 'SCHEMA56_POSTGRES_ADMIN_PLANE_COMPETING_SPLIT_AUTHORITY_AUDIT_SQL088_PG16_OK\|1' -or
      $auditPgResult.StdOut -notmatch 'SCHEMA56_POSTGRES_ADMIN_PLANE_INVOICE_FUNDING_PROJECTION_AUDIT_SQL088_PG16_OK\|1' -or
      $auditPgResult.StdOut -notmatch 'SCHEMA56_POSTGRES_ADMIN_PLANE_INVOICE_HISTORY_PAID_GENERATION_AUDIT_SQL088_PG16_OK\|1' -or
	  $auditPgResult.StdOut -notmatch 'SCHEMA56_POSTGRES_ADMIN_PLANE_PAID_OUTBOX_EFFECT_AUDIT_SQL088_PG16_OK\|1' -or
	  $auditPgResult.StdOut -notmatch 'SCHEMA56_POSTGRES_ADMIN_PLANE_M29_MANUAL_REVIEW_AUDIT_SQL088_EMPTY_PG16_OK\|1' -or
	  $auditPgResult.StdOut -notmatch 'SCHEMA56_POSTGRES_ADMIN_PLANE_FULFILLMENT_HOLD_ACK_AUDIT_SQL088_PG16_OK\|1' -or
	  $auditPgResult.StdOut -notmatch 'SCHEMA56_POSTGRES_ADMIN_PLANE_DELIVERY_IRREVERSIBILITY_AUDIT_SQL088_PG16_OK\|1' -or
	  $auditPgResult.StdOut -notmatch 'SCHEMA56_POSTGRES_ADMIN_PLANE_IMMUTABLE_MATCHING_WINDOW_AUDIT_SQL088_PG16_OK\|1' -or
	  $auditPgResult.StdOut -notmatch 'SCHEMA56_POSTGRES_ADMIN_PLANE_CLEAN_SOURCE_CATALOG_AUDIT_SQL088_PG16_OK\|1' -or
	  $auditPgResult.StdOut -notmatch 'SCHEMA56_POSTGRES_ADMIN_PLANE_V2_AUTHORITATIVE_TRANSFER_AUDIT_SQL088_PG16_OK\|1' -or
	  $auditPgResult.StdOut -notmatch 'SCHEMA56_POSTGRES_ADMIN_PLANE_V3_AUTHORITY_AUDIT_SQL088_PG16_OK\|1' -or
	  $auditPgResult.StdOut -notmatch 'SCHEMA56_POSTGRES_ADMIN_PLANE_SCHEMA55_BUSINESS_FINGERPRINT_CLEAN_PG16_OK\|1' -or
	  $auditPgResult.StdOut -notmatch 'SCHEMA56_POSTGRES_ADMIN_PLANE_SCHEMA55_BUSINESS_FINGERPRINT_SQL088_REFUSAL_PG16_OK\|1') {
    throw "committed SQL088 authority audit test failed: $($auditPgResult.StdErr)`n$($auditPgResult.StdOut)"
  }
} catch {
  $bodyError = $_
  if ($postgresStarted -and $null -ne $postgres) {
    try {
      $logs = Invoke-W2CDocker -AllowedExitCodes (0..255) -TimeoutSeconds 20 -Arguments @('logs', '--tail', '200', $postgres) -Context 'capture bounded classifier PostgreSQL diagnostics'
      Write-Error -ErrorAction Continue (($logs.StdOut, $logs.StdErr) -join [Environment]::NewLine)
    } catch {
      Write-Error -ErrorAction Continue "classifier PostgreSQL diagnostic capture failed: $($_.Exception.Message)"
    }
  }
  if ($auditPostgresStarted -and $null -ne $auditPostgres) {
    try {
      $logs = Invoke-W2CDocker -AllowedExitCodes (0..255) -TimeoutSeconds 20 -Arguments @('logs', '--tail', '200', $auditPostgres) -Context 'capture bounded SQL088 PostgreSQL diagnostics'
      Write-Error -ErrorAction Continue (($logs.StdOut, $logs.StdErr) -join [Environment]::NewLine)
    } catch {
      Write-Error -ErrorAction Continue "SQL088 PostgreSQL diagnostic capture failed: $($_.Exception.Message)"
    }
  }
  if ($m29PostgresStarted -and $null -ne $m29Postgres) {
    try {
      $logs = Invoke-W2CDocker -AllowedExitCodes (0..255) -TimeoutSeconds 20 -Arguments @('logs', '--tail', '200', $m29Postgres) -Context 'capture bounded M29 PostgreSQL diagnostics'
      Write-Error -ErrorAction Continue (($logs.StdOut, $logs.StdErr) -join [Environment]::NewLine)
    } catch {
      Write-Error -ErrorAction Continue "M29 PostgreSQL diagnostic capture failed: $($_.Exception.Message)"
    }
  }
} finally {
  try {
    Remove-W2CTestRunResources -Run $run
    Assert-NoW2CTestRunResidue -Run $run
  } catch {
    $cleanupError = $_
  }
  if ($null -eq $bodyError -and $null -ne $testResult) {
    [Console]::Out.Write($testResult.StdOut)
  }
  if ($null -eq $bodyError -and $null -ne $pgResult) {
    [Console]::Out.Write($pgResult.StdOut)
  }
  if ($null -eq $bodyError -and $null -ne $fenceResult) {
    [Console]::Out.Write($fenceResult.StdOut)
  }
  if ($null -eq $bodyError -and $null -ne $auditPgResult) {
    [Console]::Out.Write($auditPgResult.StdOut)
  }
  if ($null -eq $bodyError -and $null -ne $m29Result) {
    [Console]::Out.Write($m29Result.StdOut)
  }
  Write-Host "W2CPAY_TEST_RUN_ID=$($run.RunId)"
  if ($null -eq $cleanupError) {
    Write-Host 'DOCKER_RESIDUE=0'
  } else {
    Write-Host 'DOCKER_RESIDUE=NONZERO_OR_UNKNOWN'
  }
}

if ($null -ne $bodyError) { throw $bodyError }
if ($null -ne $cleanupError) { throw $cleanupError }
Write-Host 'SCHEMA56_POSTGRES_ADMIN_PLANE_SERIALIZATION_CANDIDATE_OK|1'
Write-Host 'SCHEMA56_POSTGRES_ADMIN_PLANE_AUTHORITY_CLASSIFIER_CANDIDATE_OK|1'
Write-Host 'SCHEMA56_POSTGRES_ADMIN_PLANE_POLICY_MANIFEST_OK|1'
Write-Host 'SCHEMA56_POSTGRES_ADMIN_PLANE_ROLE_CLASSIFICATION_OK|1'
Write-Host 'SCHEMA56_POSTGRES_ADMIN_PLANE_QUERY_ROW_POLICY_OK|1'
Write-Host 'SCHEMA56_POSTGRES_ADMIN_PLANE_DATABASE_ADMISSION_POLICY_OK|1'
Write-Host 'SCHEMA56_POSTGRES_ADMIN_PLANE_TARGET_DATABASE_OWNER_POLICY_OK|1'
Write-Host 'SCHEMA56_POSTGRES_ADMIN_PLANE_TARGET_DATABASE_OWNER_POLICY_PG16_OK|1'
Write-Host 'SCHEMA56_POSTGRES_ADMIN_PLANE_DATABASE_ACL_GRAPH_POLICY_OK|1'
Write-Host 'SCHEMA56_POSTGRES_ADMIN_PLANE_DATABASE_ACL_GRAPH_POLICY_PG16_OK|1'
Write-Host 'SCHEMA56_POSTGRES_ADMIN_PLANE_SCHEMA_OWNER_GRAPH_POLICY_OK|1'
Write-Host 'SCHEMA56_POSTGRES_ADMIN_PLANE_SCHEMA_OWNER_GRAPH_POLICY_PG16_OK|1'
Write-Host 'SCHEMA56_POSTGRES_ADMIN_PLANE_SCHEMA_ACL_GRAPH_POLICY_OK|1'
Write-Host 'SCHEMA56_POSTGRES_ADMIN_PLANE_SCHEMA_ACL_GRAPH_POLICY_PG16_OK|1'
Write-Host 'SCHEMA56_POSTGRES_ADMIN_PLANE_CLASSIFIED_ROLE_SETTING_POLICY_OK|1'
Write-Host 'SCHEMA56_POSTGRES_ADMIN_PLANE_CLASSIFIED_ROLE_SETTING_POLICY_PG16_OK|1'
Write-Host 'SCHEMA56_POSTGRES_ADMIN_PLANE_LIVE_RELATION_OWNER_POLICY_OK|1'
Write-Host 'SCHEMA56_POSTGRES_ADMIN_PLANE_LIVE_RELATION_OWNER_DECISION_OK|1'
Write-Host 'SCHEMA56_POSTGRES_ADMIN_PLANE_LIVE_RELATION_OWNER_ACL_DECISION_OK|1'
Write-Host 'SCHEMA56_POSTGRES_ADMIN_PLANE_CODE_OWNED_COVERED_ROWS_OK|1'
Write-Host 'SCHEMA56_POSTGRES_ADMIN_PLANE_OBJECT_CLASS_COVERAGE_POLICY_OK|1'
Write-Host 'SCHEMA56_POSTGRES_ADMIN_PLANE_EXTENSION_INVENTORY_POLICY_OK|1'
Write-Host 'SCHEMA56_POSTGRES_ADMIN_PLANE_EXTENSION_INVENTORY_POLICY_PG16_OK|1'
Write-Host 'SCHEMA56_POSTGRES_ADMIN_PLANE_TABLESPACE_INVENTORY_POLICY_OK|1'
Write-Host 'SCHEMA56_POSTGRES_ADMIN_PLANE_TABLESPACE_INVENTORY_POLICY_PG16_OK|1'
Write-Host 'SCHEMA56_POSTGRES_ADMIN_PLANE_LANGUAGE_INVENTORY_POLICY_OK|1'
Write-Host 'SCHEMA56_POSTGRES_ADMIN_PLANE_LANGUAGE_INVENTORY_POLICY_PG16_OK|1'
Write-Host 'SCHEMA56_POSTGRES_ADMIN_PLANE_TYPE_INVENTORY_POLICY_OK|1'
Write-Host 'SCHEMA56_POSTGRES_ADMIN_PLANE_TYPE_INVENTORY_POLICY_PG16_OK|1'
Write-Host 'SCHEMA56_POSTGRES_ADMIN_PLANE_ROLE_MEMBERSHIP_GRAPH_POLICY_OK|1'
Write-Host 'SCHEMA56_POSTGRES_ADMIN_PLANE_ROLE_MEMBERSHIP_GRAPH_POLICY_PG16_OK|1'
Write-Host 'SCHEMA56_POSTGRES_ADMIN_PLANE_VIEW_OWNER_GRAPH_POLICY_OK|1'
Write-Host 'SCHEMA56_POSTGRES_ADMIN_PLANE_VIEW_OWNER_GRAPH_POLICY_PG16_OK|1'
Write-Host 'SCHEMA56_POSTGRES_ADMIN_PLANE_VIEW_ACL_GRAPH_POLICY_OK|1'
Write-Host 'SCHEMA56_POSTGRES_ADMIN_PLANE_VIEW_ACL_GRAPH_POLICY_PG16_OK|1'
Write-Host 'SCHEMA56_POSTGRES_ADMIN_PLANE_DEFAULT_ACL_GRAPH_POLICY_OK|1'
Write-Host 'SCHEMA56_POSTGRES_ADMIN_PLANE_DEFAULT_ACL_GRAPH_POLICY_PG16_OK|1'
Write-Host 'SCHEMA56_POSTGRES_ADMIN_PLANE_NONWRITER_ROLE_SETTING_POLICY_OK|1'
Write-Host 'SCHEMA56_POSTGRES_ADMIN_PLANE_NONWRITER_ROLE_SETTING_POLICY_PG16_OK|1'
Write-Host 'SCHEMA56_POSTGRES_ADMIN_PLANE_RETAINED_ROLE_ATTRIBUTE_POLICY_OK|1'
Write-Host 'SCHEMA56_POSTGRES_ADMIN_PLANE_RETAINED_ROLE_ATTRIBUTE_POLICY_PG16_OK|1'
Write-Host 'SCHEMA56_POSTGRES_ADMIN_PLANE_RLS_POLICY_ZERO_OK|1'
Write-Host 'SCHEMA56_POSTGRES_ADMIN_PLANE_RLS_POLICY_ZERO_PG16_OK|1'
Write-Host 'SCHEMA56_POSTGRES_ADMIN_PLANE_PROTECTED_FUNCTION_ACL_POLICY_OK|1'
Write-Host 'SCHEMA56_POSTGRES_ADMIN_PLANE_PROTECTED_FUNCTION_EXECUTION_POLICY_PG16_OK|1'
Write-Host 'SCHEMA56_POSTGRES_ADMIN_PLANE_PROTECTED_FUNCTION_GRAPH_ACL_POLICY_OK|1'
Write-Host 'SCHEMA56_POSTGRES_ADMIN_PLANE_PROTECTED_FUNCTION_GRAPH_ACL_POLICY_PG16_OK|1'
Write-Host 'SCHEMA56_POSTGRES_ADMIN_PLANE_PROTECTED_FUNCTION_OWNER_GRAPH_POLICY_OK|1'
Write-Host 'SCHEMA56_POSTGRES_ADMIN_PLANE_PROTECTED_FUNCTION_OWNER_GRAPH_POLICY_PG16_OK|1'
Write-Host 'SCHEMA56_POSTGRES_ADMIN_PLANE_PROTECTED_FUNCTION_INVENTORY_POLICY_OK|1'
Write-Host 'SCHEMA56_POSTGRES_ADMIN_PLANE_PROTECTED_FUNCTION_INVENTORY_POLICY_PG16_OK|1'
Write-Host 'SCHEMA56_POSTGRES_ADMIN_PLANE_APPLICATION_FUNCTION_AUTHORITY_POLICY_OK|1'
Write-Host 'SCHEMA56_POSTGRES_ADMIN_PLANE_APPLICATION_FUNCTION_AUTHORITY_POLICY_PG16_OK|1'
Write-Host 'SCHEMA56_POSTGRES_ADMIN_PLANE_PROTECTED_RELATION_ACL_POLICY_OK|1'
Write-Host 'SCHEMA56_POSTGRES_ADMIN_PLANE_PROTECTED_RELATION_ACL_POLICY_PG16_OK|1'
Write-Host 'SCHEMA56_POSTGRES_ADMIN_PLANE_APPLICATION_RELATION_ACL_POLICY_OK|1'
Write-Host 'SCHEMA56_POSTGRES_ADMIN_PLANE_APPLICATION_RELATION_ACL_POLICY_PG16_OK|1'
Write-Host 'SCHEMA56_POSTGRES_ADMIN_PLANE_PROTECTED_COLUMN_ACL_POLICY_OK|1'
Write-Host 'SCHEMA56_POSTGRES_ADMIN_PLANE_PROTECTED_COLUMN_ACL_POLICY_PG16_OK|1'
Write-Host 'SCHEMA56_POSTGRES_ADMIN_PLANE_APPLICATION_COLUMN_ACL_POLICY_OK|1'
Write-Host 'SCHEMA56_POSTGRES_ADMIN_PLANE_APPLICATION_COLUMN_ACL_POLICY_PG16_OK|1'
Write-Host 'SCHEMA56_POSTGRES_ADMIN_PLANE_AUTHORITY_CLASSIFIER_PG16_OK|1'
Write-Host 'SCHEMA56_POSTGRES_ADMIN_PLANE_OBJECT_CLASSES_PG16_OK|1'
Write-Host 'SCHEMA56_POSTGRES_ADMIN_PLANE_LIVE_RELATION_OWNER_POLICY_PG16_OK|1'
Write-Host 'SCHEMA56_POSTGRES_ADMIN_PLANE_OTHER_DATABASE_SETTING_PG16_OK|1'
Write-Host 'SCHEMA56_POSTGRES_ADMIN_PLANE_STOPPED_GRAPH_PROJECTOR_PG16_OK|1'
Write-Host 'SCHEMA56_POSTGRES_ADMIN_PLANE_RAW_ROWS_CODE_OWNED_POLICY_OK|1'
Write-Host 'SCHEMA56_POSTGRES_ADMIN_PLANE_RAW_ROWS_CODE_OWNED_POLICY_PG16_OK|1'
Write-Host 'SCHEMA56_POSTGRES_ADMIN_PLANE_PINNED_C1_AUTHORITY_EXECUTOR_OK|1'
Write-Host 'SCHEMA56_POSTGRES_ADMIN_PLANE_PINNED_C1_AUTHORITY_EXECUTOR_PG16_OK|1'
Write-Host 'SCHEMA56_DATABASE_CONNECTION_FENCE_POSTGRES_ADAPTER_PG16_RACE_OK|1'
Write-Host 'SCHEMA56_POSTGRES_ADMIN_PLANE_STOP_CHAIN_INTERNAL_CLASSIFIER_OK|1'
Write-Host 'SCHEMA56_POSTGRES_ADMIN_PLANE_CREDENTIAL_HBA_EXECUTOR_OK|1'
Write-Host 'SCHEMA56_POSTGRES_ADMIN_PLANE_SINGLE_ROOT_PROVIDER_OK|1'
Write-Host 'SCHEMA56_POSTGRES_ADMIN_PLANE_CRASH_RECOVERY_CONTRACT_OK|1'
Write-Host 'SCHEMA56_POSTGRES_ADMIN_PLANE_CRASH_CODEC_OK|1'
Write-Host 'SCHEMA56_POSTGRES_ADMIN_PLANE_CRASH_PERSISTENCE_PLACEMENT_REQUIREMENTS_OK|1'
Write-Host 'SCHEMA56_POSTGRES_ADMIN_PLANE_CRASH_EXTERNAL_STORE_ATOMICITY_REQUIREMENTS_OK|1'
Write-Host 'SCHEMA56_POSTGRES_ADMIN_PLANE_CRASH_BOOTSTRAP_TIMING_REQUIREMENTS_OK|1'
Write-Host 'SCHEMA56_POSTGRES_ADMIN_PLANE_PRE_MARKER_BOOTSTRAP_TRANSACTION_CANDIDATE_OK|1'
Write-Host 'SCHEMA56_POSTGRES_ADMIN_PLANE_SCHEMA55_AUDIT_CONTRACT_CANDIDATE_OK|1'
Write-Host 'SCHEMA56_POSTGRES_ADMIN_PLANE_UNALLOCATED_POSITIVE_AUTHORITY_AUDIT_CANDIDATE_OK|1'
Write-Host 'SCHEMA56_POSTGRES_ADMIN_PLANE_ALLOCATION_GLOBAL_OWNERSHIP_AUDIT_CANDIDATE_OK|1'
Write-Host 'SCHEMA56_POSTGRES_ADMIN_PLANE_COMPETING_SPLIT_AUTHORITY_AUDIT_CANDIDATE_OK|1'
Write-Host 'SCHEMA56_POSTGRES_ADMIN_PLANE_INVOICE_FUNDING_PROJECTION_AUDIT_CANDIDATE_OK|1'
Write-Host 'SCHEMA56_POSTGRES_ADMIN_PLANE_INVOICE_HISTORY_PAID_GENERATION_AUDIT_CANDIDATE_OK|1'
Write-Host 'SCHEMA56_POSTGRES_ADMIN_PLANE_PAID_OUTBOX_EFFECT_AUDIT_CANDIDATE_OK|1'
Write-Host 'SCHEMA56_POSTGRES_ADMIN_PLANE_M29_MANUAL_REVIEW_AUDIT_CANDIDATE_OK|1'
Write-Host 'SCHEMA56_POSTGRES_ADMIN_PLANE_FULFILLMENT_HOLD_ACK_AUDIT_CANDIDATE_OK|1'
Write-Host 'SCHEMA56_POSTGRES_ADMIN_PLANE_DELIVERY_IRREVERSIBILITY_AUDIT_CANDIDATE_OK|1'
Write-Host 'SCHEMA56_POSTGRES_ADMIN_PLANE_IMMUTABLE_MATCHING_WINDOW_AUDIT_CANDIDATE_OK|1'
Write-Host 'SCHEMA56_POSTGRES_ADMIN_PLANE_CLEAN_SOURCE_CATALOG_AUDIT_CANDIDATE_OK|1'
Write-Host 'SCHEMA56_POSTGRES_ADMIN_PLANE_V2_AUTHORITATIVE_TRANSFER_AUDIT_CANDIDATE_OK|1'
Write-Host 'SCHEMA56_POSTGRES_ADMIN_PLANE_V3_AUTHORITY_AUDIT_CANDIDATE_OK|1'
Write-Host 'SCHEMA56_POSTGRES_ADMIN_PLANE_SCHEMA55_BUSINESS_FINGERPRINT_OK|1'
Write-Host 'SCHEMA56_POSTGRES_ADMIN_PLANE_RESTORE_ACTIVATION_MAPPING_REQUIREMENTS_OK|1'
Write-Host 'SCHEMA56_POSTGRES_ADMIN_PLANE_SAME_ROOT_CRASH_OWNER_OK|1'
Write-Host 'H1_ADMIN_PLANE_SERIALIZATION=ABSENT'
Write-Host 'H1_POSTGRESQL_HA_FENCE=ABSENT'
Write-Host 'H1_STATUS=OPEN'
Write-Host 'SCHEMA_MAX=54'
