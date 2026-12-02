[CmdletBinding()]
param(
  [ValidateSet(56, 57)]
  [int]$Target = 56,
  [switch]$ProvisionSchema57Prestate
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$optIn = if ($Target -eq 56) {
  $env:W2CPAY_RUN_SCHEMA56_MIGRATION_GOLDEN
} else {
  $env:W2CPAY_RUN_SCHEMA57_MIGRATION_GOLDEN
}
$expectedOptIn =
  "I_UNDERSTAND_THIS_CREATES_AND_DESTROYS_ONE_DISPOSABLE_SCHEMA${Target}_PG16_CONTAINER"
if ($optIn -ne $expectedOptIn) {
  throw "explicit disposable Schema$Target migration golden opt-in required"
}
if ($ProvisionSchema57Prestate -and $Target -ne 56) {
  throw 'Schema57 prestate provisioning is valid only with -Target 56'
}

$root = (Resolve-Path (Join-Path $PSScriptRoot '..\..\..')).Path
Import-Module (Join-Path $root 'tests\docker\W2CPayDockerTestLifecycle.psd1') -Force
$postgresImage = 'postgres@sha256:42b8b8b29c8a4e933d88943e5b03001a78794905cf786e6e7634e9f2abd5a0d3'
$goImage = 'golang@sha256:1ecb7edf62a0408027bd5729dfd6b1b8766e578e8df93995b225dfd0944eb651'
$migrations = @(Get-ChildItem (Join-Path $root 'migrations') -File -Filter '*.up.sql' |
  Where-Object { $_.Name -match '^(\d{6})_' -and [int]$Matches[1] -le $Target } |
  Sort-Object Name)
if ($migrations.Count -ne $Target -or $migrations[0].Name -notmatch '^000001_' -or
    $migrations[-1].Name -notmatch ("^0000$Target")) {
  throw "exact Schema$Target migration set unavailable"
}

$script:schema56RunID = ''
$script:schema56Output = ''
$script:schema57PreflightOutput = ''

Invoke-W2CPayDockerTestScope -NamePrefix 'w2cpay-s56-migration' -Body {
  param($run)

  $script:schema56RunID = $run.RunId
  $labels = @(Get-W2CPayDockerTestLabelArguments -Run $run)
  $network = New-W2CPayDockerTestResourceName -Run $run -Component 'net'
  $volume = New-W2CPayDockerTestResourceName -Run $run -Component 'pgdata'
  $testBinaryVolume = New-W2CPayDockerTestResourceName -Run $run -Component 'testbin'
  $postgres = New-W2CPayDockerTestResourceName -Run $run -Component 'pg16'
  $password = 'fixture-' + $run.RunId
  $started = $false
  try {
    Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments @(
      'image', 'inspect', $postgresImage
    ) -Context 'verify pinned Schema56 PostgreSQL image' | Out-Null
    Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments @(
      'image', 'inspect', $goImage
    ) -Context 'verify pinned Schema57 preflight Go image' | Out-Null
    Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments (
      @('network', 'create', '--internal') + $labels + @($network)
    ) -Context 'create Schema56 migration network' | Out-Null
    Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments (
      @('volume', 'create') + $labels + @($volume)
    ) -Context 'create Schema56 migration volume' | Out-Null
    if ($Target -eq 57 -or $ProvisionSchema57Prestate) {
      Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments (
        @('volume', 'create') + $labels + @($testBinaryVolume)
      ) -Context 'create Schema57 preflight test-binary volume' | Out-Null
      $compileName = New-W2CPayDockerTestResourceName -Run $run -Component 'compile'
      $compileResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable `
        -TimeoutSeconds 600 -AllowedExitCodes (0..255) -Arguments (
          @(
            'run', '--rm', '--pull=never', '--name', $compileName,
            '--read-only', '--cap-drop', 'ALL', '--security-opt',
            'no-new-privileges', '--pids-limit', '512', '--memory', '2g',
            '--memory-swap', '2g', '--cpus', '2',
            '--tmpfs', '/tmp:rw,exec,nosuid,nodev,size=1073741824',
            '--mount', "type=bind,src=$root,dst=/src,readonly",
            '--mount', "type=volume,src=$testBinaryVolume,dst=/out",
            '--workdir', '/src', '--user', '0:0',
            '-e', 'CGO_ENABLED=1', '-e', 'GOFLAGS=-mod=readonly',
            '-e', 'GOTOOLCHAIN=local', '-e', 'GOCACHE=/tmp/go-build',
            '-e', 'GOMODCACHE=/tmp/go/pkg/mod', '-e', 'HOME=/tmp/home'
          ) + $labels + @(
            $goImage, 'sh', '-ec',
            'go test -race -c -o /out/migration.test ./internal/platform/migration; chmod 0555 /out/migration.test'
          )
        ) -Context 'compile Schema57 PG16 preflight integration test'
      if ($compileResult.ExitCode -ne 0) {
        throw "Schema57 preflight test compile failed: $($compileResult.StdErr)`n$($compileResult.StdOut)"
      }
    }
    Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 60 -Arguments (
      @('run', '-d', '--pull=never', '--name', $postgres) + $labels + @(
        '--network', $network,
        '--mount', "type=bind,src=$root,dst=/workspace,readonly",
        '--mount', "type=volume,src=$volume,dst=/var/lib/postgresql/data",
        '--pids-limit', '256', '--memory', '2g', '--memory-swap', '2g', '--cpus', '2',
        '-e', 'POSTGRES_DB=schema56_golden', '-e', 'POSTGRES_USER=postgres',
        '-e', "POSTGRES_PASSWORD=$password", $postgresImage,
        'postgres', '-c', 'synchronous_commit=on', '-c', 'fsync=on',
        '-c', 'full_page_writes=on', '-c', 'max_prepared_transactions=0'
      )
    ) -Context 'start disposable Schema56 PostgreSQL' | Out-Null
    $started = $true

    $ready = $false
    foreach ($attempt in 1..240) {
      $probe = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable `
        -AllowedExitCodes @(0, 1, 2) -Arguments @(
          'exec', '-e', "PGPASSWORD=$password", $postgres,
          'pg_isready', '-h', '127.0.0.1', '-U', 'postgres', '-d', 'schema56_golden'
        ) -Context 'probe Schema56 PostgreSQL readiness'
      if ($probe.ExitCode -eq 0) { $ready = $true; break }
      Start-Sleep -Milliseconds 250
    }
    if (-not $ready) { throw 'Schema56 PostgreSQL did not become ready' }

    $migrationCommand = @'
set -eu
export PGPASSWORD="$POSTGRES_PASSWORD"
export PGHOST=127.0.0.1 PGPORT=5432 PGUSER=postgres PGDATABASE=schema56_golden
psql -X -v ON_ERROR_STOP=1 -U postgres -d schema56_golden -c "CREATE TABLE public.schema_migrations(version bigint NOT NULL,dirty boolean NOT NULL);INSERT INTO public.schema_migrations VALUES(0,false);"
for f in /workspace/migrations/*.up.sql; do
  b="${f##*/}"; v="${b%%_*}"; if [ "$v" -gt "$TARGET_SCHEMA" ]; then continue; fi
  if [ "$v" -eq 57 ]; then
    psql -X -v ON_ERROR_STOP=1 -c \
      "REVOKE CONNECT ON DATABASE schema56_golden FROM PUBLIC; REVOKE ALL ON SCHEMA public FROM PUBLIC"
    printf '%s\n' "$POSTGRES_PASSWORD" > /tmp/postgres_password
    printf '%s\n' "admission-$TEST_RUN_ID" > /tmp/admission_password
    printf '%s\n' "fence-consumption-$TEST_RUN_ID" > /tmp/fence_password
    printf '%s\n' "exact-paid-workflow-$TEST_RUN_ID" > /tmp/exact_paid_password
    env -u PGPASSWORD \
    W2CPAY_POSTGRES_PASSWORD_FILE=/tmp/postgres_password \
    W2CPAY_DATABASE_FA_ADMISSION_PASSWORD_FILE=/tmp/admission_password \
    W2CPAY_DATABASE_FA_FENCE_CONSUMPTION_PASSWORD_FILE=/tmp/fence_password \
    W2CPAY_DATABASE_FA_EXACT_PAID_WORKFLOW_PASSWORD_FILE=/tmp/exact_paid_password \
    W2CPAY_FA_EXACT_PAID_LOGIN_SQL=/workspace/db/provision-finality-exact-paid-logins.sql \
      /workspace/deploy/postgres/provision-finality-exact-paid-logins.sh
    env -u PGPASSWORD \
    W2CPAY_POSTGRES_PASSWORD_FILE=/tmp/postgres_password \
    W2CPAY_FA_PRINCIPAL_ID=principal.production.golden \
    W2CPAY_FA_BUSINESS_ROOT_ID=business.production.golden \
    W2CPAY_FA_PROVISION_SQL=/workspace/db/provision-finality-authority.sql \
      /workspace/deploy/postgres/provision-finality-authority.sh
  fi
  psql -X -v ON_ERROR_STOP=1 -U postgres -d schema56_golden -f "$f"
  psql -X -v ON_ERROR_STOP=1 -U postgres -d schema56_golden -c "UPDATE public.schema_migrations SET version=$v,dirty=false"
done
if [ "$TARGET_SCHEMA" -eq 57 ]; then
  psql -X -v ON_ERROR_STOP=1 <<'SQL'
BEGIN;
SET LOCAL ROLE w2cpay_fa_intent_owner;
INSERT INTO w2cpay_finality_anchor_witness_intent_pg_v2.server_ca_generations(
  server_ca_generation,server_ca_bundle_sha256
) VALUES(1,repeat('a',64));
INSERT INTO w2cpay_finality_anchor_witness_intent_pg_v2.endpoint_manifests(
  manifest_sha256,manifest_raw,https_authority,server_name,alpn,
  server_spki_sha256,server_ca_bundle_sha256,server_ca_generation,
  client_principal_id,client_certificate_spki_sha256,
  client_spki_mapping_generation,witness_namespace,witness_policy_sha256,
  prepare_path,finalize_path,resolve_path
) VALUES(
  w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(decode('0102','hex')),
  decode('0102','hex'),'witness.golden:443','witness.golden',
  'http/1.1',repeat('c',64),repeat('a',64),1,
  'principal.production.golden',repeat('d',64),1,
  'namespace.production.golden',repeat('e',64),
  '/v2/prepare','/v2/finalize','/v2/idempotency-results/resolve'
);
INSERT INTO w2cpay_finality_anchor_witness_intent_pg_v2.policy_roots(
  principal_id,state_namespace,principal_binding_sha256,
  principal_authorization_generation,allowed_operation,current_policy_revision,
  current_witness_policy_sha256,endpoint_manifest_sha256,active
) VALUES(
  'principal.production.golden','namespace.production.golden',repeat('f',64),
  1,'prepare',1,repeat('e',64),
  w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(decode('0102','hex')),
  true
);
INSERT INTO w2cpay_finality_anchor_witness_intent_pg_v2.effect_authorizations(
  effect_id,intent_id,principal_id,idempotency_key,state_namespace,operation,
  mutation_request_sha256,canonical_request_raw,policy_revision,
  endpoint_manifest_sha256,effect_payload_operation_id,
  effect_payload_target_aggregate_id,effect_payload_expected_aggregate_version,
  effect_payload_expected_aggregate_state_sha256,
  effect_payload_next_aggregate_version,effect_payload_next_aggregate_state_sha256,
  active
) VALUES(
  repeat('1',64),'intent.delivery.golden','principal.production.golden',
  'idempotency.delivery.golden','namespace.production.golden','prepare',
  w2cpay_finality_anchor_witness_intent_pg_v2._mutation_request_sha256_v2(
    'prepare',decode('0304','hex')
  ),decode('0304','hex'),1,
  w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(decode('0102','hex')),
  'operation.delivery.golden',
  'aggregate.delivery.golden',1,repeat('2',64),2,repeat('3',64),true
);
INSERT INTO w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents(
  intent_id,effect_id,principal_id,state_namespace,operation,idempotency_key,
  mutation_request_sha256,canonical_request_raw,endpoint_manifest_sha256,
  policy_revision,phase,canonical_intent_sha256,canonical_intent_raw,
  observed_record_raw,observed_record_sha256
) VALUES(
  'intent.delivery.golden',repeat('1',64),'principal.production.golden',
  'namespace.production.golden','prepare','idempotency.delivery.golden',
  w2cpay_finality_anchor_witness_intent_pg_v2._mutation_request_sha256_v2(
    'prepare',decode('0304','hex')
  ),decode('0304','hex'),
  w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(decode('0102','hex')),
  1,'RESOLVE_ONLY',
  w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(decode('0506','hex')),
  decode('0506','hex'),decode('0708','hex'),
  w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(decode('0708','hex'))
);
COMMIT;
SQL
  worker_id=018f1234-5678-7abc-8def-0123456789ab
  admission_password="admission-$TEST_RUN_ID"
  claim_one="$(PGPASSWORD="$admission_password" psql -X -At -v ON_ERROR_STOP=1 \
    -U w2cpay_fa_admission_login -c \
    "select intent_id||'|'||octet_length(observed_record_raw)||'|'||lease_generation from w2cpay_finality_anchor_witness_admission_pg_v2.claim_v28_exact_paid_delivery_v1('principal.production.golden','ADMISSION','$worker_id',30)")"
  test "$claim_one" = 'intent.delivery.golden|2|1'
  renewed="$(PGPASSWORD="$admission_password" psql -X -At -v ON_ERROR_STOP=1 \
    -U w2cpay_fa_admission_login -c \
    "select w2cpay_finality_anchor_witness_admission_pg_v2.renew_v28_exact_paid_delivery_v1('principal.production.golden','ADMISSION','intent.delivery.golden','$worker_id',1,30)")"
  test "$renewed" = 't'
  released="$(PGPASSWORD="$admission_password" psql -X -At -v ON_ERROR_STOP=1 \
    -U w2cpay_fa_admission_login -c \
    "select w2cpay_finality_anchor_witness_admission_pg_v2.finish_v28_exact_paid_delivery_v1('principal.production.golden','ADMISSION','intent.delivery.golden','$worker_id',1,'ADMISSION_ADVANCED',0)")"
  test "$released" = 't'
  claim_two="$(PGPASSWORD="$admission_password" psql -X -At -v ON_ERROR_STOP=1 \
    -U w2cpay_fa_admission_login -c \
    "select intent_id||'|'||lease_generation from w2cpay_finality_anchor_witness_admission_pg_v2.claim_v28_exact_paid_delivery_v1('principal.production.golden','ADMISSION','$worker_id',30)")"
  test "$claim_two" = 'intent.delivery.golden|2'
  terminal="$(PGPASSWORD="$admission_password" psql -X -At -v ON_ERROR_STOP=1 \
    -U w2cpay_fa_admission_login -c \
    "select w2cpay_finality_anchor_witness_admission_pg_v2.finish_v28_exact_paid_delivery_v1('principal.production.golden','ADMISSION','intent.delivery.golden','$worker_id',2,'MANUAL_CONFLICT',0)")"
  test "$terminal" = 't'
  claim_three="$(PGPASSWORD="$admission_password" psql -X -At -v ON_ERROR_STOP=1 \
    -U w2cpay_fa_admission_login -c \
    "select intent_id from w2cpay_finality_anchor_witness_admission_pg_v2.claim_v28_exact_paid_delivery_v1('principal.production.golden','ADMISSION','$worker_id',30)")"
  test -z "$claim_three"
  unset admission_password worker_id claim_one renewed released claim_two terminal claim_three
  rm -f /tmp/postgres_password /tmp/admission_password \
    /tmp/fence_password /tmp/exact_paid_password
fi
'@
    $migrationResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable `
      -TimeoutSeconds 600 -AllowedExitCodes (0..255) -Arguments @(
        'exec', '-e', "POSTGRES_PASSWORD=$password", '-e', "TARGET_SCHEMA=$Target",
        '-e', "TEST_RUN_ID=$($run.RunId)", $postgres,
        'sh', '-euc', $migrationCommand
      ) -Context 'apply exact migrations 1 through 56'
    if ($migrationResult.ExitCode -ne 0) {
      throw "Schema56 migration failed: $($migrationResult.StdErr)`n$($migrationResult.StdOut)"
    }

    if ($ProvisionSchema57Prestate) {
      $provisionCommand = @'
set -eu
export PGPASSWORD="$POSTGRES_PASSWORD"
export PGHOST=127.0.0.1 PGPORT=5432 PGUSER=postgres PGDATABASE=schema56_golden
psql -X -v ON_ERROR_STOP=1 -c \
  "REVOKE CONNECT ON DATABASE schema56_golden FROM PUBLIC; REVOKE ALL ON SCHEMA public FROM PUBLIC"
printf '%s\n' "$POSTGRES_PASSWORD" > /tmp/postgres_password
printf '%s\n' "admission-$TEST_RUN_ID" > /tmp/admission_password
printf '%s\n' "fence-consumption-$TEST_RUN_ID" > /tmp/fence_password
printf '%s\n' "exact-paid-workflow-$TEST_RUN_ID" > /tmp/exact_paid_password
env -u PGPASSWORD \
W2CPAY_POSTGRES_PASSWORD_FILE=/tmp/postgres_password \
W2CPAY_DATABASE_FA_ADMISSION_PASSWORD_FILE=/tmp/admission_password \
W2CPAY_DATABASE_FA_FENCE_CONSUMPTION_PASSWORD_FILE=/tmp/fence_password \
W2CPAY_DATABASE_FA_EXACT_PAID_WORKFLOW_PASSWORD_FILE=/tmp/exact_paid_password \
W2CPAY_FA_EXACT_PAID_LOGIN_SQL=/workspace/db/provision-finality-exact-paid-logins.sql \
  /workspace/deploy/postgres/provision-finality-exact-paid-logins.sh
env -u PGPASSWORD \
W2CPAY_POSTGRES_PASSWORD_FILE=/tmp/postgres_password \
W2CPAY_FA_PRINCIPAL_ID=principal.production.golden \
W2CPAY_FA_BUSINESS_ROOT_ID=business.production.golden \
W2CPAY_FA_PROVISION_SQL=/workspace/db/provision-finality-authority.sql \
  /workspace/deploy/postgres/provision-finality-authority.sh
rm -f /tmp/postgres_password /tmp/admission_password \
  /tmp/fence_password /tmp/exact_paid_password
'@
      $provisionResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable `
        -TimeoutSeconds 120 -AllowedExitCodes (0..255) -Arguments @(
          'exec', '-e', "POSTGRES_PASSWORD=$password",
          '-e', "TEST_RUN_ID=$($run.RunId)", $postgres,
          'sh', '-euc', $provisionCommand
        ) -Context 'provision disposable clean56 Schema57 prestate'
      if ($provisionResult.ExitCode -ne 0) {
        throw "Schema57 prestate provisioning failed: $($provisionResult.StdErr)`n$($provisionResult.StdOut)"
      }
    }

    if ($Target -eq 57 -or $ProvisionSchema57Prestate) {
      $postCutover = $Target -eq 57
      $testName = New-W2CPayDockerTestResourceName -Run $run -Component 'preflight'
      $databaseURL = "postgres://postgres:$password@$($postgres):5432/schema56_golden?sslmode=disable"
      if ($postCutover) {
        $dirtyMarker = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable `
          -AllowedExitCodes (0..255) -Arguments @(
            'exec', '-e', "PGPASSWORD=$password", $postgres,
            'psql', '-X', '-v', 'ON_ERROR_STOP=1', '-U', 'postgres',
            '-d', 'schema56_golden', '-c',
            'UPDATE public.schema_migrations SET dirty=true WHERE version=57 AND NOT dirty'
          ) -Context 'stage disposable dirty57 before-clean marker phase'
        if ($dirtyMarker.ExitCode -ne 0 -or $dirtyMarker.StdOut -notmatch 'UPDATE 1') {
          throw "failed to stage dirty57 preflight phase: $($dirtyMarker.StdErr)`n$($dirtyMarker.StdOut)"
        }
      }
      $databaseURLEnvironment = if ($postCutover) {
        "W2CPAY_SCHEMA57_PREFLIGHT_POST_DATABASE_URL=$databaseURL"
      } else {
        "W2CPAY_SCHEMA57_PREFLIGHT_PRE_DATABASE_URL=$databaseURL"
      }
      $preflightResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable `
        -TimeoutSeconds 120 -AllowedExitCodes (0..255) -Arguments (
          @(
            'run', '--rm', '--pull=never', '--name', $testName,
            '--network', $network, '--read-only', '--cap-drop', 'ALL',
            '--security-opt', 'no-new-privileges', '--pids-limit', '128',
            '--memory', '512m', '--memory-swap', '512m', '--cpus', '1',
            '--tmpfs', '/tmp:rw,exec,nosuid,nodev,size=67108864',
            '--mount', "type=bind,src=$root,dst=/src,readonly",
            '--mount', "type=volume,src=$testBinaryVolume,dst=/out,readonly",
            '--workdir', '/src', '--user', '65532:65532',
            '-e', $databaseURLEnvironment
          ) + $labels + @(
            $goImage, '/out/migration.test', '-test.v',
            '-test.run', '^TestSchema57PostgresPreflightPostgresIntegration$'
          )
        ) -Context 'run Schema57 PostgreSQL preflight post-state integration test'
      if ($postCutover) {
        $cleanMarker = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable `
          -AllowedExitCodes (0..255) -Arguments @(
            'exec', '-e', "PGPASSWORD=$password", $postgres,
            'psql', '-X', '-v', 'ON_ERROR_STOP=1', '-U', 'postgres',
            '-d', 'schema56_golden', '-c',
            'UPDATE public.schema_migrations SET dirty=false WHERE version=57 AND dirty'
          ) -Context 'restore disposable clean57 marker after preflight'
        if ($cleanMarker.ExitCode -ne 0 -or $cleanMarker.StdOut -notmatch 'UPDATE 1') {
          throw "failed to restore clean57 after preflight: $($cleanMarker.StdErr)`n$($cleanMarker.StdOut)"
        }
      }
      if ($preflightResult.ExitCode -ne 0) {
        throw "Schema57 preflight integration failed: $($preflightResult.StdErr)`n$($preflightResult.StdOut)"
      }
      $script:schema57PreflightOutput = $preflightResult.StdOut.Trim()
      $phase = if ($postCutover) { 'POST' } else { 'PRE' }
      if ($script:schema57PreflightOutput -notmatch "SCHEMA57_PREFLIGHT_${phase}_PG16_OK\|schema56_golden\|[0-9]+\|[0-9a-f]{64}") {
        throw "Schema57 preflight integration marker drifted: $script:schema57PreflightOutput"
      }
    }

    $evidenceSQL = @'
SELECT 'SCHEMA56_MIGRATION|' || version || '|' || dirty
FROM public.schema_migrations;
SELECT 'SCHEMA56_NAMESPACES|' || count(*)
FROM pg_catalog.pg_namespace
WHERE nspname IN (
  'w2cpay_finality_anchor_witness_intent_pg_v2',
  'w2cpay_finality_anchor_witness_dispatch_pg_v2',
  'w2cpay_finality_anchor_witness_dispatch_fence_pg_v2',
  'w2cpay_finality_anchor_witness_admission_pg_v2',
  'w2cpay_finality_anchor_witness_workflow_authority_pg_v2',
  'w2cpay_finality_anchor_exact_ledger_pg_v2'
);
SELECT 'SCHEMA56_RUNTIME_ROLES|' || count(*) || '|' || count(*) FILTER (WHERE rolcanlogin)
FROM pg_catalog.pg_roles
WHERE rolname IN (
  'w2cpay_fa_admission_login',
  'w2cpay_fa_fence_consumption_login',
  'w2cpay_fa_exact_paid_workflow_login'
);
SELECT 'SCHEMA56_RUNTIME_EXECUTE|' || count(*)
FROM pg_catalog.pg_proc AS procedure_row
JOIN pg_catalog.pg_namespace AS namespace_row
  ON namespace_row.oid = procedure_row.pronamespace
CROSS JOIN pg_catalog.unnest(ARRAY[
  'w2cpay_fa_admission_login'::name,
  'w2cpay_fa_fence_consumption_login'::name,
  'w2cpay_fa_exact_paid_workflow_login'::name
]) AS runtime_role(role_name)
WHERE namespace_row.nspname LIKE 'w2cpay\_%' ESCAPE '\'
  AND pg_catalog.has_function_privilege(
    runtime_role.role_name, procedure_row.oid, 'EXECUTE'
  );
SELECT 'SCHEMA56_RUNTIME_DATABASE|' ||
  count(*) FILTER (
    WHERE pg_catalog.has_database_privilege(
      role_row.rolname, current_database(), 'CONNECT'
    )
  ) || '|' ||
  count(*) FILTER (
    WHERE pg_catalog.has_database_privilege(
      role_row.rolname, current_database(), 'CREATE,TEMPORARY'
    ) OR pg_catalog.has_schema_privilege(
      role_row.rolname, 'public', 'USAGE,CREATE'
    )
  ) || '|' ||
  pg_catalog.has_database_privilege('public', current_database(), 'CONNECT')
FROM pg_catalog.pg_roles AS role_row
WHERE role_row.rolname IN (
  'w2cpay_fa_admission_login',
  'w2cpay_fa_fence_consumption_login',
  'w2cpay_fa_exact_paid_workflow_login'
);
SELECT 'SCHEMA56_CUTOVER|' ||
  pg_catalog.has_function_privilege(
    'w2cpay_matcher',
    'payments.process_finalized_tron_exact_matches_v1(integer)',
    'EXECUTE'
  ) || '|' || trigger_row.tgenabled::text
FROM pg_catalog.pg_trigger AS trigger_row
WHERE trigger_row.tgrelid='payments.invoices'::regclass
  AND trigger_row.tgname='trg_invoice_create_fulfillment_hold'
  AND NOT trigger_row.tgisinternal;
'@
    if ($Target -eq 57) {
      $evidenceSQL += @'
SELECT 'SCHEMA57_DELIVERY|' || count(*) || '|' ||
  min(state) || '|' || min(lease_generation)::text || '|' || min(last_result)
FROM w2cpay_finality_anchor_witness_admission_pg_v2.exact_paid_delivery_jobs;
'@
    }
    $evidence = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable `
      -AllowedExitCodes (0..255) -Arguments @(
        'exec', '-e', "PGPASSWORD=$password", $postgres,
        'psql', '-X', '-A', '-t', '-v', 'ON_ERROR_STOP=1',
        '-U', 'postgres', '-d', 'schema56_golden', '-c', $evidenceSQL
      ) -Context 'query Schema56 migration evidence'
    if ($evidence.ExitCode -ne 0) {
      throw "Schema56 evidence failed: $($evidence.StdErr)"
    }
    $script:schema56Output = $evidence.StdOut.Trim()
    $expectedLoginCount = if ($Target -eq 56 -and -not $ProvisionSchema57Prestate) { 0 } else { 3 }
    $expectedExecuteCount = if ($Target -eq 56) { 0 } else { 16 }
    $expectedDatabaseBoundary = if ($Target -eq 56 -and -not $ProvisionSchema57Prestate) {
      # The identities remain NOLOGIN and have no memberships or object ACLs.
      # Before cutover, untouched PUBLIC defaults are still visible as
      # effective CONNECT/TEMP/public-schema privileges.
      '3|3|true'
    } elseif ($Target -eq 56) {
      '0|0|false'
    } else {
      '3|0|false'
    }
    $expectedCutover = if ($Target -eq 56) { 'true|O' } else { 'false|D' }
    foreach ($line in @(
      "SCHEMA56_MIGRATION|$Target|false",
      'SCHEMA56_NAMESPACES|6',
      "SCHEMA56_RUNTIME_ROLES|3|$expectedLoginCount",
      "SCHEMA56_RUNTIME_EXECUTE|$expectedExecuteCount",
      "SCHEMA56_RUNTIME_DATABASE|$expectedDatabaseBoundary",
      "SCHEMA56_CUTOVER|$expectedCutover"
    )) {
      if ($script:schema56Output -notmatch "(?m)^$([regex]::Escape($line))\r?$") {
        throw "Schema56 evidence omitted $line; output=$script:schema56Output"
      }
    }
    if ($Target -eq 57 -and
        $script:schema56Output -notmatch '(?m)^SCHEMA57_DELIVERY\|1\|MANUAL\|2\|MANUAL_CONFLICT\r?$') {
      throw "Schema57 delivery evidence drifted; output=$script:schema56Output"
    }
  }
  catch {
    $failure = $_
    if ($started) {
      try {
        $logs = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable `
          -AllowedExitCodes (0..255) -Arguments @('logs', '--tail', '240', $postgres) `
          -Context 'capture bounded Schema56 PostgreSQL logs'
        [Console]::Error.WriteLine(($logs.StdErr + "`n" + $logs.StdOut))
      } catch { }
    }
    throw $failure
  }
  finally {
    $password = $null
  }
}

Write-Output $script:schema56Output
if ($script:schema57PreflightOutput) {
  Write-Output $script:schema57PreflightOutput
}
Write-Output "RUN_ID=$script:schema56RunID"
Write-Output 'DOCKER_RESIDUE=0'
