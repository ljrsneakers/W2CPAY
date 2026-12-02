[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

if ($env:W2CPAY_RUN_SCHEMA57_COORDINATOR_DELIVERY_E2E -ne
    'I_UNDERSTAND_THIS_CREATES_AND_DESTROYS_ONE_DISPOSABLE_SCHEMA57_COORDINATOR_PG16_FIXTURE') {
  throw 'explicit disposable Schema57 coordinator delivery E2E opt-in required'
}

$root = (Resolve-Path (Join-Path $PSScriptRoot '..\..\..')).Path
Import-Module (Join-Path $root 'tests\docker\W2CPayDockerTestLifecycle.psd1') -Force
$postgresImage = 'postgres@sha256:42b8b8b29c8a4e933d88943e5b03001a78794905cf786e6e7634e9f2abd5a0d3'
$goImage = 'golang@sha256:1ecb7edf62a0408027bd5729dfd6b1b8766e578e8df93995b225dfd0944eb651'
$migrations = @(Get-ChildItem (Join-Path $root 'migrations') -File -Filter '*.up.sql' |
  Where-Object { $_.Name -match '^(\d{6})_' -and [int]$Matches[1] -le 57 } |
  Sort-Object Name)
if ($migrations.Count -ne 57 -or $migrations[0].Name -notmatch '^000001_' -or
    $migrations[-1].Name -notmatch '^000057_') {
  throw 'exact Schema57 migration set unavailable'
}

$script:coordinatorRunID = ''
$script:coordinatorOutput = ''

Invoke-W2CPayDockerTestScope -NamePrefix 'w2cpay-s57-coordinator-e2e' -Body {
  param($run)

  $script:coordinatorRunID = $run.RunId
  $labels = @(Get-W2CPayDockerTestLabelArguments -Run $run)
  $network = New-W2CPayDockerTestResourceName -Run $run -Component 'net'
  $pgData = New-W2CPayDockerTestResourceName -Run $run -Component 'pgdata'
  $goBuild = New-W2CPayDockerTestResourceName -Run $run -Component 'gobuild'
  $goMod = New-W2CPayDockerTestResourceName -Run $run -Component 'gomod'
  $certs = New-W2CPayDockerTestResourceName -Run $run -Component 'certs'
  $postgres = New-W2CPayDockerTestResourceName -Run $run -Component 'pg16'
  $password = 'fixture-' + $run.RunId
  $admissionPassword = 'admission-' + $run.RunId
  $fencePassword = 'fence-consumption-' + $run.RunId
  $workflowPassword = 'exact-paid-workflow-' + $run.RunId
  $started = $false
  try {
    foreach ($image in @($postgresImage, $goImage)) {
      Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments @(
        'image', 'inspect', $image
      ) -Context "verify pinned image $image" | Out-Null
    }
    Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments (
      @('network', 'create', '--internal') + $labels + @($network)
    ) -Context 'create Schema57 coordinator network' | Out-Null
    foreach ($volume in @($pgData, $goBuild, $goMod, $certs)) {
      Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments (
        @('volume', 'create') + $labels + @($volume)
      ) -Context "create Schema57 coordinator volume $volume" | Out-Null
    }

    $certificate = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable `
      -TimeoutSeconds 120 -AllowedExitCodes (0..255) -Arguments (
        @('run', '--rm', '--pull=never') + $labels + @(
          '--network', 'none',
          '--mount', "type=bind,src=$root,dst=/workspace,readonly",
          '--mount', "type=volume,src=$certs,dst=/certs",
          '--tmpfs', '/tmp:rw,exec,nosuid,nodev,size=128m',
          '-w', '/workspace', '-e', 'HOME=/tmp/home',
          '-e', 'GOCACHE=/tmp/go-build', '-e', 'GOMODCACHE=/tmp/go-mod',
          $goImage, 'go', 'run', './tests/candidates/schema57/coordinator_tls_fixture',
          '-host', $postgres, '-out', '/certs'
        )
      ) -Context 'generate disposable Schema57 coordinator TLS identity'
    if ($certificate.ExitCode -ne 0) {
      throw "Schema57 coordinator TLS generation failed: stdout=$($certificate.StdOut) stderr=$($certificate.StdErr)"
    }

    $fixtureResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable `
      -TimeoutSeconds 600 -AllowedExitCodes (0..255) -Arguments (
        @('run', '--rm') + $labels + @(
          '--mount', "type=bind,src=$root,dst=/workspace,readonly",
          '--mount', "type=volume,src=$goBuild,dst=/go-build",
          '--mount', "type=volume,src=$goMod,dst=/go-mod",
          '--tmpfs', '/tmp:rw,exec,nosuid,nodev,size=256m',
          '-w', '/workspace', '-e', 'HOME=/tmp/home',
          '-e', 'GOCACHE=/go-build', '-e', 'GOMODCACHE=/go-mod',
          $goImage, 'sh', '-euc',
          'mkdir -p /tmp/home; go run ./tests/candidates/schema57/coordinator_e2e_fixture > /tmp/fixture.json; go test -run ''^$'' ./internal/finalityanchorwitnesscoordinatorpgv1 >/dev/null; cat /tmp/fixture.json'
        )
      ) -Context 'build canonical Record fixture and warm coordinator dependencies'
    if ($fixtureResult.ExitCode -ne 0) {
      throw "canonical Record fixture failed: $($fixtureResult.StdErr)"
    }
    $fixture = $fixtureResult.StdOut | ConvertFrom-Json
    foreach ($field in @(
      'request_base64', 'record_base64', 'before_state_base64', 'after_state_base64',
      'manifest_base64', 'durable_intent_base64', 'principal_binding_sha256',
      'locked_intent_sha256', 'fence_spec_base64', 'armed_fence_base64',
      'mechanics_operation_id', 'mechanics_target_id',
      'mechanics_before_sha256', 'mechanics_after_sha256'
    )) {
      if ([string]::IsNullOrWhiteSpace([string]$fixture.$field)) {
        throw "canonical Record fixture omitted $field"
      }
    }

    Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 60 -Arguments (
      @('run', '-d', '--pull=never', '--name', $postgres) + $labels + @(
        '--network', $network,
        '--mount', "type=bind,src=$root,dst=/workspace,readonly",
        '--mount', "type=volume,src=$pgData,dst=/var/lib/postgresql/data",
        '--mount', "type=volume,src=$certs,dst=/certs,readonly",
        '--pids-limit', '256', '--memory', '2g', '--memory-swap', '2g', '--cpus', '2',
        '-e', 'POSTGRES_DB=coordinator_e2e', '-e', 'POSTGRES_USER=postgres',
        '-e', "POSTGRES_PASSWORD=$password", $postgresImage,
        'postgres', '-c', 'synchronous_commit=on', '-c', 'fsync=on',
        '-c', 'full_page_writes=on', '-c', 'max_prepared_transactions=0',
        '-c', 'ssl=on', '-c', 'ssl_cert_file=/certs/server.crt',
        '-c', 'ssl_key_file=/certs/server.key',
        '-c', 'password_encryption=scram-sha-256'
      )
    ) -Context 'start disposable Schema57 coordinator PostgreSQL' | Out-Null
    $started = $true

    $ready = $false
    foreach ($attempt in 1..240) {
      $probe = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable `
        -AllowedExitCodes @(0, 1, 2) -Arguments @(
          'exec', '-e', "PGPASSWORD=$password", $postgres,
          'pg_isready', '-h', '127.0.0.1', '-U', 'postgres', '-d', 'coordinator_e2e'
        ) -Context 'probe Schema57 coordinator PostgreSQL readiness'
      if ($probe.ExitCode -eq 0) { $ready = $true; break }
      Start-Sleep -Milliseconds 250
    }
    if (-not $ready) { throw 'Schema57 coordinator PostgreSQL did not become ready' }

    $migrationCommand = @'
set -eu
export PGPASSWORD="$POSTGRES_PASSWORD"
export PGHOST=127.0.0.1 PGPORT=5432 PGUSER=postgres PGDATABASE=coordinator_e2e
psql -X -v ON_ERROR_STOP=1 -c "CREATE TABLE public.schema_migrations(version bigint NOT NULL,dirty boolean NOT NULL);INSERT INTO public.schema_migrations VALUES(0,false);"
for f in /workspace/migrations/*.up.sql; do
  b="${f##*/}"; v="${b%%_*}"; if [ "$v" -gt 54 ]; then continue; fi
  psql -X -v ON_ERROR_STOP=1 -f "$f"
  psql -X -v ON_ERROR_STOP=1 -c "UPDATE public.schema_migrations SET version=$v,dirty=false"
done
cd /workspace/tests/sql
sed "s/T111111111111111111111111111111111/TBXSw8fM4jpQkGc6zZjsVABFpVN7UvXPdV/g;s/^ROLLBACK;$/COMMIT;/" 071_m55_authoritative_full_funding_fixture.sql |
  psql -X -v ON_ERROR_STOP=1
cd /workspace
for target in 55 56 57; do
  f="$(find /workspace/migrations -maxdepth 1 -type f -name "$(printf '%06d' "$target")_*.up.sql")"
  if [ "$target" -eq 57 ]; then
    psql -X -v ON_ERROR_STOP=1 -c "REVOKE CONNECT ON DATABASE coordinator_e2e FROM PUBLIC; REVOKE ALL ON SCHEMA public FROM PUBLIC"
    printf '%s\n' "$POSTGRES_PASSWORD" > /tmp/postgres_password
    printf '%s\n' "$ADMISSION_PASSWORD" > /tmp/admission_password
    printf '%s\n' "$FENCE_PASSWORD" > /tmp/fence_password
    printf '%s\n' "$WORKFLOW_PASSWORD" > /tmp/workflow_password
    env -u PGPASSWORD \
      W2CPAY_POSTGRES_PASSWORD_FILE=/tmp/postgres_password \
      W2CPAY_DATABASE_FA_ADMISSION_PASSWORD_FILE=/tmp/admission_password \
      W2CPAY_DATABASE_FA_FENCE_CONSUMPTION_PASSWORD_FILE=/tmp/fence_password \
      W2CPAY_DATABASE_FA_EXACT_PAID_WORKFLOW_PASSWORD_FILE=/tmp/workflow_password \
      W2CPAY_FA_EXACT_PAID_LOGIN_SQL=/workspace/db/provision-finality-exact-paid-logins.sql \
      /workspace/deploy/postgres/provision-finality-exact-paid-logins.sh
    env -u PGPASSWORD \
      W2CPAY_POSTGRES_PASSWORD_FILE=/tmp/postgres_password \
      W2CPAY_FA_PRINCIPAL_ID=principal.writer.schema56 \
      W2CPAY_FA_BUSINESS_ROOT_ID=root.finality.primary \
      W2CPAY_FA_PROVISION_SQL=/workspace/db/provision-finality-authority.sql \
      /workspace/deploy/postgres/provision-finality-authority.sh
  fi
  psql -X -v ON_ERROR_STOP=1 -f "$f"
  psql -X -v ON_ERROR_STOP=1 -c "UPDATE public.schema_migrations SET version=$target,dirty=false"
done
rm -f /tmp/postgres_password /tmp/admission_password /tmp/fence_password /tmp/workflow_password
'@
    $migration = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable `
      -TimeoutSeconds 600 -AllowedExitCodes (0..255) -Arguments @(
        'exec', '-e', "POSTGRES_PASSWORD=$password",
        '-e', "ADMISSION_PASSWORD=$admissionPassword",
        '-e', "FENCE_PASSWORD=$fencePassword",
        '-e', "WORKFLOW_PASSWORD=$workflowPassword",
        $postgres, 'sh', '-euc', $migrationCommand
      ) -Context 'apply Schema1 through Schema57 with exact provisioners'
    if ($migration.ExitCode -ne 0) {
      throw "Schema57 coordinator migration failed: $($migration.StdErr)`n$($migration.StdOut)"
    }

    $seed = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable `
      -TimeoutSeconds 300 -AllowedExitCodes (0..255) -Arguments @(
        'exec', '-e', "PGPASSWORD=$password", '-w', '/workspace/tests/candidates/schema57',
        $postgres, 'psql', '-X', '-A', '-t', '-v', 'ON_ERROR_STOP=1',
        '-v', 'facade_seed_only=true',
        '-v', 'facade_real_canonical_seed=true',
        '-v', "facade_request_base64=$($fixture.request_base64)",
        '-v', "facade_record_base64=$($fixture.record_base64)",
        '-v', "facade_before_state_base64=$($fixture.before_state_base64)",
        '-v', "facade_after_state_base64=$($fixture.after_state_base64)",
        '-v', "facade_manifest_base64=$($fixture.manifest_base64)",
        '-v', "facade_durable_intent_base64=$($fixture.durable_intent_base64)",
        '-v', "facade_principal_binding_sha256=$($fixture.principal_binding_sha256)",
        '-v', "facade_locked_intent_sha256=$($fixture.locked_intent_sha256)",
        '-v', "facade_fence_spec_base64=$($fixture.fence_spec_base64)",
        '-v', "facade_armed_fence_base64=$($fixture.armed_fence_base64)",
        '-v', "facade_mechanics_operation_id=$($fixture.mechanics_operation_id)",
        '-v', "facade_mechanics_target_id=$($fixture.mechanics_target_id)",
        '-v', "facade_mechanics_before_sha256=$($fixture.mechanics_before_sha256)",
        '-v', "facade_mechanics_after_sha256=$($fixture.mechanics_after_sha256)",
        '-U', 'postgres', '-d', 'coordinator_e2e', '-f', 'facade_schema54_e2e.sql'
      ) -Context 'seed protected canonical exact-paid delivery'
    if ($seed.ExitCode -ne 0 -or $seed.StdOut -notmatch '(?m)^FACADE_SEED_ONLY\|1\r?$') {
      throw "Schema57 coordinator seed failed: $($seed.StdErr)`n$($seed.StdOut)"
    }

    $tlsQuery = 'sslmode=verify-full&sslrootcert=/run-fixture-certs/ca.crt'
    $adminDSN = "postgres://postgres:$password@${postgres}:5432/coordinator_e2e?$tlsQuery"
    $admissionDSN = "postgres://w2cpay_fa_admission_login:$admissionPassword@${postgres}:5432/coordinator_e2e?$tlsQuery"
    $fenceDSN = "postgres://w2cpay_fa_fence_consumption_login:$fencePassword@${postgres}:5432/coordinator_e2e?$tlsQuery"
    $workflowDSN = "postgres://w2cpay_fa_exact_paid_workflow_login:$workflowPassword@${postgres}:5432/coordinator_e2e?$tlsQuery"
    $goTest = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable `
      -TimeoutSeconds 600 -AllowedExitCodes (0..255) -Arguments (
        @('run', '--rm') + $labels + @(
          '--network', $network,
          '--mount', "type=bind,src=$root,dst=/workspace,readonly",
          '--mount', "type=volume,src=$goBuild,dst=/go-build",
          '--mount', "type=volume,src=$goMod,dst=/go-mod",
          '--mount', "type=volume,src=$certs,dst=/run-fixture-certs,readonly",
          '--tmpfs', '/tmp:rw,exec,nosuid,nodev,size=512m',
          '-w', '/workspace', '-e', 'HOME=/tmp/home',
          '-e', 'GOCACHE=/go-build', '-e', 'GOMODCACHE=/go-mod',
          '-e', 'W2CPAY_FA_COORDINATOR_E2E_READY=1',
          '-e', "W2CPAY_FA_COORDINATOR_E2E_ADMIN_DSN=$adminDSN",
          '-e', "W2CPAY_FA_COORDINATOR_E2E_ADMISSION_DSN=$admissionDSN",
          '-e', "W2CPAY_FA_COORDINATOR_E2E_FENCE_DSN=$fenceDSN",
          '-e', "W2CPAY_FA_COORDINATOR_E2E_WORKFLOW_DSN=$workflowDSN",
          $goImage, 'sh', '-euc',
          'mkdir -p /tmp/home; go test -v -count=1 -timeout=120s ./internal/finalityanchorwitnesscoordinatorpgv1 -run ^TestRealPGDeliveryAppliesExactPaidOnceV1$'
        )
      ) -Context 'run real Schema57 coordinator delivery E2E'
    if ($goTest.ExitCode -ne 0) {
      throw "Schema57 coordinator Go E2E failed: $($goTest.StdErr)`n$($goTest.StdOut)"
    }

    $evidenceSQL = @'
SELECT 'COORDINATOR_DELIVERY_E2E|' || job.state || '|' || job.last_result || '|' ||
  invoice.status || '|' ||
  (SELECT count(*) FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2.workflow_effect_receipts) || '|' ||
  (SELECT count(*) FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2.consumer_outbox_acks)
FROM w2cpay_finality_anchor_witness_admission_pg_v2.exact_paid_delivery_jobs AS job
CROSS JOIN payments.invoices AS invoice
WHERE job.intent_id='intent.writer.schema56'
  AND invoice.invoice_no='inv_01K07100000000000000000000';
'@
    $evidence = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable `
      -AllowedExitCodes (0..255) -Arguments @(
        'exec', '-e', "PGPASSWORD=$password", $postgres,
        'psql', '-X', '-A', '-t', '-v', 'ON_ERROR_STOP=1',
        '-U', 'postgres', '-d', 'coordinator_e2e', '-c', $evidenceSQL
      ) -Context 'query Schema57 coordinator E2E evidence'
    if ($evidence.ExitCode -ne 0 -or
        $evidence.StdOut -notmatch '(?m)^COORDINATOR_DELIVERY_E2E\|APPLIED\|APPLIED_EXACT\|PAID\|1\|1\r?$') {
      throw "Schema57 coordinator evidence drifted: $($evidence.StdErr)`n$($evidence.StdOut)"
    }
    $script:coordinatorOutput = $evidence.StdOut.Trim()
  }
  catch {
    $failure = $_
    if ($started) {
      try {
        $logs = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable `
          -AllowedExitCodes (0..255) -Arguments @('logs', '--tail', '240', $postgres) `
          -Context 'capture bounded Schema57 coordinator PostgreSQL logs'
        [Console]::Error.WriteLine(($logs.StdErr + "`n" + $logs.StdOut))
      }
      catch { }
    }
    throw $failure
  }
  finally {
    $password = $null
    $admissionPassword = $null
    $fencePassword = $null
    $workflowPassword = $null
  }
}

Write-Output $script:coordinatorOutput
Write-Output "RUN_ID=$script:coordinatorRunID"
Write-Output 'DOCKER_RESIDUE=0'
