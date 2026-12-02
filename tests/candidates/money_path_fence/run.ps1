[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

if ($env:W2CPAY_RUN_MONEY_PATH_FENCE_CANDIDATE -ne
    'I_UNDERSTAND_THIS_CREATES_AND_DESTROYS_ONE_DISPOSABLE_SCHEMA54_PG16_FIXTURE') {
  throw 'explicit disposable money-path fence candidate opt-in required'
}

$root = (Resolve-Path (Join-Path $PSScriptRoot '..\..\..')).Path
Import-Module (Join-Path $root 'tests\docker\W2CPayDockerTestLifecycle.psd1') -Force

$migrations = @(Get-ChildItem (Join-Path $root 'migrations') -File -Filter '*.up.sql' |
  Where-Object { $_.Name -match '^(\d{6})_' -and [int]$Matches[1] -le 54 } |
  Sort-Object Name)
if ($migrations.Count -ne 54 -or $migrations[0].Name -notmatch '^000001_' -or
    $migrations[-1].Name -notmatch '^000054_') {
  throw 'exact historical Schema54 migration set is unavailable'
}
$actualVersions = @($migrations | ForEach-Object {
  if ($_.Name -notmatch '^(\d{6})_') { throw "invalid migration name: $($_.Name)" }
  [int]$Matches[1]
})
if (@(Compare-Object -ReferenceObject @(1..54) -DifferenceObject $actualVersions).Count -ne 0) {
  throw 'historical Schema54 migrations are not the exact contiguous 000001..000054 set'
}

$script:runId = ''
$script:testOutput = [Collections.Generic.List[string]]::new()

Invoke-W2CPayDockerTestScope -NamePrefix 'w2cpay-money-fence' -Body {
  param($run)

  $script:runId = $run.RunId
  $labels = @(Get-W2CPayDockerTestLabelArguments -Run $run)
  $network = New-W2CPayDockerTestResourceName -Run $run -Component 'net'
  $volume = New-W2CPayDockerTestResourceName -Run $run -Component 'pgdata'
  $postgres = New-W2CPayDockerTestResourceName -Run $run -Component 'pg16'
  $password = 'fixture-' + $run.RunId.Substring(0, 16)
  $database = 'w2cpay_money_fence_candidate'
  $started = $false

  try {
    Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments (
      @('network', 'create', '--internal') + $labels + @($network)
    ) -Context 'create money-path fence candidate network' | Out-Null
    Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments (
      @('volume', 'create') + $labels + @($volume)
    ) -Context 'create money-path fence candidate PostgreSQL volume' | Out-Null

    Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 60 -Arguments (
      @('run', '-d', '--name', $postgres) + $labels + @(
        '--network', $network,
        '--mount', "type=bind,src=$root,dst=/workspace,readonly",
        '--mount', "type=volume,src=$volume,dst=/var/lib/postgresql/data",
        '-e', "POSTGRES_DB=$database",
        '-e', 'POSTGRES_USER=postgres',
        '-e', "POSTGRES_PASSWORD=$password",
        'postgres:16.14-alpine3.23'
      )
    ) -Context 'start disposable money-path fence PostgreSQL' | Out-Null
    $started = $true

    $ready = $false
    foreach ($attempt in 1..80) {
      $probe = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 30 `
        -AllowedExitCodes @(0, 1, 2) -Arguments @(
          'exec', '-e', "PGPASSWORD=$password", $postgres,
          'pg_isready', '-h', '127.0.0.1', '-U', 'postgres', '-d', $database
        ) -Context 'probe disposable money-path fence PostgreSQL'
      if ($probe.ExitCode -eq 0) { $ready = $true; break }
      Start-Sleep -Milliseconds 250
    }
    if (-not $ready) { throw 'money-path fence PostgreSQL did not become ready' }

    $migrationScript = @'
set -eu
psql -X -v ON_ERROR_STOP=1 -U postgres -d "$POSTGRES_DB" -c "CREATE TABLE public.schema_migrations(version bigint NOT NULL,dirty boolean NOT NULL);INSERT INTO public.schema_migrations VALUES(0,false);"
for f in /workspace/migrations/*.up.sql; do
  b="${f##*/}"
  v="${b%%_*}"
  if [ "$v" -gt 54 ]; then continue; fi
  psql -X -v ON_ERROR_STOP=1 -U postgres -d "$POSTGRES_DB" -c "UPDATE public.schema_migrations SET dirty=true"
  psql -X -v ON_ERROR_STOP=1 -U postgres -d "$POSTGRES_DB" -f "$f"
  psql -X -v ON_ERROR_STOP=1 -U postgres -d "$POSTGRES_DB" -c "UPDATE public.schema_migrations SET version=$v,dirty=false"
done
'@
    $migrationResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable `
      -TimeoutSeconds 600 -AllowedExitCodes (0..255) -Arguments @(
        'exec', '-e', "PGPASSWORD=$password", '-e', "POSTGRES_DB=$database",
        $postgres, 'sh', '-ec', $migrationScript
      ) -Context 'apply exact historical Schema54 migrations'
    if ($migrationResult.ExitCode -ne 0) {
      $detail = ($migrationResult.StdErr + "`n" + $migrationResult.StdOut).Trim()
      if ($detail.Length -gt 12000) { $detail = $detail.Substring($detail.Length - 12000) }
      throw "Schema54 migration failed: $detail"
    }

    # Fingerprint only objects that existed before the isolated overlay. New
    # candidate-schema objects and only the five exact overlay infra signatures
    # are excluded; definitions, triggers, ACLs, and outgoing dependencies of
    # every existing non-system object remain in scope.  Prefix wildcards are
    # intentionally forbidden so a similarly named production object cannot be
    # hidden from this check.
    $catalogFingerprintSql = @'
WITH prod_namespaces AS (
  SELECT oid,nspname,nspowner,nspacl
  FROM pg_catalog.pg_namespace
  WHERE left(nspname,3)<>'pg_' AND nspname<>'information_schema'
    AND nspname<>'money_path_fence_candidate'
),
prod_procs AS (
  SELECT p.* FROM pg_catalog.pg_proc p
  JOIN prod_namespaces n ON n.oid=p.pronamespace
  WHERE p.oid <> ALL (ARRAY[
    coalesce(pg_catalog.to_regprocedure(
      'infra.money_path_fence_key_v1(character varying,character varying,uuid)'),0::oid),
    coalesce(pg_catalog.to_regprocedure(
      'infra.money_path_global_gate_key_v1(bigint)'),0::oid),
    coalesce(pg_catalog.to_regprocedure(
      'infra.acquire_money_path_global_gate_v1(bigint,character varying)'),0::oid),
    coalesce(pg_catalog.to_regprocedure(
      'infra.acquire_money_path_fence_v1(character varying,character varying,uuid,bigint)'),0::oid),
    coalesce(pg_catalog.to_regprocedure(
      'infra.acquire_money_path_fences_v1(jsonb,bigint)'),0::oid)
  ]::oid[])
),
prod_triggers AS (
  SELECT t.* FROM pg_catalog.pg_trigger t
  JOIN pg_catalog.pg_class c ON c.oid=t.tgrelid
  JOIN prod_namespaces n ON n.oid=c.relnamespace
),
items(item) AS (
  SELECT 'PROC|'||p.oid||'|'||p.prokind::text||'|'||p.proowner||'|'||
         coalesce(p.proacl::text,'<NULL>')||'|'||coalesce(p.proconfig::text,'<NULL>')||'|'||
         CASE WHEN p.prokind='a' THEN
           p.proname||'('||pg_catalog.pg_get_function_identity_arguments(p.oid)||')|'||
           p.prorettype||'|'||p.proargtypes::text||'|'||p.prosrc
         ELSE pg_catalog.pg_get_functiondef(p.oid) END
  FROM prod_procs p
  UNION ALL
  SELECT 'TRIGGER|'||t.oid||'|'||t.tgenabled::text||'|'||t.tgisinternal||'|'||
         pg_catalog.pg_get_triggerdef(t.oid,true)
  FROM prod_triggers t
  UNION ALL
  SELECT 'NAMESPACE_ACL|'||n.oid||'|'||n.nspowner||'|'||coalesce(n.nspacl::text,'<NULL>')
  FROM prod_namespaces n
  UNION ALL
  SELECT 'RELATION_ACL|'||c.oid||'|'||c.relowner||'|'||c.relkind::text||'|'||
         coalesce(c.relacl::text,'<NULL>')
  FROM pg_catalog.pg_class c JOIN prod_namespaces n ON n.oid=c.relnamespace
  UNION ALL
  SELECT 'DATABASE_ACL|'||d.oid||'|'||d.datdba||'|'||coalesce(d.datacl::text,'<NULL>')
  FROM pg_catalog.pg_database d WHERE d.datname=pg_catalog.current_database()
  UNION ALL
  SELECT 'DEFAULT_ACL|'||a.oid||'|'||a.defaclrole||'|'||a.defaclnamespace||'|'||
         a.defaclobjtype::text||'|'||coalesce(a.defaclacl::text,'<NULL>')
  FROM pg_catalog.pg_default_acl a
  WHERE a.defaclnamespace=0 OR a.defaclnamespace IN (SELECT oid FROM prod_namespaces)
  UNION ALL
  SELECT 'PROC_DEP|'||d.classid||'|'||d.objid||'|'||d.objsubid||'|'||
         d.refclassid||'|'||d.refobjid||'|'||d.refobjsubid||'|'||d.deptype::text
  FROM pg_catalog.pg_depend d
  WHERE d.classid='pg_catalog.pg_proc'::regclass AND d.objid IN (SELECT oid FROM prod_procs)
  UNION ALL
  SELECT 'TRIGGER_DEP|'||d.classid||'|'||d.objid||'|'||d.objsubid||'|'||
         d.refclassid||'|'||d.refobjid||'|'||d.refobjsubid||'|'||d.deptype::text
  FROM pg_catalog.pg_depend d
  WHERE d.classid='pg_catalog.pg_trigger'::regclass AND d.objid IN (SELECT oid FROM prod_triggers)
)
SELECT count(*)::text||'|'||pg_catalog.md5(pg_catalog.string_agg(item,E'\n' ORDER BY item))
FROM items;
'@
    $fingerprintBeforeResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable `
      -TimeoutSeconds 90 -AllowedExitCodes (0..255) -Arguments @(
        'exec', '-e', "PGPASSWORD=$password", $postgres, 'psql', '-X', '-A', '-t',
        '-v', 'ON_ERROR_STOP=1', '-U', 'postgres', '-d', $database,
        '-c', $catalogFingerprintSql
      ) -Context 'fingerprint pre-overlay production catalog'
    if ($fingerprintBeforeResult.ExitCode -ne 0) {
      throw "pre-overlay catalog fingerprint failed: $($fingerprintBeforeResult.StdErr)"
    }
    $fingerprintBefore = $fingerprintBeforeResult.StdOut.Trim()
    if ($fingerprintBefore -notmatch '^\d+\|[0-9a-f]{32}$') {
      throw "invalid pre-overlay catalog fingerprint: $fingerprintBefore"
    }

    foreach ($name in @('candidate.sql', 'contract.sql')) {
      $result = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable `
        -TimeoutSeconds 150 -AllowedExitCodes (0..255) -Arguments @(
          'exec', '-e', "PGPASSWORD=$password",
          '-w', '/workspace/tests/candidates/money_path_fence',
          $postgres, 'psql', '-X', '-A', '-t', '-v', 'ON_ERROR_STOP=1',
          '-U', 'postgres', '-d', $database, '-f', $name
        ) -Context "run money-path fence candidate $name"
      if ($result.ExitCode -ne 0) {
        $detail = ($result.StdErr + "`n" + $result.StdOut).Trim()
        if ($detail.Length -gt 12000) { $detail = $detail.Substring($detail.Length - 12000) }
        throw "money-path fence candidate $name failed: $detail"
      }
      if ($name -eq 'contract.sql') {
        if ($result.StdOut -notmatch '(?m)^MONEY_PATH_FENCE_STATIC_CONTRACT_OK\|1\r?$') {
          throw 'money-path fence static contract omitted exact success marker'
        }
        [void]$script:testOutput.Add($result.StdOut.Trim())
      }
    }

    $concurrency = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable `
      -TimeoutSeconds 120 -AllowedExitCodes (0..255) -Arguments @(
        'exec', '-e', "PGPASSWORD=$password", '-e', "POSTGRES_DB=$database",
        '-w', '/workspace/tests/candidates/money_path_fence',
        $postgres, 'sh', 'concurrency.sh'
      ) -Context 'run money-path fence concurrency/crash contract'
    if ($concurrency.ExitCode -ne 0) {
      $detail = ($concurrency.StdErr + "`n" + $concurrency.StdOut).Trim()
      if ($detail.Length -gt 12000) { $detail = $detail.Substring($detail.Length - 12000) }
      throw "money-path fence concurrency contract failed: $detail"
    }
    if ($concurrency.StdOut -notmatch '(?m)^MONEY_PATH_FENCE_CONCURRENCY_OK\|1\r?$') {
      throw 'money-path fence concurrency contract omitted exact success marker'
    }
    [void]$script:testOutput.Add($concurrency.StdOut.Trim())

    $fingerprintAfterResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable `
      -TimeoutSeconds 90 -AllowedExitCodes (0..255) -Arguments @(
        'exec', '-e', "PGPASSWORD=$password", $postgres, 'psql', '-X', '-A', '-t',
        '-v', 'ON_ERROR_STOP=1', '-U', 'postgres', '-d', $database,
        '-c', $catalogFingerprintSql
      ) -Context 'fingerprint post-overlay production catalog'
    if ($fingerprintAfterResult.ExitCode -ne 0) {
      throw "post-overlay catalog fingerprint failed: $($fingerprintAfterResult.StdErr)"
    }
    $fingerprintAfter = $fingerprintAfterResult.StdOut.Trim()
    if ($fingerprintAfter -ne $fingerprintBefore) {
      throw "production catalog fingerprint changed across overlay: before=$fingerprintBefore after=$fingerprintAfter"
    }
    [void]$script:testOutput.Add("CATALOG_FINGERPRINT_OK|$fingerprintAfter")
  }
  catch {
    $failure = $_
    $logs = ''
    if ($started) {
      try {
        $logResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable `
          -TimeoutSeconds 10 -AllowedExitCodes @(0, 1) -Arguments @(
            'logs', '--tail', '200', $postgres
          ) -Context 'capture bounded money-path fence diagnostics'
        $logs = ($logResult.StdOut + "`n" + $logResult.StdErr).Replace($password, '[REDACTED]').Trim()
        if ($logs.Length -gt 12000) { $logs = $logs.Substring($logs.Length - 12000) }
      }
      catch { $logs = "diagnostic capture failed: $($_.Exception.Message)" }
    }
    throw "money-path fence candidate failed: $($failure.Exception.Message); bounded_logs=$logs"
  }
  finally { $password = $null }
}

$script:testOutput | ForEach-Object { Write-Output $_ }
Write-Output "RUN_ID=$script:runId"
Write-Output 'DOCKER_RESIDUE=0'
