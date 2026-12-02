[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

if ($env:W2CPAY_RUN_FINALITY_ACTIVATION_FENCE_CANDIDATE -ne
    'I_UNDERSTAND_THIS_CREATES_AND_DESTROYS_ONE_DISPOSABLE_SCHEMA54_PG16_FIXTURE') {
  throw 'explicit disposable finality-activation fence candidate opt-in required'
}

$root = (Resolve-Path (Join-Path $PSScriptRoot '..\..\..')).Path
Import-Module (Join-Path $root 'tests\docker\W2CPayDockerTestLifecycle.psd1') -Force

$frozenContract = Join-Path $root 'docs\security\h1-finality-activation-fence-acceptance-contract-20260804.md'
$frozenContractSha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $frozenContract).Hash.ToLowerInvariant()
if ($frozenContractSha256 -ne '3a3e05284265926a1b3b1cacf0bcde30e608a88eb7652a1c89d78278a14f1650') {
  throw "frozen finality-activation acceptance contract drifted: $frozenContractSha256"
}

$migrations = @(Get-ChildItem (Join-Path $root 'migrations') -File -Filter '*.up.sql' |
  Where-Object { $_.Name -match '^(\d{6})_' -and [int]$Matches[1] -le 54 } |
  Sort-Object Name)
$versions = @($migrations | ForEach-Object {
  if ($_.Name -notmatch '^(\d{6})_') { throw "invalid migration: $($_.Name)" }
  [int]$Matches[1]
})
if ($migrations.Count -ne 54 -or
    @(Compare-Object -ReferenceObject @(1..54) -DifferenceObject $versions).Count -ne 0) {
  throw 'exact contiguous historical Schema54 migration set is unavailable'
}
$migrationNumbers = @(Get-ChildItem (Join-Path $root 'migrations') -File -Filter '*.up.sql' |
  Where-Object { $_.Name -match '^(\d{6})_' } |
  ForEach-Object { [int]$Matches[1] })
if (@($migrationNumbers | Where-Object { $_ -ge 56 }).Count -ne 0) {
  throw 'candidate must not create or depend on a production migration numbered 56 or later'
}
$releaseSource = Get-Content -Raw -LiteralPath (Join-Path $root 'internal\platform\migration\migration.go')
if ($releaseSource -notmatch '(?m)^\s*ReleaseSchemaMax\s+uint\s*=\s*54\s*$') {
  throw 'compiled ReleaseSchemaMax is not exactly 54'
}

$script:runId = ''
$script:output = [Collections.Generic.List[string]]::new()

Invoke-W2CPayDockerTestScope -NamePrefix 'w2cpay-finality-fence' -Body {
  param($run)
  $script:runId = $run.RunId
  $labels = @(Get-W2CPayDockerTestLabelArguments -Run $run)
  $network = New-W2CPayDockerTestResourceName -Run $run -Component 'net'
  $volume = New-W2CPayDockerTestResourceName -Run $run -Component 'pgdata'
  $postgres = New-W2CPayDockerTestResourceName -Run $run -Component 'pg16'
  $password = 'fixture-' + $run.RunId.Substring(0,16)
  $database = 'w2cpay_finality_activation_fence_candidate'
  $boundedPgOptions = '-c statement_timeout=20000 -c lock_timeout=10000'
  $started = $false
  try {
    Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments (
      @('network','create','--internal') + $labels + @($network)
    ) -Context 'create finality-activation candidate network' | Out-Null
    Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments (
      @('volume','create') + $labels + @($volume)
    ) -Context 'create finality-activation candidate data volume' | Out-Null
    Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 60 -Arguments (
      @('run','-d','--name',$postgres) + $labels + @(
        '--network',$network,
        '--mount',"type=bind,src=$root,dst=/workspace,readonly",
        '--mount',"type=volume,src=$volume,dst=/var/lib/postgresql/data",
        '-e',"POSTGRES_DB=$database",'-e','POSTGRES_USER=postgres',
        '-e',"POSTGRES_PASSWORD=$password",'postgres:16.14-alpine3.23')
    ) -Context 'start disposable PostgreSQL 16 fixture' | Out-Null
    $started = $true

    $ready = $false
    foreach ($attempt in 1..80) {
      $probe = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable `
        -TimeoutSeconds 30 -AllowedExitCodes @(0,1,2) -Arguments @(
          'exec','-e',"PGPASSWORD=$password",$postgres,'pg_isready','-h','127.0.0.1',
          '-U','postgres','-d',$database) -Context 'probe disposable PostgreSQL'
      if ($probe.ExitCode -eq 0) { $ready = $true; break }
      Start-Sleep -Milliseconds 250
    }
    if (-not $ready) { throw 'finality-activation PostgreSQL fixture did not become ready' }

    $migrationScript = @'
set -eu
psql -X -v ON_ERROR_STOP=1 -U postgres -d "$POSTGRES_DB" -c "CREATE TABLE public.schema_migrations(version bigint NOT NULL,dirty boolean NOT NULL);INSERT INTO public.schema_migrations VALUES(0,false);"
for f in /workspace/migrations/*.up.sql; do
  b="${f##*/}"; v="${b%%_*}"
  if [ "$v" -gt 54 ]; then continue; fi
  psql -X -v ON_ERROR_STOP=1 -U postgres -d "$POSTGRES_DB" -c "UPDATE public.schema_migrations SET dirty=true"
  psql -X -v ON_ERROR_STOP=1 -U postgres -d "$POSTGRES_DB" -f "$f"
  psql -X -v ON_ERROR_STOP=1 -U postgres -d "$POSTGRES_DB" -c "UPDATE public.schema_migrations SET version=$v,dirty=false"
done
'@
    $migrationResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable `
      -TimeoutSeconds 600 -AllowedExitCodes (0..255) -Arguments @(
        'exec','-e',"PGPASSWORD=$password",'-e',"POSTGRES_DB=$database",$postgres,
        'sh','-ec',$migrationScript) -Context 'apply exact historical Schema54'
    if ($migrationResult.ExitCode -ne 0) {
      $detail = ($migrationResult.StdErr + "`n" + $migrationResult.StdOut).Trim()
      if ($detail.Length -gt 12000) { $detail = $detail.Substring($detail.Length - 12000) }
      throw "Schema54 migration failed: $detail"
    }

    $fingerprintSql = @'
WITH ns AS (
 SELECT oid,nspname,nspowner,nspacl FROM pg_catalog.pg_namespace
 WHERE left(nspname,3)<>'pg_' AND nspname<>'information_schema'
   AND nspname<>'finality_activation_fence_candidate'
), items(item) AS (
 SELECT 'NS|'||n.oid||'|'||n.nspowner||'|'||coalesce(n.nspacl::text,'<NULL>') FROM ns n
 UNION ALL
 SELECT 'PROC|'||p.oid||'|'||p.proowner||'|'||coalesce(p.proacl::text,'<NULL>')||'|'||
        coalesce(p.proconfig::text,'<NULL>')||'|'||CASE WHEN p.prokind='a' THEN p.prosrc
        ELSE pg_catalog.pg_get_functiondef(p.oid) END
 FROM pg_catalog.pg_proc p WHERE p.pronamespace IN(SELECT oid FROM ns)
 UNION ALL
 SELECT 'TYPE|'||t.oid||'|'||t.typowner||'|'||t.typtype::text||'|'||t.typcategory::text||'|'||
        coalesce(t.typacl::text,'<NULL>')
 FROM pg_catalog.pg_type t WHERE t.typnamespace IN(SELECT oid FROM ns)
 UNION ALL
 SELECT 'REL|'||c.oid||'|'||c.relkind::text||'|'||c.relowner||'|'||coalesce(c.relacl::text,'<NULL>')
 FROM pg_catalog.pg_class c WHERE c.relnamespace IN(SELECT oid FROM ns)
 UNION ALL
 SELECT 'COL|'||a.attrelid||'|'||a.attnum||'|'||a.attname||'|'||a.atttypid||'|'||
        a.attnotnull||'|'||coalesce(a.attacl::text,'<NULL>')||'|'||
        coalesce(pg_catalog.pg_get_expr(d.adbin,d.adrelid),'<NULL>')
 FROM pg_catalog.pg_attribute a JOIN pg_catalog.pg_class c ON c.oid=a.attrelid
 LEFT JOIN pg_catalog.pg_attrdef d ON d.adrelid=a.attrelid AND d.adnum=a.attnum
 WHERE c.relnamespace IN(SELECT oid FROM ns) AND a.attnum>0 AND NOT a.attisdropped
 UNION ALL
 SELECT 'CON|'||c.oid||'|'||c.conrelid||'|'||pg_catalog.pg_get_constraintdef(c.oid,true)
 FROM pg_catalog.pg_constraint c WHERE c.connamespace IN(SELECT oid FROM ns)
 UNION ALL
 SELECT 'IDX|'||i.indexrelid||'|'||pg_catalog.pg_get_indexdef(i.indexrelid)
 FROM pg_catalog.pg_index i JOIN pg_catalog.pg_class c ON c.oid=i.indrelid
 WHERE c.relnamespace IN(SELECT oid FROM ns)
 UNION ALL
 SELECT 'TRG|'||t.oid||'|'||t.tgenabled::text||'|'||pg_catalog.pg_get_triggerdef(t.oid,true)
 FROM pg_catalog.pg_trigger t JOIN pg_catalog.pg_class c ON c.oid=t.tgrelid
 WHERE c.relnamespace IN(SELECT oid FROM ns)
 UNION ALL
 SELECT 'POL|'||p.oid||'|'||p.polrelid||'|'||p.polcmd::text||'|'||p.polpermissive||'|'||
        coalesce(p.polroles::text,'<NULL>')||'|'||coalesce(pg_catalog.pg_get_expr(p.polqual,p.polrelid),'<NULL>')||'|'||
        coalesce(pg_catalog.pg_get_expr(p.polwithcheck,p.polrelid),'<NULL>')
 FROM pg_catalog.pg_policy p JOIN pg_catalog.pg_class c ON c.oid=p.polrelid
 WHERE c.relnamespace IN(SELECT oid FROM ns)
 UNION ALL
 SELECT 'ROLE|'||r.oid||'|'||r.rolname||'|'||r.rolsuper||'|'||r.rolinherit||'|'||
        r.rolcreaterole||'|'||r.rolcreatedb||'|'||r.rolcanlogin||'|'||r.rolreplication||'|'||r.rolbypassrls||'|'||
        r.rolconnlimit||'|'||coalesce(r.rolvaliduntil::text,'<NULL>')||'|'||coalesce(r.rolconfig::text,'<NULL>')
 FROM pg_catalog.pg_roles r
 UNION ALL
 SELECT 'MEMBER|'||m.roleid||'|'||m.member||'|'||m.grantor||'|'||m.admin_option||'|'||
        m.inherit_option||'|'||m.set_option
 FROM pg_catalog.pg_auth_members m
 UNION ALL
 SELECT 'DBSETTING|'||s.setdatabase||'|'||s.setrole||'|'||coalesce(s.setconfig::text,'<NULL>')
 FROM pg_catalog.pg_db_role_setting s
 UNION ALL
 SELECT 'DEFAULTACL|'||d.oid||'|'||d.defaclrole||'|'||d.defaclnamespace||'|'||d.defaclobjtype::text||'|'||
        coalesce(d.defaclacl::text,'<NULL>')
 FROM pg_catalog.pg_default_acl d
 WHERE d.defaclnamespace=0 OR d.defaclnamespace IN(SELECT oid FROM ns)
 UNION ALL
 SELECT 'DB|'||d.oid||'|'||d.datdba||'|'||coalesce(d.datacl::text,'<NULL>')
 FROM pg_catalog.pg_database d WHERE d.datname=pg_catalog.current_database()
)
SELECT count(*)::text||'|'||pg_catalog.md5(pg_catalog.string_agg(item,E'\n' ORDER BY item)) FROM items;
'@
    $beforeResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable `
      -TimeoutSeconds 90 -AllowedExitCodes (0..255) -Arguments @(
        'exec','-e',"PGPASSWORD=$password",$postgres,'psql','-X','-A','-t',
        '-v','ON_ERROR_STOP=1','-U','postgres','-d',$database,'-c',$fingerprintSql
      ) -Context 'fingerprint production catalog before candidate'
    if ($beforeResult.ExitCode -ne 0) { throw "pre-candidate fingerprint failed: $($beforeResult.StdErr)" }
    $before = $beforeResult.StdOut.Trim()
    if ($before -notmatch '^\d+\|[0-9a-f]{32}$') { throw "invalid catalog fingerprint: $before" }

    foreach ($file in @('candidate.sql','contract.sql')) {
      $result = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable `
        -TimeoutSeconds 240 -AllowedExitCodes (0..255) -Arguments @(
        'exec','-e',"PGPASSWORD=$password",'-w','/workspace/tests/candidates/finality_activation_fence',
          '-e',"PGOPTIONS=$boundedPgOptions",
          $postgres,'psql','-X','-A','-t','-v','ON_ERROR_STOP=1','-U','postgres','-d',$database,
          '-f',$file) -Context "run finality-activation candidate $file"
      if ($result.ExitCode -ne 0) {
        $detail = ($result.StdErr + "`n" + $result.StdOut).Trim()
        if ($detail.Length -gt 16000) { $detail = $detail.Substring($detail.Length - 16000) }
        throw "finality-activation candidate $file failed: $detail"
      }
      if ($file -eq 'contract.sql') {
        if ($result.StdOut -notmatch '(?m)^FINALITY_ACTIVATION_FENCE_STATIC_OK\|1\r?$') {
          throw 'static contract omitted exact database-protocol success marker'
        }
        if ($result.StdOut -notmatch '(?m)^H1_EXTERNAL_ADMISSION_UNSATISFIED\|signature_verifier=ABSENT\|live_deployment_gate=ABSENT\r?$') {
          throw 'static contract did not explicitly preserve the unsatisfied external-admission boundary'
        }
        [void]$script:output.Add($result.StdOut.Trim())
      }
    }

    $concurrency = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable `
      -TimeoutSeconds 300 -AllowedExitCodes (0..255) -Arguments @(
        'exec','-e',"PGPASSWORD=$password",'-e',"POSTGRES_DB=$database",'-e',"PGOPTIONS=$boundedPgOptions",
        '-w','/workspace/tests/candidates/finality_activation_fence',$postgres,
        'sh','concurrency.sh') -Context 'run finality-activation concurrency contract'
    if ($concurrency.ExitCode -ne 0) {
      $detail = ($concurrency.StdErr + "`n" + $concurrency.StdOut).Trim()
      if ($detail.Length -gt 20000) { $detail = $detail.Substring($detail.Length - 20000) }
      throw "finality-activation concurrency failed: $detail"
    }
    if ($concurrency.StdOut -notmatch '(?m)^FINALITY_ACTIVATION_FENCE_CONCURRENCY_OK\|1\r?$') {
      throw 'concurrency contract omitted exact success marker'
    }
    [void]$script:output.Add($concurrency.StdOut.Trim())

    $afterResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable `
      -TimeoutSeconds 90 -AllowedExitCodes (0..255) -Arguments @(
        'exec','-e',"PGPASSWORD=$password",$postgres,'psql','-X','-A','-t',
        '-v','ON_ERROR_STOP=1','-U','postgres','-d',$database,'-c',$fingerprintSql
      ) -Context 'fingerprint production catalog after candidate'
    if ($afterResult.ExitCode -ne 0) { throw "post-candidate fingerprint failed: $($afterResult.StdErr)" }
    $after = $afterResult.StdOut.Trim()
    if ($after -ne $before) { throw "production catalog changed: before=$before after=$after" }
    [void]$script:output.Add("CATALOG_FINGERPRINT_OK|$after")
  }
  catch {
    $failure = $_
    $logs = ''
    if ($started) {
      try {
        $lr = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable `
          -TimeoutSeconds 10 -AllowedExitCodes @(0,1) -Arguments @(
            'logs','--tail','200',$postgres) -Context 'capture bounded candidate diagnostics'
        $logs = ($lr.StdOut + "`n" + $lr.StdErr).Replace($password,'[REDACTED]').Trim()
        if ($logs.Length -gt 12000) { $logs = $logs.Substring($logs.Length - 12000) }
      }
      catch { $logs = "diagnostic capture failed: $($_.Exception.Message)" }
    }
    throw "finality-activation fence candidate failed: $($failure.Exception.Message); bounded_logs=$logs"
  }
  finally { $password = $null }
}

$script:output | ForEach-Object { Write-Output $_ }
Write-Output 'H1_STATUS=OPEN'
Write-Output "RUN_ID=$script:runId"
Write-Output 'DOCKER_RESIDUE=0'
