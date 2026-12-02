[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

if ($env:W2CPAY_RUN_LATE_EVIDENCE_TOMBSTONE_CANDIDATE -ne
    'I_UNDERSTAND_THIS_CREATES_AND_DESTROYS_ONE_DISPOSABLE_SCHEMA54_PG16_FIXTURE') {
  throw 'explicit disposable late-evidence tombstone candidate opt-in required'
}

$root = (Resolve-Path (Join-Path $PSScriptRoot '..\..\..')).Path
Import-Module (Join-Path $root 'tests\docker\W2CPayDockerTestLifecycle.psd1') -Force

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

$script:runId = ''
$script:output = [Collections.Generic.List[string]]::new()

Invoke-W2CPayDockerTestScope -NamePrefix 'w2cpay-late-tombstone' -Body {
  param($run)
  $script:runId = $run.RunId
  $labels = @(Get-W2CPayDockerTestLabelArguments -Run $run)
  $network = New-W2CPayDockerTestResourceName -Run $run -Component 'net'
  $volume = New-W2CPayDockerTestResourceName -Run $run -Component 'pgdata'
  $postgres = New-W2CPayDockerTestResourceName -Run $run -Component 'pg16'
  $password = 'fixture-' + $run.RunId.Substring(0,16)
  $database = 'w2cpay_late_tombstone_candidate'
  $started = $false
  try {
    Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments (
      @('network','create','--internal') + $labels + @($network)
    ) -Context 'create late-evidence candidate network' | Out-Null
    Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments (
      @('volume','create') + $labels + @($volume)
    ) -Context 'create late-evidence candidate data volume' | Out-Null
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
      if ($probe.ExitCode -eq 0) { $ready=$true; break }
      Start-Sleep -Milliseconds 250
    }
    if (-not $ready) { throw 'late-evidence PostgreSQL fixture did not become ready' }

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
      $detail=($migrationResult.StdErr+"`n"+$migrationResult.StdOut).Trim()
      if ($detail.Length -gt 12000) {$detail=$detail.Substring($detail.Length-12000)}
      throw "Schema54 migration failed: $detail"
    }

    $fingerprintSql = @'
WITH ns AS (
 SELECT oid,nspname,nspowner,nspacl FROM pg_catalog.pg_namespace
 WHERE left(nspname,3)<>'pg_' AND nspname<>'information_schema'
   AND nspname<>'late_evidence_tombstone_candidate'
), items(item) AS (
 SELECT 'NS|'||n.oid||'|'||n.nspowner||'|'||coalesce(n.nspacl::text,'<NULL>') FROM ns n
 UNION ALL
 SELECT 'PROC|'||p.oid||'|'||p.proowner||'|'||coalesce(p.proacl::text,'<NULL>')||'|'||
        coalesce(p.proconfig::text,'<NULL>')||'|'||CASE WHEN p.prokind='a' THEN p.prosrc
        ELSE pg_catalog.pg_get_functiondef(p.oid) END
 FROM pg_catalog.pg_proc p WHERE p.pronamespace IN(SELECT oid FROM ns)
 UNION ALL
 SELECT 'REL|'||c.oid||'|'||c.relkind::text||'|'||c.relowner||'|'||coalesce(c.relacl::text,'<NULL>')
 FROM pg_catalog.pg_class c WHERE c.relnamespace IN(SELECT oid FROM ns)
 UNION ALL
 SELECT 'COL|'||a.attrelid||'|'||a.attnum||'|'||a.attname||'|'||a.atttypid||'|'||
        a.attnotnull||'|'||coalesce(a.attacl::text,'<NULL>')
 FROM pg_catalog.pg_attribute a JOIN pg_catalog.pg_class c ON c.oid=a.attrelid
 WHERE c.relnamespace IN(SELECT oid FROM ns) AND a.attnum>0 AND NOT a.attisdropped
 UNION ALL
 SELECT 'CON|'||c.oid||'|'||c.conrelid||'|'||pg_catalog.pg_get_constraintdef(c.oid,true)
 FROM pg_catalog.pg_constraint c WHERE c.connamespace IN(SELECT oid FROM ns)
 UNION ALL
 SELECT 'TRG|'||t.oid||'|'||t.tgenabled::text||'|'||pg_catalog.pg_get_triggerdef(t.oid,true)
 FROM pg_catalog.pg_trigger t JOIN pg_catalog.pg_class c ON c.oid=t.tgrelid
 WHERE c.relnamespace IN(SELECT oid FROM ns)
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
      ) -Context 'fingerprint production catalog before overlay'
    if ($beforeResult.ExitCode -ne 0) {throw "pre-overlay fingerprint failed: $($beforeResult.StdErr)"}
    $before=$beforeResult.StdOut.Trim()
    if ($before -notmatch '^\d+\|[0-9a-f]{32}$') {throw "invalid catalog fingerprint: $before"}

    foreach ($file in @('candidate.sql','contract.sql')) {
      $result=Invoke-W2CDocker -DockerExecutable $run.DockerExecutable `
        -TimeoutSeconds 180 -AllowedExitCodes (0..255) -Arguments @(
          'exec','-e',"PGPASSWORD=$password",'-w','/workspace/tests/candidates/late_evidence_tombstone',
          $postgres,'psql','-X','-A','-t','-v','ON_ERROR_STOP=1','-U','postgres','-d',$database,
          '-f',$file) -Context "run late-evidence candidate $file"
      if ($result.ExitCode -ne 0) {
        $detail=($result.StdErr+"`n"+$result.StdOut).Trim()
        if ($detail.Length -gt 12000) {$detail=$detail.Substring($detail.Length-12000)}
        throw "late-evidence candidate $file failed: $detail"
      }
      if ($file -eq 'contract.sql') {
        if ($result.StdOut -notmatch '(?m)^LATE_EVIDENCE_TOMBSTONE_STATIC_OK\|1\r?$') {
          throw 'static contract omitted exact success marker'
        }
        [void]$script:output.Add($result.StdOut.Trim())
      }
    }

    $concurrency=Invoke-W2CDocker -DockerExecutable $run.DockerExecutable `
      -TimeoutSeconds 240 -AllowedExitCodes (0..255) -Arguments @(
        'exec','-e',"PGPASSWORD=$password",'-e',"POSTGRES_DB=$database",
        '-w','/workspace/tests/candidates/late_evidence_tombstone',$postgres,
        'sh','concurrency.sh') -Context 'run late-evidence concurrency contract'
    if ($concurrency.ExitCode -ne 0) {
      $detail=($concurrency.StdErr+"`n"+$concurrency.StdOut).Trim()
      if ($detail.Length -gt 16000) {$detail=$detail.Substring($detail.Length-16000)}
      throw "late-evidence concurrency failed: $detail"
    }
    if ($concurrency.StdOut -notmatch '(?m)^LATE_EVIDENCE_TOMBSTONE_CONCURRENCY_OK\|1\r?$') {
      throw 'concurrency contract omitted exact success marker'
    }
    [void]$script:output.Add($concurrency.StdOut.Trim())

    $afterResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable `
      -TimeoutSeconds 90 -AllowedExitCodes (0..255) -Arguments @(
        'exec','-e',"PGPASSWORD=$password",$postgres,'psql','-X','-A','-t',
        '-v','ON_ERROR_STOP=1','-U','postgres','-d',$database,'-c',$fingerprintSql
      ) -Context 'fingerprint production catalog after overlay'
    if ($afterResult.ExitCode -ne 0) {throw "post-overlay fingerprint failed: $($afterResult.StdErr)"}
    $after=$afterResult.StdOut.Trim()
    if ($after -ne $before) {throw "production catalog changed: before=$before after=$after"}
    [void]$script:output.Add("CATALOG_FINGERPRINT_OK|$after")
  }
  catch {
    $failure=$_; $logs=''
    if ($started) {
      try {
        $lr=Invoke-W2CDocker -DockerExecutable $run.DockerExecutable `
          -TimeoutSeconds 10 -AllowedExitCodes @(0,1) -Arguments @(
            'logs','--tail','200',$postgres) -Context 'capture bounded candidate diagnostics'
        $logs=($lr.StdOut+"`n"+$lr.StdErr).Replace($password,'[REDACTED]').Trim()
        if ($logs.Length -gt 12000) {$logs=$logs.Substring($logs.Length-12000)}
      } catch {$logs="diagnostic capture failed: $($_.Exception.Message)"}
    }
    throw "late-evidence tombstone candidate failed: $($failure.Exception.Message); bounded_logs=$logs"
  }
  finally {$password=$null}
}

$script:output | ForEach-Object {Write-Output $_}
Write-Output "RUN_ID=$script:runId"
Write-Output 'DOCKER_RESIDUE=0'
