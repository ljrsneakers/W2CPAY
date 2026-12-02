$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$root = (Resolve-Path "$PSScriptRoot/../../..").Path
Import-Module "$root/tests/docker/W2CPayDockerTestLifecycle.psd1" -Force

function Invoke-W2CCheckedSQLFile {
  param(
    [Parameter(Mandatory=$true)][string]$Container,
    [Parameter(Mandatory=$true)][string]$Password,
    [Parameter(Mandatory=$true)][string]$Database,
    [Parameter(Mandatory=$true)][string]$Path,
    [Parameter(Mandatory=$true)][string]$Context,
    [string]$ExpectedMarker = '',
    [int]$TimeoutSeconds = 60
  )
  $psqlArguments = @('exec','-e',"PGPASSWORD=$Password",$Container,'psql','-X','-v','ON_ERROR_STOP=1')
  if ($ExpectedMarker) { $psqlArguments += @('-A','-t','-q') }
  $psqlArguments += @('-U','postgres','-d',$Database,'-f',$Path)
  $result = Invoke-W2CDocker -TimeoutSeconds $TimeoutSeconds -Arguments $psqlArguments -Context $Context
  if ($ExpectedMarker) {
    $lines = @($result.StdOut -split "`r?`n" | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    $markerCount = @($lines | Where-Object { $_ -ceq $ExpectedMarker }).Count
    if ($markerCount -ne 1 -or $lines.Count -eq 0 -or $lines[-1] -cne $ExpectedMarker) {
      throw "$Context did not emit its exact final marker '$ExpectedMarker' exactly once"
    }
  }
  return $result
}

function Assert-W2CDatabaseIdentifier {
  param([Parameter(Mandatory=$true)][string]$Database)
  if ($Database -cnotmatch '^[a-z][a-z0-9_]{0,62}$') {
    throw "unsafe PostgreSQL database identifier: $Database"
  }
}

function Get-W2CScenarioDatabaseComment {
  param(
    [Parameter(Mandatory=$true)][string]$RunId,
    [Parameter(Mandatory=$true)][string]$Database,
    [Parameter(Mandatory=$true)][string]$Kind
  )
  if ($RunId -cnotmatch '^[0-9a-f]{32}$') { throw "invalid scenario run id: $RunId" }
  return "w2cpay.test=true;w2cpay.test.run=$RunId;w2cpay.test.database=$Database;w2cpay.test.kind=$Kind"
}

function New-W2CScenarioDatabase {
  param(
    [Parameter(Mandatory=$true)][string]$Container,
    [Parameter(Mandatory=$true)][string]$Password,
    [Parameter(Mandatory=$true)][string]$RunId,
    [Parameter(Mandatory=$true)][string]$Template,
    [Parameter(Mandatory=$true)][string]$Database,
    [Parameter(Mandatory=$true)][string]$Kind
  )
  if ($RunId -cnotmatch '^[0-9a-f]{32}$') { throw "invalid scenario run id: $RunId" }
  Assert-W2CDatabaseIdentifier -Database $Template
  Assert-W2CDatabaseIdentifier -Database $Database
  if ($Database -cnotmatch "_$([regex]::Escape($RunId.ToLowerInvariant()))$") {
    throw "scenario database does not carry the exact run id: $Database"
  }
  if ($Kind -cnotmatch '^[a-z0-9_-]+$') { throw "unsafe scenario kind: $Kind" }
  $created = $false
  try {
    Invoke-W2CDocker -Arguments @(
      'exec','-e',"PGPASSWORD=$Password",$Container,'psql','-X','-v','ON_ERROR_STOP=1',
      '-U','postgres','-d','postgres','-c',"CREATE DATABASE $Database WITH TEMPLATE $Template OWNER postgres"
    ) -Context "create $Kind scenario database" | Out-Null
    $created = $true
    Invoke-W2CDocker -Arguments @(
      'exec','-e',"PGPASSWORD=$Password",$Container,'psql','-X','-v','ON_ERROR_STOP=1',
      '-U','postgres','-d','postgres','-c',
      "REVOKE CONNECT,TEMPORARY ON DATABASE $Database FROM PUBLIC"
    ) -Context "remove PUBLIC capabilities from $Kind scenario database" | Out-Null
    $comment = Get-W2CScenarioDatabaseComment -RunId $RunId -Database $Database -Kind $Kind
    Invoke-W2CDocker -Arguments @(
      'exec','-e',"PGPASSWORD=$Password",$Container,'psql','-X','-v','ON_ERROR_STOP=1',
      '-U','postgres','-d','postgres','-c',"COMMENT ON DATABASE $Database IS '$comment'"
    ) -Context "mark $Kind scenario database ownership" | Out-Null
  } catch {
    $failure = $_
    if ($created) {
      try {
        Invoke-W2CDocker -AllowedExitCodes @(0,1) -Arguments @(
          'exec','-e',"PGPASSWORD=$Password",$Container,'psql','-X','-v','ON_ERROR_STOP=1',
          '-U','postgres','-d','postgres','-c',"DROP DATABASE IF EXISTS $Database WITH (FORCE)"
        ) -Context "rollback incomplete $Kind scenario database" | Out-Null
      } catch {
        [Console]::Error.WriteLine("Incomplete scenario database cleanup failed: $($_.Exception.Message)")
      }
    }
    throw $failure
  }
}

function Remove-W2CScenarioDatabase {
  param(
    [Parameter(Mandatory=$true)][string]$Container,
    [Parameter(Mandatory=$true)][string]$Password,
    [Parameter(Mandatory=$true)][string]$RunId,
    [Parameter(Mandatory=$true)][string]$Database,
    [Parameter(Mandatory=$true)][string]$Kind
  )
  if ($RunId -cnotmatch '^[0-9a-f]{32}$') { throw "invalid scenario run id: $RunId" }
  Assert-W2CDatabaseIdentifier -Database $Database
  if ($Database -cnotmatch "_$([regex]::Escape($RunId.ToLowerInvariant()))$") {
    throw "refusing to drop database without exact run id: $Database"
  }
  $expectedComment = Get-W2CScenarioDatabaseComment -RunId $RunId -Database $Database -Kind $Kind
  $commentResult = Invoke-W2CDocker -Arguments @(
    'exec','-e',"PGPASSWORD=$Password",$Container,'psql','-X','-A','-t','-v','ON_ERROR_STOP=1',
    '-U','postgres','-d','postgres','-c',
    "SELECT coalesce(pg_catalog.shobj_description(oid,'pg_database'),'') FROM pg_catalog.pg_database WHERE datname='$Database'"
  ) -Context "verify $Kind scenario database ownership"
  if ($commentResult.StdOut.Trim() -cne $expectedComment) {
    throw "refusing to drop unowned scenario database: $Database"
  }
  Invoke-W2CDocker -Arguments @(
    'exec','-e',"PGPASSWORD=$Password",$Container,'psql','-X','-v','ON_ERROR_STOP=1',
    '-U','postgres','-d','postgres','-c',"ALTER DATABASE $Database ALLOW_CONNECTIONS false"
  ) -Context "quiesce $Kind scenario database" | Out-Null
  Invoke-W2CDocker -Arguments @(
    'exec','-e',"PGPASSWORD=$Password",$Container,'psql','-X','-v','ON_ERROR_STOP=1',
    '-U','postgres','-d','postgres','-c',
    "SELECT pg_catalog.pg_terminate_backend(pid) FROM pg_catalog.pg_stat_activity WHERE datname='$Database' AND pid<>pg_catalog.pg_backend_pid()"
  ) -Context "terminate exact $Kind scenario database sessions" | Out-Null
  Invoke-W2CDocker -Arguments @(
    'exec','-e',"PGPASSWORD=$Password",$Container,'psql','-X','-v','ON_ERROR_STOP=1',
    '-U','postgres','-d','postgres','-c',"DROP DATABASE $Database WITH (FORCE)"
  ) -Context "drop exact $Kind scenario database" | Out-Null
}

function Get-W2CProductionCatalogFingerprint {
  param(
    [Parameter(Mandatory=$true)][string]$Container,
    [Parameter(Mandatory=$true)][string]$Password,
    [Parameter(Mandatory=$true)][string]$Database,
    [Parameter(Mandatory=$true)][string]$Context
  )
  $arguments = @(
    'exec','-e',"PGPASSWORD=$Password",$Container,'pg_dump','-U','postgres','-d',$Database,
    '--schema-only','--no-privileges','--exclude-schema=finality_protected_import_candidate',
    '--exclude-schema=finality_activation_fence_candidate')
  $result = Invoke-W2CDocker -TimeoutSeconds 90 -Arguments $arguments -Context $Context
  $canonical = (($result.StdOut -split "`r?`n") |
    Where-Object { $_ -notmatch '^\\(?:un)?restrict\s' }) -join "`n"
  $sha256 = [Security.Cryptography.SHA256]::Create()
  try {
    return [Convert]::ToHexString(
      $sha256.ComputeHash([Text.Encoding]::UTF8.GetBytes($canonical)))
  } finally { $sha256.Dispose() }
}

function Get-W2CSQLFingerprint {
  param(
    [Parameter(Mandatory=$true)][string]$Container,
    [Parameter(Mandatory=$true)][string]$Password,
    [Parameter(Mandatory=$true)][string]$Database,
    [Parameter(Mandatory=$true)][string]$SQL,
    [Parameter(Mandatory=$true)][string]$Context
  )
  $result = Invoke-W2CDocker -Arguments @(
    'exec','-e',"PGPASSWORD=$Password",$Container,'psql','-X','-A','-t',
    '-v','ON_ERROR_STOP=1','-U','postgres','-d',$Database,'-c',$SQL
  ) -Context $Context
  return $result.StdOut.Trim()
}

function Invoke-W2CLeafDatabaseScenario {
  param(
    [Parameter(Mandatory=$true)][string]$Container,
    [Parameter(Mandatory=$true)][string]$Password,
    [Parameter(Mandatory=$true)][string]$RunId,
    [Parameter(Mandatory=$true)][string]$Template,
    [Parameter(Mandatory=$true)][string]$Database,
    [Parameter(Mandatory=$true)][string]$Kind,
    [Parameter(Mandatory=$true)][string]$AclFingerprintSQL,
    [Parameter(Mandatory=$true)][AllowEmptyCollection()][System.Collections.IList]$OwnedDatabases,
    [Parameter(Mandatory=$true)][scriptblock]$Body
  )
  New-W2CScenarioDatabase -Container $Container -Password $Password -RunId $RunId `
    -Template $Template -Database $Database -Kind $Kind
  $ownership = [pscustomobject]@{ Database=$Database; Kind=$Kind }
  [void]$OwnedDatabases.Add($ownership)
  try {
    $catalogBefore = Get-W2CProductionCatalogFingerprint -Container $Container `
      -Password $Password -Database $Database -Context "fingerprint $Kind production schema before scenario"
    $aclBefore = Get-W2CSQLFingerprint -Container $Container -Password $Password `
      -Database $Database -SQL $AclFingerprintSQL -Context "fingerprint $Kind production ACL before scenario"
    & $Body $Database $Container $Password
    $catalogAfter = Get-W2CProductionCatalogFingerprint -Container $Container `
      -Password $Password -Database $Database -Context "fingerprint $Kind production schema after scenario"
    $aclAfter = Get-W2CSQLFingerprint -Container $Container -Password $Password `
      -Database $Database -SQL $AclFingerprintSQL -Context "fingerprint $Kind production ACL after scenario"
    if ($catalogAfter -cne $catalogBefore -or $aclAfter -cne $aclBefore) {
      throw "$Kind changed production catalog: schema=$catalogBefore/$catalogAfter acl=$aclBefore/$aclAfter"
    }
    Write-Host "SCENARIO_DATABASE_FINGERPRINT_OK|kind=$Kind|schema=$catalogAfter|acl=$aclAfter"
  } finally {
    Remove-W2CScenarioDatabase -Container $Container -Password $Password -RunId $RunId `
      -Database $Database -Kind $Kind
    [void]$OwnedDatabases.Remove($ownership)
  }
}

$frozenContract = Join-Path $root 'docs/security/h1-finality-protected-receipt-import-contract-20260809.md'
$frozenContractSHA256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $frozenContract).Hash.ToLowerInvariant()
if ($frozenContractSHA256 -ne '93d780f40b6e035ef9d90c479cf8a2813efdad1abec657ba2d3c882956222dce') {
  throw "frozen protected-import contract drifted: $frozenContractSHA256"
}
$releaseSource = Get-Content -Raw -LiteralPath (Join-Path $root 'internal/platform/migration/migration.go')
if ($releaseSource -notmatch '(?m)^\s*ReleaseSchemaMax\s+uint\s*=\s*54\s*$') {
  throw 'compiled ReleaseSchemaMax is not exactly 54'
}
$migrationVersions = @(Get-ChildItem (Join-Path $root 'migrations') -File -Filter '*.up.sql' |
  Where-Object { $_.Name -match '^(\d{6})_' -and [int]$Matches[1] -le 54 } |
  ForEach-Object { [int]$Matches[1] } | Sort-Object)
if ($migrationVersions.Count -ne 54 -or
    @(Compare-Object -ReferenceObject @(1..54) -DifferenceObject $migrationVersions).Count -ne 0) {
  throw 'exact contiguous historical Schema54 migration set is unavailable'
}
$postgresImage = 'postgres@sha256:42b8b8b29c8a4e933d88943e5b03001a78794905cf786e6e7634e9f2abd5a0d3'
$script:runId = ''
Invoke-W2CPayDockerTestScope -NamePrefix 'w2cpay-finality-import-db' -Body {
  param($run)
  $script:runId = $run.RunId
  $labels = @(Get-W2CPayDockerTestLabelArguments -Run $run)
  $network = New-W2CPayDockerTestResourceName -Run $run -Component 'net'
  $volume = New-W2CPayDockerTestResourceName -Run $run -Component 'pgdata'
  $postgres = New-W2CPayDockerTestResourceName -Run $run -Component 'pg16'
  $password = 'fixture-' + $run.RunId.Substring(0,16)
  $runIdLower = $run.RunId.ToLowerInvariant()
  $ownedDatabases = [System.Collections.Generic.List[object]]::new()
  $concurrencyDatabase = "w2cpay_concurrency_$runIdLower"
  $unknownCommitDatabase = "w2cpay_unknown_$runIdLower"
  $coreSerialDatabase = "w2cpay_core_serial_$runIdLower"
  $activationTemplateDatabase = "w2cpay_activation_template_$runIdLower"
  $activationIntegrationDatabase = "w2cpay_activation_integration_$runIdLower"
  $activationConcurrencyDatabase = "w2cpay_activation_concurrency_$runIdLower"
  $activationRevocationDatabase = "w2cpay_activation_revocation_$runIdLower"
  $bodyFailure = $null
  try {
  Invoke-W2CDocker -Arguments @('image','inspect',$postgresImage) -Context 'verify pinned protected import PostgreSQL image' | Out-Null
  Invoke-W2CDocker -Arguments (@('network','create','--internal') + $labels + @($network)) -Context 'create import candidate network' | Out-Null
  Invoke-W2CDocker -Arguments (@('volume','create') + $labels + @($volume)) -Context 'create import candidate volume' | Out-Null
  Invoke-W2CDocker -TimeoutSeconds 60 -Arguments (@('run','-d','--name',$postgres) + $labels + @(
    '--network',$network,'--mount',"type=bind,src=$root,dst=/workspace,readonly",
    '--mount',"type=volume,src=$volume,dst=/var/lib/postgresql/data",
    '-e','POSTGRES_DB=w2cpay_import_candidate','-e','POSTGRES_USER=postgres','-e',"POSTGRES_PASSWORD=$password",
    $postgresImage)) -Context 'start import candidate PostgreSQL' | Out-Null
  $ready = $false
  foreach ($attempt in 1..80) {
    $probe = Invoke-W2CDocker -AllowedExitCodes @(0,1,2) -Arguments @('exec','-e',"PGPASSWORD=$password",$postgres,'psql','-X','-A','-t','-U','postgres','-d','w2cpay_import_candidate','-c','SELECT 1') -Context 'probe import candidate PostgreSQL'
    if ($probe.ExitCode -eq 0) { $ready = $true; break }
    Start-Sleep -Milliseconds 250
  }
  if (-not $ready) { throw 'PostgreSQL fixture not ready' }
  $migrationScript = @'
set -eu
psql -X -v ON_ERROR_STOP=1 -U postgres -d "$POSTGRES_DB" -c "CREATE TABLE public.schema_migrations(version bigint NOT NULL,dirty boolean NOT NULL);INSERT INTO public.schema_migrations VALUES(0,false);"
for f in /workspace/migrations/*.up.sql; do
  b="${f##*/}"; v="${b%%_*}"; [ "$v" -le 54 ] || continue
  psql -X -v ON_ERROR_STOP=1 -U postgres -d "$POSTGRES_DB" -c "UPDATE public.schema_migrations SET dirty=true"
  psql -X -v ON_ERROR_STOP=1 -U postgres -d "$POSTGRES_DB" -f "$f"
  psql -X -v ON_ERROR_STOP=1 -U postgres -d "$POSTGRES_DB" -c "UPDATE public.schema_migrations SET version=$v,dirty=false"
done
'@
  Invoke-W2CDocker -TimeoutSeconds 600 -Arguments @('exec','-e',"PGPASSWORD=$password",'-e','POSTGRES_DB=w2cpay_import_candidate',$postgres,'sh','-ec',$migrationScript) -Context 'apply exact Schema54 history' | Out-Null
  Invoke-W2CDocker -Arguments @(
    'exec','-e',"PGPASSWORD=$password",$postgres,'psql','-X','-v','ON_ERROR_STOP=1',
    '-U','postgres','-d','w2cpay_import_candidate','-c',
    'REVOKE CONNECT,TEMPORARY ON DATABASE w2cpay_import_candidate FROM PUBLIC'
  ) -Context 'remove public protected-import database capabilities' | Out-Null
  $catalogBefore = Get-W2CProductionCatalogFingerprint -Container $postgres `
    -Password $password -Database 'w2cpay_import_candidate' `
    -Context 'fingerprint production schema before core template'
  $roleFingerprintSQL = @'
WITH role_items AS (
  SELECT 'ROLE|'||oid||'|'||rolname||'|'||rolsuper||'|'||rolinherit||'|'||rolcreaterole||'|'||
         rolcreatedb||'|'||rolcanlogin||'|'||rolreplication||'|'||rolbypassrls||'|'||rolconnlimit||'|'||
         coalesce(rolvaliduntil::text,'<NULL>')||'|'||coalesce(rolconfig::text,'<NULL>') AS item
    FROM pg_catalog.pg_roles WHERE rolname NOT LIKE '%\_candidate' ESCAPE '\'
  UNION ALL
  SELECT 'MEMBER|'||parent.rolname||'|'||member.rolname||'|'||grantor.rolname||'|'||membership.admin_option||'|'||
         membership.inherit_option||'|'||membership.set_option
    FROM pg_catalog.pg_auth_members AS membership
    JOIN pg_catalog.pg_roles AS parent ON parent.oid=membership.roleid
    JOIN pg_catalog.pg_roles AS member ON member.oid=membership.member
    JOIN pg_catalog.pg_roles AS grantor ON grantor.oid=membership.grantor
   WHERE parent.rolname NOT LIKE '%\_candidate' ESCAPE '\'
     AND member.rolname NOT LIKE '%\_candidate' ESCAPE '\'
     AND grantor.rolname NOT LIKE '%\_candidate' ESCAPE '\'
)
SELECT count(*)::text||'|'||md5(string_agg(item,E'\n' ORDER BY item)) FROM role_items;
'@
  $rolesBefore = Get-W2CSQLFingerprint -Container $postgres -Password $password `
    -Database 'postgres' -SQL $roleFingerprintSQL `
    -Context 'fingerprint production roles before candidate scenarios'
  $aclFingerprintSQL = @'
WITH production_namespaces AS (
  SELECT oid FROM pg_catalog.pg_namespace
   WHERE left(nspname,3)<>'pg_' AND nspname<>'information_schema'
     AND nspname NOT IN ('finality_protected_import_candidate','finality_activation_fence_candidate')
), acl_items AS (
  SELECT 'NS|'||oid||'|'||nspowner||'|'||coalesce(nspacl::text,'<NULL>') AS item
    FROM pg_catalog.pg_namespace WHERE oid IN (SELECT oid FROM production_namespaces)
  UNION ALL
  SELECT 'REL|'||oid||'|'||relowner||'|'||coalesce(relacl::text,'<NULL>')
    FROM pg_catalog.pg_class WHERE relnamespace IN (SELECT oid FROM production_namespaces)
  UNION ALL
  SELECT 'PROC|'||oid||'|'||proowner||'|'||coalesce(proacl::text,'<NULL>')
    FROM pg_catalog.pg_proc WHERE pronamespace IN (SELECT oid FROM production_namespaces)
  UNION ALL
  SELECT 'TYPE|'||oid||'|'||typowner||'|'||coalesce(typacl::text,'<NULL>')
    FROM pg_catalog.pg_type WHERE typnamespace IN (SELECT oid FROM production_namespaces)
  UNION ALL
  SELECT 'COL|'||attrelid||'|'||attnum||'|'||coalesce(attacl::text,'<NULL>')
    FROM pg_catalog.pg_attribute AS attribute
    JOIN pg_catalog.pg_class AS relation ON relation.oid=attribute.attrelid
   WHERE relation.relnamespace IN (SELECT oid FROM production_namespaces)
     AND attribute.attnum>0 AND NOT attribute.attisdropped
  UNION ALL
  SELECT 'DEFAULT|'||oid||'|'||defaclrole||'|'||coalesce(defaclacl::text,'<NULL>')
    FROM pg_catalog.pg_default_acl
   WHERE defaclnamespace=0 OR defaclnamespace IN (SELECT oid FROM production_namespaces)
  UNION ALL
  SELECT 'DB|'||database.oid||'|'||database.datdba||'|'||coalesce(role.rolname,'PUBLIC')||'|'||entry.privilege_type||'|'||entry.is_grantable
    FROM pg_catalog.pg_database AS database
    CROSS JOIN LATERAL pg_catalog.aclexplode(coalesce(database.datacl,acldefault('d',database.datdba))) AS entry
    LEFT JOIN pg_catalog.pg_roles AS role ON role.oid=entry.grantee
   WHERE database.datname=pg_catalog.current_database()
     AND (role.rolname IS NULL OR role.rolname NOT LIKE '%\_candidate' ESCAPE '\')
  UNION ALL
  SELECT 'EXT|'||extension.oid||'|'||extension.extowner||'|'||extension.extversion
    FROM pg_catalog.pg_extension AS extension
   WHERE extension.extnamespace IN (SELECT oid FROM production_namespaces)
)
SELECT count(*)::text||'|'||md5(string_agg(item,E'\n' ORDER BY item)) FROM acl_items;
'@
  $aclBefore = Get-W2CSQLFingerprint -Container $postgres -Password $password `
    -Database 'w2cpay_import_candidate' -SQL $aclFingerprintSQL `
    -Context 'fingerprint production ACL before core template'
  # Immutable core template: every leaf starts from the exact Schema54 plus
  # candidate/contract state, never from a sibling test's accumulated writes.
  Invoke-W2CCheckedSQLFile -Container $postgres -Password $password `
    -Database 'w2cpay_import_candidate' `
    -Path '/workspace/tests/candidates/finality_protected_import/database_candidate.sql' `
    -Context 'load protected import candidate into core template' | Out-Null
  Invoke-W2CCheckedSQLFile -Container $postgres -Password $password `
    -Database 'w2cpay_import_candidate' `
    -Path '/workspace/tests/candidates/finality_protected_import/database_contract.sql' `
    -Context 'run protected import core template contract' `
    -ExpectedMarker 'DATABASE_CONTRACT_OK' | Out-Null
  $templateCatalog = Get-W2CProductionCatalogFingerprint -Container $postgres `
    -Password $password -Database 'w2cpay_import_candidate' `
    -Context 'fingerprint production schema after core template build'
  $templateAcl = Get-W2CSQLFingerprint -Container $postgres -Password $password `
    -Database 'w2cpay_import_candidate' -SQL $aclFingerprintSQL `
    -Context 'fingerprint production ACL after core template build'
  if ($templateCatalog -cne $catalogBefore -or $templateAcl -cne $aclBefore) {
    throw "core template changed production catalog: schema=$catalogBefore/$templateCatalog acl=$aclBefore/$templateAcl"
  }
  Invoke-W2CDocker -Arguments @(
    'exec','-e',"PGPASSWORD=$password",$postgres,'psql','-X','-v','ON_ERROR_STOP=1',
    '-U','postgres','-d','postgres','-c',
    'ALTER DATABASE w2cpay_import_candidate IS_TEMPLATE true'
  ) -Context 'mark protected import core database as template' | Out-Null
  Write-Host "CORE_TEMPLATE_FINGERPRINT_OK|schema=$templateCatalog|acl=$templateAcl"

  Invoke-W2CLeafDatabaseScenario -Container $postgres -Password $password `
    -RunId $runIdLower -Template 'w2cpay_import_candidate' `
    -Database $concurrencyDatabase -Kind 'database-concurrency' `
    -AclFingerprintSQL $aclFingerprintSQL -OwnedDatabases $ownedDatabases -Body {
      param($database,$scenarioContainer,$scenarioPassword)
      Invoke-W2CCheckedSQLFile -Container $scenarioContainer -Password $scenarioPassword `
        -Database $database `
        -Path '/workspace/tests/candidates/finality_protected_import/database_concurrency.sql' `
        -Context 'run isolated protected import concurrency contract' `
        -ExpectedMarker 'DATABASE_CONCURRENCY_OK' | Out-Null
    }

  Invoke-W2CLeafDatabaseScenario -Container $postgres -Password $password `
    -RunId $runIdLower -Template 'w2cpay_import_candidate' `
    -Database $unknownCommitDatabase -Kind 'database-unknown-commit' `
    -AclFingerprintSQL $aclFingerprintSQL -OwnedDatabases $ownedDatabases -Body {
      param($database,$scenarioContainer,$scenarioPassword)
      Invoke-W2CCheckedSQLFile -Container $scenarioContainer -Password $scenarioPassword `
        -Database $database `
        -Path '/workspace/tests/candidates/finality_protected_import/database_unknown_commit.sql' `
        -Context 'run isolated unknown-commit recovery contract' `
        -ExpectedMarker 'DATABASE_UNKNOWN_COMMIT_OK' | Out-Null
    }

  # This chain is intentionally stateful: projection helpers feed checkpoint
  # rollback; authority consumes that helper; the final role audit enumerates
  # every helper created by projection/checkpoint/restore before sealing owners.
  New-W2CScenarioDatabase -Container $postgres -Password $password -RunId $runIdLower `
    -Template 'w2cpay_import_candidate' -Database $coreSerialDatabase -Kind 'core-serial'
  $coreOwnership = [pscustomobject]@{ Database=$coreSerialDatabase; Kind='core-serial' }
  [void]$ownedDatabases.Add($coreOwnership)
  try {
    $coreCatalogBefore = Get-W2CProductionCatalogFingerprint -Container $postgres `
      -Password $password -Database $coreSerialDatabase `
      -Context 'fingerprint core-serial production schema before scenario'
    $coreAclBefore = Get-W2CSQLFingerprint -Container $postgres -Password $password `
      -Database $coreSerialDatabase -SQL $aclFingerprintSQL `
      -Context 'fingerprint core-serial production ACL before scenario'
    Invoke-W2CCheckedSQLFile -Container $postgres -Password $password -Database $coreSerialDatabase `
      -Path '/workspace/tests/candidates/finality_protected_import/database_projection_canonical.sql' `
      -Context 'run core-serial canonical projection contract' `
      -ExpectedMarker 'DATABASE_PROJECTION_CANONICAL_OK' | Out-Null
    Invoke-W2CCheckedSQLFile -Container $postgres -Password $password -Database $coreSerialDatabase `
      -Path '/workspace/tests/candidates/finality_protected_import/database_checkpoint_rollback.sql' `
      -Context 'run core-serial checkpoint rollback contract' `
      -ExpectedMarker 'DATABASE_CHECKPOINT_ROLLBACK_OK' | Out-Null
    Invoke-W2CCheckedSQLFile -Container $postgres -Password $password -Database $coreSerialDatabase `
      -Path '/workspace/tests/candidates/finality_protected_import/database_authority.sql' `
      -Context 'run core-serial authority pin contract' `
      -ExpectedMarker 'DATABASE_AUTHORITY_OK' | Out-Null
    Invoke-W2CCheckedSQLFile -Container $postgres -Password $password -Database $coreSerialDatabase `
      -Path '/workspace/tests/candidates/finality_protected_import/database_restore_anchor.sql' `
      -Context 'run core-serial restore anchor preflight contract' `
      -ExpectedMarker 'DATABASE_RESTORE_ANCHOR_OK' | Out-Null
    Invoke-W2CCheckedSQLFile -Container $postgres -Password $password -Database $coreSerialDatabase `
      -Path '/workspace/tests/candidates/finality_protected_import/database_roles.sql' `
      -Context 'run cluster role bootstrap and core-serial role contract' `
      -ExpectedMarker 'DATABASE_ROLES_OK' | Out-Null
    $coreCatalogAfter = Get-W2CProductionCatalogFingerprint -Container $postgres `
      -Password $password -Database $coreSerialDatabase `
      -Context 'fingerprint core-serial production schema after scenario'
    $coreAclAfter = Get-W2CSQLFingerprint -Container $postgres -Password $password `
      -Database $coreSerialDatabase -SQL $aclFingerprintSQL `
      -Context 'fingerprint core-serial production ACL after scenario'
    if ($coreCatalogAfter -cne $coreCatalogBefore -or $coreAclAfter -cne $coreAclBefore) {
      throw "core-serial changed production catalog: schema=$coreCatalogBefore/$coreCatalogAfter acl=$coreAclBefore/$coreAclAfter"
    }
    Write-Host "SCENARIO_DATABASE_FINGERPRINT_OK|kind=core-serial|schema=$coreCatalogAfter|acl=$coreAclAfter"

    # Preserve the role-owned protected schema as a short-lived activation
    # template; the source core-serial clone is dropped immediately afterward.
    New-W2CScenarioDatabase -Container $postgres -Password $password -RunId $runIdLower `
      -Template $coreSerialDatabase -Database $activationTemplateDatabase `
      -Kind 'activation-template'
    $activationTemplateOwnership = [pscustomobject]@{
      Database=$activationTemplateDatabase; Kind='activation-template'
    }
    [void]$ownedDatabases.Add($activationTemplateOwnership)
  } finally {
    Remove-W2CScenarioDatabase -Container $postgres -Password $password -RunId $runIdLower `
      -Database $coreSerialDatabase -Kind 'core-serial'
    [void]$ownedDatabases.Remove($coreOwnership)
  }

  try {
    $activationTemplateCatalogBefore = Get-W2CProductionCatalogFingerprint `
      -Container $postgres -Password $password -Database $activationTemplateDatabase `
      -Context 'fingerprint activation template production schema before build'
    $activationTemplateAclBefore = Get-W2CSQLFingerprint -Container $postgres `
      -Password $password -Database $activationTemplateDatabase -SQL $aclFingerprintSQL `
      -Context 'fingerprint activation template production ACL before build'
    Invoke-W2CCheckedSQLFile -Container $postgres -Password $password `
      -Database $activationTemplateDatabase `
      -Path '/workspace/tests/candidates/finality_activation_fence/candidate.sql' `
      -Context 'load activation fence candidate into activation template' `
      -TimeoutSeconds 120 | Out-Null
    Invoke-W2CCheckedSQLFile -Container $postgres -Password $password `
      -Database $activationTemplateDatabase `
      -Path '/workspace/tests/candidates/finality_activation_fence/contract.sql' `
      -Context 'run activation fence base contract in activation template' `
      -ExpectedMarker 'FINALITY_ACTIVATION_FENCE_STATIC_OK|1' -TimeoutSeconds 240 | Out-Null
    Invoke-W2CCheckedSQLFile -Container $postgres -Password $password `
      -Database $activationTemplateDatabase `
      -Path '/workspace/tests/candidates/finality_protected_import/activation_adapter.sql' `
      -Context 'load protected import activation adapter into activation template' | Out-Null
    $activationTemplateCatalogAfter = Get-W2CProductionCatalogFingerprint `
      -Container $postgres -Password $password -Database $activationTemplateDatabase `
      -Context 'fingerprint activation template production schema after build'
    $activationTemplateAclAfter = Get-W2CSQLFingerprint -Container $postgres `
      -Password $password -Database $activationTemplateDatabase -SQL $aclFingerprintSQL `
      -Context 'fingerprint activation template production ACL after build'
    if ($activationTemplateCatalogAfter -cne $activationTemplateCatalogBefore -or
        $activationTemplateAclAfter -cne $activationTemplateAclBefore) {
      throw "activation template changed production catalog: schema=$activationTemplateCatalogBefore/$activationTemplateCatalogAfter acl=$activationTemplateAclBefore/$activationTemplateAclAfter"
    }
    Write-Host "ACTIVATION_TEMPLATE_FINGERPRINT_OK|schema=$activationTemplateCatalogAfter|acl=$activationTemplateAclAfter"

    Invoke-W2CLeafDatabaseScenario -Container $postgres -Password $password `
      -RunId $runIdLower -Template $activationTemplateDatabase `
      -Database $activationIntegrationDatabase -Kind 'activation-integration' `
      -AclFingerprintSQL $aclFingerprintSQL -OwnedDatabases $ownedDatabases -Body {
        param($database,$scenarioContainer,$scenarioPassword)
        Invoke-W2CCheckedSQLFile -Container $scenarioContainer -Password $scenarioPassword `
          -Database $database `
          -Path '/workspace/tests/candidates/finality_protected_import/activation_integration.sql' `
          -Context 'run isolated activation integration contract' `
          -ExpectedMarker 'ACTIVATION_INTEGRATION_OK' | Out-Null
      }
    Invoke-W2CLeafDatabaseScenario -Container $postgres -Password $password `
      -RunId $runIdLower -Template $activationTemplateDatabase `
      -Database $activationConcurrencyDatabase -Kind 'activation-concurrency' `
      -AclFingerprintSQL $aclFingerprintSQL -OwnedDatabases $ownedDatabases -Body {
        param($database,$scenarioContainer,$scenarioPassword)
        Invoke-W2CCheckedSQLFile -Container $scenarioContainer -Password $scenarioPassword `
          -Database $database `
          -Path '/workspace/tests/candidates/finality_protected_import/activation_concurrency.sql' `
          -Context 'run isolated activation fence concurrency contract' `
          -ExpectedMarker 'ACTIVATION_CONCURRENCY_OK' | Out-Null
      }
    Invoke-W2CLeafDatabaseScenario -Container $postgres -Password $password `
      -RunId $runIdLower -Template $activationTemplateDatabase `
      -Database $activationRevocationDatabase -Kind 'activation-revocation' `
      -AclFingerprintSQL $aclFingerprintSQL -OwnedDatabases $ownedDatabases -Body {
        param($database,$scenarioContainer,$scenarioPassword)
        Invoke-W2CCheckedSQLFile -Container $scenarioContainer -Password $scenarioPassword `
          -Database $database `
          -Path '/workspace/tests/candidates/finality_protected_import/activation_revocation_integration.sql' `
          -Context 'run isolated import revocation containment contract' `
          -ExpectedMarker 'ACTIVATION_REVOCATION_INTEGRATION_OK' | Out-Null
      }
  } finally {
    Remove-W2CScenarioDatabase -Container $postgres -Password $password -RunId $runIdLower `
      -Database $activationTemplateDatabase -Kind 'activation-template'
    [void]$ownedDatabases.Remove($activationTemplateOwnership)
  }

  $count = Invoke-W2CDocker -Arguments @(
    'exec','-e',"PGPASSWORD=$password",$postgres,'psql','-X','-A','-t',
    '-v','ON_ERROR_STOP=1','-U','postgres','-d','w2cpay_import_candidate','-c',
    "SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='finality_protected_import_candidate' AND p.proname='import_external_receipt_v1'"
  ) -Context 'verify protected import function in immutable core template'
  if ($count.StdOut.Trim() -ne '1') { throw 'protected import function absent from core template' }
  $catalogAfter = Get-W2CProductionCatalogFingerprint -Container $postgres `
    -Password $password -Database 'w2cpay_import_candidate' `
    -Context 'fingerprint immutable production schema after all scenarios'
  $rolesAfter = Get-W2CSQLFingerprint -Container $postgres -Password $password `
    -Database 'postgres' -SQL $roleFingerprintSQL `
    -Context 'fingerprint production roles after all scenarios'
  $aclAfter = Get-W2CSQLFingerprint -Container $postgres -Password $password `
    -Database 'w2cpay_import_candidate' -SQL $aclFingerprintSQL `
    -Context 'fingerprint immutable production ACL after all scenarios'
  if ($catalogAfter -cne $catalogBefore -or $rolesAfter -cne $rolesBefore -or
      $aclAfter -cne $aclBefore) {
    throw "production catalog changed: schema=$catalogBefore/$catalogAfter roles=$rolesBefore/$rolesAfter acl=$aclBefore/$aclAfter"
  }
  if ($ownedDatabases.Count -ne 0) {
    throw "scenario databases remain tracked after successful execution: $($ownedDatabases.Count)"
  }
  Write-Host "PRODUCTION_CATALOG_FINGERPRINT_OK|schema=$catalogAfter|roles=$rolesAfter|acl=$aclAfter"
  } catch {
    $failure = $_
    $bodyFailure = $failure
    try {
      $ownership = Invoke-W2CDocker -AllowedExitCodes @(0,1) -TimeoutSeconds 15 -Arguments @(
        'inspect','--format','{{index .Config.Labels "w2cpay.test"}}|{{index .Config.Labels "w2cpay.test.run"}}',$postgres
      ) -Context 'verify failed PostgreSQL fixture ownership before diagnostics'
      if ($ownership.ExitCode -eq 0 -and $ownership.StdOut.Trim() -ceq "true|$($run.RunId)") {
        $logs = Invoke-W2CDocker -AllowedExitCodes @(0,1) -TimeoutSeconds 15 -Arguments @(
          'logs','--tail','200',$postgres
        ) -Context 'capture bounded failed PostgreSQL fixture logs'
        $diagnostic = ($logs.StdOut + $logs.StdErr)
        if ($diagnostic.Length -gt 16384) {
          $diagnostic = $diagnostic.Substring($diagnostic.Length - 16384)
        }
        if ($diagnostic) { [Console]::Error.WriteLine("POSTGRES_FAILURE_LOG_TAIL_BEGIN`n$diagnostic`nPOSTGRES_FAILURE_LOG_TAIL_END") }
      }
    } catch {
      [Console]::Error.WriteLine("PostgreSQL failure-log capture failed: $($_.Exception.Message)")
    }
    throw $failure
  } finally {
    $databaseCleanupFailure = $null
    for ($index=$ownedDatabases.Count-1; $index -ge 0; $index--) {
      $owned = $ownedDatabases[$index]
      try {
        Remove-W2CScenarioDatabase -Container $postgres -Password $password `
          -RunId $runIdLower -Database $owned.Database -Kind $owned.Kind
        $ownedDatabases.RemoveAt($index)
      } catch {
        if ($null -eq $databaseCleanupFailure) { $databaseCleanupFailure = $_ }
        [Console]::Error.WriteLine(
          "Scenario database cleanup failed for $($owned.Database): $($_.Exception.Message)")
      }
    }
    if ($null -ne $databaseCleanupFailure) {
      if ($null -eq $bodyFailure) { throw $databaseCleanupFailure }
      Write-Warning $databaseCleanupFailure
    }
  }
}
Write-Host "W2CPAY_TEST_RUN_ID=$script:runId"
Write-Host 'H1_PROTECTED_IMPORT_DATABASE_CANDIDATE_OK|1'
Write-Host 'H1_PRODUCTION_IMPORT_AUTHORITY=ABSENT'
Write-Host 'H1_STATUS=OPEN'
Write-Host 'SCHEMA_MAX=54'
Write-Host 'DOCKER_RESIDUE=0'
