$ErrorActionPreference = 'Stop'
if ($env:W2CPAY_RUN_M55_STARTUP_GATE_NEGATIVE_CONTAINER_TEST -ne 'I_UNDERSTAND_THIS_DESTROYS_DISPOSABLE_NEGATIVE_FIXTURES') { throw 'explicit negative fixture opt-in required' }
$root = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
Import-Module (Join-Path $root 'tests\docker\W2CPayDockerTestLifecycle.psd1') -Force
function Remove-RunResources([string]$runId) { Remove-W2CTestRunResources -RunId $runId }
function Assert-NoRunResources([string]$runId) { Assert-NoW2CTestRunResidue -RunId $runId }
if ($env:W2CPAY_M55_NEGATIVE_CHILD -ne '1') {
  $runId=[Guid]::NewGuid().ToString('N');$testCreatedAtUnix=[DateTimeOffset]::UtcNow.ToUnixTimeSeconds();$env:W2CPAY_M55_NEGATIVE_CHILD='1';$env:W2CPAY_M55_NEGATIVE_RUN_ID=$runId;$env:W2CPAY_M55_NEGATIVE_CREATED_AT_UNIX=[string]$testCreatedAtUnix
  try {
    $p=Start-Process pwsh -ArgumentList @('-NoProfile','-File',"`"$PSCommandPath`"") -NoNewWindow -PassThru
    if(!$p.WaitForExit(600000)){$p.Kill($true);if(!$p.WaitForExit(30000)){throw 'negative fixture process tree did not terminate within 30s'};throw 'negative fixture hard 600s wall-clock timeout'}
    if($p.ExitCode-ne 0){throw "negative fixture child failed with exit $($p.ExitCode)"}
  } finally { try { Remove-RunResources $runId;Assert-NoRunResources $runId } finally { Remove-Item Env:W2CPAY_M55_NEGATIVE_CHILD -ErrorAction SilentlyContinue;Remove-Item Env:W2CPAY_M55_NEGATIVE_RUN_ID -ErrorAction SilentlyContinue;Remove-Item Env:W2CPAY_M55_NEGATIVE_CREATED_AT_UNIX -ErrorAction SilentlyContinue } }
  Write-Host 'M55 startup negative ACL/TLS matrix PASS (cleanup verified; zero canonical residue)'
  return
}
$runId = $env:W2CPAY_M55_NEGATIVE_RUN_ID
if($runId -notmatch '^[0-9a-f]{32}$'){throw 'invalid exact negative canonical run id'}
$suffix = $runId.Substring(0,12)
$testCreatedAtUnix = [long]$env:W2CPAY_M55_NEGATIVE_CREATED_AT_UNIX
if($testCreatedAtUnix -le 0){throw 'invalid exact negative creation timestamp'}
$testOwnerLabel = 'w2cpay.test=true'
$testRunLabel = "w2cpay.test.run=$runId"
$testCreatedAtLabel = "w2cpay.test.created-at=$testCreatedAtUnix"
$net = "w2cpay-m55-neg-net-$suffix"; $tlsPg = "w2cpay-m55-neg-tls-pg-$suffix"; $offPg = "w2cpay-m55-neg-off-pg-$suffix"; $aclPg = "w2cpay-m55-neg-acl-pg-$suffix"
$tlsData = "w2cpay-m55-neg-tls-data-$suffix"; $offData = "w2cpay-m55-neg-off-data-$suffix"; $aclData = "w2cpay-m55-neg-acl-data-$suffix"; $certs = "w2cpay-m55-neg-certs-$suffix"; $aclCerts = "w2cpay-m55-neg-acl-certs-$suffix"
$builderImage = "w2cpay-m55-neg-builder:$suffix"; $testImage = "w2cpay-m55-neg-test:$suffix"; $db = 'w2cpay_m55_three_pool_startup_fixture'
$dockerfile = Join-Path $root 'tests\deploy\Dockerfile.m55-startup-gate-test'; $fixture = Join-Path $root 'tests\sql\085_m55_three_pool_startup_gate_fixture.sql'
$admin='PUBLIC_TEST_ONLY_admin_2026';$dispatcher='PUBLIC_TEST_ONLY_dispatcher_2026';$reconciler='PUBLIC_TEST_ONLY_reconciler_2026';$promoter='PUBLIC_TEST_ONLY_promoter_2026';$wrong='PUBLIC_TEST_ONLY_wrong_credential_2026'
$limits=@('--cpus','1','--memory','512m','--memory-swap','512m','--pids-limit','256','--shm-size','64m');$label=@('--label','w2cpay.fixture=PUBLIC_TEST_ONLY_M55_NEGATIVE','--label',"w2cpay.run=$runId",'--label',$testOwnerLabel,'--label',$testRunLabel,'--label',$testCreatedAtLabel)
$caseCounter=0

function ConvertTo-M55GateDiagnostic {
  param(
    [AllowNull()][AllowEmptyString()][string]$Text,
    [ValidateRange(256, 16384)][int]$MaximumCharacters = 4000
  )
  $value = [string]$Text
  foreach($credential in @($admin,$dispatcher,$reconciler,$promoter,$wrong)) {
    if(-not [string]::IsNullOrEmpty($credential)){$value=$value.Replace($credential,'[REDACTED]')}
  }
  $value=[regex]::Replace($value,'(?i)(postgres(?:ql)?://[^:\s/@]+:)[^@\s/]+(@)','$1[REDACTED]$2')
  $value=[regex]::Replace($value,'(?im)((?:password|pgpassword|secret|token)\s*[=:]\s*)[^\s,;]+','$1[REDACTED]')
  $value=(@($value -split '\r?\n'|Where-Object{$_ -notmatch '^\s*(?:---\s+PASS:|PASS\s*$)'}) -join "`n").Trim()
  if($value.Length -gt $MaximumCharacters){$marker='...[truncated]';$value=$value.Substring(0,$MaximumCharacters-$marker.Length)+$marker}
  if($value.Length -eq 0){return 'no diagnostic output'}
  return $value
}

function Invoke-CapturedGateCase([string[]]$Arguments,[string]$Context) {
  try {
    $result=Invoke-W2CDocker -Arguments $Arguments -TimeoutSeconds 90 -AllowedExitCodes (0..255) -Context $Context
  } catch {
    $diagnostic=ConvertTo-M55GateDiagnostic -Text $_.Exception.Message
    throw "$Context failed: $diagnostic"
  }
  if($result.ExitCode-ne 0){
    $diagnostic=ConvertTo-M55GateDiagnostic -Text ($result.StdErr+"`n"+$result.StdOut)
    throw "$Context failed with exit code $($result.ExitCode): $diagnostic"
  }
}

function Wait-PG([string]$name) { $ok=$false;$stable=0;foreach($n in 1..60){docker exec $name pg_isready -U postgres -d $db 2>$null|Out-Null;if($LASTEXITCODE-eq 0){$stable++}else{$stable=0};if($stable-ge 3){$ok=$true;break};Start-Sleep 1};if(!$ok){throw "$name readiness timeout"} }
function Initialize-PG([string]$name) { docker cp $fixture "${name}:/tmp/fixture.sql"|Out-Null;if($LASTEXITCODE-ne 0){throw 'fixture copy failed'};docker exec $name psql -v ON_ERROR_STOP=1 -U postgres -d $db -f /tmp/fixture.sql|Out-Null;if($LASTEXITCODE-ne 0){throw 'fixture apply failed'};$sql="ALTER ROLE w2cpay_m55_dispatcher_login PASSWORD '$dispatcher';ALTER ROLE w2cpay_m55_reconciler_login PASSWORD '$reconciler';ALTER ROLE w2cpay_m55_primary_promoter_login PASSWORD '$promoter';";$sql|docker exec -i $name psql -v ON_ERROR_STOP=1 -U postgres -d $db|Out-Null;if($LASTEXITCODE-ne 0){throw 'credential setup failed'} }
function Probe([string]$name,[string]$user,[string]$password,[string]$mode,[bool]$want) { $args=@('run','--rm')+$limits+$label+@('--network',$net,'-e',"PGPASSWORD=$password");if($mode-eq'verify-full'){$args+=@('-v',"${certs}:/run-certs:ro")};$rootArg=if($mode-eq'verify-full'){' sslrootcert=/run-certs/ca.crt'}else{''};$args+=@('postgres:16.14-alpine3.23','psql',"host=$name dbname=$db user=$user sslmode=$mode$rootArg",'-Atc','SELECT 1');& docker @args 2>$null|Out-Null;$got=$LASTEXITCODE-eq 0;if($got-ne $want){throw "credential/TLS probe mismatch $name $user $mode"} }
function Probe-ACL([string]$user,[string]$password,[bool]$want) { $args=@('run','--rm')+$limits+$label+@('--network',$net,'-e',"PGPASSWORD=$password",'-v',"${aclCerts}:/run-certs:ro",'postgres:16.14-alpine3.23','psql',"host=$aclPg dbname=$db user=$user sslmode=verify-full sslrootcert=/run-certs/ca.crt",'-Atc','SELECT 1');& docker @args 2>$null|Out-Null;$got=$LASTEXITCODE-eq 0;if($got-ne $want){throw "ACL credential probe mismatch $user"} }
function Facts([string]$name) { return (docker exec $name psql -At -U postgres -d $db -c "SELECT d.oid::bigint,(pg_control_system()).system_identifier,(pg_control_checkpoint()).timeline_id FROM pg_database d WHERE d.datname=current_database()").Trim().Split('|') }
function Run-Gate([string]$name,[string]$dimension,[bool]$negative) {
  $script:caseCounter++
  $case="w2cpay-m55-neg-case-$suffix-$caseCounter"
  $facts=Facts $name
  $gateArguments=@('run','--name',$case)+$limits+$label+@(
    '--network',$net,'-v',"${certs}:/run-certs:ro",'-e','GOPROXY=off',
    '-e',"W2CPAY_M55_GATE_HOST=$name",'-e',"W2CPAY_M55_GATE_DATABASE=$db",
    '-e',"W2CPAY_M55_GATE_DATABASE_OID=$($facts[0])",'-e',"W2CPAY_M55_GATE_SYSTEM_ID=$($facts[1])",
    '-e',"W2CPAY_M55_GATE_TIMELINE=$($facts[2])",'-e','W2CPAY_M55_GATE_CLUSTER_ID=85000000000070008000000000000001',
    '-e','W2CPAY_M55_GATE_CATALOG_DIGEST=ce3c4ca6191909956e8afbcc2da1adabc37a31d76bb932dfb7cd00f4ef995c8d',
    '-e','W2CPAY_M55_GATE_ACL_DIGEST=370e5231cb2cbd4b25c58a1129d32cc543328dd4332cd45282e41c04f7507513',
    '-e',"W2CPAY_M55_GATE_DISPATCHER_PASSWORD=$dispatcher",'-e',"W2CPAY_M55_GATE_RECONCILER_PASSWORD=$reconciler",
    '-e',"W2CPAY_M55_GATE_PROMOTER_PASSWORD=$promoter",'-e','W2CPAY_M55_GATE_CA_FILE=/run-certs/ca.crt'
  )
  if($negative){$gateArguments+=@('-e','W2CPAY_RUN_M55_STARTUP_GATE_NEGATIVE=1','-e',"W2CPAY_M55_NEGATIVE_DIMENSION=$dimension");$test='^TestPostgres16StartupGateNegative$'}else{$gateArguments+=@('-e','W2CPAY_RUN_M55_STARTUP_GATE_INTEGRATION=1');$test='^TestPostgres16ThreePoolStartupGate$'}
  $gateArguments+=@($testImage,"-test.run=$test",'-test.count=1','-test.timeout=25s','-test.v')
  Invoke-CapturedGateCase -Arguments $gateArguments -Context "gate case $dimension negative=$negative"
}

function Run-ACLGate([string]$dimension,[bool]$negative) {
  $script:caseCounter++
  $case="w2cpay-m55-neg-case-$suffix-$caseCounter"
  $facts=Facts $aclPg
  $gateArguments=@('run','--name',$case)+$limits+$label+@(
    '--network',$net,'-v',"${aclCerts}:/run-certs:ro",'-e','GOPROXY=off',
    '-e',"W2CPAY_M55_GATE_HOST=$aclPg",'-e',"W2CPAY_M55_GATE_DATABASE=$db",
    '-e',"W2CPAY_M55_GATE_DATABASE_OID=$($facts[0])",'-e',"W2CPAY_M55_GATE_SYSTEM_ID=$($facts[1])",
    '-e',"W2CPAY_M55_GATE_TIMELINE=$($facts[2])",'-e','W2CPAY_M55_GATE_CLUSTER_ID=85000000000070008000000000000001',
    '-e','W2CPAY_M55_GATE_CATALOG_DIGEST=ce3c4ca6191909956e8afbcc2da1adabc37a31d76bb932dfb7cd00f4ef995c8d',
    '-e','W2CPAY_M55_GATE_ACL_DIGEST=370e5231cb2cbd4b25c58a1129d32cc543328dd4332cd45282e41c04f7507513',
    '-e',"W2CPAY_M55_GATE_DISPATCHER_PASSWORD=$dispatcher",'-e',"W2CPAY_M55_GATE_RECONCILER_PASSWORD=$reconciler",
    '-e',"W2CPAY_M55_GATE_PROMOTER_PASSWORD=$promoter",'-e','W2CPAY_M55_GATE_CA_FILE=/run-certs/ca.crt'
  )
  if($negative){$gateArguments+=@('-e','W2CPAY_RUN_M55_STARTUP_GATE_NEGATIVE=1','-e',"W2CPAY_M55_NEGATIVE_DIMENSION=$dimension");$test='^TestPostgres16StartupGateNegative$'}else{$gateArguments+=@('-e','W2CPAY_RUN_M55_STARTUP_GATE_INTEGRATION=1');$test='^TestPostgres16ThreePoolStartupGate$'}
  $gateArguments+=@($testImage,"-test.run=$test",'-test.count=1','-test.timeout=25s','-test.v')
  Invoke-CapturedGateCase -Arguments $gateArguments -Context "ACL gate $dimension negative=$negative"
}
function Admin([string]$sql) { $sql|docker exec -i $aclPg psql -v ON_ERROR_STOP=1 -U postgres -d $db|Out-Null;if($LASTEXITCODE-ne 0){throw 'catalog mutation failed'} }
function Snapshot-ACL { $result=docker exec $aclPg psql -At -U postgres -d $db -c "SELECT concat_ws('|',(SELECT count(*) FROM pg_auth_members m JOIN pg_roles r ON r.oid=m.roleid JOIN pg_roles u ON u.oid=m.member WHERE r.rolname='w2cpay_m55_reconciler' AND u.rolname='w2cpay_m55_dispatcher_login'),CASE WHEN has_function_privilege('w2cpay_m55_request_dispatcher','infra.set_runtime_identity_fault_v1(text)','EXECUTE') THEN 1 ELSE 0 END,CASE WHEN has_function_privilege('w2cpay_m55_request_dispatcher','infra.enqueue_paid_reconciliation_request_v2(uuid,integer)','EXECUTE') THEN 1 ELSE 0 END,(SELECT CASE WHEN rolinherit THEN 1 ELSE 0 END FROM pg_roles WHERE rolname='w2cpay_m55_request_dispatcher'))";if($LASTEXITCODE-ne 0){throw 'direct ACL snapshot query failed'};return $result.Trim() }
function Full-CatalogSnapshot { $sql=@"
WITH role_rows AS (SELECT rolname,rolsuper,rolinherit,rolcreaterole,rolcreatedb,rolcanlogin,rolreplication,rolbypassrls,rolconnlimit FROM pg_roles WHERE rolname LIKE 'w2cpay_m55_%' ORDER BY rolname),
member_rows AS (SELECT granted.rolname AS granted_role,member.rolname AS member_role,grantor.rolname AS grantor_role,m.admin_option,m.inherit_option,m.set_option FROM pg_auth_members m JOIN pg_roles granted ON granted.oid=m.roleid JOIN pg_roles member ON member.oid=m.member JOIN pg_roles grantor ON grantor.oid=m.grantor WHERE granted.rolname LIKE 'w2cpay_m55_%' OR member.rolname LIKE 'w2cpay_m55_%' ORDER BY 1,2,3),
function_rows AS (SELECT n.nspname,p.proname,pg_get_function_identity_arguments(p.oid) AS args,o.rolname AS owner,p.prosecdef,p.provolatile,p.proparallel,COALESCE((SELECT jsonb_agg(jsonb_build_object('grantor',gr.rolname,'grantee',COALESCE(ge.rolname,'PUBLIC'),'privilege',a.privilege_type,'grantable',a.is_grantable) ORDER BY gr.rolname,COALESCE(ge.rolname,'PUBLIC'),a.privilege_type,a.is_grantable) FROM aclexplode(COALESCE(p.proacl,acldefault('f',p.proowner))) a JOIN pg_roles gr ON gr.oid=a.grantor LEFT JOIN pg_roles ge ON ge.oid=a.grantee),'[]'::jsonb) AS acl FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace JOIN pg_roles o ON o.oid=p.proowner WHERE n.nspname IN('infra','payments') ORDER BY 1,2,3)
SELECT jsonb_build_object('roles',(SELECT jsonb_agg(to_jsonb(r) ORDER BY r.rolname) FROM role_rows r),'members',(SELECT jsonb_agg(to_jsonb(m) ORDER BY m.granted_role,m.member_role,m.grantor_role) FROM member_rows m),'functions',(SELECT jsonb_agg(to_jsonb(f) ORDER BY f.nspname,f.proname,f.args) FROM function_rows f))::text
"@;$result=docker exec $aclPg psql -At -U postgres -d $db -c $sql;if($LASTEXITCODE-ne 0){throw 'full catalog snapshot query failed'};return $result.Trim() }
function Assert-Policy([string]$name,[string]$ssl) { $v=(docker exec $name psql -At -U postgres -d $db -c 'SHOW server_version').Trim();if($v-ne'16.14'){throw "$name version $v"};$s=(docker exec $name psql -At -U postgres -d $db -c 'SHOW ssl').Trim();if($s-ne$ssl){throw "$name ssl $s"};$rules=(docker exec $name psql -At -U postgres -d $db -c "SELECT count(*) FILTER(WHERE error IS NOT NULL),count(*) FILTER(WHERE type LIKE 'host%' AND auth_method='trust'),count(*) FILTER(WHERE type LIKE 'host%' AND auth_method='scram-sha-256') FROM pg_hba_file_rules").Trim().Split('|');if($LASTEXITCODE-ne 0 -or $rules.Count-ne 3 -or $rules[0]-ne'0' -or $rules[1]-ne'0' -or [int]$rules[2]-lt 1){throw "$name pg_hba_file_rules mismatch: $($rules -join '|')"};Write-Host "$name pg_hba error=$($rules[0]) trust=$($rules[1]) scram=$($rules[2])" }
function Assert-OffIdentity { $args=@('run','--rm')+$limits+$label+@('--network',$net,'-e',"PGPASSWORD=$dispatcher",'postgres:16.14-alpine3.23','psql',"host=$offPg dbname=$db user=w2cpay_m55_dispatcher_login sslmode=disable",'-Atc',"SELECT cluster_identity::text||'|'||cluster_epoch::text||'|'||catalog_version::text FROM infra.read_paid_reconciliation_runtime_identity_v2()");$actual=(& docker @args).Trim();if($LASTEXITCODE-ne 0 -or $actual-ne'85000000-0000-7000-8000-000000000001|7|55'){throw "TLS-off fixture identity mismatch: $actual"} }

try {
  docker build --target builder --cpu-quota 100000 --memory 1g --shm-size 128m --label 'w2cpay.fixture=PUBLIC_TEST_ONLY_M55_NEGATIVE' --label "w2cpay.run=$runId" --label $testOwnerLabel --label $testRunLabel --label $testCreatedAtLabel -t $builderImage -f $dockerfile $root|Out-Null;if($LASTEXITCODE-ne 0){throw 'builder failed'}
  docker build --cpu-quota 100000 --memory 1g --shm-size 128m --label 'w2cpay.fixture=PUBLIC_TEST_ONLY_M55_NEGATIVE' --label "w2cpay.run=$runId" --label $testOwnerLabel --label $testRunLabel --label $testCreatedAtLabel -t $testImage -f $dockerfile $root|Out-Null;if($LASTEXITCODE-ne 0){throw 'test image failed'}
  docker network create --internal --label 'w2cpay.fixture=PUBLIC_TEST_ONLY_M55_NEGATIVE' --label "w2cpay.run=$runId" --label $testOwnerLabel --label $testRunLabel --label $testCreatedAtLabel $net|Out-Null
  foreach($v in @($tlsData,$offData,$aclData,$certs,$aclCerts)){docker volume create --label 'w2cpay.fixture=PUBLIC_TEST_ONLY_M55_NEGATIVE' --label "w2cpay.run=$runId" --label $testOwnerLabel --label $testRunLabel --label $testCreatedAtLabel $v|Out-Null}
  docker run --rm @limits @label -v "${certs}:/certs" -e "CERT_HOST=$tlsPg" golang:1.26.5-bookworm sh -ec 'cd /certs;openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=M55 NEGATIVE PUBLIC TEST CA" -keyout ca.key -out ca.crt >/dev/null 2>&1;openssl req -newkey rsa:2048 -nodes -subj "/CN=$CERT_HOST" -addext "subjectAltName=DNS:$CERT_HOST" -keyout server.key -out server.csr >/dev/null 2>&1;printf "subjectAltName=DNS:%s\nextendedKeyUsage=serverAuth\n" "$CERT_HOST">ext.cnf;openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 2 -extfile ext.cnf -out server.crt >/dev/null 2>&1;chown 70:70 server.key server.crt ca.crt;chmod 600 server.key'
  if($LASTEXITCODE-ne 0){throw 'cert helper failed'}
  docker run --rm @limits @label -v "${aclCerts}:/certs" -e "CERT_HOST=$aclPg" golang:1.26.5-bookworm sh -ec 'cd /certs;openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=M55 ACL PUBLIC TEST CA" -keyout ca.key -out ca.crt >/dev/null 2>&1;openssl req -newkey rsa:2048 -nodes -subj "/CN=$CERT_HOST" -addext "subjectAltName=DNS:$CERT_HOST" -keyout server.key -out server.csr >/dev/null 2>&1;printf "subjectAltName=DNS:%s\nextendedKeyUsage=serverAuth\n" "$CERT_HOST">ext.cnf;openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 2 -extfile ext.cnf -out server.crt >/dev/null 2>&1;chown 70:70 server.key server.crt ca.crt;chmod 600 server.key'
  if($LASTEXITCODE-ne 0){throw 'ACL cert helper failed'}
  docker run -d --name $tlsPg @limits @label --network $net -v "${certs}:/certs:ro" -v "${tlsData}:/var/lib/postgresql/data" -e "POSTGRES_DB=$db" -e 'POSTGRES_USER=postgres' -e "POSTGRES_PASSWORD=$admin" -e 'POSTGRES_INITDB_ARGS=--auth-host=scram-sha-256' postgres:16.14-alpine3.23 -c max_connections=40 -c w2cpay.fixture_mode=three_pool_startup -c ssl=on -c ssl_cert_file=/certs/server.crt -c ssl_key_file=/certs/server.key -c password_encryption=scram-sha-256|Out-Null
  docker run -d --name $aclPg @limits @label --network $net -v "${aclCerts}:/certs:ro" -v "${aclData}:/var/lib/postgresql/data" -e "POSTGRES_DB=$db" -e 'POSTGRES_USER=postgres' -e "POSTGRES_PASSWORD=$admin" -e 'POSTGRES_INITDB_ARGS=--auth-host=scram-sha-256' postgres:16.14-alpine3.23 -c max_connections=40 -c w2cpay.fixture_mode=three_pool_startup -c ssl=on -c ssl_cert_file=/certs/server.crt -c ssl_key_file=/certs/server.key -c password_encryption=scram-sha-256|Out-Null
  docker run -d --name $offPg @limits @label --network $net -v "${offData}:/var/lib/postgresql/data" -e "POSTGRES_DB=$db" -e 'POSTGRES_USER=postgres' -e "POSTGRES_PASSWORD=$admin" -e 'POSTGRES_INITDB_ARGS=--auth-host=scram-sha-256' postgres:16.14-alpine3.23 -c max_connections=40 -c w2cpay.fixture_mode=three_pool_startup -c ssl=off -c password_encryption=scram-sha-256|Out-Null
  Wait-PG $tlsPg;Wait-PG $aclPg;Wait-PG $offPg;Initialize-PG $tlsPg;Initialize-PG $aclPg;Initialize-PG $offPg
  Assert-Policy $tlsPg 'on';Assert-Policy $aclPg 'on';Assert-Policy $offPg 'off'
  foreach($p in @(@('w2cpay_m55_dispatcher_login',$dispatcher,$reconciler),@('w2cpay_m55_reconciler_login',$reconciler,$promoter),@('w2cpay_m55_primary_promoter_login',$promoter,$dispatcher))){Probe $tlsPg $p[0] $p[1] 'verify-full' $true;Probe $tlsPg $p[0] $wrong 'verify-full' $false;Probe $tlsPg $p[0] $p[2] 'verify-full' $false;Probe-ACL $p[0] $p[1] $true;Probe-ACL $p[0] $wrong $false;Probe-ACL $p[0] $p[2] $false;Probe $offPg $p[0] $p[1] 'disable' $true;Probe $offPg $p[0] $wrong 'disable' $false;Probe $offPg $p[0] $p[2] 'disable' $false}
  Run-Gate $tlsPg 'positive' $false
  Assert-OffIdentity
  Run-Gate $offPg 'tls_off' $true
  $apps=(docker exec $offPg psql -At -U postgres -d $db -c "SELECT count(*) FROM pg_stat_activity WHERE application_name IN('w2cpay-m55-dispatcher','w2cpay-m55-reconciler','w2cpay-m55-primary-promoter')").Trim();if($apps-ne'0'){throw "TLS-off retained app sessions: $apps"}
  $baseline=Snapshot-ACL;if($baseline-ne'0|0|1|0'){throw "unexpected ACL baseline: $baseline"};$fullBaseline=Full-CatalogSnapshot;if(!$fullBaseline){throw 'empty full catalog snapshot'}
  $cases=@(
    @('extra_membership',"GRANT w2cpay_m55_reconciler TO w2cpay_m55_dispatcher_login WITH ADMIN FALSE,INHERIT TRUE,SET FALSE","REVOKE w2cpay_m55_reconciler FROM w2cpay_m55_dispatcher_login",'1|0|1|0'),
    @('widen_execute',"GRANT EXECUTE ON FUNCTION infra.set_runtime_identity_fault_v1(text) TO w2cpay_m55_request_dispatcher","REVOKE EXECUTE ON FUNCTION infra.set_runtime_identity_fault_v1(text) FROM w2cpay_m55_request_dispatcher",'0|1|1|0'),
    @('missing_execute',"REVOKE EXECUTE ON FUNCTION infra.enqueue_paid_reconciliation_request_v2(uuid,integer) FROM w2cpay_m55_request_dispatcher","GRANT EXECUTE ON FUNCTION infra.enqueue_paid_reconciliation_request_v2(uuid,integer) TO w2cpay_m55_request_dispatcher",'0|0|0|0'),
    @('nologin_inherit',"ALTER ROLE w2cpay_m55_request_dispatcher INHERIT","ALTER ROLE w2cpay_m55_request_dispatcher NOINHERIT",'0|0|1|1')
  )
  foreach($c in $cases){Run-ACLGate 'pre_pass' $false;$before=Snapshot-ACL;$fullBefore=Full-CatalogSnapshot;if($before-ne$baseline -or $fullBefore-cne$fullBaseline){throw 'pre snapshot drift'};try{Admin $c[1];$mutated=Snapshot-ACL;$fullMutated=Full-CatalogSnapshot;if($mutated-ne$c[3]){throw "$($c[0]) unintended direct catalog delta: $mutated"};if($fullMutated-ceq$fullBefore){throw "$($c[0]) full catalog snapshot did not change"};Run-ACLGate $c[0] $true}finally{Admin $c[2]};$restored=Snapshot-ACL;$fullRestored=Full-CatalogSnapshot;if($restored-ne$before -or $fullRestored-cne$fullBefore){throw "$($c[0]) byte-identical catalog restore mismatch"};Run-ACLGate 'post_restore' $false}
} finally {
  Remove-RunResources $runId
  Assert-NoRunResources $runId
}
