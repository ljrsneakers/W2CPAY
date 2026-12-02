[CmdletBinding()]
param()

$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
if($env:W2CPAY_RUN_FINALITY_ANCHOR_WITNESS_CREDENTIAL_ROTATION_WRITER_SCHEMA54_CANDIDATE -ne
  'I_UNDERSTAND_THIS_CREATES_AND_DESTROYS_ONE_DISPOSABLE_SCHEMA54_WRITER_FIXTURE'){
  throw 'explicit disposable Schema54 writer candidate opt-in required'
}
$root=(Resolve-Path (Join-Path $PSScriptRoot '..\..\..')).Path
Import-Module (Join-Path $root 'tests\docker\W2CPayDockerTestLifecycle.psd1') -Force
$postgresImage='postgres@sha256:42b8b8b29c8a4e933d88943e5b03001a78794905cf786e6e7634e9f2abd5a0d3'
$goImage='golang@sha256:1ecb7edf62a0408027bd5729dfd6b1b8766e578e8df93995b225dfd0944eb651'
$migrations=@(Get-ChildItem (Join-Path $root 'migrations') -File -Filter '*.up.sql'|Where-Object{$_.Name -match '^(\d{6})_' -and [int]$Matches[1] -le 54}|Sort-Object Name)
if($migrations.Count -ne 54 -or $migrations[0].Name -notmatch '^000001_' -or $migrations[-1].Name -notmatch '^000054_'){throw 'exact historical Schema54 migration set unavailable'}
$script:runId=''
$script:output=''

Invoke-W2CPayDockerTestScope -NamePrefix 'w2cpay-cred-writer-s54' -Body {
  param($run)
  $script:runId=$run.RunId
  $labels=@(Get-W2CPayDockerTestLabelArguments -Run $run)
  $network=New-W2CPayDockerTestResourceName -Run $run -Component 'net'
  $volume=New-W2CPayDockerTestResourceName -Run $run -Component 'pgdata'
  $postgres=New-W2CPayDockerTestResourceName -Run $run -Component 'pg16'
  $moduleCache=New-W2CPayDockerTestResourceName -Run $run -Component 'gomod'
  $goDownload=New-W2CPayDockerTestResourceName -Run $run -Component 'go-download'
  $goTest=New-W2CPayDockerTestResourceName -Run $run -Component 'go-test'
  $password='fixture-'+$run.RunId.Substring(0,16)
  $started=$false
  try {
    Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments @('image','inspect',$postgresImage) -Context 'verify pinned PostgreSQL image'|Out-Null
    Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments @('image','inspect',$goImage) -Context 'verify pinned Go image'|Out-Null
    Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments (@('volume','create')+$labels+@($moduleCache)) -Context 'create writer Go module cache'|Out-Null
    $seedVolume=$env:W2CPAY_WITNESS_CREDENTIAL_ROTATION_WRITER_SCHEMA54_MODULE_CACHE_SEED_VOLUME
    $downloadNetwork='bridge'
    $downloadMounts=@('--mount',"type=volume,src=$moduleCache,dst=/gomod")
    $downloadCommand='mkdir -p /tmp/home /tmp/go-build; go mod download; go mod verify'
    if(-not [string]::IsNullOrWhiteSpace($seedVolume)){
      $seedLabels=Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments @('volume','inspect','--format','{{index .Labels "w2cpay.test"}}|{{index .Labels "w2cpay.test.run"}}',$seedVolume) -Context 'verify writer module-cache seed ownership'
      if($seedLabels.StdOut.Trim() -notmatch '^true\|[0-9a-f]{32}$'){throw 'module-cache seed volume is not an owned W2CPAY test cache'}
      $downloadNetwork='none'
      $downloadMounts+=@('--mount',"type=volume,src=$seedVolume,dst=/seed,readonly")
      $downloadCommand='mkdir -p /tmp/home /tmp/go-build; cp -a /seed/. /gomod/; go mod verify'
    }
    $download=Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 600 -AllowedExitCodes (0..255) -Arguments (@('run','--rm','--pull=never','--name',$goDownload)+$labels+@(
      '--network',$downloadNetwork,'--read-only','--cap-drop','ALL','--security-opt','no-new-privileges','--pids-limit','256','--memory','1g','--memory-swap','1g','--cpus','2',
      '--tmpfs','/tmp:rw,exec,nosuid,nodev,size=536870912','--mount',"type=bind,src=$root,dst=/workspace,readonly")+$downloadMounts+@('--workdir','/workspace',
      '-e','GOMODCACHE=/gomod','-e','GOCACHE=/tmp/go-build','-e','HOME=/tmp/home',$goImage,'sh','-euc',$downloadCommand
    )) -Context 'preload writer Go module cache'
    if($download.ExitCode -ne 0){throw "writer Go module preload failed: $($download.StdErr)`n$($download.StdOut)"}
    Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments (@('network','create','--internal')+$labels+@($network)) -Context 'create writer test network'|Out-Null
    Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments (@('volume','create')+$labels+@($volume)) -Context 'create writer test volume'|Out-Null
    Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments (@('run','-d','--pull=never','--name',$postgres)+$labels+@(
      '--network',$network,'--mount',"type=bind,src=$root,dst=/workspace,readonly",'--mount',"type=volume,src=$volume,dst=/var/lib/postgresql/data",
      '--pids-limit','256','--memory','1g','--memory-swap','1g','--cpus','2','-e','POSTGRES_DB=writer_schema54','-e','POSTGRES_USER=postgres','-e',"POSTGRES_PASSWORD=$password",
      $postgresImage,'postgres','-c','synchronous_commit=on','-c','fsync=on','-c','full_page_writes=on')) -Context 'start Schema54 writer PostgreSQL'|Out-Null
    $started=$true
    $ready=$false
    foreach($attempt in 1..240){
      $probe=Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -AllowedExitCodes @(0,1,2) -Arguments @('exec','-e',"PGPASSWORD=$password",$postgres,'pg_isready','-h','127.0.0.1','-U','postgres','-d','writer_schema54') -Context 'probe writer PostgreSQL readiness'
      if($probe.ExitCode -eq 0){$ready=$true;break}; Start-Sleep -Milliseconds 250
    }
    if(-not $ready){throw 'Schema54 writer PostgreSQL did not become ready'}
    $migrate=@'
set -eu
export PGPASSWORD="$POSTGRES_PASSWORD"
psql -X -v ON_ERROR_STOP=1 -U postgres -d writer_schema54 -c "CREATE TABLE public.schema_migrations(version bigint NOT NULL,dirty boolean NOT NULL);INSERT INTO public.schema_migrations VALUES(0,false);"
for f in /workspace/migrations/*.up.sql; do
  b="${f##*/}"; v="${b%%_*}"; if [ "$v" -gt 54 ]; then continue; fi
  psql -X -v ON_ERROR_STOP=1 -U postgres -d writer_schema54 -f "$f"
  psql -X -v ON_ERROR_STOP=1 -U postgres -d writer_schema54 -c "UPDATE public.schema_migrations SET version=$v,dirty=false"
done
'@
    $migrationResult=Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 600 -AllowedExitCodes (0..255) -Arguments @('exec','-e',"POSTGRES_PASSWORD=$password",$postgres,'sh','-euc',$migrate) -Context 'apply exact Schema54 migrations'
    if($migrationResult.ExitCode -ne 0){throw "Schema54 migration failed: $($migrationResult.StdErr)`n$($migrationResult.StdOut)"}
    foreach($sql in @(
      '/workspace/tests/candidates/finality_anchor_witness_intent_pg_v2/candidate.sql',
      '/workspace/tests/candidates/finality_anchor_witness_dispatch_pg_v2/candidate.sql',
      '/workspace/tests/candidates/finality_anchor_witness_dispatch_fence_pg_v2/candidate.sql',
      '/workspace/tests/candidates/finality_anchor_witness_credential_rotation_pg_v2/candidate.sql',
      '/workspace/tests/candidates/finality_anchor_witness_credential_rotation_pg_v2/writer_schema54.sql',
      '/workspace/tests/candidates/finality_anchor_witness_credential_rotation_pg_v2/writer_schema54_contract.sql')){
      $result=Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 180 -AllowedExitCodes (0..255) -Arguments @('exec','-e',"PGPASSWORD=$password",$postgres,'psql','-X','-A','-t','-v','ON_ERROR_STOP=1','-U','postgres','-d','writer_schema54','-f',$sql) -Context "install $sql"
      if($result.ExitCode -ne 0){throw "SQL failed $sql`: $($result.StdErr)`n$($result.StdOut)"}
      $script:output+="`n$($result.StdOut)`n$($result.StdErr)"
    }
    $adminDSN="postgres://postgres:$password@$postgres`:5432/writer_schema54?sslmode=disable"
    $writerDSN="postgres://w2cpay_fa_witness_credential_rotation_writer_pg_v2_runtime:candidate-credential-writer-only@$postgres`:5432/writer_schema54?sslmode=disable"
    $goCommand=@'
set -eu
mkdir -p /tmp/home /tmp/go-build
gofmt_output="$(gofmt -l internal/finalityanchorwitnesscredentialrotationapprovalv2 internal/finalityanchorwitnesscredentialrotationwriterv2 internal/finalityanchorwitnesscredentialrotationwriterpgv2 internal/finalityanchorwitnesscredentialrotationhttpv2 cmd/api/admin_step_up_actions.go cmd/api/admin_step_up_actions_test.go cmd/api/admin_witness_credential_routes.go cmd/api/admin_witness_credential_routes_test.go cmd/api/admin_witness_credential_routes_contract_ast_test.go)"
test -z "$gofmt_output" || { echo "gofmt required: $gofmt_output" >&2; exit 1; }
go test -race -count=1 -timeout=90s ./cmd/api -run '^TestPostgresAdminStepUpActionResolverBindsWitnessCredentialRotation$'
go test -race -count=1 -timeout=90s ./cmd/api -run '^(TestRegisterAdminWitnessCredentialRoutes|TestAdminWitnessCredentialRoute)'
go test -race -count=1 -timeout=90s ./internal/finalityanchorwitnesscredentialrotationhttpv2
coverage=/tmp/writer-pg.cover
go test -v -race -count=1 -timeout=90s -covermode=atomic -coverprofile="$coverage" ./internal/finalityanchorwitnesscredentialrotationwriterpgv2
value="$(go tool cover -func="$coverage" | awk '/^total:/ {gsub(/%/,"",$3);print $3}')"
awk -v value="$value" 'BEGIN { if ((value+0)<80.0) exit 1 }'
echo "FINALITY_ANCHOR_WITNESS_CREDENTIAL_ROTATION_WRITER_PG_V2_ATOMIC_COVERAGE|${value}%"
'@
    $goResult=Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 180 -AllowedExitCodes (0..255) -Arguments (@('run','--rm','--pull=never','--name',$goTest)+$labels+@(
      '--network',$network,'--read-only','--cap-drop','ALL','--security-opt','no-new-privileges','--pids-limit','256','--memory','3g','--memory-swap','3g','--cpus','3',
      '--tmpfs','/tmp:rw,exec,nosuid,nodev,size=2147483648','--mount',"type=bind,src=$root,dst=/workspace,readonly",'--mount',"type=volume,src=$moduleCache,dst=/gomod",'--workdir','/workspace',
      '-e','GOMODCACHE=/gomod','-e','GOCACHE=/tmp/go-build','-e','HOME=/tmp/home',
      '-e',"W2CPAY_WITNESS_CREDENTIAL_ROTATION_WRITER_PG_V2_ADMIN_DSN=$adminDSN",'-e',"W2CPAY_WITNESS_CREDENTIAL_ROTATION_WRITER_PG_V2_WRITER_DSN=$writerDSN",
      $goImage,'sh','-euc',$goCommand
    )) -Context 'run authenticated writer real PostgreSQL evidence'
    if($goResult.ExitCode -ne 0){throw "writer Go/PG test failed: $($goResult.StdErr)`n$($goResult.StdOut)"}
    $script:output+="`n$($goResult.StdOut)`n$($goResult.StdErr)"
  } catch {
    $failure=$_
    if($started){
      try{$logs=Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -AllowedExitCodes (0..255) -Arguments @('logs','--tail','300',$postgres) -Context 'capture bounded writer PostgreSQL logs';[Console]::Error.WriteLine(($logs.StdErr+"`n"+$logs.StdOut))}catch{}
    }
    throw $failure
  }
}
if($script:output -notmatch 'FINALITY_ANCHOR_WITNESS_CREDENTIAL_ROTATION_WRITER_SCHEMA54_CONTRACT_OK\|1'){throw 'Schema54 writer contract marker missing'}
if($script:output -notmatch 'FINALITY_ANCHOR_WITNESS_CREDENTIAL_ROTATION_WRITER_PG_V2_REAL_AUTHORIZED_ATOMIC_OK\|1'){throw 'authenticated writer real PostgreSQL marker missing'}
Write-Output $script:output
Write-Host "W2CPAY_TEST_RUN_ID=$($script:runId)"
Write-Host 'DOCKER_RESIDUE=0'
Write-Host 'H1_CREDENTIAL_ROTATION_AUTHENTICATED_WRITER_SCHEMA54_SQL_CANDIDATE_OK|1'
Write-Host 'H1_CREDENTIAL_ROTATION_HTTP_BOUNDARY_CANDIDATE_OK|1'
Write-Host 'H1_CREDENTIAL_ROTATION_ROUTE_ADAPTER_CANDIDATE_OK|1'
Write-Host 'H1_CREDENTIAL_ROTATION_WRITER=ABSENT'
Write-Host 'H1_STATUS=OPEN'
Write-Host 'SCHEMA_MAX=54'
