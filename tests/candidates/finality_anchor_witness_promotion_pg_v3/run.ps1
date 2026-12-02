[CmdletBinding()] param()
$ErrorActionPreference='Stop'; Set-StrictMode -Version Latest
if($env:W2CPAY_RUN_FINALITY_ANCHOR_WITNESS_PROMOTION_PG_V3_CANDIDATE -ne 'I_UNDERSTAND_THIS_CREATES_AND_DESTROYS_ONE_DISPOSABLE_PROMOTION_PG16_FIXTURE'){throw 'explicit disposable promotion PG V3 opt-in required'}
$root=(Resolve-Path "$PSScriptRoot/../../..").Path
Import-Module "$root/tests/docker/W2CPayDockerTestLifecycle.psd1" -Force
$release=Get-Content -Raw "$root/internal/platform/migration/migration.go";if($release -notmatch '(?m)^\s*ReleaseSchemaMax\s+uint\s*=\s*54\s*$'){throw 'ReleaseSchemaMax is not 54'}
$image='postgres@sha256:42b8b8b29c8a4e933d88943e5b03001a78794905cf786e6e7634e9f2abd5a0d3'
$script:runId='';$script:output=''
Invoke-W2CPayDockerTestScope -NamePrefix 'w2cpay-promotion-pg-v3' -Body {
 param($run);$script:runId=$run.RunId;$labels=@(Get-W2CPayDockerTestLabelArguments -Run $run)
 $network=New-W2CPayDockerTestResourceName -Run $run -Component 'net';$volume=New-W2CPayDockerTestResourceName -Run $run -Component 'pgdata';$postgres=New-W2CPayDockerTestResourceName -Run $run -Component 'pg16';$password='fixture-'+$run.RunId.Substring(0,16);$started=$false
 try{
  Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments @('image','inspect',$image) -Context 'verify pinned PG16 image'|Out-Null
  Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments (@('network','create','--internal')+$labels+@($network)) -Context 'create promotion internal network'|Out-Null
  Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments (@('volume','create')+$labels+@($volume)) -Context 'create promotion PGDATA'|Out-Null
  Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 120 -Arguments (@('run','-d','--pull=never','--name',$postgres)+$labels+@('--network',$network,'--mount',"type=bind,src=$root,dst=/workspace,readonly",'--mount',"type=volume,src=$volume,dst=/var/lib/postgresql/data",'--pids-limit','256','--memory','1g','--memory-swap','1g','--cpus','2','-e','POSTGRES_DB=promotion_pg_v3','-e','POSTGRES_USER=postgres','-e',"POSTGRES_PASSWORD=$password",'-e','POSTGRES_INITDB_ARGS=--no-sync',$image,'postgres','-c','synchronous_commit=on','-c','fsync=on','-c','full_page_writes=on')) -Context 'start promotion PG16 fixture'|Out-Null;$started=$true
  $ready=$false;foreach($attempt in 1..240){$probe=Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -AllowedExitCodes @(0,1,2) -TimeoutSeconds 10 -Arguments @('exec','-e',"PGPASSWORD=$password",$postgres,'pg_isready','-h','127.0.0.1','-U','postgres','-d','promotion_pg_v3') -Context 'probe promotion PG16';if($probe.ExitCode -eq 0){$ready=$true;break};Start-Sleep -Milliseconds 250};if(!$ready){throw 'promotion PG16 not ready'}
  $tempResult=Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 60 -AllowedExitCodes (0..255) -Arguments @('exec','-e',"PGPASSWORD=$password",$postgres,'psql','-X','-v','ON_ERROR_STOP=1','-h','127.0.0.1','-U','postgres','-d','postgres','-c','REVOKE TEMPORARY ON DATABASE promotion_pg_v3 FROM PUBLIC') -Context 'revoke promotion fixture TEMP';if($tempResult.ExitCode -ne 0){throw "TEMP revoke failed: $($tempResult.StdErr)"}
  $specs=@('finality_anchor_exact_ledger_pg_v2/candidate.sql','finality_anchor_exact_ledger_pg_v2/contract.sql','finality_anchor_witness_ha_fence_pg_v3/candidate.sql','finality_anchor_witness_promotion_pg_v3/candidate.sql','finality_anchor_witness_promotion_pg_v3/linearization.sql','finality_anchor_witness_promotion_pg_v3/contract.sql')
  foreach($spec in $specs){$path="/workspace/tests/candidates/$spec";$result=Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 120 -AllowedExitCodes (0..255) -Arguments @('exec','-e',"PGPASSWORD=$password",$postgres,'psql','-X','-v','ON_ERROR_STOP=1','-h','127.0.0.1','-U','postgres','-d','promotion_pg_v3','-f',$path) -Context "install $spec";if($result.ExitCode -ne 0){throw "SQL failed $spec`: $($result.StdErr)`n$($result.StdOut)"};$script:output+=$result.StdOut}
 }catch{if($started){$logs=Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -AllowedExitCodes (0..255) -Arguments @('logs','--tail','300',$postgres) -Context 'capture bounded promotion PG logs';Write-Host $logs.StdOut};throw}
}
Write-Output $script:output
if($script:output -notmatch 'FINALITY_ANCHOR_WITNESS_PROMOTION_PG_V3_SQL_CONTRACT_OK\|1'){throw 'promotion PG marker missing'}
if($script:output -notmatch 'FINALITY_ANCHOR_WITNESS_PROMOTION_PG_V3_LINEARIZATION_OK\|1'){throw 'promotion PG linearization marker missing'}
Write-Host "W2CPAY_TEST_RUN_ID=$script:runId";Write-Host 'DOCKER_RESIDUE=0';Write-Host 'H1_WITNESS_PROMOTION_PG_V3_CANDIDATE_OK|1';Write-Host 'H1_POSTGRESQL_HA_FENCE=ABSENT';Write-Host 'H1_RESTORE_REENABLE_PROTOCOL=ABSENT';Write-Host 'H1_STATUS=OPEN';Write-Host 'SCHEMA_MAX=54'
