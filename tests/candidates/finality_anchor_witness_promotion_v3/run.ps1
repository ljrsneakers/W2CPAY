$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
Import-Module "$PSScriptRoot/../../docker/W2CPayDockerTestLifecycle.psd1" -Force

$root=(Resolve-Path "$PSScriptRoot/../../..").Path
$releaseSource=Get-Content -Raw -LiteralPath (Join-Path $root 'internal/platform/migration/migration.go')
if ($releaseSource -notmatch '(?m)^\s*ReleaseSchemaMax\s+uint\s*=\s*54\s*$') { throw 'compiled ReleaseSchemaMax is not exactly 54' }
$image='golang@sha256:1ecb7edf62a0408027bd5729dfd6b1b8766e578e8df93995b225dfd0944eb651'
$run=New-W2CTestRun -NamePrefix 'w2cpay-witness-promotion-v3'
$bodyError=$null; $cleanupError=$null; $result=$null
try {
  Invoke-W2CDocker -Arguments @('image','inspect',$image) -Context 'verify pinned promotion V3 Go image' | Out-Null
  $labels=@(Get-W2CPayDockerTestLabelArguments -Run $run)
	$moduleCache=New-W2CPayDockerTestResourceName -Run $run -Component 'gomod'
	$downloadName=New-W2CPayDockerTestResourceName -Run $run -Component 'download'
  $name=New-W2CPayDockerTestResourceName -Run $run -Component 'go'
  $sourceMount="type=bind,source=$root,target=/src,readonly"
	Invoke-W2CDocker -Arguments (@('volume','create')+$labels+@($moduleCache)) -Context 'create promotion V3 module cache' | Out-Null
	$downloadScript=@'
mkdir -p /tmp/home /tmp/go-build
go mod download
go mod verify
chmod -R a+rX /gomod
'@
	$downloadArguments=@('run','--rm','--pull=never','--name',$downloadName,'--network','bridge','--read-only','--cap-drop','ALL','--security-opt','no-new-privileges','--pids-limit','256','--memory','1g','--cpus','2','--tmpfs','/tmp:rw,exec,nosuid,nodev,size=536870912','--mount',$sourceMount,'--mount',"type=volume,source=$moduleCache,target=/gomod",'--workdir','/src','--env','GOTOOLCHAIN=local','--env','GOCACHE=/tmp/go-build','--env','GOMODCACHE=/gomod','--env','HOME=/tmp/home')+$labels+@($image,'sh','-ec',$downloadScript)
	$downloadResult=Invoke-W2CDocker -Arguments $downloadArguments -AllowedExitCodes @(0..255) -TimeoutSeconds 600 -Context 'preload promotion V3 Go modules'
	if ($downloadResult.ExitCode -ne 0) { throw "promotion V3 module preload failed: $($downloadResult.StdErr)`n$($downloadResult.StdOut)" }
  $script=@'
unformatted="$(gofmt -l internal/finalityanchorwitnesspromotionv3/*.go internal/finalityanchorwitnesspromotionpgv3/*.go)"
if [ -n "$unformatted" ]; then echo "gofmt required: $unformatted" >&2; exit 1; fi
profile=/tmp/promotion-v3.cover
go test -race -count=1 -covermode=atomic -coverprofile="$profile" ./internal/finalityanchorwitnesspromotionv3
go test -race -count=1 ./internal/finalityanchorwitnesspromotionpgv3
total="$(go tool cover -func="$profile" | awk '/^total:/ {gsub(/%/,"",$3); print $3}')"
awk -v total="$total" 'BEGIN { if (total=="" || total+0<80) exit 1; printf "FINALITY_ANCHOR_WITNESS_PROMOTION_V3_ATOMIC_COVERAGE|%s%%\n",total }'
echo 'FINALITY_ANCHOR_WITNESS_PROMOTION_PG_V3_AST_RACE_OK|1'
'@
  $arguments=@('run','--rm','--pull=never','--name',$name,'--network','none','--read-only','--cap-drop','ALL','--security-opt','no-new-privileges','--pids-limit','256','--memory','1g','--cpus','2','--tmpfs','/tmp:rw,exec,nosuid,nodev,size=536870912','--mount',$sourceMount,'--mount',"type=volume,source=$moduleCache,target=/gomod,readonly",'--workdir','/src','--user','65532:65532','--env','CGO_ENABLED=1','--env','GOFLAGS=-mod=readonly','--env','GOTOOLCHAIN=local','--env','GOCACHE=/tmp/go-build','--env','GOMODCACHE=/gomod','--env','HOME=/tmp/home')+$labels+@($image,'sh','-ec',$script)
  $result=Invoke-W2CDocker -Arguments $arguments -AllowedExitCodes @(0..255) -TimeoutSeconds 480 -Context 'run isolated promotion V3 candidate tests'
  if ($result.ExitCode -ne 0) { throw "promotion V3 test container failed: $($result.StdErr)`n$($result.StdOut)" }
} catch { $bodyError=$_ } finally {
  try { Remove-W2CTestRunResources -Run $run; Assert-NoW2CTestRunResidue -Run $run } catch { $cleanupError=$_ }
  if ($null -eq $bodyError -and $null -ne $result) { [Console]::Out.Write($result.StdOut) }
  Write-Host "W2CPAY_TEST_RUN_ID=$($run.RunId)"
  if ($null -eq $cleanupError) { Write-Host 'DOCKER_RESIDUE=0' } else { Write-Host 'DOCKER_RESIDUE=NONZERO_OR_UNKNOWN' }
}
if ($null -ne $bodyError) { throw $bodyError }
if ($null -ne $cleanupError) { throw $cleanupError }
Write-Host 'H1_WITNESS_PROMOTION_EVIDENCE_V3_CANDIDATE_OK|1'
Write-Host 'H1_POSTGRESQL_HA_FENCE=ABSENT'
Write-Host 'H1_RESTORE_REENABLE_PROTOCOL=ABSENT'
Write-Host 'H1_STATUS=OPEN'
Write-Host 'SCHEMA_MAX=54'
