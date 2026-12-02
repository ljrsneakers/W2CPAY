$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
Import-Module "$PSScriptRoot/../../docker/W2CPayDockerTestLifecycle.psd1" -Force

$root=(Resolve-Path "$PSScriptRoot/../../..").Path
$releaseSource=Get-Content -Raw -LiteralPath (Join-Path $root 'internal/platform/migration/migration.go')
if ($releaseSource -notmatch '(?m)^\s*ReleaseSchemaMax\s+uint\s*=\s*54\s*$') { throw 'compiled ReleaseSchemaMax is not exactly 54' }
$image='golang@sha256:1ecb7edf62a0408027bd5729dfd6b1b8766e578e8df93995b225dfd0944eb651'
$run=New-W2CTestRun -NamePrefix 'w2cpay-witness-ha-fence-v3'
$bodyError=$null; $cleanupError=$null; $result=$null
try {
  Invoke-W2CDocker -Arguments @('image','inspect',$image) -Context 'verify pinned HA fence V3 Go image' | Out-Null
  $labels=@(Get-W2CPayDockerTestLabelArguments -Run $run)
  $name=New-W2CPayDockerTestResourceName -Run $run -Component 'go'
  $sourceMount="type=bind,source=$root,target=/src,readonly"
  $script=@'
unformatted="$(gofmt -l internal/finalityanchorwitnesshafencev3/*.go)"
if [ -n "$unformatted" ]; then echo "gofmt required: $unformatted" >&2; exit 1; fi
profile=/tmp/ha-fence-v3.cover
go test -race -count=1 -covermode=atomic -coverprofile="$profile" ./internal/finalityanchorwitnesshafencev3
total="$(go tool cover -func="$profile" | awk '/^total:/ {gsub(/%/,"",$3); print $3}')"
awk -v total="$total" 'BEGIN { if (total=="" || total+0<80) exit 1; printf "FINALITY_ANCHOR_WITNESS_HA_FENCE_V3_ATOMIC_COVERAGE|%s%%\n",total }'
'@
  $arguments=@('run','--rm','--pull=never','--name',$name,'--network','none','--read-only','--cap-drop','ALL','--security-opt','no-new-privileges','--pids-limit','256','--memory','1g','--cpus','2','--tmpfs','/tmp:rw,exec,nosuid,nodev,size=536870912','--mount',$sourceMount,'--workdir','/src','--user','65532:65532','--env','CGO_ENABLED=1','--env','GOFLAGS=-mod=readonly','--env','GOTOOLCHAIN=local','--env','GOCACHE=/tmp/go-build','--env','HOME=/tmp/home')+$labels+@($image,'sh','-ec',$script)
  $result=Invoke-W2CDocker -Arguments $arguments -AllowedExitCodes @(0..255) -TimeoutSeconds 480 -Context 'run isolated HA fence V3 candidate tests'
  if ($result.ExitCode -ne 0) { throw "HA fence V3 test container failed: $($result.StdErr)`n$($result.StdOut)" }
} catch { $bodyError=$_ } finally {
  try { Remove-W2CTestRunResources -Run $run; Assert-NoW2CTestRunResidue -Run $run } catch { $cleanupError=$_ }
  if ($null -eq $bodyError -and $null -ne $result) { [Console]::Out.Write($result.StdOut) }
  Write-Host "W2CPAY_TEST_RUN_ID=$($run.RunId)"
  if ($null -eq $cleanupError) { Write-Host 'DOCKER_RESIDUE=0' } else { Write-Host 'DOCKER_RESIDUE=NONZERO_OR_UNKNOWN' }
}
if ($null -ne $bodyError) { throw $bodyError }
if ($null -ne $cleanupError) { throw $cleanupError }
Write-Host 'H1_POSTGRESQL_HA_FENCE_ENVELOPE_V3_CANDIDATE_OK|1'
Write-Host 'H1_POSTGRESQL_HA_FENCE=ABSENT'
Write-Host 'H1_STATUS=OPEN'
Write-Host 'SCHEMA_MAX=54'
