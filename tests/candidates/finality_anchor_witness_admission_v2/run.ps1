$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
Import-Module "$PSScriptRoot/../../docker/W2CPayDockerTestLifecycle.psd1" -Force

function Get-BoundedDiagnosticTail {
  param(
    [AllowEmptyString()][string]$Text,
    [ValidateRange(1024, 131072)][int]$MaximumCharacters = 65536
  )
  if ($Text.Length -le $MaximumCharacters) { return $Text }
  return "[truncated to final $MaximumCharacters characters]`n" +
    $Text.Substring($Text.Length - $MaximumCharacters)
}

function Write-ContainerFailureDiagnostics {
  param([Parameter(Mandatory = $true)]$Result)
  [Console]::Error.WriteLine("test_container_exit_code=$($Result.ExitCode)")
  if (-not [string]::IsNullOrEmpty($Result.StdOut)) {
    [Console]::Error.WriteLine('test_container_stdout_tail_begin')
    [Console]::Error.WriteLine((Get-BoundedDiagnosticTail -Text $Result.StdOut))
    [Console]::Error.WriteLine('test_container_stdout_tail_end')
  }
  if (-not [string]::IsNullOrEmpty($Result.StdErr)) {
    [Console]::Error.WriteLine('test_container_stderr_tail_begin')
    [Console]::Error.WriteLine((Get-BoundedDiagnosticTail -Text $Result.StdErr))
    [Console]::Error.WriteLine('test_container_stderr_tail_end')
  }
}

$root = (Resolve-Path "$PSScriptRoot/../../..").Path
$releaseSource = Get-Content -Raw -LiteralPath (Join-Path $root 'internal/platform/migration/migration.go')
if ($releaseSource -notmatch '(?m)^\s*ReleaseSchemaMax\s+uint\s*=\s*54\s*$') {
  throw 'compiled ReleaseSchemaMax is not exactly 54'
}

$image = 'golang@sha256:1ecb7edf62a0408027bd5729dfd6b1b8766e578e8df93995b225dfd0944eb651'
$run = New-W2CTestRun -NamePrefix 'w2cpay-witness-admission-v2'
$bodyError = $null
$cleanupError = $null
$result = $null
try {
  Invoke-W2CDocker -Arguments @('image','inspect',$image) -Context 'verify pinned Witness admission V2 Go image' | Out-Null
  $labels = @(Get-W2CPayDockerTestLabelArguments -Run $run)
  $name = New-W2CPayDockerTestResourceName -Run $run -Component 'go'
  $sourceMount = "type=bind,source=$root,target=/src,readonly"
  $arguments = @('run','--rm','--pull=never','--name',$name,'--network','none',
    '--read-only','--cap-drop','ALL','--security-opt','no-new-privileges','--pids-limit','256',
    '--memory','1g','--cpus','2','--tmpfs','/tmp:rw,exec,nosuid,nodev,size=536870912',
    '--mount',$sourceMount,'--workdir','/src','--user','65532:65532',
    '--env','CGO_ENABLED=1','--env','GOFLAGS=-mod=readonly','--env','GOTOOLCHAIN=local',
    '--env','GOCACHE=/tmp/go-build','--env','HOME=/tmp/home') + $labels + @(
    $image,'sh','-ec',@'
unformatted="$(gofmt -l internal/finalityanchorwitnessadmissionv2/*.go internal/finalityanchorexactledgerv2/*.go internal/finalityanchorsignedresultv2/*.go)"
if [ -n "$unformatted" ]; then
  echo "gofmt required: $unformatted" >&2
  exit 1
fi
if grep -R -n -E 'WitnessEndpoint''ID|(/latest|net/http|database/sql|finalityanchorwitnessclientv2|finalityanchorwitnesshttpv2)' internal/finalityanchorwitnessadmissionv2 --include='*.go' --exclude='*_test.go'; then
  echo 'forbidden mutable endpoint alias/network/database dependency present' >&2
  exit 1
fi
go test -race -count=1 ./internal/finalityanchorexactledgerv2 ./internal/finalityanchorsignedresultv2
profile=/tmp/finalityanchorwitnessadmissionv2.cover
go test -race -count=1 -covermode=atomic -coverprofile="$profile" ./internal/finalityanchorwitnessadmissionv2
total="$(go tool cover -func="$profile" | awk '/^total:/ {gsub(/%/,"",$3); print $3}')"
awk -v total="$total" 'BEGIN {
  if (total == "" || total + 0 < 80) {
    printf "coverage gate failed: total=%s%% required=80%%\n", total > "/dev/stderr"
    exit 1
  }
  printf "WITNESS_ADMISSION_V2_COVERAGE=%s%%\n", total
}'
'@)
  $result = Invoke-W2CDocker -Arguments $arguments -AllowedExitCodes @(0..255) -TimeoutSeconds 300 `
    -Context 'run isolated Witness admission V2 candidate tests'
  if ($result.ExitCode -ne 0) {
    Write-ContainerFailureDiagnostics -Result $result
    throw "Witness admission V2 test container failed with exit code $($result.ExitCode)"
  }
} catch {
  $bodyError = $_
  if ($null -eq $result) {
    [Console]::Error.WriteLine("test_runner_failure=$($_.Exception.Message)")
  }
} finally {
  try {
    Remove-W2CTestRunResources -Run $run
    Assert-NoW2CTestRunResidue -Run $run
  } catch {
    $cleanupError = $_
  }
  if ($null -eq $bodyError -and $null -ne $result) {
    [Console]::Out.Write($result.StdOut)
    if (-not [string]::IsNullOrEmpty($result.StdErr)) {
      [Console]::Error.Write($result.StdErr)
    }
  }
  Write-Host "W2CPAY_TEST_RUN_ID=$($run.RunId)"
  if ($null -eq $cleanupError) {
    Write-Host 'DOCKER_RESIDUE=0'
  } else {
    [Console]::Error.WriteLine("docker_cleanup_failure=$($cleanupError.Exception.Message)")
    Write-Host 'DOCKER_RESIDUE=NONZERO_OR_UNKNOWN'
  }
}
if ($null -ne $bodyError -and $null -ne $cleanupError) {
  throw "tests failed: $($bodyError.Exception.Message); cleanup failed: $($cleanupError.Exception.Message)"
}
if ($null -ne $bodyError) { throw $bodyError }
if ($null -ne $cleanupError) { throw $cleanupError }
Write-Host 'H1_ANCHOR_WITNESS_ADMISSION_V2_CANDIDATE_OK|1'
Write-Host 'H1_PRODUCTION_POLICY_ROOT_AUTHORITY=ABSENT'
Write-Host 'H1_LOCAL_CONSUMPTION_RESOLVER_CANDIDATE=1'
Write-Host 'H1_PRODUCTION_LOCAL_CONSUMPTION_RESOLVER=ABSENT'
Write-Host 'H1_PRODUCTION_WORKFLOW_AUTHORITY=ABSENT'
Write-Host 'H1_STATUS=OPEN'
Write-Host 'SCHEMA_MAX=54'
