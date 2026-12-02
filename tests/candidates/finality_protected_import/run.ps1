$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
Import-Module "$PSScriptRoot/../../docker/W2CPayDockerTestLifecycle.psd1" -Force

$root = (Resolve-Path "$PSScriptRoot/../../..").Path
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

$image = 'golang@sha256:1ecb7edf62a0408027bd5729dfd6b1b8766e578e8df93995b225dfd0944eb651'
$run = New-W2CTestRun -NamePrefix 'w2cpay-finality-import'
$bodyError = $null
$cleanupError = $null
try {
	Invoke-W2CDocker -Arguments @('image','inspect',$image) -Context 'verify pinned protected import Go image' | Out-Null
	$labels = @(Get-W2CPayDockerTestLabelArguments -Run $run)
	$name = New-W2CPayDockerTestResourceName -Run $run -Component 'go'
	$sourceMount = "type=bind,source=$root,target=/src,readonly"
	$arguments = @('run','--rm','--pull=never','--name',$name,'--network','none',
		'--read-only','--cap-drop','ALL','--security-opt','no-new-privileges','--pids-limit','256',
		'--memory','1g','--cpus','2','--tmpfs','/tmp:rw,exec,nosuid,nodev,size=536870912',
		'--mount',$sourceMount,'--workdir','/src','--user','65532:65532',
		'--env','CGO_ENABLED=1','--env','GOFLAGS=-mod=readonly','--env','GOTOOLCHAIN=local',
		'--env','GOCACHE=/tmp/go-build','--env','HOME=/tmp/home') + $labels + @(
		$image,'sh','-ec',
		@'
unformatted="$(gofmt -l internal/finalityprotectedimport/*.go internal/finalityprotectedimportv2/*.go internal/finalityadmission/*.go tests/finalityv5fixture/*.go)"
if [ -n "$unformatted" ]; then
  echo "gofmt required: $unformatted" >&2
  exit 1
fi
for package in ./internal/finalityprotectedimport ./internal/finalityprotectedimportv2 ./internal/finalityadmission; do
  name="${package##*/}"
  profile="/tmp/${name}.cover"
  go test -race -count=1 -covermode=atomic -coverprofile="$profile" "$package"
  total="$(go tool cover -func="$profile" | awk '/^total:/ {gsub(/%/,"",$3); print $3}')"
  awk -v package="$package" -v total="$total" 'BEGIN {
    if (total == "" || total + 0 < 80) {
      printf "coverage gate failed: %s total=%s%% required=80%%\n", package, total > "/dev/stderr"
      exit 1
    }
  }'
done
'@)
	$result = Invoke-W2CDocker -Arguments $arguments -TimeoutSeconds 180 `
    -Context 'run protected finality import package tests'
  $result | Write-Host
} catch {
  $bodyError = $_
  throw
} finally {
  try {
    Remove-W2CTestRunResources -Run $run
    Assert-NoW2CTestRunResidue -Run $run
  } catch {
    $cleanupError = $_
    if ($null -eq $bodyError) { throw }
  }
  Write-Host "W2CPAY_TEST_RUN_ID=$($run.RunId)"
  if ($cleanupError) { Write-Warning $cleanupError }
}
Write-Host 'H1_PROTECTED_IMPORT_CANDIDATE_OK|1'
Write-Host 'H1_PRODUCTION_IMPORT_AUTHORITY=ABSENT'
Write-Host 'H1_STATUS=OPEN'
Write-Host 'SCHEMA_MAX=54'
Write-Host 'DOCKER_RESIDUE=0'
