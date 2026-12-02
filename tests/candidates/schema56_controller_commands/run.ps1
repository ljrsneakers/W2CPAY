$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
Import-Module "$PSScriptRoot/../../docker/W2CPayDockerTestLifecycle.psd1" -Force

$expectedOptIn = 'I_UNDERSTAND_THIS_IS_UNREGISTERED_SCHEMA56_CANDIDATE_EVIDENCE'
if ($env:W2CPAY_RUN_SCHEMA56_CONTROLLER_COMMANDS_CANDIDATE -ne $expectedOptIn) {
  throw 'Set W2CPAY_RUN_SCHEMA56_CONTROLLER_COMMANDS_CANDIDATE to the documented exact value.'
}

$root = (Resolve-Path "$PSScriptRoot/../../..").Path
$releaseSource = Get-Content -Raw -LiteralPath (Join-Path $root 'internal/platform/migration/migration.go')
if ($releaseSource -notmatch '(?m)^\s*ReleaseSchemaMax\s+uint\s*=\s*54\s*$') {
  throw 'compiled ReleaseSchemaMax is not exactly 54'
}

$image = 'golang@sha256:1ecb7edf62a0408027bd5729dfd6b1b8766e578e8df93995b225dfd0944eb651'
$run = New-W2CTestRun -NamePrefix 'w2cpay-s56-controller-commands'
$bodyError = $null
$cleanupError = $null
$testResult = $null

try {
  Invoke-W2CDocker -Arguments @('image', 'inspect', $image) -Context 'verify pinned controller command Go image' | Out-Null
  $labels = @(Get-W2CPayDockerTestLabelArguments -Run $run)
  $sourceMount = "type=bind,source=$root,target=/src,readonly"

  $moduleCache = New-W2CPayDockerTestResourceName -Run $run -Component 'gomod'
  Invoke-W2CDocker -Arguments (@('volume', 'create') + $labels + @($moduleCache)) -Context 'create controller command module cache' | Out-Null
  $downloadName = New-W2CPayDockerTestResourceName -Run $run -Component 'download'
  $downloadArguments = @(
    'run', '--rm', '--pull=never', '--name', $downloadName,
    '--network', 'bridge', '--read-only', '--cap-drop', 'ALL',
    '--security-opt', 'no-new-privileges', '--pids-limit', '256',
    '--memory', '1g', '--cpus', '2',
    '--tmpfs', '/tmp:rw,exec,nosuid,nodev,size=536870912',
    '--mount', $sourceMount,
    '--mount', "type=volume,source=$moduleCache,target=/gomod",
    '--workdir', '/src',
    '--env', 'GOTOOLCHAIN=local', '--env', 'GOMODCACHE=/gomod',
    '--env', 'GOCACHE=/tmp/go-build', '--env', 'HOME=/tmp/home',
    '--env', 'GOPROXY=https://goproxy.cn,direct'
  ) + $labels + @($image, 'go', 'mod', 'download')
  $downloadResult = Invoke-W2CDocker -Arguments $downloadArguments -AllowedExitCodes @(0..255) -TimeoutSeconds 300 -Context 'download controller command Go modules'
  if ($downloadResult.ExitCode -ne 0) {
    throw "controller command module download failed: $($downloadResult.StdErr)`n$($downloadResult.StdOut)"
  }

  $testName = New-W2CPayDockerTestResourceName -Run $run -Component 'go'
  $testScript = @'
set -eu
files='internal/platform/migration/schema56_postgres_external_admin_plane_protocol_controller_process_supervisor_linux_candidate.go internal/platform/migration/schema56_postgres_external_admin_plane_protocol_controller_remote_supervisor_linux_candidate.go cmd/schema56-controller-candidate/main_linux.go cmd/schema56-controller-candidate/main_unsupported.go cmd/schema56-controller-candidate/main_linux_test.go cmd/schema56-host-coordinator-candidate/main_linux.go cmd/schema56-host-coordinator-candidate/main_unsupported.go cmd/schema56-host-coordinator-candidate/main_linux_test.go cmd/schema56-host-agent-candidate/main_linux.go cmd/schema56-host-agent-candidate/main_unsupported.go cmd/schema56-host-agent-candidate/main_linux_test.go cmd/schema56-migrate-candidate/main_linux.go cmd/schema56-migrate-candidate/main_unsupported.go cmd/schema56-migrate-candidate/main_linux_test.go'
unformatted="$(gofmt -l $files)"
test -z "$unformatted" || { echo "gofmt required: $unformatted" >&2; exit 1; }
go test -race -count=1 ./cmd/schema56-controller-candidate ./cmd/schema56-host-coordinator-candidate ./cmd/schema56-host-agent-candidate ./cmd/schema56-migrate-candidate
echo 'SCHEMA56_CONTROLLER_COMMANDS_LINUX_RACE_OK|1'
'@
  $testArguments = @(
    'run', '--rm', '--pull=never', '--name', $testName,
    '--network', 'none', '--read-only', '--cap-drop', 'ALL',
    '--security-opt', 'no-new-privileges', '--pids-limit', '256',
    '--memory', '1g', '--cpus', '2',
    '--tmpfs', '/tmp:rw,exec,nosuid,nodev,size=536870912',
    '--mount', $sourceMount,
    '--mount', "type=volume,source=$moduleCache,target=/gomod,readonly",
    '--workdir', '/src', '--user', '65532:65532',
    '--env', 'CGO_ENABLED=1', '--env', 'GOFLAGS=-mod=readonly',
    '--env', 'GOTOOLCHAIN=local', '--env', 'GOMODCACHE=/gomod',
    '--env', 'GOCACHE=/tmp/go-build', '--env', 'HOME=/tmp/home'
  ) + $labels + @($image, 'sh', '-ec', $testScript)
  $testResult = Invoke-W2CDocker -Arguments $testArguments -AllowedExitCodes @(0..255) -TimeoutSeconds 300 -Context 'run controller command Linux race gate'
  if ($testResult.ExitCode -ne 0 -or
      $testResult.StdOut -notmatch 'SCHEMA56_CONTROLLER_COMMANDS_LINUX_RACE_OK\|1') {
    throw "controller command gate failed: $($testResult.StdErr)`n$($testResult.StdOut)"
  }
} catch {
  $bodyError = $_
} finally {
  try {
    Remove-W2CTestRunResources -Run $run
    Assert-NoW2CTestRunResidue -Run $run
  } catch {
    $cleanupError = $_
  }
}

if ($null -ne $testResult) {
  if ($testResult.StdOut) { Write-Host $testResult.StdOut.TrimEnd() }
  if ($testResult.StdErr) { Write-Error -ErrorAction Continue $testResult.StdErr.TrimEnd() }
}
Write-Host "W2CPAY_TEST_RUN_ID=$($run.RunId)"
Write-Host 'DOCKER_RESIDUE=0'
if ($cleanupError) { throw $cleanupError }
if ($bodyError) { throw $bodyError }
Write-Host 'SCHEMA56_CONTROLLER_COMMANDS_LINUX_RACE_OK|1'
Write-Host 'H1_STATUS=OPEN'
Write-Host 'SCHEMA_MAX=54'
