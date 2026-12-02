[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$root = (Resolve-Path (Join-Path $PSScriptRoot '..\..\..')).Path
Import-Module (Join-Path $root 'tests\docker\W2CPayDockerTestLifecycle.psd1') `
  -Force -ErrorAction Stop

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

$image = 'golang@sha256:1ecb7edf62a0408027bd5729dfd6b1b8766e578e8df93995b225dfd0944eb651'
$run = New-W2CTestRun -NamePrefix 'w2cpay-anchor-artifact'
$bodyError = $null
$cleanupError = $null
$result = $null

try {
  Invoke-W2CDocker -DockerExecutable $run.DockerExecutable `
    -Arguments @('image', 'inspect', $image) `
    -Context 'verify pinned finality anchor artifact Go image' | Out-Null

  $labels = @(Get-W2CPayDockerTestLabelArguments -Run $run)
  $name = New-W2CPayDockerTestResourceName -Run $run -Component 'go126'
  $sourceMount = "type=bind,source=$root,target=/workspace,readonly"
  $arguments = @(
    'run', '--rm', '--pull=never', '--name', $name,
    '--network', 'none',
    '--read-only',
    '--cap-drop', 'ALL',
    '--security-opt', 'no-new-privileges',
    '--pids-limit', '256',
    '--memory', '1g',
    '--cpus', '2',
    '--tmpfs', '/tmp:rw,exec,nosuid,nodev,size=536870912',
    '--mount', $sourceMount,
    '--workdir', '/workspace',
    '--user', '65532:65532',
    '--env', 'CGO_ENABLED=1',
    '--env', 'GOFLAGS=-mod=readonly',
    '--env', 'GOTOOLCHAIN=local',
    '--env', 'GOCACHE=/tmp/go-build',
    '--env', 'HOME=/tmp/home'
  ) + $labels + @(
    $image,
    'sh', '/workspace/tests/candidates/finality_anchor_artifact/test.sh'
  )

  # Accept the foreground container's exit code here so its bounded stdout and
  # stderr diagnostics can be emitted before exact-label lifecycle cleanup.
  $result = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable `
    -Arguments $arguments -AllowedExitCodes @(0..255) -TimeoutSeconds 600 `
    -Context 'run finality anchor artifact candidate tests'
  if ($result.ExitCode -ne 0) {
    Write-ContainerFailureDiagnostics -Result $result
    throw "finality anchor artifact test container failed with exit code $($result.ExitCode)"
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
  [Console]::Out.WriteLine("run_id=$($run.RunId)")
  if ($null -eq $cleanupError) {
    [Console]::Out.WriteLine('docker_residue=ZERO')
  } else {
    [Console]::Error.WriteLine("docker_cleanup_failure=$($cleanupError.Exception.Message)")
    [Console]::Out.WriteLine('docker_residue=NONZERO_OR_UNKNOWN')
  }
}

if ($null -ne $bodyError -and $null -ne $cleanupError) {
  throw "tests failed: $($bodyError.Exception.Message); cleanup failed: $($cleanupError.Exception.Message)"
}
if ($null -ne $bodyError) { throw $bodyError }
if ($null -ne $cleanupError) { throw $cleanupError }
