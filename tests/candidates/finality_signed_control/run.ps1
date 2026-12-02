[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..\..\..')).Path
Import-Module (Join-Path $root 'tests\docker\W2CPayDockerTestLifecycle.psd1') -Force -ErrorAction Stop
$image = 'golang@sha256:1ecb7edf62a0408027bd5729dfd6b1b8766e578e8df93995b225dfd0944eb651'
$run = New-W2CTestRun -NamePrefix 'w2cpay-finality-control'
$bodyError = $null; $cleanupError = $null; $output = ''; $stderr = ''
try {
  Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments @('image','inspect',$image) -Context 'verify pinned Go image' | Out-Null
  $labels = @(Get-W2CPayDockerTestLabelArguments -Run $run)
  $name = New-W2CPayDockerTestResourceName -Run $run -Component 'go126'
  $mount = "type=bind,source=$root,target=/workspace,readonly"
  $result = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 300 -Context 'run signed control candidate tests' -Arguments (@(
    'run','--rm','--pull=never','--name',$name,'--network','none','--read-only','--cap-drop','ALL','--security-opt','no-new-privileges','--pids-limit','512','--memory','2g','--cpus','2',
    '--tmpfs','/tmp:rw,exec,nosuid,nodev,size=536870912','--mount',$mount,'--workdir','/workspace','--user','65532:65532',
    '--env','CGO_ENABLED=1','--env','GOFLAGS=-mod=readonly','--env','GOTOOLCHAIN=local','--env','GOCACHE=/tmp/go-build','--env','HOME=/tmp/home'
  ) + $labels + @($image,'sh','/workspace/tests/candidates/finality_signed_control/test.sh'))
  $output = $result.StdOut; $stderr = $result.StdErr
} catch { $bodyError = $_ } finally {
  try { Remove-W2CTestRunResources -Run $run; Assert-NoW2CTestRunResidue -Run $run } catch { $cleanupError = $_ }
}
if ($null -ne $bodyError -and $null -ne $cleanupError) { throw "tests failed: $($bodyError.Exception.Message); cleanup failed: $($cleanupError.Exception.Message)" }
if ($null -ne $bodyError) { throw $bodyError }; if ($null -ne $cleanupError) { throw $cleanupError }
[Console]::Out.Write($output); if ($stderr) { [Console]::Error.Write($stderr) }
[Console]::Out.WriteLine("run_id=$($run.RunId)"); [Console]::Out.WriteLine('docker_residue=ZERO')
