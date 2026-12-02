[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
if ($env:W2CPAY_RUN_SCHEMA54_OBJECT_COUNT_EVIDENCE_V1 -ne 'I_UNDERSTAND_THIS_CREATES_AND_DESTROYS_TWO_DISPOSABLE_SCHEMA54_CLUSTERS') {
  throw 'explicit disposable Schema54 object-count evidence opt-in required'
}

$child = (Resolve-Path (Join-Path $PSScriptRoot 'run_schema54_object_count_evidence_v1_child.ps1')).Path
$root = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$dockerLifecycleModule = Join-Path $root 'tests\docker\W2CPayDockerTestLifecycle.psd1'
Import-Module -Name $dockerLifecycleModule -Force -ErrorAction Stop
$runId = [Guid]::NewGuid().ToString('N')
$label = "w2cpay.schema54.count=$runId"
$toolsImage = "w2cpay-schema54-evidence-tools:$runId"
$stdoutPath = Join-Path ([IO.Path]::GetTempPath()) "w2cpay-schema54-count-$runId.stdout.log"
$stderrPath = Join-Path ([IO.Path]::GetTempPath()) "w2cpay-schema54-count-$runId.stderr.log"
$snapshotRoot = Join-Path ([IO.Path]::GetTempPath()) "w2cpay-schema54-snapshot-$runId"
$buildSnapshotRoot = Join-Path ([IO.Path]::GetTempPath()) "w2cpay-schema54-build-snapshot-$runId"
$timeoutMilliseconds = 12 * 60 * 1000
$heartbeatWaitMilliseconds = 10 * 1000
$process = $null
$supervisorClock = $null
$stdout = ''
$stderr = ''

function Write-SupervisorLine([string]$line) {
  [Console]::Out.WriteLine($line)
  [Console]::Out.Flush()
}

function Wait-SupervisedChild([Diagnostics.Process]$childProcess,[Diagnostics.Stopwatch]$clock) {
  while(-not$childProcess.HasExited){
    $remainingMilliseconds=[long]$timeoutMilliseconds-$clock.ElapsedMilliseconds
    if($remainingMilliseconds-le0){
      if(-not$childProcess.HasExited){
        $childProcess.Kill($true)
        if(-not$childProcess.WaitForExit(30000)){throw 'Schema54 evidence child did not exit within 30 seconds after deadline tree kill'}
      }
      throw 'Schema54 evidence child exceeded the fixed 12-minute supervisor deadline'
    }
    $waitMilliseconds=[int][Math]::Min([long]$heartbeatWaitMilliseconds,$remainingMilliseconds)
    if($childProcess.WaitForExit($waitMilliseconds)){return}
    $elapsedSeconds=[long][Math]::Floor($clock.Elapsed.TotalSeconds)
    Write-SupervisorLine "supervisor_heartbeat elapsed_seconds=$elapsedSeconds child=running"
  }
}

function Assert-NoExactResources {
  Assert-NoW2CTestRunResidue -RunId $runId
}

function Remove-ExactResources {
  Remove-W2CTestRunResources -RunId $runId
  Assert-NoExactResources
}

function Remove-HostTemps {
  foreach($rootPath in @($snapshotRoot,$buildSnapshotRoot)){
    if(Test-Path -LiteralPath $rootPath){
      $resolved=(Resolve-Path -LiteralPath $rootPath).Path
      $expected=[IO.Path]::GetFullPath($rootPath)
      if($resolved-cne$expected-or-not$resolved.StartsWith([IO.Path]::GetFullPath([IO.Path]::GetTempPath()),[StringComparison]::OrdinalIgnoreCase)){throw 'refusing unexpected parent snapshot cleanup target'}
      Remove-Item -LiteralPath $resolved -Recurse -Force
    }
  }
  foreach($path in @($stdoutPath,$stderrPath)){if(Test-Path -LiteralPath $path){Remove-Item -LiteralPath $path -Force}}
  $left=@(@($snapshotRoot,$buildSnapshotRoot,$stdoutPath,$stderrPath)|Where-Object{Test-Path -LiteralPath $_})
  if($left.Count){throw "parent host temp cleanup left paths: $($left-join',')"}
}

try {
  $pwsh=(Get-Process -Id $PID).Path
  if(-not(Test-Path -LiteralPath $pwsh)){throw 'cannot resolve current PowerShell host'}
  $arguments=@('-NoLogo','-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',$child,'-RunId',$runId)
  $start=@{FilePath=$pwsh;ArgumentList=$arguments;PassThru=$true;RedirectStandardOutput=$stdoutPath;RedirectStandardError=$stderrPath}
  $supervisorClock=[Diagnostics.Stopwatch]::StartNew()
  Write-SupervisorLine 'supervisor_start'
  $process=Start-Process @start
  Wait-SupervisedChild $process $supervisorClock
  $stdout=if(Test-Path -LiteralPath $stdoutPath){[IO.File]::ReadAllText($stdoutPath)}else{''}
  $stderr=if(Test-Path -LiteralPath $stderrPath){[IO.File]::ReadAllText($stderrPath)}else{''}
  if($process.ExitCode-ne0){$tail=(($stderr+"`n"+$stdout)-split"`r?`n"|Select-Object -Last 24)-join' ';throw "Schema54 evidence child failed exit=$($process.ExitCode): $tail"}
  if($stdout-notmatch'(?m)^schema54_object_count_evidence_v1=PASS\r?$'-or$stdout-notmatch'(?m)^status=CANDIDATE_NOT_APPROVED activation=none\r?$'-or$stdout-notmatch'(?m)^inventory_scope=selected_security_critical_75 identity_neighborhood_only=true full_schema_closure=false\r?$'){throw 'Schema54 evidence child omitted fail-closed scoped success contract'}
} finally {
  $finalError=$null
  try{
    if($process-and-not$process.HasExited){$process.Kill($true);if(-not$process.WaitForExit(30000)){throw 'Schema54 evidence child remained alive 30 seconds after final tree kill'}}
  }catch{$finalError=$_}
  try{Remove-ExactResources}catch{if(-not$finalError){$finalError=$_}}
  try{Remove-HostTemps}catch{if(-not$finalError){$finalError=$_}}
  if($finalError){throw $finalError}
}

# Do not expose the child's PASS marker until the hard-timeout supervisor has
# independently completed exact, inspect-verified cleanup for the full RunId.
[Console]::Out.Write($stdout)
if($stderr){[Console]::Error.Write($stderr)}
