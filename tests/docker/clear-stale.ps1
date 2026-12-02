[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
  [ValidateRange(5, 525600)][int]$MinimumAgeMinutes = 1440,
  [AllowNull()][string]$RunId,
  [switch]$IncludeUndated,
  [switch]$IncludeRunningRuns,
  [switch]$Apply,
  [ValidateNotNullOrEmpty()][string]$DockerExecutable = 'docker'
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
Import-Module (Join-Path $PSScriptRoot 'W2CPayDockerTestLifecycle.psd1') -Force

$arguments = @{
  MinimumAgeMinutes = $MinimumAgeMinutes
  RunId = $RunId
  IncludeUndated = $IncludeUndated
  IncludeRunningRuns = $IncludeRunningRuns
  Apply = $Apply
  DockerExecutable = $DockerExecutable
  Confirm = $false
}
if ($IncludeRunningRuns) {
  Write-Warning 'HIGH RISK: -IncludeRunningRuns permits stale cleanup to include runs that still have running containers.'
}
$results = @(Remove-W2CStaleTestResources @arguments)
$candidates = @($results | Where-Object Action -in @('DRY_RUN', 'REMOVE', 'REMOVED'))
$skipped = @($results | Where-Object Action -eq 'SKIPPED')

if ($candidates.Count -eq 0) {
  Write-Host 'No stale W2CPay Docker test resources matched.'
} else {
  $candidates | Sort-Object RunId | Format-Table -AutoSize
}
if ($skipped.Count -gt 0) {
  Write-Warning "Skipped $($skipped.Count) ownership group(s) that were active or not safely eligible."
  $skipped | Sort-Object RunId | Format-Table -AutoSize
}

if (-not $Apply) {
  Write-Host 'Dry run only. Re-run with -Apply to remove the listed exact-label resources.'
}
