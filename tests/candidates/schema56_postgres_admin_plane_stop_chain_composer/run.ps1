$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
Import-Module "$PSScriptRoot/../../docker/W2CPayDockerTestLifecycle.psd1" -Force

$expectedOptIn = 'I_UNDERSTAND_THIS_IS_UNREGISTERED_SCHEMA56_CANDIDATE_EVIDENCE'
if ($env:W2CPAY_RUN_SCHEMA56_POSTGRES_STOP_CHAIN_COMPOSER_CANDIDATE -ne $expectedOptIn) {
  throw 'Set W2CPAY_RUN_SCHEMA56_POSTGRES_STOP_CHAIN_COMPOSER_CANDIDATE to the documented exact value.'
}

$root = (Resolve-Path "$PSScriptRoot/../../..").Path
$releaseSource = Get-Content -Raw -LiteralPath (Join-Path $root 'internal/platform/migration/migration.go')
if ($releaseSource -notmatch '(?m)^\s*ReleaseSchemaMax\s+uint\s*=\s*54\s*$') {
  throw 'compiled ReleaseSchemaMax is not exactly 54'
}

$image = 'golang@sha256:1ecb7edf62a0408027bd5729dfd6b1b8766e578e8df93995b225dfd0944eb651'
$run = New-W2CTestRun -NamePrefix 'w2cpay-s56-stopchain-composer'
$bodyError = $null
$cleanupError = $null
$testResult = $null

try {
  Invoke-W2CDocker -Arguments @('image', 'inspect', $image) -Context 'verify pinned stop-chain composer Go image' | Out-Null
  $labels = @(Get-W2CPayDockerTestLabelArguments -Run $run)
  $sourceMount = "type=bind,source=$root,target=/src,readonly"

  $moduleCache = New-W2CPayDockerTestResourceName -Run $run -Component 'gomod'
  Invoke-W2CDocker -Arguments (@('volume', 'create') + $labels + @($moduleCache)) -Context 'create stop-chain composer module cache' | Out-Null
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
  $downloadResult = Invoke-W2CDocker -Arguments $downloadArguments -AllowedExitCodes @(0..255) -TimeoutSeconds 300 -Context 'download stop-chain composer Go modules'
  if ($downloadResult.ExitCode -ne 0) {
    throw "stop-chain composer module download failed: $($downloadResult.StdErr)`n$($downloadResult.StdOut)"
  }

  $testName = New-W2CPayDockerTestResourceName -Run $run -Component 'go'
  $testScript = @'
set -eu
files='internal/platform/migration/migration.go internal/platform/migration/schema56_postgres_admin_plane_stop_chain.go internal/platform/migration/schema56_postgres_admin_plane_stop_chain_test.go internal/platform/migration/schema56_postgres_admin_plane_stop_chain_contract_test.go internal/platform/migration/schema56_postgres_admin_plane_stop_chain_postgres_integration_test.go internal/platform/migration/schema56_postgres_admin_plane_pre_role_schema55_audit.go internal/platform/migration/schema56_postgres_admin_plane_serialization.go internal/platform/migration/schema56_postgres_admin_plane_serialization_test.go internal/platform/migration/schema56_postgres_admin_plane_pre_marker_bootstrap_postgres.go internal/platform/migration/schema56_postgres_admin_plane_pre_marker_bootstrap_transaction.go internal/platform/migration/schema56_postgres_admin_plane_pre_marker_bootstrap_transaction_contract_test.go internal/platform/migration/schema56_postgres_admin_plane_pre_marker_bootstrap_sql_source.go internal/platform/migration/schema56_postgres_admin_plane_pre_marker_bootstrap_sql_source_test.go internal/platform/migration/schema56_postgres_admin_plane_pre_marker_coordinator.go internal/platform/migration/schema56_postgres_admin_plane_authority_executor.go internal/platform/migration/schema56_postgres_admin_plane_authority_executor_test.go internal/platform/migration/schema56_postgres_admin_plane_crash_manifest.go internal/platform/migration/schema56_postgres_admin_plane_schema55_audit_contract_contract_test.go internal/platform/migration/schema56_postgres_admin_plane_schema55_v2_authoritative_transfer_audit.go internal/platform/migration/schema56_postgres_admin_plane_schema55_v3_authority_audit.go internal/platform/migration/schema56_postgres_admin_plane_schema55_activation_revocation_impact_audit.go internal/platform/migration/schema56_postgres_admin_plane_schema55_recovery_v2_authority_audit.go internal/platform/migration/schema56_postgres_external_admin_plane_lease.go internal/platform/migration/schema56_postgres_external_admin_plane_lease_test.go internal/platform/migration/schema56_postgres_external_admin_plane_provider_test.go internal/platform/migration/schema56_postgres_database_connection_fence_postgres_candidate_test.go internal/platform/migration/schema56_postgres_cluster_admission_fence_postgres_candidate_test.go internal/platform/migration/schema56_postgres_cluster_backend_drain_postgres_candidate_test.go internal/platform/migration/schema56_postgres_role_acl_fence_postgres_candidate_test.go internal/platform/migration/schema56_postgres_control_plane.go internal/platform/migration/schema56_postgres_control_plane_test.go internal/platform/migration/schema56_postgres_admin_plane_target_phase_auditor.go internal/platform/migration/schema56_postgres_admin_plane_lease_held_preflight_candidate.go internal/platform/migration/schema56_postgres_admin_plane_lease_held_preflight_candidate_test.go internal/platform/migration/schema56_postgres_admin_plane_lazy_preflight_candidate.go internal/platform/migration/schema56_postgres_admin_plane_lazy_preflight_candidate_test.go internal/platform/migration/schema56_postgres_admin_plane_lazy_preflight_linux_candidate.go internal/platform/migration/schema56_postgres_admin_plane_lazy_preflight_unsupported_candidate.go internal/platform/migration/schema56_postgres_admin_plane_current_runner_candidate.go internal/platform/migration/schema56_postgres_admin_plane_current_runner_candidate_test.go internal/platform/migration/schema56_postgres_admin_plane_migration_command_candidate.go internal/platform/migration/schema56_postgres_admin_plane_migration_command_candidate_test.go internal/platform/migration/schema56_postgres_admin_plane_migration_command_linux_candidate.go internal/platform/migration/schema56_postgres_admin_plane_migration_command_unsupported_candidate.go internal/platform/migration/schema56_postgres_external_admin_plane_protocol_controller_control_session_attestor_scope_linux_candidate_test.go'
unformatted="$(gofmt -l $files)"
test -z "$unformatted" || { echo "gofmt required: $unformatted" >&2; exit 1; }
go test -race -count=1 ./internal/platform/migration
echo 'SCHEMA56_POSTGRES_STOP_CHAIN_COMPOSER_UNIT_RACE_OK|1'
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
  $testResult = Invoke-W2CDocker -Arguments $testArguments -AllowedExitCodes @(0..255) -TimeoutSeconds 300 -Context 'run stop-chain composer unit race gate'
  if ($testResult.ExitCode -ne 0 -or
      $testResult.StdOut -notmatch 'SCHEMA56_POSTGRES_STOP_CHAIN_COMPOSER_UNIT_RACE_OK\|1') {
    throw "stop-chain composer gate failed: $($testResult.StdErr)`n$($testResult.StdOut)"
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
Write-Host 'SCHEMA56_POSTGRES_STOP_CHAIN_COMPOSER_UNIT_RACE_OK|1'
Write-Host 'H1_STATUS=OPEN'
Write-Host 'SCHEMA_MAX=54'
