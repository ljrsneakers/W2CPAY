[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$expectedOptIn = 'I_UNDERSTAND_THIS_CLOSES_AND_REOPENS_ONE_DISPOSABLE_SCHEMA56_PG16_DATABASE'
if ($env:W2CPAY_RUN_SCHEMA56_HOST_AGENT_PINNED_ADMIN_SESSION_PG16_CANDIDATE -ne $expectedOptIn) {
  throw 'explicit disposable Schema56 pinned administrator-session PG16 candidate opt-in required'
}

$root = (Resolve-Path (Join-Path $PSScriptRoot '..\..\..')).Path
Import-Module (Join-Path $root 'tests\docker\W2CPayDockerTestLifecycle.psd1') -Force

$releaseSource = Get-Content -Raw -LiteralPath (Join-Path $root 'internal\platform\migration\migration.go')
if ($releaseSource -notmatch '(?m)^\s*ReleaseSchemaMax\s+uint\s*=\s*54\s*$') {
  throw 'compiled ReleaseSchemaMax is not exactly 54'
}

$postgresImage = 'postgres@sha256:42b8b8b29c8a4e933d88943e5b03001a78794905cf786e6e7634e9f2abd5a0d3'
$goImage = 'golang@sha256:1ecb7edf62a0408027bd5729dfd6b1b8766e578e8df93995b225dfd0944eb651'
$script:gateOutput = ''
$script:gateRunID = ''

Invoke-W2CPayDockerTestScope -NamePrefix 'w2cpay-s56-host-admin-pin' -Body {
  param($run)

  $script:gateRunID = $run.RunId
  $labels = @(Get-W2CPayDockerTestLabelArguments -Run $run)
  $network = New-W2CPayDockerTestResourceName -Run $run -Component 'net'
  $postgresVolume = New-W2CPayDockerTestResourceName -Run $run -Component 'pgdata'
  $moduleCache = New-W2CPayDockerTestResourceName -Run $run -Component 'gomod'
  $postgres = New-W2CPayDockerTestResourceName -Run $run -Component 'pg16'
  $download = New-W2CPayDockerTestResourceName -Run $run -Component 'download'
  $test = New-W2CPayDockerTestResourceName -Run $run -Component 'test'
  $database = 'schema56_host_admin_pin'
  $password = 'fixture-' + $run.RunId
  $postgresStarted = $false

  try {
    Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments @(
      'image', 'inspect', $postgresImage
    ) -Context 'verify pinned PostgreSQL image' | Out-Null
    Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments @(
      'image', 'inspect', $goImage
    ) -Context 'verify pinned Go image' | Out-Null

    Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments (
      @('network', 'create', '--internal') + $labels + @($network)
    ) -Context 'create pinned administrator-session internal network' | Out-Null
    foreach ($volume in @($postgresVolume, $moduleCache)) {
      Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments (
        @('volume', 'create') + $labels + @($volume)
      ) -Context 'create pinned administrator-session test volume' | Out-Null
    }

    Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 60 -Arguments (
      @('run', '-d', '--pull=never', '--name', $postgres) + $labels + @(
        '--network', $network,
        '--mount', "type=volume,src=$postgresVolume,dst=/var/lib/postgresql/data",
        '--pids-limit', '256', '--memory', '1g', '--memory-swap', '1g', '--cpus', '2',
        '-e', "POSTGRES_DB=$database", '-e', 'POSTGRES_USER=postgres',
        '-e', "POSTGRES_PASSWORD=$password", '-e', 'POSTGRES_HOST_AUTH_METHOD=scram-sha-256',
        $postgresImage, 'postgres', '-c', 'synchronous_commit=on', '-c', 'fsync=on',
        '-c', 'full_page_writes=on', '-c', 'max_prepared_transactions=0',
        '-c', 'password_encryption=scram-sha-256', '-c', 'track_activities=on'
      )
    ) -Context 'start dedicated pinned administrator-session PostgreSQL 16 fixture' | Out-Null
    $postgresStarted = $true

    $ready = $false
    $consecutive = 0
    $readinessDeadline = [DateTimeOffset]::UtcNow.AddMinutes(5)
    while ([DateTimeOffset]::UtcNow -lt $readinessDeadline) {
      $probe = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 10 `
        -AllowedExitCodes @(0, 1, 2) -Arguments @(
          'exec', '-e', "PGPASSWORD=$password", $postgres, 'pg_isready',
          '-h', '127.0.0.1', '-U', 'postgres', '-d', $database
        ) -Context 'probe pinned administrator-session PostgreSQL readiness'
      if ($probe.ExitCode -eq 0) {
        $consecutive++
        if ($consecutive -ge 3) {
          $ready = $true
          break
        }
      } else {
        $consecutive = 0
      }
      Start-Sleep -Milliseconds 250
    }
    if (-not $ready) {
      throw 'pinned administrator-session PostgreSQL did not reach three consecutive readiness probes'
    }

    $sourceMount = "type=bind,src=$root,dst=/workspace,readonly"
    $downloadResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 300 `
      -AllowedExitCodes (0..255) -Arguments (
        @('run', '--rm', '--pull=never', '--name', $download) + $labels + @(
          '--network', 'bridge', '--read-only', '--cap-drop', 'ALL',
          '--security-opt', 'no-new-privileges', '--pids-limit', '256',
          '--memory', '1g', '--memory-swap', '1g', '--cpus', '2',
          '--tmpfs', '/tmp:rw,exec,nosuid,nodev,size=536870912',
          '--mount', $sourceMount,
          '--mount', "type=volume,src=$moduleCache,dst=/gomod",
          '--workdir', '/workspace', '-e', 'GOTOOLCHAIN=local',
          '-e', 'GOMODCACHE=/gomod', '-e', 'GOCACHE=/tmp/go-build',
          '-e', 'HOME=/tmp/home', $goImage, 'go', 'mod', 'download'
        )
      ) -Context 'download pinned administrator-session Go modules'
    if ($downloadResult.ExitCode -ne 0) {
      throw "pinned administrator-session module download failed: $($downloadResult.StdErr)"
    }

    $databaseURL = "postgres://postgres:${password}@${postgres}:5432/${database}?connect_timeout=5&sslmode=disable&target_session_attrs=read-write"
    $testScript = @'
set -eu
files='internal/platform/migration/schema56_postgres_admin_plane_lease_held_preflight_candidate.go internal/platform/migration/schema56_postgres_admin_plane_lease_held_preflight_candidate_test.go internal/platform/migration/schema56_postgres_external_admin_plane_credential_hba_executor.go internal/platform/migration/schema56_postgres_external_admin_plane_host_root_candidate.go internal/platform/migration/schema56_postgres_external_admin_plane_host_root_candidate_test.go internal/platform/migration/schema56_postgres_external_admin_plane_password_null_test_support_test.go internal/platform/migration/schema56_postgres_external_admin_plane_protocol_wire_candidate.go internal/platform/migration/schema56_postgres_external_admin_plane_protocol_wire_candidate_test.go internal/platform/migration/schema56_postgres_external_admin_plane_protocol_controller_executor_candidate.go internal/platform/migration/schema56_postgres_external_admin_plane_protocol_controller_executor_candidate_contract_test.go internal/platform/migration/schema56_postgres_external_admin_plane_protocol_controller_executor_candidate_integration_test.go internal/platform/migration/schema56_postgres_external_admin_plane_protocol_controller_host_agent_candidate.go internal/platform/migration/schema56_postgres_external_admin_plane_protocol_controller_host_agent_candidate_test.go internal/platform/migration/schema56_postgres_external_admin_plane_protocol_controller_host_agent_credential_postgres_candidate.go internal/platform/migration/schema56_postgres_external_admin_plane_protocol_controller_host_agent_hba_fencer_postgres_candidate.go internal/platform/migration/schema56_postgres_external_admin_plane_protocol_controller_host_agent_credential_postgres_integration_test.go internal/platform/migration/schema56_postgres_external_admin_plane_protocol_controller_postgres_host_coordinator_candidate.go internal/platform/migration/schema56_postgres_external_admin_plane_protocol_controller_postgres_journal_candidate_contract_test.go internal/platform/migration/schema56_postgres_external_admin_plane_protocol_controller_root_host_authority_candidate.go internal/platform/migration/schema56_postgres_external_admin_plane_protocol_http_client_candidate.go internal/platform/migration/schema56_postgres_external_admin_plane_protocol_http_server_candidate.go internal/platform/migration/schema56_postgres_external_admin_plane_protocol_http_transport_candidate.go internal/platform/migration/schema56_postgres_external_admin_plane_protocol_http_transport_candidate_test.go internal/platform/migration/schema56_postgres_external_admin_plane_protocol_root_candidate.go internal/platform/migration/schema56_postgres_external_admin_plane_protocol_root_candidate_test.go internal/platform/migration/schema56_postgres_external_admin_plane_runtime_root_candidate.go'
unformatted="$(gofmt -l $files)"
test -z "$unformatted" || { echo "gofmt required: $unformatted" >&2; exit 1; }
go test -v -race -count=1 -timeout=90s -run '^(TestSchema56PostgresAdminPlaneLeaseHeldPreflightKeepsLeaseThroughCleanMarkerCandidate|TestSchema56PostgresAdminPlaneLeaseHeldPreflightCloseBeforeCleanFailsStoppedCandidate|TestSchema56PostgresAdminPlaneLeaseHeldPreflightTerminationFailureIsLatchedCandidate|TestSchema56PostgresExternalAdminPlaneHostRootSequencesOneExternalCoordinator|TestSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCredentialFencePG16|TestSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentRoundTripCandidate|TestSchema56PostgresExternalAdminPlaneProtocolControllerJournalProvisionerIsStandaloneLeastPrivilege|TestSchema56PostgresExternalAdminPlaneProtocolControllerPostgresExecutorIsFixedFailClosedWiring|TestSchema56PostgresExternalAdminPlaneProtocolHTTPTransportChangeAndCrashSessions|TestSchema56PostgresExternalAdminPlaneProtocolRootEnforcesExactOrder|TestSchema56PostgresExternalAdminPlaneProtocolWireBindsPinnedHostAdminSession)$' ./internal/platform/migration
'@
    $testResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 180 `
      -AllowedExitCodes (0..255) -Arguments (
        @('run', '--rm', '--pull=never', '--name', $test) + $labels + @(
          '--network', $network, '--read-only', '--cap-drop', 'ALL',
          '--security-opt', 'no-new-privileges', '--pids-limit', '256',
          '--memory', '2g', '--memory-swap', '2g', '--cpus', '2',
          '--tmpfs', '/tmp:rw,exec,nosuid,nodev,size=1073741824',
          '--mount', $sourceMount,
          '--mount', "type=volume,src=$moduleCache,dst=/gomod,readonly",
          '--workdir', '/workspace', '--user', '65532:65532',
          '-e', 'CGO_ENABLED=1', '-e', 'GOFLAGS=-mod=readonly',
          '-e', 'GOTOOLCHAIN=local', '-e', 'GOMODCACHE=/gomod',
          '-e', 'GOCACHE=/tmp/go-build', '-e', 'HOME=/tmp/home',
          '-e', "W2CPAY_SCHEMA56_CONTROLLER_JOURNAL_ADMIN_DATABASE_URL=$databaseURL",
          $goImage, 'sh', '-euc', $testScript
        )
      ) -Context 'run pinned administrator-session PostgreSQL 16 race gate'
    if ($testResult.ExitCode -ne 0 -or
        $testResult.StdOut -notmatch 'SCHEMA56_ROOT_HOST_AGENT_PINNED_ADMIN_SESSION_CLOSED_DATABASE_PG16_OK\|1') {
      throw "pinned administrator-session PG16 gate failed: $($testResult.StdErr)`n$($testResult.StdOut)"
    }
    $script:gateOutput = $testResult.StdOut.Trim()
  } catch {
    if ($postgresStarted) {
      try {
        $logs = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 30 `
          -AllowedExitCodes (0..255) -Arguments @('logs', '--tail', '200', $postgres) `
          -Context 'capture bounded pinned administrator-session PostgreSQL diagnostics'
        [Console]::Error.WriteLine(($logs.StdErr + "`n" + $logs.StdOut).Trim())
      } catch {
        [Console]::Error.WriteLine("pinned administrator-session diagnostic capture failed: $($_.Exception.Message)")
      }
    }
    throw
  }
}

if ($script:gateOutput) {
  Write-Output $script:gateOutput
}
Write-Output "W2CPAY_TEST_RUN_ID=$script:gateRunID"
Write-Output 'DOCKER_RESIDUE=0'
Write-Output 'SCHEMA_MAX=54'
