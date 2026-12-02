[CmdletBinding()]
param(
  [switch]$CorePGOnly
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

if ($env:W2CPAY_RUN_SCHEMA56_CONTROLLER_JOURNAL_PG16_CANDIDATE -ne
    'I_UNDERSTAND_THIS_CREATES_AND_DESTROYS_ONE_DISPOSABLE_SCHEMA56_CONTROLLER_PG16_FIXTURE') {
  throw 'explicit disposable Schema56 controller journal PG16 candidate opt-in required'
}

$root = (Resolve-Path (Join-Path $PSScriptRoot '..\..\..')).Path
Import-Module (Join-Path $root 'tests\docker\W2CPayDockerTestLifecycle.psd1') -Force

$releaseSource = Get-Content -Raw -LiteralPath (Join-Path $root 'internal\platform\migration\migration.go')
if ($releaseSource -notmatch '(?m)^\s*ReleaseSchemaMax\s+uint\s*=\s*54\s*$') {
  throw 'compiled ReleaseSchemaMax is not exactly 54'
}

function Get-BoundedTail {
  param([AllowEmptyString()][string]$Text, [int]$Limit = 30000)
  if ([string]::IsNullOrEmpty($Text) -or $Text.Length -le $Limit) { return $Text }
  return "[truncated to final $Limit characters]`n" + $Text.Substring($Text.Length - $Limit)
}

$postgresImage = 'postgres@sha256:42b8b8b29c8a4e933d88943e5b03001a78794905cf786e6e7634e9f2abd5a0d3'
$goImage = 'golang@sha256:1ecb7edf62a0408027bd5729dfd6b1b8766e578e8df93995b225dfd0944eb651'
$script:outputs = [Collections.Generic.List[string]]::new()
$script:controllerJournalRunId = $null

Invoke-W2CPayDockerTestScope -NamePrefix 'w2cpay-s56-controller-journal' -Body {
  param($run)
	$script:controllerJournalRunId = $run.RunId
  $labels = @(Get-W2CPayDockerTestLabelArguments -Run $run)
  $network = New-W2CPayDockerTestResourceName -Run $run -Component 'net'
  $pgVolume = New-W2CPayDockerTestResourceName -Run $run -Component 'pgdata'
  $goTestVolume = New-W2CPayDockerTestResourceName -Run $run -Component 'go-test'
	$goModuleVolume = New-W2CPayDockerTestResourceName -Run $run -Component 'go-mod'
  $postgres = New-W2CPayDockerTestResourceName -Run $run -Component 'pg16'
  $goDownload = New-W2CPayDockerTestResourceName -Run $run -Component 'go-download'
	$goBuild = New-W2CPayDockerTestResourceName -Run $run -Component 'go-build'
  $goFirst = New-W2CPayDockerTestResourceName -Run $run -Component 'go-first'
  $goRestart = New-W2CPayDockerTestResourceName -Run $run -Component 'go-restart'
  $goExecutor = New-W2CPayDockerTestResourceName -Run $run -Component 'go-executor'
  $goRuntime = New-W2CPayDockerTestResourceName -Run $run -Component 'go-runtime'
  $goRootBridge = New-W2CPayDockerTestResourceName -Run $run -Component 'go-root-bridge'
  $goHostRoot = New-W2CPayDockerTestResourceName -Run $run -Component 'go-host-root'
	$goHostAgent = New-W2CPayDockerTestResourceName -Run $run -Component 'go-host-agent'
	$goHostAgentCommand = New-W2CPayDockerTestResourceName -Run $run -Component 'go-host-cmd'
	$goRemoteCoordinator = New-W2CPayDockerTestResourceName -Run $run -Component 'go-remote-coord'
	$goRemoteProcess = New-W2CPayDockerTestResourceName -Run $run -Component 'go-remote-proc'
	$controllerCommand = New-W2CPayDockerTestResourceName -Run $run -Component 'controller-cmd'
	$simultaneousControllerCommand = New-W2CPayDockerTestResourceName -Run $run -Component 'sim-controller'
	$simultaneousControllerSecretsInit = New-W2CPayDockerTestResourceName -Run $run -Component 'sim-secrets'
	$simultaneousControllerProbe = New-W2CPayDockerTestResourceName -Run $run -Component 'sim-probe'
	$sharedPKIInit = New-W2CPayDockerTestResourceName -Run $run -Component 'shared-pki-init'
	$sharedPKIVerify = New-W2CPayDockerTestResourceName -Run $run -Component 'shared-pki-verify'
	$controllerSecretsInit = New-W2CPayDockerTestResourceName -Run $run -Component 'controller-secrets'
	$controllerProbe = New-W2CPayDockerTestResourceName -Run $run -Component 'controller-probe'
	$hostAgentCommand = New-W2CPayDockerTestResourceName -Run $run -Component 'host-agent-cmd'
	$hostAgentSecretsInit = New-W2CPayDockerTestResourceName -Run $run -Component 'host-agent-secrets'
	$hostAgentPeerProbe = New-W2CPayDockerTestResourceName -Run $run -Component 'host-agent-peer'
	$hostAgentHBARestore = New-W2CPayDockerTestResourceName -Run $run -Component 'hba-restore'
	$hostCoordinatorCommand = New-W2CPayDockerTestResourceName -Run $run -Component 'host-coord-cmd'
	$hostCoordinatorSecretsInit = New-W2CPayDockerTestResourceName -Run $run -Component 'host-coord-secrets'
	$hostCoordinatorProbe = New-W2CPayDockerTestResourceName -Run $run -Component 'host-coord-probe'
	$controllerRemoteResolveProbe = New-W2CPayDockerTestResourceName -Run $run -Component 'remote-resolve'
	$controllerFailStopProbe = New-W2CPayDockerTestResourceName -Run $run -Component 'change-failstop'
	$controllerNormalReleaseProbe = New-W2CPayDockerTestResourceName -Run $run -Component 'change-release'
	$controllerFailStopSecretsInit = New-W2CPayDockerTestResourceName -Run $run -Component 'failstop-secrets'
	$controllerFailStopSecretsOwnerInit = New-W2CPayDockerTestResourceName -Run $run -Component 'failstop-owner'
	$migratorRuntimeFailStopProbe = New-W2CPayDockerTestResourceName -Run $run -Component 'runtime-failstop'
	$migratorRuntimeFailStopSecretsInit = New-W2CPayDockerTestResourceName -Run $run -Component 'runtime-secrets'
	$migratorRuntimeFailStopSecretsOwnerInit = New-W2CPayDockerTestResourceName -Run $run -Component 'runtime-owner'
	$migratorProcessDeathVolumeOwner = New-W2CPayDockerTestResourceName -Run $run -Component 'pdeath-owner'
	$migratorProcessDeathIssuerInputInit = New-W2CPayDockerTestResourceName -Run $run -Component 'pdeath-input'
	$migratorProcessDeathIssuerProbe = New-W2CPayDockerTestResourceName -Run $run -Component 'pdeath-issuer'
	$migratorProcessDeathSourceIssuerProbe = New-W2CPayDockerTestResourceName -Run $run -Component 'pdeath-src-issuer'
	$migratorProcessDeathConsumerProbe = New-W2CPayDockerTestResourceName -Run $run -Component 'pdeath-consumer'
	$migratorSecretsInit = New-W2CPayDockerTestResourceName -Run $run -Component 'migrator-secrets'
	$migratorCommand = New-W2CPayDockerTestResourceName -Run $run -Component 'migrator-cmd'
	$migratorFullSecretsInit = New-W2CPayDockerTestResourceName -Run $run -Component 'mfull-sec'
	$migratorFullCommand = New-W2CPayDockerTestResourceName -Run $run -Component 'mfull-cmd'
	$migratorRealAuthSecretsInit = New-W2CPayDockerTestResourceName -Run $run -Component 'mauth-sec'
	$migratorRealAuthCommand = New-W2CPayDockerTestResourceName -Run $run -Component 'mauth-cmd'
	$migratorControlSessionProbe = New-W2CPayDockerTestResourceName -Run $run -Component 'mfd3-probe'
	$migratorLiveAttestorVolumeOwner = New-W2CPayDockerTestResourceName -Run $run -Component 'live-owner'
	$migratorLiveAttestorServer = New-W2CPayDockerTestResourceName -Run $run -Component 'live-server'
	$migratorLiveAttestorClient = New-W2CPayDockerTestResourceName -Run $run -Component 'live-client'
	$migratorLiveEffectsVolumeOwner = New-W2CPayDockerTestResourceName -Run $run -Component 'effects-owner'
	$migratorLiveEffectsServer = New-W2CPayDockerTestResourceName -Run $run -Component 'effects-server'
	$migratorLiveEffectsClient = New-W2CPayDockerTestResourceName -Run $run -Component 'effects-client'
  $goProcessConfig = New-W2CPayDockerTestResourceName -Run $run -Component 'go-process-config'
	$goDatabase = New-W2CPayDockerTestResourceName -Run $run -Component 'go-database'
	$goOwnedProcess = New-W2CPayDockerTestResourceName -Run $run -Component 'go-owned-process'
	$tlsInit = New-W2CPayDockerTestResourceName -Run $run -Component 'tls-init'
	$authorizationTLSInit = New-W2CPayDockerTestResourceName -Run $run -Component 'auth-tls-init'
	$authorizationPostgres = New-W2CPayDockerTestResourceName -Run $run -Component 'auth-pg'
	$coordinatorTLSInit = New-W2CPayDockerTestResourceName -Run $run -Component 'coord-tls-init'
	$coordinatorPostgres = New-W2CPayDockerTestResourceName -Run $run -Component 'coord-pg'
	$oldCredentialProbe = New-W2CPayDockerTestResourceName -Run $run -Component 'old-credential'
	$newCredentialProbe = New-W2CPayDockerTestResourceName -Run $run -Component 'new-credential'
  $databaseName = 'schema56_controller_journal'
  $adminPassword = 'admin-' + $run.RunId
	$oldRuntimePassword = 'old-runtime-' + $run.RunId
  $runtimePassword = 'runtime-' + $run.RunId
	$runtimeLogin = 'w2cpay_schema56_controller_runtime_login'
	$authorizationDatabaseName = 'schema56_external_authorization'
	$authorizationAdminPassword = 'auth-admin-' + $run.RunId
	$authorizationIssuerPassword = 'auth-issuer-' + $run.RunId
	$authorizationConsumerPassword = 'auth-consumer-' + $run.RunId
	$authorizationAuditorPassword = 'auth-auditor-' + $run.RunId
	$coordinatorDatabaseName = 'schema56_host_coordinator'
	$coordinatorAdminPassword = 'coord-admin-' + $run.RunId
	$coordinatorRuntimePassword = 'coord-runtime-' + $run.RunId
	$liveMigrationRolePassword = 'live-owner-' + $run.RunId
	$started = $false
	$authorizationStarted = $false
	$coordinatorPostgresStarted = $false
	$controllerStarted = $false
	$hostAgentStarted = $false
	$hostCoordinatorStarted = $false
	$simultaneousControllerStarted = $false
	$migratorLiveAttestorStarted = $false
	$migratorLiveEffectsStarted = $false

  function Wait-ControllerPostgres {
    param([string]$Context)
    $consecutive = 0
    foreach ($attempt in 1..240) {
      $probe = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 10 `
        -AllowedExitCodes @(0, 1, 2) -Arguments @(
          'exec', '-e', "PGPASSWORD=$adminPassword", $postgres, 'pg_isready',
          '-h', '127.0.0.1', '-U', 'postgres', '-d', $databaseName
        ) -Context $Context
      if ($probe.ExitCode -eq 0) {
        $consecutive++
        if ($consecutive -ge 3) { return }
      } else {
        $consecutive = 0
      }
      Start-Sleep -Seconds 1
    }
    throw 'Schema56 controller PostgreSQL did not reach three consecutive readiness probes'
  }

	function Wait-AuthorizationPostgres {
		param([string]$Context)
		$consecutive = 0
		foreach ($attempt in 1..240) {
			$probe = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 10 `
			  -AllowedExitCodes @(0, 1, 2) -Arguments @(
				'exec', '-e', "PGPASSWORD=$authorizationAdminPassword", $authorizationPostgres,
				'pg_isready', '-h', '127.0.0.1', '-U', 'postgres', '-d', $authorizationDatabaseName
			  ) -Context $Context
			if ($probe.ExitCode -eq 0) {
				$consecutive++
				if ($consecutive -ge 3) { return }
			} else {
				$consecutive = 0
			}
			Start-Sleep -Seconds 1
		}
		throw 'Schema56 external authorization PostgreSQL did not reach three consecutive readiness probes'
	}

	function Wait-CoordinatorPostgres {
		param([string]$Context)
		$consecutive = 0
		foreach ($attempt in 1..240) {
			$probe = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 10 `
			  -AllowedExitCodes @(0, 1, 2) -Arguments @(
				'exec', '-e', "PGPASSWORD=$coordinatorAdminPassword", $coordinatorPostgres,
				'pg_isready', '-h', '127.0.0.1', '-U', 'postgres', '-d', $coordinatorDatabaseName
			  ) -Context $Context
			if ($probe.ExitCode -eq 0) {
				$consecutive++
				if ($consecutive -ge 3) { return }
			} else {
				$consecutive = 0
			}
			Start-Sleep -Seconds 1
		}
		throw 'Schema56 host-coordinator PostgreSQL did not reach three consecutive readiness probes'
	}

  function Invoke-ControllerGoTest {
    param([string]$Name, [string]$TestPattern)
    $runtimeURL = "postgres://${runtimeLogin}:${runtimePassword}@${postgres}:5432/${databaseName}?sslmode=disable"
    $adminURL = "postgres://postgres:${adminPassword}@${postgres}:5432/${databaseName}?sslmode=disable"
	$attestationCA = '/controller-db-tls/server.crt'
	$attestationURL = "postgres://${runtimeLogin}:${runtimePassword}@${postgres}:5432/${databaseName}?sslmode=verify-full&sslrootcert=${attestationCA}&connect_timeout=5&target_session_attrs=read-write"
    $command = @"
set -eu
unformatted="`$(gofmt -l internal/platform/migration/schema56_postgres_external_admin_plane_protocol_controller_*candidate*.go internal/platform/migration/schema56_postgres_external_admin_plane_protocol_controller_remote_*candidate*.go internal/platform/migration/schema56_postgres_external_admin_plane_host_root_candidate*.go internal/platform/migration/schema56_postgres_external_admin_plane_remote_host_coordinator_candidate*.go)"
if [ -n "`$unformatted" ]; then
  echo "gofmt required: `$unformatted" >&2
  exit 1
fi
cd /workspace/internal/platform/migration
/go-test/migration.test -test.count=1 -test.v -test.run '$TestPattern'
"@
    $result = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 300 `
      -AllowedExitCodes (0..255) -Arguments (
        @('run', '--rm', '--pull=never', '--name', $Name) + $labels + @(
          '--network', $network, '--read-only', '--cap-drop', 'ALL',
          '--security-opt', 'no-new-privileges', '--pids-limit', '256',
		  '--memory', '2g', '--memory-swap', '2g', '--cpus', '2',
          '--tmpfs', '/tmp:rw,exec,nosuid,nodev,size=536870912',
          '--mount', "type=bind,src=$root,dst=/workspace,readonly", '--workdir', '/workspace',
		  '--mount', "type=volume,src=$goTestVolume,dst=/go-test,readonly",
		  '--mount', "type=volume,src=$tlsVolume,dst=/controller-db-tls,readonly",
          '--user', '65532:65532', '-e', 'CGO_ENABLED=1', '-e', 'GOFLAGS=-mod=readonly',
          '-e', 'GOTOOLCHAIN=local', '-e', 'GOCACHE=/tmp/go-build',
          '-e', 'HOME=/tmp/home', '-e', "W2CPAY_SCHEMA56_CONTROLLER_JOURNAL_DATABASE_URL=$runtimeURL",
          '-e', "W2CPAY_SCHEMA56_CONTROLLER_JOURNAL_ADMIN_DATABASE_URL=$adminURL",
		  '-e', "W2CPAY_SCHEMA56_CONTROLLER_ATTESTATION_DATABASE_URL=$attestationURL",
		  '-e', "W2CPAY_SCHEMA56_CONTROLLER_ATTESTATION_DATABASE_CA_FILE=$attestationCA",
          $goImage, 'sh', '-euc', $command
        )
      ) -Context "run $Name"
    if ($result.ExitCode -ne 0) {
      throw "Schema56 controller journal Go test failed: $(Get-BoundedTail ($result.StdErr + "`n" + $result.StdOut))"
    }
    [void]$script:outputs.Add($result.StdOut.Trim())
  }

	function Invoke-ControllerRootHostAgentCommandTest {
		param([string]$Name)
		$command = @'
set -eu
unformatted="$(gofmt -l internal/platform/migration/schema56_postgres_external_admin_plane_protocol_controller_host_agent_*candidate*.go cmd/schema56-host-agent-candidate/*.go)"
if [ -n "$unformatted" ]; then
  echo "gofmt required: $unformatted" >&2
  exit 1
fi
cd /workspace
/go-test/migration.test -test.count=1 -test.v -test.run '^(TestSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentSystemdSocketActivation|TestSchema56PostgresExternalAdminPlaneProtocolControllerRootHostAgentRunner)'
/go-test/schema56-host-agent-command.test -test.count=1 -test.v
'@
		$result = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 300 `
		  -AllowedExitCodes (0..255) -Arguments (
			@('run', '--rm', '--pull=never', '--name', $Name) + $labels + @(
			  '--network', 'none', '--read-only', '--cap-drop', 'ALL',
			  '--security-opt', 'no-new-privileges', '--pids-limit', '256',
			  '--memory', '2g', '--memory-swap', '2g', '--cpus', '2',
			  '--tmpfs', '/tmp:rw,exec,nosuid,nodev,size=536870912',
			  '--mount', "type=bind,src=$root,dst=/workspace,readonly", '--workdir', '/workspace',
			  '--mount', "type=volume,src=$goTestVolume,dst=/go-test,readonly",
			  '--user', '0:0', $goImage, 'sh', '-euc', $command
			)
		  ) -Context "run $Name"
		if ($result.ExitCode -ne 0) {
			throw "Schema56 root host-agent command test failed: $(Get-BoundedTail ($result.StdErr + "`n" + $result.StdOut))"
		}
		[void]$script:outputs.Add($result.StdOut.Trim())
	}

  try {
    Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments @('image', 'inspect', $postgresImage) `
      -Context 'verify pinned PostgreSQL image' | Out-Null
    Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments @('image', 'inspect', $goImage) `
      -Context 'verify pinned Go image' | Out-Null

	$tlsVolume = New-W2CPayDockerTestResourceName -Run $run -Component 'tls'
	$authorizationTLSVolume = New-W2CPayDockerTestResourceName -Run $run -Component 'auth-tls'
	$authorizationPgVolume = New-W2CPayDockerTestResourceName -Run $run -Component 'auth-pgdata'
	$coordinatorTLSVolume = New-W2CPayDockerTestResourceName -Run $run -Component 'coord-tls'
	$coordinatorPgVolume = New-W2CPayDockerTestResourceName -Run $run -Component 'coord-pgdata'
	$controllerSecretsVolume = New-W2CPayDockerTestResourceName -Run $run -Component 'controller-secrets'
	$simultaneousControllerSecretsVolume = New-W2CPayDockerTestResourceName -Run $run -Component 'sim-secrets'
	$controllerFailStopSecretsVolume = New-W2CPayDockerTestResourceName -Run $run -Component 'failstop-secrets'
	$migratorRuntimeFailStopSecretsVolume = New-W2CPayDockerTestResourceName -Run $run -Component 'mrfs-secrets'
	$migratorProcessDeathIssuerInputVolume = New-W2CPayDockerTestResourceName -Run $run -Component 'pdeath-input'
	$migratorProcessDeathRequestVolume = New-W2CPayDockerTestResourceName -Run $run -Component 'pdeath-request'
	$sharedPKIVolume = New-W2CPayDockerTestResourceName -Run $run -Component 'shared-pki'
	$hostAgentSecretsVolume = New-W2CPayDockerTestResourceName -Run $run -Component 'host-agent-secrets'
	$hostCoordinatorSecretsVolume = New-W2CPayDockerTestResourceName -Run $run -Component 'host-coord-secrets'
	$hostSocketVolume = New-W2CPayDockerTestResourceName -Run $run -Component 'host-socket'
	$migratorSecretsVolume = New-W2CPayDockerTestResourceName -Run $run -Component 'migrator-secrets'
	$migratorFullSecretsVolume = New-W2CPayDockerTestResourceName -Run $run -Component 'mfull-vol'
	$migratorRealAuthSecretsVolume = New-W2CPayDockerTestResourceName -Run $run -Component 'mauth-vol'
	$migratorLiveAttestorVolume = New-W2CPayDockerTestResourceName -Run $run -Component 'live-attest'
	foreach ($volume in @(
		$pgVolume, $authorizationPgVolume, $coordinatorPgVolume, $goTestVolume, $goModuleVolume,
		$tlsVolume, $authorizationTLSVolume, $coordinatorTLSVolume,
		$controllerSecretsVolume, $simultaneousControllerSecretsVolume, $controllerFailStopSecretsVolume,
		$migratorRuntimeFailStopSecretsVolume, $migratorProcessDeathIssuerInputVolume,
		$migratorProcessDeathRequestVolume, $sharedPKIVolume,
		$hostAgentSecretsVolume, $hostCoordinatorSecretsVolume, $hostSocketVolume,
		$migratorSecretsVolume, $migratorFullSecretsVolume, $migratorRealAuthSecretsVolume,
		$migratorLiveAttestorVolume
	)) {
      Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments (
        @('volume', 'create') + $labels + @($volume)
      ) -Context 'create disposable Schema56 controller test volume' | Out-Null
    }

    $downloadCommand = @'
set -eu
mkdir -p /tmp/home /tmp/go-build
downloaded=false
for attempt in 1 2 3; do
  if go mod download; then
    downloaded=true
    break
  fi
  if [ "$attempt" -lt 3 ]; then sleep 1; fi
done
test "$downloaded" = true || { echo "go module download failed after 3 bounded attempts" >&2; exit 1; }
go mod verify
'@
	$buildCommand = @'
set -eu
mkdir -p /tmp/home /tmp/go-build
unformatted="$(gofmt -l tests/candidates/schema56_controller_journal/command_fixture/main.go internal/platform/migration/schema56_postgres_external_admin_plane_command_fixture_linux_test.go)"
test -z "$unformatted" || { echo "gofmt required: $unformatted" >&2; exit 1; }
go test -race -c -o /go-test/migration.test ./internal/platform/migration
go test -race -c -o /go-test/schema56-host-agent-command.test ./cmd/schema56-host-agent-candidate
go build -o /go-test/schema56-controller-candidate ./cmd/schema56-controller-candidate
go build -o /go-test/schema56-host-agent-candidate ./cmd/schema56-host-agent-candidate
go build -o /go-test/schema56-host-coordinator-candidate ./cmd/schema56-host-coordinator-candidate
go build -o /go-test/schema56-migrate-candidate ./cmd/schema56-migrate-candidate
go build -o /go-test/schema56-controller-command-fixture ./tests/candidates/schema56_controller_journal/command_fixture
go build -o /go-test/schema56-controller-tls-fixture ./tests/candidates/schema56_controller_journal/tls_fixture
chmod 0555 /go-test/migration.test /go-test/schema56-host-agent-command.test \
  /go-test/schema56-controller-candidate /go-test/schema56-host-agent-candidate \
  /go-test/schema56-host-coordinator-candidate /go-test/schema56-migrate-candidate \
  /go-test/schema56-controller-command-fixture /go-test/schema56-controller-tls-fixture
'@
    $downloadResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 600 `
      -AllowedExitCodes (0..255) -Arguments (
        @('run', '--rm', '--pull=never', '--name', $goDownload) + $labels + @(
          '--network', 'bridge', '--read-only', '--cap-drop', 'ALL',
          '--security-opt', 'no-new-privileges', '--pids-limit', '256',
		  '--memory', '3g', '--memory-swap', '3g', '--cpus', '2',
		  '--tmpfs', '/tmp:rw,exec,nosuid,nodev,size=1073741824',
          '--mount', "type=bind,src=$root,dst=/workspace,readonly", '--workdir', '/workspace',
		  '--mount', "type=volume,src=$goModuleVolume,dst=/gomod", '--user', '0:0',
          '-e', 'CGO_ENABLED=1', '-e', 'GOFLAGS=-mod=readonly', '-e', 'GOTOOLCHAIN=local',
          '-e', 'GOMODCACHE=/gomod', '-e', 'GOCACHE=/tmp/go-build', '-e', 'HOME=/tmp/home',
          $goImage, 'sh', '-euc', $downloadCommand
        )
      ) -Context 'preload disposable Schema56 controller Go module cache'
    if ($downloadResult.ExitCode -ne 0) {
      throw "Go module preload failed: $(Get-BoundedTail ($downloadResult.StdErr + "`n" + $downloadResult.StdOut))"
    }

	$buildResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 600 `
	  -AllowedExitCodes (0..255) -Arguments (
		@('run', '--rm', '--pull=never', '--name', $goBuild) + $labels + @(
		  '--network', 'none', '--read-only', '--cap-drop', 'ALL',
		  '--security-opt', 'no-new-privileges', '--pids-limit', '256',
		  '--memory', '3g', '--memory-swap', '3g', '--cpus', '2',
		  '--tmpfs', '/tmp:rw,exec,nosuid,nodev,size=1073741824',
		  '--mount', "type=bind,src=$root,dst=/workspace,readonly", '--workdir', '/workspace',
		  '--mount', "type=volume,src=$goModuleVolume,dst=/gomod,readonly",
		  '--mount', "type=volume,src=$goTestVolume,dst=/go-test", '--user', '0:0',
		  '-e', 'CGO_ENABLED=1', '-e', 'GOFLAGS=-mod=readonly', '-e', 'GOTOOLCHAIN=local',
		  '-e', 'GOMODCACHE=/gomod', '-e', 'GOCACHE=/tmp/go-build', '-e', 'HOME=/tmp/home',
		  $goImage, 'sh', '-euc', $buildCommand
		)
	  ) -Context 'compile disposable Schema56 controller test binaries'
	if ($buildResult.ExitCode -ne 0) {
	  throw "Go test binary compilation failed: $(Get-BoundedTail ($buildResult.StdErr + "`n" + $buildResult.StdOut))"
	}

	$sharedPKIResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 60 `
	  -AllowedExitCodes (0..255) -Arguments (
		@('run', '--rm', '--pull=never', '--name', $sharedPKIInit) + $labels + @(
		  '--network', 'none', '--read-only', '--cap-drop', 'ALL', '--cap-add', 'CHOWN', '--cap-add', 'DAC_READ_SEARCH',
		  '--security-opt', 'no-new-privileges', '--pids-limit', '64',
		  '--memory', '256m', '--memory-swap', '256m', '--cpus', '1',
		  '--tmpfs', '/tmp:rw,noexec,nosuid,nodev,size=67108864',
		  '--mount', "type=volume,src=$goTestVolume,dst=/go-test,readonly",
		  '--mount', "type=volume,src=$sharedPKIVolume,dst=/shared-pki",
		  '--user', '0:0', '--entrypoint', '/go-test/schema56-controller-command-fixture',
		  $goImage, 'init-pki', '/shared-pki'
		)
	  ) -Context 'create one shared disposable controller/coordinator process PKI'
	if ($sharedPKIResult.ExitCode -ne 0 -or
		$sharedPKIResult.StdOut -notmatch 'SCHEMA56_CONTROLLER_COORDINATOR_SHARED_PKI_READY\|1') {
	  throw "shared controller/coordinator PKI fixture failed: $(Get-BoundedTail ($sharedPKIResult.StdErr + "`n" + $sharedPKIResult.StdOut))"
	}
	[void]$script:outputs.Add('SCHEMA56_CONTROLLER_COORDINATOR_SHARED_PKI_READY|1')

	$tlsResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 60 `
	  -AllowedExitCodes (0..255) -Arguments (
		@('run', '--rm', '--pull=never', '--name', $tlsInit) + $labels + @(
		  '--network', 'none', '--read-only', '--cap-drop', 'ALL', '--cap-add', 'CHOWN',
		  '--security-opt', 'no-new-privileges', '--pids-limit', '64',
		  '--memory', '512m', '--memory-swap', '512m', '--cpus', '1',
		  '--tmpfs', '/tmp:rw,exec,nosuid,nodev,size=268435456',
		  '--mount', "type=volume,src=$goTestVolume,dst=/go-test,readonly",
		  '--mount', "type=volume,src=$tlsVolume,dst=/controller-db-tls",
		  '--entrypoint', '/go-test/schema56-controller-tls-fixture', $goImage,
		  '/controller-db-tls', $postgres
		)
	  ) -Context 'create disposable Schema56 controller PostgreSQL TLS fixture'
	if ($tlsResult.ExitCode -ne 0 -or $tlsResult.StdOut -notmatch 'SCHEMA56_CONTROLLER_TLS_FIXTURE_OK\|1') {
	  throw "controller PostgreSQL TLS fixture creation failed: $(Get-BoundedTail ($tlsResult.StdErr + "`n" + $tlsResult.StdOut))"
	}

	$authorizationTLSResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 60 `
	  -AllowedExitCodes (0..255) -Arguments (
		@('run', '--rm', '--pull=never', '--name', $authorizationTLSInit) + $labels + @(
		  '--network', 'none', '--read-only', '--cap-drop', 'ALL', '--cap-add', 'CHOWN',
		  '--security-opt', 'no-new-privileges', '--pids-limit', '64',
		  '--memory', '512m', '--memory-swap', '512m', '--cpus', '1',
		  '--tmpfs', '/tmp:rw,exec,nosuid,nodev,size=268435456',
		  '--mount', "type=volume,src=$goTestVolume,dst=/go-test,readonly",
		  '--mount', "type=volume,src=$authorizationTLSVolume,dst=/controller-db-tls",
		  '--entrypoint', '/go-test/schema56-controller-tls-fixture', $goImage,
		  '/controller-db-tls', $authorizationPostgres
		)
	  ) -Context 'create disposable Schema56 external authorization PostgreSQL TLS fixture'
	if ($authorizationTLSResult.ExitCode -ne 0 -or
		$authorizationTLSResult.StdOut -notmatch 'SCHEMA56_CONTROLLER_TLS_FIXTURE_OK\|1') {
	  throw "external authorization PostgreSQL TLS fixture creation failed: $(Get-BoundedTail ($authorizationTLSResult.StdErr + "`n" + $authorizationTLSResult.StdOut))"
	}

	$coordinatorTLSResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 60 `
	  -AllowedExitCodes (0..255) -Arguments (
		@('run', '--rm', '--pull=never', '--name', $coordinatorTLSInit) + $labels + @(
		  '--network', 'none', '--read-only', '--cap-drop', 'ALL', '--cap-add', 'CHOWN',
		  '--security-opt', 'no-new-privileges', '--pids-limit', '64',
		  '--memory', '512m', '--memory-swap', '512m', '--cpus', '1',
		  '--tmpfs', '/tmp:rw,exec,nosuid,nodev,size=268435456',
		  '--mount', "type=volume,src=$goTestVolume,dst=/go-test,readonly",
		  '--mount', "type=volume,src=$coordinatorTLSVolume,dst=/controller-db-tls",
		  '--entrypoint', '/go-test/schema56-controller-tls-fixture', $goImage,
		  '/controller-db-tls', $coordinatorPostgres
		)
	  ) -Context 'create disposable Schema56 host-coordinator PostgreSQL TLS fixture'
	if ($coordinatorTLSResult.ExitCode -ne 0 -or
		$coordinatorTLSResult.StdOut -notmatch 'SCHEMA56_CONTROLLER_TLS_FIXTURE_OK\|1') {
	  throw "host-coordinator PostgreSQL TLS fixture creation failed: $(Get-BoundedTail ($coordinatorTLSResult.StdErr + "`n" + $coordinatorTLSResult.StdOut))"
	}

    Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments (
      @('network', 'create', '--internal') + $labels + @($network)
    ) -Context 'create disposable Schema56 controller network' | Out-Null
    Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 60 -Arguments (
      @('run', '-d', '--pull=never', '--name', $postgres) + $labels + @(
        '--network', $network,
        '--mount', "type=bind,src=$root,dst=/workspace,readonly",
        '--mount', "type=volume,src=$pgVolume,dst=/var/lib/postgresql/data",
		'--mount', "type=volume,src=$tlsVolume,dst=/controller-db-tls,readonly",
        '--pids-limit', '256', '--memory', '1g', '--memory-swap', '1g', '--cpus', '2',
        '-e', "POSTGRES_DB=$databaseName", '-e', 'POSTGRES_USER=postgres',
        '-e', "POSTGRES_PASSWORD=$adminPassword", $postgresImage,
        'postgres', '-c', 'synchronous_commit=on', '-c', 'fsync=on',
		'-c', 'full_page_writes=on', '-c', 'max_prepared_transactions=0',
		'-c', 'ssl=on', '-c', 'ssl_min_protocol_version=TLSv1.3',
		'-c', 'ssl_max_protocol_version=TLSv1.3',
		'-c', 'ssl_cert_file=/controller-db-tls/server.crt',
		'-c', 'ssl_key_file=/controller-db-tls/server.key'
      )
    ) -Context 'start one disposable Schema56 controller PostgreSQL fixture' | Out-Null
    $started = $true
    Wait-ControllerPostgres -Context 'probe initialized Schema56 controller PostgreSQL'

    $provision = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 120 `
      -AllowedExitCodes (0..255) -Arguments @(
        'exec', '-e', "PGPASSWORD=$adminPassword", $postgres, 'psql', '-X', '-A', '-t',
        '-v', 'ON_ERROR_STOP=1', '-U', 'postgres', '-d', $databaseName,
        '-f', '/workspace/db/provision-schema56-controller-journal.sql'
      ) -Context 'provision standalone Schema56 controller journal'
    if ($provision.ExitCode -ne 0 -or
        $provision.StdOut -notmatch 'SCHEMA56_CONTROLLER_JOURNAL_PROVISIONED\|ROLES=3\|TABLES=1\|FUNCTIONS=3\|LOGIN_CREATED=0') {
      throw "Schema56 controller journal provision failed: $(Get-BoundedTail ($provision.StdErr + "`n" + $provision.StdOut))"
    }
    [void]$script:outputs.Add($provision.StdOut.Trim())

    $sessionProvision = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 120 `
      -AllowedExitCodes (0..255) -Arguments @(
        'exec', '-e', "PGPASSWORD=$adminPassword", $postgres, 'psql', '-X', '-A', '-t',
        '-v', 'ON_ERROR_STOP=1', '-U', 'postgres', '-d', $databaseName,
        '-f', '/workspace/db/provision-schema56-controller-session-ledger.sql'
      ) -Context 'provision standalone Schema56 controller session ledger'
    if ($sessionProvision.ExitCode -ne 0 -or
        $sessionProvision.StdOut -notmatch 'SCHEMA56_CONTROLLER_SESSION_LEDGER_PROVISIONED\|TABLES=2\|FUNCTIONS=10\|LOGIN_CREATED=0') {
      throw "Schema56 controller session ledger provision failed: $(Get-BoundedTail ($sessionProvision.StdErr + "`n" + $sessionProvision.StdOut))"
    }
    [void]$script:outputs.Add($sessionProvision.StdOut.Trim())

    $hostCoordinatorProvision = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 120 `
      -AllowedExitCodes (0..255) -Arguments @(
        'exec', '-e', "PGPASSWORD=$adminPassword", $postgres, 'psql', '-X', '-A', '-t',
        '-v', 'ON_ERROR_STOP=1', '-U', 'postgres', '-d', $databaseName,
        '-f', '/workspace/db/provision-schema56-controller-host-coordinator.sql'
      ) -Context 'provision durable Schema56 controller host coordinator'
    if ($hostCoordinatorProvision.ExitCode -ne 0 -or
        $hostCoordinatorProvision.StdOut -notmatch 'SCHEMA56_CONTROLLER_HOST_COORDINATOR_PROVISIONED\|TABLES=1\|FUNCTIONS=8\|LOGIN_CREATED=0') {
      throw "Schema56 controller host coordinator provision failed: $(Get-BoundedTail ($hostCoordinatorProvision.StdErr + "`n" + $hostCoordinatorProvision.StdOut))"
    }
    [void]$script:outputs.Add($hostCoordinatorProvision.StdOut.Trim())

	if ($runtimeLogin -notmatch '^[a-z0-9_]+$' -or
		$oldRuntimePassword -notmatch '^[a-z0-9-]+$' -or
		$runtimePassword -notmatch '^[a-z0-9-]+$') {
      throw 'generated test-only runtime credentials contain an unsafe SQL character'
    }
	foreach ($rotation in @(
		@{ Password = $oldRuntimePassword; Context = 'provision initial Schema56 controller runtime LOGIN' },
		@{ Password = $runtimePassword; Context = 'rotate Schema56 controller runtime LOGIN' }
	)) {
		$login = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 120 `
		  -AllowedExitCodes (0..255) -Arguments @(
			'exec', '-e', "PGPASSWORD=$adminPassword",
			'-e', "W2CPAY_SCHEMA56_CONTROLLER_RUNTIME_PASSWORD=$($rotation.Password)",
			$postgres, 'psql', '-X', '-A', '-t', '-v', 'ON_ERROR_STOP=1',
			'-U', 'postgres', '-d', $databaseName,
			'-f', '/workspace/db/provision-schema56-controller-runtime-login.sql'
		  ) -Context $rotation.Context
		if ($login.ExitCode -ne 0 -or $login.StdOut -notmatch
			'SCHEMA56_CONTROLLER_RUNTIME_LOGIN_ACTIVE\|LOGIN=1\|MEMBERSHIP=1\|OWNER_LOGIN=0\|SCRAM=1\|CONNECTION_LIMIT=1') {
		  throw "runtime LOGIN rotation failed: $(Get-BoundedTail ($login.StdErr + "`n" + $login.StdOut))"
		}
		[void]$script:outputs.Add($login.StdOut.Trim())
	}

	$oldCredential = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 60 `
	  -AllowedExitCodes (0..255) -Arguments (
		@('run', '--rm', '--pull=never', '--name', $oldCredentialProbe) + $labels + @(
		  '--network', $network, '--read-only', '--cap-drop', 'ALL',
		  '--security-opt', 'no-new-privileges', '--pids-limit', '32',
		  '--memory', '128m', '--memory-swap', '128m', '--cpus', '1',
		  '--mount', "type=volume,src=$tlsVolume,dst=/controller-db-tls,readonly",
		  '--user', '70:70', '-e', "PGPASSWORD=$oldRuntimePassword",
		  '-e', 'PGCONNECT_TIMEOUT=5',
		  '-e', 'PGSSLMODE=verify-full', '-e', 'PGSSLROOTCERT=/controller-db-tls/server.crt',
		  $postgresImage, 'psql', '-X', '-A', '-t', '-h', $postgres,
		  '-U', $runtimeLogin, '-d', $databaseName, '-c', 'SELECT 1'
		)
	  ) -Context 'prove old Schema56 controller runtime credential is refused over TLS/SCRAM'
	if ($oldCredential.ExitCode -eq 0) {
	  throw 'old Schema56 controller runtime credential remained usable after rotation'
	}
	$newCredential = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 60 `
	  -AllowedExitCodes (0..255) -Arguments (
		@('run', '--rm', '--pull=never', '--name', $newCredentialProbe) + $labels + @(
		  '--network', $network, '--read-only', '--cap-drop', 'ALL',
		  '--security-opt', 'no-new-privileges', '--pids-limit', '32',
		  '--memory', '128m', '--memory-swap', '128m', '--cpus', '1',
		  '--mount', "type=volume,src=$tlsVolume,dst=/controller-db-tls,readonly",
		  '--user', '70:70', '-e', "PGPASSWORD=$runtimePassword",
		  '-e', 'PGCONNECT_TIMEOUT=5',
		  '-e', 'PGSSLMODE=verify-full', '-e', 'PGSSLROOTCERT=/controller-db-tls/server.crt',
		  $postgresImage, 'psql', '-X', '-A', '-t', '-h', $postgres,
		  '-U', $runtimeLogin, '-d', $databaseName, '-c', 'SELECT 1'
		)
	  ) -Context 'prove new Schema56 controller runtime credential is active over TLS/SCRAM'
	if ($newCredential.ExitCode -ne 0 -or $newCredential.StdOut.Trim() -ne '1') {
	  throw "new Schema56 controller runtime credential failed: $(Get-BoundedTail ($newCredential.StdErr + "`n" + $newCredential.StdOut))"
	}

	if ($CorePGOnly) {
	  Invoke-ControllerGoTest -Name $goFirst `
		-TestPattern '^TestSchema56PostgresExternalAdminPlaneProtocolControllerPostgresSessionStorePG16$'
	  $coreRestart = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 60 `
		-AllowedExitCodes (0..255) -Arguments @('restart', $postgres) `
		-Context 'physically restart focused Schema56 controller PostgreSQL'
	  if ($coreRestart.ExitCode -ne 0) {
		throw 'focused physical PostgreSQL restart failed'
	  }
	  Wait-ControllerPostgres -Context 'probe focused physically restarted Schema56 controller PostgreSQL'
	  Invoke-ControllerGoTest -Name $goRestart `
		-TestPattern '^TestSchema56PostgresExternalAdminPlaneProtocolControllerPostgresSessionStoreRestartPG16$'
	  Invoke-ControllerGoTest -Name $goExecutor `
		-TestPattern '^TestSchema56PostgresExternalAdminPlaneProtocolControllerPostgresExecutorPG16$'
	  [void]$script:outputs.Add('SCHEMA56_CONTROLLER_CRASH_CONTROL_TERMINATION_CORE_PG16_OK|1')
	  return
	}

	$controllerWaitScript = @'
set -eu
while [ ! -f /run/secrets/.ready ]; do
  sleep 0.1
done
exec /go-test/schema56-controller-candidate
'@
	$controllerArguments = @(
	  'run', '-d', '--pull=never', '--name', $controllerCommand
	) + $labels + @(
	  '--network', $network, '--network-alias', 'schema56-controller.test',
	  '--read-only', '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges',
	  '--pids-limit', '128', '--memory', '512m', '--memory-swap', '512m', '--cpus', '1',
	  '--stop-timeout', '35', '--tmpfs', '/tmp:rw,noexec,nosuid,nodev,size=67108864',
	  '--mount', "type=volume,src=$goTestVolume,dst=/go-test,readonly",
	  '--mount', "type=volume,src=$controllerSecretsVolume,dst=/run/secrets,readonly",
	  '--user', '65532:65532',
	  '-e', 'W2CPAY_SCHEMA56_CONTROLLER_MANIFEST_FILE=/run/secrets/schema56_controller_manifest',
	  '-e', 'W2CPAY_SCHEMA56_CONTROLLER_DATABASE_URL_FILE=/run/secrets/schema56_controller_database_url',
	  '-e', 'W2CPAY_SCHEMA56_CONTROLLER_DATABASE_CA_FILE=/run/secrets/schema56_controller_database_ca',
	  '-e', 'W2CPAY_SCHEMA56_CONTROLLER_SERVER_CERTIFICATE_FILE=/run/secrets/schema56_controller_server_certificate',
	  '-e', 'W2CPAY_SCHEMA56_CONTROLLER_SERVER_PRIVATE_KEY_FILE=/run/secrets/schema56_controller_server_private_key',
	  '-e', 'W2CPAY_SCHEMA56_CONTROLLER_CLIENT_CA_FILE=/run/secrets/schema56_controller_client_ca',
	  '-e', 'W2CPAY_SCHEMA56_CONTROLLER_CLIENT_LEAF_SPKI_SHA256_FILE=/run/secrets/schema56_controller_client_leaf_spki_sha256',
	  '-e', 'W2CPAY_SCHEMA56_CONTROLLER_EXTERNAL_AUTHORITY_SHA256_FILE=/run/secrets/schema56_controller_external_authority_sha256',
	  '-e', 'W2CPAY_SCHEMA56_CONTROLLER_REMOTE_MANIFEST_FILE=/run/secrets/schema56_controller_remote_manifest',
	  '-e', 'W2CPAY_SCHEMA56_CONTROLLER_REMOTE_SERVER_CA_FILE=/run/secrets/schema56_controller_remote_server_ca',
	  '-e', 'W2CPAY_SCHEMA56_CONTROLLER_REMOTE_CLIENT_CERTIFICATE_FILE=/run/secrets/schema56_controller_remote_client_certificate',
	  '-e', 'W2CPAY_SCHEMA56_CONTROLLER_REMOTE_CLIENT_PRIVATE_KEY_FILE=/run/secrets/schema56_controller_remote_client_private_key',
	  '-e', 'W2CPAY_SCHEMA56_CONTROLLER_REMOTE_SERVER_LEAF_SPKI_SHA256_FILE=/run/secrets/schema56_controller_remote_server_leaf_spki_sha256',
	  '--entrypoint', 'sh', $goImage, '-euc', $controllerWaitScript
	)
	Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 60 `
	  -Arguments $controllerArguments -Context 'start independent Schema56 controller command container' | Out-Null
	$controllerStarted = $true

	$controllerInspect = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 30 `
	  -AllowedExitCodes (0..255) -Arguments @(
		'inspect', '--format', '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}', $controllerCommand
	  ) -Context 'read independent Schema56 controller command address'
	$controllerIP = $controllerInspect.StdOut.Trim()
	if ($controllerInspect.ExitCode -ne 0 -or $controllerIP -notmatch '^[0-9a-fA-F:.]+$') {
	  throw 'independent Schema56 controller command address is invalid'
	}

	$secretResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 60 `
	  -AllowedExitCodes (0..255) -Arguments (
		@('run', '--rm', '--pull=never', '--name', $controllerSecretsInit) + $labels + @(
		  '--network', 'none', '--read-only', '--cap-drop', 'ALL', '--cap-add', 'CHOWN',
		  '--security-opt', 'no-new-privileges', '--pids-limit', '64',
		  '--memory', '256m', '--memory-swap', '256m', '--cpus', '1',
		  '--tmpfs', '/tmp:rw,noexec,nosuid,nodev,size=67108864',
		  '--mount', "type=volume,src=$goTestVolume,dst=/go-test,readonly",
		  '--mount', "type=volume,src=$tlsVolume,dst=/controller-db-tls,readonly",
		  '--mount', "type=volume,src=$sharedPKIVolume,dst=/shared-pki,readonly",
		  '--mount', "type=volume,src=$controllerSecretsVolume,dst=/run/secrets",
		  '--user', '0:0', '--entrypoint', '/go-test/schema56-controller-command-fixture',
		  $goImage, 'init', '/run/secrets', $controllerIP, $postgres,
		  $databaseName, $runtimePassword, '65532'
		)
	  ) -Context 'create protected independent Schema56 controller command inputs'
	if ($secretResult.ExitCode -ne 0 -or
		$secretResult.StdOut -notmatch 'SCHEMA56_CONTROLLER_COMMAND_SECRETS_READY\|1') {
	  throw "controller command secret fixture failed: $(Get-BoundedTail ($secretResult.StdErr + "`n" + $secretResult.StdOut))"
	}
	[void]$script:outputs.Add($secretResult.StdOut.Trim())

	$controllerReady = $false
	$probeResult = $null
	foreach ($attempt in 1..60) {
	  $probeResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 20 `
		-AllowedExitCodes (0..255) -Arguments (
		  @('run', '--rm', '--pull=never', '--name', $controllerProbe) + $labels + @(
			'--network', $network, '--read-only', '--cap-drop', 'ALL',
			'--security-opt', 'no-new-privileges', '--pids-limit', '32',
			'--memory', '128m', '--memory-swap', '128m', '--cpus', '1',
			'--mount', "type=volume,src=$goTestVolume,dst=/go-test,readonly",
			'--mount', "type=volume,src=$controllerSecretsVolume,dst=/run/secrets,readonly",
			'--user', '65532:65532', '--entrypoint', '/go-test/schema56-controller-command-fixture',
			$goImage, 'probe', '/run/secrets', 'schema56-controller.test:9443'
		  )
		) -Context 'probe independent Schema56 controller command mTLS readiness'
	  if ($probeResult.ExitCode -eq 0 -and
		  $probeResult.StdOut -match 'SCHEMA56_CONTROLLER_COMMAND_MTLS_READY\|1') {
		$controllerReady = $true
		break
	  }
	  Start-Sleep -Milliseconds 250
	}
	if (-not $controllerReady) {
	  throw "independent controller command did not become mTLS-ready: $(Get-BoundedTail ($probeResult.StdErr + "`n" + $probeResult.StdOut))"
	}
	[void]$script:outputs.Add($probeResult.StdOut.Trim())

	$stopController = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 45 `
	  -AllowedExitCodes (0..255) -Arguments @('stop', '--time', '35', $controllerCommand) `
	  -Context 'drain independent Schema56 controller command on SIGTERM'
	if ($stopController.ExitCode -ne 0) {
	  throw 'independent Schema56 controller command did not stop cleanly'
	}
	$controllerStarted = $false
	$controllerState = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 30 `
	  -AllowedExitCodes (0..255) -Arguments @(
		'inspect', '--format', '{{.State.ExitCode}}', $controllerCommand
	  ) -Context 'verify independent Schema56 controller command exit status'
	$controllerLogs = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 30 `
	  -AllowedExitCodes (0..255) -Arguments @('logs', '--tail', '100', $controllerCommand) `
	  -Context 'read bounded independent Schema56 controller command logs'
	if ($controllerState.ExitCode -ne 0 -or $controllerState.StdOut.Trim() -ne '0' -or
		($controllerLogs.StdOut + $controllerLogs.StdErr) -match 'SCHEMA56_CONTROLLER_CANDIDATE_REFUSED') {
	  throw "independent Schema56 controller command exit refused: $(Get-BoundedTail ($controllerLogs.StdErr + "`n" + $controllerLogs.StdOut))"
	}
	[void]$script:outputs.Add('SCHEMA56_CONTROLLER_COMMAND_SIGTERM_DRAIN_OK|1')

	$migratorTargetURL = "postgres://${runtimeLogin}:${runtimePassword}@${postgres}:5432/${databaseName}?connect_timeout=5&sslmode=verify-full&sslrootcert=/run/secrets/schema56_target_database_ca&target_session_attrs=read-write"
	$migratorSecretResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 60 `
	  -AllowedExitCodes (0..255) -Arguments (
		@('run', '--rm', '--pull=never', '--name', $migratorSecretsInit) + $labels + @(
		  '--network', 'none', '--read-only', '--cap-drop', 'ALL', '--cap-add', 'CHOWN',
		  '--security-opt', 'no-new-privileges', '--pids-limit', '64',
		  '--memory', '256m', '--memory-swap', '256m', '--cpus', '1',
		  '--tmpfs', '/tmp:rw,exec,nosuid,nodev,size=134217728',
		  '--mount', "type=volume,src=$goTestVolume,dst=/go-test,readonly",
		  '--mount', "type=volume,src=$tlsVolume,dst=/controller-db-tls,readonly",
		  '--mount', "type=volume,src=$migratorSecretsVolume,dst=/run/migrator-secrets",
		  '--user', '0:0',
		  '-e', 'W2CPAY_SCHEMA56_WRITE_MIGRATION_COMMAND_REFUSAL_FIXTURE=I_UNDERSTAND_THIS_WRITES_ONE_DISPOSABLE_NON_MUTATING_MIGRATION_COMMAND_FIXTURE',
		  '-e', "W2CPAY_SCHEMA56_FIXTURE_TARGET_DATABASE_URL=$migratorTargetURL",
		  '--entrypoint', '/go-test/migration.test', $goImage,
		  '-test.count=1', '-test.v', '-test.run', '^TestSchema56WriteMigrationCommandRefusalFixture$'
		)
	  ) -Context 'create protected Schema56 migrator fail-closed command inputs'
	if ($migratorSecretResult.ExitCode -ne 0 -or
		$migratorSecretResult.StdOut -notmatch 'SCHEMA56_MIGRATION_COMMAND_REFUSAL_SECRETS_READY\|1') {
	  throw "migrator refusal secret fixture failed: $(Get-BoundedTail ($migratorSecretResult.StdErr + "`n" + $migratorSecretResult.StdOut))"
	}
	[void]$script:outputs.Add('SCHEMA56_MIGRATION_COMMAND_REFUSAL_SECRETS_READY|1')

	$migratorResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 60 `
	  -AllowedExitCodes (0..255) -Arguments (
		@('run', '--rm', '--pull=never', '--name', $migratorCommand) + $labels + @(
		  '--network', $network, '--read-only', '--cap-drop', 'ALL',
		  '--security-opt', 'no-new-privileges', '--pids-limit', '64',
		  '--memory', '256m', '--memory-swap', '256m', '--cpus', '1',
		  '--tmpfs', '/tmp:rw,noexec,nosuid,nodev,size=67108864',
		  '--mount', "type=volume,src=$goTestVolume,dst=/go-test,readonly",
		  '--mount', "type=volume,src=$migratorSecretsVolume,dst=/run/secrets,readonly",
		  '--mount', "type=bind,src=$(Join-Path $root 'migrations'),dst=/app/migrations,readonly",
		  '--user', '65532:65532',
		  '-e', 'W2CPAY_SCHEMA56_MIGRATION_COMMAND_DATABASE_URL_FILE=/run/secrets/schema56_target_database_url',
		  '-e', 'W2CPAY_SCHEMA56_MIGRATION_COMMAND_APPROVAL_FILE=/run/secrets/schema56_migration_approval',
		  '--entrypoint', '/go-test/schema56-migrate-candidate', $goImage
		)
	  ) -Context 'run actual Schema56 migrator through protected-input fail-closed boundary'
	if ($migratorResult.ExitCode -ne 1 -or $migratorResult.StdOut -match 'SCHEMA56_MIGRATION_CANDIDATE_CLEAN56\|1' -or
		$migratorResult.StdErr.Trim() -ne 'schema56 migration candidate refused') {
	  throw "actual migrator did not fail closed and redact exactly: $(Get-BoundedTail ($migratorResult.StdErr + "`n" + $migratorResult.StdOut))"
	}
	$migratorNoMutation = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 30 `
	  -AllowedExitCodes (0..255) -Arguments @(
		'exec', '-e', "PGPASSWORD=$adminPassword", $postgres, 'psql', '-X', '-A', '-t',
		'-v', 'ON_ERROR_STOP=1', '-U', 'postgres', '-d', $databaseName,
		'-c', "SELECT CASE WHEN to_regclass('public.schema_migrations') IS NULL THEN 1 ELSE 0 END"
	  ) -Context 'verify fail-closed migrator created no migration state'
	if ($migratorNoMutation.ExitCode -ne 0 -or $migratorNoMutation.StdOut.Trim() -ne '1') {
	  throw 'fail-closed migrator unexpectedly changed the disposable controller database'
	}
	[void]$script:outputs.Add('SCHEMA56_MIGRATION_COMMAND_PROTECTED_INPUT_FAIL_CLOSED_PG16_OK|1')

	$migratorProbeDatabase = 'w2cpay_fence'
	$createMigratorProbeDatabase = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 30 `
	  -AllowedExitCodes (0..255) -Arguments @(
		'exec', '-e', "PGPASSWORD=$adminPassword", $postgres, 'psql', '-X', '-A', '-t',
		'-v', 'ON_ERROR_STOP=1', '-U', 'postgres', '-d', 'postgres',
		'-c', "CREATE DATABASE $migratorProbeDatabase"
	  ) -Context 'create isolated Schema56 migrator eleven-secret probe database'
	if ($createMigratorProbeDatabase.ExitCode -ne 0) {
	  throw "migrator probe database creation failed: $(Get-BoundedTail ($createMigratorProbeDatabase.StdErr + "`n" + $createMigratorProbeDatabase.StdOut))"
	}
	$seedMigratorProbeDatabase = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 30 `
	  -AllowedExitCodes (0..255) -Arguments @(
		'exec', '-e', "PGPASSWORD=$adminPassword", $postgres, 'psql', '-X', '-A', '-t',
		'-v', 'ON_ERROR_STOP=1', '-U', 'postgres', '-d', $migratorProbeDatabase,
		'-c', 'CREATE TABLE public.schema_migrations(version bigint NOT NULL, dirty boolean NOT NULL); INSERT INTO public.schema_migrations VALUES (55, false)'
	  ) -Context 'seed isolated clean55 marker for eleven-secret migrator probe'
	if ($seedMigratorProbeDatabase.ExitCode -ne 0) {
	  throw "migrator probe clean55 seed failed: $(Get-BoundedTail ($seedMigratorProbeDatabase.StdErr + "`n" + $seedMigratorProbeDatabase.StdOut))"
	}

	$migratorFullTargetURL = "postgres://postgres:${adminPassword}@${postgres}:5432/${migratorProbeDatabase}?connect_timeout=5&sslmode=verify-full&sslrootcert=/run/secrets/schema56_target_database_ca&target_session_attrs=read-write"
	$migratorFullSecretResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 60 `
	  -AllowedExitCodes (0..255) -Arguments (
		@('run', '--rm', '--pull=never', '--name', $migratorFullSecretsInit) + $labels + @(
		  '--network', 'none', '--read-only', '--cap-drop', 'ALL', '--cap-add', 'CHOWN',
		  '--security-opt', 'no-new-privileges', '--pids-limit', '64',
		  '--memory', '256m', '--memory-swap', '256m', '--cpus', '1',
		  '--tmpfs', '/tmp:rw,exec,nosuid,nodev,size=134217728',
		  '--mount', "type=volume,src=$goTestVolume,dst=/go-test,readonly",
		  '--mount', "type=volume,src=$tlsVolume,dst=/controller-db-tls,readonly",
		  '--mount', "type=volume,src=$migratorFullSecretsVolume,dst=/run/migrator-full-secrets",
		  '--user', '0:0',
		  '-e', 'W2CPAY_SCHEMA56_WRITE_MIGRATION_FULL_INPUT_REFUSAL_FIXTURE=I_UNDERSTAND_THIS_WRITES_ONE_DISPOSABLE_ELEVEN_SECRET_MIGRATION_FIXTURE',
		  '-e', "W2CPAY_SCHEMA56_FIXTURE_TARGET_DATABASE_URL=$migratorFullTargetURL",
		  '--entrypoint', '/go-test/migration.test', $goImage,
		  '-test.count=1', '-test.v', '-test.run', '^TestSchema56WriteMigrationFullInputRefusalFixture$'
		)
	  ) -Context 'create all eleven protected Schema56 migrator inputs'
	if ($migratorFullSecretResult.ExitCode -ne 0 -or
		$migratorFullSecretResult.StdOut -notmatch 'SCHEMA56_MIGRATION_COMMAND_ELEVEN_SECRETS_READY\|1') {
	  throw "eleven-secret migrator fixture failed: $(Get-BoundedTail ($migratorFullSecretResult.StdErr + "`n" + $migratorFullSecretResult.StdOut))"
	}
	[void]$script:outputs.Add('SCHEMA56_MIGRATION_COMMAND_ELEVEN_SECRETS_READY|1')

	$migratorFullResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 90 `
	  -AllowedExitCodes (0..255) -Arguments (
		@('run', '--rm', '--pull=never', '--name', $migratorFullCommand) + $labels + @(
		  '--network', $network, '--read-only', '--cap-drop', 'ALL',
		  '--security-opt', 'no-new-privileges', '--pids-limit', '64',
		  '--memory', '256m', '--memory-swap', '256m', '--cpus', '1',
		  '--tmpfs', '/tmp:rw,noexec,nosuid,nodev,size=67108864',
		  '--mount', "type=volume,src=$goTestVolume,dst=/go-test,readonly",
		  '--mount', "type=volume,src=$migratorFullSecretsVolume,dst=/run/secrets,readonly",
		  '--mount', "type=bind,src=$(Join-Path $root 'migrations'),dst=/app/migrations,readonly",
		  '--user', '65532:65532',
		  '-e', 'W2CPAY_SCHEMA56_MIGRATION_COMMAND_DATABASE_URL_FILE=/run/secrets/schema56_target_database_url',
		  '-e', 'W2CPAY_SCHEMA56_MIGRATION_COMMAND_APPROVAL_FILE=/run/secrets/schema56_migration_approval',
		  '-e', 'W2CPAY_SCHEMA56_MIGRATION_MANIFEST_FILE=/run/secrets/schema56_migration_manifest',
		  '-e', 'W2CPAY_SCHEMA56_EXTERNAL_AUTHORIZATION_RUNTIME_DATABASE_URL_FILE=/run/secrets/schema56_external_authorization_database_url',
		  '-e', 'W2CPAY_SCHEMA56_EXTERNAL_AUTHORIZATION_CONSUMER_PRINCIPAL_SHA256_FILE=/run/secrets/schema56_external_authorization_consumer_principal_sha256',
		  '-e', 'W2CPAY_SCHEMA56_EXTERNAL_AUTHORITY_SHA256_FILE=/run/secrets/schema56_external_authority_sha256',
		  '-e', 'W2CPAY_SCHEMA56_CONTROLLER_REMOTE_MANIFEST_FILE=/run/secrets/schema56_controller_remote_manifest',
		  '-e', 'W2CPAY_SCHEMA56_CONTROLLER_REMOTE_SERVER_CA_FILE=/run/secrets/schema56_controller_remote_server_ca',
		  '-e', 'W2CPAY_SCHEMA56_CONTROLLER_REMOTE_CLIENT_CERTIFICATE_FILE=/run/secrets/schema56_controller_remote_client_certificate',
		  '-e', 'W2CPAY_SCHEMA56_CONTROLLER_REMOTE_CLIENT_PRIVATE_KEY_FILE=/run/secrets/schema56_controller_remote_client_private_key',
		  '-e', 'W2CPAY_SCHEMA56_CONTROLLER_REMOTE_SERVER_LEAF_SPKI_SHA256_FILE=/run/secrets/schema56_controller_remote_server_leaf_spki_sha256',
		  '--entrypoint', '/go-test/schema56-migrate-candidate', $goImage
		)
	  ) -Context 'run actual Schema56 migrator with all eleven protected inputs'
	if ($migratorFullResult.ExitCode -ne 1 -or
		$migratorFullResult.StdOut -match 'SCHEMA56_MIGRATION_CANDIDATE_CLEAN56\|1' -or
		$migratorFullResult.StdErr.Trim() -ne 'schema56 migration candidate refused') {
	  throw "eleven-secret migrator did not refuse exactly: $(Get-BoundedTail ($migratorFullResult.StdErr + "`n" + $migratorFullResult.StdOut))"
	}
	$migratorFullNoMutation = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 30 `
	  -AllowedExitCodes (0..255) -Arguments @(
		'exec', '-e', "PGPASSWORD=$adminPassword", $postgres, 'psql', '-X', '-A', '-t',
		'-v', 'ON_ERROR_STOP=1', '-U', 'postgres', '-d', $migratorProbeDatabase,
		'-c', "SELECT version::text || '|' || dirty::text || '|' || (SELECT count(*)::text FROM pg_catalog.pg_namespace WHERE nspname NOT LIKE 'pg_%' AND nspname NOT IN ('information_schema','public')) FROM public.schema_migrations"
	  ) -Context 'verify eleven-secret migrator remains clean55 with no application schema'
	if ($migratorFullNoMutation.ExitCode -ne 0 -or $migratorFullNoMutation.StdOut.Trim() -ne '55|false|0') {
	  throw "eleven-secret migrator changed clean55 probe state: $($migratorFullNoMutation.StdOut.Trim())"
	}
	[void]$script:outputs.Add('SCHEMA56_MIGRATION_COMMAND_ELEVEN_SECRET_AUTHORIZATION_FAIL_CLOSED_PG16_OK|1')

	Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 60 -Arguments (
	  @('run', '-d', '--pull=never', '--name', $authorizationPostgres) + $labels + @(
		'--network', $network,
		'--mount', "type=bind,src=$root,dst=/workspace,readonly",
		'--mount', "type=volume,src=$authorizationPgVolume,dst=/var/lib/postgresql/data",
		'--mount', "type=volume,src=$authorizationTLSVolume,dst=/authorization-db-tls,readonly",
		'--pids-limit', '256', '--memory', '1g', '--memory-swap', '1g', '--cpus', '2',
		'-e', "POSTGRES_DB=$authorizationDatabaseName", '-e', 'POSTGRES_USER=postgres',
		'-e', "POSTGRES_PASSWORD=$authorizationAdminPassword",
		'-e', 'POSTGRES_HOST_AUTH_METHOD=scram-sha-256', $postgresImage,
		'postgres', '-c', 'synchronous_commit=on', '-c', 'fsync=on',
		'-c', 'full_page_writes=on', '-c', 'max_prepared_transactions=0',
		'-c', 'password_encryption=scram-sha-256', '-c', 'log_connections=on',
		'-c', 'ssl=on', '-c', 'ssl_min_protocol_version=TLSv1.3',
		'-c', 'ssl_max_protocol_version=TLSv1.3',
		'-c', 'ssl_cert_file=/authorization-db-tls/server.crt',
		'-c', 'ssl_key_file=/authorization-db-tls/server.key'
	  )
	) -Context 'start independent disposable Schema56 external authorization PostgreSQL' | Out-Null
	$authorizationStarted = $true
	Wait-AuthorizationPostgres -Context 'probe initialized external authorization PostgreSQL'

	$authorizationBaseProvision = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 120 `
	  -AllowedExitCodes (0..255) -Arguments @(
		'exec', '-e', "PGPASSWORD=$authorizationAdminPassword", $authorizationPostgres,
		'psql', '-X', '-A', '-t', '-v', 'ON_ERROR_STOP=1', '-U', 'postgres',
		'-d', $authorizationDatabaseName,
		'-f', '/workspace/db/provision-schema56-external-authorization.sql'
	  ) -Context 'provision independent Schema56 external authorization database'
	if ($authorizationBaseProvision.ExitCode -ne 0 -or
		$authorizationBaseProvision.StdOut -notmatch
		'SCHEMA56_EXTERNAL_AUTHORIZATION_PROVISIONED\|ROLES=4\|TABLES=1\|FUNCTIONS=1\|LOGIN_CREATED=0') {
	  throw "external authorization database provision failed: $(Get-BoundedTail ($authorizationBaseProvision.StdErr + "`n" + $authorizationBaseProvision.StdOut))"
	}
	[void]$script:outputs.Add($authorizationBaseProvision.StdOut.Trim())

	$authorizationLoginProvision = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 120 `
	  -AllowedExitCodes (0..255) -Arguments @(
		'exec', '-e', "PGPASSWORD=$authorizationAdminPassword",
		'-e', "W2CPAY_SCHEMA56_AUTHORIZATION_ISSUER_PASSWORD=$authorizationIssuerPassword",
		'-e', "W2CPAY_SCHEMA56_AUTHORIZATION_CONSUMER_PASSWORD=$authorizationConsumerPassword",
		'-e', "W2CPAY_SCHEMA56_AUTHORIZATION_AUDITOR_PASSWORD=$authorizationAuditorPassword",
		$authorizationPostgres, 'psql', '-X', '-A', '-t', '-v', 'ON_ERROR_STOP=1',
		'-U', 'postgres', '-d', $authorizationDatabaseName,
		'-f', '/workspace/db/provision-schema56-external-authorization-logins.sql'
	  ) -Context 'provision independent Schema56 external authorization LOGINs'
	if ($authorizationLoginProvision.ExitCode -ne 0 -or
		$authorizationLoginProvision.StdOut -notmatch
		'SCHEMA56_EXTERNAL_AUTHORIZATION_LOGINS_ACTIVE\|LOGINS=3\|MEMBERSHIPS=3\|OWNER_LOGIN=0\|SCRAM=3') {
	  throw "external authorization LOGIN provision failed: $(Get-BoundedTail ($authorizationLoginProvision.StdErr + "`n" + $authorizationLoginProvision.StdOut))"
	}
	[void]$script:outputs.Add($authorizationLoginProvision.StdOut.Trim())

	$migratorRealAuthSecretResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 60 `
	  -AllowedExitCodes (0..255) -Arguments (
		@('run', '--rm', '--pull=never', '--name', $migratorRealAuthSecretsInit) + $labels + @(
		  '--network', 'none', '--read-only', '--cap-drop', 'ALL', '--cap-add', 'CHOWN',
		  '--security-opt', 'no-new-privileges', '--pids-limit', '64',
		  '--memory', '256m', '--memory-swap', '256m', '--cpus', '1',
		  '--tmpfs', '/tmp:rw,exec,nosuid,nodev,size=134217728',
		  '--mount', "type=volume,src=$goTestVolume,dst=/go-test,readonly",
		  '--mount', "type=volume,src=$tlsVolume,dst=/controller-db-tls,readonly",
		  '--mount', "type=volume,src=$authorizationTLSVolume,dst=/authorization-db-tls,readonly",
		  '--mount', "type=volume,src=$migratorRealAuthSecretsVolume,dst=/run/migrator-full-secrets",
		  '--user', '0:0',
		  '-e', 'W2CPAY_SCHEMA56_WRITE_MIGRATION_FULL_INPUT_REFUSAL_FIXTURE=I_UNDERSTAND_THIS_WRITES_ONE_DISPOSABLE_ELEVEN_SECRET_MIGRATION_FIXTURE',
		  '-e', "W2CPAY_SCHEMA56_FIXTURE_TARGET_DATABASE_URL=$migratorFullTargetURL",
		  '-e', "W2CPAY_SCHEMA56_FIXTURE_AUTHORIZATION_HOST=$authorizationPostgres",
		  '-e', "W2CPAY_SCHEMA56_FIXTURE_AUTHORIZATION_PASSWORD=$authorizationConsumerPassword",
		  '-e', 'W2CPAY_SCHEMA56_FIXTURE_AUTHORIZATION_CA_FILE=/authorization-db-tls/server.crt',
		  '--entrypoint', '/go-test/migration.test', $goImage,
		  '-test.count=1', '-test.v', '-test.run', '^TestSchema56WriteMigrationFullInputRefusalFixture$'
		)
	  ) -Context 'create eleven protected Schema56 migrator inputs for real authorization database'
	if ($migratorRealAuthSecretResult.ExitCode -ne 0 -or
		$migratorRealAuthSecretResult.StdOut -notmatch 'SCHEMA56_MIGRATION_COMMAND_REAL_AUTHORIZATION_SECRETS_READY\|1') {
	  throw "real-authorization migrator fixture failed: $(Get-BoundedTail ($migratorRealAuthSecretResult.StdErr + "`n" + $migratorRealAuthSecretResult.StdOut))"
	}
	[void]$script:outputs.Add('SCHEMA56_MIGRATION_COMMAND_REAL_AUTHORIZATION_SECRETS_READY|1')

	$migratorRealAuthResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 90 `
	  -AllowedExitCodes (0..255) -Arguments (
		@('run', '--rm', '--pull=never', '--name', $migratorRealAuthCommand) + $labels + @(
		  '--network', $network, '--read-only', '--cap-drop', 'ALL',
		  '--security-opt', 'no-new-privileges', '--pids-limit', '64',
		  '--memory', '256m', '--memory-swap', '256m', '--cpus', '1',
		  '--tmpfs', '/tmp:rw,noexec,nosuid,nodev,size=67108864',
		  '--mount', "type=volume,src=$goTestVolume,dst=/go-test,readonly",
		  '--mount', "type=volume,src=$migratorRealAuthSecretsVolume,dst=/run/secrets,readonly",
		  '--mount', "type=bind,src=$(Join-Path $root 'migrations'),dst=/app/migrations,readonly",
		  '--user', '65532:65532',
		  '-e', 'W2CPAY_SCHEMA56_MIGRATION_COMMAND_DATABASE_URL_FILE=/run/secrets/schema56_target_database_url',
		  '-e', 'W2CPAY_SCHEMA56_MIGRATION_COMMAND_APPROVAL_FILE=/run/secrets/schema56_migration_approval',
		  '-e', 'W2CPAY_SCHEMA56_MIGRATION_MANIFEST_FILE=/run/secrets/schema56_migration_manifest',
		  '-e', 'W2CPAY_SCHEMA56_EXTERNAL_AUTHORIZATION_RUNTIME_DATABASE_URL_FILE=/run/secrets/schema56_external_authorization_database_url',
		  '-e', 'W2CPAY_SCHEMA56_EXTERNAL_AUTHORIZATION_CONSUMER_PRINCIPAL_SHA256_FILE=/run/secrets/schema56_external_authorization_consumer_principal_sha256',
		  '-e', 'W2CPAY_SCHEMA56_EXTERNAL_AUTHORITY_SHA256_FILE=/run/secrets/schema56_external_authority_sha256',
		  '-e', 'W2CPAY_SCHEMA56_CONTROLLER_REMOTE_MANIFEST_FILE=/run/secrets/schema56_controller_remote_manifest',
		  '-e', 'W2CPAY_SCHEMA56_CONTROLLER_REMOTE_SERVER_CA_FILE=/run/secrets/schema56_controller_remote_server_ca',
		  '-e', 'W2CPAY_SCHEMA56_CONTROLLER_REMOTE_CLIENT_CERTIFICATE_FILE=/run/secrets/schema56_controller_remote_client_certificate',
		  '-e', 'W2CPAY_SCHEMA56_CONTROLLER_REMOTE_CLIENT_PRIVATE_KEY_FILE=/run/secrets/schema56_controller_remote_client_private_key',
		  '-e', 'W2CPAY_SCHEMA56_CONTROLLER_REMOTE_SERVER_LEAF_SPKI_SHA256_FILE=/run/secrets/schema56_controller_remote_server_leaf_spki_sha256',
		  '--entrypoint', '/go-test/schema56-migrate-candidate', $goImage
		)
	  ) -Context 'run actual Schema56 migrator against independent external authorization database'
	if ($migratorRealAuthResult.ExitCode -ne 1 -or
		$migratorRealAuthResult.StdOut -match 'SCHEMA56_MIGRATION_CANDIDATE_CLEAN56\|1' -or
		$migratorRealAuthResult.StdErr.Trim() -ne 'schema56 migration candidate refused') {
	  throw "real-authorization migrator did not refuse exactly: $(Get-BoundedTail ($migratorRealAuthResult.StdErr + "`n" + $migratorRealAuthResult.StdOut))"
	}

	$authorizationConnectionLogs = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 30 `
	  -AllowedExitCodes (0..255) -Arguments @('logs', '--tail', '200', $authorizationPostgres) `
	  -Context 'verify migrator reached external authorization database over TLS'
	$authorizationConnectionText = $authorizationConnectionLogs.StdOut + "`n" + $authorizationConnectionLogs.StdErr
	if ($authorizationConnectionText -notmatch 'w2cpay_schema56_authorization_consumer_login' -or
		$authorizationConnectionText -notmatch 'SSL enabled \(protocol=TLSv1\.3') {
	  throw "migrator external authorization TLS connection evidence missing: $(Get-BoundedTail $authorizationConnectionText)"
	}

	$migratorRealAuthNoMutation = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 30 `
	  -AllowedExitCodes (0..255) -Arguments @(
		'exec', '-e', "PGPASSWORD=$adminPassword", $postgres, 'psql', '-X', '-A', '-t',
		'-v', 'ON_ERROR_STOP=1', '-U', 'postgres', '-d', $migratorProbeDatabase,
		'-c', "SELECT version::text || '|' || dirty::text || '|' || (SELECT count(*)::text FROM pg_catalog.pg_namespace WHERE nspname NOT LIKE 'pg_%' AND nspname NOT IN ('information_schema','public')) FROM public.schema_migrations"
	  ) -Context 'verify real-authorization migrator remains clean55 with no application schema'
	if ($migratorRealAuthNoMutation.ExitCode -ne 0 -or
		$migratorRealAuthNoMutation.StdOut.Trim() -ne '55|false|0') {
	  throw "real-authorization migrator changed clean55 probe state: $($migratorRealAuthNoMutation.StdOut.Trim())"
	}
	[void]$script:outputs.Add('SCHEMA56_MIGRATION_COMMAND_REAL_AUTHORIZATION_TLS_ATTESTED_CLEAN55_PG16_OK|1')

	$migratorControlSessionResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 60 `
	  -AllowedExitCodes (0..255) -Arguments (
		@('run', '--rm', '--pull=never', '--name', $migratorControlSessionProbe) + $labels + @(
		  '--network', 'none', '--read-only', '--cap-drop', 'ALL',
		  '--security-opt', 'no-new-privileges', '--pids-limit', '64',
		  '--memory', '256m', '--memory-swap', '256m', '--cpus', '1',
		  '--tmpfs', '/tmp:rw,exec,nosuid,nodev,size=134217728',
		  '--tmpfs', '/run/w2cpay:rw,noexec,nosuid,nodev,size=1048576,mode=0700,uid=65532,gid=65532',
		  '--mount', "type=volume,src=$goTestVolume,dst=/go-test,readonly",
		  '--user', '65532:65532',
		  '--entrypoint', '/go-test/schema56-controller-command-fixture', $goImage,
		  'control-session-socket-exec', '/go-test/migration.test'
		)
	  ) -Context 'claim actual Schema56 migrator control-session attestor FD3 as UID 65532'
	if ($migratorControlSessionResult.ExitCode -ne 0 -or
		$migratorControlSessionResult.StdOut -notmatch 'SCHEMA56_MIGRATION_COMMAND_CONTROL_SESSION_SOCKET_READY\|1' -or
		$migratorControlSessionResult.StdOut -notmatch 'SCHEMA56_MIGRATION_COMMAND_CONTROL_SESSION_FD3_CLAIMED_UID65532_OK\|1') {
	  throw "migrator control-session FD3 probe failed: $(Get-BoundedTail ($migratorControlSessionResult.StdErr + "`n" + $migratorControlSessionResult.StdOut))"
	}
	[void]$script:outputs.Add('SCHEMA56_MIGRATION_COMMAND_CONTROL_SESSION_SOCKET_READY|1')
	[void]$script:outputs.Add('SCHEMA56_MIGRATION_COMMAND_CONTROL_SESSION_FD3_CLAIMED_UID65532_OK|1')

	$liveAttestorVolumeOwnerResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 30 `
	  -AllowedExitCodes (0..255) -Arguments (
		@('run', '--rm', '--pull=never', '--name', $migratorLiveAttestorVolumeOwner) + $labels + @(
		  '--network', 'none', '--read-only', '--cap-drop', 'ALL', '--cap-add', 'CHOWN',
		  '--security-opt', 'no-new-privileges', '--pids-limit', '16',
		  '--memory', '64m', '--memory-swap', '64m', '--cpus', '0.5',
		  '--mount', "type=volume,src=$migratorLiveAttestorVolume,dst=/run/w2cpay",
		  '--user', '0:0', '--entrypoint', 'sh', $goImage,
		  '-euc', 'chmod 0700 /run/w2cpay && chown 65532:65532 /run/w2cpay'
		)
	  ) -Context 'assign disposable live control-session socket volume to UID 65532'
	if ($liveAttestorVolumeOwnerResult.ExitCode -ne 0) {
	  throw "live control-session volume ownership failed: $(Get-BoundedTail ($liveAttestorVolumeOwnerResult.StdErr + "`n" + $liveAttestorVolumeOwnerResult.StdOut))"
	}

	$liveMigrationRoleSQL = "CREATE ROLE w2cpay_owner LOGIN SUPERUSER PASSWORD '$liveMigrationRolePassword'; ALTER DATABASE $migratorProbeDatabase OWNER TO w2cpay_owner; ALTER TABLE public.schema_migrations OWNER TO w2cpay_owner;"
	$liveMigrationRoleResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 30 `
	  -AllowedExitCodes (0..255) -Arguments @(
		'exec', '-e', "PGPASSWORD=$adminPassword", $postgres, 'psql', '-X', '-A', '-t',
		'-v', 'ON_ERROR_STOP=1', '-U', 'postgres', '-d', $migratorProbeDatabase,
		'-c', $liveMigrationRoleSQL
	  ) -Context 'provision disposable exact migration owner for live five-session attestation'
	if ($liveMigrationRoleResult.ExitCode -ne 0) {
	  throw "live control-session migration role provisioning failed: $(Get-BoundedTail ($liveMigrationRoleResult.StdErr + "`n" + $liveMigrationRoleResult.StdOut))"
	}
	$liveTargetOIDResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 30 `
	  -AllowedExitCodes (0..255) -Arguments @(
		'exec', '-e', "PGPASSWORD=$adminPassword", $postgres, 'psql', '-X', '-A', '-t',
		'-v', 'ON_ERROR_STOP=1', '-U', 'postgres', '-d', 'postgres',
		'-c', "SELECT oid::text FROM pg_catalog.pg_database WHERE datname = '$migratorProbeDatabase'"
	  ) -Context 'read disposable live control-session target database OID'
	$liveTargetOID = $liveTargetOIDResult.StdOut.Trim()
	if ($liveTargetOIDResult.ExitCode -ne 0 -or $liveTargetOID -notmatch '^[1-9][0-9]*$') {
	  throw "live control-session target OID refused: $liveTargetOID"
	}
	$liveTargetURL = "postgres://w2cpay_owner:${liveMigrationRolePassword}@${postgres}:5432/${migratorProbeDatabase}?connect_timeout=5&sslmode=verify-full&sslrootcert=/controller-db-tls/server.crt&target_session_attrs=read-write"
	$liveAttestorServerArguments = @(
	  'run', '-d', '--pull=never', '--name', $migratorLiveAttestorServer
	) + $labels + @(
	  '--network', $network, '--read-only', '--cap-drop', 'ALL',
	  '--security-opt', 'no-new-privileges', '--pids-limit', '128',
	  '--memory', '512m', '--memory-swap', '512m', '--cpus', '1', '--stop-timeout', '10',
	  '--tmpfs', '/tmp:rw,exec,nosuid,nodev,size=134217728',
	  '--mount', "type=volume,src=$goTestVolume,dst=/go-test,readonly",
	  '--mount', "type=volume,src=$tlsVolume,dst=/controller-db-tls,readonly",
	  '--mount', "type=volume,src=$migratorLiveAttestorVolume,dst=/run/w2cpay",
	  '--user', '65532:65532',
	  '-e', "W2CPAY_SCHEMA56_LIVE_CONTROL_SESSION_TARGET_DATABASE_URL=$liveTargetURL",
	  '-e', "W2CPAY_SCHEMA56_LIVE_CONTROL_SESSION_TARGET_DATABASE_NAME=$migratorProbeDatabase",
	  '-e', "W2CPAY_SCHEMA56_LIVE_CONTROL_SESSION_TARGET_DATABASE_OID=$liveTargetOID",
	  '--entrypoint', '/go-test/schema56-controller-command-fixture', $goImage,
	  'control-session-live-socket-exec', '/go-test/migration.test'
	)
	Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 30 `
	  -Arguments $liveAttestorServerArguments `
	  -Context 'start UID 65532 live five-session control-session attestor' | Out-Null
	$migratorLiveAttestorStarted = $true

	$liveAttestorClientResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 75 `
	  -AllowedExitCodes (0..255) -Arguments (
		@('run', '--rm', '--pull=never', '--name', $migratorLiveAttestorClient) + $labels + @(
		  '--network', 'none', '--read-only', '--cap-drop', 'ALL', '--cap-add', 'DAC_OVERRIDE',
		  '--security-opt', 'no-new-privileges', '--pids-limit', '64',
		  '--memory', '256m', '--memory-swap', '256m', '--cpus', '1',
		  '--tmpfs', '/tmp:rw,noexec,nosuid,nodev,size=67108864',
		  '--mount', "type=volume,src=$goTestVolume,dst=/go-test,readonly",
		  '--mount', "type=volume,src=$migratorLiveAttestorVolume,dst=/run/w2cpay",
		  '--user', '0:0',
		  '-e', 'W2CPAY_SCHEMA56_ROOT_CONTROL_SESSION_LIVE_CLIENT=I_UNDERSTAND_THIS_REQUESTS_ONE_DISPOSABLE_LIVE_FIVE_SESSION_ATTESTATION',
		  '--entrypoint', '/go-test/migration.test', $goImage,
		  '-test.count=1', '-test.v', '-test.run', '^TestSchema56RootControlSessionAttestorLiveClientProbe$'
		)
	  ) -Context 'run root-side production channel client against live five-session attestor'
	if ($liveAttestorClientResult.ExitCode -ne 0 -or
		$liveAttestorClientResult.StdOut -notmatch 'SCHEMA56_ROOT_CONTROL_SESSION_LIVE_FIVE_SESSION_CLIENT_OK\|1') {
	  throw "root live five-session client failed: $(Get-BoundedTail ($liveAttestorClientResult.StdErr + "`n" + $liveAttestorClientResult.StdOut))"
	}
	$liveAttestorWaitResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 30 `
	  -AllowedExitCodes (0..255) -Arguments @('wait', $migratorLiveAttestorServer) `
	  -Context 'wait for live five-session control-session attestor to drain'
	$migratorLiveAttestorStarted = $false
	$liveAttestorServerLogs = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 30 `
	  -AllowedExitCodes (0..255) -Arguments @('logs', '--tail', '200', $migratorLiveAttestorServer) `
	  -Context 'read bounded live five-session control-session attestor logs'
	if ($liveAttestorWaitResult.ExitCode -ne 0 -or $liveAttestorWaitResult.StdOut.Trim() -ne '0' -or
		$liveAttestorServerLogs.StdOut -notmatch 'SCHEMA56_MIGRATION_CONTROL_SESSION_LIVE_SOCKET_READY\|1' -or
		$liveAttestorServerLogs.StdOut -notmatch 'SCHEMA56_MIGRATION_CONTROL_SESSION_LIVE_FIVE_SESSION_SERVER_OK\|1') {
	  throw "live five-session attestor server failed: $(Get-BoundedTail ($liveAttestorServerLogs.StdErr + "`n" + $liveAttestorServerLogs.StdOut))"
	}
	$liveAttestorCleanMarker = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 30 `
	  -AllowedExitCodes (0..255) -Arguments @(
		'exec', '-e', "PGPASSWORD=$adminPassword", $postgres, 'psql', '-X', '-A', '-t',
		'-v', 'ON_ERROR_STOP=1', '-U', 'postgres', '-d', $migratorProbeDatabase,
		'-c', "SELECT version::text || '|' || dirty::text FROM public.schema_migrations"
	  ) -Context 'prove live five-session attestation preserved clean55 marker'
	if ($liveAttestorCleanMarker.ExitCode -ne 0 -or $liveAttestorCleanMarker.StdOut.Trim() -ne '55|false') {
	  throw "live five-session attestation changed clean55 marker: $($liveAttestorCleanMarker.StdOut.Trim())"
	}
	$liveMigrationRoleCleanupSQL = "ALTER TABLE public.schema_migrations OWNER TO postgres; ALTER DATABASE $migratorProbeDatabase OWNER TO postgres; DROP ROLE w2cpay_owner;"
	$liveMigrationRoleCleanup = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 30 `
	  -AllowedExitCodes (0..255) -Arguments @(
		'exec', '-e', "PGPASSWORD=$adminPassword", $postgres, 'psql', '-X', '-A', '-t',
		'-v', 'ON_ERROR_STOP=1', '-U', 'postgres', '-d', $migratorProbeDatabase,
		'-c', $liveMigrationRoleCleanupSQL
	  ) -Context 'remove disposable live five-session migration owner'
	if ($liveMigrationRoleCleanup.ExitCode -ne 0) {
	  throw "live control-session migration role cleanup failed: $(Get-BoundedTail ($liveMigrationRoleCleanup.StdErr + "`n" + $liveMigrationRoleCleanup.StdOut))"
	}
	[void]$script:outputs.Add('SCHEMA56_MIGRATION_CONTROL_SESSION_LIVE_SOCKET_READY|1')
	[void]$script:outputs.Add('SCHEMA56_ROOT_CONTROL_SESSION_LIVE_FIVE_SESSION_CLIENT_OK|1')
	[void]$script:outputs.Add('SCHEMA56_MIGRATION_CONTROL_SESSION_LIVE_FIVE_SESSION_SERVER_OK|1')
	[void]$script:outputs.Add('SCHEMA56_MIGRATION_CONTROL_SESSION_LIVE_CLEAN55_PG16_OK|1')

	$liveEffectsVolumeOwnerResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 30 `
	  -AllowedExitCodes (0..255) -Arguments (
		@('run', '--rm', '--pull=never', '--name', $migratorLiveEffectsVolumeOwner) + $labels + @(
		  '--network', 'none', '--read-only', '--cap-drop', 'ALL', '--cap-add', 'CHOWN',
		  '--security-opt', 'no-new-privileges', '--pids-limit', '16',
		  '--memory', '64m', '--memory-swap', '64m', '--cpus', '0.5',
		  '--mount', "type=volume,src=$hostSocketVolume,dst=/run/w2cpay",
		  '--user', '0:0', '--entrypoint', 'sh', $goImage,
		  '-euc', 'chmod 0700 /run/w2cpay && chown 65532:65532 /run/w2cpay'
		)
	  ) -Context 'assign live host-agent effects socket volume to UID 65532'
	if ($liveEffectsVolumeOwnerResult.ExitCode -ne 0) {
	  throw "live host-agent effects volume ownership failed: $(Get-BoundedTail ($liveEffectsVolumeOwnerResult.StdErr + "`n" + $liveEffectsVolumeOwnerResult.StdOut))"
	}
	$liveEffectsRoleSQL = "CREATE ROLE w2cpay_owner LOGIN SUPERUSER PASSWORD '$liveMigrationRolePassword'; CREATE ROLE w2cpay_s56_live_host_a LOGIN PASSWORD 'old-live-host-a-$($run.RunId)'; CREATE ROLE w2cpay_s56_live_host_b LOGIN PASSWORD 'old-live-host-b-$($run.RunId)'; ALTER DATABASE $migratorProbeDatabase OWNER TO w2cpay_owner; ALTER TABLE public.schema_migrations OWNER TO w2cpay_owner;"
	$liveEffectsRoleResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 30 `
	  -AllowedExitCodes (0..255) -Arguments @(
		'exec', '-e', "PGPASSWORD=$adminPassword", $postgres, 'psql', '-X', '-A', '-t',
		'-v', 'ON_ERROR_STOP=1', '-U', 'postgres', '-d', $migratorProbeDatabase,
		'-c', $liveEffectsRoleSQL
	  ) -Context 'provision live root host-agent effects roles'
	if ($liveEffectsRoleResult.ExitCode -ne 0) {
	  throw "live host-agent effects role provisioning failed: $(Get-BoundedTail ($liveEffectsRoleResult.StdErr + "`n" + $liveEffectsRoleResult.StdOut))"
	}
	$liveEffectsTargetURL = "postgres://w2cpay_owner:${liveMigrationRolePassword}@${postgres}:5432/${migratorProbeDatabase}?connect_timeout=5&sslmode=verify-full&sslrootcert=/controller-db-tls/server.crt&target_session_attrs=read-write"
	$liveEffectsServerArguments = @(
	  'run', '-d', '--pull=never', '--name', $migratorLiveEffectsServer
	) + $labels + @(
	  '--network', $network, '--read-only', '--cap-drop', 'ALL',
	  '--security-opt', 'no-new-privileges', '--pids-limit', '128',
	  '--memory', '512m', '--memory-swap', '512m', '--cpus', '1', '--stop-timeout', '10',
	  '--tmpfs', '/tmp:rw,exec,nosuid,nodev,size=134217728',
	  '--mount', "type=volume,src=$goTestVolume,dst=/go-test,readonly",
	  '--mount', "type=volume,src=$tlsVolume,dst=/controller-db-tls,readonly",
	  '--mount', "type=volume,src=$hostSocketVolume,dst=/run/w2cpay",
	  '--mount', "type=volume,src=$migratorRuntimeFailStopSecretsVolume,dst=/run/secrets,readonly",
	  '--mount', "type=volume,src=$migratorProcessDeathRequestVolume,dst=/run/schema56-process-death-request,readonly",
	  '--user', '65532:65532',
	  '-e', "W2CPAY_SCHEMA56_LIVE_CONTROL_SESSION_TARGET_DATABASE_URL=$liveEffectsTargetURL",
	  '-e', "W2CPAY_SCHEMA56_LIVE_CONTROL_SESSION_TARGET_DATABASE_NAME=$migratorProbeDatabase",
	  '-e', "W2CPAY_SCHEMA56_LIVE_CONTROL_SESSION_TARGET_DATABASE_OID=$liveTargetOID",
	  '-e', 'W2CPAY_SCHEMA56_LIVE_HOST_AGENT_EFFECTS=I_UNDERSTAND_THIS_RUNS_DISPOSABLE_ROOT_HOST_AGENT_CREDENTIAL_HBA_PASSWORD_NULL_EFFECTS',
	  '-e', 'W2CPAY_SCHEMA56_LIVE_HOST_AGENT_DEFER_COMPLETION=I_UNDERSTAND_THIS_HOLDS_THE_LIVE_FIVE_SESSION_SCOPE_FOR_REMOTE_RELEASE_CHANGE',
	  '-e', 'W2CPAY_SCHEMA56_MIGRATION_COMMAND_DATABASE_URL_FILE=/run/secrets/schema56_target_database_url',
	  '-e', 'W2CPAY_SCHEMA56_MIGRATION_COMMAND_APPROVAL_FILE=/run/secrets/schema56_migration_approval',
	  '-e', 'W2CPAY_SCHEMA56_MIGRATION_MANIFEST_FILE=/run/secrets/schema56_migration_manifest',
	  '-e', 'W2CPAY_SCHEMA56_EXTERNAL_AUTHORIZATION_RUNTIME_DATABASE_URL_FILE=/run/secrets/schema56_external_authorization_database_url',
	  '-e', 'W2CPAY_SCHEMA56_EXTERNAL_AUTHORIZATION_CONSUMER_PRINCIPAL_SHA256_FILE=/run/secrets/schema56_external_authorization_consumer_principal_sha256',
	  '-e', 'W2CPAY_SCHEMA56_EXTERNAL_AUTHORITY_SHA256_FILE=/run/secrets/schema56_external_authority_sha256',
	  '-e', 'W2CPAY_SCHEMA56_CONTROLLER_REMOTE_MANIFEST_FILE=/run/secrets/schema56_controller_remote_manifest',
	  '-e', 'W2CPAY_SCHEMA56_CONTROLLER_REMOTE_SERVER_CA_FILE=/run/secrets/schema56_controller_remote_server_ca',
	  '-e', 'W2CPAY_SCHEMA56_CONTROLLER_REMOTE_CLIENT_CERTIFICATE_FILE=/run/secrets/schema56_controller_remote_client_certificate',
	  '-e', 'W2CPAY_SCHEMA56_CONTROLLER_REMOTE_CLIENT_PRIVATE_KEY_FILE=/run/secrets/schema56_controller_remote_client_private_key',
	  '-e', 'W2CPAY_SCHEMA56_CONTROLLER_REMOTE_SERVER_LEAF_SPKI_SHA256_FILE=/run/secrets/schema56_controller_remote_server_leaf_spki_sha256',
	  '--entrypoint', '/go-test/schema56-controller-command-fixture', $goImage,
	  'control-session-live-socket-exec', '/go-test/migration.test'
	)
	Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 30 `
	  -Arguments $liveEffectsServerArguments `
	  -Context 'start UID 65532 five-session server for live root host-agent effects' | Out-Null
	$migratorLiveEffectsStarted = $true

	$hostAgentSecretResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 60 `
	  -AllowedExitCodes (0..255) -Arguments (
		@('run', '--rm', '--pull=never', '--name', $hostAgentSecretsInit) + $labels + @(
		  '--network', $network, '--read-only', '--cap-drop', 'ALL', '--cap-add', 'CHOWN',
		  '--cap-add', 'DAC_OVERRIDE', '--cap-add', 'FOWNER',
		  '--security-opt', 'no-new-privileges', '--pids-limit', '64',
		  '--memory', '256m', '--memory-swap', '256m', '--cpus', '1',
		  '--tmpfs', '/tmp:rw,exec,nosuid,nodev,size=134217728',
		  '--mount', "type=volume,src=$goTestVolume,dst=/go-test,readonly",
		  '--mount', "type=volume,src=$tlsVolume,dst=/controller-db-tls,readonly",
		  '--mount', "type=volume,src=$hostAgentSecretsVolume,dst=/run/host-agent-secrets",
		  '--mount', "type=volume,src=$hostSocketVolume,dst=/run/w2cpay",
		  '--mount', "type=volume,src=$pgVolume,dst=/var/lib/postgresql/data",
		  '--user', '0:0',
		  '-e', 'W2CPAY_SCHEMA56_LIVE_HOST_AGENT_EFFECTS=I_UNDERSTAND_THIS_RUNS_DISPOSABLE_ROOT_HOST_AGENT_CREDENTIAL_HBA_PASSWORD_NULL_EFFECTS',
		  '-e', 'W2CPAY_SCHEMA56_LIVE_HOST_AGENT_DEFER_COMPLETION=I_UNDERSTAND_THIS_HOLDS_THE_LIVE_FIVE_SESSION_SCOPE_FOR_REMOTE_RELEASE_CHANGE',
		  '-e', "W2CPAY_SCHEMA56_FIXTURE_POSTGRES_HOST=$postgres",
		  '-e', "W2CPAY_SCHEMA56_FIXTURE_POSTGRES_PASSWORD=$adminPassword",
		  '--entrypoint', '/go-test/migration.test', $goImage,
		  '-test.count=1', '-test.v', '-test.run', '^TestSchema56PrepareLiveHostAgentEffectsFixture$'
		)
	  ) -Context 'pre-close HBA and create protected live root host-agent inputs'
	if ($hostAgentSecretResult.ExitCode -ne 0 -or
		$hostAgentSecretResult.StdOut -notmatch 'SCHEMA56_LIVE_HOST_AGENT_EFFECTS_SECRETS_HBA_READY\|1') {
	  throw "host-agent command secret fixture failed: $(Get-BoundedTail ($hostAgentSecretResult.StdErr + "`n" + $hostAgentSecretResult.StdOut))"
	}
	[void]$script:outputs.Add('SCHEMA56_LIVE_HOST_AGENT_EFFECTS_SECRETS_HBA_READY|1')
	[void]$script:outputs.Add('SCHEMA56_HOST_AGENT_COMMAND_SECRETS_READY|1')

	$hostAgentArguments = @(
	  'run', '-d', '--pull=never', '--name', $hostAgentCommand
	) + $labels + @(
	  '--network', $network, '--read-only', '--cap-drop', 'ALL', '--cap-add', 'CHOWN',
	  '--cap-add', 'DAC_OVERRIDE', '--cap-add', 'FOWNER',
	  '--security-opt', 'no-new-privileges', '--pids-limit', '128',
	  '--memory', '512m', '--memory-swap', '512m', '--cpus', '1', '--stop-timeout', '35',
	  '--tmpfs', '/tmp:rw,noexec,nosuid,nodev,size=67108864',
	  '--mount', "type=volume,src=$goTestVolume,dst=/go-test,readonly",
	  '--mount', "type=volume,src=$hostAgentSecretsVolume,dst=/run/secrets,readonly",
	  '--mount', "type=volume,src=$hostSocketVolume,dst=/run/w2cpay",
	  '--mount', "type=volume,src=$pgVolume,dst=/var/lib/postgresql/data",
	  '--user', '0:0', '--entrypoint', '/go-test/schema56-controller-command-fixture',
	  $goImage, 'socket-exec', '/go-test/schema56-host-agent-candidate'
	)
	Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 60 `
	  -Arguments $hostAgentArguments -Context 'start independent root Schema56 host-agent command container' | Out-Null
	$hostAgentStarted = $true

	$hostPeerReady = $false
	$hostPeerResult = $null
	foreach ($attempt in 1..60) {
	  $hostPeerResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 20 `
		-AllowedExitCodes (0..255) -Arguments (
		  @('run', '--rm', '--pull=never', '--name', $hostAgentPeerProbe) + $labels + @(
			'--network', 'none', '--read-only', '--cap-drop', 'ALL',
			'--security-opt', 'no-new-privileges', '--pids-limit', '64',
			'--memory', '256m', '--memory-swap', '256m', '--cpus', '1',
			'--tmpfs', '/tmp:rw,exec,nosuid,nodev,size=134217728',
			'--mount', "type=volume,src=$goTestVolume,dst=/go-test,readonly",
			'--mount', "type=volume,src=$hostSocketVolume,dst=/run/w2cpay",
			'--user', '65532:65532',
			'-e', 'W2CPAY_SCHEMA56_PROBE_HOST_AGENT_COMMAND_PEER_UID=I_UNDERSTAND_THIS_SENDS_ONE_NON_MUTATING_REFUSAL_PROBE',
			'--entrypoint', '/go-test/migration.test', $goImage,
			'-test.count=1', '-test.v', '-test.run', '^TestSchema56HostAgentCommandPeerUIDRefusalProbe$'
		  )
		) -Context 'probe independent Schema56 host-agent command Unix peer UID boundary'
	  if ($hostPeerResult.ExitCode -eq 0 -and
		  $hostPeerResult.StdOut -match 'SCHEMA56_HOST_AGENT_COMMAND_PEER_UID_REFUSAL_OK\|1') {
		$hostPeerReady = $true
		break
	  }
	  Start-Sleep -Milliseconds 250
	}
	if (-not $hostPeerReady) {
	  throw "independent host-agent command peer-UID probe failed: $(Get-BoundedTail ($hostPeerResult.StdErr + "`n" + $hostPeerResult.StdOut))"
	}
	[void]$script:outputs.Add('SCHEMA56_HOST_AGENT_COMMAND_SOCKET_ACTIVATION_READY|1')
	[void]$script:outputs.Add('SCHEMA56_HOST_AGENT_COMMAND_PEER_UID_REFUSAL_OK|1')

	$liveEffectsClientResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 100 `
	  -AllowedExitCodes (0..255) -Arguments (
		@('run', '--rm', '--pull=never', '--name', $migratorLiveEffectsClient) + $labels + @(
		  '--network', $network, '--read-only', '--cap-drop', 'ALL',
		  '--security-opt', 'no-new-privileges', '--pids-limit', '64',
		  '--memory', '256m', '--memory-swap', '256m', '--cpus', '1',
		  '--tmpfs', '/tmp:rw,noexec,nosuid,nodev,size=67108864',
		  '--mount', "type=volume,src=$goTestVolume,dst=/go-test,readonly",
		  '--mount', "type=volume,src=$tlsVolume,dst=/controller-db-tls,readonly",
		  '--mount', "type=volume,src=$hostSocketVolume,dst=/run/w2cpay",
		  '--user', '65532:65532',
		  '-e', 'W2CPAY_SCHEMA56_LIVE_HOST_AGENT_EFFECTS=I_UNDERSTAND_THIS_RUNS_DISPOSABLE_ROOT_HOST_AGENT_CREDENTIAL_HBA_PASSWORD_NULL_EFFECTS',
		  '-e', 'W2CPAY_SCHEMA56_LIVE_HOST_AGENT_DEFER_COMPLETION=I_UNDERSTAND_THIS_HOLDS_THE_LIVE_FIVE_SESSION_SCOPE_FOR_REMOTE_RELEASE_CHANGE',
		  '-e', "W2CPAY_SCHEMA56_LIVE_CONTROL_SESSION_TARGET_DATABASE_URL=$liveEffectsTargetURL",
		  '--entrypoint', '/go-test/migration.test', $goImage,
		  '-test.count=1', '-test.v', '-test.run', '^TestSchema56ControllerLiveHostAgentEffectsProbe$'
		)
	  ) -Context 'run UID 65532 client through live root host-agent credential HBA password-null effects'
	if ($liveEffectsClientResult.ExitCode -ne 0 -or
		$liveEffectsClientResult.StdOut -notmatch 'SCHEMA56_ROOT_HOST_AGENT_LIVE_CREDENTIAL_FENCE_PG16_OK\|1' -or
		$liveEffectsClientResult.StdOut -notmatch 'SCHEMA56_ROOT_HOST_AGENT_LIVE_HBA_RELOAD_FIVE_SESSION_OK\|1' -or
		$liveEffectsClientResult.StdOut -notmatch 'SCHEMA56_ROOT_HOST_AGENT_LIVE_PASSWORD_NULL_ATTESTATION_PG16_OK\|1' -or
		$liveEffectsClientResult.StdOut -notmatch 'SCHEMA56_VALIDATED_TEST_BUILT_ROLE_ACL_RECEIPT_EXACT_HANDOFF_OK\|1' -or
		$liveEffectsClientResult.StdOut -notmatch 'SCHEMA56_PROTOCOL_ROOT_LIVE_EFFECTS_NORMAL_RELEASE_OK\|1' -or
		$liveEffectsClientResult.StdOut -notmatch 'SCHEMA56_ROOT_HOST_AGENT_LIVE_EFFECTS_CHAIN_OK\|1') {
	  throw "live root host-agent effects client failed: $(Get-BoundedTail ($liveEffectsClientResult.StdErr + "`n" + $liveEffectsClientResult.StdOut))"
	}
	$liveEffectsRearmSQL = "ALTER ROLE w2cpay_owner LOGIN PASSWORD '$liveMigrationRolePassword'; ALTER ROLE w2cpay_s56_live_host_a LOGIN PASSWORD 'remote-live-host-a-$($run.RunId)'; ALTER ROLE w2cpay_s56_live_host_b LOGIN PASSWORD 'remote-live-host-b-$($run.RunId)';"
	$liveEffectsRearm = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 30 `
	  -AllowedExitCodes (0..255) -Arguments @(
		'exec', '-e', "PGPASSWORD=$adminPassword", $postgres, 'psql', '-X', '-A', '-t',
		'-v', 'ON_ERROR_STOP=1', '-U', 'postgres', '-d', $migratorProbeDatabase,
		'-c', $liveEffectsRearmSQL
	  ) -Context 'rearm disposable roles for actual controller coordinator normal release'
	if ($liveEffectsRearm.ExitCode -ne 0) {
	  throw "live host-agent effects role rearm failed: $(Get-BoundedTail ($liveEffectsRearm.StdErr + "`n" + $liveEffectsRearm.StdOut))"
	}
	foreach ($marker in @(
	  'SCHEMA56_ROOT_HOST_AGENT_LIVE_CREDENTIAL_FENCE_PG16_OK|1',
	  'SCHEMA56_ROOT_HOST_AGENT_LIVE_HBA_RELOAD_FIVE_SESSION_OK|1',
	  'SCHEMA56_ROOT_HOST_AGENT_LIVE_PASSWORD_NULL_ATTESTATION_PG16_OK|1',
	  'SCHEMA56_VALIDATED_TEST_BUILT_ROLE_ACL_RECEIPT_EXACT_HANDOFF_OK|1',
	  'SCHEMA56_PROTOCOL_ROOT_LIVE_EFFECTS_NORMAL_RELEASE_OK|1',
	  'SCHEMA56_ROOT_HOST_AGENT_LIVE_EFFECTS_CHAIN_OK|1'
	)) { [void]$script:outputs.Add($marker) }

	Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 60 -Arguments (
	  @('run', '-d', '--pull=never', '--name', $coordinatorPostgres) + $labels + @(
		'--network', $network,
		'--mount', "type=bind,src=$root,dst=/workspace,readonly",
		'--mount', "type=volume,src=$coordinatorPgVolume,dst=/var/lib/postgresql/data",
		'--mount', "type=volume,src=$coordinatorTLSVolume,dst=/controller-db-tls,readonly",
		'--pids-limit', '256', '--memory', '1g', '--memory-swap', '1g', '--cpus', '2',
		'-e', "POSTGRES_DB=$coordinatorDatabaseName", '-e', 'POSTGRES_USER=postgres',
		'-e', "POSTGRES_PASSWORD=$coordinatorAdminPassword", $postgresImage,
		'postgres', '-c', 'synchronous_commit=on', '-c', 'fsync=on',
		'-c', 'full_page_writes=on', '-c', 'max_prepared_transactions=0',
		'-c', 'ssl=on', '-c', 'ssl_min_protocol_version=TLSv1.3',
		'-c', 'ssl_max_protocol_version=TLSv1.3',
		'-c', 'ssl_cert_file=/controller-db-tls/server.crt',
		'-c', 'ssl_key_file=/controller-db-tls/server.key'
	  )
	) -Context 'start isolated Schema56 host-coordinator PostgreSQL fixture' | Out-Null
	$coordinatorPostgresStarted = $true
	Wait-CoordinatorPostgres -Context 'probe initialized Schema56 host-coordinator PostgreSQL'

	foreach ($coordinatorProvisioning in @(
		@{
		  File = '/workspace/db/provision-schema56-controller-journal.sql'
		  Marker = 'SCHEMA56_CONTROLLER_JOURNAL_PROVISIONED\|ROLES=3\|TABLES=1\|FUNCTIONS=3\|LOGIN_CREATED=0'
		},
		@{
		  File = '/workspace/db/provision-schema56-controller-session-ledger.sql'
		  Marker = 'SCHEMA56_CONTROLLER_SESSION_LEDGER_PROVISIONED\|TABLES=2\|FUNCTIONS=10\|LOGIN_CREATED=0'
		},
		@{
		  File = '/workspace/db/provision-schema56-controller-host-coordinator.sql'
		  Marker = 'SCHEMA56_CONTROLLER_HOST_COORDINATOR_PROVISIONED\|TABLES=1\|FUNCTIONS=8\|LOGIN_CREATED=0'
		}
	)) {
	  $coordinatorProvisionResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 120 `
		-AllowedExitCodes (0..255) -Arguments @(
		  'exec', '-e', "PGPASSWORD=$coordinatorAdminPassword", $coordinatorPostgres,
		  'psql', '-X', '-A', '-t', '-v', 'ON_ERROR_STOP=1', '-U', 'postgres',
		  '-d', $coordinatorDatabaseName, '-f', $coordinatorProvisioning.File
		) -Context "provision isolated host-coordinator store $($coordinatorProvisioning.File)"
	  if ($coordinatorProvisionResult.ExitCode -ne 0 -or
		  $coordinatorProvisionResult.StdOut -notmatch $coordinatorProvisioning.Marker) {
		throw "isolated host-coordinator provisioning failed: $(Get-BoundedTail ($coordinatorProvisionResult.StdErr + "`n" + $coordinatorProvisionResult.StdOut))"
	  }
	}
	$coordinatorLoginResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 120 `
	  -AllowedExitCodes (0..255) -Arguments @(
		'exec', '-e', "PGPASSWORD=$coordinatorAdminPassword",
		'-e', "W2CPAY_SCHEMA56_CONTROLLER_RUNTIME_PASSWORD=$coordinatorRuntimePassword",
		$coordinatorPostgres, 'psql', '-X', '-A', '-t', '-v', 'ON_ERROR_STOP=1',
		'-U', 'postgres', '-d', $coordinatorDatabaseName,
		'-f', '/workspace/db/provision-schema56-controller-runtime-login.sql'
	  ) -Context 'provision isolated host-coordinator runtime LOGIN'
	if ($coordinatorLoginResult.ExitCode -ne 0 -or $coordinatorLoginResult.StdOut -notmatch
		'SCHEMA56_CONTROLLER_RUNTIME_LOGIN_ACTIVE\|LOGIN=1\|MEMBERSHIP=1\|OWNER_LOGIN=0\|SCRAM=1\|CONNECTION_LIMIT=1') {
	  throw "isolated host-coordinator runtime LOGIN failed: $(Get-BoundedTail ($coordinatorLoginResult.StdErr + "`n" + $coordinatorLoginResult.StdOut))"
	}
	[void]$script:outputs.Add('SCHEMA56_HOST_COORDINATOR_ISOLATED_PG16_RUNTIME_READY|1')

	$hostCoordinatorWaitScript = @'
set -eu
while [ ! -f /run/secrets/.ready ]; do
  sleep 0.1
done
exec /go-test/schema56-host-coordinator-candidate
'@
	$hostCoordinatorArguments = @(
	  'run', '-d', '--pull=never', '--name', $hostCoordinatorCommand
	) + $labels + @(
	  '--network', $network, '--network-alias', 'schema56-host-coordinator.test',
	  '--read-only', '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges',
	  '--pids-limit', '128', '--memory', '512m', '--memory-swap', '512m', '--cpus', '1',
	  '--stop-timeout', '35', '--tmpfs', '/tmp:rw,noexec,nosuid,nodev,size=67108864',
	  '--mount', "type=volume,src=$goTestVolume,dst=/go-test,readonly",
	  '--mount', "type=volume,src=$hostCoordinatorSecretsVolume,dst=/run/secrets,readonly",
	  '--mount', "type=volume,src=$hostSocketVolume,dst=/run/w2cpay",
	  '--user', '65532:65532',
	  '-e', 'W2CPAY_SCHEMA56_CONTROLLER_MANIFEST_FILE=/run/secrets/schema56_controller_manifest',
	  '-e', 'W2CPAY_SCHEMA56_CONTROLLER_DATABASE_URL_FILE=/run/secrets/schema56_controller_database_url',
	  '-e', 'W2CPAY_SCHEMA56_CONTROLLER_DATABASE_CA_FILE=/run/secrets/schema56_controller_database_ca',
	  '-e', 'W2CPAY_SCHEMA56_CONTROLLER_SERVER_CERTIFICATE_FILE=/run/secrets/schema56_controller_server_certificate',
	  '-e', 'W2CPAY_SCHEMA56_CONTROLLER_SERVER_PRIVATE_KEY_FILE=/run/secrets/schema56_controller_server_private_key',
	  '-e', 'W2CPAY_SCHEMA56_CONTROLLER_CLIENT_CA_FILE=/run/secrets/schema56_controller_client_ca',
	  '-e', 'W2CPAY_SCHEMA56_CONTROLLER_CLIENT_LEAF_SPKI_SHA256_FILE=/run/secrets/schema56_controller_client_leaf_spki_sha256',
	  '-e', 'W2CPAY_SCHEMA56_CONTROLLER_EXTERNAL_AUTHORITY_SHA256_FILE=/run/secrets/schema56_controller_external_authority_sha256',
	  '--entrypoint', 'sh', $goImage, '-euc', $hostCoordinatorWaitScript
	)
	Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 60 `
	  -Arguments $hostCoordinatorArguments -Context 'start independent Schema56 host-coordinator command container' | Out-Null
	$hostCoordinatorStarted = $true
	$hostCoordinatorInspect = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 30 `
	  -AllowedExitCodes (0..255) -Arguments @(
		'inspect', '--format', '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}', $hostCoordinatorCommand
	  ) -Context 'read independent Schema56 host-coordinator command address'
	$hostCoordinatorIP = $hostCoordinatorInspect.StdOut.Trim()
	if ($hostCoordinatorInspect.ExitCode -ne 0 -or $hostCoordinatorIP -notmatch '^[0-9a-fA-F:.]+$') {
	  throw 'independent Schema56 host-coordinator command address is invalid'
	}

	$hostCoordinatorSecretResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 60 `
	  -AllowedExitCodes (0..255) -Arguments (
		@('run', '--rm', '--pull=never', '--name', $hostCoordinatorSecretsInit) + $labels + @(
		  '--network', 'none', '--read-only', '--cap-drop', 'ALL', '--cap-add', 'CHOWN',
		  '--security-opt', 'no-new-privileges', '--pids-limit', '64',
		  '--memory', '256m', '--memory-swap', '256m', '--cpus', '1',
		  '--tmpfs', '/tmp:rw,noexec,nosuid,nodev,size=67108864',
		  '--mount', "type=volume,src=$goTestVolume,dst=/go-test,readonly",
		  '--mount', "type=volume,src=$coordinatorTLSVolume,dst=/controller-db-tls,readonly",
		  '--mount', "type=volume,src=$sharedPKIVolume,dst=/shared-pki,readonly",
		  '--mount', "type=volume,src=$hostCoordinatorSecretsVolume,dst=/run/secrets",
		  '--user', '0:0', '--entrypoint', '/go-test/schema56-controller-command-fixture',
		  $goImage, 'init-coordinator', '/run/secrets', $hostCoordinatorIP, $coordinatorPostgres,
		  $coordinatorDatabaseName, $coordinatorRuntimePassword, '65532'
		)
	  ) -Context 'create protected independent Schema56 host-coordinator command inputs'
	if ($hostCoordinatorSecretResult.ExitCode -ne 0 -or
		$hostCoordinatorSecretResult.StdOut -notmatch 'SCHEMA56_HOST_COORDINATOR_COMMAND_SECRETS_READY\|1') {
	  throw "host-coordinator command secret fixture failed: $(Get-BoundedTail ($hostCoordinatorSecretResult.StdErr + "`n" + $hostCoordinatorSecretResult.StdOut))"
	}
	[void]$script:outputs.Add($hostCoordinatorSecretResult.StdOut.Trim())

	$sharedPairResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 60 `
	  -AllowedExitCodes (0..255) -Arguments (
		@('run', '--rm', '--pull=never', '--name', $sharedPKIVerify) + $labels + @(
		  '--network', 'none', '--read-only', '--cap-drop', 'ALL',
		  '--security-opt', 'no-new-privileges', '--pids-limit', '32',
		  '--memory', '128m', '--memory-swap', '128m', '--cpus', '1',
		  '--tmpfs', '/tmp:rw,noexec,nosuid,nodev,size=16777216',
		  '--mount', "type=volume,src=$goTestVolume,dst=/go-test,readonly",
		  '--mount', "type=volume,src=$controllerSecretsVolume,dst=/controller-secrets,readonly",
		  '--mount', "type=volume,src=$hostCoordinatorSecretsVolume,dst=/coordinator-secrets,readonly",
		  '--user', '65532:65532', '--entrypoint', '/go-test/schema56-controller-command-fixture',
		  $goImage, 'verify-pair', '/controller-secrets', '/coordinator-secrets'
		)
	  ) -Context 'verify exact shared controller-to-coordinator PKI bindings'
	if ($sharedPairResult.ExitCode -ne 0 -or
		$sharedPairResult.StdOut -notmatch 'SCHEMA56_CONTROLLER_COORDINATOR_SHARED_PKI_BINDINGS_OK\|1') {
	  throw "shared controller/coordinator PKI binding verification failed: $(Get-BoundedTail ($sharedPairResult.StdErr + "`n" + $sharedPairResult.StdOut))"
	}
	[void]$script:outputs.Add('SCHEMA56_CONTROLLER_COORDINATOR_SHARED_PKI_BINDINGS_OK|1')

	$hostCoordinatorReady = $false
	$hostCoordinatorProbeResult = $null
	foreach ($attempt in 1..60) {
	  $hostCoordinatorProbeResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 20 `
		-AllowedExitCodes (0..255) -Arguments (
		  @('run', '--rm', '--pull=never', '--name', $hostCoordinatorProbe) + $labels + @(
			'--network', $network, '--read-only', '--cap-drop', 'ALL',
			'--security-opt', 'no-new-privileges', '--pids-limit', '32',
			'--memory', '128m', '--memory-swap', '128m', '--cpus', '1',
			'--mount', "type=volume,src=$goTestVolume,dst=/go-test,readonly",
			'--mount', "type=volume,src=$hostCoordinatorSecretsVolume,dst=/run/secrets,readonly",
			'--user', '65532:65532', '--entrypoint', '/go-test/schema56-controller-command-fixture',
			$goImage, 'probe-coordinator', '/run/secrets', 'schema56-host-coordinator.test:9444'
		  )
		) -Context 'probe independent Schema56 host-coordinator command mTLS readiness'
	  if ($hostCoordinatorProbeResult.ExitCode -eq 0 -and
		  $hostCoordinatorProbeResult.StdOut -match 'SCHEMA56_HOST_COORDINATOR_COMMAND_MTLS_READY\|1') {
		$hostCoordinatorReady = $true
		break
	  }
	  Start-Sleep -Milliseconds 250
	}
	if (-not $hostCoordinatorReady) {
	  throw "independent host-coordinator command did not become mTLS-ready: $(Get-BoundedTail ($hostCoordinatorProbeResult.StdErr + "`n" + $hostCoordinatorProbeResult.StdOut))"
	}
	[void]$script:outputs.Add($hostCoordinatorProbeResult.StdOut.Trim())

	$simultaneousControllerArguments = @(
	  'run', '-d', '--pull=never', '--name', $simultaneousControllerCommand
	) + $labels + @(
	  '--network', $network, '--network-alias', 'schema56-controller.test',
	  '--read-only', '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges',
	  '--pids-limit', '128', '--memory', '512m', '--memory-swap', '512m', '--cpus', '1',
	  '--stop-timeout', '35', '--tmpfs', '/tmp:rw,noexec,nosuid,nodev,size=67108864',
	  '--mount', "type=volume,src=$goTestVolume,dst=/go-test,readonly",
	  '--mount', "type=volume,src=$simultaneousControllerSecretsVolume,dst=/run/secrets,readonly",
	  '--user', '65532:65532',
	  '-e', 'W2CPAY_SCHEMA56_CONTROLLER_MANIFEST_FILE=/run/secrets/schema56_controller_manifest',
	  '-e', 'W2CPAY_SCHEMA56_CONTROLLER_DATABASE_URL_FILE=/run/secrets/schema56_controller_database_url',
	  '-e', 'W2CPAY_SCHEMA56_CONTROLLER_DATABASE_CA_FILE=/run/secrets/schema56_controller_database_ca',
	  '-e', 'W2CPAY_SCHEMA56_CONTROLLER_SERVER_CERTIFICATE_FILE=/run/secrets/schema56_controller_server_certificate',
	  '-e', 'W2CPAY_SCHEMA56_CONTROLLER_SERVER_PRIVATE_KEY_FILE=/run/secrets/schema56_controller_server_private_key',
	  '-e', 'W2CPAY_SCHEMA56_CONTROLLER_CLIENT_CA_FILE=/run/secrets/schema56_controller_client_ca',
	  '-e', 'W2CPAY_SCHEMA56_CONTROLLER_CLIENT_LEAF_SPKI_SHA256_FILE=/run/secrets/schema56_controller_client_leaf_spki_sha256',
	  '-e', 'W2CPAY_SCHEMA56_CONTROLLER_EXTERNAL_AUTHORITY_SHA256_FILE=/run/secrets/schema56_controller_external_authority_sha256',
	  '-e', 'W2CPAY_SCHEMA56_CONTROLLER_REMOTE_MANIFEST_FILE=/run/secrets/schema56_controller_remote_manifest',
	  '-e', 'W2CPAY_SCHEMA56_CONTROLLER_REMOTE_SERVER_CA_FILE=/run/secrets/schema56_controller_remote_server_ca',
	  '-e', 'W2CPAY_SCHEMA56_CONTROLLER_REMOTE_CLIENT_CERTIFICATE_FILE=/run/secrets/schema56_controller_remote_client_certificate',
	  '-e', 'W2CPAY_SCHEMA56_CONTROLLER_REMOTE_CLIENT_PRIVATE_KEY_FILE=/run/secrets/schema56_controller_remote_client_private_key',
	  '-e', 'W2CPAY_SCHEMA56_CONTROLLER_REMOTE_SERVER_LEAF_SPKI_SHA256_FILE=/run/secrets/schema56_controller_remote_server_leaf_spki_sha256',
	  '--entrypoint', 'sh', $goImage, '-euc', $controllerWaitScript
	)
	Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 60 `
	  -Arguments $simultaneousControllerArguments `
	  -Context 'start fresh actual controller beside isolated host-coordinator' | Out-Null
	$simultaneousControllerStarted = $true
	$simultaneousControllerInspect = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 30 `
	  -AllowedExitCodes (0..255) -Arguments @(
		'inspect', '--format', '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}',
		$simultaneousControllerCommand
	  ) -Context 'read fresh simultaneous controller address'
	$simultaneousControllerIP = $simultaneousControllerInspect.StdOut.Trim()
	if ($simultaneousControllerInspect.ExitCode -ne 0 -or
		$simultaneousControllerIP -notmatch '^[0-9a-fA-F:.]+$') {
	  throw 'fresh simultaneous controller address is invalid'
	}
	$simultaneousControllerSecretResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 60 `
	  -AllowedExitCodes (0..255) -Arguments (
		@('run', '--rm', '--pull=never', '--name', $simultaneousControllerSecretsInit) + $labels + @(
		  '--network', 'none', '--read-only', '--cap-drop', 'ALL', '--cap-add', 'CHOWN',
		  '--security-opt', 'no-new-privileges', '--pids-limit', '64',
		  '--memory', '256m', '--memory-swap', '256m', '--cpus', '1',
		  '--tmpfs', '/tmp:rw,noexec,nosuid,nodev,size=67108864',
		  '--mount', "type=volume,src=$goTestVolume,dst=/go-test,readonly",
		  '--mount', "type=volume,src=$tlsVolume,dst=/controller-db-tls,readonly",
		  '--mount', "type=volume,src=$sharedPKIVolume,dst=/shared-pki,readonly",
		  '--mount', "type=volume,src=$simultaneousControllerSecretsVolume,dst=/run/secrets",
		  '--user', '0:0', '--entrypoint', '/go-test/schema56-controller-command-fixture',
		  $goImage, 'init', '/run/secrets', $simultaneousControllerIP, $postgres,
		  $databaseName, $runtimePassword, '65532'
		)
	  ) -Context 'create fresh simultaneous controller protected inputs'
	if ($simultaneousControllerSecretResult.ExitCode -ne 0 -or
		$simultaneousControllerSecretResult.StdOut -notmatch 'SCHEMA56_CONTROLLER_COMMAND_SECRETS_READY\|1') {
	  throw "fresh simultaneous controller secret fixture failed: $(Get-BoundedTail ($simultaneousControllerSecretResult.StdErr + "`n" + $simultaneousControllerSecretResult.StdOut))"
	}
	$simultaneousControllerReady = $false
	$simultaneousControllerProbeResult = $null
	foreach ($attempt in 1..60) {
	  $simultaneousControllerProbeResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 20 `
		-AllowedExitCodes (0..255) -Arguments (
		  @('run', '--rm', '--pull=never', '--name', $simultaneousControllerProbe) + $labels + @(
			'--network', $network, '--read-only', '--cap-drop', 'ALL',
			'--security-opt', 'no-new-privileges', '--pids-limit', '32',
			'--memory', '128m', '--memory-swap', '128m', '--cpus', '1',
			'--mount', "type=volume,src=$goTestVolume,dst=/go-test,readonly",
			'--mount', "type=volume,src=$simultaneousControllerSecretsVolume,dst=/run/secrets,readonly",
			'--user', '65532:65532', '--entrypoint', '/go-test/schema56-controller-command-fixture',
			$goImage, 'probe', '/run/secrets', 'schema56-controller.test:9443'
		  )
		) -Context 'probe simultaneous actual controller mTLS readiness'
	  if ($simultaneousControllerProbeResult.ExitCode -eq 0 -and
		  $simultaneousControllerProbeResult.StdOut -match 'SCHEMA56_CONTROLLER_COMMAND_MTLS_READY\|1') {
		$simultaneousControllerReady = $true
		break
	  }
	  Start-Sleep -Milliseconds 250
	}
	if (-not $simultaneousControllerReady) {
	  throw "simultaneous actual controller did not become mTLS-ready: $(Get-BoundedTail ($simultaneousControllerProbeResult.StdErr + "`n" + $simultaneousControllerProbeResult.StdOut))"
	}

	$remoteResolveResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 60 `
	  -AllowedExitCodes (0..255) -Arguments (
		@('run', '--rm', '--pull=never', '--name', $controllerRemoteResolveProbe) + $labels + @(
		  '--network', $network, '--read-only', '--cap-drop', 'ALL',
		  '--security-opt', 'no-new-privileges', '--pids-limit', '64',
		  '--memory', '256m', '--memory-swap', '256m', '--cpus', '1',
		  '--tmpfs', '/tmp:rw,exec,nosuid,nodev,size=134217728',
		  '--mount', "type=volume,src=$goTestVolume,dst=/go-test,readonly",
		  '--mount', "type=volume,src=$simultaneousControllerSecretsVolume,dst=/run/secrets,readonly",
		  '--user', '65532:65532',
		  '-e', 'W2CPAY_SCHEMA56_PROBE_CONTROLLER_REMOTE_RESOLVE=I_UNDERSTAND_THIS_SENDS_ONE_READ_ONLY_NOT_COMMITTED_RESOLVE',
		  '-e', 'W2CPAY_SCHEMA56_CONTROLLER_REMOTE_MANIFEST_FILE=/run/secrets/schema56_controller_remote_manifest',
		  '-e', 'W2CPAY_SCHEMA56_CONTROLLER_REMOTE_SERVER_CA_FILE=/run/secrets/schema56_controller_remote_server_ca',
		  '-e', 'W2CPAY_SCHEMA56_CONTROLLER_REMOTE_CLIENT_CERTIFICATE_FILE=/run/secrets/schema56_controller_remote_client_certificate',
		  '-e', 'W2CPAY_SCHEMA56_CONTROLLER_REMOTE_CLIENT_PRIVATE_KEY_FILE=/run/secrets/schema56_controller_remote_client_private_key',
		  '-e', 'W2CPAY_SCHEMA56_CONTROLLER_REMOTE_SERVER_LEAF_SPKI_SHA256_FILE=/run/secrets/schema56_controller_remote_server_leaf_spki_sha256',
		  '--entrypoint', '/go-test/migration.test', $goImage,
		  '-test.count=1', '-test.v', '-test.run', '^TestSchema56ControllerCommandRemoteResolveProbe$'
		)
	  ) -Context 'send one read-only exact resolve over controller outbound identity to actual coordinator'
	if ($remoteResolveResult.ExitCode -ne 0 -or $remoteResolveResult.StdOut -notmatch
		'SCHEMA56_CONTROLLER_COMMAND_REMOTE_COORDINATOR_RESOLVE_NOT_COMMITTED_OK\|1') {
	  throw "simultaneous controller/coordinator remote resolve failed: $(Get-BoundedTail ($remoteResolveResult.StdErr + "`n" + $remoteResolveResult.StdOut))"
	}
	[void]$script:outputs.Add('SCHEMA56_CONTROLLER_COMMAND_REMOTE_COORDINATOR_RESOLVE_NOT_COMMITTED_OK|1')
	$coordinatorJournalAfterResolve = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 30 `
	  -AllowedExitCodes (0..255) -Arguments @(
		'exec', '-e', "PGPASSWORD=$coordinatorAdminPassword", $coordinatorPostgres,
		'psql', '-X', '-A', '-t', '-v', 'ON_ERROR_STOP=1', '-U', 'postgres',
		'-d', $coordinatorDatabaseName,
		'-c', 'SELECT count(*) FROM w2cpay_schema56_controller.operation_journal_v1'
	  ) -Context 'prove remote NOT_COMMITTED resolve did not create a coordinator journal row'
	if ($coordinatorJournalAfterResolve.ExitCode -ne 0 -or
		$coordinatorJournalAfterResolve.StdOut.Trim() -ne '0') {
	  throw "remote resolve mutated coordinator journal: $($coordinatorJournalAfterResolve.StdOut.Trim())"
	}
	[void]$script:outputs.Add('SCHEMA56_CONTROLLER_COORDINATOR_SIMULTANEOUS_PROCESSES_READ_ONLY_OK|1')
	$failStopSecretOwnerResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 30 `
	  -AllowedExitCodes (0..255) -Arguments (
		@('run', '--rm', '--pull=never', '--name', $controllerFailStopSecretsOwnerInit) + $labels + @(
		  '--network', 'none', '--read-only', '--cap-drop', 'ALL', '--cap-add', 'CHOWN',
		  '--security-opt', 'no-new-privileges', '--pids-limit', '16',
		  '--memory', '64m', '--memory-swap', '64m', '--cpus', '1',
		  '--mount', "type=volume,src=$controllerFailStopSecretsVolume,dst=/run/secrets",
		  '--user', '0:0', '--entrypoint', 'chown', $goImage, '65532:65532', '/run/secrets'
		)
	  ) -Context 'transfer empty controller fail-stop secret volume to UID 65532'
	if ($failStopSecretOwnerResult.ExitCode -ne 0) {
	  throw "controller fail-stop secret volume ownership refused: $($failStopSecretOwnerResult.StdErr.Trim())"
	}
	$failStopSecretResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 60 `
	  -AllowedExitCodes (0..255) -Arguments (
		@('run', '--rm', '--pull=never', '--name', $controllerFailStopSecretsInit) + $labels + @(
		  '--network', 'none', '--read-only', '--cap-drop', 'ALL',
		  '--security-opt', 'no-new-privileges', '--pids-limit', '32',
		  '--memory', '128m', '--memory-swap', '128m', '--cpus', '1',
		  '--tmpfs', '/tmp:rw,noexec,nosuid,nodev,size=16777216',
		  '--mount', "type=volume,src=$goTestVolume,dst=/go-test,readonly",
		  '--mount', "type=volume,src=$simultaneousControllerSecretsVolume,dst=/controller-secrets,readonly",
		  '--mount', "type=volume,src=$controllerFailStopSecretsVolume,dst=/run/secrets",
		  '--user', '65532:65532', '--entrypoint', '/go-test/schema56-controller-command-fixture',
		  $goImage, 'init-controller-probe', '/controller-secrets', '/run/secrets', '65532'
		)
	  ) -Context 'copy controller probe material into exact protected production secret paths'
	if ($failStopSecretResult.ExitCode -ne 0 -or $failStopSecretResult.StdOut -notmatch
		'SCHEMA56_CONTROLLER_FAIL_STOP_PROBE_SECRETS_READY\|1') {
	  throw "controller fail-stop probe secret fixture refused: $(Get-BoundedTail ($failStopSecretResult.StdErr + "`n" + $failStopSecretResult.StdOut))"
	}
	[void]$script:outputs.Add('SCHEMA56_CONTROLLER_FAIL_STOP_PROBE_SECRETS_READY|1')

	$changeFailStopResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 90 `
	  -AllowedExitCodes (0..255) -Arguments (
		@('run', '--rm', '--pull=never', '--name', $controllerFailStopProbe) + $labels + @(
		  '--network', $network, '--read-only', '--cap-drop', 'ALL',
		  '--security-opt', 'no-new-privileges', '--pids-limit', '64',
		  '--memory', '256m', '--memory-swap', '256m', '--cpus', '1',
		  '--tmpfs', '/tmp:rw,exec,nosuid,nodev,size=134217728',
		  '--mount', "type=volume,src=$goTestVolume,dst=/go-test,readonly",
		  '--mount', "type=volume,src=$controllerFailStopSecretsVolume,dst=/run/secrets,readonly",
		  '--user', '65532:65532',
		  '-e', 'W2CPAY_SCHEMA56_PROBE_CONTROLLER_ACQUIRE_FAIL_STOP=I_UNDERSTAND_THIS_CREATES_AND_FAIL_STOPS_ONE_DISPOSABLE_CHANGE_SESSION',
		  '-e', 'W2CPAY_SCHEMA56_CONTROLLER_REMOTE_MANIFEST_FILE=/run/secrets/schema56_controller_remote_manifest',
		  '-e', 'W2CPAY_SCHEMA56_CONTROLLER_REMOTE_SERVER_CA_FILE=/run/secrets/schema56_controller_remote_server_ca',
		  '-e', 'W2CPAY_SCHEMA56_CONTROLLER_REMOTE_CLIENT_CERTIFICATE_FILE=/run/secrets/schema56_controller_remote_client_certificate',
		  '-e', 'W2CPAY_SCHEMA56_CONTROLLER_REMOTE_CLIENT_PRIVATE_KEY_FILE=/run/secrets/schema56_controller_remote_client_private_key',
		  '-e', 'W2CPAY_SCHEMA56_CONTROLLER_REMOTE_SERVER_LEAF_SPKI_SHA256_FILE=/run/secrets/schema56_controller_remote_server_leaf_spki_sha256',
		  '--entrypoint', '/go-test/migration.test', $goImage,
		  '-test.count=1', '-test.v', '-test.run', '^TestSchema56ControllerCommandAcquireFailStopProbe$'
		)
	  ) -Context 'create and explicitly fail-stop one change session through actual controller and coordinator processes'
	if ($changeFailStopResult.ExitCode -ne 0 -or $changeFailStopResult.StdOut -notmatch
		'SCHEMA56_CONTROLLER_COMMAND_CHANGE_ACQUIRE_FAIL_STOP_OK\|1') {
	  $failStopDiagnosticSQL = "SELECT coalesce(string_agg(operation || ':' || state, ',' ORDER BY claimed_at_unix, operation), '<NONE>') FROM w2cpay_schema56_controller.operation_journal_v1; SELECT coalesce(string_agg(session_state, ',' ORDER BY opened_at_unix, session_id), '<NONE>') FROM w2cpay_schema56_controller.session_ledger_v1; SELECT coalesce(string_agg(authority_state, ',' ORDER BY updated_at_unix), '<NONE>') FROM w2cpay_schema56_controller.host_authority_v1"
	  $controllerFailStopDiagnostic = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 30 `
		-AllowedExitCodes (0..255) -Arguments @(
		  'exec', '-e', "PGPASSWORD=$adminPassword", $postgres, 'psql', '-X', '-A', '-t',
		  '-v', 'ON_ERROR_STOP=1', '-U', 'postgres', '-d', $databaseName, '-c', $failStopDiagnosticSQL
		) -Context 'capture bounded controller fail-stop diagnostic state'
	  $coordinatorFailStopDiagnostic = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 30 `
		-AllowedExitCodes (0..255) -Arguments @(
		  'exec', '-e', "PGPASSWORD=$coordinatorAdminPassword", $coordinatorPostgres, 'psql', '-X', '-A', '-t',
		  '-v', 'ON_ERROR_STOP=1', '-U', 'postgres', '-d', $coordinatorDatabaseName, '-c', $failStopDiagnosticSQL
		) -Context 'capture bounded coordinator fail-stop diagnostic state'
	  $controllerFailStopLogs = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 30 `
		-AllowedExitCodes (0..255) -Arguments @('logs', '--tail', '80', $simultaneousControllerCommand) `
		-Context 'capture bounded controller fail-stop logs'
	  $coordinatorFailStopLogs = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 30 `
		-AllowedExitCodes (0..255) -Arguments @('logs', '--tail', '80', $hostCoordinatorCommand) `
		-Context 'capture bounded coordinator fail-stop logs'
	  $diagnostic = @(
		$changeFailStopResult.StdErr, $changeFailStopResult.StdOut,
		"CONTROLLER_DB=$($controllerFailStopDiagnostic.StdOut.Trim())",
		"COORDINATOR_DB=$($coordinatorFailStopDiagnostic.StdOut.Trim())",
		$controllerFailStopLogs.StdErr, $controllerFailStopLogs.StdOut,
		$coordinatorFailStopLogs.StdErr, $coordinatorFailStopLogs.StdOut
	  ) -join "`n"
	  throw "actual controller/coordinator change fail-stop failed: $(Get-BoundedTail $diagnostic)"
	}
	[void]$script:outputs.Add('SCHEMA56_CONTROLLER_COMMAND_CHANGE_ACQUIRE_FAIL_STOP_OK|1')

	$failStopAuditSQL = @'
WITH fail_stop AS (
    SELECT external_authority_sha256,
           convert_from(request_raw, 'UTF8')::jsonb ->> 'session_id' AS session_id_hex
    FROM w2cpay_schema56_controller.operation_journal_v1
    WHERE operation = 'FAIL_STOP_CHANGE' AND state = 'COMMITTED'
), audited AS (
    SELECT fail_stop.external_authority_sha256, ledger.session_id
    FROM fail_stop
    JOIN w2cpay_schema56_controller.session_ledger_v1 AS ledger
      ON ledger.external_authority_sha256 = fail_stop.external_authority_sha256
     AND encode(ledger.session_id, 'hex') = fail_stop.session_id_hex
    WHERE ledger.session_state = 'CHANGE_RELEASED'
      AND ledger.credential_receipt_raw IS NULL
      AND ledger.hba_receipt_raw IS NULL
      AND EXISTS (
          SELECT 1
          FROM w2cpay_schema56_controller.operation_journal_v1 AS acquire
          WHERE acquire.external_authority_sha256 = fail_stop.external_authority_sha256
            AND acquire.operation = 'ACQUIRE_CHANGE'
            AND acquire.state = 'COMMITTED'
            AND convert_from(acquire.response_raw, 'UTF8')::jsonb ->> 'session_id' = fail_stop.session_id_hex
      )
)
SELECT count(*) FROM audited
'@
	$controllerFailStopAudit = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 30 `
	  -AllowedExitCodes (0..255) -Arguments @(
		'exec', '-e', "PGPASSWORD=$adminPassword", $postgres,
		'psql', '-X', '-A', '-t', '-v', 'ON_ERROR_STOP=1', '-U', 'postgres',
		'-d', $databaseName, '-c', $failStopAuditSQL
	  ) -Context 'audit actual controller fail-stopped session linkage'
	if ($controllerFailStopAudit.ExitCode -ne 0 -or $controllerFailStopAudit.StdOut.Trim() -ne '1') {
	  throw "controller fail-stop audit refused: $($controllerFailStopAudit.StdOut.Trim())"
	}
	$coordinatorFailStopAudit = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 30 `
	  -AllowedExitCodes (0..255) -Arguments @(
		'exec', '-e', "PGPASSWORD=$coordinatorAdminPassword", $coordinatorPostgres,
		'psql', '-X', '-A', '-t', '-v', 'ON_ERROR_STOP=1', '-U', 'postgres',
		'-d', $coordinatorDatabaseName, '-c', $failStopAuditSQL
	  ) -Context 'audit actual coordinator fail-stopped session linkage'
	if ($coordinatorFailStopAudit.ExitCode -ne 0 -or $coordinatorFailStopAudit.StdOut.Trim() -ne '1') {
	  throw "coordinator fail-stop audit refused: $($coordinatorFailStopAudit.StdOut.Trim())"
	}
	$coordinatorClosedHost = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 30 `
	  -AllowedExitCodes (0..255) -Arguments @(
		'exec', '-e', "PGPASSWORD=$coordinatorAdminPassword", $coordinatorPostgres,
		'psql', '-X', '-A', '-t', '-v', 'ON_ERROR_STOP=1', '-U', 'postgres',
		'-d', $coordinatorDatabaseName,
		'-c', "SELECT count(*) FROM w2cpay_schema56_controller.host_authority_v1 WHERE authority_state = 'IDLE_CLOSED' AND active_token_sha256 IS NULL AND active_lease_id IS NULL AND credential_fence_sha256 IS NULL AND hba_fence_sha256 IS NULL"
	  ) -Context 'prove coordinator host authority remained durably closed after fail-stop'
	if ($coordinatorClosedHost.ExitCode -ne 0 -or $coordinatorClosedHost.StdOut.Trim() -ne '1') {
	  throw "coordinator fail-stop did not retain closed host authority: $($coordinatorClosedHost.StdOut.Trim())"
	}
	[void]$script:outputs.Add('SCHEMA56_CONTROLLER_COORDINATOR_CHANGE_FAIL_STOP_PERSISTED_CLOSED_OK|1')
	$migratorRuntimeFailStopSecretOwnerResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 30 `
	  -AllowedExitCodes (0..255) -Arguments (
		@('run', '--rm', '--pull=never', '--name', $migratorRuntimeFailStopSecretsOwnerInit) + $labels + @(
		  '--network', 'none', '--read-only', '--cap-drop', 'ALL', '--cap-add', 'CHOWN',
		  '--security-opt', 'no-new-privileges', '--pids-limit', '16',
		  '--memory', '64m', '--memory-swap', '64m', '--cpus', '1',
		  '--mount', "type=volume,src=$migratorRuntimeFailStopSecretsVolume,dst=/run/secrets",
		  '--user', '0:0', '--entrypoint', 'chown', $goImage, '65532:65532', '/run/secrets'
		)
	  ) -Context 'transfer empty migration runtime fail-stop secret volume to UID 65532'
	if ($migratorRuntimeFailStopSecretOwnerResult.ExitCode -ne 0) {
	  throw "migration runtime fail-stop secret volume ownership refused: $($migratorRuntimeFailStopSecretOwnerResult.StdErr.Trim())"
	}
	$migratorRuntimeFailStopSecretResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 60 `
	  -AllowedExitCodes (0..255) -Arguments (
		@('run', '--rm', '--pull=never', '--name', $migratorRuntimeFailStopSecretsInit) + $labels + @(
		  '--network', 'none', '--read-only', '--cap-drop', 'ALL',
		  '--security-opt', 'no-new-privileges', '--pids-limit', '32',
		  '--memory', '128m', '--memory-swap', '128m', '--cpus', '1',
		  '--tmpfs', '/tmp:rw,noexec,nosuid,nodev,size=16777216',
		  '--mount', "type=volume,src=$goTestVolume,dst=/go-test,readonly",
		  '--mount', "type=volume,src=$migratorRealAuthSecretsVolume,dst=/migrator-secrets,readonly",
		  '--mount', "type=volume,src=$controllerFailStopSecretsVolume,dst=/controller-secrets,readonly",
		  '--mount', "type=volume,src=$migratorRuntimeFailStopSecretsVolume,dst=/run/secrets",
		  '--user', '65532:65532', '--entrypoint', '/go-test/schema56-controller-command-fixture',
		  $goImage, 'init-migrator-runtime-probe', '/migrator-secrets', '/controller-secrets',
		  '/run/secrets', '65532'
		)
	  ) -Context 'compose exact migration runtime inputs for actual controller fail-stop probe'
	if ($migratorRuntimeFailStopSecretResult.ExitCode -ne 0 -or
		$migratorRuntimeFailStopSecretResult.StdOut -notmatch
		'SCHEMA56_MIGRATION_RUNTIME_FAIL_STOP_PROBE_SECRETS_READY\|1') {
	  throw "migration runtime fail-stop secret fixture refused: $(Get-BoundedTail ($migratorRuntimeFailStopSecretResult.StdErr + "`n" + $migratorRuntimeFailStopSecretResult.StdOut))"
	}
	[void]$script:outputs.Add('SCHEMA56_MIGRATION_RUNTIME_FAIL_STOP_PROBE_SECRETS_READY|1')

	$migratorProcessDeathVolumeOwnerResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 30 `
	  -AllowedExitCodes (0..255) -Arguments (
		@('run', '--rm', '--pull=never', '--name', $migratorProcessDeathVolumeOwner) + $labels + @(
		  '--network', 'none', '--read-only', '--cap-drop', 'ALL', '--cap-add', 'CHOWN',
		  '--security-opt', 'no-new-privileges', '--pids-limit', '16',
		  '--memory', '64m', '--memory-swap', '64m', '--cpus', '1',
		  '--mount', "type=volume,src=$migratorProcessDeathIssuerInputVolume,dst=/run/schema56-process-death-issuer",
		  '--mount', "type=volume,src=$migratorProcessDeathRequestVolume,dst=/run/schema56-process-death-request",
		  '--user', '0:0', '--entrypoint', 'chown', $goImage, '65532:65532',
		  '/run/schema56-process-death-issuer', '/run/schema56-process-death-request'
		)
	  ) -Context 'transfer isolated process-death issuer input and request volumes to UID 65532'
	if ($migratorProcessDeathVolumeOwnerResult.ExitCode -ne 0) {
	  throw "process-death authorization volume ownership refused: $($migratorProcessDeathVolumeOwnerResult.StdErr.Trim())"
	}

	$migratorProcessDeathIssuerInputResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 30 `
	  -AllowedExitCodes (0..255) -Arguments (
		@('run', '--rm', '--pull=never', '--name', $migratorProcessDeathIssuerInputInit) + $labels + @(
		  '--network', 'none', '--read-only', '--cap-drop', 'ALL',
		  '--security-opt', 'no-new-privileges', '--pids-limit', '16',
		  '--memory', '64m', '--memory-swap', '64m', '--cpus', '1',
		  '--mount', "type=volume,src=$goTestVolume,dst=/go-test,readonly",
		  '--mount', "type=volume,src=$migratorRuntimeFailStopSecretsVolume,dst=/runtime-secrets,readonly",
		  '--mount', "type=volume,src=$migratorProcessDeathIssuerInputVolume,dst=/run/schema56-process-death-issuer",
		  '--user', '65532:65532', '--entrypoint', '/go-test/schema56-controller-command-fixture',
		  $goImage, 'init-process-death-issuer-input', '/runtime-secrets',
		  '/run/schema56-process-death-issuer', '65532'
		)
	  ) -Context 'copy only non-secret runtime facts into the isolated process-death issuer input'
	if ($migratorProcessDeathIssuerInputResult.ExitCode -ne 0 -or
		$migratorProcessDeathIssuerInputResult.StdOut -notmatch
		'SCHEMA56_PROCESS_DEATH_AUTHORIZATION_ISSUER_INPUT_READY\|1') {
	  throw "process-death issuer input fixture refused: $(Get-BoundedTail ($migratorProcessDeathIssuerInputResult.StdErr + "`n" + $migratorProcessDeathIssuerInputResult.StdOut))"
	}
	[void]$script:outputs.Add('SCHEMA56_PROCESS_DEATH_AUTHORIZATION_ISSUER_INPUT_READY|1')

	$processDeathIssuerURL = "postgres://w2cpay_schema56_authorization_issuer_login:$authorizationIssuerPassword@${authorizationPostgres}:5432/$authorizationDatabaseName" +
	  '?sslmode=verify-full&sslrootcert=/authorization-db-tls/server.crt&connect_timeout=5&target_session_attrs=read-write'
	$migratorProcessDeathIssuerResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 60 `
	  -AllowedExitCodes (0..255) -Arguments (
		@('run', '--rm', '--pull=never', '--name', $migratorProcessDeathIssuerProbe) + $labels + @(
		  '--network', $network, '--read-only', '--cap-drop', 'ALL',
		  '--security-opt', 'no-new-privileges', '--pids-limit', '32',
		  '--memory', '128m', '--memory-swap', '128m', '--cpus', '1',
		  '--tmpfs', '/tmp:rw,exec,nosuid,nodev,size=67108864',
		  '--mount', "type=volume,src=$goTestVolume,dst=/go-test,readonly",
		  '--mount', "type=volume,src=$authorizationTLSVolume,dst=/authorization-db-tls,readonly",
		  '--mount', "type=volume,src=$migratorProcessDeathIssuerInputVolume,dst=/run/schema56-process-death-issuer,readonly",
		  '--mount', "type=volume,src=$migratorProcessDeathRequestVolume,dst=/run/schema56-process-death-request",
		  '--user', '65532:65532',
		  '-e', 'W2CPAY_SCHEMA56_PROBE_PROCESS_DEATH_AUTHORIZATION_ISSUER=I_UNDERSTAND_THIS_ISSUES_ONE_DISPOSABLE_PROCESS_DEATH_AUTHORIZATION',
		  '-e', "W2CPAY_SCHEMA56_PROCESS_DEATH_AUTHORIZATION_ISSUER_DATABASE_URL=$processDeathIssuerURL",
		  '--entrypoint', '/go-test/migration.test', $goImage,
		  '-test.count=1', '-test.v', '-test.run', '^TestSchema56MigrationRuntimeIssueProcessDeathAuthorizationProbe$'
		)
	  ) -Context 'issue one exact process-death authorization through the real issuer LOGIN'
	if ($migratorProcessDeathIssuerResult.ExitCode -ne 0 -or
		$migratorProcessDeathIssuerResult.StdOut -notmatch
		'SCHEMA56_MIGRATION_RUNTIME_PROCESS_DEATH_AUTHORIZATION_ISSUED_PG16_OK\|1') {
	  throw "process-death authorization issuer probe refused: $(Get-BoundedTail ($migratorProcessDeathIssuerResult.StdErr + "`n" + $migratorProcessDeathIssuerResult.StdOut))"
	}
	[void]$script:outputs.Add('SCHEMA56_MIGRATION_RUNTIME_PROCESS_DEATH_AUTHORIZATION_ISSUED_PG16_OK|1')

	$migratorProcessDeathConsumerResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 60 `
	  -AllowedExitCodes (0..255) -Arguments (
		@('run', '--rm', '--pull=never', '--name', $migratorProcessDeathConsumerProbe) + $labels + @(
		  '--network', $network, '--read-only', '--cap-drop', 'ALL',
		  '--security-opt', 'no-new-privileges', '--pids-limit', '64',
		  '--memory', '256m', '--memory-swap', '256m', '--cpus', '1',
		  '--tmpfs', '/tmp:rw,exec,nosuid,nodev,size=134217728',
		  '--mount', "type=volume,src=$goTestVolume,dst=/go-test,readonly",
		  '--mount', "type=volume,src=$migratorRuntimeFailStopSecretsVolume,dst=/run/secrets,readonly",
		  '--mount', "type=volume,src=$migratorProcessDeathRequestVolume,dst=/run/schema56-process-death-request,readonly",
		  '--user', '65532:65532',
		  '-e', 'W2CPAY_SCHEMA56_PROBE_PROCESS_DEATH_AUTHORIZATION_CONSUMER=I_UNDERSTAND_THIS_CONSUMES_ONE_DISPOSABLE_PROCESS_DEATH_AUTHORIZATION_ONCE',
		  '-e', 'W2CPAY_SCHEMA56_MIGRATION_COMMAND_DATABASE_URL_FILE=/run/secrets/schema56_target_database_url',
		  '-e', 'W2CPAY_SCHEMA56_MIGRATION_COMMAND_APPROVAL_FILE=/run/secrets/schema56_migration_approval',
		  '-e', 'W2CPAY_SCHEMA56_MIGRATION_MANIFEST_FILE=/run/secrets/schema56_migration_manifest',
		  '-e', 'W2CPAY_SCHEMA56_EXTERNAL_AUTHORIZATION_RUNTIME_DATABASE_URL_FILE=/run/secrets/schema56_external_authorization_database_url',
		  '-e', 'W2CPAY_SCHEMA56_EXTERNAL_AUTHORIZATION_CONSUMER_PRINCIPAL_SHA256_FILE=/run/secrets/schema56_external_authorization_consumer_principal_sha256',
		  '-e', 'W2CPAY_SCHEMA56_EXTERNAL_AUTHORITY_SHA256_FILE=/run/secrets/schema56_external_authority_sha256',
		  '-e', 'W2CPAY_SCHEMA56_CONTROLLER_REMOTE_MANIFEST_FILE=/run/secrets/schema56_controller_remote_manifest',
		  '-e', 'W2CPAY_SCHEMA56_CONTROLLER_REMOTE_SERVER_CA_FILE=/run/secrets/schema56_controller_remote_server_ca',
		  '-e', 'W2CPAY_SCHEMA56_CONTROLLER_REMOTE_CLIENT_CERTIFICATE_FILE=/run/secrets/schema56_controller_remote_client_certificate',
		  '-e', 'W2CPAY_SCHEMA56_CONTROLLER_REMOTE_CLIENT_PRIVATE_KEY_FILE=/run/secrets/schema56_controller_remote_client_private_key',
		  '-e', 'W2CPAY_SCHEMA56_CONTROLLER_REMOTE_SERVER_LEAF_SPKI_SHA256_FILE=/run/secrets/schema56_controller_remote_server_leaf_spki_sha256',
		  '--entrypoint', '/go-test/migration.test', $goImage,
		  '-test.count=1', '-test.v', '-test.run', '^TestSchema56MigrationRuntimeConsumeProcessDeathAuthorizationProbe$'
		)
	  ) -Context 'consume one process-death authorization through the actual consumer-only migration runtime root'
	if ($migratorProcessDeathConsumerResult.ExitCode -ne 0 -or
		$migratorProcessDeathConsumerResult.StdOut -notmatch
		'SCHEMA56_MIGRATION_RUNTIME_PROCESS_DEATH_AUTHORIZATION_CONSUMED_ONCE_PG16_OK\|1' -or
		$migratorProcessDeathConsumerResult.StdOut -notmatch
		'SCHEMA56_MIGRATION_RUNTIME_AUTHORIZED_CRASH_OWNER_ACQUIRE_RELEASE_PG16_OK\|1') {
	  throw "process-death authorization consumer probe refused: $(Get-BoundedTail ($migratorProcessDeathConsumerResult.StdErr + "`n" + $migratorProcessDeathConsumerResult.StdOut))"
	}
	[void]$script:outputs.Add('SCHEMA56_MIGRATION_RUNTIME_PROCESS_DEATH_AUTHORIZATION_CONSUMED_ONCE_PG16_OK|1')
	[void]$script:outputs.Add('SCHEMA56_MIGRATION_RUNTIME_AUTHORIZED_CRASH_OWNER_ACQUIRE_RELEASE_PG16_OK|1')

	$migratorProcessDeathAudit = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 30 `
	  -AllowedExitCodes (0..255) -Arguments @(
		'exec', '-e', "PGPASSWORD=$authorizationAdminPassword", $authorizationPostgres,
		'psql', '-X', '-A', '-t', '-v', 'ON_ERROR_STOP=1', '-U', 'postgres',
		'-d', $authorizationDatabaseName,
		'-c', "SELECT count(*) FROM w2cpay_schema56_control.process_death_authorizations_v1 WHERE consumed_at_unix IS NOT NULL AND consumed_facts_sha256 IS NOT NULL"
	  ) -Context 'audit durable single process-death authorization consumption'
	if ($migratorProcessDeathAudit.ExitCode -ne 0 -or $migratorProcessDeathAudit.StdOut.Trim() -ne '1') {
	  throw "process-death authorization durable consumption audit refused: $($migratorProcessDeathAudit.StdOut.Trim())"
	}
	[void]$script:outputs.Add('SCHEMA56_MIGRATION_RUNTIME_PROCESS_DEATH_AUTHORIZATION_DURABLY_CONSUMED_PG16_OK|1')

	$migratorProcessDeathCrashAuditSQL = @'
WITH released AS (
    SELECT external_authority_sha256, session_id
    FROM w2cpay_schema56_controller.session_ledger_v1
    WHERE session_kind = 'CRASH'
      AND session_state = 'CRASH_RELEASED'
      AND stopped_receipt_sha256 IS NOT NULL
      AND crash_owner_id IS NOT NULL
      AND crash_epoch > 0
      AND credential_receipt_raw IS NULL
      AND hba_receipt_raw IS NULL
), linked AS (
    SELECT released.session_id
    FROM released
    WHERE EXISTS (
        SELECT 1
        FROM w2cpay_schema56_controller.operation_journal_v1 AS release_op
        WHERE release_op.external_authority_sha256 = released.external_authority_sha256
          AND release_op.operation = 'RELEASE_CRASH'
          AND release_op.state = 'COMMITTED'
          AND convert_from(release_op.request_raw, 'UTF8')::jsonb ->> 'session_id' = encode(released.session_id, 'hex')
    )
      AND EXISTS (
        SELECT 1
        FROM w2cpay_schema56_controller.operation_journal_v1 AS acquire_op
        WHERE acquire_op.external_authority_sha256 = released.external_authority_sha256
          AND acquire_op.operation = 'ACQUIRE_CRASH'
          AND acquire_op.state = 'COMMITTED'
          AND convert_from(acquire_op.response_raw, 'UTF8')::jsonb ->> 'session_id' = encode(released.session_id, 'hex')
    )
)
SELECT count(*) FROM linked
'@
	$migratorProcessDeathControllerCrashAudit = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 30 `
	  -AllowedExitCodes (0..255) -Arguments @(
		'exec', '-e', "PGPASSWORD=$adminPassword", $postgres, 'psql', '-X', '-A', '-t',
		'-v', 'ON_ERROR_STOP=1', '-U', 'postgres', '-d', $databaseName,
		'-c', $migratorProcessDeathCrashAuditSQL
	  ) -Context 'audit authorized crash-owner acquisition and release in controller journal'
	$migratorProcessDeathCoordinatorCrashAudit = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 30 `
	  -AllowedExitCodes (0..255) -Arguments @(
		'exec', '-e', "PGPASSWORD=$coordinatorAdminPassword", $coordinatorPostgres,
		'psql', '-X', '-A', '-t', '-v', 'ON_ERROR_STOP=1', '-U', 'postgres',
		'-d', $coordinatorDatabaseName, '-c', $migratorProcessDeathCrashAuditSQL
	  ) -Context 'audit authorized crash-owner acquisition and release in coordinator journal'
	$migratorProcessDeathCoordinatorHostAudit = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 30 `
	  -AllowedExitCodes (0..255) -Arguments @(
		'exec', '-e', "PGPASSWORD=$coordinatorAdminPassword", $coordinatorPostgres,
		'psql', '-X', '-A', '-t', '-v', 'ON_ERROR_STOP=1', '-U', 'postgres',
		'-d', $coordinatorDatabaseName,
		'-c', "SELECT count(*) FROM w2cpay_schema56_controller.host_authority_v1 WHERE authority_state = 'IDLE_CLOSED' AND selector_generation = 42 AND last_crash_epoch = 1 AND active_token_sha256 IS NULL AND active_lease_id IS NULL AND active_owner_id IS NULL AND active_stopped_sha256 IS NULL"
	  ) -Context 'prove authorized crash owner released while admission remained closed'
	if ($migratorProcessDeathControllerCrashAudit.ExitCode -ne 0 -or
		$migratorProcessDeathControllerCrashAudit.StdOut.Trim() -ne '1' -or
		$migratorProcessDeathCoordinatorCrashAudit.ExitCode -ne 0 -or
		$migratorProcessDeathCoordinatorCrashAudit.StdOut.Trim() -ne '1' -or
		$migratorProcessDeathCoordinatorHostAudit.ExitCode -ne 0 -or
		$migratorProcessDeathCoordinatorHostAudit.StdOut.Trim() -ne '1') {
	  throw "authorized crash-owner persistence audit refused: CONTROLLER=$($migratorProcessDeathControllerCrashAudit.StdOut.Trim()) COORDINATOR=$($migratorProcessDeathCoordinatorCrashAudit.StdOut.Trim()) HOST=$($migratorProcessDeathCoordinatorHostAudit.StdOut.Trim())"
	}
	[void]$script:outputs.Add('SCHEMA56_MIGRATION_RUNTIME_AUTHORIZED_CRASH_OWNER_PERSISTED_CLOSED_OK|1')

	$migratorRuntimeFailStopResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 90 `
	  -AllowedExitCodes (0..255) -Arguments (
		@('run', '--rm', '--pull=never', '--name', $migratorRuntimeFailStopProbe) + $labels + @(
		  '--network', $network, '--read-only', '--cap-drop', 'ALL',
		  '--security-opt', 'no-new-privileges', '--pids-limit', '64',
		  '--memory', '256m', '--memory-swap', '256m', '--cpus', '1',
		  '--tmpfs', '/tmp:rw,exec,nosuid,nodev,size=134217728',
		  '--mount', "type=volume,src=$goTestVolume,dst=/go-test,readonly",
		  '--mount', "type=volume,src=$migratorRuntimeFailStopSecretsVolume,dst=/run/secrets,readonly",
		  '--user', '65532:65532',
		  '-e', 'W2CPAY_SCHEMA56_PROBE_MIGRATION_RUNTIME_ACQUIRE_FAIL_STOP=I_UNDERSTAND_THIS_LOADS_THE_REAL_MIGRATION_RUNTIME_AND_FAIL_STOPS_ONE_DISPOSABLE_CHANGE_SESSION',
		  '-e', 'W2CPAY_SCHEMA56_MIGRATION_COMMAND_DATABASE_URL_FILE=/run/secrets/schema56_target_database_url',
		  '-e', 'W2CPAY_SCHEMA56_MIGRATION_COMMAND_APPROVAL_FILE=/run/secrets/schema56_migration_approval',
		  '-e', 'W2CPAY_SCHEMA56_MIGRATION_MANIFEST_FILE=/run/secrets/schema56_migration_manifest',
		  '-e', 'W2CPAY_SCHEMA56_EXTERNAL_AUTHORIZATION_RUNTIME_DATABASE_URL_FILE=/run/secrets/schema56_external_authorization_database_url',
		  '-e', 'W2CPAY_SCHEMA56_EXTERNAL_AUTHORIZATION_CONSUMER_PRINCIPAL_SHA256_FILE=/run/secrets/schema56_external_authorization_consumer_principal_sha256',
		  '-e', 'W2CPAY_SCHEMA56_EXTERNAL_AUTHORITY_SHA256_FILE=/run/secrets/schema56_external_authority_sha256',
		  '-e', 'W2CPAY_SCHEMA56_CONTROLLER_REMOTE_MANIFEST_FILE=/run/secrets/schema56_controller_remote_manifest',
		  '-e', 'W2CPAY_SCHEMA56_CONTROLLER_REMOTE_SERVER_CA_FILE=/run/secrets/schema56_controller_remote_server_ca',
		  '-e', 'W2CPAY_SCHEMA56_CONTROLLER_REMOTE_CLIENT_CERTIFICATE_FILE=/run/secrets/schema56_controller_remote_client_certificate',
		  '-e', 'W2CPAY_SCHEMA56_CONTROLLER_REMOTE_CLIENT_PRIVATE_KEY_FILE=/run/secrets/schema56_controller_remote_client_private_key',
		  '-e', 'W2CPAY_SCHEMA56_CONTROLLER_REMOTE_SERVER_LEAF_SPKI_SHA256_FILE=/run/secrets/schema56_controller_remote_server_leaf_spki_sha256',
		  '--entrypoint', '/go-test/migration.test', $goImage,
		  '-test.count=1', '-test.v', '-test.run', '^TestSchema56MigrationRuntimeAcquireFailStopProbe$'
		)
	  ) -Context 'load actual migration runtime and fail-stop one change through controller and coordinator'
	if ($migratorRuntimeFailStopResult.ExitCode -ne 0 -or
		$migratorRuntimeFailStopResult.StdOut -notmatch
		'SCHEMA56_MIGRATION_RUNTIME_CHANGE_ACQUIRE_FAIL_STOP_OK\|1') {
	  throw "actual migration runtime acquire/fail-stop refused: $(Get-BoundedTail ($migratorRuntimeFailStopResult.StdErr + "`n" + $migratorRuntimeFailStopResult.StdOut))"
	}
	[void]$script:outputs.Add('SCHEMA56_MIGRATION_RUNTIME_CHANGE_ACQUIRE_FAIL_STOP_OK|1')

	$migratorRuntimeFailStopAuditSQL = @'
WITH fail_stops AS (
    SELECT external_authority_sha256,
           convert_from(request_raw, 'UTF8')::jsonb ->> 'session_id' AS session_id_hex
    FROM w2cpay_schema56_controller.operation_journal_v1
    WHERE operation = 'FAIL_STOP_CHANGE' AND state = 'COMMITTED'
), audited AS (
    SELECT ledger.session_id
    FROM fail_stops
    JOIN w2cpay_schema56_controller.session_ledger_v1 AS ledger
      ON ledger.external_authority_sha256 = fail_stops.external_authority_sha256
     AND encode(ledger.session_id, 'hex') = fail_stops.session_id_hex
    WHERE ledger.session_state = 'CHANGE_RELEASED'
      AND ledger.credential_receipt_raw IS NULL
      AND ledger.hba_receipt_raw IS NULL
)
SELECT count(*) FROM audited
'@
	$migratorRuntimeControllerAudit = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 30 `
	  -AllowedExitCodes (0..255) -Arguments @(
		'exec', '-e', "PGPASSWORD=$adminPassword", $postgres, 'psql', '-X', '-A', '-t',
		'-v', 'ON_ERROR_STOP=1', '-U', 'postgres', '-d', $databaseName,
		'-c', $migratorRuntimeFailStopAuditSQL
	  ) -Context 'audit migration runtime fail-stop in actual controller journal'
	$migratorRuntimeCoordinatorAudit = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 30 `
	  -AllowedExitCodes (0..255) -Arguments @(
		'exec', '-e', "PGPASSWORD=$coordinatorAdminPassword", $coordinatorPostgres,
		'psql', '-X', '-A', '-t', '-v', 'ON_ERROR_STOP=1', '-U', 'postgres',
		'-d', $coordinatorDatabaseName, '-c', $migratorRuntimeFailStopAuditSQL
	  ) -Context 'audit migration runtime fail-stop in actual coordinator journal'
	$runtimeCoordinatorClosedHost = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 30 `
	  -AllowedExitCodes (0..255) -Arguments @(
		'exec', '-e', "PGPASSWORD=$coordinatorAdminPassword", $coordinatorPostgres,
		'psql', '-X', '-A', '-t', '-v', 'ON_ERROR_STOP=1', '-U', 'postgres',
		'-d', $coordinatorDatabaseName,
		'-c', "SELECT count(*) FROM w2cpay_schema56_controller.host_authority_v1 WHERE authority_state = 'IDLE_CLOSED' AND selector_generation = 42 AND active_token_sha256 IS NULL AND active_lease_id IS NULL AND credential_fence_sha256 IS NULL AND hba_fence_sha256 IS NULL"
	  ) -Context 'prove migration runtime fail-stop retained closed generation-42 host authority'
	if ($migratorRuntimeControllerAudit.ExitCode -ne 0 -or
		$migratorRuntimeControllerAudit.StdOut.Trim() -ne '2' -or
		$migratorRuntimeCoordinatorAudit.ExitCode -ne 0 -or
		$migratorRuntimeCoordinatorAudit.StdOut.Trim() -ne '2' -or
		$runtimeCoordinatorClosedHost.ExitCode -ne 0 -or
		$runtimeCoordinatorClosedHost.StdOut.Trim() -ne '1') {
	  throw "migration runtime fail-stop persistence audit refused: CONTROLLER=$($migratorRuntimeControllerAudit.StdOut.Trim()) COORDINATOR=$($migratorRuntimeCoordinatorAudit.StdOut.Trim()) HOST=$($runtimeCoordinatorClosedHost.StdOut.Trim())"
	}
	[void]$script:outputs.Add('SCHEMA56_MIGRATION_RUNTIME_COORDINATOR_FAIL_STOP_PERSISTED_CLOSED_OK|1')

	$migratorProcessDeathSourceIssuerResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 60 `
	  -AllowedExitCodes (0..255) -Arguments (
		@('run', '--rm', '--pull=never', '--name', $migratorProcessDeathSourceIssuerProbe) + $labels + @(
		  '--network', $network, '--read-only', '--cap-drop', 'ALL',
		  '--security-opt', 'no-new-privileges', '--pids-limit', '32',
		  '--memory', '128m', '--memory-swap', '128m', '--cpus', '1',
		  '--tmpfs', '/tmp:rw,exec,nosuid,nodev,size=67108864',
		  '--mount', "type=volume,src=$goTestVolume,dst=/go-test,readonly",
		  '--mount', "type=volume,src=$authorizationTLSVolume,dst=/authorization-db-tls,readonly",
		  '--mount', "type=volume,src=$migratorProcessDeathIssuerInputVolume,dst=/run/schema56-process-death-issuer,readonly",
		  '--mount', "type=volume,src=$migratorProcessDeathRequestVolume,dst=/run/schema56-process-death-request",
		  '--user', '65532:65532',
		  '-e', 'W2CPAY_SCHEMA56_PROBE_PROCESS_DEATH_AUTHORIZATION_ISSUER=I_UNDERSTAND_THIS_ISSUES_ONE_DISPOSABLE_PROCESS_DEATH_AUTHORIZATION',
		  '-e', "W2CPAY_SCHEMA56_PROCESS_DEATH_AUTHORIZATION_ISSUER_DATABASE_URL=$processDeathIssuerURL",
		  '--entrypoint', '/go-test/migration.test', $goImage,
		  '-test.count=1', '-test.v', '-test.run', '^TestSchema56MigrationRuntimeIssueProcessDeathSourceAuthorizationProbe$'
		)
	  ) -Context 'issue the source-observation authorization through the real issuer LOGIN'
	if ($migratorProcessDeathSourceIssuerResult.ExitCode -ne 0 -or
		$migratorProcessDeathSourceIssuerResult.StdOut -notmatch
		'SCHEMA56_MIGRATION_RUNTIME_PROCESS_DEATH_SOURCE_AUTHORIZATION_ISSUED_PG16_OK\|1') {
	  throw "process-death source authorization issuer probe refused: $(Get-BoundedTail ($migratorProcessDeathSourceIssuerResult.StdErr + "`n" + $migratorProcessDeathSourceIssuerResult.StdOut))"
	}
	[void]$script:outputs.Add('SCHEMA56_MIGRATION_RUNTIME_PROCESS_DEATH_SOURCE_AUTHORIZATION_ISSUED_PG16_OK|1')

	$processDeathSourceReady = $false
	$processDeathSourceReadyProbe = $null
	foreach ($attempt in 1..240) {
	  $processDeathSourceReadyProbe = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 20 `
		-AllowedExitCodes (0..255) -Arguments @(
		  'exec', $migratorLiveEffectsServer, 'test', '-f',
		  '/run/w2cpay/schema56-process-death-source-ready'
		) -Context 'wait for source observation and re-entered five-session attestor'
	  if ($processDeathSourceReadyProbe.ExitCode -eq 0) {
		$processDeathSourceReady = $true
		break
	  }
	  Start-Sleep -Milliseconds 250
	}
	if (-not $processDeathSourceReady) {
	  $processDeathSourceServerLogs = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 30 `
		-AllowedExitCodes (0..255) -Arguments @('logs', '--tail', '200', $migratorLiveEffectsServer) `
		-Context 'capture source observation five-session server logs'
	  throw "process-death PostgreSQL source observation did not become ready: $(Get-BoundedTail ($processDeathSourceServerLogs.StdErr + "`n" + $processDeathSourceServerLogs.StdOut))"
	}

	$migratorProcessDeathSourceAuthorizationAudit = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 30 `
	  -AllowedExitCodes (0..255) -Arguments @(
		'exec', '-e', "PGPASSWORD=$authorizationAdminPassword", $authorizationPostgres,
		'psql', '-X', '-A', '-t', '-v', 'ON_ERROR_STOP=1', '-U', 'postgres',
		'-d', $authorizationDatabaseName,
		'-c', "SELECT count(*) FROM w2cpay_schema56_control.process_death_authorizations_v1 WHERE consumed_at_unix IS NOT NULL AND consumed_facts_sha256 IS NOT NULL"
	  ) -Context 'audit all four durable process-death authorization consumptions'
	$migratorProcessDeathSourceControllerCrashAudit = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 30 `
	  -AllowedExitCodes (0..255) -Arguments @(
		'exec', '-e', "PGPASSWORD=$adminPassword", $postgres, 'psql', '-X', '-A', '-t',
		'-v', 'ON_ERROR_STOP=1', '-U', 'postgres', '-d', $databaseName,
		'-c', $migratorProcessDeathCrashAuditSQL
	  ) -Context 'audit all four authorized crash-owner lifecycles in controller journal'
	$migratorProcessDeathSourceCoordinatorCrashAudit = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 30 `
	  -AllowedExitCodes (0..255) -Arguments @(
		'exec', '-e', "PGPASSWORD=$coordinatorAdminPassword", $coordinatorPostgres,
		'psql', '-X', '-A', '-t', '-v', 'ON_ERROR_STOP=1', '-U', 'postgres',
		'-d', $coordinatorDatabaseName, '-c', $migratorProcessDeathCrashAuditSQL
	  ) -Context 'audit all four authorized crash-owner lifecycles in coordinator journal'
	$migratorProcessDeathSourceCoordinatorHostAudit = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 30 `
	  -AllowedExitCodes (0..255) -Arguments @(
		'exec', '-e', "PGPASSWORD=$coordinatorAdminPassword", $coordinatorPostgres,
		'psql', '-X', '-A', '-t', '-v', 'ON_ERROR_STOP=1', '-U', 'postgres',
		'-d', $coordinatorDatabaseName,
		'-c', "SELECT count(*) FROM w2cpay_schema56_controller.host_authority_v1 WHERE authority_state = 'IDLE_CLOSED' AND selector_generation = 42 AND last_crash_epoch = 4 AND active_token_sha256 IS NULL AND active_lease_id IS NULL AND active_owner_id IS NULL AND active_stopped_sha256 IS NULL"
	  ) -Context 'prove all three source-observation crash owners released at epoch four while admission stayed closed'
	if ($migratorProcessDeathSourceAuthorizationAudit.ExitCode -ne 0 -or
		$migratorProcessDeathSourceAuthorizationAudit.StdOut.Trim() -ne '4' -or
		$migratorProcessDeathSourceControllerCrashAudit.ExitCode -ne 0 -or
		$migratorProcessDeathSourceControllerCrashAudit.StdOut.Trim() -ne '4' -or
		$migratorProcessDeathSourceCoordinatorCrashAudit.ExitCode -ne 0 -or
		$migratorProcessDeathSourceCoordinatorCrashAudit.StdOut.Trim() -ne '4' -or
		$migratorProcessDeathSourceCoordinatorHostAudit.ExitCode -ne 0 -or
		$migratorProcessDeathSourceCoordinatorHostAudit.StdOut.Trim() -ne '1') {
	  throw "process-death PostgreSQL source persistence audit refused: AUTH=$($migratorProcessDeathSourceAuthorizationAudit.StdOut.Trim()) CONTROLLER=$($migratorProcessDeathSourceControllerCrashAudit.StdOut.Trim()) COORDINATOR=$($migratorProcessDeathSourceCoordinatorCrashAudit.StdOut.Trim()) HOST=$($migratorProcessDeathSourceCoordinatorHostAudit.StdOut.Trim())"
	}
	[void]$script:outputs.Add('SCHEMA56_MIGRATION_RUNTIME_PROCESS_DEATH_POSTGRES_SOURCE_STOPPED55_HOLD_PG16_OK|1')
	[void]$script:outputs.Add('SCHEMA56_MIGRATION_RUNTIME_PROCESS_DEATH_POSTGRES_SOURCE_DIRTY56_HOLD_PG16_OK|1')
	[void]$script:outputs.Add('SCHEMA56_MIGRATION_RUNTIME_PROCESS_DEATH_POSTGRES_SOURCE_CLEAN56_HOLD_PG16_OK|1')
	[void]$script:outputs.Add('SCHEMA56_MIGRATION_RUNTIME_PROCESS_DEATH_SOURCE_CRASH_OWNER_PERSISTED_CLOSED_OK|1')

	$actualNormalReleaseResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 150 `
	  -AllowedExitCodes (0..255) -Arguments (
		@('run', '--rm', '--pull=never', '--name', $controllerNormalReleaseProbe) + $labels + @(
		  '--network', $network, '--read-only', '--cap-drop', 'ALL',
		  '--security-opt', 'no-new-privileges', '--pids-limit', '64',
		  '--memory', '256m', '--memory-swap', '256m', '--cpus', '1',
		  '--tmpfs', '/tmp:rw,noexec,nosuid,nodev,size=67108864',
		  '--mount', "type=volume,src=$goTestVolume,dst=/go-test,readonly",
		  '--mount', "type=volume,src=$tlsVolume,dst=/controller-db-tls,readonly",
		  '--mount', "type=volume,src=$hostSocketVolume,dst=/run/w2cpay",
		  '--mount', "type=volume,src=$simultaneousControllerSecretsVolume,dst=/controller-secrets,readonly",
		  '--user', '65532:65532',
		  '-e', 'W2CPAY_SCHEMA56_LIVE_HOST_AGENT_EFFECTS=I_UNDERSTAND_THIS_RUNS_DISPOSABLE_ROOT_HOST_AGENT_CREDENTIAL_HBA_PASSWORD_NULL_EFFECTS',
		  '-e', 'W2CPAY_SCHEMA56_LIVE_HOST_AGENT_REMOTE_EFFECTS=I_UNDERSTAND_THIS_RUNS_THE_LIVE_EFFECTS_THROUGH_ACTUAL_CONTROLLER_COORDINATOR_RELEASE_CHANGE',
		  '-e', "W2CPAY_SCHEMA56_LIVE_CONTROL_SESSION_TARGET_DATABASE_URL=$liveEffectsTargetURL",
		  '--entrypoint', '/go-test/migration.test', $goImage,
		  '-test.count=1', '-test.v', '-test.run', '^TestSchema56ControllerLiveHostAgentEffectsProbe$'
		)
	  ) -Context 'run live effects through actual controller coordinator journaled normal release'
	if ($actualNormalReleaseResult.ExitCode -ne 0 -or
		$actualNormalReleaseResult.StdOut -notmatch 'SCHEMA56_ACTUAL_CONTROLLER_COORDINATOR_LIVE_EFFECTS_NORMAL_RELEASE_OK\|1' -or
		$actualNormalReleaseResult.StdOut -notmatch 'SCHEMA56_ROOT_HOST_AGENT_LIVE_CREDENTIAL_FENCE_PG16_OK\|1' -or
		$actualNormalReleaseResult.StdOut -notmatch 'SCHEMA56_ROOT_HOST_AGENT_LIVE_HBA_RELOAD_FIVE_SESSION_OK\|1' -or
		$actualNormalReleaseResult.StdOut -notmatch 'SCHEMA56_ROOT_HOST_AGENT_LIVE_PASSWORD_NULL_ATTESTATION_PG16_OK\|1' -or
		$actualNormalReleaseResult.StdOut -notmatch 'SCHEMA56_VALIDATED_TEST_BUILT_ROLE_ACL_RECEIPT_EXACT_HANDOFF_OK\|1') {
	  $actualNormalReleaseControllerLogs = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 30 `
		-AllowedExitCodes (0..255) -Arguments @('logs', '--tail', '100', $simultaneousControllerCommand) `
		-Context 'capture actual normal release controller logs'
	  $actualNormalReleaseCoordinatorLogs = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 30 `
		-AllowedExitCodes (0..255) -Arguments @('logs', '--tail', '100', $hostCoordinatorCommand) `
		-Context 'capture actual normal release coordinator logs'
	  throw "actual controller/coordinator normal release failed: $(Get-BoundedTail ($actualNormalReleaseResult.StdErr + "`n" + $actualNormalReleaseResult.StdOut + "`n" + $actualNormalReleaseControllerLogs.StdOut + "`n" + $actualNormalReleaseCoordinatorLogs.StdOut))"
	}

	$actualNormalReleaseAuditSQL = @'
WITH released AS (
    SELECT external_authority_sha256, session_id
    FROM w2cpay_schema56_controller.session_ledger_v1
    WHERE session_state = 'CHANGE_RELEASED'
      AND credential_receipt_raw IS NOT NULL
      AND hba_receipt_raw IS NOT NULL
), linked AS (
    SELECT released.session_id
    FROM released
    WHERE EXISTS (
        SELECT 1
        FROM w2cpay_schema56_controller.operation_journal_v1 AS release_op
        WHERE release_op.external_authority_sha256 = released.external_authority_sha256
          AND release_op.operation = 'RELEASE_CHANGE'
          AND release_op.state = 'COMMITTED'
          AND convert_from(release_op.request_raw, 'UTF8')::jsonb ->> 'session_id' = encode(released.session_id, 'hex')
    )
      AND EXISTS (
        SELECT 1
        FROM w2cpay_schema56_controller.operation_journal_v1 AS acquire_op
        WHERE acquire_op.external_authority_sha256 = released.external_authority_sha256
          AND acquire_op.operation = 'ACQUIRE_CHANGE'
          AND acquire_op.state = 'COMMITTED'
          AND convert_from(acquire_op.response_raw, 'UTF8')::jsonb ->> 'session_id' = encode(released.session_id, 'hex')
    )
)
SELECT count(*) FROM linked
'@
	$actualNormalReleaseControllerAudit = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 30 `
	  -AllowedExitCodes (0..255) -Arguments @(
		'exec', '-e', "PGPASSWORD=$adminPassword", $postgres, 'psql', '-X', '-A', '-t',
		'-v', 'ON_ERROR_STOP=1', '-U', 'postgres', '-d', $databaseName,
		'-c', $actualNormalReleaseAuditSQL
	  ) -Context 'audit actual controller linked normal release receipts'
	$actualNormalReleaseCoordinatorAudit = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 30 `
	  -AllowedExitCodes (0..255) -Arguments @(
		'exec', '-e', "PGPASSWORD=$coordinatorAdminPassword", $coordinatorPostgres,
		'psql', '-X', '-A', '-t', '-v', 'ON_ERROR_STOP=1', '-U', 'postgres',
		'-d', $coordinatorDatabaseName, '-c', $actualNormalReleaseAuditSQL
	  ) -Context 'audit actual coordinator linked normal release receipts'
	$actualNormalReleaseCoordinatorHost = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 30 `
	  -AllowedExitCodes (0..255) -Arguments @(
		'exec', '-e', "PGPASSWORD=$coordinatorAdminPassword", $coordinatorPostgres,
		'psql', '-X', '-A', '-t', '-v', 'ON_ERROR_STOP=1', '-U', 'postgres',
		'-d', $coordinatorDatabaseName,
		'-c', "SELECT count(*) FROM w2cpay_schema56_controller.host_authority_v1 WHERE authority_state = 'IDLE_CLOSED' AND selector_generation = 43 AND active_token_sha256 IS NULL AND active_lease_id IS NULL"
	  ) -Context 'prove actual coordinator normal release retained generation-43 closed admission'
	if ($actualNormalReleaseControllerAudit.ExitCode -ne 0 -or
		$actualNormalReleaseControllerAudit.StdOut.Trim() -ne '1' -or
		$actualNormalReleaseCoordinatorAudit.ExitCode -ne 0 -or
		$actualNormalReleaseCoordinatorAudit.StdOut.Trim() -ne '1' -or
		$actualNormalReleaseCoordinatorHost.ExitCode -ne 0 -or
		$actualNormalReleaseCoordinatorHost.StdOut.Trim() -ne '1') {
	  throw "actual normal release persistence audit refused: CONTROLLER=$($actualNormalReleaseControllerAudit.StdOut.Trim()) COORDINATOR=$($actualNormalReleaseCoordinatorAudit.StdOut.Trim()) HOST=$($actualNormalReleaseCoordinatorHost.StdOut.Trim())"
	}
	[void]$script:outputs.Add('SCHEMA56_ACTUAL_CONTROLLER_COORDINATOR_LIVE_EFFECTS_NORMAL_RELEASE_OK|1')
	[void]$script:outputs.Add('SCHEMA56_VALIDATED_TEST_BUILT_ROLE_ACL_RECEIPT_EXACT_HANDOFF_OK|1')
	[void]$script:outputs.Add('SCHEMA56_ACTUAL_CONTROLLER_COORDINATOR_NORMAL_RELEASE_PERSISTED_CLOSED_OK|1')

	$liveEffectsWaitResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 30 `
	  -AllowedExitCodes (0..255) -Arguments @('wait', $migratorLiveEffectsServer) `
	  -Context 'wait for deferred live host-agent effects five-session server to drain'
	$migratorLiveEffectsStarted = $false
	$liveEffectsServerLogs = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 30 `
	  -AllowedExitCodes (0..255) -Arguments @('logs', '--tail', '200', $migratorLiveEffectsServer) `
	  -Context 'read bounded deferred live host-agent effects server logs'
	if ($liveEffectsWaitResult.ExitCode -ne 0 -or $liveEffectsWaitResult.StdOut.Trim() -ne '0' -or
		$liveEffectsServerLogs.StdOut -notmatch 'SCHEMA56_MIGRATION_RUNTIME_PROCESS_DEATH_POSTGRES_SOURCE_STOPPED55_HOLD_PG16_OK\|1' -or
		$liveEffectsServerLogs.StdOut -notmatch 'SCHEMA56_MIGRATION_RUNTIME_PROCESS_DEATH_POSTGRES_SOURCE_DIRTY56_HOLD_PG16_OK\|1' -or
		$liveEffectsServerLogs.StdOut -notmatch 'SCHEMA56_MIGRATION_RUNTIME_PROCESS_DEATH_POSTGRES_SOURCE_CLEAN56_HOLD_PG16_OK\|1' -or
		$liveEffectsServerLogs.StdOut -notmatch 'SCHEMA56_MIGRATION_CONTROL_SESSION_LIVE_HOST_AGENT_EFFECTS_SERVER_OK\|1' -or
		$liveEffectsServerLogs.StdOut -notmatch 'SCHEMA56_MIGRATION_CONTROL_SESSION_LIVE_FIVE_SESSION_SERVER_OK\|1') {
	  throw "deferred live host-agent effects server failed: $(Get-BoundedTail ($liveEffectsServerLogs.StdErr + "`n" + $liveEffectsServerLogs.StdOut))"
	}
	$liveEffectsTruth = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 30 `
	  -AllowedExitCodes (0..255) -Arguments @(
		'exec', '-e', "PGPASSWORD=$adminPassword", $postgres, 'psql', '-X', '-A', '-t',
		'-v', 'ON_ERROR_STOP=1', '-U', 'postgres', '-d', $migratorProbeDatabase,
		'-c', "SELECT (SELECT version::text || '|' || dirty::text FROM public.schema_migrations) || '|' || (SELECT count(*)::text FROM pg_catalog.pg_authid WHERE rolname IN ('w2cpay_owner','w2cpay_s56_live_host_a','w2cpay_s56_live_host_b') AND rolpassword IS NULL) || '|' || (SELECT count(*)::text FROM pg_catalog.pg_roles WHERE rolname IN ('w2cpay_s56_live_host_a','w2cpay_s56_live_host_b') AND NOT rolcanlogin)"
	  ) -Context 'verify actual normal release durable live effects and clean55 marker'
	if ($liveEffectsTruth.ExitCode -ne 0 -or $liveEffectsTruth.StdOut.Trim() -ne '55|false|3|2') {
	  throw "actual normal release durable truth refused: $($liveEffectsTruth.StdOut.Trim())"
	}
	$liveEffectsCleanupSQL = "ALTER TABLE public.schema_migrations OWNER TO postgres; ALTER DATABASE $migratorProbeDatabase OWNER TO postgres; DROP ROLE w2cpay_s56_live_host_a; DROP ROLE w2cpay_s56_live_host_b; DROP ROLE w2cpay_owner;"
	$liveEffectsCleanup = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 30 `
	  -AllowedExitCodes (0..255) -Arguments @(
		'exec', '-e', "PGPASSWORD=$adminPassword", $postgres, 'psql', '-X', '-A', '-t',
		'-v', 'ON_ERROR_STOP=1', '-U', 'postgres', '-d', $migratorProbeDatabase,
		'-c', $liveEffectsCleanupSQL
	  ) -Context 'remove disposable actual normal release roles'
	if ($liveEffectsCleanup.ExitCode -ne 0) {
	  throw "actual normal release role cleanup failed: $(Get-BoundedTail ($liveEffectsCleanup.StdErr + "`n" + $liveEffectsCleanup.StdOut))"
	}
	$liveEffectsHBARestore = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 60 `
	  -AllowedExitCodes (0..255) -Arguments (
		@('run', '--rm', '--pull=never', '--name', $hostAgentHBARestore) + $labels + @(
		  '--network', $network, '--read-only', '--cap-drop', 'ALL', '--cap-add', 'CHOWN',
		  '--cap-add', 'DAC_OVERRIDE', '--cap-add', 'FOWNER',
		  '--security-opt', 'no-new-privileges', '--pids-limit', '64',
		  '--memory', '256m', '--memory-swap', '256m', '--cpus', '1',
		  '--tmpfs', '/tmp:rw,noexec,nosuid,nodev,size=67108864',
		  '--mount', "type=volume,src=$goTestVolume,dst=/go-test,readonly",
		  '--mount', "type=volume,src=$tlsVolume,dst=/controller-db-tls,readonly",
		  '--mount', "type=volume,src=$hostAgentSecretsVolume,dst=/run/host-agent-secrets,readonly",
		  '--mount', "type=volume,src=$pgVolume,dst=/var/lib/postgresql/data",
		  '--user', '0:0',
		  '-e', 'W2CPAY_SCHEMA56_RESTORE_LIVE_HOST_AGENT_EFFECTS_HBA=I_UNDERSTAND_THIS_RESTORES_THE_DISPOSABLE_TEST_FIXTURE_HBA',
		  '-e', "W2CPAY_SCHEMA56_FIXTURE_POSTGRES_HOST=$postgres",
		  '-e', "W2CPAY_SCHEMA56_FIXTURE_POSTGRES_PASSWORD=$adminPassword",
		  '--entrypoint', '/go-test/migration.test', $goImage,
		  '-test.count=1', '-test.v', '-test.run', '^TestSchema56RestoreLiveHostAgentEffectsHBAFixture$'
		)
	  ) -Context 'atomically restore disposable PG16 fixture HBA after actual normal release proof'
	if ($liveEffectsHBARestore.ExitCode -ne 0 -or
		$liveEffectsHBARestore.StdOut -notmatch 'SCHEMA56_ROOT_HOST_AGENT_LIVE_EFFECTS_TEST_HBA_RESTORED_OK\|1') {
	  throw "actual normal release HBA restore failed: $(Get-BoundedTail ($liveEffectsHBARestore.StdErr + "`n" + $liveEffectsHBARestore.StdOut))"
	}
	foreach ($marker in @(
	  'SCHEMA56_MIGRATION_CONTROL_SESSION_LIVE_HOST_AGENT_EFFECTS_SERVER_OK|1',
	  'SCHEMA56_ROOT_HOST_AGENT_LIVE_EFFECTS_CLEAN55_PG16_OK|1',
	  'SCHEMA56_ROOT_HOST_AGENT_LIVE_EFFECTS_TEST_HBA_RESTORED_OK|1'
	)) { [void]$script:outputs.Add($marker) }

	$stopSimultaneousController = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 45 `
	  -AllowedExitCodes (0..255) -Arguments @('stop', '--time', '35', $simultaneousControllerCommand) `
	  -Context 'drain simultaneous actual controller on SIGTERM'
	if ($stopSimultaneousController.ExitCode -ne 0) {
	  throw 'simultaneous actual controller did not stop cleanly'
	}
	$simultaneousControllerStarted = $false
	$simultaneousControllerState = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 30 `
	  -AllowedExitCodes (0..255) -Arguments @(
		'inspect', '--format', '{{.State.ExitCode}}', $simultaneousControllerCommand
	  ) -Context 'verify simultaneous actual controller exit status'
	$simultaneousControllerLogs = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 30 `
	  -AllowedExitCodes (0..255) -Arguments @('logs', '--tail', '100', $simultaneousControllerCommand) `
	  -Context 'read bounded simultaneous actual controller logs'
	if ($simultaneousControllerState.ExitCode -ne 0 -or
		$simultaneousControllerState.StdOut.Trim() -ne '0' -or
		($simultaneousControllerLogs.StdOut + $simultaneousControllerLogs.StdErr) -match 'SCHEMA56_CONTROLLER_CANDIDATE_REFUSED') {
	  throw "simultaneous actual controller exit refused: $(Get-BoundedTail ($simultaneousControllerLogs.StdErr + "`n" + $simultaneousControllerLogs.StdOut))"
	}

	$stopHostCoordinator = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 45 `
	  -AllowedExitCodes (0..255) -Arguments @('stop', '--time', '35', $hostCoordinatorCommand) `
	  -Context 'drain independent Schema56 host-coordinator command on SIGTERM'
	if ($stopHostCoordinator.ExitCode -ne 0) {
	  throw 'independent Schema56 host-coordinator command did not stop cleanly'
	}
	$hostCoordinatorStarted = $false
	$hostCoordinatorState = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 30 `
	  -AllowedExitCodes (0..255) -Arguments @(
		'inspect', '--format', '{{.State.ExitCode}}', $hostCoordinatorCommand
	  ) -Context 'verify independent Schema56 host-coordinator command exit status'
	$hostCoordinatorLogs = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 30 `
	  -AllowedExitCodes (0..255) -Arguments @('logs', '--tail', '100', $hostCoordinatorCommand) `
	  -Context 'read bounded independent Schema56 host-coordinator command logs'
	if ($hostCoordinatorState.ExitCode -ne 0 -or $hostCoordinatorState.StdOut.Trim() -ne '0' -or
		($hostCoordinatorLogs.StdOut + $hostCoordinatorLogs.StdErr) -match 'SCHEMA56_HOST_COORDINATOR_CANDIDATE_REFUSED') {
	  throw "independent Schema56 host-coordinator command exit refused: $(Get-BoundedTail ($hostCoordinatorLogs.StdErr + "`n" + $hostCoordinatorLogs.StdOut))"
	}
	[void]$script:outputs.Add('SCHEMA56_HOST_COORDINATOR_COMMAND_SIGTERM_DRAIN_OK|1')

	$stopHostAgent = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 45 `
	  -AllowedExitCodes (0..255) -Arguments @('stop', '--time', '35', $hostAgentCommand) `
	  -Context 'drain independent root Schema56 host-agent command on SIGTERM'
	if ($stopHostAgent.ExitCode -ne 0) {
	  throw 'independent root Schema56 host-agent command did not stop cleanly'
	}
	$hostAgentStarted = $false
	$hostAgentState = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 30 `
	  -AllowedExitCodes (0..255) -Arguments @(
		'inspect', '--format', '{{.State.ExitCode}}', $hostAgentCommand
	  ) -Context 'verify independent root Schema56 host-agent command exit status'
	$hostAgentLogs = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 30 `
	  -AllowedExitCodes (0..255) -Arguments @('logs', '--tail', '100', $hostAgentCommand) `
	  -Context 'read bounded independent root Schema56 host-agent command logs'
	if ($hostAgentState.ExitCode -ne 0 -or $hostAgentState.StdOut.Trim() -ne '0' -or
		($hostAgentLogs.StdOut + $hostAgentLogs.StdErr) -match 'SCHEMA56_HOST_AGENT_CANDIDATE_REFUSED') {
	  throw "independent root Schema56 host-agent command exit refused: $(Get-BoundedTail ($hostAgentLogs.StdErr + "`n" + $hostAgentLogs.StdOut))"
	}
	[void]$script:outputs.Add('SCHEMA56_HOST_AGENT_COMMAND_SIGTERM_DRAIN_OK|1')
	[void]$script:outputs.Add('SCHEMA56_HOST_CHAIN_INDEPENDENT_PROCESSES_MTLS_UNIX_UID_OK|1')

    Invoke-ControllerGoTest -Name $goFirst `
      -TestPattern '^(TestSchema56PostgresExternalAdminPlaneProtocolControllerPostgresJournalPG16|TestSchema56PostgresExternalAdminPlaneProtocolControllerPostgresSessionStorePG16|TestSchema56PostgresExternalAdminPlaneProtocolControllerPostgresHostStorePG16|TestSchema56PostgresExternalAdminPlaneProtocolControllerPostgresHostCoordinatorGuardsEffectPG16)$'

    $restart = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 60 `
      -AllowedExitCodes (0..255) -Arguments @('restart', $postgres) -Context 'physically restart controller PostgreSQL'
    if ($restart.ExitCode -ne 0) { throw 'physical PostgreSQL restart failed' }
    Wait-ControllerPostgres -Context 'probe physically restarted Schema56 controller PostgreSQL'

    Invoke-ControllerGoTest -Name $goRestart `
      -TestPattern '^(TestSchema56PostgresExternalAdminPlaneProtocolControllerPostgresJournalRestartReplayPG16|TestSchema56PostgresExternalAdminPlaneProtocolControllerPostgresSessionStoreRestartPG16|TestSchema56PostgresExternalAdminPlaneProtocolControllerPostgresHostStoreRestartPG16)$'
    Invoke-ControllerGoTest -Name $goExecutor `
      -TestPattern '^TestSchema56PostgresExternalAdminPlaneProtocolControllerPostgresExecutorPG16$'
    Invoke-ControllerGoTest -Name $goRuntime `
      -TestPattern '^TestSchema56PostgresExternalAdminPlaneProtocolControllerRuntime'
    Invoke-ControllerGoTest -Name $goRootBridge `
      -TestPattern '^TestSchema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthority'
    Invoke-ControllerGoTest -Name $goHostRoot `
      -TestPattern '^TestSchema56PostgresExternalAdminPlaneHostRoot'
	Invoke-ControllerGoTest -Name $goHostAgent `
	  -TestPattern '^TestSchema56PostgresExternalAdminPlaneProtocolControllerHostAgent'
	Invoke-ControllerRootHostAgentCommandTest -Name $goHostAgentCommand
	Invoke-ControllerGoTest -Name $goRemoteCoordinator `
	  -TestPattern '^TestSchema56PostgresExternalAdminPlaneRemoteHostCoordinator'
	Invoke-ControllerGoTest -Name $goRemoteProcess `
	  -TestPattern '^TestSchema56PostgresExternalAdminPlaneProtocolControllerRemote(Config|Environment|Process)'
    Invoke-ControllerGoTest -Name $goProcessConfig `
	  -TestPattern '^TestSchema56PostgresExternalAdminPlaneProtocolControllerProcess(Config|Environment)'
	Invoke-ControllerGoTest -Name $goDatabase `
	  -TestPattern '^TestSchema56PostgresExternalAdminPlaneProtocolController(Database|RuntimeLoginSQL)'
	Invoke-ControllerGoTest -Name $goOwnedProcess `
	  -TestPattern '^TestSchema56PostgresExternalAdminPlaneProtocolController(OwnedProcess|ProcessSupervisor)'
  }
  catch {
	if ($migratorLiveEffectsStarted) {
	  try {
		$liveEffectsFailureLogs = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 30 `
		  -AllowedExitCodes (0..255) -Arguments @('logs', '--tail', '200', $migratorLiveEffectsServer) `
		  -Context 'capture bounded live root host-agent effects diagnostics'
		[Console]::Error.WriteLine((Get-BoundedTail ($liveEffectsFailureLogs.StdErr + "`n" + $liveEffectsFailureLogs.StdOut)))
	  } catch {
		Write-Warning "live root host-agent effects diagnostic capture failed: $($_.Exception.Message)"
	  }
	}
	if ($migratorLiveAttestorStarted) {
	  try {
		$liveAttestorFailureLogs = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 30 `
		  -AllowedExitCodes (0..255) -Arguments @('logs', '--tail', '200', $migratorLiveAttestorServer) `
		  -Context 'capture bounded live five-session attestor diagnostics'
		[Console]::Error.WriteLine((Get-BoundedTail ($liveAttestorFailureLogs.StdErr + "`n" + $liveAttestorFailureLogs.StdOut)))
	  } catch {
		Write-Warning "live five-session attestor diagnostic capture failed: $($_.Exception.Message)"
	  }
	}
	if ($coordinatorPostgresStarted) {
	  try {
		$coordinatorPostgresLogs = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 30 `
		  -AllowedExitCodes (0..255) -Arguments @('logs', '--tail', '200', $coordinatorPostgres) `
		  -Context 'capture bounded isolated host-coordinator PostgreSQL diagnostics'
		[Console]::Error.WriteLine((Get-BoundedTail ($coordinatorPostgresLogs.StdErr + "`n" + $coordinatorPostgresLogs.StdOut)))
	  } catch {
		Write-Warning "isolated host-coordinator PostgreSQL diagnostic capture failed: $($_.Exception.Message)"
	  }
	}
	if ($authorizationStarted) {
	  try {
		$authorizationLogs = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 30 `
		  -AllowedExitCodes (0..255) -Arguments @('logs', '--tail', '200', $authorizationPostgres) `
		  -Context 'capture bounded Schema56 external authorization PostgreSQL diagnostics'
		[Console]::Error.WriteLine((Get-BoundedTail ($authorizationLogs.StdErr + "`n" + $authorizationLogs.StdOut)))
	  } catch {
		Write-Warning "external authorization PostgreSQL diagnostic capture failed: $($_.Exception.Message)"
	  }
	}
	if ($hostCoordinatorStarted) {
	  try {
		$hostCoordinatorLogs = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 30 `
		  -AllowedExitCodes (0..255) -Arguments @('logs', '--tail', '100', $hostCoordinatorCommand) `
		  -Context 'capture bounded independent Schema56 host-coordinator command diagnostics'
		[Console]::Error.WriteLine((Get-BoundedTail ($hostCoordinatorLogs.StdErr + "`n" + $hostCoordinatorLogs.StdOut)))
	  } catch {
		Write-Warning "independent host-coordinator diagnostic capture failed: $($_.Exception.Message)"
	  }
	}
	if ($hostAgentStarted) {
	  try {
		$hostAgentLogs = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 30 `
		  -AllowedExitCodes (0..255) -Arguments @('logs', '--tail', '100', $hostAgentCommand) `
		  -Context 'capture bounded independent Schema56 host-agent command diagnostics'
		[Console]::Error.WriteLine((Get-BoundedTail ($hostAgentLogs.StdErr + "`n" + $hostAgentLogs.StdOut)))
	  } catch {
		Write-Warning "independent host-agent diagnostic capture failed: $($_.Exception.Message)"
	  }
	}
	if ($simultaneousControllerStarted) {
	  try {
		$simultaneousControllerLogs = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 30 `
		  -AllowedExitCodes (0..255) -Arguments @('logs', '--tail', '100', $simultaneousControllerCommand) `
		  -Context 'capture bounded simultaneous controller diagnostics'
		[Console]::Error.WriteLine((Get-BoundedTail ($simultaneousControllerLogs.StdErr + "`n" + $simultaneousControllerLogs.StdOut)))
	  } catch {
		Write-Warning "simultaneous controller diagnostic capture failed: $($_.Exception.Message)"
	  }
	}
	if ($controllerStarted) {
	  try {
		$controllerLogs = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 30 `
		  -AllowedExitCodes (0..255) -Arguments @('logs', '--tail', '100', $controllerCommand) `
		  -Context 'capture bounded independent Schema56 controller command diagnostics'
		[Console]::Error.WriteLine((Get-BoundedTail ($controllerLogs.StdErr + "`n" + $controllerLogs.StdOut)))
	  } catch {
		Write-Warning "independent controller diagnostic capture failed: $($_.Exception.Message)"
	  }
	}
    if ($started) {
      $logs = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 30 `
        -AllowedExitCodes (0..255) -Arguments @('logs', '--tail', '200', $postgres) `
        -Context 'capture bounded Schema56 controller PostgreSQL diagnostics'
      [Console]::Error.WriteLine((Get-BoundedTail ($logs.StdErr + "`n" + $logs.StdOut)))
    }
    throw
  }
}

$combinedOutput = $script:outputs -join "`n"
if ($CorePGOnly) {
  if ($combinedOutput -notmatch 'SCHEMA56_CONTROLLER_CRASH_CONTROL_TERMINATION_CORE_PG16_OK\|1') {
	throw 'focused Schema56 controller crash control-termination PG16 marker missing'
  }
  foreach ($output in $script:outputs) {
	if (-not [string]::IsNullOrWhiteSpace($output)) { Write-Output $output }
  }
  Write-Output "W2CPAY_TEST_RUN_ID=$script:controllerJournalRunId"
  Write-Output 'DOCKER_RESIDUE=0'
  Write-Output 'SCHEMA56_CONTROLLER_CRASH_CONTROL_TERMINATION_CORE_PG16_RESTART_RACE_OK|1'
  return
}
if ($combinedOutput -notmatch 'SCHEMA56_CONTROLLER_HOST_AGENT_ROLE_PASSWORD_NULL_ATTESTATION_PG16_OK\|1') {
  throw 'Schema56 host-agent password-null attestation PG16 marker missing'
}
if ($combinedOutput -notmatch 'SCHEMA56_CONTROLLER_HOST_AGENT_EXACT_CONTROL_SESSION_TERMINATION_PG16_OK\|1') {
  throw 'Schema56 host-agent exact control-session termination PG16 marker missing'
}
foreach ($requiredMarker in @(
	'SCHEMA56_CONTROLLER_COORDINATOR_SHARED_PKI_READY\|1',
	'SCHEMA56_CONTROLLER_COORDINATOR_SHARED_PKI_BINDINGS_OK\|1',
	'SCHEMA56_CONTROLLER_COMMAND_SECRETS_READY\|1',
	'SCHEMA56_CONTROLLER_COMMAND_MTLS_READY\|1',
	'SCHEMA56_CONTROLLER_COMMAND_SIGTERM_DRAIN_OK\|1',
	'SCHEMA56_MIGRATION_COMMAND_REFUSAL_SECRETS_READY\|1',
	'SCHEMA56_MIGRATION_COMMAND_PROTECTED_INPUT_FAIL_CLOSED_PG16_OK\|1',
	'SCHEMA56_MIGRATION_COMMAND_ELEVEN_SECRETS_READY\|1',
	'SCHEMA56_MIGRATION_COMMAND_ELEVEN_SECRET_AUTHORIZATION_FAIL_CLOSED_PG16_OK\|1',
	'SCHEMA56_MIGRATION_COMMAND_REAL_AUTHORIZATION_SECRETS_READY\|1',
	'SCHEMA56_MIGRATION_COMMAND_REAL_AUTHORIZATION_TLS_ATTESTED_CLEAN55_PG16_OK\|1',
	'SCHEMA56_MIGRATION_COMMAND_CONTROL_SESSION_SOCKET_READY\|1',
	'SCHEMA56_MIGRATION_COMMAND_CONTROL_SESSION_FD3_CLAIMED_UID65532_OK\|1',
	'SCHEMA56_MIGRATION_CONTROL_SESSION_LIVE_SOCKET_READY\|1',
	'SCHEMA56_ROOT_CONTROL_SESSION_LIVE_FIVE_SESSION_CLIENT_OK\|1',
	'SCHEMA56_MIGRATION_CONTROL_SESSION_LIVE_FIVE_SESSION_SERVER_OK\|1',
	'SCHEMA56_MIGRATION_CONTROL_SESSION_LIVE_CLEAN55_PG16_OK\|1',
	'SCHEMA56_LIVE_HOST_AGENT_EFFECTS_SECRETS_HBA_READY\|1',
	'SCHEMA56_ROOT_HOST_AGENT_LIVE_CREDENTIAL_FENCE_PG16_OK\|1',
	'SCHEMA56_ROOT_HOST_AGENT_LIVE_HBA_RELOAD_FIVE_SESSION_OK\|1',
	'SCHEMA56_ROOT_HOST_AGENT_LIVE_PASSWORD_NULL_ATTESTATION_PG16_OK\|1',
	'SCHEMA56_VALIDATED_TEST_BUILT_ROLE_ACL_RECEIPT_EXACT_HANDOFF_OK\|1',
	'SCHEMA56_PROTOCOL_ROOT_LIVE_EFFECTS_NORMAL_RELEASE_OK\|1',
	'SCHEMA56_ACTUAL_CONTROLLER_COORDINATOR_LIVE_EFFECTS_NORMAL_RELEASE_OK\|1',
	'SCHEMA56_ACTUAL_CONTROLLER_COORDINATOR_NORMAL_RELEASE_PERSISTED_CLOSED_OK\|1',
	'SCHEMA56_ROOT_HOST_AGENT_LIVE_EFFECTS_CHAIN_OK\|1',
	'SCHEMA56_MIGRATION_CONTROL_SESSION_LIVE_HOST_AGENT_EFFECTS_SERVER_OK\|1',
	'SCHEMA56_ROOT_HOST_AGENT_LIVE_EFFECTS_CLEAN55_PG16_OK\|1',
	'SCHEMA56_ROOT_HOST_AGENT_LIVE_EFFECTS_TEST_HBA_RESTORED_OK\|1',
	'SCHEMA56_HOST_AGENT_COMMAND_SECRETS_READY\|1',
	'SCHEMA56_HOST_AGENT_COMMAND_SOCKET_ACTIVATION_READY\|1',
	'SCHEMA56_HOST_AGENT_COMMAND_PEER_UID_REFUSAL_OK\|1',
	'SCHEMA56_HOST_COORDINATOR_ISOLATED_PG16_RUNTIME_READY\|1',
	'SCHEMA56_HOST_COORDINATOR_COMMAND_SECRETS_READY\|1',
	'SCHEMA56_HOST_COORDINATOR_COMMAND_MTLS_READY\|1',
	'SCHEMA56_CONTROLLER_COMMAND_REMOTE_COORDINATOR_RESOLVE_NOT_COMMITTED_OK\|1',
	'SCHEMA56_CONTROLLER_COORDINATOR_SIMULTANEOUS_PROCESSES_READ_ONLY_OK\|1',
	'SCHEMA56_CONTROLLER_FAIL_STOP_PROBE_SECRETS_READY\|1',
	'SCHEMA56_CONTROLLER_COMMAND_CHANGE_ACQUIRE_FAIL_STOP_OK\|1',
	'SCHEMA56_CONTROLLER_COORDINATOR_CHANGE_FAIL_STOP_PERSISTED_CLOSED_OK\|1',
	'SCHEMA56_MIGRATION_RUNTIME_FAIL_STOP_PROBE_SECRETS_READY\|1',
	'SCHEMA56_PROCESS_DEATH_AUTHORIZATION_ISSUER_INPUT_READY\|1',
	'SCHEMA56_MIGRATION_RUNTIME_PROCESS_DEATH_AUTHORIZATION_ISSUED_PG16_OK\|1',
	'SCHEMA56_MIGRATION_RUNTIME_PROCESS_DEATH_AUTHORIZATION_CONSUMED_ONCE_PG16_OK\|1',
	'SCHEMA56_MIGRATION_RUNTIME_PROCESS_DEATH_AUTHORIZATION_DURABLY_CONSUMED_PG16_OK\|1',
	'SCHEMA56_MIGRATION_RUNTIME_AUTHORIZED_CRASH_OWNER_ACQUIRE_RELEASE_PG16_OK\|1',
	'SCHEMA56_MIGRATION_RUNTIME_AUTHORIZED_CRASH_OWNER_PERSISTED_CLOSED_OK\|1',
	'SCHEMA56_MIGRATION_RUNTIME_CHANGE_ACQUIRE_FAIL_STOP_OK\|1',
	'SCHEMA56_MIGRATION_RUNTIME_COORDINATOR_FAIL_STOP_PERSISTED_CLOSED_OK\|1',
	'SCHEMA56_MIGRATION_RUNTIME_PROCESS_DEATH_SOURCE_AUTHORIZATION_ISSUED_PG16_OK\|1',
	'SCHEMA56_MIGRATION_RUNTIME_PROCESS_DEATH_POSTGRES_SOURCE_STOPPED55_HOLD_PG16_OK\|1',
	'SCHEMA56_MIGRATION_RUNTIME_PROCESS_DEATH_POSTGRES_SOURCE_DIRTY56_HOLD_PG16_OK\|1',
	'SCHEMA56_MIGRATION_RUNTIME_PROCESS_DEATH_POSTGRES_SOURCE_CLEAN56_HOLD_PG16_OK\|1',
	'SCHEMA56_MIGRATION_RUNTIME_PROCESS_DEATH_SOURCE_CRASH_OWNER_PERSISTED_CLOSED_OK\|1',
	'SCHEMA56_HOST_COORDINATOR_COMMAND_SIGTERM_DRAIN_OK\|1',
	'SCHEMA56_HOST_AGENT_COMMAND_SIGTERM_DRAIN_OK\|1',
	'SCHEMA56_HOST_CHAIN_INDEPENDENT_PROCESSES_MTLS_UNIX_UID_OK\|1'
)) {
	if ($combinedOutput -notmatch $requiredMarker) {
	  throw "independent Schema56 controller command marker missing: $requiredMarker"
	}
}
foreach ($output in $script:outputs) {
  if (-not [string]::IsNullOrWhiteSpace($output)) { Write-Output $output }
}
Write-Output "W2CPAY_TEST_RUN_ID=$script:controllerJournalRunId"
Write-Output 'DOCKER_RESIDUE=0'
Write-Output 'SCHEMA56_CONTROLLER_JOURNAL_PG16_RESTART_RACE_OK|1'
Write-Output 'SCHEMA56_CONTROLLER_SESSION_LEDGER_PG16_RESTART_RACE_OK|1'
Write-Output 'SCHEMA56_CONTROLLER_HOST_COORDINATOR_PG16_RESTART_RACE_OK|1'
Write-Output 'SCHEMA56_CONTROLLER_EXECUTOR_PG16_RACE_OK|1'
Write-Output 'SCHEMA56_CONTROLLER_RUNTIME_MTLS_RACE_OK|1'
Write-Output 'SCHEMA56_CONTROLLER_ROOT_HOST_BRIDGE_RACE_OK|1'
Write-Output 'SCHEMA56_HOST_ROOT_CONTRACT_RACE_OK|1'
Write-Output 'SCHEMA56_CONTROLLER_LINUX_HOST_AGENT_PROTOCOL_RACE_OK|1'
Write-Output 'SCHEMA56_CONTROLLER_HOST_AGENT_HBA_ATOMIC_RELOAD_PG16_RACE_OK|1'
Write-Output 'SCHEMA56_CONTROLLER_HOST_AGENT_CREDENTIAL_CONFIG_HBA_FENCER_PG16_RACE_OK|1'
Write-Output 'SCHEMA56_CONTROLLER_HOST_AGENT_ROLE_PASSWORD_NULL_ATTESTATION_PG16_OK|1'
Write-Output 'SCHEMA56_CONTROLLER_CONTROL_SESSION_ATTESTOR_RACE_OK|1'
Write-Output 'SCHEMA56_CONTROLLER_CONTROL_SESSION_CHANNEL_RACE_OK|1'
Write-Output 'SCHEMA56_CONTROLLER_HOST_AGENT_SERVICE_LIFECYCLE_RACE_OK|1'
Write-Output 'SCHEMA56_CONTROLLER_ROOT_HOST_AGENT_COMMAND_SOCKET_ACTIVATION_RACE_OK|1'
Write-Output 'SCHEMA56_CONTROLLER_CONTROL_SESSION_ATTESTOR_SCOPE_SOCKET_ACTIVATION_RACE_OK|1'
Write-Output 'SCHEMA56_REMOTE_HOST_COORDINATOR_MTLS_RACE_OK|1'
Write-Output 'SCHEMA56_CONTROLLER_REMOTE_PROCESS_CONFIG_RACE_OK|1'
Write-Output 'SCHEMA56_CONTROLLER_HOST_ROOT_RUNTIME_COMPOSITION_PG16_RACE_OK|1'
Write-Output 'SCHEMA56_CONTROLLER_PROCESS_CONFIG_LINUX_RACE_OK|1'
Write-Output 'SCHEMA56_CONTROLLER_DATABASE_PG16_TLS_ACL_RACE_OK|1'
Write-Output 'SCHEMA56_CONTROLLER_RUNTIME_LOGIN_ROTATION_PG16_OK|1'
Write-Output 'SCHEMA56_CONTROLLER_OWNED_PROCESS_PG16_MTLS_RACE_OK|1'
Write-Output 'SCHEMA56_CONTROLLER_PROCESS_SUPERVISOR_RACE_OK|1'
Write-Output 'SCHEMA56_CONTROLLER_COMMAND_INDEPENDENT_PROCESS_PG16_MTLS_OK|1'
