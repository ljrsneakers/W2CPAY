[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

if ($env:W2CPAY_RUN_FINALITY_ANCHOR_EXACT_LEDGER_PG_V2_CANDIDATE -ne
    'I_UNDERSTAND_THIS_CREATES_AND_DESTROYS_ONE_DISPOSABLE_EXACT_LEDGER_PG16_FIXTURE') {
  throw 'explicit disposable exact-ledger pg V2 candidate opt-in required'
}

$root = (Resolve-Path (Join-Path $PSScriptRoot '..\..\..')).Path
Import-Module (Join-Path $root 'tests\docker\W2CPayDockerTestLifecycle.psd1') -Force

$releaseSource = Get-Content -Raw -LiteralPath (Join-Path $root 'internal\platform\migration\migration.go')
if ($releaseSource -notmatch '(?m)^\s*ReleaseSchemaMax\s+uint\s*=\s*54\s*$') {
  throw 'compiled ReleaseSchemaMax is not exactly 54'
}
foreach ($candidateFile in @(
  'candidate.sql',
  'contract.sql',
  'README.md',
  'integration\main.go',
	'integration\fenced_v3.go',
  'integration\concurrency.go',
  'integration\integration_test.go',
  'integration\unknown_commit.go',
  'unknown_commit_proxy\main.go',
  'unknown_commit_proxy\main_test.go'
)) {
  if (-not (Test-Path -LiteralPath (Join-Path $PSScriptRoot $candidateFile) -PathType Leaf)) {
    throw "exact-ledger pg V2 candidate file is unavailable: $candidateFile"
  }
}

function Get-BoundedTail {
  param([AllowEmptyString()][string]$Text, [int]$Limit = 30000)
  if ([string]::IsNullOrEmpty($Text) -or $Text.Length -le $Limit) { return $Text }
  return "[truncated to final $Limit characters]`n" + $Text.Substring($Text.Length - $Limit)
}

$postgresImage = 'postgres@sha256:42b8b8b29c8a4e933d88943e5b03001a78794905cf786e6e7634e9f2abd5a0d3'
$goImage = 'golang@sha256:1ecb7edf62a0408027bd5729dfd6b1b8766e578e8df93995b225dfd0944eb651'
$script:outputs = [Collections.Generic.List[string]]::new()
$script:runId = ''

Invoke-W2CPayDockerTestScope -NamePrefix 'w2cpay-anchor-ledger-pg-v2' -Body {
  param($run)
  $script:runId = $run.RunId
  $labels = @(Get-W2CPayDockerTestLabelArguments -Run $run)
  $network = New-W2CPayDockerTestResourceName -Run $run -Component 'net'
  $volume = New-W2CPayDockerTestResourceName -Run $run -Component 'pgdata'
  $moduleCache = New-W2CPayDockerTestResourceName -Run $run -Component 'gomod'
  $postgres = New-W2CPayDockerTestResourceName -Run $run -Component 'pg16'
  $goDownload = New-W2CPayDockerTestResourceName -Run $run -Component 'go-download'
  $goTest = New-W2CPayDockerTestResourceName -Run $run -Component 'go-test'
  $goIntegration = New-W2CPayDockerTestResourceName -Run $run -Component 'go-integration'
  $goUnknownCommit = New-W2CPayDockerTestResourceName -Run $run -Component 'go-unknown-commit'
  $unknownCommitProxy = New-W2CPayDockerTestResourceName -Run $run -Component 'commit-ack-proxy'
  $unknownDatabase = 'exact_ledger_pg_v2_unknown'
  $password = 'fixture-' + $run.RunId.Substring(0, 16)
  $started = $false
  $proxyStarted = $false
  try {
    Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments @('image','inspect',$postgresImage) `
      -Context 'verify pinned PostgreSQL candidate image' | Out-Null
    Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments @('image','inspect',$goImage) `
      -Context 'verify pinned Go candidate image' | Out-Null

    Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments (
      @('volume','create') + $labels + @($moduleCache)
    ) -Context 'create exact-ledger pg V2 disposable Go module cache' | Out-Null
    $downloadCommand = @'
set -eu
mkdir -p /tmp/home /tmp/go-build
go mod download
go mod verify
'@
    $downloadResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 300 `
      -AllowedExitCodes (0..255) -Arguments (
        @('run','--rm','--pull=never','--name',$goDownload) + $labels + @(
          '--network','bridge','--read-only','--cap-drop','ALL',
          '--security-opt','no-new-privileges','--pids-limit','256',
          '--memory','1g','--memory-swap','1g','--cpus','2',
          '--tmpfs','/tmp:rw,exec,nosuid,nodev,size=536870912',
          '--mount',"type=bind,src=$root,dst=/workspace,readonly",'--workdir','/workspace',
          '--mount',"type=volume,src=$moduleCache,dst=/gomod",
          '--user','0:0','-e','CGO_ENABLED=0','-e','GOFLAGS=-mod=readonly',
          '-e','GOTOOLCHAIN=local','-e','GOMODCACHE=/gomod','-e','GOCACHE=/tmp/go-build','-e','HOME=/tmp/home',
          $goImage,'sh','-euc',$downloadCommand
        )
      ) -Context 'preload exact-ledger pg V2 disposable Go module cache'
    if ($downloadResult.ExitCode -ne 0) {
      throw "Go module preload failed: $(Get-BoundedTail ($downloadResult.StdErr + "`n" + $downloadResult.StdOut))"
    }

    $goCommand = @'
set -eu
unformatted="$(gofmt -l internal/finalityanchorexactledgerv2/*.go internal/finalityanchorexactledgerpgv2/*.go tests/candidates/finality_anchor_exact_ledger_pg_v2/integration/*.go tests/candidates/finality_anchor_exact_ledger_pg_v2/unknown_commit_proxy/*.go)"
if [ -n "$unformatted" ]; then
  echo "gofmt required: $unformatted" >&2
  exit 1
fi
go test -race -count=1 ./internal/finalityanchorexactledgerv2 ./internal/finalityanchorexactledgerpgv2
go test -count=1 ./tests/candidates/finality_anchor_exact_ledger_pg_v2/integration
go test -count=1 ./tests/candidates/finality_anchor_exact_ledger_pg_v2/unknown_commit_proxy
'@
    $goResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 300 `
      -AllowedExitCodes (0..255) -Arguments (
        @('run','--rm','--pull=never','--name',$goTest) + $labels + @(
          '--network','none','--read-only','--cap-drop','ALL',
          '--security-opt','no-new-privileges','--pids-limit','256',
          '--memory','1g','--memory-swap','1g','--cpus','2',
          '--tmpfs','/tmp:rw,exec,nosuid,nodev,size=536870912',
          '--mount',"type=bind,src=$root,dst=/workspace,readonly",'--workdir','/workspace',
          '--mount',"type=volume,src=$moduleCache,dst=/gomod,readonly",
          '--user','65532:65532','-e','CGO_ENABLED=1','-e','GOFLAGS=-mod=readonly',
          '-e','GOTOOLCHAIN=local','-e','GOMODCACHE=/gomod','-e','GOCACHE=/tmp/go-build','-e','HOME=/tmp/home',
          $goImage,'sh','-euc',$goCommand
        )
      ) -Context 'run exact-ledger pg V2 Go contract tests'
    if ($goResult.ExitCode -ne 0) {
      throw "Go contract tests failed: $(Get-BoundedTail ($goResult.StdErr + "`n" + $goResult.StdOut))"
    }
    [void]$script:outputs.Add($goResult.StdOut.Trim())

    Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments (
      @('network','create','--internal') + $labels + @($network)
    ) -Context 'create exact-ledger pg V2 internal network' | Out-Null
    Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments (
      @('volume','create') + $labels + @($volume)
    ) -Context 'create exact-ledger pg V2 data volume' | Out-Null
    Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 60 -Arguments (
      @('run','-d','--pull=never','--name',$postgres) + $labels + @(
        '--network',$network,
        '--mount',"type=bind,src=$root,dst=/workspace,readonly",
        '--mount',"type=volume,src=$volume,dst=/var/lib/postgresql/data",
        '--pids-limit','256','--memory','1g','--memory-swap','1g','--cpus','2',
        '-e','POSTGRES_DB=exact_ledger_pg_v2','-e','POSTGRES_USER=postgres',
        '-e',"POSTGRES_PASSWORD=$password",$postgresImage,
        'postgres','-c','synchronous_commit=on','-c','fsync=on','-c','full_page_writes=on'
      )
    ) -Context 'start one disposable exact-ledger pg V2 fixture' | Out-Null
    $started = $true

    $ready = $false
    # Docker Desktop may spend tens of seconds fsyncing the disposable PGDATA
    # during initdb's restart. Keep the wait bounded without treating that
    # durability work as a dead fixture.
    foreach ($attempt in 1..240) {
      $probe = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 10 `
        -AllowedExitCodes @(0,1,2) -Arguments @(
          'exec','-e',"PGPASSWORD=$password",$postgres,'pg_isready',
          '-h','127.0.0.1','-U','postgres','-d','exact_ledger_pg_v2'
        ) -Context 'probe exact-ledger pg V2 PostgreSQL'
      if ($probe.ExitCode -eq 0) { $ready = $true; break }
      Start-Sleep -Milliseconds 250
    }
    if (-not $ready) { throw 'exact-ledger pg V2 PostgreSQL did not become ready' }

    $revokeTemp = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 60 `
      -AllowedExitCodes (0..255) -Arguments @(
        'exec','-e',"PGPASSWORD=$password",$postgres,'psql','-X','-v','ON_ERROR_STOP=1',
        '-U','postgres','-d','postgres','-c','REVOKE TEMPORARY ON DATABASE exact_ledger_pg_v2 FROM PUBLIC'
      ) -Context 'revoke public TEMPORARY on exact-ledger pg V2 database'
    if ($revokeTemp.ExitCode -ne 0) {
      throw "TEMPORARY revoke failed: $(Get-BoundedTail ($revokeTemp.StdErr + "`n" + $revokeTemp.StdOut))"
    }

	foreach ($sqlSpec in @(
		@('finality_anchor_exact_ledger_pg_v2','candidate.sql'),
		@('finality_anchor_exact_ledger_pg_v2','contract.sql')
	)) {
	  $sqlDirectory = $sqlSpec[0]
	  $sqlFile = $sqlSpec[1]
      $sqlResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 180 `
        -AllowedExitCodes (0..255) -Arguments @(
          'exec','-e',"PGPASSWORD=$password",'-w',
		  "/workspace/tests/candidates/$sqlDirectory",
          $postgres,'psql','-X','-A','-t','-v','ON_ERROR_STOP=1',
          '-U','postgres','-d','exact_ledger_pg_v2','-f',$sqlFile
        ) -Context "run exact-ledger pg V2 $sqlFile"
      if ($sqlResult.ExitCode -ne 0) {
        throw "$sqlFile failed: $(Get-BoundedTail ($sqlResult.StdErr + "`n" + $sqlResult.StdOut))"
      }
      [void]$script:outputs.Add($sqlResult.StdOut.Trim())
    }

    $adminDSN = "postgres://postgres:$password@$postgres`:5432/exact_ledger_pg_v2?sslmode=disable"
    $mutatorDSN = "postgres://w2cpay_fa_exact_pg_v2_mutator:candidate-mutator-only@$postgres`:5432/exact_ledger_pg_v2?sslmode=disable"
    $resolverDSN = "postgres://w2cpay_fa_exact_pg_v2_resolver:candidate-resolver-only@$postgres`:5432/exact_ledger_pg_v2?sslmode=disable"
    $integrationCommand = @'
set -eu
mkdir -p /tmp/home /tmp/go-build
coverage_file=/tmp/finality-anchor-exact-ledger-pg-v2.cover
go test -v -race -count=1 -covermode=atomic \
  -coverpkg=./internal/finalityanchorexactledgerpgv2 \
  -coverprofile="$coverage_file" \
  ./internal/finalityanchorexactledgerpgv2 \
  ./tests/candidates/finality_anchor_exact_ledger_pg_v2/integration
coverage="$(go tool cover -func="$coverage_file" | awk '/^total:/ {gsub(/%/, "", $3); print $3}')"
if [ -z "$coverage" ]; then
  echo 'pgv2 atomic coverage total is missing' >&2
  exit 1
fi
awk -v coverage="$coverage" 'BEGIN { if ((coverage + 0) < 80.0) exit 1 }' || {
  echo "pgv2 atomic coverage below 80%: ${coverage}%" >&2
  exit 1
}
echo "FINALITY_ANCHOR_EXACT_LEDGER_PG_V2_ATOMIC_COVERAGE|${coverage}%"
'@
    $integrationResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 240 `
      -AllowedExitCodes (0..255) -Arguments (
        @('run','--rm','--pull=never','--name',$goIntegration) + $labels + @(
          '--network',$network,'--read-only','--cap-drop','ALL',
          '--security-opt','no-new-privileges','--pids-limit','256',
          '--memory','1g','--memory-swap','1g','--cpus','2',
          '--tmpfs','/tmp:rw,exec,nosuid,nodev,size=536870912',
          '--mount',"type=bind,src=$root,dst=/workspace,readonly",'--workdir','/workspace',
          '--mount',"type=volume,src=$moduleCache,dst=/gomod,readonly",
          '--user','65532:65532','-e','CGO_ENABLED=1','-e','GOFLAGS=-mod=readonly',
          '-e','GOTOOLCHAIN=local','-e','GOMODCACHE=/gomod','-e','GOCACHE=/tmp/go-build','-e','HOME=/tmp/home',
          '-e',"W2CPAY_EXACT_LEDGER_PG_V2_ADMIN_DSN=$adminDSN",
          '-e',"W2CPAY_EXACT_LEDGER_PG_V2_MUTATOR_DSN=$mutatorDSN",
          '-e',"W2CPAY_EXACT_LEDGER_PG_V2_RESOLVER_DSN=$resolverDSN",
          $goImage,'sh','-euc',$integrationCommand
        )
      ) -Context 'run race-enabled real pgx concurrency, rollback, clock, Prepare, Finalize, Resolve integration with atomic coverage'
    if ($integrationResult.ExitCode -ne 0) {
      throw "pgx integration failed: $(Get-BoundedTail ($integrationResult.StdErr + "`n" + $integrationResult.StdOut))"
    }
    [void]$script:outputs.Add($integrationResult.StdOut.Trim())

	foreach ($sqlFile in @('candidate.sql','contract.sql')) {
	  $fenceSQL = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 180 `
		-AllowedExitCodes (0..255) -Arguments @(
		  'exec','-e',"PGPASSWORD=$password",'-w',
		  '/workspace/tests/candidates/finality_anchor_witness_ha_fence_pg_v3',
		  $postgres,'psql','-X','-A','-t','-v','ON_ERROR_STOP=1',
		  '-U','postgres','-d','exact_ledger_pg_v2','-f',$sqlFile
		) -Context "run HA fence PG V3 $sqlFile"
	  if ($fenceSQL.ExitCode -ne 0) {
		throw "HA fence $sqlFile failed: $(Get-BoundedTail ($fenceSQL.StdErr + "`n" + $fenceSQL.StdOut))"
	  }
	  [void]$script:outputs.Add($fenceSQL.StdOut.Trim())
	}
	$fencedResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 180 `
	  -AllowedExitCodes (0..255) -Arguments (
		@('run','--rm','--pull=never','--name',$goIntegration) + $labels + @(
		  '--network',$network,'--read-only','--cap-drop','ALL',
		  '--security-opt','no-new-privileges','--pids-limit','256','--memory','1g','--cpus','2',
		  '--tmpfs','/tmp:rw,exec,nosuid,nodev,size=536870912',
		  '--mount',"type=bind,src=$root,dst=/workspace,readonly",'--workdir','/workspace',
		  '--mount',"type=volume,src=$moduleCache,dst=/gomod,readonly",'--user','65532:65532',
		  '-e','CGO_ENABLED=1','-e','GOFLAGS=-mod=readonly','-e','GOTOOLCHAIN=local',
		  '-e','GOMODCACHE=/gomod','-e','GOCACHE=/tmp/go-build','-e','HOME=/tmp/home',
		  '-e',"W2CPAY_EXACT_LEDGER_PG_V2_ADMIN_DSN=$adminDSN",
		  '-e',"W2CPAY_EXACT_LEDGER_PG_V2_MUTATOR_DSN=$mutatorDSN",
		  '-e',"W2CPAY_EXACT_LEDGER_PG_V2_RESOLVER_DSN=$resolverDSN",
		  '-e','W2CPAY_EXACT_LEDGER_PG_V2_CASE=fenced-v3',
		  $goImage,'go','test','-v','-race','-count=1',
		  './tests/candidates/finality_anchor_exact_ledger_pg_v2/integration'
		)
	  ) -Context 'run HTTP V3 fenced mutation and generation advance race'
	if ($fencedResult.ExitCode -ne 0) {
	  throw "fenced V3 integration failed: $(Get-BoundedTail ($fencedResult.StdErr + "`n" + $fencedResult.StdOut))"
	}
	[void]$script:outputs.Add($fencedResult.StdOut.Trim())

    # Run the lost-COMMIT-ACK case against a fresh database in the same
    # PostgreSQL fixture. The one-shot internal proxy forwards the complete pgx
    # session, observes PostgreSQL's COMMIT CommandComplete + ReadyForQuery(I),
    # and closes the client without delivering those acknowledgement bytes.
    $createUnknownDatabase = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 90 `
      -AllowedExitCodes (0..255) -Arguments @(
        'exec','-e',"PGPASSWORD=$password",$postgres,'createdb',
        '-U','postgres',$unknownDatabase
      ) -Context 'create fresh unknown-COMMIT candidate database'
    if ($createUnknownDatabase.ExitCode -ne 0) {
      throw "unknown-COMMIT database creation failed: $(Get-BoundedTail ($createUnknownDatabase.StdErr + "`n" + $createUnknownDatabase.StdOut))"
    }
    $revokeUnknownTemp = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 60 `
      -AllowedExitCodes (0..255) -Arguments @(
        'exec','-e',"PGPASSWORD=$password",$postgres,'psql','-X','-v','ON_ERROR_STOP=1',
        '-U','postgres','-d','postgres','-c',"REVOKE TEMPORARY ON DATABASE $unknownDatabase FROM PUBLIC"
      ) -Context 'revoke public TEMPORARY on fresh unknown-COMMIT database'
    if ($revokeUnknownTemp.ExitCode -ne 0) {
      throw "unknown-COMMIT TEMPORARY revoke failed: $(Get-BoundedTail ($revokeUnknownTemp.StdErr + "`n" + $revokeUnknownTemp.StdOut))"
    }
    $installUnknownCandidate = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 180 `
      -AllowedExitCodes (0..255) -Arguments @(
        'exec','-e',"PGPASSWORD=$password",'-w',
        '/workspace/tests/candidates/finality_anchor_exact_ledger_pg_v2',
        $postgres,'psql','-X','-A','-t','-v','ON_ERROR_STOP=1',
        '-U','postgres','-d',$unknownDatabase,'-f','candidate.sql'
      ) -Context 'install candidate into fresh unknown-COMMIT database'
    if ($installUnknownCandidate.ExitCode -ne 0) {
      throw "unknown-COMMIT candidate install failed: $(Get-BoundedTail ($installUnknownCandidate.StdErr + "`n" + $installUnknownCandidate.StdOut))"
    }

    $proxyCommand = @'
set -eu
mkdir -p /tmp/home /tmp/go-build
exec go run ./tests/candidates/finality_anchor_exact_ledger_pg_v2/unknown_commit_proxy
'@
    Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 60 -Arguments (
      @('run','-d','--pull=never','--name',$unknownCommitProxy) + $labels + @(
        '--network',$network,'--read-only','--cap-drop','ALL',
        '--security-opt','no-new-privileges','--pids-limit','128',
        '--memory','512m','--memory-swap','512m','--cpus','1',
        '--tmpfs','/tmp:rw,exec,nosuid,nodev,size=536870912',
        '--mount',"type=bind,src=$root,dst=/workspace,readonly",'--workdir','/workspace',
        '--mount',"type=volume,src=$moduleCache,dst=/gomod,readonly",'--user','65532:65532',
        '-e','CGO_ENABLED=0','-e','GOFLAGS=-mod=readonly','-e','GOTOOLCHAIN=local',
        '-e','GOMODCACHE=/gomod','-e','GOCACHE=/tmp/go-build','-e','HOME=/tmp/home',
        '-e',"W2CPAY_EXACT_LEDGER_PG_V2_UNKNOWN_COMMIT_PROXY_UPSTREAM=${postgres}:5432",
        '-e','W2CPAY_EXACT_LEDGER_PG_V2_UNKNOWN_COMMIT_PROXY_LISTEN=:15432',
        $goImage,'sh','-euc',$proxyCommand
      )
    ) -Context 'start one-shot internal pgx COMMIT acknowledgement suppression proxy' | Out-Null
    $proxyStarted = $true

    $proxyReady = $false
    foreach ($attempt in 1..120) {
      $proxyLogProbe = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 10 `
        -AllowedExitCodes @(0,1) -Arguments @('logs','--tail','40',$unknownCommitProxy) `
        -Context 'probe pgx COMMIT acknowledgement proxy readiness'
      $proxyProbeText = $proxyLogProbe.StdOut + "`n" + $proxyLogProbe.StdErr
      if ($proxyProbeText -match '(?m)^W2CPAY_EXACT_LEDGER_PG_V2_UNKNOWN_COMMIT_PROXY_LISTENING address=:15432\r?$') {
        $proxyReady = $true
        break
      }
      $proxyState = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 10 `
        -AllowedExitCodes @(0,1) -Arguments @(
          'inspect','--format','{{.State.Running}}',$unknownCommitProxy
        ) -Context 'verify pgx COMMIT acknowledgement proxy remains running'
      if ($proxyState.ExitCode -ne 0 -or $proxyState.StdOut.Trim() -ne 'true') {
        throw "pgx COMMIT acknowledgement proxy exited before readiness: $(Get-BoundedTail $proxyProbeText 12000)"
      }
      Start-Sleep -Milliseconds 250
    }
    if (-not $proxyReady) {
      throw 'pgx COMMIT acknowledgement proxy did not become ready'
    }

    $unknownAdminDSN = "postgres://postgres:$password@$postgres`:5432/$unknownDatabase`?sslmode=disable"
    $unknownMutatorDSN = "postgres://w2cpay_fa_exact_pg_v2_mutator:candidate-mutator-only@$unknownCommitProxy`:15432/$unknownDatabase`?sslmode=disable"
    $unknownResolverDSN = "postgres://w2cpay_fa_exact_pg_v2_resolver:candidate-resolver-only@$postgres`:5432/$unknownDatabase`?sslmode=disable"
    $unknownCommitCommand = @'
set -eu
mkdir -p /tmp/home /tmp/go-build
go run -race ./tests/candidates/finality_anchor_exact_ledger_pg_v2/integration
'@
    $unknownCommitResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 240 `
      -AllowedExitCodes (0..255) -Arguments (
        @('run','--rm','--pull=never','--name',$goUnknownCommit) + $labels + @(
          '--network',$network,'--read-only','--cap-drop','ALL',
          '--security-opt','no-new-privileges','--pids-limit','256',
          '--memory','1g','--memory-swap','1g','--cpus','2',
          '--tmpfs','/tmp:rw,exec,nosuid,nodev,size=536870912',
          '--mount',"type=bind,src=$root,dst=/workspace,readonly",'--workdir','/workspace',
          '--mount',"type=volume,src=$moduleCache,dst=/gomod,readonly",'--user','65532:65532',
          '-e','CGO_ENABLED=1','-e','GOFLAGS=-mod=readonly','-e','GOTOOLCHAIN=local',
          '-e','GOMODCACHE=/gomod','-e','GOCACHE=/tmp/go-build','-e','HOME=/tmp/home',
          '-e','W2CPAY_EXACT_LEDGER_PG_V2_CASE=unknown-commit',
          '-e',"W2CPAY_EXACT_LEDGER_PG_V2_UNKNOWN_COMMIT_PROXY_HOST=$unknownCommitProxy",
          '-e',"W2CPAY_EXACT_LEDGER_PG_V2_ADMIN_DSN=$unknownAdminDSN",
          '-e',"W2CPAY_EXACT_LEDGER_PG_V2_MUTATOR_DSN=$unknownMutatorDSN",
          '-e',"W2CPAY_EXACT_LEDGER_PG_V2_RESOLVER_DSN=$unknownResolverDSN",
          $goImage,'sh','-euc',$unknownCommitCommand
        )
      ) -Context 'run real pgx lost-COMMIT-ACK and fresh exact Resolve integration'
    if ($unknownCommitResult.ExitCode -ne 0 -or
        $unknownCommitResult.StdOut -notmatch '(?m)^FINALITY_ANCHOR_EXACT_LEDGER_PG_V2_UNKNOWN_COMMIT_EXACTLY_ONCE_OK\|1\r?$' -or
        $unknownCommitResult.StdOut -notmatch '(?m)^FINALITY_ANCHOR_EXACT_LEDGER_PG_V2_UNKNOWN_COMMIT_RESOLVE_OK\|1\r?$') {
      throw "pgx lost-COMMIT-ACK integration failed: $(Get-BoundedTail ($unknownCommitResult.StdErr + "`n" + $unknownCommitResult.StdOut))"
    }

    $proxyWait = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 20 `
      -AllowedExitCodes @(0,1) -Arguments @('wait',$unknownCommitProxy) `
      -Context 'wait for one-shot pgx COMMIT acknowledgement proxy proof'
    if ($proxyWait.ExitCode -ne 0 -or $proxyWait.StdOut.Trim() -ne '0') {
      throw "pgx COMMIT acknowledgement proxy failed with container status: $($proxyWait.StdOut.Trim())"
    }
    $proxyLogs = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 15 `
      -AllowedExitCodes @(0,1) -Arguments @('logs','--tail','100',$unknownCommitProxy) `
      -Context 'read bounded pgx COMMIT acknowledgement proxy proof'
    $proxyProof = $proxyLogs.StdOut + "`n" + $proxyLogs.StdErr
    if ($proxyProof -notmatch '(?m)^W2CPAY_EXACT_LEDGER_PG_V2_UNKNOWN_COMMIT_PROXY_SESSION_READY\r?$' -or
        $proxyProof -notmatch '(?m)^W2CPAY_EXACT_LEDGER_PG_V2_UNKNOWN_COMMIT_PROXY_COMMIT_EXECUTION_OBSERVED protocol=simple\r?$' -or
        $proxyProof -notmatch '(?m)^W2CPAY_EXACT_LEDGER_PG_V2_UNKNOWN_COMMIT_PROXY_SUPPRESSED_COMMIT_ACK command_complete=true ready_idle=true messages=[1-9][0-9]* bytes=[1-9][0-9]*\r?$') {
      throw "pgx proxy omitted durable COMMIT acknowledgement suppression proof: $(Get-BoundedTail $proxyProof 12000)"
    }
    [void]$script:outputs.Add($unknownCommitResult.StdOut.Trim())
    [void]$script:outputs.Add('FINALITY_ANCHOR_EXACT_LEDGER_PG_V2_WIRE_COMMIT_ACK_SUPPRESSION_OK|1')
  } catch {
    $failure = $_
    if ($started) {
      $logs = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 20 `
        -AllowedExitCodes (0..255) -Arguments @('logs','--tail','300',$postgres) `
        -Context 'capture bounded exact-ledger pg V2 PostgreSQL diagnostics'
      [Console]::Error.WriteLine((Get-BoundedTail ($logs.StdErr + "`n" + $logs.StdOut)))
    }
    if ($proxyStarted) {
      try {
        $lostAckLogs = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 15 `
          -AllowedExitCodes @(0,1) -Arguments @('logs','--tail','120',$unknownCommitProxy) `
          -Context 'capture bounded pgx COMMIT acknowledgement proxy diagnostics'
        [Console]::Error.WriteLine((Get-BoundedTail ($lostAckLogs.StdErr + "`n" + $lostAckLogs.StdOut) 12000))
      } catch {
        [Console]::Error.WriteLine("proxy diagnostic capture failed: $($_.Exception.Message)")
      }
    }
    throw $failure
  }
}

$combined = $script:outputs -join "`n"
if ($combined -notmatch 'FINALITY_ANCHOR_EXACT_LEDGER_PG_V2_CONTRACT_OK\|1') {
  throw 'exact-ledger pg V2 contract success marker is missing'
}
if ($combined -notmatch 'FINALITY_ANCHOR_EXACT_LEDGER_PG_V2_GO_SQL_RESOLVE_OK\|1') {
  throw 'exact-ledger pg V2 real pgx integration success marker is missing'
}
if ($combined -notmatch 'FINALITY_ANCHOR_EXACT_LEDGER_PG_V2_UNKNOWN_COMMIT_EXACTLY_ONCE_OK\|1' -or
    $combined -notmatch 'FINALITY_ANCHOR_EXACT_LEDGER_PG_V2_UNKNOWN_COMMIT_RESOLVE_OK\|1' -or
    $combined -notmatch 'FINALITY_ANCHOR_EXACT_LEDGER_PG_V2_WIRE_COMMIT_ACK_SUPPRESSION_OK\|1') {
  throw 'exact-ledger pg V2 lost-COMMIT-ACK or wire suppression marker is missing'
}
foreach ($marker in @(
  'FINALITY_ANCHOR_EXACT_LEDGER_PG_V2_SAME_KEY_BARRIER_OK\|1',
  'FINALITY_ANCHOR_EXACT_LEDGER_PG_V2_STATE_CAS_OK\|1',
  'FINALITY_ANCHOR_EXACT_LEDGER_PG_V2_CALLBACK_ROLLBACK_OK\|1',
  'FINALITY_ANCHOR_EXACT_LEDGER_PG_V2_CLOCK_POLICY_LOCK_OK\|1',
	'FINALITY_ANCHOR_WITNESS_HA_FENCE_PG_V3_SQL_CONTRACT_OK\|1',
	'FINALITY_ANCHOR_WITNESS_HA_FENCE_PG_V3_DYNAMIC_ACL_DRIFT_OK\|1',
	'FINALITY_ANCHOR_WITNESS_HA_FENCE_PG_V3_HTTP_RECORD_OK\|1',
	'FINALITY_ANCHOR_WITNESS_HA_FENCE_PG_V3_ADVANCE_RACE_OK\|1',
	'FINALITY_ANCHOR_WITNESS_HA_FENCE_PG_V3_STALE_ZERO_FACTORY_OK\|1',
  'FINALITY_ANCHOR_EXACT_LEDGER_PG_V2_ATOMIC_COVERAGE\|(?:8[0-9](?:\.[0-9]+)?|9[0-9](?:\.[0-9]+)?|100(?:\.0+)?)%'
)) {
  if ($combined -notmatch $marker) {
    throw "exact-ledger pg V2 evidence marker is missing or below threshold: $marker"
  }
}
Write-Output $combined
Write-Host "W2CPAY_TEST_RUN_ID=$($script:runId)"
Write-Host 'DOCKER_RESIDUE=0'
Write-Host 'H1_FINALITY_ANCHOR_EXACT_LEDGER_PG_V2_CANDIDATE_OK|1'
Write-Host 'H1_POSTGRESQL_HA_FENCE_PG_V3_CANDIDATE_OK|1'
Write-Host 'H1_POSTGRESQL_HA_FENCE=ABSENT'
Write-Host 'H1_REAL_WITNESS_HTTP_MTLS_AUTHORITY=ABSENT'
Write-Host 'H1_PRODUCTION_WORKFLOW_AUTHORITY=ABSENT'
Write-Host 'H1_EXTERNAL_RESTORE_FLOOR=ABSENT'
Write-Host 'H1_STATUS=OPEN'
Write-Host 'SCHEMA_MAX=54'
