[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

if ($env:W2CPAY_RUN_FINALITY_ANCHOR_WITNESS_INTENT_PG_V2_CANDIDATE -ne
    'I_UNDERSTAND_THIS_CREATES_AND_DESTROYS_ONE_DISPOSABLE_WITNESS_INTENT_PG16_FIXTURE') {
  throw 'explicit disposable Witness intent pg V2 candidate opt-in required'
}

$root = (Resolve-Path (Join-Path $PSScriptRoot '..\..\..')).Path
Import-Module (Join-Path $root 'tests\docker\W2CPayDockerTestLifecycle.psd1') -Force

$releaseSource = Get-Content -Raw -LiteralPath (Join-Path $root 'internal\platform\migration\migration.go')
if ($releaseSource -notmatch '(?m)^\s*ReleaseSchemaMax\s+uint\s*=\s*54\s*$') {
  throw 'compiled ReleaseSchemaMax is not exactly 54'
}
foreach ($candidateFile in @(
  'candidate.sql',
  'commit_rollback_fault.sql',
  'contract.sql',
  'README.md',
  'integration\fixture_test.go',
  'integration\store_test.go',
  'integration\unknown_commit_test.go',
  'unknown_commit_proxy\main.go',
  'unknown_commit_proxy\main_test.go'
)) {
  if (-not (Test-Path -LiteralPath (Join-Path $PSScriptRoot $candidateFile) -PathType Leaf)) {
    throw "Witness intent pg V2 candidate file is unavailable: $candidateFile"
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

Invoke-W2CPayDockerTestScope -NamePrefix 'w2cpay-witness-intent-pg-v2' -Body {
  param($run)
  $script:runId = $run.RunId
  $labels = @(Get-W2CPayDockerTestLabelArguments -Run $run)
  $network = New-W2CPayDockerTestResourceName -Run $run -Component 'net'
  $pgVolume = New-W2CPayDockerTestResourceName -Run $run -Component 'pgdata'
  $moduleCache = New-W2CPayDockerTestResourceName -Run $run -Component 'gomod'
  $postgres = New-W2CPayDockerTestResourceName -Run $run -Component 'pg16'
  $goDownload = New-W2CPayDockerTestResourceName -Run $run -Component 'go-download'
  $goStatic = New-W2CPayDockerTestResourceName -Run $run -Component 'go-static'
  $goIntegration = New-W2CPayDockerTestResourceName -Run $run -Component 'go-integration'
  $goUnknown = New-W2CPayDockerTestResourceName -Run $run -Component 'go-unknown'
  $goUnknownRollback = New-W2CPayDockerTestResourceName -Run $run -Component 'go-unknown-rollback'
  $proxy = New-W2CPayDockerTestResourceName -Run $run -Component 'commit-ack-proxy'
  $rollbackProxy = New-W2CPayDockerTestResourceName -Run $run -Component 'rollback-ack-proxy'
  $database = 'witness_intent_pg_v2'
  $unknownDatabase = 'witness_intent_pg_v2_unknown'
  $rollbackDatabase = 'witness_intent_pg_v2_rollback'
  $password = 'fixture-' + $run.RunId.Substring(0, 16)
  $postgresStarted = $false
  $proxyStarted = $false
  $rollbackProxyStarted = $false
  try {
    Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments @('image','inspect',$postgresImage) `
      -Context 'verify pinned PostgreSQL Witness intent candidate image' | Out-Null
    Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments @('image','inspect',$goImage) `
      -Context 'verify pinned Go Witness intent candidate image' | Out-Null

    Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments (
      @('volume','create') + $labels + @($moduleCache)
    ) -Context 'create disposable Witness intent Go module cache' | Out-Null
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
      ) -Context 'preload disposable Witness intent Go module cache'
    if ($downloadResult.ExitCode -ne 0) {
      throw "Go module preload failed: $(Get-BoundedTail ($downloadResult.StdErr + "`n" + $downloadResult.StdOut))"
    }

    $staticCommand = @'
set -eu
unformatted="$(gofmt -l internal/finalityanchorwitnessintentv2/*.go internal/finalityanchorwitnessintentpgv2/*.go tests/candidates/finality_anchor_witness_intent_pg_v2/integration/*.go tests/candidates/finality_anchor_witness_intent_pg_v2/unknown_commit_proxy/*.go)"
if [ -n "$unformatted" ]; then
  echo "gofmt required: $unformatted" >&2
  exit 1
fi
go test -race -count=1 ./internal/finalityanchorwitnessintentv2 ./internal/finalityanchorwitnessintentpgv2
go test -count=1 ./tests/candidates/finality_anchor_witness_intent_pg_v2/integration
go test -race -count=1 ./tests/candidates/finality_anchor_witness_intent_pg_v2/unknown_commit_proxy
'@
    $staticResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 300 `
      -AllowedExitCodes (0..255) -Arguments (
        @('run','--rm','--pull=never','--name',$goStatic) + $labels + @(
          '--network','none','--read-only','--cap-drop','ALL',
          '--security-opt','no-new-privileges','--pids-limit','256',
          '--memory','1g','--memory-swap','1g','--cpus','2',
          '--tmpfs','/tmp:rw,exec,nosuid,nodev,size=536870912',
          '--mount',"type=bind,src=$root,dst=/workspace,readonly",'--workdir','/workspace',
          '--mount',"type=volume,src=$moduleCache,dst=/gomod,readonly",
          '--user','65532:65532','-e','CGO_ENABLED=1','-e','GOFLAGS=-mod=readonly',
          '-e','GOTOOLCHAIN=local','-e','GOMODCACHE=/gomod','-e','GOCACHE=/tmp/go-build','-e','HOME=/tmp/home',
          $goImage,'sh','-euc',$staticCommand
        )
      ) -Context 'run race-enabled Witness intent unit and AST contracts'
    if ($staticResult.ExitCode -ne 0) {
      throw "Go static tests failed: $(Get-BoundedTail ($staticResult.StdErr + "`n" + $staticResult.StdOut))"
    }

    Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments (
      @('network','create','--internal') + $labels + @($network)
    ) -Context 'create Witness intent internal test network' | Out-Null
    Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments (
      @('volume','create') + $labels + @($pgVolume)
    ) -Context 'create Witness intent PostgreSQL data volume' | Out-Null
    Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 60 -Arguments (
      @('run','-d','--pull=never','--name',$postgres) + $labels + @(
        '--network',$network,
        '--mount',"type=bind,src=$root,dst=/workspace,readonly",
        '--mount',"type=volume,src=$pgVolume,dst=/var/lib/postgresql/data",
        '--pids-limit','256','--memory','1g','--memory-swap','1g','--cpus','2',
        '-e',"POSTGRES_DB=$database",'-e','POSTGRES_USER=postgres',
        '-e',"POSTGRES_PASSWORD=$password",$postgresImage,
        'postgres','-c','synchronous_commit=on','-c','fsync=on','-c','full_page_writes=on'
      )
    ) -Context 'start one disposable Witness intent PostgreSQL fixture' | Out-Null
    $postgresStarted = $true

    $ready = $false
    foreach ($attempt in 1..80) {
      $probe = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 10 `
        -AllowedExitCodes @(0,1,2) -Arguments @(
          'exec','-e',"PGPASSWORD=$password",$postgres,'pg_isready',
          '-h','127.0.0.1','-U','postgres','-d',$database
        ) -Context 'probe Witness intent PostgreSQL fixture'
      if ($probe.ExitCode -eq 0) { $ready = $true; break }
      Start-Sleep -Milliseconds 250
    }
    if (-not $ready) { throw 'Witness intent PostgreSQL fixture did not become ready' }

    $revokeTemp = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 60 `
      -AllowedExitCodes (0..255) -Arguments @(
        'exec','-e',"PGPASSWORD=$password",$postgres,'psql','-X','-v','ON_ERROR_STOP=1',
        '-U','postgres','-d','postgres','-c',"REVOKE TEMPORARY ON DATABASE $database FROM PUBLIC"
      ) -Context 'revoke PUBLIC TEMPORARY on Witness intent database'
    if ($revokeTemp.ExitCode -ne 0) {
      throw "TEMPORARY revoke failed: $(Get-BoundedTail ($revokeTemp.StdErr + "`n" + $revokeTemp.StdOut))"
    }

    foreach ($sqlFile in @('candidate.sql','contract.sql')) {
      $sqlResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 180 `
        -AllowedExitCodes (0..255) -Arguments @(
          'exec','-e',"PGPASSWORD=$password",'-w',
          '/workspace/tests/candidates/finality_anchor_witness_intent_pg_v2',
          $postgres,'psql','-X','-A','-t','-v','ON_ERROR_STOP=1',
          '-U','postgres','-d',$database,'-f',$sqlFile
        ) -Context "run Witness intent pg V2 $sqlFile"
      if ($sqlResult.ExitCode -ne 0) {
        throw "$sqlFile failed: $(Get-BoundedTail ($sqlResult.StdErr + "`n" + $sqlResult.StdOut))"
      }
      [void]$script:outputs.Add($sqlResult.StdOut.Trim())
    }

    $adminDSN = "postgres://postgres:$password@$postgres`:5432/$database`?sslmode=disable"
    $creatorADSN = "postgres://w2cpay_fa_witness_intent_pg_v2_creator_a:candidate-creator-a-only@$postgres`:5432/$database`?sslmode=disable"
    $creatorBDSN = "postgres://w2cpay_fa_witness_intent_pg_v2_creator_b:candidate-creator-b-only@$postgres`:5432/$database`?sslmode=disable"
    $integrationCommand = @'
set -eu
mkdir -p /tmp/home /tmp/go-build
coverage_file=/tmp/finality-anchor-witness-intent-pg-v2.cover
go test -v -race -count=1 -covermode=atomic \
  -coverpkg=./internal/finalityanchorwitnessintentpgv2 \
  -coverprofile="$coverage_file" \
  ./internal/finalityanchorwitnessintentpgv2 \
  ./tests/candidates/finality_anchor_witness_intent_pg_v2/integration
coverage="$(go tool cover -func="$coverage_file" | awk '/^total:/ {gsub(/%/, "", $3); print $3}')"
if [ -z "$coverage" ]; then
  echo 'Witness intent pgv2 atomic coverage total is missing' >&2
  exit 1
fi
awk -v coverage="$coverage" 'BEGIN { if ((coverage + 0) < 80.0) exit 1 }' || {
  echo "Witness intent pgv2 atomic coverage below 80%: ${coverage}%" >&2
  exit 1
}
echo "FINALITY_ANCHOR_WITNESS_INTENT_PG_V2_ATOMIC_COVERAGE|${coverage}%"
'@
    $integrationResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 300 `
      -AllowedExitCodes (0..255) -Arguments (
        @('run','--rm','--pull=never','--name',$goIntegration) + $labels + @(
          '--network',$network,'--read-only','--cap-drop','ALL',
          '--security-opt','no-new-privileges','--pids-limit','512',
          '--memory','1536m','--memory-swap','1536m','--cpus','3',
          '--tmpfs','/tmp:rw,exec,nosuid,nodev,size=536870912',
          '--mount',"type=bind,src=$root,dst=/workspace,readonly",'--workdir','/workspace',
          '--mount',"type=volume,src=$moduleCache,dst=/gomod,readonly",
          '--user','65532:65532','-e','CGO_ENABLED=1','-e','GOFLAGS=-mod=readonly',
          '-e','GOTOOLCHAIN=local','-e','GOMODCACHE=/gomod','-e','GOCACHE=/tmp/go-build','-e','HOME=/tmp/home',
          '-e',"W2CPAY_WITNESS_INTENT_PG_V2_ADMIN_DSN=$adminDSN",
          '-e',"W2CPAY_WITNESS_INTENT_PG_V2_CREATOR_A_DSN=$creatorADSN",
          '-e',"W2CPAY_WITNESS_INTENT_PG_V2_CREATOR_B_DSN=$creatorBDSN",
          $goImage,'sh','-euc',$integrationCommand
        )
      ) -Context 'run race-enabled real Witness intent PostgreSQL integration and atomic coverage'
    if ($integrationResult.ExitCode -ne 0) {
      throw "Witness intent integration failed: $(Get-BoundedTail ($integrationResult.StdErr + "`n" + $integrationResult.StdOut))"
    }
    [void]$script:outputs.Add($integrationResult.StdOut.Trim())

    # Use a fresh database in the same PostgreSQL fixture for the lost-COMMIT
    # acknowledgement case. The proxy is one-shot and test-owned.
    $created = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 90 `
      -AllowedExitCodes (0..255) -Arguments @(
        'exec','-e',"PGPASSWORD=$password",$postgres,'createdb','-U','postgres',$unknownDatabase
      ) -Context 'create fresh Witness intent unknown-COMMIT database'
    if ($created.ExitCode -ne 0) {
      throw "unknown-COMMIT database creation failed: $(Get-BoundedTail ($created.StdErr + "`n" + $created.StdOut))"
    }
    $revokeUnknownTemp = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 60 `
      -AllowedExitCodes (0..255) -Arguments @(
        'exec','-e',"PGPASSWORD=$password",$postgres,'psql','-X','-v','ON_ERROR_STOP=1',
        '-U','postgres','-d','postgres','-c',"REVOKE TEMPORARY ON DATABASE $unknownDatabase FROM PUBLIC"
      ) -Context 'revoke PUBLIC TEMPORARY on unknown-COMMIT database'
    if ($revokeUnknownTemp.ExitCode -ne 0) {
      throw "unknown-COMMIT TEMPORARY revoke failed: $(Get-BoundedTail ($revokeUnknownTemp.StdErr + "`n" + $revokeUnknownTemp.StdOut))"
    }
    $installUnknown = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 180 `
      -AllowedExitCodes (0..255) -Arguments @(
        'exec','-e',"PGPASSWORD=$password",'-w',
        '/workspace/tests/candidates/finality_anchor_witness_intent_pg_v2',
        $postgres,'psql','-X','-A','-t','-v','ON_ERROR_STOP=1',
        '-U','postgres','-d',$unknownDatabase,'-f','candidate.sql'
      ) -Context 'install candidate in fresh Witness intent unknown-COMMIT database'
    if ($installUnknown.ExitCode -ne 0) {
      throw "unknown-COMMIT candidate install failed: $(Get-BoundedTail ($installUnknown.StdErr + "`n" + $installUnknown.StdOut))"
    }

    $proxyCommand = @'
set -eu
mkdir -p /tmp/home /tmp/go-build
exec go run ./tests/candidates/finality_anchor_witness_intent_pg_v2/unknown_commit_proxy
'@
    Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 60 -Arguments (
      @('run','-d','--pull=never','--name',$proxy) + $labels + @(
        '--network',$network,'--read-only','--cap-drop','ALL',
        '--security-opt','no-new-privileges','--pids-limit','128',
        '--memory','512m','--memory-swap','512m','--cpus','1',
        '--tmpfs','/tmp:rw,exec,nosuid,nodev,size=536870912',
        '--mount',"type=bind,src=$root,dst=/workspace,readonly",'--workdir','/workspace',
        '--mount',"type=volume,src=$moduleCache,dst=/gomod,readonly",'--user','65532:65532',
        '-e','CGO_ENABLED=0','-e','GOFLAGS=-mod=readonly','-e','GOTOOLCHAIN=local',
        '-e','GOMODCACHE=/gomod','-e','GOCACHE=/tmp/go-build','-e','HOME=/tmp/home',
        '-e',"W2CPAY_WITNESS_INTENT_PG_V2_UNKNOWN_COMMIT_PROXY_UPSTREAM=${postgres}:5432",
        '-e','W2CPAY_WITNESS_INTENT_PG_V2_UNKNOWN_COMMIT_PROXY_LISTEN=:15432',
        '-e','W2CPAY_WITNESS_INTENT_PG_V2_UNKNOWN_COMMIT_PROXY_OUTCOME=commit',
        $goImage,'sh','-euc',$proxyCommand
      )
    ) -Context 'start one-shot Witness intent COMMIT acknowledgement proxy' | Out-Null
    $proxyStarted = $true

    $proxyReady = $false
    foreach ($attempt in 1..120) {
      $proxyLogs = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 10 `
        -AllowedExitCodes @(0,1) -Arguments @('logs','--tail','40',$proxy) `
        -Context 'probe Witness intent COMMIT proxy readiness'
      $probeText = $proxyLogs.StdOut + "`n" + $proxyLogs.StdErr
      if ($probeText -match '(?m)^W2CPAY_WITNESS_INTENT_PG_V2_UNKNOWN_COMMIT_PROXY_LISTENING address=:15432\r?$') {
        $proxyReady = $true
        break
      }
      $state = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 10 `
        -AllowedExitCodes @(0,1) -Arguments @('inspect','--format','{{.State.Running}}',$proxy) `
        -Context 'verify Witness intent COMMIT proxy remains running'
      if ($state.ExitCode -ne 0 -or $state.StdOut.Trim() -ne 'true') {
        throw "Witness intent COMMIT proxy exited before readiness: $(Get-BoundedTail $probeText 12000)"
      }
      Start-Sleep -Milliseconds 250
    }
    if (-not $proxyReady) { throw 'Witness intent COMMIT proxy did not become ready' }

    $unknownAdminDSN = "postgres://postgres:$password@$postgres`:5432/$unknownDatabase`?sslmode=disable"
    $unknownProxyDSN = "postgres://w2cpay_fa_witness_intent_pg_v2_creator_a:candidate-creator-a-only@$proxy`:15432/$unknownDatabase`?sslmode=disable"
    $unknownDirectDSN = "postgres://w2cpay_fa_witness_intent_pg_v2_creator_a:candidate-creator-a-only@$postgres`:5432/$unknownDatabase`?sslmode=disable"
    $unknownCommand = @'
set -eu
mkdir -p /tmp/home /tmp/go-build
go test -v -race -count=1 -run '^TestRealUnknownCommitRecoversOnlyAsExactExistingV2$' ./tests/candidates/finality_anchor_witness_intent_pg_v2/integration
'@
    $unknownResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 240 `
      -AllowedExitCodes (0..255) -Arguments (
        @('run','--rm','--pull=never','--name',$goUnknown) + $labels + @(
          '--network',$network,'--read-only','--cap-drop','ALL',
          '--security-opt','no-new-privileges','--pids-limit','256',
          '--memory','1g','--memory-swap','1g','--cpus','2',
          '--tmpfs','/tmp:rw,exec,nosuid,nodev,size=536870912',
          '--mount',"type=bind,src=$root,dst=/workspace,readonly",'--workdir','/workspace',
          '--mount',"type=volume,src=$moduleCache,dst=/gomod,readonly",'--user','65532:65532',
          '-e','CGO_ENABLED=1','-e','GOFLAGS=-mod=readonly','-e','GOTOOLCHAIN=local',
          '-e','GOMODCACHE=/gomod','-e','GOCACHE=/tmp/go-build','-e','HOME=/tmp/home',
          '-e','W2CPAY_WITNESS_INTENT_PG_V2_CASE=unknown-commit',
          '-e',"W2CPAY_WITNESS_INTENT_PG_V2_UNKNOWN_COMMIT_PROXY_HOST=$proxy",
          '-e',"W2CPAY_WITNESS_INTENT_PG_V2_ADMIN_DSN=$unknownAdminDSN",
          '-e',"W2CPAY_WITNESS_INTENT_PG_V2_UNKNOWN_PROXY_CREATOR_DSN=$unknownProxyDSN",
          '-e',"W2CPAY_WITNESS_INTENT_PG_V2_CREATOR_A_DSN=$unknownDirectDSN",
          $goImage,'sh','-euc',$unknownCommand
        )
      ) -Context 'run real lost-COMMIT-ack and exact-existing-only recovery'
    if ($unknownResult.ExitCode -ne 0 -or
        $unknownResult.StdOut -notmatch 'FINALITY_ANCHOR_WITNESS_INTENT_PG_V2_UNKNOWN_COMMIT_EXISTING_ONLY_OK\|1') {
      throw "Witness intent unknown-COMMIT integration failed: $(Get-BoundedTail ($unknownResult.StdErr + "`n" + $unknownResult.StdOut))"
    }

    $proxyWait = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 20 `
      -AllowedExitCodes @(0,1) -Arguments @('wait',$proxy) `
      -Context 'wait for one-shot Witness intent COMMIT proxy proof'
    if ($proxyWait.ExitCode -ne 0 -or $proxyWait.StdOut.Trim() -ne '0') {
      throw "Witness intent COMMIT proxy failed: $($proxyWait.StdOut.Trim())"
    }
    $proxyLogs = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 15 `
      -AllowedExitCodes @(0,1) -Arguments @('logs','--tail','100',$proxy) `
      -Context 'read bounded Witness intent COMMIT proxy proof'
    $proxyProof = $proxyLogs.StdOut + "`n" + $proxyLogs.StdErr
    if ($proxyProof -notmatch '(?m)^W2CPAY_WITNESS_INTENT_PG_V2_UNKNOWN_COMMIT_PROXY_SESSION_READY\r?$' -or
        $proxyProof -notmatch '(?m)^W2CPAY_WITNESS_INTENT_PG_V2_UNKNOWN_COMMIT_PROXY_COMMIT_EXECUTION_OBSERVED protocol=(?:simple|extended)\r?$' -or
        $proxyProof -notmatch '(?m)^W2CPAY_WITNESS_INTENT_PG_V2_UNKNOWN_COMMIT_PROXY_UPSTREAM_OUTCOME commit command_complete=true error_response=false ready_idle=true\r?$' -or
        $proxyProof -notmatch '(?m)^W2CPAY_WITNESS_INTENT_PG_V2_UNKNOWN_COMMIT_PROXY_SUPPRESSED_COMMIT_ACK outcome=commit messages=[1-9][0-9]* bytes=[1-9][0-9]*\r?$') {
      throw "Witness intent COMMIT proxy omitted durable acknowledgement proof: $(Get-BoundedTail $proxyProof 12000)"
    }
    [void]$script:outputs.Add($unknownResult.StdOut.Trim())
    [void]$script:outputs.Add('FINALITY_ANCHOR_WITNESS_INTENT_PG_V2_WIRE_COMMIT_ACK_SUPPRESSION_OK|1')

    # A second fresh database proves the other ambiguous terminal state:
    # COMMIT is executed, a deferred constraint makes PostgreSQL roll it back,
    # and the proxy suppresses ErrorResponse + ReadyForQuery. The client still
    # returns UNKNOWN, then an exact fresh direct attempt may be the sole NEW.
    $createdRollback = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 90 `
      -AllowedExitCodes (0..255) -Arguments @(
        'exec','-e',"PGPASSWORD=$password",$postgres,'createdb','-U','postgres',$rollbackDatabase
      ) -Context 'create fresh Witness intent COMMIT-rollback database'
    if ($createdRollback.ExitCode -ne 0) {
      throw "COMMIT-rollback database creation failed: $(Get-BoundedTail ($createdRollback.StdErr + "`n" + $createdRollback.StdOut))"
    }
    $revokeRollbackTemp = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 60 `
      -AllowedExitCodes (0..255) -Arguments @(
        'exec','-e',"PGPASSWORD=$password",$postgres,'psql','-X','-v','ON_ERROR_STOP=1',
        '-U','postgres','-d','postgres','-c',"REVOKE TEMPORARY ON DATABASE $rollbackDatabase FROM PUBLIC"
      ) -Context 'revoke PUBLIC TEMPORARY on COMMIT-rollback database'
    if ($revokeRollbackTemp.ExitCode -ne 0) {
      throw "COMMIT-rollback TEMPORARY revoke failed: $(Get-BoundedTail ($revokeRollbackTemp.StdErr + "`n" + $revokeRollbackTemp.StdOut))"
    }
    foreach ($rollbackSQL in @('candidate.sql','commit_rollback_fault.sql')) {
      $installRollback = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 180 `
        -AllowedExitCodes (0..255) -Arguments @(
          'exec','-e',"PGPASSWORD=$password",'-w',
          '/workspace/tests/candidates/finality_anchor_witness_intent_pg_v2',
          $postgres,'psql','-X','-A','-t','-v','ON_ERROR_STOP=1',
          '-U','postgres','-d',$rollbackDatabase,'-f',$rollbackSQL
        ) -Context "install $rollbackSQL in fresh Witness intent COMMIT-rollback database"
      if ($installRollback.ExitCode -ne 0) {
        throw "COMMIT-rollback $rollbackSQL install failed: $(Get-BoundedTail ($installRollback.StdErr + "`n" + $installRollback.StdOut))"
      }
    }

    Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 60 -Arguments (
      @('run','-d','--pull=never','--name',$rollbackProxy) + $labels + @(
        '--network',$network,'--read-only','--cap-drop','ALL',
        '--security-opt','no-new-privileges','--pids-limit','128',
        '--memory','512m','--memory-swap','512m','--cpus','1',
        '--tmpfs','/tmp:rw,exec,nosuid,nodev,size=536870912',
        '--mount',"type=bind,src=$root,dst=/workspace,readonly",'--workdir','/workspace',
        '--mount',"type=volume,src=$moduleCache,dst=/gomod,readonly",'--user','65532:65532',
        '-e','CGO_ENABLED=0','-e','GOFLAGS=-mod=readonly','-e','GOTOOLCHAIN=local',
        '-e','GOMODCACHE=/gomod','-e','GOCACHE=/tmp/go-build','-e','HOME=/tmp/home',
        '-e',"W2CPAY_WITNESS_INTENT_PG_V2_UNKNOWN_COMMIT_PROXY_UPSTREAM=${postgres}:5432",
        '-e','W2CPAY_WITNESS_INTENT_PG_V2_UNKNOWN_COMMIT_PROXY_LISTEN=:15432',
        '-e','W2CPAY_WITNESS_INTENT_PG_V2_UNKNOWN_COMMIT_PROXY_OUTCOME=rollback',
        $goImage,'sh','-euc',$proxyCommand
      )
    ) -Context 'start one-shot Witness intent COMMIT-rollback acknowledgement proxy' | Out-Null
    $rollbackProxyStarted = $true

    $rollbackProxyReady = $false
    foreach ($attempt in 1..120) {
      $rollbackLogs = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 10 `
        -AllowedExitCodes @(0,1) -Arguments @('logs','--tail','40',$rollbackProxy) `
        -Context 'probe Witness intent COMMIT-rollback proxy readiness'
      $rollbackProbeText = $rollbackLogs.StdOut + "`n" + $rollbackLogs.StdErr
      if ($rollbackProbeText -match '(?m)^W2CPAY_WITNESS_INTENT_PG_V2_UNKNOWN_COMMIT_PROXY_LISTENING address=:15432\r?$') {
        $rollbackProxyReady = $true
        break
      }
      $rollbackState = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 10 `
        -AllowedExitCodes @(0,1) -Arguments @('inspect','--format','{{.State.Running}}',$rollbackProxy) `
        -Context 'verify Witness intent COMMIT-rollback proxy remains running'
      if ($rollbackState.ExitCode -ne 0 -or $rollbackState.StdOut.Trim() -ne 'true') {
        throw "Witness intent COMMIT-rollback proxy exited before readiness: $(Get-BoundedTail $rollbackProbeText 12000)"
      }
      Start-Sleep -Milliseconds 250
    }
    if (-not $rollbackProxyReady) { throw 'Witness intent COMMIT-rollback proxy did not become ready' }

    $rollbackAdminDSN = "postgres://postgres:$password@$postgres`:5432/$rollbackDatabase`?sslmode=disable"
    $rollbackProxyDSN = "postgres://w2cpay_fa_witness_intent_pg_v2_creator_a:candidate-creator-a-only@$rollbackProxy`:15432/$rollbackDatabase`?sslmode=disable"
    $rollbackDirectDSN = "postgres://w2cpay_fa_witness_intent_pg_v2_creator_a:candidate-creator-a-only@$postgres`:5432/$rollbackDatabase`?sslmode=disable"
    $unknownRollbackCommand = @'
set -eu
mkdir -p /tmp/home /tmp/go-build
go test -v -race -count=1 -run '^TestRealUnknownRollbackAllowsOneFreshKnownNewV2$' ./tests/candidates/finality_anchor_witness_intent_pg_v2/integration
'@
    $unknownRollbackResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 240 `
      -AllowedExitCodes (0..255) -Arguments (
        @('run','--rm','--pull=never','--name',$goUnknownRollback) + $labels + @(
          '--network',$network,'--read-only','--cap-drop','ALL',
          '--security-opt','no-new-privileges','--pids-limit','256',
          '--memory','1g','--memory-swap','1g','--cpus','2',
          '--tmpfs','/tmp:rw,exec,nosuid,nodev,size=536870912',
          '--mount',"type=bind,src=$root,dst=/workspace,readonly",'--workdir','/workspace',
          '--mount',"type=volume,src=$moduleCache,dst=/gomod,readonly",'--user','65532:65532',
          '-e','CGO_ENABLED=1','-e','GOFLAGS=-mod=readonly','-e','GOTOOLCHAIN=local',
          '-e','GOMODCACHE=/gomod','-e','GOCACHE=/tmp/go-build','-e','HOME=/tmp/home',
          '-e','W2CPAY_WITNESS_INTENT_PG_V2_CASE=unknown-rollback',
          '-e',"W2CPAY_WITNESS_INTENT_PG_V2_UNKNOWN_COMMIT_PROXY_HOST=$rollbackProxy",
          '-e',"W2CPAY_WITNESS_INTENT_PG_V2_ADMIN_DSN=$rollbackAdminDSN",
          '-e',"W2CPAY_WITNESS_INTENT_PG_V2_UNKNOWN_PROXY_CREATOR_DSN=$rollbackProxyDSN",
          '-e',"W2CPAY_WITNESS_INTENT_PG_V2_CREATOR_A_DSN=$rollbackDirectDSN",
          $goImage,'sh','-euc',$unknownRollbackCommand
        )
      ) -Context 'run real COMMIT-attempt rollback and fresh exact known-new recovery'
    if ($unknownRollbackResult.ExitCode -ne 0 -or
        $unknownRollbackResult.StdOut -notmatch 'FINALITY_ANCHOR_WITNESS_INTENT_PG_V2_UNKNOWN_ROLLBACK_FRESH_NEW_OK\|1') {
      throw "Witness intent COMMIT-rollback integration failed: $(Get-BoundedTail ($unknownRollbackResult.StdErr + "`n" + $unknownRollbackResult.StdOut))"
    }

    $rollbackProxyWait = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 20 `
      -AllowedExitCodes @(0,1) -Arguments @('wait',$rollbackProxy) `
      -Context 'wait for one-shot Witness intent COMMIT-rollback proxy proof'
    if ($rollbackProxyWait.ExitCode -ne 0 -or $rollbackProxyWait.StdOut.Trim() -ne '0') {
      throw "Witness intent COMMIT-rollback proxy failed: $($rollbackProxyWait.StdOut.Trim())"
    }
    $rollbackProxyLogs = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 15 `
      -AllowedExitCodes @(0,1) -Arguments @('logs','--tail','100',$rollbackProxy) `
      -Context 'read bounded Witness intent COMMIT-rollback proxy proof'
    $rollbackProxyProof = $rollbackProxyLogs.StdOut + "`n" + $rollbackProxyLogs.StdErr
    if ($rollbackProxyProof -notmatch '(?m)^W2CPAY_WITNESS_INTENT_PG_V2_UNKNOWN_COMMIT_PROXY_SESSION_READY\r?$' -or
        $rollbackProxyProof -notmatch '(?m)^W2CPAY_WITNESS_INTENT_PG_V2_UNKNOWN_COMMIT_PROXY_COMMIT_EXECUTION_OBSERVED protocol=(?:simple|extended)\r?$' -or
        $rollbackProxyProof -notmatch '(?m)^W2CPAY_WITNESS_INTENT_PG_V2_UNKNOWN_COMMIT_PROXY_UPSTREAM_OUTCOME rollback command_complete=false error_response=true ready_idle=true\r?$' -or
        $rollbackProxyProof -notmatch '(?m)^W2CPAY_WITNESS_INTENT_PG_V2_UNKNOWN_COMMIT_PROXY_SUPPRESSED_COMMIT_ACK outcome=rollback messages=[1-9][0-9]* bytes=[1-9][0-9]*\r?$') {
      throw "Witness intent COMMIT-rollback proxy omitted rollback proof: $(Get-BoundedTail $rollbackProxyProof 12000)"
    }
    [void]$script:outputs.Add($unknownRollbackResult.StdOut.Trim())
    [void]$script:outputs.Add('FINALITY_ANCHOR_WITNESS_INTENT_PG_V2_WIRE_ROLLBACK_ACK_SUPPRESSION_OK|1')
  } catch {
    $failure = $_
    if ($postgresStarted) {
      $logs = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 20 `
        -AllowedExitCodes (0..255) -Arguments @('logs','--tail','300',$postgres) `
        -Context 'capture bounded Witness intent PostgreSQL diagnostics'
      [Console]::Error.WriteLine((Get-BoundedTail ($logs.StdErr + "`n" + $logs.StdOut)))
    }
    if ($proxyStarted) {
      try {
        $lostAckLogs = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 15 `
          -AllowedExitCodes @(0,1) -Arguments @('logs','--tail','120',$proxy) `
          -Context 'capture bounded Witness intent COMMIT proxy diagnostics'
        [Console]::Error.WriteLine((Get-BoundedTail ($lostAckLogs.StdErr + "`n" + $lostAckLogs.StdOut) 12000))
      } catch {
        [Console]::Error.WriteLine("proxy diagnostic capture failed: $($_.Exception.Message)")
      }
    }
    if ($rollbackProxyStarted) {
      try {
        $rollbackAckLogs = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 15 `
          -AllowedExitCodes @(0,1) -Arguments @('logs','--tail','120',$rollbackProxy) `
          -Context 'capture bounded Witness intent COMMIT-rollback proxy diagnostics'
        [Console]::Error.WriteLine((Get-BoundedTail ($rollbackAckLogs.StdErr + "`n" + $rollbackAckLogs.StdOut) 12000))
      } catch {
        [Console]::Error.WriteLine("rollback proxy diagnostic capture failed: $($_.Exception.Message)")
      }
    }
    throw $failure
  }
}

$combined = $script:outputs -join "`n"
foreach ($marker in @(
  'FINALITY_ANCHOR_WITNESS_INTENT_PG_V2_CONTRACT_OK\|1',
  'FINALITY_ANCHOR_WITNESS_INTENT_PG_V2_EXACT_PAID_MECHANICS_SOURCE_A1_SQL_CONTRACT_OK\|1',
  'FINALITY_ANCHOR_WITNESS_INTENT_PG_V2_CONCURRENT_SINGLE_PERMIT_OK\|1',
  'FINALITY_ANCHOR_WITNESS_INTENT_PG_V2_ROLLBACK_BARRIER_OK\|1',
  'FINALITY_ANCHOR_WITNESS_INTENT_PG_V2_AUTHORITY_LOCKS_OK\|1',
  'FINALITY_ANCHOR_WITNESS_INTENT_PG_V2_REVOCATION_LOCK_ORDER_OK\|1',
  'FINALITY_ANCHOR_WITNESS_INTENT_PG_V2_REVOCATION_FIRST_OK\|1',
  'FINALITY_ANCHOR_WITNESS_INTENT_PG_V2_PARTIAL_INVARIANT_OK\|1',
  'FINALITY_ANCHOR_WITNESS_INTENT_PG_V2_UNKNOWN_COMMIT_EXISTING_ONLY_OK\|1',
  'FINALITY_ANCHOR_WITNESS_INTENT_PG_V2_WIRE_COMMIT_ACK_SUPPRESSION_OK\|1',
  'FINALITY_ANCHOR_WITNESS_INTENT_PG_V2_UNKNOWN_ROLLBACK_FRESH_NEW_OK\|1',
  'FINALITY_ANCHOR_WITNESS_INTENT_PG_V2_WIRE_ROLLBACK_ACK_SUPPRESSION_OK\|1',
  'FINALITY_ANCHOR_WITNESS_INTENT_PG_V2_ATOMIC_COVERAGE\|(?:8[0-9](?:\.[0-9]+)?|9[0-9](?:\.[0-9]+)?|100(?:\.0+)?)%'
)) {
  if ($combined -notmatch $marker) {
    throw "Witness intent pg V2 evidence marker is missing or below threshold: $marker"
  }
}
Write-Output $combined
Write-Host "W2CPAY_TEST_RUN_ID=$($script:runId)"
Write-Host 'DOCKER_RESIDUE=0'
Write-Host 'H1_FINALITY_ANCHOR_WITNESS_INTENT_PG_V2_CANDIDATE_OK|1'
Write-Host 'H1_TRUSTED_ENDPOINT_MANIFEST_BRIDGE=ABSENT'
Write-Host 'H1_TRUSTED_ONE_SHOT_WIRE_DISPATCH=ABSENT'
Write-Host 'H1_PROTECTED_PROVISIONING_REVOCATION_WRITER=ABSENT'
Write-Host 'H1_PRODUCTION_WORKFLOW_AUTHORITY=ABSENT'
Write-Host 'H1_HA_FAILOVER_RESTORE_DURABILITY=ABSENT'
Write-Host 'H1_STATUS=OPEN'
Write-Host 'SCHEMA_MAX=54'
