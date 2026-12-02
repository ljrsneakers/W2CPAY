[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

if ($env:W2CPAY_RUN_FINALITY_ANCHOR_WITNESS_DISPATCH_PG_V2_CANDIDATE -ne
    'I_UNDERSTAND_THIS_CREATES_AND_DESTROYS_ONE_DISPOSABLE_WITNESS_DISPATCH_PG16_FIXTURE') {
  throw 'explicit disposable Witness dispatch pg V2 candidate opt-in required'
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
  'run.ps1',
  '..\finality_anchor_witness_intent_pg_v2\candidate.sql',
  '..\..\..\internal\finalityanchorwitnessdispatchpgv2\real_pg_integration_test.go'
)) {
  if (-not (Test-Path -LiteralPath (Join-Path $PSScriptRoot $candidateFile) -PathType Leaf)) {
    throw "Witness dispatch pg V2 candidate file is unavailable: $candidateFile"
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

Invoke-W2CPayDockerTestScope -NamePrefix 'w2cpay-witness-dispatch-pg-v2' -Body {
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
  $database = 'witness_dispatch_pg_v2'
  $password = 'fixture-' + $run.RunId.Substring(0, 16)
  $postgresStarted = $false
  try {
    Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments @('image','inspect',$postgresImage) `
      -Context 'verify pinned PostgreSQL Witness dispatch candidate image' | Out-Null
    Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments @('image','inspect',$goImage) `
      -Context 'verify pinned Go Witness dispatch candidate image' | Out-Null

    Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments (
      @('volume','create') + $labels + @($moduleCache)
    ) -Context 'create disposable Witness dispatch Go module cache' | Out-Null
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
      ) -Context 'preload disposable Witness dispatch Go module cache'
    if ($downloadResult.ExitCode -ne 0) {
      throw "Go module preload failed: $(Get-BoundedTail ($downloadResult.StdErr + "`n" + $downloadResult.StdOut))"
    }

    $staticCommand = @'
set -eu
unformatted="$(gofmt -l internal/finalityanchorwitnessintentv2/*.go internal/finalityanchorwitnessdispatchv2/*.go internal/finalityanchorwitnessdispatchpgv2/*.go)"
if [ -n "$unformatted" ]; then
  echo "gofmt required: $unformatted" >&2
  exit 1
fi
go test -race -count=1 \
  ./internal/finalityanchorwitnessintentv2 \
  ./internal/finalityanchorwitnessdispatchv2 \
  ./internal/finalityanchorwitnessdispatchpgv2
'@
    $staticResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 300 `
      -AllowedExitCodes (0..255) -Arguments (
        @('run','--rm','--pull=never','--name',$goStatic) + $labels + @(
          '--network','none','--read-only','--cap-drop','ALL',
          '--security-opt','no-new-privileges','--pids-limit','256',
          '--memory','1536m','--memory-swap','1536m','--cpus','3',
          '--tmpfs','/tmp:rw,exec,nosuid,nodev,size=536870912',
          '--mount',"type=bind,src=$root,dst=/workspace,readonly",'--workdir','/workspace',
          '--mount',"type=volume,src=$moduleCache,dst=/gomod,readonly",
          '--user','65532:65532','-e','CGO_ENABLED=1','-e','GOFLAGS=-mod=readonly',
          '-e','GOTOOLCHAIN=local','-e','GOMODCACHE=/gomod','-e','GOCACHE=/tmp/go-build','-e','HOME=/tmp/home',
          $goImage,'sh','-euc',$staticCommand
        )
      ) -Context 'run race-enabled Witness dispatch unit and AST contracts'
    if ($staticResult.ExitCode -ne 0) {
      throw "Go static tests failed: $(Get-BoundedTail ($staticResult.StdErr + "`n" + $staticResult.StdOut))"
    }
    [void]$script:outputs.Add($staticResult.StdOut.Trim())

    Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments (
      @('network','create','--internal') + $labels + @($network)
    ) -Context 'create Witness dispatch internal test network' | Out-Null
    Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments (
      @('volume','create') + $labels + @($pgVolume)
    ) -Context 'create Witness dispatch PostgreSQL data volume' | Out-Null
    Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 60 -Arguments (
      @('run','-d','--pull=never','--name',$postgres) + $labels + @(
        '--network',$network,
        '--mount',"type=bind,src=$root,dst=/workspace,readonly",
        '--mount',"type=volume,src=$pgVolume,dst=/var/lib/postgresql/data",
        '--pids-limit','256','--memory','1g','--memory-swap','1g','--cpus','2',
        '-e',"POSTGRES_DB=$database",'-e','POSTGRES_USER=postgres','-e',"POSTGRES_PASSWORD=$password",
        $postgresImage,'postgres','-c','synchronous_commit=on','-c','fsync=on','-c','full_page_writes=on'
      )
    ) -Context 'start one disposable Witness dispatch PostgreSQL fixture' | Out-Null
    $postgresStarted = $true

    $ready = $false
    foreach ($attempt in 1..80) {
      $probe = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 10 `
        -AllowedExitCodes @(0,1,2) -Arguments @(
          'exec','-e',"PGPASSWORD=$password",$postgres,'pg_isready',
          '-h','127.0.0.1','-U','postgres','-d',$database
        ) -Context 'probe Witness dispatch PostgreSQL TCP readiness'
      if ($probe.ExitCode -eq 0) { $ready = $true; break }
      Start-Sleep -Milliseconds 250
    }
    if (-not $ready) { throw 'Witness dispatch PostgreSQL fixture did not become ready' }

    $revokeTemp = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 60 `
      -AllowedExitCodes (0..255) -Arguments @(
        'exec','-e',"PGPASSWORD=$password",$postgres,'psql','-X','-v','ON_ERROR_STOP=1',
        '-U','postgres','-d','postgres','-c',"REVOKE TEMPORARY ON DATABASE $database FROM PUBLIC"
      ) -Context 'revoke PUBLIC TEMPORARY on Witness dispatch database'
    if ($revokeTemp.ExitCode -ne 0) {
      throw "TEMPORARY revoke failed: $(Get-BoundedTail ($revokeTemp.StdErr + "`n" + $revokeTemp.StdOut))"
    }

    foreach ($sqlItem in @(
      @('/workspace/tests/candidates/finality_anchor_witness_intent_pg_v2/candidate.sql','intent base candidate'),
      @('/workspace/tests/candidates/finality_anchor_witness_dispatch_pg_v2/candidate.sql','dispatch candidate'),
      @('/workspace/tests/candidates/finality_anchor_witness_dispatch_pg_v2/contract.sql','dispatch contract')
    )) {
      $sqlResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 180 `
        -AllowedExitCodes (0..255) -Arguments @(
          'exec','-e',"PGPASSWORD=$password",$postgres,'psql','-X','-A','-t','-v','ON_ERROR_STOP=1',
          '-U','postgres','-d',$database,'-f',$sqlItem[0]
        ) -Context "install $($sqlItem[1])"
      if ($sqlResult.ExitCode -ne 0) {
        throw "$($sqlItem[1]) failed: $(Get-BoundedTail ($sqlResult.StdErr + "`n" + $sqlResult.StdOut))"
      }
    }
    [void]$script:outputs.Add('FINALITY_ANCHOR_WITNESS_DISPATCH_PG_V2_SQL_CONTRACT_OK|1')

    $adminDSN = "postgres://postgres:$password@$postgres`:5432/$database`?sslmode=disable"
    $dispatcherDSN = "postgres://w2cpay_fa_witness_dispatch_pg_v2_dispatcher_a:candidate-dispatcher-a-only@$postgres`:5432/$database`?sslmode=disable"
    $integrationCommand = @'
set -eu
mkdir -p /tmp/home /tmp/go-build
coverage_file=/tmp/finality-anchor-witness-dispatch-pg-v2.cover
go test -v -race -count=1 -timeout=180s \
  -covermode=atomic \
  -coverpkg=./internal/finalityanchorwitnessdispatchpgv2 \
  -coverprofile="$coverage_file" \
  ./internal/finalityanchorwitnessdispatchpgv2
coverage="$(go tool cover -func="$coverage_file" | awk '/^total:/ {gsub(/%/, "", $3); print $3}')"
if [ -z "$coverage" ]; then
  echo 'Witness dispatch pgv2 atomic coverage total is missing' >&2
  exit 1
fi
awk -v coverage="$coverage" 'BEGIN { if ((coverage + 0) < 80.0) exit 1 }' || {
  echo "Witness dispatch pgv2 atomic coverage below 80%: ${coverage}%" >&2
  exit 1
}
echo "FINALITY_ANCHOR_WITNESS_DISPATCH_PG_V2_ATOMIC_COVERAGE|${coverage}%"
'@
    $integrationResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 300 `
      -AllowedExitCodes (0..255) -Arguments (
        @('run','--rm','--pull=never','--name',$goIntegration) + $labels + @(
          '--network',$network,'--read-only','--cap-drop','ALL',
          '--security-opt','no-new-privileges','--pids-limit','256',
          '--memory','1536m','--memory-swap','1536m','--cpus','3',
          '--tmpfs','/tmp:rw,exec,nosuid,nodev,size=536870912',
          '--mount',"type=bind,src=$root,dst=/workspace,readonly",'--workdir','/workspace',
          '--mount',"type=volume,src=$moduleCache,dst=/gomod,readonly",
          '--user','65532:65532','-e','CGO_ENABLED=1','-e','GOFLAGS=-mod=readonly',
          '-e','GOTOOLCHAIN=local','-e','GOMODCACHE=/gomod','-e','GOCACHE=/tmp/go-build','-e','HOME=/tmp/home',
          '-e',"W2CPAY_WITNESS_DISPATCH_PG_V2_ADMIN_DSN=$adminDSN",
          '-e',"W2CPAY_WITNESS_DISPATCH_PG_V2_DISPATCHER_DSN=$dispatcherDSN",
          $goImage,'sh','-euc',$integrationCommand
        )
      ) -Context 'run real PG lock, revocation-first, and backend-termination integration'
    if ($integrationResult.ExitCode -ne 0) {
      throw "real PG integration failed: $(Get-BoundedTail ($integrationResult.StdErr + "`n" + $integrationResult.StdOut))"
    }
    [void]$script:outputs.Add($integrationResult.StdOut.Trim())
  } catch {
    $failure = $_
    if ($postgresStarted) {
      try {
        $logs = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 20 `
          -AllowedExitCodes (0..255) -Arguments @('logs','--tail','300',$postgres) `
          -Context 'capture bounded Witness dispatch PostgreSQL diagnostics'
        [Console]::Error.WriteLine((Get-BoundedTail ($logs.StdErr + "`n" + $logs.StdOut)))
      } catch {
        [Console]::Error.WriteLine("PostgreSQL diagnostic capture failed: $($_.Exception.Message)")
      }
    }
    throw $failure
  }
}

$combined = $script:outputs -join "`n"
foreach ($marker in @(
  'FINALITY_ANCHOR_WITNESS_DISPATCH_PG_V2_SQL_CONTRACT_OK\|1',
  'FINALITY_ANCHOR_WITNESS_DISPATCH_PG_V2_ADVISORY_BARRIER_OK\|1',
  'FINALITY_ANCHOR_WITNESS_DISPATCH_PG_V2_CALLBACK_LOCKS_OK\|1',
  'FINALITY_ANCHOR_WITNESS_DISPATCH_PG_V2_REVOCATION_FIRST_ZERO_CALLBACK_OK\|1',
  'FINALITY_ANCHOR_WITNESS_DISPATCH_PG_V2_BACKEND_TERMINATION_UNKNOWN_OK\|1',
  'FINALITY_ANCHOR_WITNESS_DISPATCH_PG_V2_ATOMIC_COVERAGE\|(?:8[0-9](?:\.[0-9]+)?|9[0-9](?:\.[0-9]+)?|100(?:\.0+)?)%'
)) {
  if ($combined -notmatch $marker) {
    throw "Witness dispatch pg V2 evidence marker is missing: $marker"
  }
}
Write-Output $combined
Write-Host "W2CPAY_TEST_RUN_ID=$($script:runId)"
Write-Host 'DOCKER_RESIDUE=0'
Write-Host 'H1_FINALITY_ANCHOR_WITNESS_DISPATCH_PG_V2_CANDIDATE_OK|1'
Write-Host 'H1_POSTGRESQL_HA_FENCE=ABSENT'
Write-Host 'H1_CREDENTIAL_ROTATION_WRITER=ABSENT'
Write-Host 'H1_RESTORE_REENABLE_PROTOCOL=ABSENT'
Write-Host 'H1_PRODUCTION_WORKFLOW_AUTHORITY=ABSENT'
Write-Host 'H1_STATUS=OPEN'
Write-Host 'SCHEMA_MAX=54'
