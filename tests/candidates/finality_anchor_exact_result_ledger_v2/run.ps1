[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

if ($env:W2CPAY_RUN_FINALITY_ANCHOR_EXACT_RESULT_LEDGER_V2_CANDIDATE -ne
    'I_UNDERSTAND_THIS_CREATES_AND_DESTROYS_ONE_DISPOSABLE_EXACT_RESULT_PG16_FIXTURE') {
  throw 'explicit disposable exact-result ledger V2 candidate opt-in required'
}

$root = (Resolve-Path (Join-Path $PSScriptRoot '..\..\..')).Path
Import-Module (Join-Path $root 'tests\docker\W2CPayDockerTestLifecycle.psd1') -Force

$releaseSource = Get-Content -Raw -LiteralPath (Join-Path $root 'internal\platform\migration\migration.go')
if ($releaseSource -notmatch '(?m)^\s*ReleaseSchemaMax\s+uint\s*=\s*54\s*$') {
  throw 'compiled ReleaseSchemaMax is not exactly 54'
}

$candidateFiles = @(
  'candidate.sql',
  'contract.sql',
  'concurrency_setup.sql',
  'concurrency.sh',
  'unknown_commit_proxy.go',
  'golden_roundtrip.sql',
  'golden_roundtrip\main.go'
)
foreach ($candidateFile in $candidateFiles) {
  if (-not (Test-Path -LiteralPath (Join-Path $PSScriptRoot $candidateFile) -PathType Leaf)) {
    throw "exact-result ledger candidate file is unavailable: $candidateFile"
  }
}

function Get-BoundedTail {
  param([AllowEmptyString()][string]$Text, [int]$Limit = 20000)
  if ([string]::IsNullOrEmpty($Text) -or $Text.Length -le $Limit) { return $Text }
  return "[truncated to final $Limit characters]`n" + $Text.Substring($Text.Length - $Limit)
}

$script:runId = ''
$script:outputs = [Collections.Generic.List[string]]::new()
$image = 'postgres@sha256:42b8b8b29c8a4e933d88943e5b03001a78794905cf786e6e7634e9f2abd5a0d3'
$goImage = 'golang@sha256:1ecb7edf62a0408027bd5729dfd6b1b8766e578e8df93995b225dfd0944eb651'

Invoke-W2CPayDockerTestScope -NamePrefix 'w2cpay-anchor-exact-ledger-v2' -Body {
  param($run)
  $script:runId = $run.RunId
  $labels = @(Get-W2CPayDockerTestLabelArguments -Run $run)
  $network = New-W2CPayDockerTestResourceName -Run $run -Component 'net'
  $volume = New-W2CPayDockerTestResourceName -Run $run -Component 'pgdata'
  $postgres = New-W2CPayDockerTestResourceName -Run $run -Component 'pg16'
  $proxy = New-W2CPayDockerTestResourceName -Run $run -Component 'commit-ack-proxy'
  $password = 'fixture-' + $run.RunId.Substring(0, 16)
  $suffix = $run.RunId.Substring(0, 12)
  $contractDatabase = 'exact_ledger_contract_' + $suffix
  $goldenDatabase = 'exact_ledger_golden_' + $suffix
  $concurrencyDatabase = 'exact_ledger_concurrency_' + $suffix
  $goldenScratchName = 'w2cpay-exact-ledger-golden-' + $run.RunId
  $goldenScratch = Join-Path ([IO.Path]::GetTempPath()) $goldenScratchName
  $goldenScratchCreated = $false
  $started = $false
  $proxyStarted = $false

  try {
    if (Test-Path -LiteralPath $goldenScratch) {
      throw "golden scratch path already exists: $goldenScratch"
    }
    [void](New-Item -ItemType Directory -Path $goldenScratch)
    $goldenScratchCreated = $true
    Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments @(
      'image', 'inspect', $image
    ) -Context 'verify locally available PostgreSQL 16.14 candidate image' | Out-Null
    Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments @(
      'image', 'inspect', $goImage
    ) -Context 'verify locally available digest-pinned Go proxy image' | Out-Null
    Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments (
      @('network', 'create', '--internal') + $labels + @($network)
    ) -Context 'create exact-result ledger internal network' | Out-Null
    Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments (
      @('volume', 'create') + $labels + @($volume)
    ) -Context 'create exact-result ledger PostgreSQL volume' | Out-Null
    Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 60 -Arguments (
      @('run', '-d', '--pull=never', '--name', $postgres) + $labels + @(
        '--network', $network,
        '--mount', "type=bind,src=$root,dst=/workspace,readonly",
        '--mount', "type=volume,src=$volume,dst=/var/lib/postgresql/data",
        '--pids-limit', '512', '--memory', '1536m', '--cpus', '2',
        '-e', 'POSTGRES_DB=postgres', '-e', 'POSTGRES_USER=postgres',
        '-e', "POSTGRES_PASSWORD=$password", $image,
        'postgres', '-c', 'max_connections=180', '-c', 'synchronous_commit=on',
        '-c', 'fsync=on', '-c', 'full_page_writes=on'
      )
    ) -Context 'start one disposable PostgreSQL fixture' | Out-Null
    $started = $true

    $ready = $false
    foreach ($attempt in 1..80) {
      $probe = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable `
        -TimeoutSeconds 10 -AllowedExitCodes @(0, 1, 2) -Arguments @(
          'exec', '-e', "PGPASSWORD=$password", $postgres, 'pg_isready',
          '-h', '127.0.0.1', '-U', 'postgres', '-d', 'postgres'
        ) -Context 'probe disposable exact-result PostgreSQL'
      if ($probe.ExitCode -eq 0) { $ready = $true; break }
      Start-Sleep -Milliseconds 250
    }
    if (-not $ready) { throw 'exact-result PostgreSQL fixture did not become ready' }

    function Reset-CandidateDatabase {
      param([Parameter(Mandatory = $true)][string]$Database)
      $terminate = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable `
        -TimeoutSeconds 90 -AllowedExitCodes (0..255) -Arguments @(
          'exec', '-e', "PGPASSWORD=$password", $postgres, 'psql', '-X',
          '-v', 'ON_ERROR_STOP=1', '-U', 'postgres', '-d', 'postgres', '-c',
          "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname='$Database' AND pid<>pg_backend_pid()"
        ) -Context "terminate isolated candidate database sessions $Database"
      if ($terminate.ExitCode -ne 0) {
        throw "candidate session termination failed: $(Get-BoundedTail ($terminate.StdErr + "`n" + $terminate.StdOut))"
      }
      $drop = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable `
        -TimeoutSeconds 90 -AllowedExitCodes (0..255) -Arguments @(
          'exec', '-e', "PGPASSWORD=$password", $postgres, 'dropdb',
          '--if-exists', '-U', 'postgres', $Database
        ) -Context "drop isolated candidate database $Database"
      if ($drop.ExitCode -ne 0) {
        throw "candidate database drop failed: $(Get-BoundedTail ($drop.StdErr + "`n" + $drop.StdOut))"
      }
      $create = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable `
        -TimeoutSeconds 90 -AllowedExitCodes (0..255) -Arguments @(
          'exec', '-e', "PGPASSWORD=$password", $postgres, 'createdb',
          '-U', 'postgres', $Database
        ) -Context "create isolated candidate database $Database"
      if ($create.ExitCode -ne 0) {
        throw "candidate database create failed: $(Get-BoundedTail ($create.StdErr + "`n" + $create.StdOut))"
      }
      $harden = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable `
        -TimeoutSeconds 90 -AllowedExitCodes (0..255) -Arguments @(
          'exec', '-e', "PGPASSWORD=$password", $postgres, 'psql', '-X',
          '-v', 'ON_ERROR_STOP=1', '-U', 'postgres', '-d', 'postgres', '-c',
          "REVOKE TEMPORARY ON DATABASE `"$Database`" FROM PUBLIC"
        ) -Context "revoke public temporary-schema authority on $Database"
      if ($harden.ExitCode -ne 0) {
        throw "candidate database TEMPORARY revoke failed: $(Get-BoundedTail ($harden.StdErr + "`n" + $harden.StdOut))"
      }
    }

    function Invoke-CandidateSql {
      param(
        [Parameter(Mandatory = $true)][string]$Database,
        [Parameter(Mandatory = $true)][string]$File,
        [Parameter(Mandatory = $true)][string]$Context
      )
      $result = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable `
        -TimeoutSeconds 240 -AllowedExitCodes (0..255) -Arguments @(
          'exec', '-e', "PGPASSWORD=$password",
          '-w', '/workspace/tests/candidates/finality_anchor_exact_result_ledger_v2',
          $postgres, 'psql', '-X', '-A', '-t', '-v', 'ON_ERROR_STOP=1',
          '-U', 'postgres', '-d', $Database, '-f', $File
        ) -Context $Context
      if ($result.ExitCode -ne 0) {
        throw "$Context failed: $(Get-BoundedTail ($result.StdErr + "`n" + $result.StdOut))"
      }
      return $result.StdOut.Trim()
    }

    Reset-CandidateDatabase -Database $contractDatabase
    [void](Invoke-CandidateSql -Database $contractDatabase -File 'candidate.sql' `
      -Context 'install isolated exact-result ledger schema for contract case')
    $contractOutput = Invoke-CandidateSql -Database $contractDatabase -File 'contract.sql' `
      -Context 'run exact-result ledger transaction contract'
    if ($contractOutput -notmatch '(?m)^FINALITY_ANCHOR_EXACT_RESULT_LEDGER_V2_CONTRACT_OK\|1\r?$') {
      throw 'exact-result ledger contract omitted its exact success marker'
    }
    [void]$script:outputs.Add($contractOutput)

    $dropContract = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable `
      -TimeoutSeconds 90 -AllowedExitCodes (0..255) -Arguments @(
        'exec', '-e', "PGPASSWORD=$password", $postgres, 'dropdb',
        '-U', 'postgres', $contractDatabase
      ) -Context 'drop completed contract-case database before next case'
    if ($dropContract.ExitCode -ne 0) {
      throw "contract-case database drop failed: $(Get-BoundedTail ($dropContract.StdErr + "`n" + $dropContract.StdOut))"
    }

    # Real Go -> SQL -> Go golden case. Go creates canonical Request,
    # Evidence, signed artifacts, responses, six-field Query values, and
    # threshold-signed receipts. PostgreSQL commits and exports exact bytea;
    # a fresh Go process reparses and verifies only the exported bytes.
    Reset-CandidateDatabase -Database $goldenDatabase
    [void](Invoke-CandidateSql -Database $goldenDatabase -File 'candidate.sql' `
      -Context 'install isolated exact-result ledger schema for Go SQL Go golden case')

    $goldenMount = "type=bind,src=$goldenScratch,dst=/golden"
    $goldenGenerateContainer = New-W2CPayDockerTestResourceName -Run $run -Component 'golden-generate'
    $goldenSQLContainer = New-W2CPayDockerTestResourceName -Run $run -Component 'golden-sql'
    $goldenVerifyContainer = New-W2CPayDockerTestResourceName -Run $run -Component 'golden-verify'
    $goldenGenerateCommand = @'
set -eu
mkdir -p /tmp/home /tmp/go-build
unformatted="$(gofmt -l tests/finalityv5fixture/anchor_exact_result.go tests/candidates/finality_anchor_exact_result_ledger_v2/golden_roundtrip/main.go)"
if [ -n "$unformatted" ]; then
  echo "gofmt required: $unformatted" >&2
  exit 1
fi
go test -count=1 ./tests/finalityv5fixture
go run ./tests/candidates/finality_anchor_exact_result_ledger_v2/golden_roundtrip generate /golden/input.tsv
'@
    $goldenGenerate = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable `
      -TimeoutSeconds 180 -AllowedExitCodes (0..255) -Arguments (
        @('run', '--rm', '--pull=never', '--name', $goldenGenerateContainer) + $labels + @(
          '--network', 'none', '--read-only', '--cap-drop', 'ALL',
          '--security-opt', 'no-new-privileges', '--pids-limit', '256',
          '--memory', '1g', '--memory-swap', '1g', '--cpus', '2',
          '--tmpfs', '/tmp:rw,exec,nosuid,nodev,size=536870912',
          '--mount', "type=bind,src=$root,dst=/workspace,readonly",
          '--mount', $goldenMount, '--workdir', '/workspace', '--user', '65532:65532',
          '-e', 'CGO_ENABLED=0', '-e', 'GOFLAGS=-mod=readonly', '-e', 'GOTOOLCHAIN=local',
          '-e', 'GOCACHE=/tmp/go-build', '-e', 'HOME=/tmp/home',
          $goImage, 'sh', '-euc', $goldenGenerateCommand
        )
      ) -Context 'generate real threshold-signed Go exact-result golden bytes'
    if ($goldenGenerate.ExitCode -ne 0 -or
        $goldenGenerate.StdOut -notmatch '(?m)^FINALITY_ANCHOR_EXACT_RESULT_LEDGER_V2_GO_GOLDEN_GENERATED\|1\r?$') {
      throw "Go golden generation failed: $(Get-BoundedTail ($goldenGenerate.StdErr + "`n" + $goldenGenerate.StdOut))"
    }

    $goldenSQL = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable `
      -TimeoutSeconds 240 -AllowedExitCodes (0..255) -Arguments (
        @('run', '--rm', '--pull=never', '--name', $goldenSQLContainer) + $labels + @(
          '--network', $network, '--read-only', '--cap-drop', 'ALL',
          '--security-opt', 'no-new-privileges', '--pids-limit', '128',
          '--memory', '512m', '--memory-swap', '512m', '--cpus', '1',
          '--tmpfs', '/tmp:rw,exec,nosuid,nodev,size=134217728',
          '--mount', "type=bind,src=$root,dst=/workspace,readonly",
          '--mount', $goldenMount,
          '--workdir', '/workspace/tests/candidates/finality_anchor_exact_result_ledger_v2',
          '--user', '70:70', '-e', 'HOME=/tmp', '-e', "PGPASSWORD=$password",
          $image, 'psql', '-X', '-A', '-t', '-v', 'ON_ERROR_STOP=1',
          '-h', $postgres, '-U', 'postgres', '-d', $goldenDatabase,
          '-f', 'golden_roundtrip.sql'
        )
      ) -Context 'commit and resolve exact Go golden bytes through PostgreSQL candidate'
    if ($goldenSQL.ExitCode -ne 0 -or
        $goldenSQL.StdOut -notmatch '(?m)^FINALITY_ANCHOR_EXACT_RESULT_LEDGER_V2_SQL_GOLDEN_OK\|1\r?$') {
      throw "SQL golden round-trip failed: $(Get-BoundedTail ($goldenSQL.StdErr + "`n" + $goldenSQL.StdOut))"
    }

    $goldenVerifyCommand = @'
set -eu
mkdir -p /tmp/home /tmp/go-build
go run ./tests/candidates/finality_anchor_exact_result_ledger_v2/golden_roundtrip verify \
  /golden/input.tsv /golden/replies.tsv /golden/stored.tsv
'@
    $goldenVerify = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable `
      -TimeoutSeconds 180 -AllowedExitCodes (0..255) -Arguments (
        @('run', '--rm', '--pull=never', '--name', $goldenVerifyContainer) + $labels + @(
          '--network', 'none', '--read-only', '--cap-drop', 'ALL',
          '--security-opt', 'no-new-privileges', '--pids-limit', '256',
          '--memory', '1g', '--memory-swap', '1g', '--cpus', '2',
          '--tmpfs', '/tmp:rw,exec,nosuid,nodev,size=536870912',
          '--mount', "type=bind,src=$root,dst=/workspace,readonly",
          '--mount', "$goldenMount,readonly", '--workdir', '/workspace', '--user', '65532:65532',
          '-e', 'CGO_ENABLED=0', '-e', 'GOFLAGS=-mod=readonly', '-e', 'GOTOOLCHAIN=local',
          '-e', 'GOCACHE=/tmp/go-build', '-e', 'HOME=/tmp/home',
          $goImage, 'sh', '-euc', $goldenVerifyCommand
        )
      ) -Context 'parse and verify PostgreSQL-exported exact golden bytes in Go'
    if ($goldenVerify.ExitCode -ne 0 -or
        $goldenVerify.StdOut -notmatch '(?m)^FINALITY_ANCHOR_EXACT_RESULT_LEDGER_V2_GO_SQL_GO_GOLDEN_OK\|1\r?$') {
      throw "Go verification of SQL golden output failed: $(Get-BoundedTail ($goldenVerify.StdErr + "`n" + $goldenVerify.StdOut))"
    }
    [void]$script:outputs.Add($goldenVerify.StdOut.Trim())

    $dropGolden = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable `
      -TimeoutSeconds 90 -AllowedExitCodes (0..255) -Arguments @(
        'exec', '-e', "PGPASSWORD=$password", $postgres, 'dropdb',
        '-U', 'postgres', $goldenDatabase
      ) -Context 'drop completed Go SQL Go golden database before concurrency case'
    if ($dropGolden.ExitCode -ne 0) {
      throw "golden-case database drop failed: $(Get-BoundedTail ($dropGolden.StdErr + "`n" + $dropGolden.StdOut))"
    }

    # Create a fresh database in the same PostgreSQL fixture so no
    # case inherits rows, schemas, locks, or deferred constraints.
    Reset-CandidateDatabase -Database $concurrencyDatabase
    [void](Invoke-CandidateSql -Database $concurrencyDatabase -File 'candidate.sql' `
      -Context 'install isolated exact-result ledger schema for concurrency case')
    $setupOutput = Invoke-CandidateSql -Database $concurrencyDatabase -File 'concurrency_setup.sql' `
      -Context 'seed exact-result ledger concurrency fixtures'
    if ($setupOutput -notmatch '(?m)^FINALITY_ANCHOR_EXACT_RESULT_LEDGER_V2_CONCURRENCY_SETUP_OK\|1\r?$') {
      throw 'exact-result ledger concurrency setup omitted its exact success marker'
    }

    $proxyCommand = @'
set -eu
mkdir -p /tmp/home /tmp/go-build
unformatted="$(gofmt -l unknown_commit_proxy.go)"
if [ -n "$unformatted" ]; then
  echo "unformatted Go proxy source: $unformatted" >&2
  exit 1
fi
exec go run unknown_commit_proxy.go
'@
    Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 60 -Arguments (
      @('run', '-d', '--pull=never', '--name', $proxy) + $labels + @(
        '--network', $network,
        '--read-only', '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges',
        '--pids-limit', '128', '--memory', '512m', '--memory-swap', '512m', '--cpus', '1',
        '--tmpfs', '/tmp:rw,exec,nosuid,nodev,size=536870912',
        '--mount', "type=bind,src=$root,dst=/workspace,readonly",
        '--workdir', '/workspace/tests/candidates/finality_anchor_exact_result_ledger_v2',
        '--user', '65532:65532',
        '-e', 'CGO_ENABLED=0', '-e', 'GOFLAGS=-mod=readonly', '-e', 'GOTOOLCHAIN=local',
        '-e', 'GOCACHE=/tmp/go-build', '-e', 'HOME=/tmp/home',
        '-e', "W2CPAY_UNKNOWN_COMMIT_PROXY_UPSTREAM=${postgres}:5432",
        '-e', 'W2CPAY_UNKNOWN_COMMIT_PROXY_LISTEN=:15432',
        $goImage, 'sh', '-euc', $proxyCommand
      )
    ) -Context 'start one-shot internal PostgreSQL commit-ack suppression proxy' | Out-Null
    $proxyStarted = $true

    $proxyReady = $false
    foreach ($attempt in 1..120) {
      $proxyLogProbe = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable `
        -TimeoutSeconds 10 -AllowedExitCodes @(0, 1) -Arguments @(
          'logs', '--tail', '40', $proxy
        ) -Context 'probe one-shot commit-ack proxy readiness'
      $proxyProbeText = $proxyLogProbe.StdOut + "`n" + $proxyLogProbe.StdErr
      if ($proxyProbeText -match '(?m)^W2CPAY_UNKNOWN_COMMIT_PROXY_LISTENING address=:15432\r?$') {
        $proxyReady = $true
        break
      }
      $proxyState = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable `
        -TimeoutSeconds 10 -AllowedExitCodes @(0, 1) -Arguments @(
          'inspect', '--format', '{{.State.Running}}', $proxy
        ) -Context 'verify one-shot commit-ack proxy remains running'
      if ($proxyState.ExitCode -ne 0 -or $proxyState.StdOut.Trim() -ne 'true') {
        throw "one-shot commit-ack proxy exited before readiness: $(Get-BoundedTail $proxyProbeText 12000)"
      }
      Start-Sleep -Milliseconds 250
    }
    if (-not $proxyReady) { throw 'one-shot commit-ack proxy did not become ready' }

    $concurrencyResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable `
      -TimeoutSeconds 240 -AllowedExitCodes (0..255) -Arguments @(
        'exec', '-e', "PGPASSWORD=$password", '-e', "POSTGRES_DB=$concurrencyDatabase",
        '-e', "UNKNOWN_COMMIT_PROXY_HOST=$proxy", '-e', 'UNKNOWN_COMMIT_PROXY_PORT=15432',
        '-w', '/workspace/tests/candidates/finality_anchor_exact_result_ledger_v2',
        $postgres, 'sh', 'concurrency.sh'
      ) -Context 'run exact-result ledger barriers and concurrency contract'
    if ($concurrencyResult.ExitCode -ne 0) {
      throw "exact-result concurrency failed: $(Get-BoundedTail ($concurrencyResult.StdErr + "`n" + $concurrencyResult.StdOut))"
    }
    if ($concurrencyResult.StdOut -notmatch '(?m)^FINALITY_ANCHOR_EXACT_RESULT_LEDGER_V2_CONCURRENCY_OK\|1\r?$') {
      throw 'exact-result ledger concurrency contract omitted its exact success marker'
    }
    $proxyWait = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable `
      -TimeoutSeconds 20 -AllowedExitCodes @(0, 1) -Arguments @(
        'wait', $proxy
      ) -Context 'wait for one-shot commit-ack proxy proof completion'
    if ($proxyWait.ExitCode -ne 0 -or $proxyWait.StdOut.Trim() -ne '0') {
      throw "one-shot commit-ack proxy failed with container status: $($proxyWait.StdOut.Trim())"
    }
    $proxyLogs = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable `
      -TimeoutSeconds 15 -AllowedExitCodes @(0, 1) -Arguments @(
        'logs', '--tail', '80', $proxy
      ) -Context 'read bounded one-shot commit-ack proxy proof'
    $proxyProof = $proxyLogs.StdOut + "`n" + $proxyLogs.StdErr
    if ($proxyProof -notmatch '(?m)^W2CPAY_UNKNOWN_COMMIT_PROXY_SESSION_READY\r?$' -or
        $proxyProof -notmatch '(?m)^W2CPAY_UNKNOWN_COMMIT_PROXY_SUPPRESSED_POST_QUERY_READY commit_command_complete=true messages=[1-9][0-9]* bytes=[1-9][0-9]*\r?$') {
      throw "one-shot proxy omitted its suppressed COMMIT acknowledgement proof: $(Get-BoundedTail $proxyProof 12000)"
    }
    [void]$script:outputs.Add($concurrencyResult.StdOut.Trim())
  }
  catch {
    $failure = $_
    $logs = ''
    if ($started) {
      try {
        $logResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable `
          -TimeoutSeconds 15 -AllowedExitCodes @(0, 1) -Arguments @(
            'logs', '--tail', '240', $postgres
          ) -Context 'capture bounded exact-result PostgreSQL diagnostics'
        $logs = Get-BoundedTail (($logResult.StdOut + "`n" + $logResult.StdErr).Replace($password, '[REDACTED]')) 24000
      }
      catch { $logs = "diagnostic capture failed: $($_.Exception.Message)" }
    }
    if ($proxyStarted) {
      try {
        $proxyLogResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable `
          -TimeoutSeconds 15 -AllowedExitCodes @(0, 1) -Arguments @(
            'logs', '--tail', '120', $proxy
          ) -Context 'capture bounded commit-ack proxy diagnostics'
        $logs += "`nproxy_logs=" + (Get-BoundedTail (
          $proxyLogResult.StdOut + "`n" + $proxyLogResult.StdErr
        ) 12000)
      }
      catch { $logs += "`nproxy diagnostic capture failed: $($_.Exception.Message)" }
    }
    throw "exact-result ledger V2 candidate failed: $($failure.Exception.Message); bounded_logs=$logs"
  }
  finally {
    $password = $null
    if ($goldenScratchCreated -and (Test-Path -LiteralPath $goldenScratch)) {
      $resolvedScratch = [IO.Path]::GetFullPath($goldenScratch)
      $resolvedTemp = [IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd('\') + '\'
      if (-not $resolvedScratch.StartsWith($resolvedTemp, [StringComparison]::OrdinalIgnoreCase) -or
          [IO.Path]::GetFileName($resolvedScratch) -cne $goldenScratchName) {
        throw "refusing to remove unresolved golden scratch path: $resolvedScratch"
      }
      Remove-Item -LiteralPath $resolvedScratch -Recurse -Force
    }
  }
}

$script:outputs | ForEach-Object { Write-Output $_ }
Write-Output "W2CPAY_TEST_RUN_ID=$script:runId"
Write-Output 'DOCKER_RESIDUE=0'
Write-Output 'H1_ANCHOR_EXACT_RESULT_LEDGER_V2_CANDIDATE_OK|1'
Write-Output 'H1_WITNESS_SERVER_AUTHORITY=ABSENT'
Write-Output 'H1_PRODUCTION_AUTHORITY=ABSENT'
Write-Output 'H1_STATUS=OPEN'
Write-Output 'SCHEMA_MAX=54'
