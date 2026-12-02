[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

if ($env:W2CPAY_RUN_FINALITY_ANCHOR_WITNESS_CREDENTIAL_ROTATION_PG_V2_CANDIDATE -ne
    'I_UNDERSTAND_THIS_CREATES_AND_DESTROYS_ONE_DISPOSABLE_WITNESS_CREDENTIAL_ROTATION_PG16_FIXTURE') {
  throw 'explicit disposable Witness credential rotation pg V2 candidate opt-in required'
}

$root = (Resolve-Path (Join-Path $PSScriptRoot '..\..\..')).Path
Import-Module (Join-Path $root 'tests\docker\W2CPayDockerTestLifecycle.psd1') -Force
$postgresImage = 'postgres@sha256:42b8b8b29c8a4e933d88943e5b03001a78794905cf786e6e7634e9f2abd5a0d3'
$goImage = 'golang@sha256:1ecb7edf62a0408027bd5729dfd6b1b8766e578e8df93995b225dfd0944eb651'
$script:outputs = [Collections.Generic.List[string]]::new()
$script:runId = ''

function Get-BoundedTail {
  param([AllowEmptyString()][string]$Text, [int]$Limit = 30000)
  if ([string]::IsNullOrEmpty($Text) -or $Text.Length -le $Limit) { return $Text }
  return "[truncated to final $Limit characters]`n" + $Text.Substring($Text.Length - $Limit)
}

Invoke-W2CPayDockerTestScope -NamePrefix 'w2cpay-cred-rotate-pg-v2' -Body {
  param($run)
  $script:runId = $run.RunId
  $labels = @(Get-W2CPayDockerTestLabelArguments -Run $run)
  $network = New-W2CPayDockerTestResourceName -Run $run -Component 'net'
  $pgVolume = New-W2CPayDockerTestResourceName -Run $run -Component 'pgdata'
  $moduleCache = New-W2CPayDockerTestResourceName -Run $run -Component 'gomod'
  $postgres = New-W2CPayDockerTestResourceName -Run $run -Component 'pg16'
  $goDownload = New-W2CPayDockerTestResourceName -Run $run -Component 'go-download'
  $goTest = New-W2CPayDockerTestResourceName -Run $run -Component 'go-test'
  $restoreProxy = New-W2CPayDockerTestResourceName -Run $run -Component 'restore-commit-proxy'
  $restoreRollbackProxy = New-W2CPayDockerTestResourceName -Run $run -Component 'restore-rollback-proxy'
  $approvalProxy = New-W2CPayDockerTestResourceName -Run $run -Component 'approval-commit-proxy'
  $approvalRollbackProxy = New-W2CPayDockerTestResourceName -Run $run -Component 'approval-rollback-proxy'
  $operationsApprovalProxy = New-W2CPayDockerTestResourceName -Run $run -Component 'operations-approval-proxy'
  $operationsApprovalRollbackProxy = New-W2CPayDockerTestResourceName -Run $run -Component 'ops-rb-proxy'
  $database = 'witness_credential_rotation_pg_v2'
  $password = 'fixture-' + $run.RunId.Substring(0, 16)
  $postgresStarted = $false
  $restoreProxyStarted = $false
  $restoreRollbackProxyStarted = $false
  $approvalProxyStarted = $false
  $approvalRollbackProxyStarted = $false
  $operationsApprovalProxyStarted = $false
  $operationsApprovalRollbackProxyStarted = $false
  try {
    Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments @(
      'image','inspect',$postgresImage
    ) -Context 'verify pinned PostgreSQL credential rotation candidate image' | Out-Null
    Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments @(
      'image','inspect',$goImage
    ) -Context 'verify pinned Go credential rotation candidate image' | Out-Null
    Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments (
      @('volume','create') + $labels + @($moduleCache)
    ) -Context 'create credential rotation Go module cache' | Out-Null
    $moduleCacheSeed = $env:W2CPAY_WITNESS_CREDENTIAL_ROTATION_PG_V2_MODULE_CACHE_SEED
    if (-not [string]::IsNullOrWhiteSpace($moduleCacheSeed)) {
      $resolvedSeed = (Resolve-Path -LiteralPath $moduleCacheSeed).Path
      $moduleMount = "type=bind,src=$resolvedSeed,dst=/gomod,readonly"
    } else {
      $moduleMount = "type=volume,src=$moduleCache,dst=/gomod"
    }
    $downloadNetwork = if ([string]::IsNullOrWhiteSpace($moduleCacheSeed)) { 'bridge' } else { 'none' }
    $downloadCommand = if ([string]::IsNullOrWhiteSpace($moduleCacheSeed)) {
      'mkdir -p /tmp/home /tmp/go-build; go mod download; go mod verify'
    } else {
      'mkdir -p /tmp/home /tmp/go-build; test -d /gomod/github.com/jackc/pgx/v5@v5.7.6'
    }
    $downloadResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 600 `
      -AllowedExitCodes (0..255) -Arguments (
        @('run','--rm','--pull=never','--name',$goDownload) + $labels + @(
          '--network',$downloadNetwork,'--read-only','--cap-drop','ALL',
          '--security-opt','no-new-privileges','--pids-limit','256',
          '--memory','1g','--memory-swap','1g','--cpus','2',
          '--tmpfs','/tmp:rw,exec,nosuid,nodev,size=536870912',
          '--mount',"type=bind,src=$root,dst=/workspace,readonly",'--workdir','/workspace',
          '--mount',$moduleMount,
          '-e','GOMODCACHE=/gomod','-e','GOCACHE=/tmp/go-build','-e','HOME=/tmp/home',
          $goImage,'sh','-euc',$downloadCommand
        )
      ) -Context 'preload credential rotation Go module cache'
    if ($downloadResult.ExitCode -ne 0) {
      throw "Go module preload failed: $(Get-BoundedTail ($downloadResult.StdErr + "`n" + $downloadResult.StdOut))"
    }
    Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments (
      @('network','create','--internal') + $labels + @($network)
    ) -Context 'create credential rotation internal test network' | Out-Null
    Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments (
      @('volume','create') + $labels + @($pgVolume)
    ) -Context 'create credential rotation PostgreSQL data volume' | Out-Null
    Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 60 -Arguments (
      @('run','-d','--pull=never','--name',$postgres) + $labels + @(
        '--network',$network,
        '--mount',"type=bind,src=$root,dst=/workspace,readonly",
        '--mount',"type=volume,src=$pgVolume,dst=/var/lib/postgresql/data",
        '--pids-limit','256','--memory','1g','--memory-swap','1g','--cpus','2',
        '-e',"POSTGRES_DB=$database",'-e','POSTGRES_USER=postgres','-e',"POSTGRES_PASSWORD=$password",
        $postgresImage,'postgres','-c','synchronous_commit=on','-c','fsync=on','-c','full_page_writes=on'
      )
    ) -Context 'start one disposable credential rotation PostgreSQL fixture' | Out-Null
    $postgresStarted = $true

    $ready = $false
    foreach ($attempt in 1..80) {
      $probe = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 10 `
        -AllowedExitCodes @(0,1,2) -Arguments @(
          'exec','-e',"PGPASSWORD=$password",$postgres,'pg_isready',
          '-h','127.0.0.1','-U','postgres','-d',$database
        ) -Context 'probe credential rotation PostgreSQL TCP readiness'
      if ($probe.ExitCode -eq 0) { $ready = $true; break }
      Start-Sleep -Milliseconds 250
    }
    if (-not $ready) { throw 'credential rotation PostgreSQL fixture did not become ready' }

    $revokeTemp = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 60 `
      -AllowedExitCodes (0..255) -Arguments @(
        'exec','-e',"PGPASSWORD=$password",$postgres,'psql','-X','-v','ON_ERROR_STOP=1',
        '-U','postgres','-d','postgres','-c',"REVOKE TEMPORARY ON DATABASE $database FROM PUBLIC"
      ) -Context 'revoke PUBLIC TEMPORARY on credential rotation database'
    if ($revokeTemp.ExitCode -ne 0) {
      throw "TEMPORARY revoke failed: $(Get-BoundedTail ($revokeTemp.StdErr + "`n" + $revokeTemp.StdOut))"
    }

    foreach ($sqlItem in @(
      @('/workspace/tests/candidates/finality_anchor_witness_intent_pg_v2/candidate.sql','intent base candidate'),
      @('/workspace/tests/candidates/finality_anchor_witness_dispatch_pg_v2/candidate.sql','raw dispatch dependency'),
      @('/workspace/tests/candidates/finality_anchor_witness_dispatch_pg_v2/contract.sql','raw dispatch dependency contract'),
      @('/workspace/tests/candidates/finality_anchor_witness_dispatch_fence_pg_v2/candidate.sql','fenced dispatch dependency'),
      @('/workspace/tests/candidates/finality_anchor_witness_dispatch_fence_pg_v2/contract.sql','fenced dispatch dependency contract'),
      @('/workspace/tests/candidates/finality_anchor_witness_admission_pg_v2/candidate.sql','admission authoritative facts dependency'),
      @('/workspace/tests/candidates/finality_anchor_witness_workflow_authority_pg_v2/candidate.sql','workflow authority dependency'),
      @('/workspace/tests/candidates/finality_anchor_witness_credential_rotation_pg_v2/candidate.sql','credential rotation candidate'),
      @('/workspace/tests/candidates/finality_anchor_witness_credential_rotation_pg_v2/contract.sql','credential rotation contract'),
      @('/workspace/tests/candidates/finality_anchor_witness_restore_reenable_v2/candidate.sql','restore re-enable candidate'),
      @('/workspace/tests/candidates/finality_anchor_witness_restore_reenable_v2/contract.sql','restore re-enable contract'),
      @('/workspace/tests/candidates/finality_anchor_witness_restore_reenable_v2/controller_verifier_candidate.sql','restore controller verifier candidate'),
      @('/workspace/tests/candidates/finality_anchor_witness_restore_reenable_v2/controller_verifier_contract.sql','restore controller verifier contract'),
      @('/workspace/tests/candidates/finality_anchor_witness_restore_reenable_v2/commit_rollback_fault.sql','restore disable deferred COMMIT rollback fault')
    )) {
      $sqlResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 180 `
        -AllowedExitCodes (0..255) -Arguments @(
          'exec','-e',"PGPASSWORD=$password",$postgres,'psql','-X','-A','-t','-v','ON_ERROR_STOP=1',
          '-U','postgres','-d',$database,'-f',$sqlItem[0]
        ) -Context "install $($sqlItem[1])"
      if ($sqlResult.ExitCode -ne 0) {
        throw "$($sqlItem[1]) failed: $(Get-BoundedTail ($sqlResult.StdErr + "`n" + $sqlResult.StdOut))"
      }
      [void]$script:outputs.Add(($sqlResult.StdErr + "`n" + $sqlResult.StdOut).Trim())
    }

    $verifierPassword = 'candidate-restore-verifier-only'
    $verifierPasswordResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 60 `
      -AllowedExitCodes (0..255) -Arguments @(
        'exec','-e',"PGPASSWORD=$password",$postgres,'psql','-X','-v','ON_ERROR_STOP=1',
        '-U','postgres','-d',$database,'-c',"ALTER ROLE w2cpay_witness_restore_v2_verifier PASSWORD '$verifierPassword'"
      ) -Context 'set disposable restore verifier fixture password'
    if ($verifierPasswordResult.ExitCode -ne 0) {
      throw "restore verifier fixture password failed: $(Get-BoundedTail ($verifierPasswordResult.StdErr + "`n" + $verifierPasswordResult.StdOut))"
    }
    $keyRotatorPassword = 'candidate-restore-key-rotator-only'
    $keyRotatorPasswordResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 60 `
      -AllowedExitCodes (0..255) -Arguments @(
        'exec','-e',"PGPASSWORD=$password",$postgres,'psql','-X','-v','ON_ERROR_STOP=1',
        '-U','postgres','-d',$database,'-c',"ALTER ROLE w2cpay_witness_restore_v2_key_rotator PASSWORD '$keyRotatorPassword'"
      ) -Context 'set disposable restore key rotator fixture password'
    if ($keyRotatorPasswordResult.ExitCode -ne 0) {
      throw "restore key rotator fixture password failed: $(Get-BoundedTail ($keyRotatorPasswordResult.StdErr + "`n" + $keyRotatorPasswordResult.StdOut))"
    }
    $controllerPassword = 'candidate-restore-controller-only'
    $controllerPasswordResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 60 `
      -AllowedExitCodes (0..255) -Arguments @(
        'exec','-e',"PGPASSWORD=$password",$postgres,'psql','-X','-v','ON_ERROR_STOP=1',
        '-U','postgres','-d',$database,'-c',"ALTER ROLE w2cpay_witness_restore_v2_controller PASSWORD '$controllerPassword'"
      ) -Context 'set disposable restore controller fixture password'
    if ($controllerPasswordResult.ExitCode -ne 0) {
      throw "restore controller fixture password failed: $(Get-BoundedTail ($controllerPasswordResult.StdErr + "`n" + $controllerPasswordResult.StdOut))"
    }

    $adminDSN = "postgres://postgres:$password@$postgres`:5432/$database`?sslmode=disable"
    $rotatorDSN = "postgres://w2cpay_fa_witness_credential_rotation_pg_v2_rotator:candidate-credential-rotator-only@$postgres`:5432/$database`?sslmode=disable"
    $securityApproverDSN = "postgres://w2cpay_fa_witness_credential_rotation_pg_v2_security_approver:candidate-security-approver-only@$postgres`:5432/$database`?sslmode=disable"
    $operationsApproverDSN = "postgres://w2cpay_fa_witness_credential_rotation_pg_v2_operations_approver:candidate-operations-approver-only@$postgres`:5432/$database`?sslmode=disable"
    $dispatcherDSN = "postgres://w2cpay_fa_witness_dispatch_fence_pg_v2_dispatcher_a:candidate-fenced-dispatcher-a-only@$postgres`:5432/$database`?sslmode=disable"
    $verifierDSN = "postgres://w2cpay_witness_restore_v2_verifier:$verifierPassword@$postgres`:5432/$database`?sslmode=disable"
    $keyRotatorDSN = "postgres://w2cpay_witness_restore_v2_key_rotator:$keyRotatorPassword@$postgres`:5432/$database`?sslmode=disable"
    $controllerDSN = "postgres://w2cpay_witness_restore_v2_controller:$controllerPassword@$postgres`:5432/$database`?sslmode=disable"
    $controllerProxyDSN = "postgres://w2cpay_witness_restore_v2_controller:$controllerPassword@$restoreProxy`:15432/$database`?sslmode=disable"
    $securityApproverProxyDSN = "postgres://w2cpay_fa_witness_credential_rotation_pg_v2_security_approver:candidate-security-approver-only@$approvalProxy`:15432/$database`?sslmode=disable"
    $securityApproverRollbackProxyDSN = "postgres://w2cpay_fa_witness_credential_rotation_pg_v2_security_approver:candidate-security-approver-only@$approvalRollbackProxy`:15432/$database`?sslmode=disable"
    $operationsApproverProxyDSN = "postgres://w2cpay_fa_witness_credential_rotation_pg_v2_operations_approver:candidate-operations-approver-only@$operationsApprovalProxy`:15432/$database`?sslmode=disable"
    $operationsApproverRollbackProxyDSN = "postgres://w2cpay_fa_witness_credential_rotation_pg_v2_operations_approver:candidate-operations-approver-only@$operationsApprovalRollbackProxy`:15432/$database`?sslmode=disable"
    $proxyCommand = @'
set -eu
mkdir -p /tmp/home /tmp/go-build
exec go run ./tests/candidates/finality_anchor_witness_intent_pg_v2/unknown_commit_proxy
'@
    Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 60 -Arguments (
      @('run','-d','--pull=never','--name',$restoreProxy) + $labels + @(
        '--network',$network,'--read-only','--cap-drop','ALL','--security-opt','no-new-privileges',
        '--pids-limit','128','--memory','512m','--memory-swap','512m','--cpus','1',
        '--tmpfs','/tmp:rw,exec,nosuid,nodev,size=536870912',
        '--mount',"type=bind,src=$root,dst=/workspace,readonly",'--workdir','/workspace',
        '--mount',$moduleMount,'--user','65532:65532',
        '-e','CGO_ENABLED=0','-e','GOFLAGS=-mod=readonly','-e','GOTOOLCHAIN=local',
        '-e','GOMODCACHE=/gomod','-e','GOCACHE=/tmp/go-build','-e','HOME=/tmp/home',
        '-e',"W2CPAY_WITNESS_INTENT_PG_V2_UNKNOWN_COMMIT_PROXY_UPSTREAM=${postgres}:5432",
        '-e','W2CPAY_WITNESS_INTENT_PG_V2_UNKNOWN_COMMIT_PROXY_LISTEN=:15432',
        '-e','W2CPAY_WITNESS_INTENT_PG_V2_UNKNOWN_COMMIT_PROXY_OUTCOME=commit',
        $goImage,'sh','-euc',$proxyCommand
      )
    ) -Context 'start one-shot restore disable COMMIT acknowledgement proxy' | Out-Null
    $restoreProxyStarted = $true
    $proxyReady = $false
    foreach ($attempt in 1..120) {
      $proxyLogs = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 10 -AllowedExitCodes @(0,1) `
        -Arguments @('logs','--tail','40',$restoreProxy) -Context 'probe restore disable COMMIT proxy readiness'
      if (($proxyLogs.StdOut + "`n" + $proxyLogs.StdErr) -match 'UNKNOWN_COMMIT_PROXY_LISTENING') { $proxyReady=$true; break }
      Start-Sleep -Milliseconds 250
    }
    if (-not $proxyReady) { throw 'restore disable COMMIT proxy did not become ready' }
    Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 60 -Arguments (
      @('run','-d','--pull=never','--name',$restoreRollbackProxy) + $labels + @(
        '--network',$network,'--read-only','--cap-drop','ALL','--security-opt','no-new-privileges',
        '--pids-limit','128','--memory','512m','--memory-swap','512m','--cpus','1',
        '--tmpfs','/tmp:rw,exec,nosuid,nodev,size=536870912',
        '--mount',"type=bind,src=$root,dst=/workspace,readonly",'--workdir','/workspace',
        '--mount',$moduleMount,'--user','65532:65532',
        '-e','CGO_ENABLED=0','-e','GOFLAGS=-mod=readonly','-e','GOTOOLCHAIN=local',
        '-e','GOMODCACHE=/gomod','-e','GOCACHE=/tmp/go-build','-e','HOME=/tmp/home',
        '-e',"W2CPAY_WITNESS_INTENT_PG_V2_UNKNOWN_COMMIT_PROXY_UPSTREAM=${postgres}:5432",
        '-e','W2CPAY_WITNESS_INTENT_PG_V2_UNKNOWN_COMMIT_PROXY_LISTEN=:15432',
        '-e','W2CPAY_WITNESS_INTENT_PG_V2_UNKNOWN_COMMIT_PROXY_OUTCOME=rollback',
        $goImage,'sh','-euc',$proxyCommand
      )
    ) -Context 'start one-shot restore disable rollback acknowledgement proxy' | Out-Null
    $restoreRollbackProxyStarted = $true
    $rollbackProxyReady = $false
    foreach ($attempt in 1..120) {
      $rollbackProxyLogs = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 10 -AllowedExitCodes @(0,1) `
        -Arguments @('logs','--tail','40',$restoreRollbackProxy) -Context 'probe restore disable rollback proxy readiness'
      if (($rollbackProxyLogs.StdOut + "`n" + $rollbackProxyLogs.StdErr) -match 'UNKNOWN_COMMIT_PROXY_LISTENING') { $rollbackProxyReady=$true; break }
      Start-Sleep -Milliseconds 250
    }
    if (-not $rollbackProxyReady) { throw 'restore disable rollback proxy did not become ready' }
    Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 60 -Arguments (
      @('run','-d','--pull=never','--name',$approvalProxy) + $labels + @(
        '--network',$network,'--read-only','--cap-drop','ALL','--security-opt','no-new-privileges',
        '--pids-limit','128','--memory','512m','--memory-swap','512m','--cpus','1',
        '--tmpfs','/tmp:rw,exec,nosuid,nodev,size=536870912',
        '--mount',"type=bind,src=$root,dst=/workspace,readonly",'--workdir','/workspace',
        '--mount',$moduleMount,'--user','65532:65532',
        '-e','CGO_ENABLED=0','-e','GOFLAGS=-mod=readonly','-e','GOTOOLCHAIN=local',
        '-e','GOMODCACHE=/gomod','-e','GOCACHE=/tmp/go-build','-e','HOME=/tmp/home',
        '-e',"W2CPAY_WITNESS_INTENT_PG_V2_UNKNOWN_COMMIT_PROXY_UPSTREAM=${postgres}:5432",
        '-e','W2CPAY_WITNESS_INTENT_PG_V2_UNKNOWN_COMMIT_PROXY_LISTEN=:15432',
        '-e','W2CPAY_WITNESS_INTENT_PG_V2_UNKNOWN_COMMIT_PROXY_OUTCOME=commit',
        $goImage,'sh','-euc',$proxyCommand
      )
    ) -Context 'start one-shot approval registration COMMIT acknowledgement proxy' | Out-Null
    $approvalProxyStarted = $true
    $approvalProxyReady = $false
    foreach ($attempt in 1..120) {
      $approvalProxyLogs = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 10 -AllowedExitCodes @(0,1) `
        -Arguments @('logs','--tail','40',$approvalProxy) -Context 'probe approval registration COMMIT proxy readiness'
      if (($approvalProxyLogs.StdOut + "`n" + $approvalProxyLogs.StdErr) -match 'UNKNOWN_COMMIT_PROXY_LISTENING') { $approvalProxyReady=$true; break }
      Start-Sleep -Milliseconds 250
    }
    if (-not $approvalProxyReady) { throw 'approval registration COMMIT proxy did not become ready' }
    Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 60 -Arguments (
      @('run','-d','--pull=never','--name',$approvalRollbackProxy) + $labels + @(
        '--network',$network,'--read-only','--cap-drop','ALL','--security-opt','no-new-privileges',
        '--pids-limit','128','--memory','512m','--memory-swap','512m','--cpus','1',
        '--tmpfs','/tmp:rw,exec,nosuid,nodev,size=536870912',
        '--mount',"type=bind,src=$root,dst=/workspace,readonly",'--workdir','/workspace',
        '--mount',$moduleMount,'--user','65532:65532',
        '-e','CGO_ENABLED=0','-e','GOFLAGS=-mod=readonly','-e','GOTOOLCHAIN=local',
        '-e','GOMODCACHE=/gomod','-e','GOCACHE=/tmp/go-build','-e','HOME=/tmp/home',
        '-e',"W2CPAY_WITNESS_INTENT_PG_V2_UNKNOWN_COMMIT_PROXY_UPSTREAM=${postgres}:5432",
        '-e','W2CPAY_WITNESS_INTENT_PG_V2_UNKNOWN_COMMIT_PROXY_LISTEN=:15432',
        '-e','W2CPAY_WITNESS_INTENT_PG_V2_UNKNOWN_COMMIT_PROXY_OUTCOME=rollback',
        $goImage,'sh','-euc',$proxyCommand
      )
    ) -Context 'start one-shot approval registration rollback acknowledgement proxy' | Out-Null
    $approvalRollbackProxyStarted = $true
    $approvalRollbackProxyReady = $false
    foreach ($attempt in 1..120) {
      $approvalRollbackProxyLogs = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 10 -AllowedExitCodes @(0,1) `
        -Arguments @('logs','--tail','40',$approvalRollbackProxy) -Context 'probe approval registration rollback proxy readiness'
      if (($approvalRollbackProxyLogs.StdOut + "`n" + $approvalRollbackProxyLogs.StdErr) -match 'UNKNOWN_COMMIT_PROXY_LISTENING') { $approvalRollbackProxyReady=$true; break }
      Start-Sleep -Milliseconds 250
    }
    if (-not $approvalRollbackProxyReady) { throw 'approval registration rollback proxy did not become ready' }
    Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 60 -Arguments (
      @('run','-d','--pull=never','--name',$operationsApprovalProxy) + $labels + @(
        '--network',$network,'--read-only','--cap-drop','ALL','--security-opt','no-new-privileges',
        '--pids-limit','128','--memory','512m','--memory-swap','512m','--cpus','1',
        '--tmpfs','/tmp:rw,exec,nosuid,nodev,size=536870912',
        '--mount',"type=bind,src=$root,dst=/workspace,readonly",'--workdir','/workspace',
        '--mount',$moduleMount,'--user','65532:65532',
        '-e','CGO_ENABLED=0','-e','GOFLAGS=-mod=readonly','-e','GOTOOLCHAIN=local',
        '-e','GOMODCACHE=/gomod','-e','GOCACHE=/tmp/go-build','-e','HOME=/tmp/home',
        '-e',"W2CPAY_WITNESS_INTENT_PG_V2_UNKNOWN_COMMIT_PROXY_UPSTREAM=${postgres}:5432",
        '-e','W2CPAY_WITNESS_INTENT_PG_V2_UNKNOWN_COMMIT_PROXY_LISTEN=:15432',
        '-e','W2CPAY_WITNESS_INTENT_PG_V2_UNKNOWN_COMMIT_PROXY_OUTCOME=commit',
        $goImage,'sh','-euc',$proxyCommand
      )
    ) -Context 'start one-shot operations approval COMMIT acknowledgement proxy' | Out-Null
    $operationsApprovalProxyStarted = $true
    $operationsApprovalProxyReady = $false
    foreach ($attempt in 1..120) {
      $operationsApprovalProxyLogs = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 10 -AllowedExitCodes @(0,1) `
        -Arguments @('logs','--tail','40',$operationsApprovalProxy) -Context 'probe operations approval COMMIT proxy readiness'
      if (($operationsApprovalProxyLogs.StdOut + "`n" + $operationsApprovalProxyLogs.StdErr) -match 'UNKNOWN_COMMIT_PROXY_LISTENING') { $operationsApprovalProxyReady=$true; break }
      Start-Sleep -Milliseconds 250
    }
    if (-not $operationsApprovalProxyReady) { throw 'operations approval COMMIT proxy did not become ready' }
    Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 60 -Arguments (
      @('run','-d','--pull=never','--name',$operationsApprovalRollbackProxy) + $labels + @(
        '--network',$network,'--read-only','--cap-drop','ALL','--security-opt','no-new-privileges',
        '--pids-limit','128','--memory','512m','--memory-swap','512m','--cpus','1',
        '--tmpfs','/tmp:rw,exec,nosuid,nodev,size=536870912',
        '--mount',"type=bind,src=$root,dst=/workspace,readonly",'--workdir','/workspace',
        '--mount',$moduleMount,'--user','65532:65532',
        '-e','CGO_ENABLED=0','-e','GOFLAGS=-mod=readonly','-e','GOTOOLCHAIN=local',
        '-e','GOMODCACHE=/gomod','-e','GOCACHE=/tmp/go-build','-e','HOME=/tmp/home',
        '-e',"W2CPAY_WITNESS_INTENT_PG_V2_UNKNOWN_COMMIT_PROXY_UPSTREAM=${postgres}:5432",
        '-e','W2CPAY_WITNESS_INTENT_PG_V2_UNKNOWN_COMMIT_PROXY_LISTEN=:15432',
        '-e','W2CPAY_WITNESS_INTENT_PG_V2_UNKNOWN_COMMIT_PROXY_OUTCOME=rollback',
        $goImage,'sh','-euc',$proxyCommand
      )
    ) -Context 'start one-shot operations approval rollback acknowledgement proxy' | Out-Null
    $operationsApprovalRollbackProxyStarted = $true
    $operationsApprovalRollbackProxyReady = $false
    foreach ($attempt in 1..120) {
      $operationsApprovalRollbackProxyLogs = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 10 -AllowedExitCodes @(0,1) `
        -Arguments @('logs','--tail','40',$operationsApprovalRollbackProxy) -Context 'probe operations approval rollback proxy readiness'
      if (($operationsApprovalRollbackProxyLogs.StdOut + "`n" + $operationsApprovalRollbackProxyLogs.StdErr) -match 'UNKNOWN_COMMIT_PROXY_LISTENING') { $operationsApprovalRollbackProxyReady=$true; break }
      Start-Sleep -Milliseconds 250
    }
    if (-not $operationsApprovalRollbackProxyReady) { throw 'operations approval rollback proxy did not become ready' }
    $testCommand = @'
set -eu
mkdir -p /tmp/home /tmp/go-build
unformatted="$(gofmt -l internal/finalityanchorwitnesscredentialrotationv2/*.go internal/finalityanchorwitnesscredentialrotationpgv2/*.go internal/finalityanchorwitnesscredentialrotationapprovalv2/*.go internal/finalityanchorwitnesscredentialrotationwriterv2/*.go internal/finalityanchorwitnesscredentialrotationwriterpgv2/*.go internal/finalityanchorwitnessrestorev2/*.go internal/finalityanchorwitnessrestorecontrollerpgv2/*.go)"
if [ -n "$unformatted" ]; then
  echo "gofmt required: $unformatted" >&2
  exit 1
fi
restore_coverage_file=/tmp/witness-restore.cover
go test -race -count=1 -covermode=atomic -coverprofile="$restore_coverage_file" ./internal/finalityanchorwitnessrestorev2
restore_coverage="$(go tool cover -func="$restore_coverage_file" | awk '/^total:/ {gsub(/%/, "", $3); print $3}')"
awk -v coverage="$restore_coverage" 'BEGIN { if ((coverage + 0) < 80.0) exit 1 }' || {
  echo "restore atomic coverage below 80%: ${restore_coverage}%" >&2
  exit 1
}
echo "FINALITY_ANCHOR_WITNESS_RESTORE_V2_ATOMIC_COVERAGE|${restore_coverage}%"
coverage_file=/tmp/credential-rotation.cover
go test -v -race -count=1 -timeout=120s -covermode=atomic \
  -coverpkg=./internal/finalityanchorwitnesscredentialrotationpgv2 \
  -coverprofile="$coverage_file" \
  ./internal/finalityanchorwitnesscredentialrotationpgv2
coverage="$(go tool cover -func="$coverage_file" | awk '/^total:/ {gsub(/%/, "", $3); print $3}')"
awk -v coverage="$coverage" 'BEGIN { if ((coverage + 0) < 80.0) exit 1 }' || {
  echo "credential rotation atomic coverage below 80%: ${coverage}%" >&2
  exit 1
}
echo "FINALITY_ANCHOR_WITNESS_CREDENTIAL_ROTATION_PG_V2_ATOMIC_COVERAGE|${coverage}%"
approval_coverage_file=/tmp/credential-rotation-approval.cover
go test -race -count=1 ./internal/finalityanchorwitnesscredentialrotationv2
go test -race -count=1 -covermode=atomic -coverprofile="$approval_coverage_file" \
  ./internal/finalityanchorwitnesscredentialrotationapprovalv2
approval_coverage="$(go tool cover -func="$approval_coverage_file" | awk '/^total:/ {gsub(/%/, "", $3); print $3}')"
awk -v coverage="$approval_coverage" 'BEGIN { if ((coverage + 0) < 80.0) exit 1 }' || {
  echo "credential rotation approval atomic coverage below 80%: ${approval_coverage}%" >&2
  exit 1
}
echo "FINALITY_ANCHOR_WITNESS_CREDENTIAL_ROTATION_APPROVAL_V2_ATOMIC_COVERAGE|${approval_coverage}%"
writer_coverage_file=/tmp/credential-rotation-writer.cover
go test -race -count=1 -covermode=atomic -coverprofile="$writer_coverage_file" \
  ./internal/finalityanchorwitnesscredentialrotationwriterv2
writer_coverage="$(go tool cover -func="$writer_coverage_file" | awk '/^total:/ {gsub(/%/, "", $3); print $3}')"
awk -v coverage="$writer_coverage" 'BEGIN { if ((coverage + 0) < 80.0) exit 1 }' || {
  echo "credential rotation writer atomic coverage below 80%: ${writer_coverage}%" >&2
  exit 1
}
echo "FINALITY_ANCHOR_WITNESS_CREDENTIAL_ROTATION_WRITER_V2_ATOMIC_COVERAGE|${writer_coverage}%"
writer_pg_coverage_file=/tmp/credential-rotation-writer-pg.cover
go test -race -count=1 -covermode=atomic -coverprofile="$writer_pg_coverage_file" \
  ./internal/finalityanchorwitnesscredentialrotationwriterpgv2
writer_pg_coverage="$(go tool cover -func="$writer_pg_coverage_file" | awk '/^total:/ {gsub(/%/, "", $3); print $3}')"
awk -v coverage="$writer_pg_coverage" 'BEGIN { if ((coverage + 0) < 80.0) exit 1 }' || {
  echo "credential rotation writer PG atomic coverage below 80%: ${writer_pg_coverage}%" >&2
  exit 1
}
echo "FINALITY_ANCHOR_WITNESS_CREDENTIAL_ROTATION_WRITER_PG_V2_ATOMIC_COVERAGE|${writer_pg_coverage}%"
go test -v -race -count=1 ./internal/finalityanchorwitnessrestorecontrollerpgv2
echo "FINALITY_ANCHOR_WITNESS_RESTORE_CONTROLLER_PG_V2_GO_CONTRACT_OK|1"
'@
    $testResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 300 `
      -AllowedExitCodes (0..255) -Arguments (
        @('run','--rm','--pull=never','--name',$goTest) + $labels + @(
          '--network',$network,'--read-only','--cap-drop','ALL',
          '--security-opt','no-new-privileges','--pids-limit','256',
          '--memory','1536m','--memory-swap','1536m','--cpus','3',
          '--tmpfs','/tmp:rw,exec,nosuid,nodev,size=536870912',
          '--mount',"type=bind,src=$root,dst=/workspace,readonly",'--workdir','/workspace',
          '--mount',$moduleMount,
          '-e','GOMODCACHE=/gomod','-e','GOCACHE=/tmp/go-build','-e','HOME=/tmp/home',
          '-e',"W2CPAY_WITNESS_CREDENTIAL_ROTATION_PG_V2_ADMIN_DSN=$adminDSN",
          '-e',"W2CPAY_WITNESS_CREDENTIAL_ROTATION_PG_V2_ROTATOR_DSN=$rotatorDSN",
          '-e',"W2CPAY_WITNESS_CREDENTIAL_ROTATION_PG_V2_SECURITY_APPROVER_DSN=$securityApproverDSN",
          '-e',"W2CPAY_WITNESS_CREDENTIAL_ROTATION_PG_V2_SECURITY_APPROVER_UNKNOWN_PROXY_DSN=$securityApproverProxyDSN",
          '-e',"W2CPAY_WITNESS_CREDENTIAL_ROTATION_PG_V2_SECURITY_APPROVER_ROLLBACK_PROXY_DSN=$securityApproverRollbackProxyDSN",
          '-e',"W2CPAY_WITNESS_CREDENTIAL_ROTATION_PG_V2_OPERATIONS_APPROVER_DSN=$operationsApproverDSN",
          '-e',"W2CPAY_WITNESS_CREDENTIAL_ROTATION_PG_V2_OPERATIONS_APPROVER_UNKNOWN_PROXY_DSN=$operationsApproverProxyDSN",
          '-e',"W2CPAY_WITNESS_CREDENTIAL_ROTATION_PG_V2_OPERATIONS_APPROVER_ROLLBACK_PROXY_DSN=$operationsApproverRollbackProxyDSN",
          '-e',"W2CPAY_WITNESS_CREDENTIAL_ROTATION_PG_V2_DISPATCHER_DSN=$dispatcherDSN",
          '-e',"W2CPAY_WITNESS_RESTORE_CONTROLLER_PG_V2_ADMIN_DSN=$adminDSN",
          '-e',"W2CPAY_WITNESS_RESTORE_CONTROLLER_PG_V2_VERIFIER_DSN=$verifierDSN",
          '-e',"W2CPAY_WITNESS_RESTORE_CONTROLLER_PG_V2_KEY_ROTATOR_DSN=$keyRotatorDSN",
          '-e',"W2CPAY_WITNESS_RESTORE_CONTROLLER_PG_V2_CONTROLLER_DSN=$controllerDSN",
          '-e',"W2CPAY_WITNESS_RESTORE_CONTROLLER_PG_V2_UNKNOWN_PROXY_CONTROLLER_DSN=$controllerProxyDSN",
          '-e',"W2CPAY_WITNESS_RESTORE_CONTROLLER_PG_V2_ROLLBACK_PROXY_CONTROLLER_DSN=postgres://w2cpay_witness_restore_v2_controller:$controllerPassword@$restoreRollbackProxy`:15432/$database`?sslmode=disable",
          $goImage,'sh','-euc',$testCommand
        )
      ) -Context 'run credential rotation Go and real PostgreSQL evidence'
    if ($testResult.ExitCode -ne 0) {
      throw "credential rotation Go/PG tests failed: $(Get-BoundedTail ($testResult.StdErr + "`n" + $testResult.StdOut))"
    }
    [void]$script:outputs.Add($testResult.StdOut.Trim())
    $restoreProxyWait = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 20 -AllowedExitCodes @(0,1) `
      -Arguments @('wait',$restoreProxy) -Context 'wait for restore disable COMMIT proxy proof'
    $restoreProxyLogs = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 15 -AllowedExitCodes @(0,1) `
      -Arguments @('logs','--tail','100',$restoreProxy) -Context 'read restore disable COMMIT proxy proof'
    $restoreProxyProof = $restoreProxyLogs.StdOut + "`n" + $restoreProxyLogs.StdErr
    if ($restoreProxyWait.ExitCode -ne 0 -or $restoreProxyWait.StdOut.Trim() -ne '0' -or
        $restoreProxyProof -notmatch 'UPSTREAM_OUTCOME commit command_complete=true error_response=false ready_idle=true' -or
        $restoreProxyProof -notmatch 'SUPPRESSED_COMMIT_ACK outcome=commit') {
      throw "restore disable COMMIT proxy omitted durable commit proof: $(Get-BoundedTail $restoreProxyProof 12000)"
    }
    $restoreRollbackProxyWait = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 20 -AllowedExitCodes @(0,1) `
      -Arguments @('wait',$restoreRollbackProxy) -Context 'wait for restore disable rollback proxy proof'
    $restoreRollbackProxyLogs = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 15 -AllowedExitCodes @(0,1) `
      -Arguments @('logs','--tail','100',$restoreRollbackProxy) -Context 'read restore disable rollback proxy proof'
    $restoreRollbackProxyProof = $restoreRollbackProxyLogs.StdOut + "`n" + $restoreRollbackProxyLogs.StdErr
    if ($restoreRollbackProxyWait.ExitCode -ne 0 -or $restoreRollbackProxyWait.StdOut.Trim() -ne '0' -or
        $restoreRollbackProxyProof -notmatch 'UPSTREAM_OUTCOME rollback command_complete=false error_response=true ready_idle=true' -or
        $restoreRollbackProxyProof -notmatch 'SUPPRESSED_COMMIT_ACK outcome=rollback') {
      throw "restore disable rollback proxy omitted durable rollback proof: $(Get-BoundedTail $restoreRollbackProxyProof 12000)"
    }
    $approvalProxyWait = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 20 -AllowedExitCodes @(0,1) `
      -Arguments @('wait',$approvalProxy) -Context 'wait for approval registration COMMIT proxy proof'
    $approvalProxyLogs = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 15 -AllowedExitCodes @(0,1) `
      -Arguments @('logs','--tail','100',$approvalProxy) -Context 'read approval registration COMMIT proxy proof'
    $approvalProxyProof = $approvalProxyLogs.StdOut + "`n" + $approvalProxyLogs.StdErr
    if ($approvalProxyWait.ExitCode -ne 0 -or $approvalProxyWait.StdOut.Trim() -ne '0' -or
        $approvalProxyProof -notmatch 'UPSTREAM_OUTCOME commit command_complete=true error_response=false ready_idle=true' -or
        $approvalProxyProof -notmatch 'SUPPRESSED_COMMIT_ACK outcome=commit') {
      throw "approval registration COMMIT proxy omitted durable commit proof: $(Get-BoundedTail $approvalProxyProof 12000)"
    }
    $approvalRollbackProxyWait = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 20 -AllowedExitCodes @(0,1) `
      -Arguments @('wait',$approvalRollbackProxy) -Context 'wait for approval registration rollback proxy proof'
    $approvalRollbackProxyLogs = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 15 -AllowedExitCodes @(0,1) `
      -Arguments @('logs','--tail','100',$approvalRollbackProxy) -Context 'read approval registration rollback proxy proof'
    $approvalRollbackProxyProof = $approvalRollbackProxyLogs.StdOut + "`n" + $approvalRollbackProxyLogs.StdErr
    if ($approvalRollbackProxyWait.ExitCode -ne 0 -or $approvalRollbackProxyWait.StdOut.Trim() -ne '0' -or
        $approvalRollbackProxyProof -notmatch 'UPSTREAM_OUTCOME rollback command_complete=false error_response=true ready_idle=true' -or
        $approvalRollbackProxyProof -notmatch 'SUPPRESSED_COMMIT_ACK outcome=rollback') {
      throw "approval registration rollback proxy omitted durable rollback proof: $(Get-BoundedTail $approvalRollbackProxyProof 12000)"
    }
    $operationsApprovalProxyWait = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 20 -AllowedExitCodes @(0,1) `
      -Arguments @('wait',$operationsApprovalProxy) -Context 'wait for operations approval COMMIT proxy proof'
    $operationsApprovalProxyLogs = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 15 -AllowedExitCodes @(0,1) `
      -Arguments @('logs','--tail','100',$operationsApprovalProxy) -Context 'read operations approval COMMIT proxy proof'
    $operationsApprovalProxyProof = $operationsApprovalProxyLogs.StdOut + "`n" + $operationsApprovalProxyLogs.StdErr
    if ($operationsApprovalProxyWait.ExitCode -ne 0 -or $operationsApprovalProxyWait.StdOut.Trim() -ne '0' -or
        $operationsApprovalProxyProof -notmatch 'UPSTREAM_OUTCOME commit command_complete=true error_response=false ready_idle=true' -or
        $operationsApprovalProxyProof -notmatch 'SUPPRESSED_COMMIT_ACK outcome=commit') {
      throw "operations approval COMMIT proxy omitted durable commit proof: $(Get-BoundedTail $operationsApprovalProxyProof 12000)"
    }
    $operationsApprovalRollbackProxyWait = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 20 -AllowedExitCodes @(0,1) `
      -Arguments @('wait',$operationsApprovalRollbackProxy) -Context 'wait for operations approval rollback proxy proof'
    $operationsApprovalRollbackProxyLogs = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 15 -AllowedExitCodes @(0,1) `
      -Arguments @('logs','--tail','100',$operationsApprovalRollbackProxy) -Context 'read operations approval rollback proxy proof'
    $operationsApprovalRollbackProxyProof = $operationsApprovalRollbackProxyLogs.StdOut + "`n" + $operationsApprovalRollbackProxyLogs.StdErr
    if ($operationsApprovalRollbackProxyWait.ExitCode -ne 0 -or $operationsApprovalRollbackProxyWait.StdOut.Trim() -ne '0' -or
        $operationsApprovalRollbackProxyProof -notmatch 'UPSTREAM_OUTCOME rollback command_complete=false error_response=true ready_idle=true' -or
        $operationsApprovalRollbackProxyProof -notmatch 'SUPPRESSED_COMMIT_ACK outcome=rollback') {
      throw "operations approval rollback proxy omitted durable rollback proof: $(Get-BoundedTail $operationsApprovalRollbackProxyProof 12000)"
    }
  } catch {
    $failure = $_
    if ($restoreProxyStarted) {
      try {
        $proxyDiagnostics = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 20 `
          -AllowedExitCodes (0..255) -Arguments @('logs','--tail','100',$restoreProxy) `
          -Context 'capture bounded restore disable COMMIT proxy diagnostics'
        [Console]::Error.WriteLine((Get-BoundedTail ($proxyDiagnostics.StdErr + "`n" + $proxyDiagnostics.StdOut) 12000))
      } catch {
        [Console]::Error.WriteLine("Restore disable proxy diagnostic capture failed: $($_.Exception.Message)")
      }
    }
    if ($restoreRollbackProxyStarted) {
      try {
        $rollbackProxyDiagnostics = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 20 `
          -AllowedExitCodes (0..255) -Arguments @('logs','--tail','100',$restoreRollbackProxy) `
          -Context 'capture bounded restore disable rollback proxy diagnostics'
        [Console]::Error.WriteLine((Get-BoundedTail ($rollbackProxyDiagnostics.StdErr + "`n" + $rollbackProxyDiagnostics.StdOut) 12000))
      } catch {
        [Console]::Error.WriteLine("Restore disable rollback proxy diagnostic capture failed: $($_.Exception.Message)")
      }
    }
    if ($approvalProxyStarted) {
      try {
        $approvalProxyDiagnostics = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 20 `
          -AllowedExitCodes (0..255) -Arguments @('logs','--tail','100',$approvalProxy) `
          -Context 'capture bounded approval registration COMMIT proxy diagnostics'
        [Console]::Error.WriteLine((Get-BoundedTail ($approvalProxyDiagnostics.StdErr + "`n" + $approvalProxyDiagnostics.StdOut) 12000))
      } catch {
        [Console]::Error.WriteLine("Approval registration proxy diagnostic capture failed: $($_.Exception.Message)")
      }
    }
    if ($approvalRollbackProxyStarted) {
      try {
        $approvalRollbackProxyDiagnostics = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 20 `
          -AllowedExitCodes (0..255) -Arguments @('logs','--tail','100',$approvalRollbackProxy) `
          -Context 'capture bounded approval registration rollback proxy diagnostics'
        [Console]::Error.WriteLine((Get-BoundedTail ($approvalRollbackProxyDiagnostics.StdErr + "`n" + $approvalRollbackProxyDiagnostics.StdOut) 12000))
      } catch {
        [Console]::Error.WriteLine("Approval registration rollback proxy diagnostic capture failed: $($_.Exception.Message)")
      }
    }
    if ($operationsApprovalProxyStarted) {
      try {
        $operationsApprovalProxyDiagnostics = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 20 `
          -AllowedExitCodes (0..255) -Arguments @('logs','--tail','100',$operationsApprovalProxy) `
          -Context 'capture bounded operations approval COMMIT proxy diagnostics'
        [Console]::Error.WriteLine((Get-BoundedTail ($operationsApprovalProxyDiagnostics.StdErr + "`n" + $operationsApprovalProxyDiagnostics.StdOut) 12000))
      } catch {
        [Console]::Error.WriteLine("Operations approval proxy diagnostic capture failed: $($_.Exception.Message)")
      }
    }
    if ($operationsApprovalRollbackProxyStarted) {
      try {
        $operationsApprovalRollbackProxyDiagnostics = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 20 `
          -AllowedExitCodes (0..255) -Arguments @('logs','--tail','100',$operationsApprovalRollbackProxy) `
          -Context 'capture bounded operations approval rollback proxy diagnostics'
        [Console]::Error.WriteLine((Get-BoundedTail ($operationsApprovalRollbackProxyDiagnostics.StdErr + "`n" + $operationsApprovalRollbackProxyDiagnostics.StdOut) 12000))
      } catch {
        [Console]::Error.WriteLine("Operations approval rollback proxy diagnostic capture failed: $($_.Exception.Message)")
      }
    }
    if ($postgresStarted) {
      try {
        $logs = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 20 `
          -AllowedExitCodes (0..255) -Arguments @('logs','--tail','300',$postgres) `
          -Context 'capture bounded credential rotation PostgreSQL diagnostics'
        [Console]::Error.WriteLine((Get-BoundedTail ($logs.StdErr + "`n" + $logs.StdOut)))
      } catch {
        [Console]::Error.WriteLine("PostgreSQL diagnostic capture failed: $($_.Exception.Message)")
      }
    }
    throw $failure
  }
}

$combined = $script:outputs -join "`n"
if ($combined -notmatch 'FINALITY_ANCHOR_WITNESS_CREDENTIAL_ROTATION_PG_V2_CONTRACT_OK\|1') {
  throw 'credential rotation SQL contract evidence marker is missing'
}
if ($combined -notmatch 'FINALITY_ANCHOR_WITNESS_CREDENTIAL_ROTATION_PG_V2_REAL_ROTATION_OK\|1' -or
    $combined -notmatch 'FINALITY_ANCHOR_WITNESS_CREDENTIAL_ROTATION_PG_V2_DYNAMIC_ACL_OK\|1' -or
    $combined -notmatch 'FINALITY_ANCHOR_WITNESS_CREDENTIAL_ROTATION_PG_V2_APPROVER_DYNAMIC_ACL_OK\|1' -or
    $combined -notmatch 'FINALITY_ANCHOR_WITNESS_CREDENTIAL_ROTATION_PG_V2_APPROVAL_EXACT_REPLAY_OK\|1' -or
    $combined -notmatch 'FINALITY_ANCHOR_WITNESS_CREDENTIAL_ROTATION_PG_V2_APPROVAL_COMMIT_ACK_SUPPRESSION_OK\|1' -or
    $combined -notmatch 'FINALITY_ANCHOR_WITNESS_CREDENTIAL_ROTATION_PG_V2_APPROVAL_COMMIT_ROLLBACK_ACK_SUPPRESSION_OK\|1' -or
    $combined -notmatch 'FINALITY_ANCHOR_WITNESS_CREDENTIAL_ROTATION_PG_V2_OPERATIONS_APPROVAL_COMMIT_ACK_SUPPRESSION_OK\|1' -or
    $combined -notmatch 'FINALITY_ANCHOR_WITNESS_CREDENTIAL_ROTATION_PG_V2_OPERATIONS_APPROVAL_COMMIT_ROLLBACK_ACK_SUPPRESSION_OK\|1' -or
    $combined -notmatch 'FINALITY_ANCHOR_WITNESS_CREDENTIAL_ROTATION_PG_V2_APPROVAL_EXACT_RESOLVER_OK\|1' -or
    $combined -notmatch 'FINALITY_ANCHOR_WITNESS_CREDENTIAL_ROTATION_PG_V2_APPROVAL_RESOLVER_BARRIER_OK\|1' -or
    $combined -notmatch 'FINALITY_ANCHOR_WITNESS_CREDENTIAL_ROTATION_PG_V2_DURABLE_DUAL_APPROVAL_OK\|1' -or
    $combined -notmatch 'FINALITY_ANCHOR_WITNESS_CREDENTIAL_ROTATION_PG_V2_ARMED_BARRIER_OK\|1' -or
    $combined -notmatch 'FINALITY_ANCHOR_WITNESS_CREDENTIAL_ROTATION_PG_V2_ATOMIC_COVERAGE\|(?:8[0-9](?:\.[0-9]+)?|9[0-9](?:\.[0-9]+)?|100(?:\.0+)?)%' -or
    $combined -notmatch 'FINALITY_ANCHOR_WITNESS_CREDENTIAL_ROTATION_APPROVAL_V2_ATOMIC_COVERAGE\|(?:8[0-9](?:\.[0-9]+)?|9[0-9](?:\.[0-9]+)?|100(?:\.0+)?)%') {
  throw 'credential rotation real PG or atomic coverage evidence marker is missing'
}
if ($combined -notmatch 'FINALITY_ANCHOR_WITNESS_RESTORE_REENABLE_V2_SQL_CONTRACT_OK\|1' -or
    $combined -notmatch 'FINALITY_ANCHOR_WITNESS_RESTORE_REENABLE_V2_DYNAMIC_ACL_OK\|1' -or
    $combined -notmatch 'FINALITY_ANCHOR_WITNESS_RESTORE_REENABLE_V2_DYNAMIC_OBJECT_ACL_OK\|1' -or
    $combined -notmatch 'FINALITY_ANCHOR_WITNESS_RESTORE_REENABLE_V2_DYNAMIC_SCHEMA_ACL_OK\|1' -or
    $combined -notmatch 'FINALITY_ANCHOR_WITNESS_RESTORE_REENABLE_V2_DYNAMIC_MEMBERSHIP_ACL_OK\|1' -or
    $combined -notmatch 'FINALITY_ANCHOR_WITNESS_RESTORE_REENABLE_V2_STATE_MACHINE_OK\|1' -or
    $combined -notmatch 'FINALITY_ANCHOR_WITNESS_RESTORE_REENABLE_V2_DISABLE_RESOLVER_OK\|1' -or
    $combined -notmatch 'FINALITY_ANCHOR_WITNESS_RESTORE_REENABLE_V2_DISABLE_COMMIT_ACK_SUPPRESSION_OK\|1' -or
    $combined -notmatch 'FINALITY_ANCHOR_WITNESS_RESTORE_REENABLE_V2_DISABLE_COMMIT_ROLLBACK_ACK_SUPPRESSION_OK\|1' -or
    $combined -notmatch 'FINALITY_ANCHOR_WITNESS_RESTORE_V2_ATOMIC_COVERAGE\|(?:8[0-9](?:\.[0-9]+)?|9[0-9](?:\.[0-9]+)?|100(?:\.0+)?)%' -or
    $combined -notmatch 'FINALITY_ANCHOR_WITNESS_RESTORE_CONTROLLER_PG_V2_GO_CONTRACT_OK\|1' -or
    $combined -notmatch 'FINALITY_ANCHOR_WITNESS_RESTORE_CONTROLLER_PG_V2_SQL_CONTRACT_OK\|1' -or
    $combined -notmatch 'FINALITY_ANCHOR_WITNESS_RESTORE_CONTROLLER_PG_V2_DYNAMIC_ACL_OK\|1' -or
    $combined -notmatch 'FINALITY_ANCHOR_WITNESS_RESTORE_CONTROLLER_PG_V2_DYNAMIC_OWNER_ACL_OK\|1' -or
    $combined -notmatch 'FINALITY_ANCHOR_WITNESS_RESTORE_CONTROLLER_PG_V2_DYNAMIC_MEMBERSHIP_ACL_OK\|1' -or
    $combined -notmatch 'FINALITY_ANCHOR_WITNESS_RESTORE_CONTROLLER_PG_V2_VERIFIER_OBJECT_ACL_OK\|1' -or
    $combined -notmatch 'FINALITY_ANCHOR_WITNESS_RESTORE_CONTROLLER_PG_V2_ROTATOR_ROLE_ACL_OK\|1' -or
    $combined -notmatch 'FINALITY_ANCHOR_WITNESS_RESTORE_CONTROLLER_PG_V2_REAL_VERIFIED_OK\|1' -or
    $combined -notmatch 'FINALITY_ANCHOR_WITNESS_RESTORE_CONTROLLER_PG_V2_REAL_RESOLVER_OK\|1') {
  throw 'restore/re-enable SQL, state-machine, or atomic coverage evidence marker is missing'
}
if ($combined -notmatch 'FINALITY_ANCHOR_WITNESS_CREDENTIAL_ROTATION_WRITER_PG_V2_ATOMIC_COVERAGE\|(?:8[0-9](?:\.[0-9]+)?|9[0-9](?:\.[0-9]+)?|100(?:\.0+)?)%') {
  throw 'credential rotation authenticated writer PG coverage evidence marker is missing'
}
Write-Output $combined
Write-Host "W2CPAY_TEST_RUN_ID=$($script:runId)"
Write-Host 'DOCKER_RESIDUE=0'
Write-Host 'H1_CREDENTIAL_ROTATION_WRITER_SQL_CANDIDATE_OK|1'
Write-Host 'H1_CREDENTIAL_ROTATION_PRIVATE_KEY_PROOF_CANDIDATE_OK|1'
Write-Host 'H1_CREDENTIAL_ROTATION_APPROVED_ONLY_CUTOVER_CANDIDATE_OK|1'
Write-Host 'H1_CREDENTIAL_ROTATION_DURABLE_DUAL_APPROVAL_CANDIDATE_OK|1'
Write-Host 'H1_CREDENTIAL_ROTATION_DYNAMIC_ACL_CANDIDATE_OK|1'
Write-Host 'H1_CREDENTIAL_ROTATION_APPROVER_DYNAMIC_ACL_CANDIDATE_OK|1'
Write-Host 'H1_CREDENTIAL_ROTATION_APPROVAL_EXACT_REPLAY_CANDIDATE_OK|1'
Write-Host 'H1_CREDENTIAL_ROTATION_APPROVAL_COMMIT_ACK_LOSS_CANDIDATE_OK|1'
Write-Host 'H1_CREDENTIAL_ROTATION_APPROVAL_COMMIT_ROLLBACK_ACK_LOSS_CANDIDATE_OK|1'
Write-Host 'H1_CREDENTIAL_ROTATION_OPERATIONS_APPROVAL_COMMIT_ACK_LOSS_CANDIDATE_OK|1'
Write-Host 'H1_CREDENTIAL_ROTATION_OPERATIONS_APPROVAL_COMMIT_ROLLBACK_ACK_LOSS_CANDIDATE_OK|1'
Write-Host 'H1_CREDENTIAL_ROTATION_APPROVAL_EXACT_RESOLVER_CANDIDATE_OK|1'
Write-Host 'H1_CREDENTIAL_ROTATION_APPROVAL_RESOLVER_BARRIER_CANDIDATE_OK|1'
Write-Host 'H1_CREDENTIAL_ROTATION_AUTHENTICATED_WRITER_CORE_CANDIDATE_OK|1'
Write-Host 'H1_CREDENTIAL_ROTATION_AUTHENTICATED_WRITER_PG_CANDIDATE_OK|1'
Write-Host 'H1_RESTORE_DYNAMIC_ACL_CANDIDATE_OK|1'
Write-Host 'H1_RESTORE_DYNAMIC_OBJECT_ACL_CANDIDATE_OK|1'
Write-Host 'H1_RESTORE_DYNAMIC_SCHEMA_ACL_CANDIDATE_OK|1'
Write-Host 'H1_RESTORE_DYNAMIC_MEMBERSHIP_ACL_CANDIDATE_OK|1'
Write-Host 'H1_RESTORE_DISABLE_RESOLVER_CANDIDATE_OK|1'
Write-Host 'H1_RESTORE_DISABLE_COMMIT_ACK_LOSS_CANDIDATE_OK|1'
Write-Host 'H1_RESTORE_DISABLE_COMMIT_ROLLBACK_ACK_LOSS_CANDIDATE_OK|1'
Write-Host 'H1_RESTORE_CONTROLLER_SERVICES_DYNAMIC_ACL_CANDIDATE_OK|1'
Write-Host 'H1_RESTORE_CONTROLLER_SERVICES_DYNAMIC_OWNER_ACL_CANDIDATE_OK|1'
Write-Host 'H1_RESTORE_CONTROLLER_SERVICES_DYNAMIC_MEMBERSHIP_ACL_CANDIDATE_OK|1'
Write-Host 'H1_RESTORE_VERIFIER_DYNAMIC_OBJECT_ACL_CANDIDATE_OK|1'
Write-Host 'H1_RESTORE_KEY_ROTATOR_DYNAMIC_ROLE_ACL_CANDIDATE_OK|1'
Write-Host 'H1_CREDENTIAL_ROTATION_WRITER=ABSENT'
Write-Host 'H1_RESTORE_REENABLE_PROTOCOL=ABSENT'
Write-Host 'H1_STATUS=OPEN'
Write-Host 'SCHEMA_MAX=54'
