[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

if ($env:W2CPAY_RUN_FINALITY_ANCHOR_WITNESS_DISPATCH_FENCE_PG_V2_CANDIDATE -ne
    'I_UNDERSTAND_THIS_CREATES_AND_DESTROYS_ONE_DISPOSABLE_WITNESS_DISPATCH_FENCE_PG16_FIXTURE') {
  throw 'explicit disposable Witness dispatch fence pg V2 candidate opt-in required'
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
  '..\finality_anchor_witness_intent_pg_v2\contract.sql',
  '..\finality_anchor_witness_dispatch_pg_v2\candidate.sql',
  '..\finality_anchor_witness_dispatch_pg_v2\contract.sql',
  '..\finality_anchor_witness_credential_rotation_pg_v2\candidate.sql',
  '..\finality_anchor_witness_credential_rotation_pg_v2\contract.sql',
  '..\..\..\internal\finalityanchorwitnessdispatchfencev2\store.go',
  '..\..\..\internal\finalityanchorwitnessdispatchfencepgv2\store.go',
  '..\..\..\internal\finalityanchorwitnessdispatchfencepgv2\real_pg_integration_test.go',
  '..\..\..\internal\finalityanchorwitnessdispatchfencepgv2\real_pg_consumption_test.go',
  '..\..\..\internal\finalityanchorwitnessconsumptionassemblyv2\production_activation_contract_test.go',
  '..\..\..\internal\finalityanchorwitnessconsumptionassemblyv2\exact_paid_generation_plan.go',
  '..\..\..\internal\finalityanchorwitnessconsumptionassemblyv2\exact_paid_generation_plan_test.go',
  '..\..\..\internal\finalityanchorwitnessconsumptionassemblyv2\exact_paid_effect_locator.go',
  '..\..\..\internal\finalityanchorwitnessconsumptionassemblyv2\exact_paid_effect_locator_test.go',
  '..\..\..\internal\finalityanchorwitnessconsumptionassemblyv2\exact_paid_effect_envelope.go',
  '..\..\..\internal\finalityanchorwitnessconsumptionassemblyv2\exact_paid_effect_envelope_test.go',
  '..\..\..\internal\finalityanchorwitnessconsumptionassemblyv2\exact_paid_effect_envelope_carrier_requirements.go',
  '..\..\..\internal\finalityanchorwitnessconsumptionassemblyv2\exact_paid_effect_envelope_carrier_requirements_test.go',
  '..\..\..\internal\finalityanchorwitnessconsumptionassemblyv2\exact_paid_sealed_authority.go',
  '..\..\..\internal\finalityanchorwitnessconsumptionassemblyv2\exact_paid_sealed_authority_test.go',
  '..\..\..\internal\finalityanchorwitnessconsumptionassemblyv2\exact_paid_replay_conformance.go',
  '..\..\..\internal\finalityanchorwitnessconsumptionassemblyv2\exact_paid_replay_conformance_test.go',
  '..\..\..\internal\finalityanchorwitnessconsumptionassemblyv2\exact_paid_replay_locked_facts_trace.go',
  '..\..\..\internal\finalityanchorwitnessconsumptionassemblyv2\exact_paid_replay_locked_facts_trace_test.go',
  '..\..\..\internal\finalityanchorwitnessconsumptionassemblyv2\exact_paid_pg_row_abi_loader_requirements.go',
  '..\..\..\internal\finalityanchorwitnessconsumptionassemblyv2\exact_paid_pg_row_abi_loader_requirements_test.go',
  '..\..\..\internal\finalityanchorwitnessconsumptionassemblyv2\exact_paid_physical_carrier_candidate_a.go',
  '..\..\..\internal\finalityanchorwitnessconsumptionassemblyv2\exact_paid_physical_carrier_candidate_a_test.go',
  '..\..\..\internal\finalityanchorwitnessconsumptionassemblyv2\exact_paid_carrier_candidate_a_propagation_test.go',
  '..\..\..\internal\finalityanchorwitnessconsumptionassemblyv2\exact_paid_owner_only_provisioner_requirements.go',
  '..\..\..\internal\finalityanchorwitnessconsumptionassemblyv2\exact_paid_owner_only_provisioner_requirements_test.go',
  '..\..\..\internal\finalityanchorwitnessconsumptionassemblyv2\exact_paid_owner_derived_envelope_source_requirements.go',
  '..\..\..\internal\finalityanchorwitnessconsumptionassemblyv2\exact_paid_owner_derived_envelope_source_requirements_test.go',
  '..\..\..\internal\finalityanchorwitnessconsumptionassemblyv2\exact_paid_owner_derived_envelope_mechanics_source_candidate_a1.go',
  '..\..\..\internal\finalityanchorwitnessconsumptionassemblyv2\exact_paid_owner_derived_envelope_mechanics_source_candidate_a1_test.go',
  '..\..\..\internal\finalityanchorwitnessconsumptionassemblyv2\exact_paid_owner_derived_payload_conformance_candidate_a1_test.go',
  '..\..\..\internal\finalityanchorwitnessconsumptionassemblyv2\exact_paid_owner_source_provisioner_candidate_a1_test.go',
  '..\..\..\internal\finalityanchorwitnessconsumptionassemblyv2\exact_paid_owner_source_carrier_pg_raw_abi_candidate_a2_test.go',
  '..\..\..\internal\finalityanchorwitnessconsumptionassemblyv2\exact_paid_admission_fence_pg_raw_abi_candidate_a3_test.go',
  '..\..\..\internal\finalityanchorwitnessconsumptionassemblyv2\exact_paid_chain_asset_pg_raw_abi_candidate_a4_test.go',
  '..\..\..\internal\finalityanchorwitnessconsumptionassemblyv2\exact_paid_transaction_policy_pg_raw_abi_candidate_a5_test.go',
  '..\..\..\internal\finalityanchorwitnessconsumptionassemblyv2\exact_paid_finality_decision_pg_raw_abi_candidate_a6_test.go',
  '..\..\..\internal\finalityanchorwitnessconsumptionassemblyv2\exact_paid_provider_topology_pg_raw_abi_candidate_a7_test.go',
  '..\..\..\internal\finalityanchorwitnessconsumptionassemblyv2\exact_paid_nonactivation_surface_contract_test.go',
  '..\..\..\internal\finalityanchorwitnessconsumptionassemblyv2\exact_paid_locked_facts_trace.go',
  '..\..\..\internal\finalityanchorwitnessconsumptionassemblyv2\exact_paid_locked_facts_trace_test.go',
  '..\..\..\internal\finalityanchorwitnessconsumptionassemblyv2\exact_paid_sql_source_requirements.go',
  '..\..\..\internal\finalityanchorwitnessconsumptionassemblyv2\exact_paid_sql_source_requirements_test.go',
  '..\..\..\internal\finalityanchorwitnessconsumptionassemblyv2\exact_paid_receipt.go',
  '..\..\..\internal\finalityanchorwitnessconsumptionassemblyv2\exact_paid_receipt_test.go',
  '..\..\..\internal\schema56projection\allocation.go',
  '..\..\..\internal\schema56projection\allocation_test.go',
  '..\..\..\internal\schema56projection\exact_paid_allocation.go',
  '..\..\..\internal\schema56projection\exact_paid_invoice.go',
  '..\..\..\internal\schema56projection\exact_paid_invoice_test.go',
  '..\..\..\internal\schema56projection\exact_paid_history.go',
  '..\..\..\internal\schema56projection\exact_paid_history_test.go',
  '..\..\..\internal\schema56projection\exact_paid_outbox.go',
  '..\..\..\internal\schema56projection\exact_paid_outbox_test.go',
  '..\..\..\internal\schema56projection\exact_paid_hold.go',
  '..\..\..\internal\schema56projection\exact_paid_hold_test.go',
  '..\..\..\internal\finalityanchorwitnessconsumptionassemblypgv2\assembly.go',
  '..\..\..\internal\finalityanchorwitnessconsumptionassemblypgv2\contract_ast_test.go',
  '..\..\..\internal\finalityanchorwitnessconsumptionassemblypgv2\real_pg_integration_test.go',
  '..\..\..\docs\security\h1-authoritative-consumption-workflow-production-activation-contract-20260820.md',
  '..\..\..\docs\security\h1-finality-authority-v28-exact-paid-payload-writer-abi-contract-20260821.md',
  '..\..\..\docs\security\h1-finality-authority-v28-exact-paid-sql-source-cutover-requirements-20260821.md',
  '..\finality_anchor_witness_intent_pg_v2\unknown_commit_proxy\main.go',
  '..\finality_anchor_witness_admission_pg_v2\exact_paid_carrier_candidate_a_contract.sql',
  '..\finality_anchor_witness_admission_pg_v2\exact_paid_carrier_candidate_a_propagation.sql'
)) {
  if (-not (Test-Path -LiteralPath (Join-Path $PSScriptRoot $candidateFile) -PathType Leaf)) {
    throw "Witness dispatch fence pg V2 candidate file is unavailable: $candidateFile"
  }
}

function Get-BoundedTail {
  param([AllowEmptyString()][string]$Text, [int]$Limit = 30000)
  if ([string]::IsNullOrEmpty($Text) -or $Text.Length -le $Limit) { return $Text }
  return "[truncated to final $Limit characters]`n" + $Text.Substring($Text.Length - $Limit)
}

function Reset-WitnessAuthorityDatabaseForFreshFactory {
  param(
    [Parameter(Mandatory)][string]$DockerExecutable,
    [Parameter(Mandatory)][string]$Postgres,
    [Parameter(Mandatory)][string]$Password,
    [Parameter(Mandatory)][string]$Database
  )
  foreach ($databaseCommand in @(
    "DROP DATABASE IF EXISTS $Database WITH (FORCE)",
    "CREATE DATABASE $Database",
    "REVOKE TEMPORARY ON DATABASE $Database FROM PUBLIC"
  )) {
    $databaseResult = Invoke-W2CDocker -DockerExecutable $DockerExecutable -TimeoutSeconds 60 `
      -AllowedExitCodes (0..255) -Arguments @(
        'exec','-e',"PGPASSWORD=$Password",$Postgres,'psql','-X','-v','ON_ERROR_STOP=1',
        '-U','postgres','-d','postgres','-c',$databaseCommand
      ) -Context 'reset exact Witness authority database for fresh three-pool factory evidence'
    if ($databaseResult.ExitCode -ne 0) {
      throw "fresh factory database reset failed: $(Get-BoundedTail ($databaseResult.StdErr + "`n" + $databaseResult.StdOut))"
    }
  }
  foreach ($sqlPath in @(
    '/workspace/tests/candidates/finality_anchor_exact_ledger_pg_v2/candidate.sql',
    '/workspace/tests/candidates/finality_anchor_witness_intent_pg_v2/candidate.sql',
    '/workspace/tests/candidates/finality_anchor_witness_dispatch_pg_v2/candidate.sql',
    '/workspace/tests/candidates/finality_anchor_witness_dispatch_pg_v2/contract.sql',
    '/workspace/tests/candidates/finality_anchor_witness_dispatch_fence_pg_v2/candidate.sql',
    '/workspace/tests/candidates/finality_anchor_witness_dispatch_fence_pg_v2/contract.sql',
    '/workspace/tests/candidates/finality_anchor_witness_credential_rotation_pg_v2/candidate.sql',
    '/workspace/tests/candidates/finality_anchor_witness_credential_rotation_pg_v2/contract.sql',
    '/workspace/tests/candidates/finality_anchor_witness_admission_pg_v2/candidate.sql',
    '/workspace/tests/candidates/finality_anchor_witness_admission_pg_v2/store_authority_candidate.sql',
    '/workspace/tests/candidates/finality_anchor_witness_admission_pg_v2/store_authority_contract.sql',
    '/workspace/tests/candidates/finality_anchor_witness_admission_pg_v2/contract.sql',
    '/workspace/tests/candidates/finality_anchor_witness_workflow_authority_pg_v2/candidate.sql',
    '/workspace/tests/candidates/finality_anchor_witness_workflow_authority_pg_v2/contract.sql'
  )) {
    $sqlResult = Invoke-W2CDocker -DockerExecutable $DockerExecutable -TimeoutSeconds 180 `
      -AllowedExitCodes (0..255) -Arguments @(
        'exec','-e',"PGPASSWORD=$Password",$Postgres,'psql','-X','-A','-t','-v','ON_ERROR_STOP=1',
        '-U','postgres','-d',$Database,'-f',$sqlPath
      ) -Context "reinstall $sqlPath for fresh three-pool factory evidence"
    if ($sqlResult.ExitCode -ne 0) {
      throw "fresh factory candidate reinstall failed for ${sqlPath}: $(Get-BoundedTail ($sqlResult.StdErr + "`n" + $sqlResult.StdOut))"
    }
  }
}

$postgresImage = 'postgres@sha256:42b8b8b29c8a4e933d88943e5b03001a78794905cf786e6e7634e9f2abd5a0d3'
$goImage = 'golang@sha256:1ecb7edf62a0408027bd5729dfd6b1b8766e578e8df93995b225dfd0944eb651'
$script:outputs = [Collections.Generic.List[string]]::new()
$script:runId = ''

Invoke-W2CPayDockerTestScope -NamePrefix 'w2cpay-dispatch-fence-pg-v2' -Body {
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
  $goRawA2 = New-W2CPayDockerTestResourceName -Run $run -Component 'go-raw-a2'
  $goRawA3 = New-W2CPayDockerTestResourceName -Run $run -Component 'go-raw-a3'
  $goConsumption = New-W2CPayDockerTestResourceName -Run $run -Component 'go-consumption'
  $consumptionProxy = New-W2CPayDockerTestResourceName -Run $run -Component 'consume-proxy'
  $consumptionRollbackProxy = New-W2CPayDockerTestResourceName -Run $run -Component 'consume-rb-proxy'
  $admissionProxy = New-W2CPayDockerTestResourceName -Run $run -Component 'admission-commit-proxy'
  $admissionRollbackProxy = New-W2CPayDockerTestResourceName -Run $run -Component 'admission-rb-proxy'
  $workflowProxy = New-W2CPayDockerTestResourceName -Run $run -Component 'workflow-commit-proxy'
  $factoryFenceProxy = New-W2CPayDockerTestResourceName -Run $run -Component 'ff-proxy'
  $factoryWorkflowProxy = New-W2CPayDockerTestResourceName -Run $run -Component 'fw-proxy'
  $factoryAdmissionProxy = New-W2CPayDockerTestResourceName -Run $run -Component 'fa-proxy'
  $factoryAdmissionResolveOnlyProxy = New-W2CPayDockerTestResourceName -Run $run -Component 'fa-ro-rb-proxy'
  $factoryFenceRollbackProxy = New-W2CPayDockerTestResourceName -Run $run -Component 'ff-rb-proxy'
  $factoryWorkflowRollbackProxy = New-W2CPayDockerTestResourceName -Run $run -Component 'fw-rb-proxy'
  $factoryWorkflowTerminalRollbackProxy = New-W2CPayDockerTestResourceName -Run $run -Component 'fw-term-rb-proxy'
  $factoryFenceTerminalRollbackProxy = New-W2CPayDockerTestResourceName -Run $run -Component 'ff-term-rb-proxy'
  $database = 'witness_dispatch_fence_pg_v2'
  $password = 'fixture-' + $run.RunId.Substring(0, 16)
  $postgresStarted = $false
  try {
    Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments @('image','inspect',$postgresImage) `
      -Context 'verify pinned PostgreSQL Witness dispatch fence candidate image' | Out-Null
    Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments @('image','inspect',$goImage) `
      -Context 'verify pinned Go Witness dispatch fence candidate image' | Out-Null

    Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments (
      @('volume','create') + $labels + @($moduleCache)
    ) -Context 'create disposable Witness dispatch fence Go module cache' | Out-Null
    $moduleCacheSeed = $env:W2CPAY_WITNESS_DISPATCH_FENCE_PG_V2_MODULE_CACHE_SEED
    if (-not [string]::IsNullOrWhiteSpace($moduleCacheSeed)) {
      $resolvedModuleCacheSeed = (Resolve-Path -LiteralPath $moduleCacheSeed).Path
      $moduleWriteMount = "type=bind,src=$resolvedModuleCacheSeed,dst=/gomod,readonly"
      $moduleReadMount = $moduleWriteMount
      $downloadNetwork = 'none'
      $downloadCommand = @'
set -eu
test -d /gomod/github.com/jackc/pgx/v5@v5.7.6
'@
    } else {
      $moduleWriteMount = "type=volume,src=$moduleCache,dst=/gomod"
      $moduleReadMount = "type=volume,src=$moduleCache,dst=/gomod,readonly"
      $downloadNetwork = 'bridge'
      $downloadCommand = @'
set -eu
mkdir -p /tmp/home /tmp/go-build
go mod download
go mod verify
'@
    }
    $downloadResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 300 `
      -AllowedExitCodes (0..255) -Arguments (
        @('run','--rm','--pull=never','--name',$goDownload) + $labels + @(
          '--network',$downloadNetwork,'--read-only','--cap-drop','ALL',
          '--security-opt','no-new-privileges','--pids-limit','256',
          '--memory','1g','--memory-swap','1g','--cpus','2',
          '--tmpfs','/tmp:rw,exec,nosuid,nodev,size=536870912',
          '--mount',"type=bind,src=$root,dst=/workspace,readonly",'--workdir','/workspace',
          '--mount',$moduleWriteMount,
          '--user','0:0','-e','CGO_ENABLED=0','-e','GOFLAGS=-mod=readonly',
          '-e','GOTOOLCHAIN=local','-e','GOMODCACHE=/gomod','-e','GOCACHE=/tmp/go-build','-e','HOME=/tmp/home',
          $goImage,'sh','-euc',$downloadCommand
        )
      ) -Context 'preload disposable Witness dispatch fence Go module cache'
    if ($downloadResult.ExitCode -ne 0) {
      throw "Go module preload failed: $(Get-BoundedTail ($downloadResult.StdErr + "`n" + $downloadResult.StdOut))"
    }

    $staticCommand = @'
set -eu
unformatted="$(gofmt -l internal/schema56projection/*.go internal/finalityanchorwitnessintentv2/*.go internal/finalityanchorwitnessdispatchv2/*.go internal/finalityanchorwitnessdispatchpgv2/*.go internal/finalityanchorwitnessdispatchfencev2/*.go internal/finalityanchorwitnessdispatchfencepgv2/*.go internal/finalityanchorwitnessconsumptionassemblyv2/*.go internal/finalityanchorwitnessconsumptionassemblypgv2/*.go internal/finalityanchorwitnesshsmbrokerv3/*.go internal/finalityanchorwitnesshsmbrokerhttpv3/*.go internal/finalityanchorwitnesshsmbrokerserverv3/*.go internal/finalityanchorwitnessadmissionpgv2/*.go internal/finalityanchorwitnessworkflowauthorityv2/*.go internal/finalityanchorwitnessworkflowauthoritypgv2/*.go)"
if [ -n "$unformatted" ]; then
  echo "gofmt required: $unformatted" >&2
  exit 1
fi
go test -race -count=1 \
  ./internal/schema56projection \
  ./internal/finalityanchorwitnessintentv2 \
  ./internal/finalityanchorwitnessdispatchv2 \
  ./internal/finalityanchorwitnessdispatchpgv2 \
  ./internal/finalityanchorwitnessdispatchfencev2 \
  ./internal/finalityanchorwitnessdispatchfencepgv2 \
  ./internal/finalityanchorwitnessconsumptionassemblyv2 \
  ./internal/finalityanchorwitnessconsumptionassemblypgv2 \
  ./internal/finalityanchorwitnesshsmbrokerv3 \
  ./internal/finalityanchorwitnesshsmbrokerhttpv3 \
  ./internal/finalityanchorwitnesshsmbrokerserverv3 \
  ./internal/finalityanchorwitnessadmissionpgv2 \
  ./internal/finalityanchorwitnessworkflowauthorityv2 \
  ./internal/finalityanchorwitnessworkflowauthoritypgv2
'@
    $staticResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 300 `
      -AllowedExitCodes (0..255) -Arguments (
        @('run','--rm','--pull=never','--name',$goStatic) + $labels + @(
          '--network','none','--read-only','--cap-drop','ALL',
          '--security-opt','no-new-privileges','--pids-limit','256',
          '--memory','1536m','--memory-swap','1536m','--cpus','3',
          '--tmpfs','/tmp:rw,exec,nosuid,nodev,size=536870912',
          '--mount',"type=bind,src=$root,dst=/workspace,readonly",'--workdir','/workspace',
          '--mount',$moduleReadMount,
          '--user','65532:65532','-e','CGO_ENABLED=1','-e','GOFLAGS=-mod=readonly',
          '-e','GOTOOLCHAIN=local','-e','GOMODCACHE=/gomod','-e','GOCACHE=/tmp/go-build','-e','HOME=/tmp/home',
          $goImage,'sh','-euc',$staticCommand
        )
      ) -Context 'run race-enabled Witness dispatch fence unit and AST contracts'
    if ($staticResult.ExitCode -ne 0) {
      throw "Go static tests failed: $(Get-BoundedTail ($staticResult.StdErr + "`n" + $staticResult.StdOut))"
    }
    [void]$script:outputs.Add($staticResult.StdOut.Trim())

    Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments (
      @('network','create','--internal') + $labels + @($network)
    ) -Context 'create Witness dispatch fence internal test network' | Out-Null
    Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments (
      @('volume','create') + $labels + @($pgVolume)
    ) -Context 'create Witness dispatch fence PostgreSQL data volume' | Out-Null
    Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 60 -Arguments (
      @('run','-d','--pull=never','--name',$postgres) + $labels + @(
        '--network',$network,
        '--mount',"type=bind,src=$root,dst=/workspace,readonly",
        '--mount',"type=volume,src=$pgVolume,dst=/var/lib/postgresql/data",
        '--pids-limit','256','--memory','1g','--memory-swap','1g','--cpus','2',
        '-e',"POSTGRES_DB=$database",'-e','POSTGRES_USER=postgres','-e',"POSTGRES_PASSWORD=$password",
        $postgresImage,'postgres','-c','synchronous_commit=on','-c','fsync=on','-c','full_page_writes=on'
      )
    ) -Context 'start one disposable Witness dispatch fence PostgreSQL fixture' | Out-Null
    $postgresStarted = $true

    $ready = $false
    # Docker Desktop can spend tens of seconds fsyncing the disposable PGDATA
    # during the entrypoint's initdb restart. Keep this bounded, but do not
    # mistake that expected durability work for a dead fixture.
    foreach ($attempt in 1..240) {
      $probe = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 10 `
        -AllowedExitCodes @(0,1,2) -Arguments @(
          'exec','-e',"PGPASSWORD=$password",$postgres,'pg_isready',
          '-h','127.0.0.1','-U','postgres','-d',$database
        ) -Context 'probe Witness dispatch fence PostgreSQL TCP readiness'
      if ($probe.ExitCode -eq 0) { $ready = $true; break }
      Start-Sleep -Milliseconds 250
    }
    if (-not $ready) { throw 'Witness dispatch fence PostgreSQL fixture did not become ready' }

    $revokeTemp = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 60 `
      -AllowedExitCodes (0..255) -Arguments @(
        'exec','-e',"PGPASSWORD=$password",$postgres,'psql','-X','-v','ON_ERROR_STOP=1',
        '-U','postgres','-d','postgres','-c',"REVOKE TEMPORARY ON DATABASE $database FROM PUBLIC"
      ) -Context 'revoke PUBLIC TEMPORARY on Witness dispatch fence database'
    if ($revokeTemp.ExitCode -ne 0) {
      throw "TEMPORARY revoke failed: $(Get-BoundedTail ($revokeTemp.StdErr + "`n" + $revokeTemp.StdOut))"
    }

    foreach ($sqlItem in @(
      @('/workspace/tests/candidates/finality_anchor_exact_ledger_pg_v2/candidate.sql','exact ledger authority dependency'),
      @('/workspace/tests/candidates/finality_anchor_witness_intent_pg_v2/candidate.sql','intent base candidate'),
      @('/workspace/tests/candidates/finality_anchor_witness_intent_pg_v2/contract.sql','intent A1 mechanics-source contract'),
      @('/workspace/tests/candidates/finality_anchor_witness_dispatch_pg_v2/candidate.sql','raw dispatch dependency'),
      @('/workspace/tests/candidates/finality_anchor_witness_dispatch_pg_v2/contract.sql','raw dispatch dependency contract'),
      @('/workspace/tests/candidates/finality_anchor_witness_dispatch_fence_pg_v2/candidate.sql','fenced dispatch candidate'),
      @('/workspace/tests/candidates/finality_anchor_witness_dispatch_fence_pg_v2/contract.sql','fenced dispatch contract')
    )) {
      $sqlResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 180 `
        -AllowedExitCodes (0..255) -Arguments @(
          'exec','-e',"PGPASSWORD=$password",$postgres,'psql','-X','-A','-t','-v','ON_ERROR_STOP=1',
          '-U','postgres','-d',$database,'-f',$sqlItem[0]
        ) -Context "install $($sqlItem[1])"
      if ($sqlResult.ExitCode -ne 0) {
        throw "$($sqlItem[1]) failed: $(Get-BoundedTail ($sqlResult.StdErr + "`n" + $sqlResult.StdOut))"
      }
      if ($sqlItem[0] -like '*/finality_anchor_witness_intent_pg_v2/contract.sql' -and
          $sqlResult.StdOut -notmatch 'FINALITY_ANCHOR_WITNESS_INTENT_PG_V2_EXACT_PAID_MECHANICS_SOURCE_A1_SQL_CONTRACT_OK\|1') {
        throw 'intent A1 mechanics-source SQL contract marker is missing'
      }
      if ($sqlItem[0] -like '*/finality_anchor_witness_intent_pg_v2/contract.sql') {
        [void]$script:outputs.Add('FINALITY_ANCHOR_WITNESS_INTENT_PG_V2_EXACT_PAID_MECHANICS_SOURCE_A1_SQL_CONTRACT_OK|1')
      }
    }
    [void]$script:outputs.Add('FINALITY_ANCHOR_WITNESS_DISPATCH_FENCE_PG_V2_SQL_CONTRACT_OK|1')

    $adminDSN = "postgres://postgres:$password@$postgres`:5432/$database`?sslmode=disable"
    $dispatcherDSN = "postgres://w2cpay_fa_witness_dispatch_fence_pg_v2_dispatcher_a:candidate-fenced-dispatcher-a-only@$postgres`:5432/$database`?sslmode=disable"
    $consumerDSN = "postgres://w2cpay_fa_witness_dispatch_fence_pg_v2_consumer_a:candidate-fence-consumer-a-only@$postgres`:5432/$database`?sslmode=disable"
    $integrationCommand = @'
set -eu
mkdir -p /tmp/home /tmp/go-build
coverage_file=/tmp/finality-anchor-witness-dispatch-fence-pg-v2.cover
go test -v -race -count=1 -timeout=180s \
  -covermode=atomic \
  -coverpkg=./internal/finalityanchorwitnessdispatchfencepgv2 \
  -coverprofile="$coverage_file" \
  ./internal/finalityanchorwitnessdispatchfencepgv2
coverage="$(go tool cover -func="$coverage_file" | awk '/^total:/ {gsub(/%/, "", $3); print $3}')"
if [ -z "$coverage" ]; then
  echo 'Witness dispatch fence pgv2 atomic coverage total is missing' >&2
  exit 1
fi
awk -v coverage="$coverage" 'BEGIN { if ((coverage + 0) < 80.0) exit 1 }' || {
  echo "Witness dispatch fence pgv2 atomic coverage below 80%: ${coverage}%" >&2
  exit 1
}
echo "FINALITY_ANCHOR_WITNESS_DISPATCH_FENCE_PG_V2_ATOMIC_COVERAGE|${coverage}%"
'@
    $integrationResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 300 `
      -AllowedExitCodes (0..255) -Arguments (
        @('run','--rm','--pull=never','--name',$goIntegration) + $labels + @(
          '--network',$network,'--read-only','--cap-drop','ALL',
          '--security-opt','no-new-privileges','--pids-limit','256',
          '--memory','1536m','--memory-swap','1536m','--cpus','3',
          '--tmpfs','/tmp:rw,exec,nosuid,nodev,size=536870912',
          '--mount',"type=bind,src=$root,dst=/workspace,readonly",'--workdir','/workspace',
          '--mount',$moduleReadMount,
          '--user','65532:65532','-e','CGO_ENABLED=1','-e','GOFLAGS=-mod=readonly',
          '-e','GOTOOLCHAIN=local','-e','GOMODCACHE=/gomod','-e','GOCACHE=/tmp/go-build','-e','HOME=/tmp/home',
          '-e',"W2CPAY_WITNESS_DISPATCH_FENCE_PG_V2_ADMIN_DSN=$adminDSN",
          '-e',"W2CPAY_WITNESS_DISPATCH_FENCE_PG_V2_DISPATCHER_DSN=$dispatcherDSN",
          '-e',"W2CPAY_WITNESS_DISPATCH_FENCE_PG_V2_CONSUMER_DSN=$consumerDSN",
          $goImage,'sh','-euc',$integrationCommand
        )
      ) -Context 'run real PG Arm, armed callback, writer barrier, ACL, and atomic coverage evidence'
    if ($integrationResult.ExitCode -ne 0) {
      throw "real PG integration failed: $(Get-BoundedTail ($integrationResult.StdErr + "`n" + $integrationResult.StdOut))"
    }
    [void]$script:outputs.Add($integrationResult.StdOut.Trim())

    foreach ($rotationSQL in @(
      @('/workspace/tests/candidates/finality_anchor_witness_credential_rotation_pg_v2/candidate.sql','credential rotation candidate'),
      @('/workspace/tests/candidates/finality_anchor_witness_credential_rotation_pg_v2/contract.sql','credential rotation contract')
    )) {
      $rotationResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 180 `
        -AllowedExitCodes (0..255) -Arguments @(
          'exec','-e',"PGPASSWORD=$password",$postgres,'psql','-X','-A','-t','-v','ON_ERROR_STOP=1',
          '-U','postgres','-d',$database,'-f',$rotationSQL[0]
        ) -Context "run $($rotationSQL[1])"
      if ($rotationResult.ExitCode -ne 0) {
        throw "$($rotationSQL[1]) failed: $(Get-BoundedTail ($rotationResult.StdErr + "`n" + $rotationResult.StdOut))"
      }
      [void]$script:outputs.Add(($rotationResult.StdErr + "`n" + $rotationResult.StdOut).Trim())
    }

    foreach ($admissionSQL in @(
      @('/workspace/tests/candidates/finality_anchor_witness_admission_pg_v2/candidate.sql','admission authoritative facts candidate'),
      @('/workspace/tests/candidates/finality_anchor_witness_admission_pg_v2/store_authority_candidate.sql','admission exact-ledger authority bridge'),
      @('/workspace/tests/candidates/finality_anchor_witness_admission_pg_v2/store_authority_contract.sql','admission exact-ledger authority contract'),
      @('/workspace/tests/candidates/finality_anchor_witness_admission_pg_v2/contract.sql','admission authoritative facts contract'),
      @('/workspace/tests/candidates/finality_anchor_witness_workflow_authority_pg_v2/candidate.sql','workflow authority candidate'),
      @('/workspace/tests/candidates/finality_anchor_witness_workflow_authority_pg_v2/contract.sql','workflow authority contract'),
      @('/workspace/tests/candidates/finality_anchor_witness_admission_pg_v2/exact_paid_carrier_candidate_a_contract.sql','exact-paid physical carrier candidate A contract'),
      @('/workspace/tests/candidates/finality_anchor_witness_admission_pg_v2/exact_paid_carrier_candidate_a_propagation.sql','exact-paid Candidate A envelope propagation'),
      @('/workspace/tests/candidates/finality_anchor_witness_admission_pg_v2/integration.sql','admission authoritative atomic join integration')
    )) {
      $admissionResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 180 `
        -AllowedExitCodes (0..255) -Arguments @(
          'exec','-e',"PGPASSWORD=$password",$postgres,'psql','-X','-A','-t','-v','ON_ERROR_STOP=1',
          '-U','postgres','-d',$database,'-f',$admissionSQL[0]
        ) -Context "run $($admissionSQL[1])"
      if ($admissionResult.ExitCode -ne 0) {
        throw "$($admissionSQL[1]) failed: $(Get-BoundedTail ($admissionResult.StdErr + "`n" + $admissionResult.StdOut))"
      }
      [void]$script:outputs.Add(($admissionResult.StdErr + "`n" + $admissionResult.StdOut).Trim())
    }

    $rawA2Result = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 180 `
      -AllowedExitCodes (0..255) -Arguments (
        @('run','--rm','--pull=never','--name',$goRawA2) + $labels + @(
          '--network',$network,'--read-only','--cap-drop','ALL',
          '--security-opt','no-new-privileges','--pids-limit','256',
          '--memory','1g','--memory-swap','1g','--cpus','2',
          '--tmpfs','/tmp:rw,exec,nosuid,nodev,size=536870912',
          '--mount',"type=bind,src=$root,dst=/workspace,readonly",'--workdir','/workspace',
          '--mount',$moduleReadMount,
          '--user','65532:65532','-e','CGO_ENABLED=1','-e','GOFLAGS=-mod=readonly',
          '-e','GOTOOLCHAIN=local','-e','GOMODCACHE=/gomod','-e','GOCACHE=/tmp/go-build','-e','HOME=/tmp/home',
          '-e',"W2CPAY_EXACT_PAID_RAW_ABI_A2_ADMIN_DSN=$adminDSN",
          $goImage,'sh','-euc','mkdir -p /tmp/home /tmp/go-build; go test -v -race -count=1 -timeout=60s ./internal/finalityanchorwitnessconsumptionassemblyv2 -run ^TestExactPaidOwnerSourceCarrierPGRawABICandidateA2PG16V1$'
        )
      ) -Context 'run exact-paid owner-source/carrier raw query and scan ABI A2 PG16 rollback proof'
    if ($rawA2Result.ExitCode -ne 0) {
      throw "exact-paid raw query/scan ABI A2 PG16 proof failed: $(Get-BoundedTail ($rawA2Result.StdErr + "`n" + $rawA2Result.StdOut))"
    }
    [void]$script:outputs.Add($rawA2Result.StdOut.Trim())
    [void]$script:outputs.Add('FINALITY_AUTHORITY_EXACT_PAID_OWNER_SOURCE_CARRIER_RAW_ABI_A2_PG16_OK|1')

    $proxyCommand = @'
set -eu
mkdir -p /tmp/home /tmp/go-build
exec go run ./tests/candidates/finality_anchor_witness_intent_pg_v2/unknown_commit_proxy
'@
    $consumptionProxyDSN = "postgres://w2cpay_fa_witness_dispatch_fence_pg_v2_consumer_a:candidate-fence-consumer-a-only@$consumptionProxy`:15432/$database`?sslmode=disable"
    $consumptionRollbackProxyDSN = "postgres://w2cpay_fa_witness_dispatch_fence_pg_v2_consumer_a:candidate-fence-consumer-a-only@$consumptionRollbackProxy`:15432/$database`?sslmode=disable"
    Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 60 -Arguments (
      @('run','-d','--pull=never','--name',$consumptionProxy) + $labels + @(
        '--network',$network,'--read-only','--cap-drop','ALL','--security-opt','no-new-privileges',
        '--pids-limit','128','--memory','512m','--memory-swap','512m','--cpus','1',
        '--tmpfs','/tmp:rw,exec,nosuid,nodev,size=536870912',
        '--mount',"type=bind,src=$root,dst=/workspace,readonly",'--workdir','/workspace',
        '--mount',$moduleReadMount,'--user','65532:65532',
        '-e','CGO_ENABLED=0','-e','GOFLAGS=-mod=readonly','-e','GOTOOLCHAIN=local',
        '-e','GOMODCACHE=/gomod','-e','GOCACHE=/tmp/go-build','-e','HOME=/tmp/home',
        '-e',"W2CPAY_WITNESS_INTENT_PG_V2_UNKNOWN_COMMIT_PROXY_UPSTREAM=${postgres}:5432",
        '-e','W2CPAY_WITNESS_INTENT_PG_V2_UNKNOWN_COMMIT_PROXY_LISTEN=:15432',
        '-e','W2CPAY_WITNESS_INTENT_PG_V2_UNKNOWN_COMMIT_PROXY_OUTCOME=commit',
        $goImage,'sh','-euc',$proxyCommand
      )
    ) -Context 'start one-shot consumption COMMIT acknowledgement proxy' | Out-Null
    $proxyReady = $false
    foreach ($attempt in 1..120) {
      $consumptionProxyLogs = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 10 -AllowedExitCodes @(0,1) `
        -Arguments @('logs','--tail','40',$consumptionProxy) -Context 'probe consumption COMMIT proxy readiness'
      if (($consumptionProxyLogs.StdOut + "`n" + $consumptionProxyLogs.StdErr) -match 'UNKNOWN_COMMIT_PROXY_LISTENING') {
        $proxyReady = $true
        break
      }
      Start-Sleep -Milliseconds 250
    }
    if (-not $proxyReady) { throw 'consumption COMMIT proxy did not become ready' }
    Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 60 -Arguments (
      @('run','-d','--pull=never','--name',$consumptionRollbackProxy) + $labels + @(
        '--network',$network,'--read-only','--cap-drop','ALL','--security-opt','no-new-privileges',
        '--pids-limit','128','--memory','512m','--memory-swap','512m','--cpus','1',
        '--tmpfs','/tmp:rw,exec,nosuid,nodev,size=536870912',
        '--mount',"type=bind,src=$root,dst=/workspace,readonly",'--workdir','/workspace',
        '--mount',$moduleReadMount,'--user','65532:65532',
        '-e','CGO_ENABLED=0','-e','GOFLAGS=-mod=readonly','-e','GOTOOLCHAIN=local',
        '-e','GOMODCACHE=/gomod','-e','GOCACHE=/tmp/go-build','-e','HOME=/tmp/home',
        '-e',"W2CPAY_WITNESS_INTENT_PG_V2_UNKNOWN_COMMIT_PROXY_UPSTREAM=${postgres}:5432",
        '-e','W2CPAY_WITNESS_INTENT_PG_V2_UNKNOWN_COMMIT_PROXY_LISTEN=:15432',
        '-e','W2CPAY_WITNESS_INTENT_PG_V2_UNKNOWN_COMMIT_PROXY_OUTCOME=rollback',
        $goImage,'sh','-euc',$proxyCommand
      )
    ) -Context 'start one-shot consumption COMMIT-rollback acknowledgement proxy' | Out-Null
    $rollbackProxyReady = $false
    foreach ($attempt in 1..120) {
      $consumptionRollbackProxyLogs = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 10 -AllowedExitCodes @(0,1) `
        -Arguments @('logs','--tail','40',$consumptionRollbackProxy) -Context 'probe consumption COMMIT-rollback proxy readiness'
      if (($consumptionRollbackProxyLogs.StdOut + "`n" + $consumptionRollbackProxyLogs.StdErr) -match 'UNKNOWN_COMMIT_PROXY_LISTENING') {
        $rollbackProxyReady = $true
        break
      }
      Start-Sleep -Milliseconds 250
    }
    if (-not $rollbackProxyReady) { throw 'consumption COMMIT-rollback proxy did not become ready' }
    $consumptionResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 180 `
      -AllowedExitCodes (0..255) -Arguments (
        @('run','--rm','--pull=never','--name',$goConsumption) + $labels + @(
          '--network',$network,'--read-only','--cap-drop','ALL',
          '--security-opt','no-new-privileges','--pids-limit','256',
          '--memory','1536m','--memory-swap','1536m','--cpus','3',
          '--tmpfs','/tmp:rw,exec,nosuid,nodev,size=536870912',
          '--mount',"type=bind,src=$root,dst=/workspace,readonly",'--workdir','/workspace',
          '--mount',$moduleReadMount,
          '--user','65532:65532','-e','CGO_ENABLED=1','-e','GOFLAGS=-mod=readonly',
          '-e','GOTOOLCHAIN=local','-e','GOMODCACHE=/gomod','-e','GOCACHE=/tmp/go-build','-e','HOME=/tmp/home',
          '-e',"W2CPAY_WITNESS_DISPATCH_FENCE_PG_V2_ADMIN_DSN=$adminDSN",
          '-e',"W2CPAY_WITNESS_DISPATCH_FENCE_PG_V2_DISPATCHER_DSN=$dispatcherDSN",
          '-e',"W2CPAY_WITNESS_DISPATCH_FENCE_PG_V2_CONSUMER_DSN=$consumerDSN",
          '-e',"W2CPAY_WITNESS_DISPATCH_FENCE_PG_V2_CONSUMPTION_UNKNOWN_PROXY_DSN=$consumptionProxyDSN",
          '-e',"W2CPAY_WITNESS_DISPATCH_FENCE_PG_V2_CONSUMPTION_ROLLBACK_PROXY_DSN=$consumptionRollbackProxyDSN",
          '-e','W2CPAY_WITNESS_DISPATCH_FENCE_PG_V2_CONSUMPTION_READY=1',
          $goImage,'sh','-euc','mkdir -p /tmp/home /tmp/go-build; go test -v -count=1 -timeout=120s ./internal/finalityanchorwitnessdispatchfencepgv2 -run ^TestRealPG\(ResolveConsumption\|ConsumptionOnlyRuntimeACL\|ConsumerDynamicACL\)'
        )
      ) -Context 'run real PG StoreV2 authoritative consumption and exact replay evidence'
    if ($consumptionResult.ExitCode -ne 0) {
      throw "real PG consumption integration failed: $(Get-BoundedTail ($consumptionResult.StdErr + "`n" + $consumptionResult.StdOut))"
    }
    [void]$script:outputs.Add($consumptionResult.StdOut.Trim())
    $consumptionProxyWait = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 20 -AllowedExitCodes @(0,1) `
      -Arguments @('wait',$consumptionProxy) -Context 'wait for consumption COMMIT proxy proof'
    $consumptionProxyLogs = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 15 -AllowedExitCodes @(0,1) `
      -Arguments @('logs','--tail','100',$consumptionProxy) -Context 'read consumption COMMIT proxy proof'
    $consumptionProxyProof = $consumptionProxyLogs.StdOut + "`n" + $consumptionProxyLogs.StdErr
    if ($consumptionProxyWait.ExitCode -ne 0 -or $consumptionProxyWait.StdOut.Trim() -ne '0' -or
        $consumptionProxyProof -notmatch 'UPSTREAM_OUTCOME commit command_complete=true error_response=false ready_idle=true' -or
        $consumptionProxyProof -notmatch 'SUPPRESSED_COMMIT_ACK outcome=commit') {
      throw "consumption COMMIT proxy omitted durable commit proof: $(Get-BoundedTail $consumptionProxyProof 12000)"
    }
    $consumptionRollbackProxyWait = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 20 -AllowedExitCodes @(0,1) `
      -Arguments @('wait',$consumptionRollbackProxy) -Context 'wait for consumption COMMIT-rollback proxy proof'
    $consumptionRollbackProxyLogs = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 15 -AllowedExitCodes @(0,1) `
      -Arguments @('logs','--tail','100',$consumptionRollbackProxy) -Context 'read consumption COMMIT-rollback proxy proof'
    $consumptionRollbackProxyProof = $consumptionRollbackProxyLogs.StdOut + "`n" + $consumptionRollbackProxyLogs.StdErr
    if ($consumptionRollbackProxyWait.ExitCode -ne 0 -or $consumptionRollbackProxyWait.StdOut.Trim() -ne '0' -or
        $consumptionRollbackProxyProof -notmatch 'UPSTREAM_OUTCOME rollback command_complete=false error_response=true ready_idle=true' -or
        $consumptionRollbackProxyProof -notmatch 'SUPPRESSED_COMMIT_ACK outcome=rollback') {
      throw "consumption COMMIT-rollback proxy omitted rollback proof: $(Get-BoundedTail $consumptionRollbackProxyProof 12000)"
    }

    $admissionRuntimeDSN = "postgres://w2cpay_fa_witness_admission_pg_v2_runtime_a:candidate-admission-runtime-a-only@$postgres`:5432/$database`?sslmode=disable"
    $admissionProxyDSN = "postgres://w2cpay_fa_witness_admission_pg_v2_runtime_a:candidate-admission-runtime-a-only@$admissionProxy`:15432/$database`?sslmode=disable"
    $admissionRollbackProxyDSN = "postgres://w2cpay_fa_witness_admission_pg_v2_runtime_a:candidate-admission-runtime-a-only@$admissionRollbackProxy`:15432/$database`?sslmode=disable"
    $exactMutatorDSN = "postgres://w2cpay_fa_exact_pg_v2_mutator:candidate-mutator-only@$postgres`:5432/$database`?sslmode=disable"
    Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 60 -Arguments (
      @('run','-d','--pull=never','--name',$admissionProxy) + $labels + @(
        '--network',$network,'--read-only','--cap-drop','ALL','--security-opt','no-new-privileges',
        '--pids-limit','128','--memory','512m','--memory-swap','512m','--cpus','1',
        '--tmpfs','/tmp:rw,exec,nosuid,nodev,size=536870912',
        '--mount',"type=bind,src=$root,dst=/workspace,readonly",'--workdir','/workspace',
        '--mount',$moduleReadMount,'--user','65532:65532',
        '-e','CGO_ENABLED=0','-e','GOFLAGS=-mod=readonly','-e','GOTOOLCHAIN=local',
        '-e','GOMODCACHE=/gomod','-e','GOCACHE=/tmp/go-build','-e','HOME=/tmp/home',
        '-e',"W2CPAY_WITNESS_INTENT_PG_V2_UNKNOWN_COMMIT_PROXY_UPSTREAM=${postgres}:5432",
        '-e','W2CPAY_WITNESS_INTENT_PG_V2_UNKNOWN_COMMIT_PROXY_LISTEN=:15432',
        '-e','W2CPAY_WITNESS_INTENT_PG_V2_UNKNOWN_COMMIT_PROXY_OUTCOME=commit',
        $goImage,'sh','-euc',$proxyCommand
      )
    ) -Context 'start one-shot admission COMMIT acknowledgement proxy' | Out-Null
    $proxyReady = $false
    foreach ($attempt in 1..120) {
      $proxyLogs = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 10 -AllowedExitCodes @(0,1) `
        -Arguments @('logs','--tail','40',$admissionProxy) -Context 'probe admission COMMIT proxy readiness'
      if (($proxyLogs.StdOut + "`n" + $proxyLogs.StdErr) -match 'W2CPAY_WITNESS_INTENT_PG_V2_UNKNOWN_COMMIT_PROXY_LISTENING') {
        $proxyReady = $true
        break
      }
      Start-Sleep -Milliseconds 250
    }
    if (-not $proxyReady) { throw 'admission COMMIT proxy did not become ready' }
    Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 60 -Arguments (
      @('run','-d','--pull=never','--name',$admissionRollbackProxy) + $labels + @(
        '--network',$network,'--read-only','--cap-drop','ALL','--security-opt','no-new-privileges',
        '--pids-limit','128','--memory','512m','--memory-swap','512m','--cpus','1',
        '--tmpfs','/tmp:rw,exec,nosuid,nodev,size=536870912',
        '--mount',"type=bind,src=$root,dst=/workspace,readonly",'--workdir','/workspace',
        '--mount',$moduleReadMount,'--user','65532:65532',
        '-e','CGO_ENABLED=0','-e','GOFLAGS=-mod=readonly','-e','GOTOOLCHAIN=local',
        '-e','GOMODCACHE=/gomod','-e','GOCACHE=/tmp/go-build','-e','HOME=/tmp/home',
        '-e',"W2CPAY_WITNESS_INTENT_PG_V2_UNKNOWN_COMMIT_PROXY_UPSTREAM=${postgres}:5432",
        '-e','W2CPAY_WITNESS_INTENT_PG_V2_UNKNOWN_COMMIT_PROXY_LISTEN=:15432',
        '-e','W2CPAY_WITNESS_INTENT_PG_V2_UNKNOWN_COMMIT_PROXY_OUTCOME=rollback',
        $goImage,'sh','-euc',$proxyCommand
      )
    ) -Context 'start one-shot admission COMMIT-rollback acknowledgement proxy' | Out-Null
    $rollbackProxyReady = $false
    foreach ($attempt in 1..120) {
      $admissionRollbackProxyLogs = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 10 -AllowedExitCodes @(0,1) `
        -Arguments @('logs','--tail','40',$admissionRollbackProxy) -Context 'probe admission COMMIT-rollback proxy readiness'
      if (($admissionRollbackProxyLogs.StdOut + "`n" + $admissionRollbackProxyLogs.StdErr) -match 'UNKNOWN_COMMIT_PROXY_LISTENING') {
        $rollbackProxyReady = $true
        break
      }
      Start-Sleep -Milliseconds 250
    }
    if (-not $rollbackProxyReady) { throw 'admission COMMIT-rollback proxy did not become ready' }
    $admissionEngineResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 240 `
      -AllowedExitCodes (0..255) -Arguments (
        @('run','--rm','--pull=never','--name',$goConsumption) + $labels + @(
          '--network',$network,'--read-only','--cap-drop','ALL',
          '--security-opt','no-new-privileges','--pids-limit','256',
          '--memory','1536m','--memory-swap','1536m','--cpus','3',
          '--tmpfs','/tmp:rw,exec,nosuid,nodev,size=536870912',
          '--mount',"type=bind,src=$root,dst=/workspace,readonly",'--workdir','/workspace',
          '--mount',$moduleReadMount,
          '--user','65532:65532','-e','CGO_ENABLED=1','-e','GOFLAGS=-mod=readonly',
          '-e','GOTOOLCHAIN=local','-e','GOMODCACHE=/gomod','-e','GOCACHE=/tmp/go-build','-e','HOME=/tmp/home',
          '-e',"W2CPAY_WITNESS_ADMISSION_PG_V2_ADMIN_DSN=$adminDSN",
          '-e',"W2CPAY_WITNESS_ADMISSION_PG_V2_MUTATOR_DSN=$exactMutatorDSN",
          '-e',"W2CPAY_WITNESS_ADMISSION_PG_V2_RUNTIME_DSN=$admissionRuntimeDSN",
          '-e',"W2CPAY_WITNESS_ADMISSION_PG_V2_UNKNOWN_PROXY_RUNTIME_DSN=$admissionProxyDSN",
          '-e',"W2CPAY_WITNESS_ADMISSION_PG_V2_ROLLBACK_PROXY_RUNTIME_DSN=$admissionRollbackProxyDSN",
          '-e','W2CPAY_WITNESS_ADMISSION_PG_V2_REAL_READY=1',
          $goImage,'sh','-euc','mkdir -p /tmp/home /tmp/go-build; go test -v -count=1 -timeout=120s ./internal/finalityanchorwitnessadmissionpgv2 -run ^TestRealPGCanonicalEngineAdmissionV2$'
        )
      ) -Context 'run real canonical admission Engine through protected PostgreSQL Store'
    if ($admissionEngineResult.ExitCode -ne 0) {
      throw "real canonical admission Engine integration failed: $(Get-BoundedTail ($admissionEngineResult.StdErr + "`n" + $admissionEngineResult.StdOut))"
    }
    [void]$script:outputs.Add($admissionEngineResult.StdOut.Trim())
    $proxyWait = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 20 -AllowedExitCodes @(0,1) `
      -Arguments @('wait',$admissionProxy) -Context 'wait for admission COMMIT proxy proof'
    $proxyLogs = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 15 -AllowedExitCodes @(0,1) `
      -Arguments @('logs','--tail','100',$admissionProxy) -Context 'read admission COMMIT proxy proof'
    $proxyProof = $proxyLogs.StdOut + "`n" + $proxyLogs.StdErr
    if ($proxyWait.ExitCode -ne 0 -or $proxyWait.StdOut.Trim() -ne '0' -or
        $proxyProof -notmatch 'UNKNOWN_COMMIT_PROXY_UPSTREAM_OUTCOME commit command_complete=true error_response=false ready_idle=true' -or
        $proxyProof -notmatch 'UNKNOWN_COMMIT_PROXY_SUPPRESSED_COMMIT_ACK outcome=commit') {
      throw "admission COMMIT proxy omitted durable commit proof: $(Get-BoundedTail $proxyProof 12000)"
    }
    $admissionRollbackProxyWait = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 20 -AllowedExitCodes @(0,1) `
      -Arguments @('wait',$admissionRollbackProxy) -Context 'wait for admission COMMIT-rollback proxy proof'
    $admissionRollbackProxyLogs = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 15 -AllowedExitCodes @(0,1) `
      -Arguments @('logs','--tail','100',$admissionRollbackProxy) -Context 'read admission COMMIT-rollback proxy proof'
    $admissionRollbackProxyProof = $admissionRollbackProxyLogs.StdOut + "`n" + $admissionRollbackProxyLogs.StdErr
    if ($admissionRollbackProxyWait.ExitCode -ne 0 -or $admissionRollbackProxyWait.StdOut.Trim() -ne '0' -or
        $admissionRollbackProxyProof -notmatch 'UPSTREAM_OUTCOME rollback command_complete=false error_response=true ready_idle=true' -or
        $admissionRollbackProxyProof -notmatch 'SUPPRESSED_COMMIT_ACK outcome=rollback') {
      throw "admission COMMIT-rollback proxy omitted rollback proof: $(Get-BoundedTail $admissionRollbackProxyProof 12000)"
    }

    $admissionFenceResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 180 `
      -AllowedExitCodes (0..255) -Arguments (
        @('run','--rm','--pull=never','--name',$goConsumption) + $labels + @(
          '--network',$network,'--read-only','--cap-drop','ALL',
          '--security-opt','no-new-privileges','--pids-limit','256',
          '--memory','1536m','--memory-swap','1536m','--cpus','3',
          '--tmpfs','/tmp:rw,exec,nosuid,nodev,size=536870912',
          '--mount',"type=bind,src=$root,dst=/workspace,readonly",'--workdir','/workspace',
          '--mount',$moduleReadMount,
          '--user','65532:65532','-e','CGO_ENABLED=1','-e','GOFLAGS=-mod=readonly',
          '-e','GOTOOLCHAIN=local','-e','GOMODCACHE=/gomod','-e','GOCACHE=/tmp/go-build','-e','HOME=/tmp/home',
          '-e',"W2CPAY_WITNESS_DISPATCH_FENCE_PG_V2_ADMIN_DSN=$adminDSN",
          '-e',"W2CPAY_WITNESS_DISPATCH_FENCE_PG_V2_DISPATCHER_DSN=$dispatcherDSN",
          '-e',"W2CPAY_WITNESS_DISPATCH_FENCE_PG_V2_CONSUMER_DSN=$consumerDSN",
          '-e',"W2CPAY_WITNESS_ADMISSION_PG_V2_RUNTIME_DSN=$admissionRuntimeDSN",
          '-e','W2CPAY_WITNESS_DISPATCH_FENCE_PG_V2_ADMISSION_CHAIN_READY=1',
          $goImage,'sh','-euc','mkdir -p /tmp/home /tmp/go-build; go test -v -count=1 -timeout=120s ./internal/finalityanchorwitnessdispatchfencepgv2 -run ^TestRealPGAdmissionConsumptionTerminatesExactArmedFenceV2$'
        )
      ) -Context 'resolve real admission facts into exact terminal dispatch fence'
    if ($admissionFenceResult.ExitCode -ne 0) {
      throw "real admission-to-fence authoritative join failed: $(Get-BoundedTail ($admissionFenceResult.StdErr + "`n" + $admissionFenceResult.StdOut))"
    }
    [void]$script:outputs.Add($admissionFenceResult.StdOut.Trim())

    $rawA3Result = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 180 `
      -AllowedExitCodes (0..255) -Arguments (
        @('run','--rm','--pull=never','--name',$goRawA3) + $labels + @(
          '--network',$network,'--read-only','--cap-drop','ALL',
          '--security-opt','no-new-privileges','--pids-limit','256',
          '--memory','1536m','--memory-swap','1536m','--cpus','3',
          '--tmpfs','/tmp:rw,exec,nosuid,nodev,size=536870912',
          '--mount',"type=bind,src=$root,dst=/workspace,readonly",'--workdir','/workspace',
          '--mount',$moduleReadMount,
          '--user','65532:65532','-e','CGO_ENABLED=1','-e','GOFLAGS=-mod=readonly',
          '-e','GOTOOLCHAIN=local','-e','GOMODCACHE=/gomod','-e','GOCACHE=/tmp/go-build','-e','HOME=/tmp/home',
          '-e',"W2CPAY_EXACT_PAID_ADMISSION_FENCE_RAW_ABI_A3_ADMIN_DSN=$adminDSN",
          $goImage,'sh','-euc','mkdir -p /tmp/home /tmp/go-build; go test -v -race -count=1 -timeout=60s ./internal/finalityanchorwitnessconsumptionassemblyv2 -run ^TestExactPaidAdmissionFencePGRawABICandidateA3PG16V1$'
        )
      ) -Context 'run exact-paid positive Admission/CONSUMED-fence raw query and scan ABI A3 PG16 rollback proof'
    if ($rawA3Result.ExitCode -ne 0) {
      throw "exact-paid raw query/scan ABI A3 PG16 proof failed: $(Get-BoundedTail ($rawA3Result.StdErr + "`n" + $rawA3Result.StdOut))"
    }
    [void]$script:outputs.Add($rawA3Result.StdOut.Trim())
    [void]$script:outputs.Add('FINALITY_AUTHORITY_EXACT_PAID_ADMISSION_FENCE_RAW_ABI_A3_PG16_OK|1')

    $workflowRuntimeDSN = "postgres://w2cpay_fa_witness_workflow_authority_pg_v2_runtime_a:workflow-authority-candidate-runtime-a@$postgres`:5432/$database`?sslmode=disable"
    $workflowProxyDSN = "postgres://w2cpay_fa_witness_workflow_authority_pg_v2_runtime_a:workflow-authority-candidate-runtime-a@$workflowProxy`:15432/$database`?sslmode=disable"
    Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 60 -Arguments (
      @('run','-d','--pull=never','--name',$workflowProxy) + $labels + @(
        '--network',$network,'--read-only','--cap-drop','ALL','--security-opt','no-new-privileges',
        '--pids-limit','128','--memory','512m','--memory-swap','512m','--cpus','1',
        '--tmpfs','/tmp:rw,exec,nosuid,nodev,size=536870912','--mount',"type=bind,src=$root,dst=/workspace,readonly",
        '--workdir','/workspace','--mount',$moduleReadMount,'--user','65532:65532',
        '-e','CGO_ENABLED=0','-e','GOFLAGS=-mod=readonly','-e','GOTOOLCHAIN=local','-e','GOMODCACHE=/gomod',
        '-e','GOCACHE=/tmp/go-build','-e','HOME=/tmp/home',
        '-e',"W2CPAY_WITNESS_INTENT_PG_V2_UNKNOWN_COMMIT_PROXY_UPSTREAM=${postgres}:5432",
        '-e','W2CPAY_WITNESS_INTENT_PG_V2_UNKNOWN_COMMIT_PROXY_LISTEN=:15432',
        '-e','W2CPAY_WITNESS_INTENT_PG_V2_UNKNOWN_COMMIT_PROXY_OUTCOME=commit',
        $goImage,'sh','-euc',$proxyCommand
      )
    ) -Context 'start one-shot workflow COMMIT acknowledgement proxy' | Out-Null
    $proxyReady = $false
    foreach ($attempt in 1..120) {
      $workflowProxyLogs = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 10 -AllowedExitCodes @(0,1) `
        -Arguments @('logs','--tail','40',$workflowProxy) -Context 'probe workflow COMMIT proxy readiness'
      if (($workflowProxyLogs.StdOut + "`n" + $workflowProxyLogs.StdErr) -match 'UNKNOWN_COMMIT_PROXY_LISTENING') { $proxyReady=$true; break }
      Start-Sleep -Milliseconds 250
    }
    if (-not $proxyReady) { throw 'workflow COMMIT proxy did not become ready' }
    $workflowResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 180 `
      -AllowedExitCodes (0..255) -Arguments (
        @('run','--rm','--pull=never','--name',$goConsumption) + $labels + @(
          '--network',$network,'--read-only','--cap-drop','ALL',
          '--security-opt','no-new-privileges','--pids-limit','256',
          '--memory','1536m','--memory-swap','1536m','--cpus','3',
          '--tmpfs','/tmp:rw,exec,nosuid,nodev,size=536870912',
          '--mount',"type=bind,src=$root,dst=/workspace,readonly",'--workdir','/workspace',
          '--mount',$moduleReadMount,
          '--user','65532:65532','-e','CGO_ENABLED=1','-e','GOFLAGS=-mod=readonly',
          '-e','GOTOOLCHAIN=local','-e','GOMODCACHE=/gomod','-e','GOCACHE=/tmp/go-build','-e','HOME=/tmp/home',
          '-e',"W2CPAY_WITNESS_WORKFLOW_AUTHORITY_PG_V2_ADMIN_DSN=$adminDSN",
          '-e',"W2CPAY_WITNESS_WORKFLOW_AUTHORITY_PG_V2_RUNTIME_DSN=$workflowRuntimeDSN",
          '-e',"W2CPAY_WITNESS_WORKFLOW_AUTHORITY_PG_V2_UNKNOWN_PROXY_RUNTIME_DSN=$workflowProxyDSN",
          '-e',"W2CPAY_WITNESS_ADMISSION_PG_V2_RUNTIME_DSN=$admissionRuntimeDSN",
          '-e',"W2CPAY_WITNESS_DISPATCH_FENCE_PG_V2_CONSUMER_DSN=$consumerDSN",
          '-e','W2CPAY_WITNESS_WORKFLOW_AUTHORITY_PG_V2_REAL_READY=1',
          $goImage,'sh','-euc','mkdir -p /tmp/home /tmp/go-build; go test -v -count=1 -timeout=120s ./internal/finalityanchorwitnessworkflowauthoritypgv2 -run ^TestRealPGAdmissionFenceAppliesFinalityJournalExactlyOnceV2$'
        )
      ) -Context 'apply authoritative admission and CONSUMED fence to local finality journal exactly once'
    if ($workflowResult.ExitCode -ne 0) {
      throw "real workflow authority integration failed: $(Get-BoundedTail ($workflowResult.StdErr + "`n" + $workflowResult.StdOut))"
    }
    [void]$script:outputs.Add($workflowResult.StdOut.Trim())
    $workflowProxyWait = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 20 -AllowedExitCodes @(0,1) `
      -Arguments @('wait',$workflowProxy) -Context 'wait for workflow COMMIT proxy proof'
    $workflowProxyLogs = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 15 -AllowedExitCodes @(0,1) `
      -Arguments @('logs','--tail','100',$workflowProxy) -Context 'read workflow COMMIT proxy proof'
    $workflowProxyProof = $workflowProxyLogs.StdOut + "`n" + $workflowProxyLogs.StdErr
    if ($workflowProxyWait.ExitCode -ne 0 -or $workflowProxyWait.StdOut.Trim() -ne '0' -or
        $workflowProxyProof -notmatch 'UPSTREAM_OUTCOME commit command_complete=true error_response=false ready_idle=true' -or
        $workflowProxyProof -notmatch 'SUPPRESSED_COMMIT_ACK outcome=commit') {
      throw "workflow COMMIT proxy omitted durable commit proof: $(Get-BoundedTail $workflowProxyProof 12000)"
    }

    $assemblyFactoryResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 180 `
      -AllowedExitCodes (0..255) -Arguments (
        @('run','--rm','--pull=never','--name',$goConsumption) + $labels + @(
          '--network',$network,'--read-only','--cap-drop','ALL',
          '--security-opt','no-new-privileges','--pids-limit','256',
          '--memory','1536m','--memory-swap','1536m','--cpus','3',
          '--tmpfs','/tmp:rw,exec,nosuid,nodev,size=536870912',
          '--mount',"type=bind,src=$root,dst=/workspace,readonly",'--workdir','/workspace',
          '--mount',$moduleReadMount,
          '--user','65532:65532','-e','CGO_ENABLED=1','-e','GOFLAGS=-mod=readonly',
          '-e','GOTOOLCHAIN=local','-e','GOMODCACHE=/gomod','-e','GOCACHE=/tmp/go-build','-e','HOME=/tmp/home',
          '-e',"W2CPAY_WITNESS_WORKFLOW_AUTHORITY_PG_V2_ADMIN_DSN=$adminDSN",
          '-e',"W2CPAY_WITNESS_WORKFLOW_AUTHORITY_PG_V2_RUNTIME_DSN=$workflowRuntimeDSN",
          '-e',"W2CPAY_WITNESS_ADMISSION_PG_V2_RUNTIME_DSN=$admissionRuntimeDSN",
          '-e',"W2CPAY_WITNESS_DISPATCH_FENCE_PG_V2_CONSUMER_DSN=$consumerDSN",
          '-e','W2CPAY_WITNESS_CONSUMPTION_ASSEMBLY_PG_V2_REAL_READY=1',
          $goImage,'sh','-euc','mkdir -p /tmp/home /tmp/go-build; go test -v -count=1 -timeout=120s ./internal/finalityanchorwitnessconsumptionassemblypgv2 -run ^TestRealPGThreePoolFactoryResolvesExactWorkflowReplayV2$'
        )
      ) -Context 'resolve exact terminal Workflow replay through the real three-pool PG factory'
    if ($assemblyFactoryResult.ExitCode -ne 0) {
      throw "real three-pool PG factory replay failed: $(Get-BoundedTail ($assemblyFactoryResult.StdErr + "`n" + $assemblyFactoryResult.StdOut))"
    }
    [void]$script:outputs.Add($assemblyFactoryResult.StdOut.Trim())

    Reset-WitnessAuthorityDatabaseForFreshFactory -DockerExecutable $run.DockerExecutable `
      -Postgres $postgres -Password $password -Database $database

    $freshAdmissionResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 180 `
      -AllowedExitCodes (0..255) -Arguments (
        @('run','--rm','--pull=never','--name',$goConsumption) + $labels + @(
          '--network',$network,'--read-only','--cap-drop','ALL',
          '--security-opt','no-new-privileges','--pids-limit','256',
          '--memory','1536m','--memory-swap','1536m','--cpus','3',
          '--tmpfs','/tmp:rw,exec,nosuid,nodev,size=536870912',
          '--mount',"type=bind,src=$root,dst=/workspace,readonly",'--workdir','/workspace',
          '--mount',$moduleReadMount,
          '--user','65532:65532','-e','CGO_ENABLED=1','-e','GOFLAGS=-mod=readonly',
          '-e','GOTOOLCHAIN=local','-e','GOMODCACHE=/gomod','-e','GOCACHE=/tmp/go-build','-e','HOME=/tmp/home',
          '-e',"W2CPAY_WITNESS_ADMISSION_PG_V2_ADMIN_DSN=$adminDSN",
          '-e',"W2CPAY_WITNESS_ADMISSION_PG_V2_MUTATOR_DSN=$exactMutatorDSN",
          '-e',"W2CPAY_WITNESS_ADMISSION_PG_V2_RUNTIME_DSN=$admissionRuntimeDSN",
          '-e','W2CPAY_WITNESS_ADMISSION_PG_V2_REAL_READY=1',
          $goImage,'sh','-euc','mkdir -p /tmp/home /tmp/go-build; go test -v -count=1 -timeout=120s ./internal/finalityanchorwitnessadmissionpgv2 -run ^TestRealPGCanonicalEngineAdmissionV2$'
        )
      ) -Context 'create fresh authoritative Admission facts for the three-pool factory'
    if ($freshAdmissionResult.ExitCode -ne 0) {
      throw "fresh factory Admission setup failed: $(Get-BoundedTail ($freshAdmissionResult.StdErr + "`n" + $freshAdmissionResult.StdOut))"
    }

    $freshArmedResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 120 `
      -AllowedExitCodes (0..255) -Arguments (
        @('run','--rm','--pull=never','--name',$goConsumption) + $labels + @(
          '--network',$network,'--read-only','--cap-drop','ALL',
          '--security-opt','no-new-privileges','--pids-limit','256',
          '--memory','1536m','--memory-swap','1536m','--cpus','3',
          '--tmpfs','/tmp:rw,exec,nosuid,nodev,size=536870912',
          '--mount',"type=bind,src=$root,dst=/workspace,readonly",'--workdir','/workspace',
          '--mount',$moduleReadMount,
          '--user','65532:65532','-e','CGO_ENABLED=1','-e','GOFLAGS=-mod=readonly',
          '-e','GOTOOLCHAIN=local','-e','GOMODCACHE=/gomod','-e','GOCACHE=/tmp/go-build','-e','HOME=/tmp/home',
          '-e',"W2CPAY_WITNESS_DISPATCH_FENCE_PG_V2_ADMIN_DSN=$adminDSN",
          '-e','W2CPAY_WITNESS_DISPATCH_FENCE_PG_V2_FACTORY_ARM_READY=1',
          $goImage,'sh','-euc','mkdir -p /tmp/home /tmp/go-build; go test -v -count=1 -timeout=90s ./internal/finalityanchorwitnessdispatchfencepgv2 -run ^TestRealPGAdmissionSeedsExactArmedFenceForFactoryV2$'
        )
      ) -Context 'seed a fresh exact ARMED fence without consuming it'
    if ($freshArmedResult.ExitCode -ne 0) {
      throw "fresh factory ARMED setup failed: $(Get-BoundedTail ($freshArmedResult.StdErr + "`n" + $freshArmedResult.StdOut))"
    }
    [void]$script:outputs.Add($freshArmedResult.StdOut.Trim())

    $freshFactoryResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 180 `
      -AllowedExitCodes (0..255) -Arguments (
        @('run','--rm','--pull=never','--name',$goConsumption) + $labels + @(
          '--network',$network,'--read-only','--cap-drop','ALL',
          '--security-opt','no-new-privileges','--pids-limit','256',
          '--memory','1536m','--memory-swap','1536m','--cpus','3',
          '--tmpfs','/tmp:rw,exec,nosuid,nodev,size=536870912',
          '--mount',"type=bind,src=$root,dst=/workspace,readonly",'--workdir','/workspace',
          '--mount',$moduleReadMount,
          '--user','65532:65532','-e','CGO_ENABLED=1','-e','GOFLAGS=-mod=readonly',
          '-e','GOTOOLCHAIN=local','-e','GOMODCACHE=/gomod','-e','GOCACHE=/tmp/go-build','-e','HOME=/tmp/home',
          '-e',"W2CPAY_WITNESS_WORKFLOW_AUTHORITY_PG_V2_ADMIN_DSN=$adminDSN",
          '-e',"W2CPAY_WITNESS_WORKFLOW_AUTHORITY_PG_V2_RUNTIME_DSN=$workflowRuntimeDSN",
          '-e',"W2CPAY_WITNESS_ADMISSION_PG_V2_RUNTIME_DSN=$admissionRuntimeDSN",
          '-e',"W2CPAY_WITNESS_DISPATCH_FENCE_PG_V2_CONSUMER_DSN=$consumerDSN",
          '-e','W2CPAY_WITNESS_CONSUMPTION_ASSEMBLY_PG_V2_FRESH_READY=1',
          $goImage,'sh','-euc','mkdir -p /tmp/home /tmp/go-build; go test -v -count=1 -timeout=120s ./internal/finalityanchorwitnessconsumptionassemblypgv2 -run ^TestRealPGThreePoolFactoryAppliesFreshWorkflowAndReplaysV2$'
        )
      ) -Context 'apply and replay fresh Workflow authority through the real three-pool PG factory'
    if ($freshFactoryResult.ExitCode -ne 0) {
      throw "fresh real three-pool PG factory failed: $(Get-BoundedTail ($freshFactoryResult.StdErr + "`n" + $freshFactoryResult.StdOut))"
    }
    [void]$script:outputs.Add($freshFactoryResult.StdOut.Trim())

    Reset-WitnessAuthorityDatabaseForFreshFactory -DockerExecutable $run.DockerExecutable `
      -Postgres $postgres -Password $password -Database $database

    $fenceAckAdmissionResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 180 `
      -AllowedExitCodes (0..255) -Arguments (
        @('run','--rm','--pull=never','--name',$goConsumption) + $labels + @(
          '--network',$network,'--read-only','--cap-drop','ALL',
          '--security-opt','no-new-privileges','--pids-limit','256',
          '--memory','1536m','--memory-swap','1536m','--cpus','3',
          '--tmpfs','/tmp:rw,exec,nosuid,nodev,size=536870912',
          '--mount',"type=bind,src=$root,dst=/workspace,readonly",'--workdir','/workspace',
          '--mount',$moduleReadMount,
          '--user','65532:65532','-e','CGO_ENABLED=1','-e','GOFLAGS=-mod=readonly',
          '-e','GOTOOLCHAIN=local','-e','GOMODCACHE=/gomod','-e','GOCACHE=/tmp/go-build','-e','HOME=/tmp/home',
          '-e',"W2CPAY_WITNESS_ADMISSION_PG_V2_ADMIN_DSN=$adminDSN",
          '-e',"W2CPAY_WITNESS_ADMISSION_PG_V2_MUTATOR_DSN=$exactMutatorDSN",
          '-e',"W2CPAY_WITNESS_ADMISSION_PG_V2_RUNTIME_DSN=$admissionRuntimeDSN",
          '-e','W2CPAY_WITNESS_ADMISSION_PG_V2_REAL_READY=1',
          $goImage,'sh','-euc','mkdir -p /tmp/home /tmp/go-build; go test -v -count=1 -timeout=120s ./internal/finalityanchorwitnessadmissionpgv2 -run ^TestRealPGCanonicalEngineAdmissionV2$'
        )
      ) -Context 'create independent Admission facts for factory Fence ACK-loss evidence'
    if ($fenceAckAdmissionResult.ExitCode -ne 0) {
      throw "factory Fence ACK-loss Admission setup failed: $(Get-BoundedTail ($fenceAckAdmissionResult.StdErr + "`n" + $fenceAckAdmissionResult.StdOut))"
    }

    $fenceAckArmedResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 120 `
      -AllowedExitCodes (0..255) -Arguments (
        @('run','--rm','--pull=never','--name',$goConsumption) + $labels + @(
          '--network',$network,'--read-only','--cap-drop','ALL',
          '--security-opt','no-new-privileges','--pids-limit','256',
          '--memory','1536m','--memory-swap','1536m','--cpus','3',
          '--tmpfs','/tmp:rw,exec,nosuid,nodev,size=536870912',
          '--mount',"type=bind,src=$root,dst=/workspace,readonly",'--workdir','/workspace',
          '--mount',$moduleReadMount,
          '--user','65532:65532','-e','CGO_ENABLED=1','-e','GOFLAGS=-mod=readonly',
          '-e','GOTOOLCHAIN=local','-e','GOMODCACHE=/gomod','-e','GOCACHE=/tmp/go-build','-e','HOME=/tmp/home',
          '-e',"W2CPAY_WITNESS_DISPATCH_FENCE_PG_V2_ADMIN_DSN=$adminDSN",
          '-e','W2CPAY_WITNESS_DISPATCH_FENCE_PG_V2_FACTORY_ARM_READY=1',
          $goImage,'sh','-euc','mkdir -p /tmp/home /tmp/go-build; go test -v -count=1 -timeout=90s ./internal/finalityanchorwitnessdispatchfencepgv2 -run ^TestRealPGAdmissionSeedsExactArmedFenceForFactoryV2$'
        )
      ) -Context 'seed independent ARMED fence for factory Fence ACK-loss evidence'
    if ($fenceAckArmedResult.ExitCode -ne 0) {
      throw "factory Fence ACK-loss ARMED setup failed: $(Get-BoundedTail ($fenceAckArmedResult.StdErr + "`n" + $fenceAckArmedResult.StdOut))"
    }

    $factoryFenceProxyDSN = "postgres://w2cpay_fa_witness_dispatch_fence_pg_v2_consumer_a:candidate-fence-consumer-a-only@$factoryFenceProxy`:15432/$database`?sslmode=disable"
    Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 60 -Arguments (
      @('run','-d','--pull=never','--name',$factoryFenceProxy) + $labels + @(
        '--network',$network,'--read-only','--cap-drop','ALL','--security-opt','no-new-privileges',
        '--pids-limit','128','--memory','512m','--memory-swap','512m','--cpus','1',
        '--tmpfs','/tmp:rw,exec,nosuid,nodev,size=536870912',
        '--mount',"type=bind,src=$root,dst=/workspace,readonly",'--workdir','/workspace',
        '--mount',$moduleReadMount,'--user','65532:65532',
        '-e','CGO_ENABLED=0','-e','GOFLAGS=-mod=readonly','-e','GOTOOLCHAIN=local',
        '-e','GOMODCACHE=/gomod','-e','GOCACHE=/tmp/go-build','-e','HOME=/tmp/home',
        '-e',"W2CPAY_WITNESS_INTENT_PG_V2_UNKNOWN_COMMIT_PROXY_UPSTREAM=${postgres}:5432",
        '-e','W2CPAY_WITNESS_INTENT_PG_V2_UNKNOWN_COMMIT_PROXY_LISTEN=:15432',
        '-e','W2CPAY_WITNESS_INTENT_PG_V2_UNKNOWN_COMMIT_PROXY_OUTCOME=commit',
        $goImage,'sh','-euc',$proxyCommand
      )
    ) -Context 'start independent factory Fence COMMIT acknowledgement proxy' | Out-Null
    $factoryFenceProxyReady = $false
    foreach ($attempt in 1..120) {
      $factoryFenceProxyLogs = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 10 -AllowedExitCodes @(0,1) `
        -Arguments @('logs','--tail','40',$factoryFenceProxy) -Context 'probe factory Fence COMMIT proxy readiness'
      if (($factoryFenceProxyLogs.StdOut + "`n" + $factoryFenceProxyLogs.StdErr) -match 'UNKNOWN_COMMIT_PROXY_LISTENING') {
        $factoryFenceProxyReady = $true
        break
      }
      Start-Sleep -Milliseconds 250
    }
    if (-not $factoryFenceProxyReady) { throw 'factory Fence COMMIT proxy did not become ready' }

    $factoryFenceAckResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 180 `
      -AllowedExitCodes (0..255) -Arguments (
        @('run','--rm','--pull=never','--name',$goConsumption) + $labels + @(
          '--network',$network,'--read-only','--cap-drop','ALL',
          '--security-opt','no-new-privileges','--pids-limit','256',
          '--memory','1536m','--memory-swap','1536m','--cpus','3',
          '--tmpfs','/tmp:rw,exec,nosuid,nodev,size=536870912',
          '--mount',"type=bind,src=$root,dst=/workspace,readonly",'--workdir','/workspace',
          '--mount',$moduleReadMount,
          '--user','65532:65532','-e','CGO_ENABLED=1','-e','GOFLAGS=-mod=readonly',
          '-e','GOTOOLCHAIN=local','-e','GOMODCACHE=/gomod','-e','GOCACHE=/tmp/go-build','-e','HOME=/tmp/home',
          '-e',"W2CPAY_WITNESS_WORKFLOW_AUTHORITY_PG_V2_ADMIN_DSN=$adminDSN",
          '-e',"W2CPAY_WITNESS_WORKFLOW_AUTHORITY_PG_V2_RUNTIME_DSN=$workflowRuntimeDSN",
          '-e',"W2CPAY_WITNESS_ADMISSION_PG_V2_RUNTIME_DSN=$admissionRuntimeDSN",
          '-e',"W2CPAY_WITNESS_DISPATCH_FENCE_PG_V2_CONSUMER_DSN=$consumerDSN",
          '-e',"W2CPAY_WITNESS_CONSUMPTION_ASSEMBLY_PG_V2_FENCE_UNKNOWN_PROXY_DSN=$factoryFenceProxyDSN",
          '-e','W2CPAY_WITNESS_CONSUMPTION_ASSEMBLY_PG_V2_FENCE_ACK_LOSS_READY=1',
          $goImage,'sh','-euc','mkdir -p /tmp/home /tmp/go-build; go test -v -count=1 -timeout=120s ./internal/finalityanchorwitnessconsumptionassemblypgv2 -run ^TestRealPGThreePoolFactoryResolvesFenceCommitAckLossV2$'
        )
      ) -Context 'resolve factory Fence COMMIT ACK-loss with a fresh direct coordinator'
    if ($factoryFenceAckResult.ExitCode -ne 0) {
      throw "real factory Fence ACK-loss integration failed: $(Get-BoundedTail ($factoryFenceAckResult.StdErr + "`n" + $factoryFenceAckResult.StdOut))"
    }
    [void]$script:outputs.Add($factoryFenceAckResult.StdOut.Trim())
    $factoryFenceProxyWait = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 20 -AllowedExitCodes @(0,1) `
      -Arguments @('wait',$factoryFenceProxy) -Context 'wait for factory Fence COMMIT proxy proof'
    $factoryFenceProxyLogs = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 15 -AllowedExitCodes @(0,1) `
      -Arguments @('logs','--tail','100',$factoryFenceProxy) -Context 'read factory Fence COMMIT proxy proof'
    $factoryFenceProxyProof = $factoryFenceProxyLogs.StdOut + "`n" + $factoryFenceProxyLogs.StdErr
    if ($factoryFenceProxyWait.ExitCode -ne 0 -or $factoryFenceProxyWait.StdOut.Trim() -ne '0' -or
        $factoryFenceProxyProof -notmatch 'UPSTREAM_OUTCOME commit command_complete=true error_response=false ready_idle=true' -or
        $factoryFenceProxyProof -notmatch 'SUPPRESSED_COMMIT_ACK outcome=commit') {
      throw "factory Fence COMMIT proxy omitted durable commit proof: $(Get-BoundedTail $factoryFenceProxyProof 12000)"
    }
    [void]$script:outputs.Add('FINALITY_ANCHOR_WITNESS_CONSUMPTION_ASSEMBLY_PG_V2_REAL_FACTORY_FENCE_COMMIT_ACK_SUPPRESSION_OK|1')

    Reset-WitnessAuthorityDatabaseForFreshFactory -DockerExecutable $run.DockerExecutable `
      -Postgres $postgres -Password $password -Database $database

    $workflowAckAdmissionResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 180 `
      -AllowedExitCodes (0..255) -Arguments (
        @('run','--rm','--pull=never','--name',$goConsumption) + $labels + @(
          '--network',$network,'--read-only','--cap-drop','ALL',
          '--security-opt','no-new-privileges','--pids-limit','256',
          '--memory','1536m','--memory-swap','1536m','--cpus','3',
          '--tmpfs','/tmp:rw,exec,nosuid,nodev,size=536870912',
          '--mount',"type=bind,src=$root,dst=/workspace,readonly",'--workdir','/workspace',
          '--mount',$moduleReadMount,
          '--user','65532:65532','-e','CGO_ENABLED=1','-e','GOFLAGS=-mod=readonly',
          '-e','GOTOOLCHAIN=local','-e','GOMODCACHE=/gomod','-e','GOCACHE=/tmp/go-build','-e','HOME=/tmp/home',
          '-e',"W2CPAY_WITNESS_ADMISSION_PG_V2_ADMIN_DSN=$adminDSN",
          '-e',"W2CPAY_WITNESS_ADMISSION_PG_V2_MUTATOR_DSN=$exactMutatorDSN",
          '-e',"W2CPAY_WITNESS_ADMISSION_PG_V2_RUNTIME_DSN=$admissionRuntimeDSN",
          '-e','W2CPAY_WITNESS_ADMISSION_PG_V2_REAL_READY=1',
          $goImage,'sh','-euc','mkdir -p /tmp/home /tmp/go-build; go test -v -count=1 -timeout=120s ./internal/finalityanchorwitnessadmissionpgv2 -run ^TestRealPGCanonicalEngineAdmissionV2$'
        )
      ) -Context 'create independent Admission facts for factory Workflow ACK-loss evidence'
    if ($workflowAckAdmissionResult.ExitCode -ne 0) {
      throw "factory Workflow ACK-loss Admission setup failed: $(Get-BoundedTail ($workflowAckAdmissionResult.StdErr + "`n" + $workflowAckAdmissionResult.StdOut))"
    }

    $workflowAckArmedResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 120 `
      -AllowedExitCodes (0..255) -Arguments (
        @('run','--rm','--pull=never','--name',$goConsumption) + $labels + @(
          '--network',$network,'--read-only','--cap-drop','ALL',
          '--security-opt','no-new-privileges','--pids-limit','256',
          '--memory','1536m','--memory-swap','1536m','--cpus','3',
          '--tmpfs','/tmp:rw,exec,nosuid,nodev,size=536870912',
          '--mount',"type=bind,src=$root,dst=/workspace,readonly",'--workdir','/workspace',
          '--mount',$moduleReadMount,
          '--user','65532:65532','-e','CGO_ENABLED=1','-e','GOFLAGS=-mod=readonly',
          '-e','GOTOOLCHAIN=local','-e','GOMODCACHE=/gomod','-e','GOCACHE=/tmp/go-build','-e','HOME=/tmp/home',
          '-e',"W2CPAY_WITNESS_DISPATCH_FENCE_PG_V2_ADMIN_DSN=$adminDSN",
          '-e','W2CPAY_WITNESS_DISPATCH_FENCE_PG_V2_FACTORY_ARM_READY=1',
          $goImage,'sh','-euc','mkdir -p /tmp/home /tmp/go-build; go test -v -count=1 -timeout=90s ./internal/finalityanchorwitnessdispatchfencepgv2 -run ^TestRealPGAdmissionSeedsExactArmedFenceForFactoryV2$'
        )
      ) -Context 'seed independent ARMED fence for factory Workflow ACK-loss evidence'
    if ($workflowAckArmedResult.ExitCode -ne 0) {
      throw "factory Workflow ACK-loss ARMED setup failed: $(Get-BoundedTail ($workflowAckArmedResult.StdErr + "`n" + $workflowAckArmedResult.StdOut))"
    }

    $factoryWorkflowProxyDSN = "postgres://w2cpay_fa_witness_workflow_authority_pg_v2_runtime_a:workflow-authority-candidate-runtime-a@$factoryWorkflowProxy`:15432/$database`?sslmode=disable"
    Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 60 -Arguments (
      @('run','-d','--pull=never','--name',$factoryWorkflowProxy) + $labels + @(
        '--network',$network,'--read-only','--cap-drop','ALL','--security-opt','no-new-privileges',
        '--pids-limit','128','--memory','512m','--memory-swap','512m','--cpus','1',
        '--tmpfs','/tmp:rw,exec,nosuid,nodev,size=536870912',
        '--mount',"type=bind,src=$root,dst=/workspace,readonly",'--workdir','/workspace',
        '--mount',$moduleReadMount,'--user','65532:65532',
        '-e','CGO_ENABLED=0','-e','GOFLAGS=-mod=readonly','-e','GOTOOLCHAIN=local',
        '-e','GOMODCACHE=/gomod','-e','GOCACHE=/tmp/go-build','-e','HOME=/tmp/home',
        '-e',"W2CPAY_WITNESS_INTENT_PG_V2_UNKNOWN_COMMIT_PROXY_UPSTREAM=${postgres}:5432",
        '-e','W2CPAY_WITNESS_INTENT_PG_V2_UNKNOWN_COMMIT_PROXY_LISTEN=:15432',
        '-e','W2CPAY_WITNESS_INTENT_PG_V2_UNKNOWN_COMMIT_PROXY_OUTCOME=commit',
        $goImage,'sh','-euc',$proxyCommand
      )
    ) -Context 'start independent factory Workflow COMMIT acknowledgement proxy' | Out-Null
    $factoryWorkflowProxyReady = $false
    foreach ($attempt in 1..120) {
      $factoryWorkflowProxyLogs = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 10 -AllowedExitCodes @(0,1) `
        -Arguments @('logs','--tail','40',$factoryWorkflowProxy) -Context 'probe factory Workflow COMMIT proxy readiness'
      if (($factoryWorkflowProxyLogs.StdOut + "`n" + $factoryWorkflowProxyLogs.StdErr) -match 'UNKNOWN_COMMIT_PROXY_LISTENING') {
        $factoryWorkflowProxyReady = $true
        break
      }
      Start-Sleep -Milliseconds 250
    }
    if (-not $factoryWorkflowProxyReady) { throw 'factory Workflow COMMIT proxy did not become ready' }

    $factoryWorkflowAckResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 180 `
      -AllowedExitCodes (0..255) -Arguments (
        @('run','--rm','--pull=never','--name',$goConsumption) + $labels + @(
          '--network',$network,'--read-only','--cap-drop','ALL',
          '--security-opt','no-new-privileges','--pids-limit','256',
          '--memory','1536m','--memory-swap','1536m','--cpus','3',
          '--tmpfs','/tmp:rw,exec,nosuid,nodev,size=536870912',
          '--mount',"type=bind,src=$root,dst=/workspace,readonly",'--workdir','/workspace',
          '--mount',$moduleReadMount,
          '--user','65532:65532','-e','CGO_ENABLED=1','-e','GOFLAGS=-mod=readonly',
          '-e','GOTOOLCHAIN=local','-e','GOMODCACHE=/gomod','-e','GOCACHE=/tmp/go-build','-e','HOME=/tmp/home',
          '-e',"W2CPAY_WITNESS_WORKFLOW_AUTHORITY_PG_V2_ADMIN_DSN=$adminDSN",
          '-e',"W2CPAY_WITNESS_WORKFLOW_AUTHORITY_PG_V2_RUNTIME_DSN=$workflowRuntimeDSN",
          '-e',"W2CPAY_WITNESS_ADMISSION_PG_V2_RUNTIME_DSN=$admissionRuntimeDSN",
          '-e',"W2CPAY_WITNESS_DISPATCH_FENCE_PG_V2_CONSUMER_DSN=$consumerDSN",
          '-e',"W2CPAY_WITNESS_CONSUMPTION_ASSEMBLY_PG_V2_WORKFLOW_UNKNOWN_PROXY_DSN=$factoryWorkflowProxyDSN",
          '-e','W2CPAY_WITNESS_CONSUMPTION_ASSEMBLY_PG_V2_WORKFLOW_ACK_LOSS_READY=1',
          $goImage,'sh','-euc','mkdir -p /tmp/home /tmp/go-build; go test -v -count=1 -timeout=120s ./internal/finalityanchorwitnessconsumptionassemblypgv2 -run ^TestRealPGThreePoolFactoryResolvesWorkflowCommitAckLossV2$'
        )
      ) -Context 'resolve factory Workflow COMMIT ACK-loss with a fresh direct coordinator'
    if ($factoryWorkflowAckResult.ExitCode -ne 0) {
      throw "real factory Workflow ACK-loss integration failed: $(Get-BoundedTail ($factoryWorkflowAckResult.StdErr + "`n" + $factoryWorkflowAckResult.StdOut))"
    }
    [void]$script:outputs.Add($factoryWorkflowAckResult.StdOut.Trim())
    $factoryWorkflowProxyWait = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 20 -AllowedExitCodes @(0,1) `
      -Arguments @('wait',$factoryWorkflowProxy) -Context 'wait for factory Workflow COMMIT proxy proof'
    $factoryWorkflowProxyLogs = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 15 -AllowedExitCodes @(0,1) `
      -Arguments @('logs','--tail','100',$factoryWorkflowProxy) -Context 'read factory Workflow COMMIT proxy proof'
    $factoryWorkflowProxyProof = $factoryWorkflowProxyLogs.StdOut + "`n" + $factoryWorkflowProxyLogs.StdErr
    if ($factoryWorkflowProxyWait.ExitCode -ne 0 -or $factoryWorkflowProxyWait.StdOut.Trim() -ne '0' -or
        $factoryWorkflowProxyProof -notmatch 'UPSTREAM_OUTCOME commit command_complete=true error_response=false ready_idle=true' -or
        $factoryWorkflowProxyProof -notmatch 'SUPPRESSED_COMMIT_ACK outcome=commit') {
      throw "factory Workflow COMMIT proxy omitted durable commit proof: $(Get-BoundedTail $factoryWorkflowProxyProof 12000)"
    }
    [void]$script:outputs.Add('FINALITY_ANCHOR_WITNESS_CONSUMPTION_ASSEMBLY_PG_V2_REAL_FACTORY_WORKFLOW_COMMIT_ACK_SUPPRESSION_OK|1')

    Reset-WitnessAuthorityDatabaseForFreshFactory -DockerExecutable $run.DockerExecutable `
      -Postgres $postgres -Password $password -Database $database

    $factoryAdmissionAckSetupResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 180 `
      -AllowedExitCodes (0..255) -Arguments (
        @('run','--rm','--pull=never','--name',$goConsumption) + $labels + @(
          '--network',$network,'--read-only','--cap-drop','ALL',
          '--security-opt','no-new-privileges','--pids-limit','256',
          '--memory','1536m','--memory-swap','1536m','--cpus','3',
          '--tmpfs','/tmp:rw,exec,nosuid,nodev,size=536870912',
          '--mount',"type=bind,src=$root,dst=/workspace,readonly",'--workdir','/workspace',
          '--mount',$moduleReadMount,
          '--user','65532:65532','-e','CGO_ENABLED=1','-e','GOFLAGS=-mod=readonly',
          '-e','GOTOOLCHAIN=local','-e','GOMODCACHE=/gomod','-e','GOCACHE=/tmp/go-build','-e','HOME=/tmp/home',
          '-e',"W2CPAY_WITNESS_ADMISSION_PG_V2_ADMIN_DSN=$adminDSN",
          '-e',"W2CPAY_WITNESS_ADMISSION_PG_V2_MUTATOR_DSN=$exactMutatorDSN",
          '-e',"W2CPAY_WITNESS_ADMISSION_PG_V2_RUNTIME_DSN=$admissionRuntimeDSN",
          '-e','W2CPAY_WITNESS_ADMISSION_PG_V2_REAL_READY=1',
          $goImage,'sh','-euc','mkdir -p /tmp/home /tmp/go-build; go test -v -count=1 -timeout=120s ./internal/finalityanchorwitnessadmissionpgv2 -run ^TestRealPGCanonicalEngineAdmissionV2$'
        )
      ) -Context 'create independent Admission facts for factory positive Admission rollback ACK-loss evidence'
    if ($factoryAdmissionAckSetupResult.ExitCode -ne 0) {
      throw "factory positive Admission rollback ACK-loss setup failed: $(Get-BoundedTail ($factoryAdmissionAckSetupResult.StdErr + "`n" + $factoryAdmissionAckSetupResult.StdOut))"
    }

    $factoryAdmissionAckArmedResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 120 `
      -AllowedExitCodes (0..255) -Arguments (
        @('run','--rm','--pull=never','--name',$goConsumption) + $labels + @(
          '--network',$network,'--read-only','--cap-drop','ALL',
          '--security-opt','no-new-privileges','--pids-limit','256',
          '--memory','1536m','--memory-swap','1536m','--cpus','3',
          '--tmpfs','/tmp:rw,exec,nosuid,nodev,size=536870912',
          '--mount',"type=bind,src=$root,dst=/workspace,readonly",'--workdir','/workspace',
          '--mount',$moduleReadMount,
          '--user','65532:65532','-e','CGO_ENABLED=1','-e','GOFLAGS=-mod=readonly',
          '-e','GOTOOLCHAIN=local','-e','GOMODCACHE=/gomod','-e','GOCACHE=/tmp/go-build','-e','HOME=/tmp/home',
          '-e',"W2CPAY_WITNESS_DISPATCH_FENCE_PG_V2_ADMIN_DSN=$adminDSN",
          '-e','W2CPAY_WITNESS_DISPATCH_FENCE_PG_V2_FACTORY_ARM_READY=1',
          $goImage,'sh','-euc','mkdir -p /tmp/home /tmp/go-build; go test -v -count=1 -timeout=90s ./internal/finalityanchorwitnessdispatchfencepgv2 -run ^TestRealPGAdmissionSeedsExactArmedFenceForFactoryV2$'
        )
      ) -Context 'seed independent ARMED fence for factory positive Admission rollback ACK-loss evidence'
    if ($factoryAdmissionAckArmedResult.ExitCode -ne 0) {
      throw "factory positive Admission rollback ACK-loss ARMED setup failed: $(Get-BoundedTail ($factoryAdmissionAckArmedResult.StdErr + "`n" + $factoryAdmissionAckArmedResult.StdOut))"
    }

    $factoryAdmissionProxyDSN = "postgres://w2cpay_fa_witness_admission_pg_v2_runtime_a:candidate-admission-runtime-a-only@$factoryAdmissionProxy`:15432/$database`?sslmode=disable"
    Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 60 -Arguments (
      @('run','-d','--pull=never','--name',$factoryAdmissionProxy) + $labels + @(
        '--network',$network,'--read-only','--cap-drop','ALL','--security-opt','no-new-privileges',
        '--pids-limit','128','--memory','512m','--memory-swap','512m','--cpus','1',
        '--tmpfs','/tmp:rw,exec,nosuid,nodev,size=536870912',
        '--mount',"type=bind,src=$root,dst=/workspace,readonly",'--workdir','/workspace',
        '--mount',$moduleReadMount,'--user','65532:65532',
        '-e','CGO_ENABLED=0','-e','GOFLAGS=-mod=readonly','-e','GOTOOLCHAIN=local',
        '-e','GOMODCACHE=/gomod','-e','GOCACHE=/tmp/go-build','-e','HOME=/tmp/home',
        '-e',"W2CPAY_WITNESS_INTENT_PG_V2_UNKNOWN_COMMIT_PROXY_UPSTREAM=${postgres}:5432",
        '-e','W2CPAY_WITNESS_INTENT_PG_V2_UNKNOWN_COMMIT_PROXY_LISTEN=:15432',
        '-e','W2CPAY_WITNESS_INTENT_PG_V2_UNKNOWN_COMMIT_PROXY_COMMAND=rollback',
        '-e','W2CPAY_WITNESS_INTENT_PG_V2_UNKNOWN_COMMIT_PROXY_OUTCOME=rollback',
        $goImage,'sh','-euc',$proxyCommand
      )
    ) -Context 'start independent factory Admission ROLLBACK acknowledgement proxy' | Out-Null
    $factoryAdmissionProxyReady = $false
    foreach ($attempt in 1..120) {
      $factoryAdmissionProxyLogs = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 10 -AllowedExitCodes @(0,1) `
        -Arguments @('logs','--tail','40',$factoryAdmissionProxy) -Context 'probe factory Admission ROLLBACK proxy readiness'
      if (($factoryAdmissionProxyLogs.StdOut + "`n" + $factoryAdmissionProxyLogs.StdErr) -match 'UNKNOWN_COMMIT_PROXY_LISTENING') {
        $factoryAdmissionProxyReady = $true
        break
      }
      Start-Sleep -Milliseconds 250
    }
    if (-not $factoryAdmissionProxyReady) { throw 'factory Admission ROLLBACK proxy did not become ready' }

    $factoryAdmissionAckResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 180 `
      -AllowedExitCodes (0..255) -Arguments (
        @('run','--rm','--pull=never','--name',$goConsumption) + $labels + @(
          '--network',$network,'--read-only','--cap-drop','ALL',
          '--security-opt','no-new-privileges','--pids-limit','256',
          '--memory','1536m','--memory-swap','1536m','--cpus','3',
          '--tmpfs','/tmp:rw,exec,nosuid,nodev,size=536870912',
          '--mount',"type=bind,src=$root,dst=/workspace,readonly",'--workdir','/workspace',
          '--mount',$moduleReadMount,
          '--user','65532:65532','-e','CGO_ENABLED=1','-e','GOFLAGS=-mod=readonly',
          '-e','GOTOOLCHAIN=local','-e','GOMODCACHE=/gomod','-e','GOCACHE=/tmp/go-build','-e','HOME=/tmp/home',
          '-e',"W2CPAY_WITNESS_WORKFLOW_AUTHORITY_PG_V2_ADMIN_DSN=$adminDSN",
          '-e',"W2CPAY_WITNESS_WORKFLOW_AUTHORITY_PG_V2_RUNTIME_DSN=$workflowRuntimeDSN",
          '-e',"W2CPAY_WITNESS_ADMISSION_PG_V2_RUNTIME_DSN=$admissionRuntimeDSN",
          '-e',"W2CPAY_WITNESS_DISPATCH_FENCE_PG_V2_CONSUMER_DSN=$consumerDSN",
          '-e',"W2CPAY_WITNESS_CONSUMPTION_ASSEMBLY_PG_V2_ADMISSION_ROLLBACK_PROXY_DSN=$factoryAdmissionProxyDSN",
          '-e','W2CPAY_WITNESS_CONSUMPTION_ASSEMBLY_PG_V2_ADMISSION_POSITIVE_ROLLBACK_ACK_LOSS_READY=1',
          $goImage,'sh','-euc','mkdir -p /tmp/home /tmp/go-build; go test -v -count=1 -timeout=120s ./internal/finalityanchorwitnessconsumptionassemblypgv2 -run ^TestRealPGThreePoolFactoryKeepsPositiveAdmissionAcrossRollbackAckLossV2$'
        )
      ) -Context 'preserve positive factory Admission across ROLLBACK ACK-loss'
    if ($factoryAdmissionAckResult.ExitCode -ne 0) {
      throw "real factory positive Admission rollback ACK-loss integration failed: $(Get-BoundedTail ($factoryAdmissionAckResult.StdErr + "`n" + $factoryAdmissionAckResult.StdOut))"
    }
    [void]$script:outputs.Add($factoryAdmissionAckResult.StdOut.Trim())
    $factoryAdmissionProxyWait = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 20 -AllowedExitCodes @(0,1) `
      -Arguments @('wait',$factoryAdmissionProxy) -Context 'wait for factory Admission ROLLBACK proxy proof'
    $factoryAdmissionProxyLogs = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 15 -AllowedExitCodes @(0,1) `
      -Arguments @('logs','--tail','100',$factoryAdmissionProxy) -Context 'read factory Admission ROLLBACK proxy proof'
    $factoryAdmissionProxyProof = $factoryAdmissionProxyLogs.StdOut + "`n" + $factoryAdmissionProxyLogs.StdErr
    if ($factoryAdmissionProxyWait.ExitCode -ne 0 -or $factoryAdmissionProxyWait.StdOut.Trim() -ne '0' -or
        $factoryAdmissionProxyProof -notmatch 'ROLLBACK_EXECUTION_OBSERVED protocol=(?:simple|extended)' -or
        $factoryAdmissionProxyProof -notmatch 'UPSTREAM_OUTCOME rollback command_complete=true error_response=false ready_idle=true' -or
        $factoryAdmissionProxyProof -notmatch 'SUPPRESSED_ROLLBACK_ACK outcome=rollback') {
      throw "factory Admission ROLLBACK proxy omitted exact rollback proof: $(Get-BoundedTail $factoryAdmissionProxyProof 12000)"
    }
    [void]$script:outputs.Add('FINALITY_ANCHOR_WITNESS_CONSUMPTION_ASSEMBLY_PG_V2_REAL_FACTORY_ADMISSION_POSITIVE_ROLLBACK_ACK_SUPPRESSION_OK|1')

    Reset-WitnessAuthorityDatabaseForFreshFactory -DockerExecutable $run.DockerExecutable `
      -Postgres $postgres -Password $password -Database $database

    $factoryAdmissionResolveOnlySetupResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 180 `
      -AllowedExitCodes (0..255) -Arguments (
        @('run','--rm','--pull=never','--name',$goConsumption) + $labels + @(
          '--network',$network,'--read-only','--cap-drop','ALL',
          '--security-opt','no-new-privileges','--pids-limit','256',
          '--memory','1536m','--memory-swap','1536m','--cpus','3',
          '--tmpfs','/tmp:rw,exec,nosuid,nodev,size=536870912',
          '--mount',"type=bind,src=$root,dst=/workspace,readonly",'--workdir','/workspace',
          '--mount',$moduleReadMount,
          '--user','65532:65532','-e','CGO_ENABLED=1','-e','GOFLAGS=-mod=readonly',
          '-e','GOTOOLCHAIN=local','-e','GOMODCACHE=/gomod','-e','GOCACHE=/tmp/go-build','-e','HOME=/tmp/home',
          '-e',"W2CPAY_WITNESS_ADMISSION_PG_V2_ADMIN_DSN=$adminDSN",
          '-e',"W2CPAY_WITNESS_ADMISSION_PG_V2_MUTATOR_DSN=$exactMutatorDSN",
          '-e','W2CPAY_WITNESS_ADMISSION_PG_V2_FACTORY_RESOLVE_ONLY_READY=1',
          $goImage,'sh','-euc','mkdir -p /tmp/home /tmp/go-build; go test -v -count=1 -timeout=120s ./internal/finalityanchorwitnessadmissionpgv2 -run ^TestRealPGSeedsResolveOnlyIntentForFactoryV2$'
        )
      ) -Context 'seed independent RESOLVE_ONLY intent for factory Admission rollback ACK-loss refusal evidence'
    if ($factoryAdmissionResolveOnlySetupResult.ExitCode -ne 0) {
      throw "factory Admission RESOLVE_ONLY setup failed: $(Get-BoundedTail ($factoryAdmissionResolveOnlySetupResult.StdErr + "`n" + $factoryAdmissionResolveOnlySetupResult.StdOut))"
    }
    [void]$script:outputs.Add($factoryAdmissionResolveOnlySetupResult.StdOut.Trim())

    $factoryAdmissionResolveOnlyProxyDSN = "postgres://w2cpay_fa_witness_admission_pg_v2_runtime_a:candidate-admission-runtime-a-only@$factoryAdmissionResolveOnlyProxy`:15432/$database`?sslmode=disable"
    Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 60 -Arguments (
      @('run','-d','--pull=never','--name',$factoryAdmissionResolveOnlyProxy) + $labels + @(
        '--network',$network,'--read-only','--cap-drop','ALL','--security-opt','no-new-privileges',
        '--pids-limit','128','--memory','512m','--memory-swap','512m','--cpus','1',
        '--tmpfs','/tmp:rw,exec,nosuid,nodev,size=536870912',
        '--mount',"type=bind,src=$root,dst=/workspace,readonly",'--workdir','/workspace',
        '--mount',$moduleReadMount,'--user','65532:65532',
        '-e','CGO_ENABLED=0','-e','GOFLAGS=-mod=readonly','-e','GOTOOLCHAIN=local',
        '-e','GOMODCACHE=/gomod','-e','GOCACHE=/tmp/go-build','-e','HOME=/tmp/home',
        '-e',"W2CPAY_WITNESS_INTENT_PG_V2_UNKNOWN_COMMIT_PROXY_UPSTREAM=${postgres}:5432",
        '-e','W2CPAY_WITNESS_INTENT_PG_V2_UNKNOWN_COMMIT_PROXY_LISTEN=:15432',
        '-e','W2CPAY_WITNESS_INTENT_PG_V2_UNKNOWN_COMMIT_PROXY_COMMAND=rollback',
        '-e','W2CPAY_WITNESS_INTENT_PG_V2_UNKNOWN_COMMIT_PROXY_OUTCOME=rollback',
        $goImage,'sh','-euc',$proxyCommand
      )
    ) -Context 'start independent factory Admission RESOLVE_ONLY ROLLBACK acknowledgement proxy' | Out-Null
    $factoryAdmissionResolveOnlyProxyReady = $false
    foreach ($attempt in 1..120) {
      $factoryAdmissionResolveOnlyProxyLogs = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 10 -AllowedExitCodes @(0,1) `
        -Arguments @('logs','--tail','40',$factoryAdmissionResolveOnlyProxy) -Context 'probe factory Admission RESOLVE_ONLY ROLLBACK proxy readiness'
      if (($factoryAdmissionResolveOnlyProxyLogs.StdOut + "`n" + $factoryAdmissionResolveOnlyProxyLogs.StdErr) -match 'UNKNOWN_COMMIT_PROXY_LISTENING') {
        $factoryAdmissionResolveOnlyProxyReady = $true
        break
      }
      Start-Sleep -Milliseconds 250
    }
    if (-not $factoryAdmissionResolveOnlyProxyReady) { throw 'factory Admission RESOLVE_ONLY ROLLBACK proxy did not become ready' }

    $factoryAdmissionResolveOnlyResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 180 `
      -AllowedExitCodes (0..255) -Arguments (
        @('run','--rm','--pull=never','--name',$goConsumption) + $labels + @(
          '--network',$network,'--read-only','--cap-drop','ALL',
          '--security-opt','no-new-privileges','--pids-limit','256',
          '--memory','1536m','--memory-swap','1536m','--cpus','3',
          '--tmpfs','/tmp:rw,exec,nosuid,nodev,size=536870912',
          '--mount',"type=bind,src=$root,dst=/workspace,readonly",'--workdir','/workspace',
          '--mount',$moduleReadMount,
          '--user','65532:65532','-e','CGO_ENABLED=1','-e','GOFLAGS=-mod=readonly',
          '-e','GOTOOLCHAIN=local','-e','GOMODCACHE=/gomod','-e','GOCACHE=/tmp/go-build','-e','HOME=/tmp/home',
          '-e',"W2CPAY_WITNESS_WORKFLOW_AUTHORITY_PG_V2_ADMIN_DSN=$adminDSN",
          '-e',"W2CPAY_WITNESS_WORKFLOW_AUTHORITY_PG_V2_RUNTIME_DSN=$workflowRuntimeDSN",
          '-e',"W2CPAY_WITNESS_ADMISSION_PG_V2_RUNTIME_DSN=$admissionRuntimeDSN",
          '-e',"W2CPAY_WITNESS_DISPATCH_FENCE_PG_V2_CONSUMER_DSN=$consumerDSN",
          '-e',"W2CPAY_WITNESS_CONSUMPTION_ASSEMBLY_PG_V2_ADMISSION_RESOLVE_ONLY_ROLLBACK_PROXY_DSN=$factoryAdmissionResolveOnlyProxyDSN",
          '-e','W2CPAY_WITNESS_CONSUMPTION_ASSEMBLY_PG_V2_ADMISSION_RESOLVE_ONLY_ROLLBACK_ACK_LOSS_READY=1',
          $goImage,'sh','-euc','mkdir -p /tmp/home /tmp/go-build; go test -v -count=1 -timeout=120s ./internal/finalityanchorwitnessconsumptionassemblypgv2 -run ^TestRealPGThreePoolFactoryKeepsResolveOnlyUnknownAcrossAdmissionRollbackAckLossV2$'
        )
      ) -Context 'keep factory Admission RESOLVE_ONLY unknown across ROLLBACK ACK-loss'
    if ($factoryAdmissionResolveOnlyResult.ExitCode -ne 0) {
      throw "real factory Admission RESOLVE_ONLY rollback ACK-loss integration failed: $(Get-BoundedTail ($factoryAdmissionResolveOnlyResult.StdErr + "`n" + $factoryAdmissionResolveOnlyResult.StdOut))"
    }
    [void]$script:outputs.Add($factoryAdmissionResolveOnlyResult.StdOut.Trim())
    $factoryAdmissionResolveOnlyProxyWait = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 20 -AllowedExitCodes @(0,1) `
      -Arguments @('wait',$factoryAdmissionResolveOnlyProxy) -Context 'wait for factory Admission RESOLVE_ONLY ROLLBACK proxy proof'
    $factoryAdmissionResolveOnlyProxyLogs = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 15 -AllowedExitCodes @(0,1) `
      -Arguments @('logs','--tail','100',$factoryAdmissionResolveOnlyProxy) -Context 'read factory Admission RESOLVE_ONLY ROLLBACK proxy proof'
    $factoryAdmissionResolveOnlyProxyProof = $factoryAdmissionResolveOnlyProxyLogs.StdOut + "`n" + $factoryAdmissionResolveOnlyProxyLogs.StdErr
    if ($factoryAdmissionResolveOnlyProxyWait.ExitCode -ne 0 -or $factoryAdmissionResolveOnlyProxyWait.StdOut.Trim() -ne '0' -or
        $factoryAdmissionResolveOnlyProxyProof -notmatch 'ROLLBACK_EXECUTION_OBSERVED protocol=(?:simple|extended)' -or
        $factoryAdmissionResolveOnlyProxyProof -notmatch 'UPSTREAM_OUTCOME rollback command_complete=true error_response=false ready_idle=true' -or
        $factoryAdmissionResolveOnlyProxyProof -notmatch 'SUPPRESSED_ROLLBACK_ACK outcome=rollback') {
      throw "factory Admission RESOLVE_ONLY ROLLBACK proxy omitted exact rollback proof: $(Get-BoundedTail $factoryAdmissionResolveOnlyProxyProof 12000)"
    }
    [void]$script:outputs.Add('FINALITY_ANCHOR_WITNESS_CONSUMPTION_ASSEMBLY_PG_V2_REAL_FACTORY_ADMISSION_RESOLVE_ONLY_ROLLBACK_ACK_SUPPRESSION_OK|1')

    Reset-WitnessAuthorityDatabaseForFreshFactory -DockerExecutable $run.DockerExecutable `
      -Postgres $postgres -Password $password -Database $database

    $factoryFenceRollbackSetupResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 180 `
      -AllowedExitCodes (0..255) -Arguments (
        @('run','--rm','--pull=never','--name',$goConsumption) + $labels + @(
          '--network',$network,'--read-only','--cap-drop','ALL',
          '--security-opt','no-new-privileges','--pids-limit','256',
          '--memory','1536m','--memory-swap','1536m','--cpus','3',
          '--tmpfs','/tmp:rw,exec,nosuid,nodev,size=536870912',
          '--mount',"type=bind,src=$root,dst=/workspace,readonly",'--workdir','/workspace',
          '--mount',$moduleReadMount,
          '--user','65532:65532','-e','CGO_ENABLED=1','-e','GOFLAGS=-mod=readonly',
          '-e','GOTOOLCHAIN=local','-e','GOMODCACHE=/gomod','-e','GOCACHE=/tmp/go-build','-e','HOME=/tmp/home',
          '-e',"W2CPAY_WITNESS_ADMISSION_PG_V2_ADMIN_DSN=$adminDSN",
          '-e',"W2CPAY_WITNESS_ADMISSION_PG_V2_MUTATOR_DSN=$exactMutatorDSN",
          '-e',"W2CPAY_WITNESS_ADMISSION_PG_V2_RUNTIME_DSN=$admissionRuntimeDSN",
          '-e','W2CPAY_WITNESS_ADMISSION_PG_V2_REAL_READY=1',
          $goImage,'sh','-euc','mkdir -p /tmp/home /tmp/go-build; go test -v -count=1 -timeout=120s ./internal/finalityanchorwitnessadmissionpgv2 -run ^TestRealPGCanonicalEngineAdmissionV2$'
        )
      ) -Context 'create independent Admission facts for factory Fence COMMIT-rollback ACK-loss evidence'
    if ($factoryFenceRollbackSetupResult.ExitCode -ne 0) {
      throw "factory Fence COMMIT-rollback ACK-loss setup failed: $(Get-BoundedTail ($factoryFenceRollbackSetupResult.StdErr + "`n" + $factoryFenceRollbackSetupResult.StdOut))"
    }

    $factoryFenceRollbackArmedResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 120 `
      -AllowedExitCodes (0..255) -Arguments (
        @('run','--rm','--pull=never','--name',$goConsumption) + $labels + @(
          '--network',$network,'--read-only','--cap-drop','ALL',
          '--security-opt','no-new-privileges','--pids-limit','256',
          '--memory','1536m','--memory-swap','1536m','--cpus','3',
          '--tmpfs','/tmp:rw,exec,nosuid,nodev,size=536870912',
          '--mount',"type=bind,src=$root,dst=/workspace,readonly",'--workdir','/workspace',
          '--mount',$moduleReadMount,
          '--user','65532:65532','-e','CGO_ENABLED=1','-e','GOFLAGS=-mod=readonly',
          '-e','GOTOOLCHAIN=local','-e','GOMODCACHE=/gomod','-e','GOCACHE=/tmp/go-build','-e','HOME=/tmp/home',
          '-e',"W2CPAY_WITNESS_DISPATCH_FENCE_PG_V2_ADMIN_DSN=$adminDSN",
          '-e','W2CPAY_WITNESS_DISPATCH_FENCE_PG_V2_FACTORY_ARM_READY=1',
          $goImage,'sh','-euc','mkdir -p /tmp/home /tmp/go-build; go test -v -count=1 -timeout=90s ./internal/finalityanchorwitnessdispatchfencepgv2 -run ^TestRealPGAdmissionSeedsExactArmedFenceForFactoryV2$'
        )
      ) -Context 'seed independent ARMED fence for factory Fence COMMIT-rollback ACK-loss evidence'
    if ($factoryFenceRollbackArmedResult.ExitCode -ne 0) {
      throw "factory Fence COMMIT-rollback ACK-loss ARMED setup failed: $(Get-BoundedTail ($factoryFenceRollbackArmedResult.StdErr + "`n" + $factoryFenceRollbackArmedResult.StdOut))"
    }

    $factoryFenceRollbackProxyDSN = "postgres://w2cpay_fa_witness_dispatch_fence_pg_v2_consumer_a:candidate-fence-consumer-a-only@$factoryFenceRollbackProxy`:15432/$database`?sslmode=disable"
    Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 60 -Arguments (
      @('run','-d','--pull=never','--name',$factoryFenceRollbackProxy) + $labels + @(
        '--network',$network,'--read-only','--cap-drop','ALL','--security-opt','no-new-privileges',
        '--pids-limit','128','--memory','512m','--memory-swap','512m','--cpus','1',
        '--tmpfs','/tmp:rw,exec,nosuid,nodev,size=536870912',
        '--mount',"type=bind,src=$root,dst=/workspace,readonly",'--workdir','/workspace',
        '--mount',$moduleReadMount,'--user','65532:65532',
        '-e','CGO_ENABLED=0','-e','GOFLAGS=-mod=readonly','-e','GOTOOLCHAIN=local',
        '-e','GOMODCACHE=/gomod','-e','GOCACHE=/tmp/go-build','-e','HOME=/tmp/home',
        '-e',"W2CPAY_WITNESS_INTENT_PG_V2_UNKNOWN_COMMIT_PROXY_UPSTREAM=${postgres}:5432",
        '-e','W2CPAY_WITNESS_INTENT_PG_V2_UNKNOWN_COMMIT_PROXY_LISTEN=:15432',
        '-e','W2CPAY_WITNESS_INTENT_PG_V2_UNKNOWN_COMMIT_PROXY_COMMAND=commit',
        '-e','W2CPAY_WITNESS_INTENT_PG_V2_UNKNOWN_COMMIT_PROXY_OUTCOME=rollback',
        $goImage,'sh','-euc',$proxyCommand
      )
    ) -Context 'start independent factory Fence COMMIT-rollback acknowledgement proxy' | Out-Null
    $factoryFenceRollbackProxyReady = $false
    foreach ($attempt in 1..120) {
      $factoryFenceRollbackProxyLogs = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 10 -AllowedExitCodes @(0,1) `
        -Arguments @('logs','--tail','40',$factoryFenceRollbackProxy) -Context 'probe factory Fence COMMIT-rollback proxy readiness'
      if (($factoryFenceRollbackProxyLogs.StdOut + "`n" + $factoryFenceRollbackProxyLogs.StdErr) -match 'UNKNOWN_COMMIT_PROXY_LISTENING') {
        $factoryFenceRollbackProxyReady = $true
        break
      }
      Start-Sleep -Milliseconds 250
    }
    if (-not $factoryFenceRollbackProxyReady) { throw 'factory Fence COMMIT-rollback proxy did not become ready' }

    $factoryFenceRollbackResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 180 `
      -AllowedExitCodes (0..255) -Arguments (
        @('run','--rm','--pull=never','--name',$goConsumption) + $labels + @(
          '--network',$network,'--read-only','--cap-drop','ALL',
          '--security-opt','no-new-privileges','--pids-limit','256',
          '--memory','1536m','--memory-swap','1536m','--cpus','3',
          '--tmpfs','/tmp:rw,exec,nosuid,nodev,size=536870912',
          '--mount',"type=bind,src=$root,dst=/workspace,readonly",'--workdir','/workspace',
          '--mount',$moduleReadMount,
          '--user','65532:65532','-e','CGO_ENABLED=1','-e','GOFLAGS=-mod=readonly',
          '-e','GOTOOLCHAIN=local','-e','GOMODCACHE=/gomod','-e','GOCACHE=/tmp/go-build','-e','HOME=/tmp/home',
          '-e',"W2CPAY_WITNESS_WORKFLOW_AUTHORITY_PG_V2_ADMIN_DSN=$adminDSN",
          '-e',"W2CPAY_WITNESS_WORKFLOW_AUTHORITY_PG_V2_RUNTIME_DSN=$workflowRuntimeDSN",
          '-e',"W2CPAY_WITNESS_ADMISSION_PG_V2_RUNTIME_DSN=$admissionRuntimeDSN",
          '-e',"W2CPAY_WITNESS_DISPATCH_FENCE_PG_V2_CONSUMER_DSN=$consumerDSN",
          '-e',"W2CPAY_WITNESS_CONSUMPTION_ASSEMBLY_PG_V2_FENCE_COMMIT_ROLLBACK_PROXY_DSN=$factoryFenceRollbackProxyDSN",
          '-e','W2CPAY_WITNESS_CONSUMPTION_ASSEMBLY_PG_V2_FENCE_COMMIT_ROLLBACK_ACK_LOSS_READY=1',
          $goImage,'sh','-euc','mkdir -p /tmp/home /tmp/go-build; go test -v -count=1 -timeout=120s ./internal/finalityanchorwitnessconsumptionassemblypgv2 -run ^TestRealPGThreePoolFactoryResolvesFenceCommitRollbackAckLossV2$'
        )
      ) -Context 'resolve factory Fence COMMIT-rollback ACK-loss with a fresh direct coordinator'
    if ($factoryFenceRollbackResult.ExitCode -ne 0) {
      throw "real factory Fence COMMIT-rollback ACK-loss integration failed: $(Get-BoundedTail ($factoryFenceRollbackResult.StdErr + "`n" + $factoryFenceRollbackResult.StdOut))"
    }
    [void]$script:outputs.Add($factoryFenceRollbackResult.StdOut.Trim())
    $factoryFenceRollbackProxyWait = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 20 -AllowedExitCodes @(0,1) `
      -Arguments @('wait',$factoryFenceRollbackProxy) -Context 'wait for factory Fence COMMIT-rollback proxy proof'
    $factoryFenceRollbackProxyLogs = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 15 -AllowedExitCodes @(0,1) `
      -Arguments @('logs','--tail','100',$factoryFenceRollbackProxy) -Context 'read factory Fence COMMIT-rollback proxy proof'
    $factoryFenceRollbackProxyProof = $factoryFenceRollbackProxyLogs.StdOut + "`n" + $factoryFenceRollbackProxyLogs.StdErr
    if ($factoryFenceRollbackProxyWait.ExitCode -ne 0 -or $factoryFenceRollbackProxyWait.StdOut.Trim() -ne '0' -or
        $factoryFenceRollbackProxyProof -notmatch 'COMMIT_EXECUTION_OBSERVED protocol=(?:simple|extended)' -or
        $factoryFenceRollbackProxyProof -notmatch 'UPSTREAM_OUTCOME rollback command_complete=false error_response=true ready_idle=true' -or
        $factoryFenceRollbackProxyProof -notmatch 'SUPPRESSED_COMMIT_ACK outcome=rollback') {
      throw "factory Fence COMMIT-rollback proxy omitted exact rollback proof: $(Get-BoundedTail $factoryFenceRollbackProxyProof 12000)"
    }
    [void]$script:outputs.Add('FINALITY_ANCHOR_WITNESS_CONSUMPTION_ASSEMBLY_PG_V2_REAL_FACTORY_FENCE_COMMIT_ROLLBACK_ACK_SUPPRESSION_OK|1')

    Reset-WitnessAuthorityDatabaseForFreshFactory -DockerExecutable $run.DockerExecutable `
      -Postgres $postgres -Password $password -Database $database

    $factoryWorkflowRollbackSetupResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 180 `
      -AllowedExitCodes (0..255) -Arguments (
        @('run','--rm','--pull=never','--name',$goConsumption) + $labels + @(
          '--network',$network,'--read-only','--cap-drop','ALL',
          '--security-opt','no-new-privileges','--pids-limit','256',
          '--memory','1536m','--memory-swap','1536m','--cpus','3',
          '--tmpfs','/tmp:rw,exec,nosuid,nodev,size=536870912',
          '--mount',"type=bind,src=$root,dst=/workspace,readonly",'--workdir','/workspace',
          '--mount',$moduleReadMount,
          '--user','65532:65532','-e','CGO_ENABLED=1','-e','GOFLAGS=-mod=readonly',
          '-e','GOTOOLCHAIN=local','-e','GOMODCACHE=/gomod','-e','GOCACHE=/tmp/go-build','-e','HOME=/tmp/home',
          '-e',"W2CPAY_WITNESS_ADMISSION_PG_V2_ADMIN_DSN=$adminDSN",
          '-e',"W2CPAY_WITNESS_ADMISSION_PG_V2_MUTATOR_DSN=$exactMutatorDSN",
          '-e',"W2CPAY_WITNESS_ADMISSION_PG_V2_RUNTIME_DSN=$admissionRuntimeDSN",
          '-e','W2CPAY_WITNESS_ADMISSION_PG_V2_REAL_READY=1',
          $goImage,'sh','-euc','mkdir -p /tmp/home /tmp/go-build; go test -v -count=1 -timeout=120s ./internal/finalityanchorwitnessadmissionpgv2 -run ^TestRealPGCanonicalEngineAdmissionV2$'
        )
      ) -Context 'create independent Admission facts for factory Workflow COMMIT-rollback ACK-loss evidence'
    if ($factoryWorkflowRollbackSetupResult.ExitCode -ne 0) {
      throw "factory Workflow COMMIT-rollback ACK-loss setup failed: $(Get-BoundedTail ($factoryWorkflowRollbackSetupResult.StdErr + "`n" + $factoryWorkflowRollbackSetupResult.StdOut))"
    }

    $factoryWorkflowRollbackArmedResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 120 `
      -AllowedExitCodes (0..255) -Arguments (
        @('run','--rm','--pull=never','--name',$goConsumption) + $labels + @(
          '--network',$network,'--read-only','--cap-drop','ALL',
          '--security-opt','no-new-privileges','--pids-limit','256',
          '--memory','1536m','--memory-swap','1536m','--cpus','3',
          '--tmpfs','/tmp:rw,exec,nosuid,nodev,size=536870912',
          '--mount',"type=bind,src=$root,dst=/workspace,readonly",'--workdir','/workspace',
          '--mount',$moduleReadMount,
          '--user','65532:65532','-e','CGO_ENABLED=1','-e','GOFLAGS=-mod=readonly',
          '-e','GOTOOLCHAIN=local','-e','GOMODCACHE=/gomod','-e','GOCACHE=/tmp/go-build','-e','HOME=/tmp/home',
          '-e',"W2CPAY_WITNESS_DISPATCH_FENCE_PG_V2_ADMIN_DSN=$adminDSN",
          '-e','W2CPAY_WITNESS_DISPATCH_FENCE_PG_V2_FACTORY_ARM_READY=1',
          $goImage,'sh','-euc','mkdir -p /tmp/home /tmp/go-build; go test -v -count=1 -timeout=90s ./internal/finalityanchorwitnessdispatchfencepgv2 -run ^TestRealPGAdmissionSeedsExactArmedFenceForFactoryV2$'
        )
      ) -Context 'seed independent ARMED fence for factory Workflow COMMIT-rollback ACK-loss evidence'
    if ($factoryWorkflowRollbackArmedResult.ExitCode -ne 0) {
      throw "factory Workflow COMMIT-rollback ACK-loss ARMED setup failed: $(Get-BoundedTail ($factoryWorkflowRollbackArmedResult.StdErr + "`n" + $factoryWorkflowRollbackArmedResult.StdOut))"
    }

    $factoryWorkflowRollbackProxyDSN = "postgres://w2cpay_fa_witness_workflow_authority_pg_v2_runtime_a:workflow-authority-candidate-runtime-a@$factoryWorkflowRollbackProxy`:15432/$database`?sslmode=disable"
    Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 60 -Arguments (
      @('run','-d','--pull=never','--name',$factoryWorkflowRollbackProxy) + $labels + @(
        '--network',$network,'--read-only','--cap-drop','ALL','--security-opt','no-new-privileges',
        '--pids-limit','128','--memory','512m','--memory-swap','512m','--cpus','1',
        '--tmpfs','/tmp:rw,exec,nosuid,nodev,size=536870912',
        '--mount',"type=bind,src=$root,dst=/workspace,readonly",'--workdir','/workspace',
        '--mount',$moduleReadMount,'--user','65532:65532',
        '-e','CGO_ENABLED=0','-e','GOFLAGS=-mod=readonly','-e','GOTOOLCHAIN=local',
        '-e','GOMODCACHE=/gomod','-e','GOCACHE=/tmp/go-build','-e','HOME=/tmp/home',
        '-e',"W2CPAY_WITNESS_INTENT_PG_V2_UNKNOWN_COMMIT_PROXY_UPSTREAM=${postgres}:5432",
        '-e','W2CPAY_WITNESS_INTENT_PG_V2_UNKNOWN_COMMIT_PROXY_LISTEN=:15432',
        '-e','W2CPAY_WITNESS_INTENT_PG_V2_UNKNOWN_COMMIT_PROXY_COMMAND=commit',
        '-e','W2CPAY_WITNESS_INTENT_PG_V2_UNKNOWN_COMMIT_PROXY_OUTCOME=rollback',
        $goImage,'sh','-euc',$proxyCommand
      )
    ) -Context 'start independent factory Workflow COMMIT-rollback acknowledgement proxy' | Out-Null
    $factoryWorkflowRollbackProxyReady = $false
    foreach ($attempt in 1..120) {
      $factoryWorkflowRollbackProxyLogs = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 10 -AllowedExitCodes @(0,1) `
        -Arguments @('logs','--tail','40',$factoryWorkflowRollbackProxy) -Context 'probe factory Workflow COMMIT-rollback proxy readiness'
      if (($factoryWorkflowRollbackProxyLogs.StdOut + "`n" + $factoryWorkflowRollbackProxyLogs.StdErr) -match 'UNKNOWN_COMMIT_PROXY_LISTENING') {
        $factoryWorkflowRollbackProxyReady = $true
        break
      }
      Start-Sleep -Milliseconds 250
    }
    if (-not $factoryWorkflowRollbackProxyReady) { throw 'factory Workflow COMMIT-rollback proxy did not become ready' }

    $factoryWorkflowRollbackResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 180 `
      -AllowedExitCodes (0..255) -Arguments (
        @('run','--rm','--pull=never','--name',$goConsumption) + $labels + @(
          '--network',$network,'--read-only','--cap-drop','ALL',
          '--security-opt','no-new-privileges','--pids-limit','256',
          '--memory','1536m','--memory-swap','1536m','--cpus','3',
          '--tmpfs','/tmp:rw,exec,nosuid,nodev,size=536870912',
          '--mount',"type=bind,src=$root,dst=/workspace,readonly",'--workdir','/workspace',
          '--mount',$moduleReadMount,
          '--user','65532:65532','-e','CGO_ENABLED=1','-e','GOFLAGS=-mod=readonly',
          '-e','GOTOOLCHAIN=local','-e','GOMODCACHE=/gomod','-e','GOCACHE=/tmp/go-build','-e','HOME=/tmp/home',
          '-e',"W2CPAY_WITNESS_WORKFLOW_AUTHORITY_PG_V2_ADMIN_DSN=$adminDSN",
          '-e',"W2CPAY_WITNESS_WORKFLOW_AUTHORITY_PG_V2_RUNTIME_DSN=$workflowRuntimeDSN",
          '-e',"W2CPAY_WITNESS_ADMISSION_PG_V2_RUNTIME_DSN=$admissionRuntimeDSN",
          '-e',"W2CPAY_WITNESS_DISPATCH_FENCE_PG_V2_CONSUMER_DSN=$consumerDSN",
          '-e',"W2CPAY_WITNESS_CONSUMPTION_ASSEMBLY_PG_V2_WORKFLOW_COMMIT_ROLLBACK_PROXY_DSN=$factoryWorkflowRollbackProxyDSN",
          '-e','W2CPAY_WITNESS_CONSUMPTION_ASSEMBLY_PG_V2_WORKFLOW_COMMIT_ROLLBACK_ACK_LOSS_READY=1',
          $goImage,'sh','-euc','mkdir -p /tmp/home /tmp/go-build; go test -v -count=1 -timeout=120s ./internal/finalityanchorwitnessconsumptionassemblypgv2 -run ^TestRealPGThreePoolFactoryResolvesWorkflowCommitRollbackAckLossV2$'
        )
      ) -Context 'resolve factory Workflow COMMIT-rollback ACK-loss with a fresh direct coordinator'
    if ($factoryWorkflowRollbackResult.ExitCode -ne 0) {
      throw "real factory Workflow COMMIT-rollback ACK-loss integration failed: $(Get-BoundedTail ($factoryWorkflowRollbackResult.StdErr + "`n" + $factoryWorkflowRollbackResult.StdOut))"
    }
    [void]$script:outputs.Add($factoryWorkflowRollbackResult.StdOut.Trim())
    $factoryWorkflowRollbackProxyWait = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 20 -AllowedExitCodes @(0,1) `
      -Arguments @('wait',$factoryWorkflowRollbackProxy) -Context 'wait for factory Workflow COMMIT-rollback proxy proof'
    $factoryWorkflowRollbackProxyLogs = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 15 -AllowedExitCodes @(0,1) `
      -Arguments @('logs','--tail','100',$factoryWorkflowRollbackProxy) -Context 'read factory Workflow COMMIT-rollback proxy proof'
    $factoryWorkflowRollbackProxyProof = $factoryWorkflowRollbackProxyLogs.StdOut + "`n" + $factoryWorkflowRollbackProxyLogs.StdErr
    if ($factoryWorkflowRollbackProxyWait.ExitCode -ne 0 -or $factoryWorkflowRollbackProxyWait.StdOut.Trim() -ne '0' -or
        $factoryWorkflowRollbackProxyProof -notmatch 'COMMIT_EXECUTION_OBSERVED protocol=(?:simple|extended)' -or
        $factoryWorkflowRollbackProxyProof -notmatch 'UPSTREAM_OUTCOME rollback command_complete=false error_response=true ready_idle=true' -or
        $factoryWorkflowRollbackProxyProof -notmatch 'SUPPRESSED_COMMIT_ACK outcome=rollback') {
      throw "factory Workflow COMMIT-rollback proxy omitted exact rollback proof: $(Get-BoundedTail $factoryWorkflowRollbackProxyProof 12000)"
    }
    [void]$script:outputs.Add('FINALITY_ANCHOR_WITNESS_CONSUMPTION_ASSEMBLY_PG_V2_REAL_FACTORY_WORKFLOW_COMMIT_ROLLBACK_ACK_SUPPRESSION_OK|1')

    Reset-WitnessAuthorityDatabaseForFreshFactory -DockerExecutable $run.DockerExecutable `
      -Postgres $postgres -Password $password -Database $database

    $factoryWorkflowTerminalSetupResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 180 `
      -AllowedExitCodes (0..255) -Arguments (
        @('run','--rm','--pull=never','--name',$goConsumption) + $labels + @(
          '--network',$network,'--read-only','--cap-drop','ALL',
          '--security-opt','no-new-privileges','--pids-limit','256',
          '--memory','1536m','--memory-swap','1536m','--cpus','3',
          '--tmpfs','/tmp:rw,exec,nosuid,nodev,size=536870912',
          '--mount',"type=bind,src=$root,dst=/workspace,readonly",'--workdir','/workspace',
          '--mount',$moduleReadMount,
          '--user','65532:65532','-e','CGO_ENABLED=1','-e','GOFLAGS=-mod=readonly',
          '-e','GOTOOLCHAIN=local','-e','GOMODCACHE=/gomod','-e','GOCACHE=/tmp/go-build','-e','HOME=/tmp/home',
          '-e',"W2CPAY_WITNESS_ADMISSION_PG_V2_ADMIN_DSN=$adminDSN",
          '-e',"W2CPAY_WITNESS_ADMISSION_PG_V2_MUTATOR_DSN=$exactMutatorDSN",
          '-e',"W2CPAY_WITNESS_ADMISSION_PG_V2_RUNTIME_DSN=$admissionRuntimeDSN",
          '-e','W2CPAY_WITNESS_ADMISSION_PG_V2_REAL_READY=1',
          $goImage,'sh','-euc','mkdir -p /tmp/home /tmp/go-build; go test -v -count=1 -timeout=120s ./internal/finalityanchorwitnessadmissionpgv2 -run ^TestRealPGCanonicalEngineAdmissionV2$'
        )
      ) -Context 'create independent Admission facts for factory Workflow terminal ROLLBACK ACK-loss evidence'
    if ($factoryWorkflowTerminalSetupResult.ExitCode -ne 0) {
      throw "factory Workflow terminal ROLLBACK ACK-loss setup failed: $(Get-BoundedTail ($factoryWorkflowTerminalSetupResult.StdErr + "`n" + $factoryWorkflowTerminalSetupResult.StdOut))"
    }

    $factoryWorkflowTerminalArmedResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 120 `
      -AllowedExitCodes (0..255) -Arguments (
        @('run','--rm','--pull=never','--name',$goConsumption) + $labels + @(
          '--network',$network,'--read-only','--cap-drop','ALL',
          '--security-opt','no-new-privileges','--pids-limit','256',
          '--memory','1536m','--memory-swap','1536m','--cpus','3',
          '--tmpfs','/tmp:rw,exec,nosuid,nodev,size=536870912',
          '--mount',"type=bind,src=$root,dst=/workspace,readonly",'--workdir','/workspace',
          '--mount',$moduleReadMount,
          '--user','65532:65532','-e','CGO_ENABLED=1','-e','GOFLAGS=-mod=readonly',
          '-e','GOTOOLCHAIN=local','-e','GOMODCACHE=/gomod','-e','GOCACHE=/tmp/go-build','-e','HOME=/tmp/home',
          '-e',"W2CPAY_WITNESS_DISPATCH_FENCE_PG_V2_ADMIN_DSN=$adminDSN",
          '-e','W2CPAY_WITNESS_DISPATCH_FENCE_PG_V2_FACTORY_ARM_READY=1',
          $goImage,'sh','-euc','mkdir -p /tmp/home /tmp/go-build; go test -v -count=1 -timeout=90s ./internal/finalityanchorwitnessdispatchfencepgv2 -run ^TestRealPGAdmissionSeedsExactArmedFenceForFactoryV2$'
        )
      ) -Context 'seed independent ARMED fence for factory Workflow terminal ROLLBACK ACK-loss evidence'
    if ($factoryWorkflowTerminalArmedResult.ExitCode -ne 0) {
      throw "factory Workflow terminal ROLLBACK ACK-loss ARMED setup failed: $(Get-BoundedTail ($factoryWorkflowTerminalArmedResult.StdErr + "`n" + $factoryWorkflowTerminalArmedResult.StdOut))"
    }

    $factoryWorkflowTerminalRollbackProxyDSN = "postgres://w2cpay_fa_witness_workflow_authority_pg_v2_runtime_a:workflow-authority-candidate-runtime-a@$factoryWorkflowTerminalRollbackProxy`:15432/$database`?sslmode=disable"
    Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 60 -Arguments (
      @('run','-d','--pull=never','--name',$factoryWorkflowTerminalRollbackProxy) + $labels + @(
        '--network',$network,'--read-only','--cap-drop','ALL','--security-opt','no-new-privileges',
        '--pids-limit','128','--memory','512m','--memory-swap','512m','--cpus','1',
        '--tmpfs','/tmp:rw,exec,nosuid,nodev,size=536870912',
        '--mount',"type=bind,src=$root,dst=/workspace,readonly",'--workdir','/workspace',
        '--mount',$moduleReadMount,'--user','65532:65532',
        '-e','CGO_ENABLED=0','-e','GOFLAGS=-mod=readonly','-e','GOTOOLCHAIN=local',
        '-e','GOMODCACHE=/gomod','-e','GOCACHE=/tmp/go-build','-e','HOME=/tmp/home',
        '-e',"W2CPAY_WITNESS_INTENT_PG_V2_UNKNOWN_COMMIT_PROXY_UPSTREAM=${postgres}:5432",
        '-e','W2CPAY_WITNESS_INTENT_PG_V2_UNKNOWN_COMMIT_PROXY_LISTEN=:15432',
        '-e','W2CPAY_WITNESS_INTENT_PG_V2_UNKNOWN_COMMIT_PROXY_COMMAND=rollback',
        '-e','W2CPAY_WITNESS_INTENT_PG_V2_UNKNOWN_COMMIT_PROXY_OUTCOME=rollback',
        $goImage,'sh','-euc',$proxyCommand
      )
    ) -Context 'start independent factory Workflow terminal ROLLBACK acknowledgement proxy' | Out-Null
    $factoryWorkflowTerminalRollbackProxyReady = $false
    foreach ($attempt in 1..120) {
      $factoryWorkflowTerminalRollbackProxyLogs = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 10 -AllowedExitCodes @(0,1) `
        -Arguments @('logs','--tail','40',$factoryWorkflowTerminalRollbackProxy) -Context 'probe factory Workflow terminal ROLLBACK proxy readiness'
      if (($factoryWorkflowTerminalRollbackProxyLogs.StdOut + "`n" + $factoryWorkflowTerminalRollbackProxyLogs.StdErr) -match 'UNKNOWN_COMMIT_PROXY_LISTENING') {
        $factoryWorkflowTerminalRollbackProxyReady = $true
        break
      }
      Start-Sleep -Milliseconds 250
    }
    if (-not $factoryWorkflowTerminalRollbackProxyReady) { throw 'factory Workflow terminal ROLLBACK proxy did not become ready' }

    $factoryWorkflowTerminalResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 180 `
      -AllowedExitCodes (0..255) -Arguments (
        @('run','--rm','--pull=never','--name',$goConsumption) + $labels + @(
          '--network',$network,'--read-only','--cap-drop','ALL',
          '--security-opt','no-new-privileges','--pids-limit','256',
          '--memory','1536m','--memory-swap','1536m','--cpus','3',
          '--tmpfs','/tmp:rw,exec,nosuid,nodev,size=536870912',
          '--mount',"type=bind,src=$root,dst=/workspace,readonly",'--workdir','/workspace',
          '--mount',$moduleReadMount,
          '--user','65532:65532','-e','CGO_ENABLED=1','-e','GOFLAGS=-mod=readonly',
          '-e','GOTOOLCHAIN=local','-e','GOMODCACHE=/gomod','-e','GOCACHE=/tmp/go-build','-e','HOME=/tmp/home',
          '-e',"W2CPAY_WITNESS_WORKFLOW_AUTHORITY_PG_V2_ADMIN_DSN=$adminDSN",
          '-e',"W2CPAY_WITNESS_WORKFLOW_AUTHORITY_PG_V2_RUNTIME_DSN=$workflowRuntimeDSN",
          '-e',"W2CPAY_WITNESS_ADMISSION_PG_V2_RUNTIME_DSN=$admissionRuntimeDSN",
          '-e',"W2CPAY_WITNESS_DISPATCH_FENCE_PG_V2_CONSUMER_DSN=$consumerDSN",
          '-e',"W2CPAY_WITNESS_CONSUMPTION_ASSEMBLY_PG_V2_WORKFLOW_TERMINAL_ROLLBACK_PROXY_DSN=$factoryWorkflowTerminalRollbackProxyDSN",
          '-e','W2CPAY_WITNESS_CONSUMPTION_ASSEMBLY_PG_V2_WORKFLOW_TERMINAL_ROLLBACK_ACK_LOSS_READY=1',
          $goImage,'sh','-euc','mkdir -p /tmp/home /tmp/go-build; go test -v -count=1 -timeout=120s ./internal/finalityanchorwitnessconsumptionassemblypgv2 -run ^TestRealPGThreePoolFactoryKeepsExactWorkflowReceiptAcrossTerminalRollbackAckLossV2$'
        )
      ) -Context 'prove exact factory Workflow terminal result across ROLLBACK ACK-loss'
    if ($factoryWorkflowTerminalResult.ExitCode -ne 0) {
      throw "real factory Workflow terminal ROLLBACK ACK-loss integration failed: $(Get-BoundedTail ($factoryWorkflowTerminalResult.StdErr + "`n" + $factoryWorkflowTerminalResult.StdOut))"
    }
    [void]$script:outputs.Add($factoryWorkflowTerminalResult.StdOut.Trim())
    $factoryWorkflowTerminalRollbackProxyWait = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 20 -AllowedExitCodes @(0,1) `
      -Arguments @('wait',$factoryWorkflowTerminalRollbackProxy) -Context 'wait for factory Workflow terminal ROLLBACK proxy proof'
    $factoryWorkflowTerminalRollbackProxyLogs = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 15 -AllowedExitCodes @(0,1) `
      -Arguments @('logs','--tail','100',$factoryWorkflowTerminalRollbackProxy) -Context 'read factory Workflow terminal ROLLBACK proxy proof'
    $factoryWorkflowTerminalRollbackProxyProof = $factoryWorkflowTerminalRollbackProxyLogs.StdOut + "`n" + $factoryWorkflowTerminalRollbackProxyLogs.StdErr
    if ($factoryWorkflowTerminalRollbackProxyWait.ExitCode -ne 0 -or $factoryWorkflowTerminalRollbackProxyWait.StdOut.Trim() -ne '0' -or
        $factoryWorkflowTerminalRollbackProxyProof -notmatch 'ROLLBACK_EXECUTION_OBSERVED protocol=(?:simple|extended)' -or
        $factoryWorkflowTerminalRollbackProxyProof -notmatch 'UPSTREAM_OUTCOME rollback command_complete=true error_response=false ready_idle=true' -or
        $factoryWorkflowTerminalRollbackProxyProof -notmatch 'SUPPRESSED_ROLLBACK_ACK outcome=rollback') {
      throw "factory Workflow terminal ROLLBACK proxy omitted exact rollback proof: $(Get-BoundedTail $factoryWorkflowTerminalRollbackProxyProof 12000)"
    }
    [void]$script:outputs.Add('FINALITY_ANCHOR_WITNESS_CONSUMPTION_ASSEMBLY_PG_V2_REAL_FACTORY_WORKFLOW_TERMINAL_ROLLBACK_ACK_SUPPRESSION_OK|1')

    Reset-WitnessAuthorityDatabaseForFreshFactory -DockerExecutable $run.DockerExecutable `
      -Postgres $postgres -Password $password -Database $database

    $factoryFenceTerminalSetupResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 180 `
      -AllowedExitCodes (0..255) -Arguments (
        @('run','--rm','--pull=never','--name',$goConsumption) + $labels + @(
          '--network',$network,'--read-only','--cap-drop','ALL',
          '--security-opt','no-new-privileges','--pids-limit','256',
          '--memory','1536m','--memory-swap','1536m','--cpus','3',
          '--tmpfs','/tmp:rw,exec,nosuid,nodev,size=536870912',
          '--mount',"type=bind,src=$root,dst=/workspace,readonly",'--workdir','/workspace',
          '--mount',$moduleReadMount,
          '--user','65532:65532','-e','CGO_ENABLED=1','-e','GOFLAGS=-mod=readonly',
          '-e','GOTOOLCHAIN=local','-e','GOMODCACHE=/gomod','-e','GOCACHE=/tmp/go-build','-e','HOME=/tmp/home',
          '-e',"W2CPAY_WITNESS_ADMISSION_PG_V2_ADMIN_DSN=$adminDSN",
          '-e',"W2CPAY_WITNESS_ADMISSION_PG_V2_MUTATOR_DSN=$exactMutatorDSN",
          '-e',"W2CPAY_WITNESS_ADMISSION_PG_V2_RUNTIME_DSN=$admissionRuntimeDSN",
          '-e','W2CPAY_WITNESS_ADMISSION_PG_V2_REAL_READY=1',
          $goImage,'sh','-euc','mkdir -p /tmp/home /tmp/go-build; go test -v -count=1 -timeout=120s ./internal/finalityanchorwitnessadmissionpgv2 -run ^TestRealPGCanonicalEngineAdmissionV2$'
        )
      ) -Context 'create independent Admission facts for factory Fence terminal ROLLBACK ACK-loss evidence'
    if ($factoryFenceTerminalSetupResult.ExitCode -ne 0) {
      throw "factory Fence terminal ROLLBACK ACK-loss setup failed: $(Get-BoundedTail ($factoryFenceTerminalSetupResult.StdErr + "`n" + $factoryFenceTerminalSetupResult.StdOut))"
    }

    $factoryFenceTerminalArmedResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 120 `
      -AllowedExitCodes (0..255) -Arguments (
        @('run','--rm','--pull=never','--name',$goConsumption) + $labels + @(
          '--network',$network,'--read-only','--cap-drop','ALL',
          '--security-opt','no-new-privileges','--pids-limit','256',
          '--memory','1536m','--memory-swap','1536m','--cpus','3',
          '--tmpfs','/tmp:rw,exec,nosuid,nodev,size=536870912',
          '--mount',"type=bind,src=$root,dst=/workspace,readonly",'--workdir','/workspace',
          '--mount',$moduleReadMount,
          '--user','65532:65532','-e','CGO_ENABLED=1','-e','GOFLAGS=-mod=readonly',
          '-e','GOTOOLCHAIN=local','-e','GOMODCACHE=/gomod','-e','GOCACHE=/tmp/go-build','-e','HOME=/tmp/home',
          '-e',"W2CPAY_WITNESS_DISPATCH_FENCE_PG_V2_ADMIN_DSN=$adminDSN",
          '-e','W2CPAY_WITNESS_DISPATCH_FENCE_PG_V2_FACTORY_ARM_READY=1',
          $goImage,'sh','-euc','mkdir -p /tmp/home /tmp/go-build; go test -v -count=1 -timeout=90s ./internal/finalityanchorwitnessdispatchfencepgv2 -run ^TestRealPGAdmissionSeedsExactArmedFenceForFactoryV2$'
        )
      ) -Context 'seed independent ARMED fence for factory Fence terminal ROLLBACK ACK-loss evidence'
    if ($factoryFenceTerminalArmedResult.ExitCode -ne 0) {
      throw "factory Fence terminal ROLLBACK ACK-loss ARMED setup failed: $(Get-BoundedTail ($factoryFenceTerminalArmedResult.StdErr + "`n" + $factoryFenceTerminalArmedResult.StdOut))"
    }

    $factoryFenceTerminalRollbackProxyDSN = "postgres://w2cpay_fa_witness_dispatch_fence_pg_v2_consumer_a:candidate-fence-consumer-a-only@$factoryFenceTerminalRollbackProxy`:15432/$database`?sslmode=disable"
    Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 60 -Arguments (
      @('run','-d','--pull=never','--name',$factoryFenceTerminalRollbackProxy) + $labels + @(
        '--network',$network,'--read-only','--cap-drop','ALL','--security-opt','no-new-privileges',
        '--pids-limit','128','--memory','512m','--memory-swap','512m','--cpus','1',
        '--tmpfs','/tmp:rw,exec,nosuid,nodev,size=536870912',
        '--mount',"type=bind,src=$root,dst=/workspace,readonly",'--workdir','/workspace',
        '--mount',$moduleReadMount,'--user','65532:65532',
        '-e','CGO_ENABLED=0','-e','GOFLAGS=-mod=readonly','-e','GOTOOLCHAIN=local',
        '-e','GOMODCACHE=/gomod','-e','GOCACHE=/tmp/go-build','-e','HOME=/tmp/home',
        '-e',"W2CPAY_WITNESS_INTENT_PG_V2_UNKNOWN_COMMIT_PROXY_UPSTREAM=${postgres}:5432",
        '-e','W2CPAY_WITNESS_INTENT_PG_V2_UNKNOWN_COMMIT_PROXY_LISTEN=:15432',
        '-e','W2CPAY_WITNESS_INTENT_PG_V2_UNKNOWN_COMMIT_PROXY_COMMAND=rollback',
        '-e','W2CPAY_WITNESS_INTENT_PG_V2_UNKNOWN_COMMIT_PROXY_OUTCOME=rollback',
        $goImage,'sh','-euc',$proxyCommand
      )
    ) -Context 'start independent factory Fence terminal ROLLBACK acknowledgement proxy' | Out-Null
    $factoryFenceTerminalRollbackProxyReady = $false
    foreach ($attempt in 1..120) {
      $factoryFenceTerminalRollbackProxyLogs = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 10 -AllowedExitCodes @(0,1) `
        -Arguments @('logs','--tail','40',$factoryFenceTerminalRollbackProxy) -Context 'probe factory Fence terminal ROLLBACK proxy readiness'
      if (($factoryFenceTerminalRollbackProxyLogs.StdOut + "`n" + $factoryFenceTerminalRollbackProxyLogs.StdErr) -match 'UNKNOWN_COMMIT_PROXY_LISTENING') {
        $factoryFenceTerminalRollbackProxyReady = $true
        break
      }
      Start-Sleep -Milliseconds 250
    }
    if (-not $factoryFenceTerminalRollbackProxyReady) { throw 'factory Fence terminal ROLLBACK proxy did not become ready' }

    $factoryFenceTerminalResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 180 `
      -AllowedExitCodes (0..255) -Arguments (
        @('run','--rm','--pull=never','--name',$goConsumption) + $labels + @(
          '--network',$network,'--read-only','--cap-drop','ALL',
          '--security-opt','no-new-privileges','--pids-limit','256',
          '--memory','1536m','--memory-swap','1536m','--cpus','3',
          '--tmpfs','/tmp:rw,exec,nosuid,nodev,size=536870912',
          '--mount',"type=bind,src=$root,dst=/workspace,readonly",'--workdir','/workspace',
          '--mount',$moduleReadMount,
          '--user','65532:65532','-e','CGO_ENABLED=1','-e','GOFLAGS=-mod=readonly',
          '-e','GOTOOLCHAIN=local','-e','GOMODCACHE=/gomod','-e','GOCACHE=/tmp/go-build','-e','HOME=/tmp/home',
          '-e',"W2CPAY_WITNESS_WORKFLOW_AUTHORITY_PG_V2_ADMIN_DSN=$adminDSN",
          '-e',"W2CPAY_WITNESS_WORKFLOW_AUTHORITY_PG_V2_RUNTIME_DSN=$workflowRuntimeDSN",
          '-e',"W2CPAY_WITNESS_ADMISSION_PG_V2_RUNTIME_DSN=$admissionRuntimeDSN",
          '-e',"W2CPAY_WITNESS_DISPATCH_FENCE_PG_V2_CONSUMER_DSN=$consumerDSN",
          '-e',"W2CPAY_WITNESS_CONSUMPTION_ASSEMBLY_PG_V2_FENCE_TERMINAL_ROLLBACK_PROXY_DSN=$factoryFenceTerminalRollbackProxyDSN",
          '-e','W2CPAY_WITNESS_CONSUMPTION_ASSEMBLY_PG_V2_FENCE_TERMINAL_ROLLBACK_ACK_LOSS_READY=1',
          $goImage,'sh','-euc','mkdir -p /tmp/home /tmp/go-build; go test -v -count=1 -timeout=120s ./internal/finalityanchorwitnessconsumptionassemblypgv2 -run ^TestRealPGThreePoolFactoryKeepsExactFenceAcrossTerminalRollbackAckLossV2$'
        )
      ) -Context 'prove exact factory Fence terminal result across ROLLBACK ACK-loss'
    if ($factoryFenceTerminalResult.ExitCode -ne 0) {
      throw "real factory Fence terminal ROLLBACK ACK-loss integration failed: $(Get-BoundedTail ($factoryFenceTerminalResult.StdErr + "`n" + $factoryFenceTerminalResult.StdOut))"
    }
    [void]$script:outputs.Add($factoryFenceTerminalResult.StdOut.Trim())
    $factoryFenceTerminalRollbackProxyWait = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 20 -AllowedExitCodes @(0,1) `
      -Arguments @('wait',$factoryFenceTerminalRollbackProxy) -Context 'wait for factory Fence terminal ROLLBACK proxy proof'
    $factoryFenceTerminalRollbackProxyLogs = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 15 -AllowedExitCodes @(0,1) `
      -Arguments @('logs','--tail','100',$factoryFenceTerminalRollbackProxy) -Context 'read factory Fence terminal ROLLBACK proxy proof'
    $factoryFenceTerminalRollbackProxyProof = $factoryFenceTerminalRollbackProxyLogs.StdOut + "`n" + $factoryFenceTerminalRollbackProxyLogs.StdErr
    if ($factoryFenceTerminalRollbackProxyWait.ExitCode -ne 0 -or $factoryFenceTerminalRollbackProxyWait.StdOut.Trim() -ne '0' -or
        $factoryFenceTerminalRollbackProxyProof -notmatch 'ROLLBACK_EXECUTION_OBSERVED protocol=(?:simple|extended)' -or
        $factoryFenceTerminalRollbackProxyProof -notmatch 'UPSTREAM_OUTCOME rollback command_complete=true error_response=false ready_idle=true' -or
        $factoryFenceTerminalRollbackProxyProof -notmatch 'SUPPRESSED_ROLLBACK_ACK outcome=rollback') {
      throw "factory Fence terminal ROLLBACK proxy omitted exact rollback proof: $(Get-BoundedTail $factoryFenceTerminalRollbackProxyProof 12000)"
    }
    [void]$script:outputs.Add('FINALITY_ANCHOR_WITNESS_CONSUMPTION_ASSEMBLY_PG_V2_REAL_FACTORY_FENCE_TERMINAL_ROLLBACK_ACK_SUPPRESSION_OK|1')
  } catch {
    $failure = $_
    foreach ($proxy in @($consumptionProxy,$consumptionRollbackProxy,$admissionProxy,$admissionRollbackProxy,$workflowProxy,$factoryFenceProxy,$factoryWorkflowProxy,$factoryAdmissionProxy,$factoryAdmissionResolveOnlyProxy,$factoryFenceRollbackProxy,$factoryWorkflowRollbackProxy,$factoryWorkflowTerminalRollbackProxy,$factoryFenceTerminalRollbackProxy)) {
      try {
        $proxyLogs = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 10 `
          -AllowedExitCodes (0..255) -Arguments @('logs','--tail','120',$proxy) `
          -Context "capture bounded $proxy diagnostics"
        [Console]::Error.WriteLine((Get-BoundedTail ($proxyLogs.StdErr + "`n" + $proxyLogs.StdOut) 12000))
      } catch {
        [Console]::Error.WriteLine("Proxy diagnostic capture failed for ${proxy}: $($_.Exception.Message)")
      }
    }
    if ($postgresStarted) {
      try {
        $logs = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 20 `
          -AllowedExitCodes (0..255) -Arguments @('logs','--tail','300',$postgres) `
          -Context 'capture bounded Witness dispatch fence PostgreSQL diagnostics'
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
  'FINALITY_ANCHOR_WITNESS_DISPATCH_FENCE_PG_V2_SQL_CONTRACT_OK\|1',
  'FINALITY_ANCHOR_WITNESS_DISPATCH_FENCE_PG_V2_REAL_ARMED_OK\|1',
  'FINALITY_ANCHOR_WITNESS_DISPATCH_FENCE_PG_V2_WRITER_BARRIER_OK\|1',
  'FINALITY_ANCHOR_WITNESS_DISPATCH_FENCE_PG_V2_LEGACY_ACL_OK\|1',
  'FINALITY_ANCHOR_WITNESS_DISPATCH_FENCE_PG_V2_DYNAMIC_ACL_OK\|1',
  'FINALITY_ANCHOR_WITNESS_DISPATCH_FENCE_PG_V2_ATOMIC_COVERAGE\|(?:8[0-9](?:\.[0-9]+)?|9[0-9](?:\.[0-9]+)?|100(?:\.0+)?)%',
  'FINALITY_ANCHOR_WITNESS_ADMISSION_PG_V2_SQL_CONTRACT_OK\|1',
  'FINALITY_ANCHOR_WITNESS_DISPATCH_FENCE_PG_V2_CONSUMPTION_ONLY_ACL_OK\|1',
  'FINALITY_ANCHOR_WITNESS_DISPATCH_FENCE_PG_V2_CONSUMER_DYNAMIC_ACL_OK\|1',
  'FINALITY_ANCHOR_WITNESS_ADMISSION_PG_V2_STORE_AUTHORITY_CONTRACT_OK\|1',
  'FINALITY_ANCHOR_WITNESS_ADMISSION_PG_V2_ATOMIC_JOIN_OK\|1',
  'FINALITY_ANCHOR_WITNESS_EXACT_PAID_PHYSICAL_CARRIER_CANDIDATE_A_SQL_CONTRACT_OK\|1',
  'FINALITY_ANCHOR_WITNESS_EXACT_PAID_CARRIER_A_PROPAGATION_PG_OK\|1',
  'FINALITY_ANCHOR_WITNESS_ADMISSION_PG_V2_REAL_ENGINE_OK\|1',
  'FINALITY_AUTHORITY_EXACT_PAID_OWNER_SOURCE_CARRIER_RAW_ABI_A2_PG16_OK\|1',
  'FINALITY_AUTHORITY_EXACT_PAID_ADMISSION_FENCE_RAW_ABI_A3_PG16_OK\|1',
  'FINALITY_ANCHOR_WITNESS_ADMISSION_PG_V2_WIRE_COMMIT_ACK_SUPPRESSION_OK\|1',
  'FINALITY_ANCHOR_WITNESS_ADMISSION_PG_V2_WIRE_ROLLBACK_ACK_SUPPRESSION_OK\|1',
  'FINALITY_ANCHOR_WITNESS_ADMISSION_PG_V2_STORE_PINNED_LOCAL_RETRY_OK\|1',
  'FINALITY_ANCHOR_WITNESS_ADMISSION_TO_FENCE_PG_V2_AUTHORITATIVE_ASSEMBLY_OK\|1',
  'FINALITY_ANCHOR_WITNESS_FENCE_PG_V2_CONSUMED_SQL_OK\|1',
  'FINALITY_ANCHOR_WITNESS_DISPATCH_FENCE_PG_V2_REAL_CONSUMPTION_OK\|1',
  'FINALITY_ANCHOR_WITNESS_DISPATCH_FENCE_PG_V2_CONSUMPTION_COMMIT_ACK_SUPPRESSION_OK\|1',
  'FINALITY_ANCHOR_WITNESS_DISPATCH_FENCE_PG_V2_CONSUMPTION_ROLLBACK_ACK_SUPPRESSION_OK\|1',
  'FINALITY_ANCHOR_WITNESS_DISPATCH_FENCE_PG_V2_CONSUMPTION_ADVERSARIAL_JOIN_OK\|1',
  'FINALITY_ANCHOR_WITNESS_DISPATCH_FENCE_PG_V2_100_CONSUMPTION_REPLAY_OK\|1',
  'FINALITY_ANCHOR_WITNESS_WORKFLOW_AUTHORITY_PG_V2_REAL_APPLIED_OK\|1',
  'FINALITY_ANCHOR_WITNESS_WORKFLOW_AUTHORITY_PG_V2_SEALED_ASSEMBLY_OK\|1',
  'FINALITY_ANCHOR_WITNESS_WORKFLOW_AUTHORITY_PG_V2_SEALED_FRESH_RESOLUTION_OK\|1',
  'FINALITY_ANCHOR_WITNESS_WORKFLOW_AUTHORITY_PG_V2_SQL_CONTRACT_OK\|1',
  'FINALITY_ANCHOR_WITNESS_WORKFLOW_AUTHORITY_PG_V2_DYNAMIC_ACL_OK\|1',
  'FINALITY_ANCHOR_WITNESS_WORKFLOW_AUTHORITY_PG_V2_DYNAMIC_OWNER_ACL_OK\|1',
  'FINALITY_ANCHOR_WITNESS_WORKFLOW_AUTHORITY_PG_V2_DYNAMIC_SCHEMA_ACL_OK\|1',
  'FINALITY_ANCHOR_WITNESS_WORKFLOW_AUTHORITY_PG_V2_DYNAMIC_FUNCTION_ACL_OK\|1',
  'FINALITY_ANCHOR_WITNESS_WORKFLOW_AUTHORITY_PG_V2_ADVERSARIAL_JOIN_OK\|1',
  'FINALITY_ANCHOR_WITNESS_WORKFLOW_AUTHORITY_PG_V2_PARTIAL_TERMINAL_OK\|1',
  'FINALITY_ANCHOR_WITNESS_WORKFLOW_AUTHORITY_PG_V2_TERMINAL_FAST_PATH_OK\|1',
  'FINALITY_ANCHOR_WITNESS_WORKFLOW_AUTHORITY_PG_V2_100_REPLAY_OK\|1',
  'FINALITY_ANCHOR_WITNESS_WORKFLOW_AUTHORITY_PG_V2_SEALED_100_REPLAY_OK\|1',
  'FINALITY_ANCHOR_WITNESS_WORKFLOW_AUTHORITY_PG_V2_WIRE_COMMIT_ACK_SUPPRESSION_OK\|1',
  'FINALITY_ANCHOR_WITNESS_CONSUMPTION_ASSEMBLY_PG_V2_REAL_FACTORY_REPLAY_OK\|1',
  'FINALITY_ANCHOR_WITNESS_ADMISSION_TO_FENCE_PG_V2_FACTORY_ARMED_OK\|1',
  'FINALITY_ANCHOR_WITNESS_CONSUMPTION_ASSEMBLY_PG_V2_REAL_FACTORY_FRESH_OK\|1',
  'FINALITY_ANCHOR_WITNESS_CONSUMPTION_ASSEMBLY_PG_V2_REAL_FACTORY_100_REPLAY_OK\|1',
  'FINALITY_ANCHOR_WITNESS_CONSUMPTION_ASSEMBLY_PG_V2_REAL_FACTORY_FENCE_COMMIT_ACK_LOSS_UNKNOWN_OK\|1',
  'FINALITY_ANCHOR_WITNESS_CONSUMPTION_ASSEMBLY_PG_V2_REAL_FACTORY_FENCE_COMMIT_ACK_LOSS_FRESH_RESOLUTION_OK\|1',
  'FINALITY_ANCHOR_WITNESS_CONSUMPTION_ASSEMBLY_PG_V2_REAL_FACTORY_FENCE_COMMIT_ACK_SUPPRESSION_OK\|1',
  'FINALITY_ANCHOR_WITNESS_CONSUMPTION_ASSEMBLY_PG_V2_REAL_FACTORY_WORKFLOW_COMMIT_ACK_LOSS_UNKNOWN_OK\|1',
  'FINALITY_ANCHOR_WITNESS_CONSUMPTION_ASSEMBLY_PG_V2_REAL_FACTORY_WORKFLOW_COMMIT_ACK_LOSS_FRESH_RESOLUTION_OK\|1',
  'FINALITY_ANCHOR_WITNESS_CONSUMPTION_ASSEMBLY_PG_V2_REAL_FACTORY_WORKFLOW_COMMIT_ACK_SUPPRESSION_OK\|1',
  'FINALITY_ANCHOR_WITNESS_CONSUMPTION_ASSEMBLY_PG_V2_REAL_FACTORY_ADMISSION_POSITIVE_ROLLBACK_ACK_LOSS_APPLIED_OK\|1',
  'FINALITY_ANCHOR_WITNESS_CONSUMPTION_ASSEMBLY_PG_V2_REAL_FACTORY_ADMISSION_POSITIVE_ROLLBACK_ACK_LOSS_FRESH_REPLAY_OK\|1',
  'FINALITY_ANCHOR_WITNESS_CONSUMPTION_ASSEMBLY_PG_V2_REAL_FACTORY_ADMISSION_POSITIVE_ROLLBACK_ACK_SUPPRESSION_OK\|1',
  'FINALITY_ANCHOR_WITNESS_ADMISSION_PG_V2_FACTORY_RESOLVE_ONLY_READY_OK\|1',
  'FINALITY_ANCHOR_WITNESS_CONSUMPTION_ASSEMBLY_PG_V2_REAL_FACTORY_ADMISSION_RESOLVE_ONLY_ROLLBACK_ACK_LOSS_UNKNOWN_OK\|1',
  'FINALITY_ANCHOR_WITNESS_CONSUMPTION_ASSEMBLY_PG_V2_REAL_FACTORY_ADMISSION_RESOLVE_ONLY_ROLLBACK_ACK_SUPPRESSION_OK\|1',
  'FINALITY_ANCHOR_WITNESS_CONSUMPTION_ASSEMBLY_PG_V2_REAL_FACTORY_FENCE_COMMIT_ROLLBACK_ACK_LOSS_UNKNOWN_OK\|1',
  'FINALITY_ANCHOR_WITNESS_CONSUMPTION_ASSEMBLY_PG_V2_REAL_FACTORY_FENCE_COMMIT_ROLLBACK_ACK_LOSS_FRESH_RESOLUTION_OK\|1',
  'FINALITY_ANCHOR_WITNESS_CONSUMPTION_ASSEMBLY_PG_V2_REAL_FACTORY_FENCE_COMMIT_ROLLBACK_ACK_SUPPRESSION_OK\|1',
  'FINALITY_ANCHOR_WITNESS_CONSUMPTION_ASSEMBLY_PG_V2_REAL_FACTORY_WORKFLOW_COMMIT_ROLLBACK_ACK_LOSS_UNKNOWN_OK\|1',
  'FINALITY_ANCHOR_WITNESS_CONSUMPTION_ASSEMBLY_PG_V2_REAL_FACTORY_WORKFLOW_COMMIT_ROLLBACK_ACK_LOSS_FRESH_RESOLUTION_OK\|1',
  'FINALITY_ANCHOR_WITNESS_CONSUMPTION_ASSEMBLY_PG_V2_REAL_FACTORY_WORKFLOW_COMMIT_ROLLBACK_ACK_SUPPRESSION_OK\|1',
  'FINALITY_ANCHOR_WITNESS_CONSUMPTION_ASSEMBLY_PG_V2_REAL_FACTORY_WORKFLOW_TERMINAL_ROLLBACK_ACK_LOSS_EXACT_OK\|1',
  'FINALITY_ANCHOR_WITNESS_CONSUMPTION_ASSEMBLY_PG_V2_REAL_FACTORY_WORKFLOW_TERMINAL_ROLLBACK_ACK_LOSS_FRESH_REPLAY_OK\|1',
  'FINALITY_ANCHOR_WITNESS_CONSUMPTION_ASSEMBLY_PG_V2_REAL_FACTORY_WORKFLOW_TERMINAL_ROLLBACK_ACK_SUPPRESSION_OK\|1',
  'FINALITY_ANCHOR_WITNESS_CONSUMPTION_ASSEMBLY_PG_V2_REAL_FACTORY_FENCE_TERMINAL_ROLLBACK_ACK_LOSS_EXACT_OK\|1',
  'FINALITY_ANCHOR_WITNESS_CONSUMPTION_ASSEMBLY_PG_V2_REAL_FACTORY_FENCE_TERMINAL_ROLLBACK_ACK_LOSS_FRESH_REPLAY_OK\|1',
  'FINALITY_ANCHOR_WITNESS_CONSUMPTION_ASSEMBLY_PG_V2_REAL_FACTORY_FENCE_TERMINAL_ROLLBACK_ACK_SUPPRESSION_OK\|1'
)) {
  if ($combined -notmatch $marker) {
    throw "Witness dispatch fence pg V2 evidence marker is missing: $marker"
  }
}
Write-Output $combined
Write-Host "W2CPAY_TEST_RUN_ID=$($script:runId)"
Write-Host 'DOCKER_RESIDUE=0'
Write-Host 'H1_FINALITY_ANCHOR_WITNESS_DISPATCH_FENCE_PG_V2_CANDIDATE_OK|1'
Write-Host 'H1_DISPATCH_FENCE_DYNAMIC_ACL_CANDIDATE_OK|1'
Write-Host 'H1_POSTGRESQL_HA_FENCE=ABSENT'
Write-Host 'H1_ARBITRARY_RUNTIME_SQL_ONE_SHOT=ABSENT'
Write-Host 'H1_ARBITRARY_RUNTIME_SQL_ONE_SHOT_BROKER_CANDIDATE_OK|1'
Write-Host 'H1_HSM_BROKER_COMPOSITION_CANDIDATE_OK|1'
Write-Host 'H1_HSM_BROKER_HTTP_BOUNDARY_CANDIDATE_OK|1'
Write-Host 'H1_HSM_BROKER_MTLS_AUTHORITY_CANDIDATE_OK|1'
Write-Host 'H1_HSM_BROKER_SERVER_LIFECYCLE_CANDIDATE_OK|1'
Write-Host 'H1_CREDENTIAL_ROTATION_WRITER=ABSENT'
Write-Host 'H1_AUTHORITATIVE_CONSUMPTION_JOIN=ABSENT'
Write-Host 'H1_AUTHORITATIVE_CONSUMPTION_JOIN_CANDIDATE_OK|1'
Write-Host 'H1_CONSUMPTION_COMMIT_ACK_LOSS_CANDIDATE_OK|1'
Write-Host 'H1_CONSUMPTION_COMMIT_ROLLBACK_CANDIDATE_OK|1'
Write-Host 'H1_CONSUMPTION_ADVERSARIAL_JOIN_CANDIDATE_OK|1'
Write-Host 'H1_ADMISSION_COMMIT_ACK_LOSS_CANDIDATE_OK|1'
Write-Host 'H1_ADMISSION_ROLLBACK_ACK_LOSS_CANDIDATE_OK|1'
Write-Host 'H1_FINALITY_ANCHOR_WITNESS_ADMISSION_STORE_PINNED_LOCAL_RETRY_CANDIDATE_OK|1'
Write-Host 'H1_WORKFLOW_COMMIT_ACK_LOSS_CANDIDATE_OK|1'
Write-Host 'H1_WORKFLOW_SEALED_FRESH_RESOLUTION_CANDIDATE_OK|1'
Write-Host 'H1_WORKFLOW_DYNAMIC_ACL_CANDIDATE_OK|1'
Write-Host 'H1_WORKFLOW_DYNAMIC_OWNER_ACL_CANDIDATE_OK|1'
Write-Host 'H1_WORKFLOW_DYNAMIC_SCHEMA_ACL_CANDIDATE_OK|1'
Write-Host 'H1_WORKFLOW_DYNAMIC_FUNCTION_ACL_CANDIDATE_OK|1'
Write-Host 'H1_WORKFLOW_ADVERSARIAL_JOIN_CANDIDATE_OK|1'
Write-Host 'H1_WORKFLOW_PARTIAL_TERMINAL_CANDIDATE_OK|1'
Write-Host 'H1_WORKFLOW_100_CONCURRENT_REPLAY_CANDIDATE_OK|1'
Write-Host 'H1_WORKFLOW_SEALED_100_CONCURRENT_REPLAY_CANDIDATE_OK|1'
Write-Host 'H1_FINALITY_AUTHORITY_PRODUCTION_ACTIVATION_REVIEW_OK|1'
Write-Host 'H1_FINALITY_AUTHORITY_ACTIVATION_TOPOLOGY_DECISION_OK|1'
Write-Host 'H1_FINALITY_AUTHORITY_EXACT_PAID_BINDING_DECISION_OK|1'
Write-Host 'H1_FINALITY_AUTHORITY_EXACT_PAID_PAYLOAD_WRITER_ABI_OK|1'
Write-Host 'H1_FINALITY_AUTHORITY_EXACT_PAID_RECEIPT_ABI_OK|1'
Write-Host 'H1_FINALITY_AUTHORITY_EXACT_PAID_ALLOCATION_CODEC_OK|1'
Write-Host 'H1_FINALITY_AUTHORITY_EXACT_PAID_INVOICE_CODEC_OK|1'
Write-Host 'H1_FINALITY_AUTHORITY_EXACT_PAID_HISTORY_CODEC_OK|1'
Write-Host 'H1_FINALITY_AUTHORITY_EXACT_PAID_OUTBOX_CODEC_OK|1'
Write-Host 'H1_FINALITY_AUTHORITY_EXACT_PAID_HOLD_CODEC_OK|1'
Write-Host 'H1_FINALITY_AUTHORITY_EXACT_PAID_GENERATION_PLAN_OK|1'
Write-Host 'H1_FINALITY_AUTHORITY_EXACT_PAID_EFFECT_LOCATOR_ABI_OK|1'
Write-Host 'H1_FINALITY_AUTHORITY_EXACT_PAID_PROTECTED_EFFECT_ENVELOPE_ABI_OK|1'
Write-Host 'H1_FINALITY_AUTHORITY_EXACT_PAID_DURABLE_CARRIER_REQUIREMENTS_OK|1'
Write-Host 'H1_FINALITY_AUTHORITY_EXACT_PAID_SEALED_AUTHORITY_MAPPER_OK|1'
Write-Host 'H1_FINALITY_AUTHORITY_EXACT_PAID_SEALED_EFFECT_INVOICE_MAPPER_OK|1'
Write-Host 'H1_FINALITY_AUTHORITY_EXACT_PAID_REPLAY_CONFORMANCE_OK|1'
Write-Host 'H1_FINALITY_AUTHORITY_EXACT_PAID_LOCKED_FACTS_TRACE_OK|1'
Write-Host 'H1_FINALITY_AUTHORITY_EXACT_PAID_REPLAY_LOCKED_FACTS_TRACE_OK|1'
Write-Host 'H1_FINALITY_AUTHORITY_EXACT_PAID_PG_ROW_ABI_LOADER_REQUIREMENTS_OK|1'
Write-Host 'H1_FINALITY_AUTHORITY_EXACT_PAID_SURFACE_AND_RAW_ACTIVATION_GUARD_OK|1'
Write-Host 'H1_FINALITY_AUTHORITY_EXACT_PAID_PHYSICAL_CARRIER_CANDIDATE_A_OK|1'
Write-Host 'H1_FINALITY_AUTHORITY_EXACT_PAID_CARRIER_A_PROPAGATION_PG_OK|1'
Write-Host 'H1_FINALITY_AUTHORITY_EXACT_PAID_OWNER_ONLY_PROVISIONER_REQUIREMENTS_OK|1'
Write-Host 'H1_FINALITY_AUTHORITY_EXACT_PAID_OWNER_DERIVED_ENVELOPE_SOURCE_REQUIREMENTS_OK|1'
Write-Host 'H1_FINALITY_AUTHORITY_EXACT_PAID_MECHANICS_SOURCE_A1_CANDIDATE_OK|1'
Write-Host 'H1_FINALITY_AUTHORITY_EXACT_PAID_MECHANICS_SOURCE_A1_CONFORMANCE_OK|1'
Write-Host 'H1_FINALITY_AUTHORITY_EXACT_PAID_MECHANICS_SOURCE_A1_FRESH_REPLAY_PARITY_OK|1'
Write-Host 'H1_FINALITY_AUTHORITY_EXACT_PAID_OWNER_DERIVED_SOURCE_A1_STATE_MACHINE_CANDIDATE_OK|1'
Write-Host 'H1_FINALITY_AUTHORITY_EXACT_PAID_OWNER_ONLY_PROVISIONER_A1_STATE_MACHINE_CANDIDATE_OK|1'
Write-Host 'H1_FINALITY_AUTHORITY_EXACT_PAID_OWNER_SOURCE_CARRIER_RAW_ABI_A2_CANDIDATE_OK|1'
Write-Host 'H1_FINALITY_AUTHORITY_EXACT_PAID_ADMISSION_FENCE_RAW_ABI_A3_CANDIDATE_OK|1'
Write-Host 'H1_FINALITY_AUTHORITY_EXACT_PAID_SQL_SOURCE_CUTOVER_REQUIREMENTS_OK|1'
Write-Host 'H1_FINALITY_AUTHORITY_THREE_POOL_COORDINATOR_CANDIDATE_OK|1'
Write-Host 'H1_FINALITY_AUTHORITY_THREE_POOL_REAL_PG_CANDIDATE_OK|1'
Write-Host 'H1_FINALITY_AUTHORITY_THREE_POOL_REAL_PG_FRESH_CANDIDATE_OK|1'
Write-Host 'H1_FINALITY_AUTHORITY_THREE_POOL_FACTORY_FENCE_ACK_LOSS_CANDIDATE_OK|1'
Write-Host 'H1_FINALITY_AUTHORITY_THREE_POOL_FACTORY_WORKFLOW_ACK_LOSS_CANDIDATE_OK|1'
Write-Host 'H1_FINALITY_AUTHORITY_THREE_POOL_FACTORY_ADMISSION_POSITIVE_ROLLBACK_ACK_LOSS_CANDIDATE_OK|1'
Write-Host 'H1_FINALITY_AUTHORITY_THREE_POOL_FACTORY_ADMISSION_RESOLVE_ONLY_ROLLBACK_ACK_LOSS_CANDIDATE_OK|1'
Write-Host 'H1_FINALITY_AUTHORITY_THREE_POOL_FACTORY_FENCE_COMMIT_ROLLBACK_CANDIDATE_OK|1'
Write-Host 'H1_FINALITY_AUTHORITY_THREE_POOL_FACTORY_WORKFLOW_COMMIT_ROLLBACK_CANDIDATE_OK|1'
Write-Host 'H1_FINALITY_AUTHORITY_THREE_POOL_FACTORY_WORKFLOW_TERMINAL_ROLLBACK_ACK_LOSS_CANDIDATE_OK|1'
Write-Host 'H1_FINALITY_AUTHORITY_THREE_POOL_FACTORY_FENCE_TERMINAL_ROLLBACK_ACK_LOSS_CANDIDATE_OK|1'
Write-Host 'H1_FINALITY_ANCHOR_WITNESS_FENCE_CONSUMPTION_ONLY_RUNTIME_CANDIDATE_OK|1'
Write-Host 'H1_FINALITY_ANCHOR_WITNESS_FENCE_CONSUMER_DYNAMIC_ACL_CANDIDATE_OK|1'
Write-Host 'H1_RESTORE_REENABLE_PROTOCOL=ABSENT'
Write-Host 'H1_PRODUCTION_WORKFLOW_AUTHORITY=ABSENT'
Write-Host 'H1_STATUS=OPEN'
Write-Host 'SCHEMA_MAX=54'
