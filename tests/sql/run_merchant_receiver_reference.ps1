[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

if ($env:W2CPAY_RUN_MERCHANT_RECEIVER_REFERENCE -ne
    'I_UNDERSTAND_THIS_CREATES_AND_DESTROYS_ONE_DISPOSABLE_PG16_CONTAINER') {
  throw 'explicit disposable merchant receiver test opt-in required'
}

$root = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
Import-Module (Join-Path $root 'tests\docker\W2CPayDockerTestLifecycle.psd1') -Force

$script:receiverRunId = ''
$script:receiverOutput = ''

Invoke-W2CPayDockerTestScope -NamePrefix 'w2cpay-receiver' -Body {
  param($run)

  $script:receiverRunId = $run.RunId
  $labels = @(Get-W2CPayDockerTestLabelArguments -Run $run)
  $network = New-W2CPayDockerTestResourceName -Run $run -Component 'net'
  $volume = New-W2CPayDockerTestResourceName -Run $run -Component 'pgdata'
  $postgres = New-W2CPayDockerTestResourceName -Run $run -Component 'pg16'
  $password = 'fixture-' + $run.RunId.Substring(0, 16)

  Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments (
    @('network', 'create', '--internal') + $labels + @($network)
  ) -Context 'create disposable merchant receiver network' | Out-Null
  Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments (
    @('volume', 'create') + $labels + @($volume)
  ) -Context 'create disposable merchant receiver PostgreSQL volume' | Out-Null

  $started = $false
  try {
    Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 60 -Arguments (
      @('run', '-d', '--name', $postgres) + $labels + @(
        '--network', $network,
        '--mount', "type=bind,src=$root,dst=/workspace,readonly",
        '--mount', "type=volume,src=$volume,dst=/var/lib/postgresql/data",
        '-e', 'POSTGRES_DB=receiver_test',
        '-e', 'POSTGRES_USER=postgres',
        '-e', "POSTGRES_PASSWORD=$password",
        'postgres:16.14-alpine3.23'
      )
    ) -Context 'start disposable merchant receiver PostgreSQL' | Out-Null
    $started = $true

    $ready = $false
    foreach ($attempt in 1..80) {
      $probe = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 15 `
        -AllowedExitCodes @(0, 1, 2) -Arguments @(
          'exec', '-e', "PGPASSWORD=$password", $postgres,
          'pg_isready', '-h', '127.0.0.1', '-U', 'postgres', '-d', 'receiver_test'
        ) -Context 'probe disposable merchant receiver PostgreSQL'
      if ($probe.ExitCode -eq 0) {
        $ready = $true
        break
      }
      Start-Sleep -Milliseconds 250
    }
    if (-not $ready) { throw 'merchant receiver PostgreSQL did not become ready' }

    $result = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 60 `
      -AllowedExitCodes (0..255) -Arguments @(
        'exec', '-e', "PGPASSWORD=$password", '-w', '/workspace/tests/sql', $postgres,
        'psql', '-X', '-v', 'ON_ERROR_STOP=1', '-U', 'postgres', '-d', 'receiver_test',
        '-f', '041_merchant_receiver_reference.sql'
      ) -Context 'run merchant receiver PostgreSQL reference contract'
    if ($result.ExitCode -ne 0 -or
        $result.StdOut -notmatch '(?m)^SQL041 merchant webhook receiver reference: PASS\r?$') {
      $detail = ($result.StdErr + "`n" + $result.StdOut).Trim()
      if ($detail.Length -gt 8192) { $detail = $detail.Substring(0, 8192) }
      throw "merchant receiver reference contract failed: $detail"
    }
    $script:receiverOutput = $result.StdOut.Trim()
  }
  catch {
    $failure = $_
    $logs = ''
    if ($started) {
      try {
        $logResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 10 `
          -AllowedExitCodes @(0, 1) -Arguments @('logs', '--tail', '160', $postgres) `
          -Context 'capture merchant receiver PostgreSQL diagnostics'
        $logs = ($logResult.StdOut + "`n" + $logResult.StdErr).Replace($password, '[REDACTED]').Trim()
        if ($logs.Length -gt 12000) { $logs = $logs.Substring($logs.Length - 12000) }
      }
      catch {
        $logs = "diagnostic capture failed: $($_.Exception.Message)"
      }
    }
    throw "merchant receiver test failed: $($failure.Exception.Message); bounded_logs=$logs"
  }
  finally {
    $password = $null
  }
}

Write-Output $script:receiverOutput
Write-Output "RUN_ID=$script:receiverRunId"
Write-Output 'DOCKER_RESIDUE=0'
