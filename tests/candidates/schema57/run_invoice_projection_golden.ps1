[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

if ($env:W2CPAY_RUN_SCHEMA57_INVOICE_GOLDEN -ne
    'I_UNDERSTAND_THIS_CREATES_AND_DESTROYS_ONE_DISPOSABLE_PG16_CONTAINER') {
  throw 'explicit disposable Schema57 Invoice golden test opt-in required'
}

$root = (Resolve-Path (Join-Path $PSScriptRoot '..\..\..')).Path
Import-Module (Join-Path $root 'tests\docker\W2CPayDockerTestLifecycle.psd1') -Force

$script:invoiceRunId = ''
$script:invoiceOutput = ''

Invoke-W2CPayDockerTestScope -NamePrefix 'w2cpay-s57-invoice' -Body {
  param($run)

  $script:invoiceRunId = $run.RunId
  $labels = @(Get-W2CPayDockerTestLabelArguments -Run $run)
  $network = New-W2CPayDockerTestResourceName -Run $run -Component 'net'
  $volume = New-W2CPayDockerTestResourceName -Run $run -Component 'pgdata'
  $postgres = New-W2CPayDockerTestResourceName -Run $run -Component 'pg16'
  $password = 'fixture-' + $run.RunId.Substring(0, 16)
  $started = $false

  Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments (
    @('network', 'create', '--internal') + $labels + @($network)
  ) -Context 'create Schema57 Invoice golden network' | Out-Null
  Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments (
    @('volume', 'create') + $labels + @($volume)
  ) -Context 'create Schema57 Invoice golden PostgreSQL volume' | Out-Null

  try {
    Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 60 -Arguments (
      @('run', '-d', '--name', $postgres) + $labels + @(
        '--network', $network,
        '--mount', "type=bind,src=$root,dst=/workspace,readonly",
        '--mount', "type=volume,src=$volume,dst=/var/lib/postgresql/data",
        '-e', 'POSTGRES_DB=schema57_invoice_test',
        '-e', 'POSTGRES_USER=postgres',
        '-e', "POSTGRES_PASSWORD=$password",
        'postgres@sha256:42b8b8b29c8a4e933d88943e5b03001a78794905cf786e6e7634e9f2abd5a0d3'
      )
    ) -Context 'start Schema57 Invoice golden PostgreSQL' | Out-Null
    $started = $true

    $ready = $false
    foreach ($attempt in 1..80) {
      $probe = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 15 `
        -AllowedExitCodes @(0, 1, 2) -Arguments @(
          'exec', '-e', "PGPASSWORD=$password", $postgres,
          'pg_isready', '-h', '127.0.0.1', '-U', 'postgres', '-d', 'schema57_invoice_test'
        ) -Context 'probe Schema57 Invoice golden PostgreSQL'
      if ($probe.ExitCode -eq 0) {
        $ready = $true
        break
      }
      Start-Sleep -Milliseconds 250
    }
    if (-not $ready) { throw 'Schema57 Invoice golden PostgreSQL did not become ready' }

    $result = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 90 `
      -AllowedExitCodes (0..255) -Arguments @(
        'exec', '-e', "PGPASSWORD=$password", '-w', '/workspace/tests/candidates/schema57', $postgres,
        'psql', '-X', '-A', '-t', '-v', 'ON_ERROR_STOP=1', '-U', 'postgres',
        '-d', 'schema57_invoice_test', '-f', 'invoice_projection_golden.sql'
      ) -Context 'run Schema57 Invoice PostgreSQL golden'
    $output = $result.StdOut.Trim()
    $expected = @(
      '1|PENDING|7|651|60352de5174450ba6c8945191313b07b092136740ae77f13f0d8f481a5c600e8',
      '2|PAID|10|675|716489efd44be46740fd7610b6ef5389d7a9f92a14e178abab6389dbe84b392a',
      'TRANSACTION_STATE|UNMATCHED|ALLOCATED|1000000',
      'RECEIPT|3230|ce3f93aca7fff1dcec420542d4a451db754351130f856d2dfc781768176e882e',
      'ACK|outbox.v28.exact-paid|aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa|ce3f93aca7fff1dcec420542d4a451db754351130f856d2dfc781768176e882e',
      'WORKFLOW_REPLAY|APPLIED_EXACT|false|ce3f93aca7fff1dcec420542d4a451db754351130f856d2dfc781768176e882e',
      'INTENT_ENTRY|PINNED_NEW|EXACT_EXISTING',
      'INTENT_AUTHORITY|2|false|2',
      'DISPATCH_AUTHORITY|2|true|1|2',
      'FENCE_AUTHORITY|CONSUMED|2',
      'ADMISSION_AUTHORITY|1|1|1|1|1',
      'ADMISSION_ENTRY|EXACT_REPLAY|P2201|1|1|1',
      'ARM_ENTRY|NEW_ARMED|EXISTING_ARMED|P2101',
      'DISPATCH_ENTRY|writer.example:443|1|credential.writer.schema56.g1|1|2|P2001',
      'FENCE_ENTRY|CONSUMED|EXACT_REPLAY|P2101|1',
      'INTENT_OWNER_SOURCE|aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa|intent.schema56|false|2',
      'WORKFLOW_AUTHORITY_LOCK|dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd|intent.writer.schema56|outbox.writer.schema56|64|true',
      'WORKFLOW_LOCATOR|root.finality.primary|28000000-0000-7000-8000-000000000601|7|64|64|64',
      'WORKFLOW_RUNTIME_BINDING|true',
      'SCHEMA56_TYPES=3|3',
      'SCHEMA56_INTENT=6|6|12|14|14',
      'SCHEMA56_DISPATCH=4|4|6|4|4|1|1',
      'SCHEMA56_FENCE=2|2|2|5|5',
      'SCHEMA56_ADMISSION=6|6|10|5|5|1|1',
      'SCHEMA56_WORKFLOW=4|4|4',
      'RUNTIME_TABLE_PRIVILEGES=0',
      'WORKFLOW_OWNER_CROSS_TABLE_PRIVILEGES=0',
      'WORKFLOW_OWNER_CROSS_EXECUTE=4',
      'CATALOG=27|27|0',
      'RUNTIME_EXECUTE=0'
    )
    foreach ($line in $expected) {
      if ($result.ExitCode -ne 0 -or $output -notmatch "(?m)^$([regex]::Escape($line))`r?$") {
        throw "Schema57 Invoice golden lost expected line: $line; output=$output; stderr=$($result.StdErr.Trim())"
      }
    }
    $script:invoiceOutput = $output
  }
  catch {
    $failure = $_
    $logs = ''
    if ($started) {
      try {
        $logResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 10 `
          -AllowedExitCodes @(0, 1) -Arguments @('logs', '--tail', '160', $postgres) `
          -Context 'capture Schema57 Invoice PostgreSQL diagnostics'
        $logs = ($logResult.StdOut + "`n" + $logResult.StdErr).Replace($password, '[REDACTED]').Trim()
        if ($logs.Length -gt 12000) { $logs = $logs.Substring($logs.Length - 12000) }
      }
      catch {
        $logs = "diagnostic capture failed: $($_.Exception.Message)"
      }
    }
    throw "Schema57 Invoice golden failed: $($failure.Exception.Message); bounded_logs=$logs"
  }
  finally {
    $password = $null
  }
}

Write-Output $script:invoiceOutput
Write-Output "RUN_ID=$script:invoiceRunId"
Write-Output 'DOCKER_RESIDUE=0'
