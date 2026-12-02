$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

if ($env:W2CPAY_RUN_SCHEMA56_EXTERNAL_AUTHORIZATION_CREDENTIAL_TEST -ne
    'I_UNDERSTAND_THIS_USES_A_DISPOSABLE_POSTGRESQL_CLUSTER') {
  throw 'explicit disposable PostgreSQL credential-test opt-in required'
}

$root = (Resolve-Path (Join-Path $PSScriptRoot '..\..\..')).Path
Import-Module (Join-Path $root 'tests\docker\W2CPayDockerTestLifecycle.psd1') -Force

$postgresImage = 'postgres@sha256:42b8b8b29c8a4e933d88943e5b03001a78794905cf786e6e7634e9f2abd5a0d3'
$run = New-W2CTestRun -NamePrefix 'w2cpay-s56-auth-cred'
$labels = @(Get-W2CPayDockerTestLabelArguments -Run $run)
$network = New-W2CPayDockerTestResourceName -Run $run -Component 'net'
$volume = New-W2CPayDockerTestResourceName -Run $run -Component 'pgdata'
$postgres = New-W2CPayDockerTestResourceName -Run $run -Component 'pg16'
$database = 'schema56_external_authorization'
$adminPassword = 'Admin.' + [Guid]::NewGuid().ToString('N')
$oldIssuer = 'Issuer.old.' + [Guid]::NewGuid().ToString('N')
$oldConsumer = 'Consumer.old.' + [Guid]::NewGuid().ToString('N')
$oldAuditor = 'Auditor.old.' + [Guid]::NewGuid().ToString('N')
$newIssuer = 'Issuer.new.' + [Guid]::NewGuid().ToString('N')
$newConsumer = 'Consumer.new.' + [Guid]::NewGuid().ToString('N')
$newAuditor = 'Auditor.new.' + [Guid]::NewGuid().ToString('N')
$failedIssuer = 'Issuer.failed.' + [Guid]::NewGuid().ToString('N')
$failedConsumer = 'Consumer.failed.' + [Guid]::NewGuid().ToString('N')
$failedAuditor = 'Auditor.failed.' + [Guid]::NewGuid().ToString('N')
$postgresEnvFile = [IO.Path]::GetTempFileName()
$credentialEnvFile = [IO.Path]::GetTempFileName()
$runError = $null
$cleanupErrors = [Collections.Generic.List[string]]::new()
$diagnostics = ''
$probeCounter = 0

function Remove-W2CSecretFile {
  param([Parameter(Mandatory = $true)][string]$Path)
  if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return }
  $length = (Get-Item -LiteralPath $Path).Length
  [IO.File]::WriteAllBytes($Path, [byte[]]::new($length))
  Remove-Item -LiteralPath $Path -Force
}

function Set-CredentialEnvironmentFile {
  param(
    [Parameter(Mandatory = $true)][string]$Issuer,
    [Parameter(Mandatory = $true)][string]$Consumer,
    [Parameter(Mandatory = $true)][string]$Auditor
  )
  @(
    "PGPASSWORD=$adminPassword",
    "W2CPAY_SCHEMA56_AUTHORIZATION_ISSUER_PASSWORD=$Issuer",
    "W2CPAY_SCHEMA56_AUTHORIZATION_CONSUMER_PASSWORD=$Consumer",
    "W2CPAY_SCHEMA56_AUTHORIZATION_AUDITOR_PASSWORD=$Auditor"
  ) | Set-Content -LiteralPath $credentialEnvFile -Encoding ascii
}

function Invoke-AdminPsql {
  param(
    [Parameter(Mandatory = $true)][string[]]$PsqlArguments,
    [Parameter(Mandatory = $true)][string]$Context,
    [int[]]$AllowedExitCodes = @(0)
  )
  Invoke-W2CDocker -DockerExecutable $run.DockerExecutable `
    -AllowedExitCodes $AllowedExitCodes -TimeoutSeconds 120 -Arguments (@(
      'exec', '--env-file', $credentialEnvFile, $postgres,
      'psql', '-X', '-v', 'ON_ERROR_STOP=1', '-h', '127.0.0.1',
      '-U', 'postgres', '-d', $database
    ) + $PsqlArguments) -Context $Context
}

function Invoke-LoginProbe {
  param(
    [Parameter(Mandatory = $true)][string]$Role,
    [Parameter(Mandatory = $true)][string]$Password,
    [int[]]$AllowedExitCodes = @(0)
  )
  $script:probeCounter++
  $probeContainer = New-W2CPayDockerTestResourceName -Run $run `
    -Component ("psql-probe-{0}" -f $script:probeCounter)
  Invoke-W2CDocker -DockerExecutable $run.DockerExecutable `
    -AllowedExitCodes $AllowedExitCodes -TimeoutSeconds 30 -Arguments (@(
      'run', '--rm', '--name', $probeContainer
    ) + $labels + @(
      '--network', $network, '-e', "PGPASSWORD=$Password", $postgresImage,
      'psql', '-X', '-A', '-t', '-v', 'ON_ERROR_STOP=1',
      '-h', $postgres, '-U', $Role, '-d', $database,
      '-c', 'SELECT current_user'
    )) -Context "probe $Role"
}

try {
  @(
    "POSTGRES_DB=$database",
    'POSTGRES_USER=postgres',
    "POSTGRES_PASSWORD=$adminPassword",
    'POSTGRES_HOST_AUTH_METHOD=scram-sha-256'
  ) | Set-Content -LiteralPath $postgresEnvFile -Encoding ascii
  Set-CredentialEnvironmentFile -Issuer $oldIssuer -Consumer $oldConsumer `
    -Auditor $oldAuditor

  Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments (
    @('network', 'create') + $labels + @($network)
  ) -Context 'create external authorization credential network' | Out-Null
  Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments (
    @('volume', 'create') + $labels + @($volume)
  ) -Context 'create external authorization credential volume' | Out-Null
  Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 90 `
    -Arguments (@('run', '-d', '--name', $postgres) + $labels + @(
      '--network', $network,
      '--mount', "type=volume,src=$volume,dst=/var/lib/postgresql/data",
      '--env-file', $postgresEnvFile,
      $postgresImage
    )) -Context 'start disposable external authorization PostgreSQL' | Out-Null

  $ready = $false
  $consecutive = 0
  foreach ($attempt in 1..90) {
    $probe = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable `
      -AllowedExitCodes @(0, 1, 2) -TimeoutSeconds 10 -Arguments @(
        'exec', '--env-file', $credentialEnvFile, $postgres,
        'pg_isready', '-h', '127.0.0.1', '-U', 'postgres', '-d', $database
      ) -Context 'probe disposable external authorization PostgreSQL'
    if ($probe.ExitCode -eq 0) { $consecutive++ } else { $consecutive = 0 }
    if ($consecutive -ge 3) { $ready = $true; break }
    Start-Sleep -Seconds 1
  }
  if (-not $ready) { throw 'disposable PostgreSQL did not become ready' }

  foreach ($copy in @(
    @('db\provision-schema56-external-authorization.sql', '/tmp/base.sql'),
    @('db\provision-schema56-external-authorization-logins.sql', '/tmp/logins.sql'),
    @('tests\sql\035_schema56_external_authorization_login_security.sql', '/tmp/security.sql')
  )) {
    Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments @(
      'cp', (Join-Path $root $copy[0]), "${postgres}:$($copy[1])"
    ) -Context "copy $($copy[0])" | Out-Null
  }

  $base = Invoke-AdminPsql -PsqlArguments @('-f', '/tmp/base.sql') `
    -Context 'provision external authorization database'
  $first = Invoke-AdminPsql -PsqlArguments @('-f', '/tmp/logins.sql') `
    -Context 'provision initial external authorization credentials'
  $security = Invoke-AdminPsql -PsqlArguments @('-f', '/tmp/security.sql') `
    -Context 'verify external authorization credential security'

  foreach ($entry in @(
    @('w2cpay_schema56_authorization_issuer_login', $oldIssuer),
    @('w2cpay_schema56_authorization_consumer_login', $oldConsumer),
    @('w2cpay_schema56_authorization_auditor_login', $oldAuditor)
  )) {
    $probe = Invoke-LoginProbe -Role $entry[0] -Password $entry[1]
    if ($probe.StdOut.Trim() -ne $entry[0]) {
      throw "initial credential did not authenticate $($entry[0])"
    }
  }

  $wrongPassword = 'Wrong.' + [Guid]::NewGuid().ToString('N')
  $wrongProbe = Invoke-LoginProbe `
    -Role 'w2cpay_schema56_authorization_issuer_login' `
    -Password $wrongPassword -AllowedExitCodes (0..255)
  if ($wrongProbe.ExitCode -eq 0) {
    throw 'disposable PostgreSQL accepted an incorrect password'
  }
  $wrongPassword = $null

  $oldVerifier = Invoke-AdminPsql -PsqlArguments @(
    '-A', '-t', '-c',
    "SELECT md5(string_agg(a.rolname||':'||a.rolpassword,'|' ORDER BY a.rolname)) FROM pg_authid a WHERE a.rolname LIKE 'w2cpay_schema56_authorization_%_login'"
  ) -Context 'fingerprint initial SCRAM verifiers'

  $liveRoles = @(
    @('w2cpay_schema56_authorization_issuer_login', $oldIssuer, 's56-old-issuer'),
    @('w2cpay_schema56_authorization_consumer_login', $oldConsumer, 's56-old-consumer'),
    @('w2cpay_schema56_authorization_auditor_login', $oldAuditor, 's56-old-auditor')
  )
  foreach ($entry in $liveRoles) {
    Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments @(
      'exec', '-d', '-e', "PGPASSWORD=$($entry[1])", '-e', "PGAPPNAME=$($entry[2])",
      $postgres, 'psql', '-X', '-v', 'ON_ERROR_STOP=1', '-h', '127.0.0.1',
      '-U', $entry[0], '-d', $database, '-c', 'SELECT pg_sleep(300)'
    ) -Context "start old session $($entry[0])" | Out-Null
  }

  $sessionsReady = $false
  foreach ($attempt in 1..30) {
    $sessionCount = Invoke-AdminPsql -PsqlArguments @(
      '-A', '-t', '-c',
      "SELECT count(*) FROM pg_stat_activity WHERE application_name LIKE 's56-old-%'"
    ) -Context 'observe old credential sessions'
    if ($sessionCount.StdOut.Trim() -eq '3') { $sessionsReady = $true; break }
    Start-Sleep -Milliseconds 250
  }
  if (-not $sessionsReady) { throw 'old credential sessions did not become observable' }

  Set-CredentialEnvironmentFile -Issuer $newIssuer -Consumer $newConsumer `
    -Auditor $newAuditor
  $rotation = Invoke-AdminPsql -PsqlArguments @('-f', '/tmp/logins.sql') `
    -Context 'rotate external authorization credentials'

  $newVerifier = Invoke-AdminPsql -PsqlArguments @(
    '-A', '-t', '-c',
    "SELECT md5(string_agg(a.rolname||':'||a.rolpassword,'|' ORDER BY a.rolname)) FROM pg_authid a WHERE a.rolname LIKE 'w2cpay_schema56_authorization_%_login'"
  ) -Context 'fingerprint rotated SCRAM verifiers'
  if ($newVerifier.StdOut.Trim() -eq $oldVerifier.StdOut.Trim()) {
    throw 'credential rotation did not change the SCRAM verifier set'
  }

  $remaining = Invoke-AdminPsql -PsqlArguments @(
    '-A', '-t', '-c',
    "SELECT count(*) FROM pg_stat_activity WHERE application_name LIKE 's56-old-%'"
  ) -Context 'verify old sessions terminated'
  if ($remaining.StdOut.Trim() -ne '0') {
    throw 'credential rotation left an old authorized session alive'
  }

  foreach ($entry in @(
    @('w2cpay_schema56_authorization_issuer_login', $oldIssuer),
    @('w2cpay_schema56_authorization_consumer_login', $oldConsumer),
    @('w2cpay_schema56_authorization_auditor_login', $oldAuditor)
  )) {
    $probe = Invoke-LoginProbe -Role $entry[0] -Password $entry[1] `
      -AllowedExitCodes (0..255)
    if ($probe.ExitCode -eq 0) {
      throw "old credential still authenticates $($entry[0])"
    }
  }

  foreach ($entry in @(
    @('w2cpay_schema56_authorization_issuer_login', $newIssuer),
    @('w2cpay_schema56_authorization_consumer_login', $newConsumer),
    @('w2cpay_schema56_authorization_auditor_login', $newAuditor)
  )) {
    $probe = Invoke-LoginProbe -Role $entry[0] -Password $entry[1]
    if ($probe.StdOut.Trim() -ne $entry[0]) {
      throw "rotated credential did not authenticate $($entry[0])"
    }
  }

  $posture = Invoke-AdminPsql -PsqlArguments @(
    '-A', '-t', '-c',
    "SELECT count(*)||'|'||count(DISTINCT a.rolpassword) FROM pg_roles r JOIN pg_authid a ON a.oid=r.oid WHERE r.rolname LIKE 'w2cpay_schema56_authorization_%_login' AND r.rolcanlogin AND a.rolpassword LIKE 'SCRAM-SHA-256$%'"
  ) -Context 'verify rotated SCRAM posture'
  if ($posture.StdOut.Trim() -ne '3|3') {
    throw 'rotated external authorization SCRAM posture is not exact'
  }

  Invoke-AdminPsql -PsqlArguments @(
    '-c',
    'CREATE TABLE public.schema56_login_activation_failure_probe(id integer); ALTER TABLE public.schema56_login_activation_failure_probe OWNER TO w2cpay_schema56_authorization_issuer_login'
  ) -Context 'install activation-failure ownership drift' | Out-Null
  Set-CredentialEnvironmentFile -Issuer $failedIssuer -Consumer $failedConsumer `
    -Auditor $failedAuditor
  $failedActivation = Invoke-AdminPsql -PsqlArguments @('-f', '/tmp/logins.sql') `
    -AllowedExitCodes (0..255) -Context 'exercise fail-closed activation refusal'
  if ($failedActivation.ExitCode -eq 0) {
    throw 'credential activation unexpectedly accepted LOGIN ownership drift'
  }

  $fenced = Invoke-AdminPsql -PsqlArguments @(
    '-A', '-t', '-c',
    "WITH login_posture AS (SELECT count(*) AS n FROM pg_roles r JOIN pg_authid a ON a.oid=r.oid WHERE r.rolname LIKE 'w2cpay_schema56_authorization_%_login' AND NOT r.rolcanlogin AND a.rolpassword IS NULL), managed AS (SELECT oid FROM pg_roles WHERE rolname LIKE 'w2cpay_schema56_%'), edges AS (SELECT count(*) AS n FROM pg_auth_members m WHERE m.roleid IN (SELECT oid FROM managed) OR m.member IN (SELECT oid FROM managed) OR m.grantor IN (SELECT oid FROM managed)), capability_acl AS (SELECT count(*) AS n FROM (VALUES ('w2cpay_schema56_authorization_issuer'),('w2cpay_schema56_authorization_consumer'),('w2cpay_schema56_authorization_auditor')) r(name) WHERE has_schema_privilege(r.name,'w2cpay_schema56_control','USAGE')) SELECT login_posture.n||'|'||edges.n||'|'||capability_acl.n FROM login_posture,edges,capability_acl"
  ) -Context 'verify durable fail-closed phase F'
  if ($fenced.StdOut.Trim() -ne '3|0|0') {
    throw 'failed activation did not preserve the durable phase-F fence'
  }

  foreach ($entry in @(
    @('w2cpay_schema56_authorization_issuer_login', $newIssuer),
    @('w2cpay_schema56_authorization_consumer_login', $newConsumer),
    @('w2cpay_schema56_authorization_auditor_login', $newAuditor)
  )) {
    $probe = Invoke-LoginProbe -Role $entry[0] -Password $entry[1] `
      -AllowedExitCodes (0..255)
    if ($probe.ExitCode -eq 0) {
      throw "pre-failure credential survived the durable fence for $($entry[0])"
    }
  }

  Write-Output $base.StdOut.Trim()
  Write-Output $first.StdOut.Trim()
  Write-Output $security.StdOut.Trim()
  Write-Output $rotation.StdOut.Trim()
  Write-Output 'SCHEMA56_EXTERNAL_AUTHORIZATION_CREDENTIAL_ROTATION_PG16_OK|OLD_SESSIONS_TERMINATED=3|OLD_PASSWORDS_REFUSED=3|NEW_PASSWORDS_ACCEPTED=3|SCRAM_DISTINCT=3|ACTIVATION_FAILURE_FENCED=1'
}
catch {
  $runError = $_
  try {
    $logs = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable `
      -AllowedExitCodes @(0, 1) -TimeoutSeconds 20 -Arguments @(
        'logs', '--tail', '300', $postgres
      ) -Context 'capture external authorization credential diagnostics'
    $diagnostics = ($logs.StdOut + "`n" + $logs.StdErr).Trim()
  } catch {}
}
finally {
  try {
    Remove-W2CTestRunResources -Run $run
    Assert-NoW2CTestRunResidue -Run $run
  } catch {
    [void]$cleanupErrors.Add($_.Exception.Message)
  }
  foreach ($secretFile in @($postgresEnvFile, $credentialEnvFile)) {
    try { Remove-W2CSecretFile -Path $secretFile } catch {
      [void]$cleanupErrors.Add($_.Exception.Message)
    }
  }
  $adminPassword = $oldIssuer = $oldConsumer = $oldAuditor = $null
  $newIssuer = $newConsumer = $newAuditor = $null
  $failedIssuer = $failedConsumer = $failedAuditor = $null
}

if ($null -ne $runError -and $diagnostics) {
  if ($diagnostics.Length -gt 16000) {
    $diagnostics = $diagnostics.Substring($diagnostics.Length - 16000)
  }
  [Console]::Error.WriteLine($diagnostics)
}
if ($null -ne $runError -and $cleanupErrors.Count -ne 0) {
  throw "credential test failed: $($runError.Exception.Message); cleanup failed: $($cleanupErrors -join '; ')"
}
if ($null -ne $runError) { throw $runError }
if ($cleanupErrors.Count -ne 0) {
  throw "credential test cleanup failed: $($cleanupErrors -join '; ')"
}
