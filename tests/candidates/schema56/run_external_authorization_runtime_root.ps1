$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

if ($env:W2CPAY_RUN_SCHEMA56_EXTERNAL_AUTHORIZATION_RUNTIME_ROOT_TEST -ne
    'I_UNDERSTAND_THIS_USES_A_DISPOSABLE_POSTGRESQL_CLUSTER') {
  throw 'explicit disposable PostgreSQL runtime-root test opt-in required'
}

$root = (Resolve-Path (Join-Path $PSScriptRoot '..\..\..')).Path
Import-Module (Join-Path $root 'tests\docker\W2CPayDockerTestLifecycle.psd1') -Force

$postgresImage = 'postgres@sha256:42b8b8b29c8a4e933d88943e5b03001a78794905cf786e6e7634e9f2abd5a0d3'
$goImage = 'golang@sha256:1ecb7edf62a0408027bd5729dfd6b1b8766e578e8df93995b225dfd0944eb651'
$run = New-W2CTestRun -NamePrefix 'w2cpay-s56-auth-runtime'
$labels = @(Get-W2CPayDockerTestLabelArguments -Run $run)
$network = New-W2CPayDockerTestResourceName -Run $run -Component 'net'
$pgVolume = New-W2CPayDockerTestResourceName -Run $run -Component 'pgdata'
$secretVolume = New-W2CPayDockerTestResourceName -Run $run -Component 'runtime-secrets'
$postgres = New-W2CPayDockerTestResourceName -Run $run -Component 'pg16'
$secretHelper = New-W2CPayDockerTestResourceName -Run $run -Component 'secret-copy'
$goTest = New-W2CPayDockerTestResourceName -Run $run -Component 'go126'
$database = 'schema56_external_authorization'
$adminPassword = 'Admin.' + [Guid]::NewGuid().ToString('N')
$issuerPassword = 'Issuer.runtime.' + [Guid]::NewGuid().ToString('N')
$consumerPassword = 'Consumer.runtime.' + [Guid]::NewGuid().ToString('N')
$auditorPassword = 'Auditor.runtime.' + [Guid]::NewGuid().ToString('N')
$targetPassword = 'Target.runtime.' + [Guid]::NewGuid().ToString('N')
$tempBase = [IO.Path]::GetFullPath([IO.Path]::GetTempPath())
$tempDirectory = Join-Path $tempBase ('w2cpay-s56-runtime-' + $run.RunId)
$postgresEnvFile = Join-Path $tempDirectory 'postgres.env'
$credentialEnvFile = Join-Path $tempDirectory 'credential.env'
$runtimeEnvFile = Join-Path $tempDirectory 'runtime.env'
$serverKey = Join-Path $tempDirectory 'server.key'
$serverCertificate = Join-Path $tempDirectory 'server.crt'
$authorizationURLFile = Join-Path $tempDirectory 'authorization-url'
$consumerDigestFile = Join-Path $tempDirectory 'consumer-sha256'
$authorityDigestFile = Join-Path $tempDirectory 'authority-sha256'
$runError = $null
$cleanupErrors = [Collections.Generic.List[string]]::new()
$diagnostics = ''
$authorizationURL = $null
$encodedPassword = $null
$encodedTargetPassword = $null

function Get-W2CSHA256Text {
  param([Parameter(Mandatory = $true)][string]$Value)
  $bytes = [Text.Encoding]::UTF8.GetBytes($Value)
  try {
    $hash = [Security.Cryptography.SHA256]::HashData($bytes)
    return ([Convert]::ToHexString($hash)).ToLowerInvariant()
  } finally {
    [Array]::Clear($bytes, 0, $bytes.Length)
  }
}

function Invoke-AdminPsql {
  param(
    [Parameter(Mandatory = $true)][string[]]$PsqlArguments,
    [Parameter(Mandatory = $true)][string]$Context
  )
  Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 120 `
    -Arguments (@(
      'exec', '--env-file', $credentialEnvFile, $postgres,
      'psql', '-X', '-v', 'ON_ERROR_STOP=1', '-h', '127.0.0.1',
      '-U', 'postgres', '-d', $database
    ) + $PsqlArguments) -Context $Context
}

function Wait-W2CPostgresReady {
  $consecutive = 0
  foreach ($attempt in 1..90) {
    $probe = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable `
      -AllowedExitCodes @(0, 1, 2) -TimeoutSeconds 10 -Arguments @(
        'exec', '--env-file', $credentialEnvFile, $postgres,
        'pg_isready', '-h', '127.0.0.1', '-U', 'postgres', '-d', $database
      ) -Context 'probe disposable runtime-root PostgreSQL'
    if ($probe.ExitCode -eq 0) { $consecutive++ } else { $consecutive = 0 }
    if ($consecutive -ge 3) { return }
    Start-Sleep -Seconds 1
  }
  throw 'disposable runtime-root PostgreSQL did not become ready'
}

function Remove-W2CRuntimeTempDirectory {
  if (-not (Test-Path -LiteralPath $tempDirectory)) { return }
  $resolved = [IO.Path]::GetFullPath($tempDirectory)
  if (-not $resolved.StartsWith($tempBase, [StringComparison]::OrdinalIgnoreCase) -or
      -not ([IO.Path]::GetFileName($resolved)).StartsWith('w2cpay-s56-runtime-', [StringComparison]::Ordinal)) {
    throw 'refusing unsafe runtime-root temporary-directory cleanup'
  }
  Get-ChildItem -LiteralPath $resolved -File -ErrorAction SilentlyContinue |
    ForEach-Object {
      $length = $_.Length
      if ($length -gt 0) {
        [IO.File]::WriteAllBytes($_.FullName, [byte[]]::new($length))
      }
    }
  Remove-Item -LiteralPath $resolved -Recurse -Force
}

try {
  New-Item -ItemType Directory -Path $tempDirectory | Out-Null
  @(
    "POSTGRES_DB=$database",
    'POSTGRES_USER=postgres',
    "POSTGRES_PASSWORD=$adminPassword",
    'POSTGRES_HOST_AUTH_METHOD=scram-sha-256'
  ) | Set-Content -LiteralPath $postgresEnvFile -Encoding ascii
  @(
    "PGPASSWORD=$adminPassword",
    "W2CPAY_SCHEMA56_AUTHORIZATION_ISSUER_PASSWORD=$issuerPassword",
    "W2CPAY_SCHEMA56_AUTHORIZATION_CONSUMER_PASSWORD=$consumerPassword",
    "W2CPAY_SCHEMA56_AUTHORIZATION_AUDITOR_PASSWORD=$auditorPassword"
  ) | Set-Content -LiteralPath $credentialEnvFile -Encoding ascii

  $openssl = (Get-Command openssl -ErrorAction Stop).Source
  $opensslConfig = Join-Path (Split-Path (Split-Path $openssl -Parent) -Parent) 'ssl\openssl.cnf'
  if (-not (Test-Path -LiteralPath $opensslConfig -PathType Leaf)) {
    throw "OpenSSL configuration was not found beside $openssl"
  }
  $opensslOutput = & $openssl req -x509 -newkey rsa:2048 -nodes -sha256 -days 1 `
    -config $opensslConfig `
    -subj "/CN=$postgres" -addext "subjectAltName=DNS:$postgres" `
    -keyout $serverKey -out $serverCertificate 2>&1
  if ($LASTEXITCODE -ne 0) {
    if ($opensslOutput) { [Console]::Error.WriteLine(($opensslOutput -join [Environment]::NewLine)) }
    throw 'could not generate disposable PostgreSQL TLS certificate'
  }

  Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments (
    @('network', 'create') + $labels + @($network)
  ) -Context 'create runtime-root test network' | Out-Null
  foreach ($volume in @($pgVolume, $secretVolume)) {
    Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments (
      @('volume', 'create') + $labels + @($volume)
    ) -Context "create runtime-root test volume $volume" | Out-Null
  }
  Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 90 `
    -Arguments (@('run', '-d', '--name', $postgres) + $labels + @(
      '--network', $network,
      '--mount', "type=volume,src=$pgVolume,dst=/var/lib/postgresql/data",
      '--env-file', $postgresEnvFile,
      $postgresImage
    )) -Context 'start disposable runtime-root PostgreSQL' | Out-Null
  Wait-W2CPostgresReady

  Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments @(
    'cp', $serverCertificate, "${postgres}:/var/lib/postgresql/data/server.crt"
  ) -Context 'copy disposable PostgreSQL TLS certificate' | Out-Null
  Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments @(
    'cp', $serverKey, "${postgres}:/var/lib/postgresql/data/server.key"
  ) -Context 'copy disposable PostgreSQL TLS key' | Out-Null
  Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments @(
    'exec', '-u', '0', $postgres, 'sh', '-ceu',
    'chown postgres:postgres /var/lib/postgresql/data/server.crt /var/lib/postgresql/data/server.key; chmod 600 /var/lib/postgresql/data/server.key; chmod 644 /var/lib/postgresql/data/server.crt'
  ) -Context 'secure disposable PostgreSQL TLS files' | Out-Null
  foreach ($setting in @(
    "ALTER SYSTEM SET ssl='on'",
    "ALTER SYSTEM SET ssl_cert_file='server.crt'",
    "ALTER SYSTEM SET ssl_key_file='server.key'"
  )) {
    Invoke-AdminPsql -PsqlArguments @('-c', $setting) `
      -Context 'configure disposable PostgreSQL TLS' | Out-Null
  }
  Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 90 `
    -Arguments @('restart', $postgres) -Context 'restart disposable PostgreSQL with TLS' | Out-Null
  Wait-W2CPostgresReady

  foreach ($copy in @(
    @('db\provision-schema56-external-authorization.sql', '/tmp/base.sql'),
    @('db\provision-schema56-external-authorization-logins.sql', '/tmp/logins.sql')
  )) {
    Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments @(
      'cp', (Join-Path $root $copy[0]), "${postgres}:$($copy[1])"
    ) -Context "copy $($copy[0])" | Out-Null
  }
  Invoke-AdminPsql -PsqlArguments @('-f', '/tmp/base.sql') `
    -Context 'provision runtime-root external authorization database' | Out-Null
  Invoke-AdminPsql -PsqlArguments @('-f', '/tmp/logins.sql') `
    -Context 'provision runtime-root external authorization credentials' | Out-Null

  $consumerDigest = Get-W2CSHA256Text 'runtime-consumer-principal'
  $authorityDigest = Get-W2CSHA256Text 'runtime-external-authority'
  Copy-Item -LiteralPath $serverCertificate -Destination (Join-Path $tempDirectory 'ca.crt')
  $encodedPassword = [Uri]::EscapeDataString($consumerPassword)
  $authorizationURL = "postgres://w2cpay_schema56_authorization_consumer_login:${encodedPassword}@${postgres}:5432/${database}?sslmode=verify-full&sslrootcert=/run/secrets/ca.crt&connect_timeout=5&target_session_attrs=read-write"
  Set-Content -LiteralPath $authorizationURLFile -Value $authorizationURL -Encoding ascii
  Set-Content -LiteralPath $consumerDigestFile -Value $consumerDigest -Encoding ascii
  Set-Content -LiteralPath $authorityDigestFile -Value $authorityDigest -Encoding ascii

  Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 60 `
    -Arguments (@('run', '--rm', '--name', $secretHelper) + $labels + @(
      '--network', 'none',
      '--mount', "type=bind,src=$tempDirectory,dst=/input,readonly",
      '--mount', "type=volume,src=$secretVolume,dst=/run/secrets",
      $postgresImage, 'sh', '-ceu',
      'cp /input/ca.crt /run/secrets/ca.crt; cp /input/authorization-url /run/secrets/schema56_external_authorization_database_url; cp /input/consumer-sha256 /run/secrets/schema56_external_authorization_consumer_principal_sha256; cp /input/authority-sha256 /run/secrets/schema56_external_authority_sha256; chmod 600 /run/secrets/*'
    )) -Context 'prepare owner-only runtime-root secret volume' | Out-Null

  $encodedTargetPassword = [Uri]::EscapeDataString($targetPassword)
  @(
    'W2CPAY_SCHEMA56_EXTERNAL_AUTHORIZATION_RUNTIME_DATABASE_URL_FILE=/run/secrets/schema56_external_authorization_database_url',
    'W2CPAY_SCHEMA56_EXTERNAL_AUTHORIZATION_CONSUMER_PRINCIPAL_SHA256_FILE=/run/secrets/schema56_external_authorization_consumer_principal_sha256',
    'W2CPAY_SCHEMA56_EXTERNAL_AUTHORITY_SHA256_FILE=/run/secrets/schema56_external_authority_sha256',
    "W2CPAY_SCHEMA56_TARGET_DATABASE_URL=postgres://w2cpay_migrator_login:${encodedTargetPassword}@target-primary:5432/w2cpay?sslmode=verify-full"
  ) | Set-Content -LiteralPath $runtimeEnvFile -Encoding ascii

  $testResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable `
    -TimeoutSeconds 600 -AllowedExitCodes (0..255) -Arguments (
      @('run', '--rm', '--name', $goTest) + $labels + @(
        '--network', $network,
        '--mount', "type=bind,src=$root,dst=/workspace,readonly",
        '--mount', "type=volume,src=$secretVolume,dst=/run/secrets,readonly",
        '--env-file', $runtimeEnvFile,
        '--workdir', '/workspace',
        '--tmpfs', '/tmp:rw,exec,nosuid,nodev,size=2147483648',
        '-e', 'CGO_ENABLED=1', '-e', 'GOTOOLCHAIN=local',
        '-e', 'GOCACHE=/tmp/go-build', '-e', 'GOMODCACHE=/tmp/gomod',
        '-e', 'HOME=/tmp/home',
        $goImage, 'go', 'test', '-race', '-count=1',
        './internal/platform/migration', '-run',
        '^TestSchema56PostgresExternalAdminPlaneRuntimeRootPG16$', '-v'
      )
    ) -Context 'run external authorization runtime-root PG16 TLS integration'
  if ($testResult.ExitCode -ne 0) {
    if ($testResult.StdOut) { [Console]::Error.WriteLine($testResult.StdOut.Trim()) }
    if ($testResult.StdErr) { [Console]::Error.WriteLine($testResult.StdErr.Trim()) }
    throw 'external authorization runtime-root PG16 TLS integration failed'
  }
  Write-Output $testResult.StdOut.Trim()
  if ($testResult.StdErr) { [Console]::Error.Write($testResult.StdErr) }
  Write-Output 'SCHEMA56_EXTERNAL_AUTHORIZATION_RUNTIME_ROOT_PG16_OK|FIXED_SECRET_MAPPING=1|PG_ENV_CLEAN=1|TLS_VERIFY_FULL=1|CONSUMER_LOGIN=1|EXTERNAL_ENDPOINT_SEPARATE=1|ROOT_SHA_BOUND=1|POOL_MAX=1|CLOSE_IDEMPOTENT=1'
}
catch {
  $runError = $_
  try {
    $logs = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable `
      -AllowedExitCodes @(0, 1) -TimeoutSeconds 20 -Arguments @(
        'logs', '--tail', '300', $postgres
      ) -Context 'capture runtime-root PostgreSQL diagnostics'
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
  try { Remove-W2CRuntimeTempDirectory } catch {
    [void]$cleanupErrors.Add($_.Exception.Message)
  }
  $adminPassword = $issuerPassword = $consumerPassword = $auditorPassword = $null
  $targetPassword = $authorizationURL = $encodedPassword = $encodedTargetPassword = $null
}

if ($null -ne $runError -and $diagnostics) {
  if ($diagnostics.Length -gt 16000) {
    $diagnostics = $diagnostics.Substring($diagnostics.Length - 16000)
  }
  [Console]::Error.WriteLine($diagnostics)
}
if ($null -ne $runError -and $cleanupErrors.Count -ne 0) {
  throw "runtime-root test failed: $($runError.Exception.Message); cleanup failed: $($cleanupErrors -join '; ')"
}
if ($null -ne $runError) { throw $runError }
if ($cleanupErrors.Count -ne 0) {
  throw "runtime-root test cleanup failed: $($cleanupErrors -join '; ')"
}
