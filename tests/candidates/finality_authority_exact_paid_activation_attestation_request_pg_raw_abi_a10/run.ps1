[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

if ($env:W2CPAY_RUN_EXACT_PAID_ACTIVATION_ATTESTATION_REQUEST_RAW_ABI_A10_CANDIDATE -ne
    'I_UNDERSTAND_THIS_CREATES_AND_DESTROYS_ONE_DISPOSABLE_SCHEMA54_ACTIVATION_ATTESTATION_REQUEST_PG16_FIXTURE') {
  throw 'explicit disposable exact-paid activation attestation/request A10 Schema54 candidate opt-in required'
}

$root = (Resolve-Path (Join-Path $PSScriptRoot '..\..\..')).Path
Import-Module (Join-Path $root 'tests\docker\W2CPayDockerTestLifecycle.psd1') -Force

$releaseSource = Get-Content -Raw -LiteralPath (Join-Path $root 'internal\platform\migration\migration.go')
if ($releaseSource -notmatch '(?m)^\s*ReleaseSchemaMax\s+uint\s*=\s*54\s*$') {
  throw 'compiled ReleaseSchemaMax is not exactly 54'
}
$migrations = @(Get-ChildItem (Join-Path $root 'migrations') -File -Filter '*.up.sql' |
  Where-Object { $_.Name -match '^(\d{6})_' -and [int]$Matches[1] -le 54 } |
  Sort-Object Name)
$versions = @($migrations | ForEach-Object { [int]$_.Name.Substring(0, 6) })
$missing = @(1..54 | Where-Object { $_ -notin $versions })
$duplicates = @($versions | Group-Object | Where-Object Count -ne 1)
if ($migrations.Count -ne 54 -or $missing.Count -ne 0 -or $duplicates.Count -ne 0) {
  throw 'exact historical Schema54 migration set is unavailable'
}

$postgresImage = 'postgres@sha256:42b8b8b29c8a4e933d88943e5b03001a78794905cf786e6e7634e9f2abd5a0d3'
$goImage = 'golang@sha256:1ecb7edf62a0408027bd5729dfd6b1b8766e578e8df93995b225dfd0944eb651'
$script:runId = ''
$script:output = ''

Invoke-W2CPayDockerTestScope -NamePrefix 'w2cpay-activation-a10' -Body {
  param($run)
  $script:runId = $run.RunId
  $labels = @(Get-W2CPayDockerTestLabelArguments -Run $run)
  $network = New-W2CPayDockerTestResourceName -Run $run -Component 'net'
  $pgVolume = New-W2CPayDockerTestResourceName -Run $run -Component 'pgdata'
  $moduleCache = New-W2CPayDockerTestResourceName -Run $run -Component 'gomod'
  $postgres = New-W2CPayDockerTestResourceName -Run $run -Component 'pg16'
  $goDownload = New-W2CPayDockerTestResourceName -Run $run -Component 'go-download'
  $goTest = New-W2CPayDockerTestResourceName -Run $run -Component 'go-test'
  $database = 'exact_paid_activation_a10'
  $password = 'fixture-' + $run.RunId.Substring(0, 16)
  $postgresStarted = $false
  try {
    Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments @('image','inspect',$postgresImage) `
      -Context 'verify pinned PostgreSQL exact-paid activation A10 image' | Out-Null
    Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments @('image','inspect',$goImage) `
      -Context 'verify pinned Go exact-paid activation A10 image' | Out-Null

    Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments (
      @('volume','create') + $labels + @($moduleCache)
    ) -Context 'create disposable exact-paid A10 Go module cache' | Out-Null
    $downloadCommand = @'
set -eu
mkdir -p /tmp/home /tmp/go-build
go mod download
go mod verify
'@
    $downloadResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 600 `
      -AllowedExitCodes (0..255) -Arguments (
        @('run','--rm','--pull=never','--name',$goDownload) + $labels + @(
          '--network','bridge','--read-only','--cap-drop','ALL',
          '--security-opt','no-new-privileges','--pids-limit','256',
          '--memory','1g','--memory-swap','1g','--cpus','2',
          '--tmpfs','/tmp:rw,exec,nosuid,nodev,size=536870912',
          '--mount',"type=bind,src=$root,dst=/workspace,readonly",'--workdir','/workspace',
          '--mount',"type=volume,src=$moduleCache,dst=/gomod",
          '-e','CGO_ENABLED=0','-e','GOFLAGS=-mod=readonly','-e','GOTOOLCHAIN=local',
          '-e','GOMODCACHE=/gomod','-e','GOCACHE=/tmp/go-build','-e','HOME=/tmp/home',
          $goImage,'sh','-euc',$downloadCommand
        )
      ) -Context 'preload disposable exact-paid A10 Go module cache'
    if ($downloadResult.ExitCode -ne 0) {
      throw "exact-paid A10 Go module preload failed: $($downloadResult.StdErr)`n$($downloadResult.StdOut)"
    }

    Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments (
      @('network','create','--internal') + $labels + @($network)
    ) -Context 'create exact-paid A10 internal test network' | Out-Null
    Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments (
      @('volume','create') + $labels + @($pgVolume)
    ) -Context 'create exact-paid A10 PostgreSQL data volume' | Out-Null
    Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 60 -Arguments (
      @('run','-d','--pull=never','--name',$postgres) + $labels + @(
        '--network',$network,
        '--mount',"type=bind,src=$root,dst=/workspace,readonly",
        '--mount',"type=volume,src=$pgVolume,dst=/var/lib/postgresql/data",
        '--pids-limit','256','--memory','1g','--memory-swap','1g','--cpus','2',
        '-e',"POSTGRES_DB=$database",'-e','POSTGRES_USER=postgres','-e',"POSTGRES_PASSWORD=$password",
        $postgresImage,'postgres','-c','synchronous_commit=on','-c','fsync=on','-c','full_page_writes=on'
      )
    ) -Context 'start disposable exact-paid A10 Schema54 PostgreSQL' | Out-Null
    $postgresStarted = $true

    $ready = $false
    foreach ($attempt in 1..240) {
      $probe = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 10 `
        -AllowedExitCodes @(0,1,2) -Arguments @(
          'exec','-e',"PGPASSWORD=$password",$postgres,'pg_isready',
          '-h','127.0.0.1','-U','postgres','-d',$database
        ) -Context 'probe exact-paid A10 PostgreSQL readiness'
      if ($probe.ExitCode -eq 0) { $ready = $true; break }
      Start-Sleep -Milliseconds 250
    }
    if (-not $ready) { throw 'exact-paid A10 PostgreSQL did not become ready' }

    $migrateCommand = @'
set -eu
export PGPASSWORD="$POSTGRES_PASSWORD"
psql -X -v ON_ERROR_STOP=1 -U postgres -d exact_paid_activation_a10 -c "CREATE TABLE public.schema_migrations(version bigint NOT NULL,dirty boolean NOT NULL);INSERT INTO public.schema_migrations VALUES(0,false);"
for file in /workspace/migrations/*.up.sql; do
  base="${file##*/}"
  version="${base%%_*}"
  if [ "$version" -gt 54 ]; then continue; fi
  psql -X -v ON_ERROR_STOP=1 -U postgres -d exact_paid_activation_a10 -f "$file"
  psql -X -v ON_ERROR_STOP=1 -U postgres -d exact_paid_activation_a10 -c "UPDATE public.schema_migrations SET version=$version,dirty=false"
done
cd /workspace/tests/sql
sed 's/^ROLLBACK;$/COMMIT;/' 069_authoritative_v3_promotion_fixture.sql | psql -X -v ON_ERROR_STOP=1 -U postgres -d exact_paid_activation_a10
'@
    $migrationResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 600 `
      -AllowedExitCodes (0..255) -Arguments @(
        'exec','-e',"POSTGRES_PASSWORD=$password",$postgres,'sh','-euc',$migrateCommand
      ) -Context 'apply Schema54 and legal activation/provenance fixture for A10'
    if ($migrationResult.ExitCode -ne 0) {
      throw "exact-paid A10 Schema54/activation fixture failed: $($migrationResult.StdErr)`n$($migrationResult.StdOut)"
    }
    $version = (Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -Arguments @(
      'exec','-e',"PGPASSWORD=$password",$postgres,'psql','-X','-A','-t','-v','ON_ERROR_STOP=1',
      '-U','postgres','-d',$database,'-c','SELECT version::text||''|''||dirty::text FROM public.schema_migrations'
    ) -Context 'verify exact-paid A10 Schema54 migration state').StdOut.Trim()
    if ($version -ne '54|false') { throw "unexpected exact-paid A10 migration state: $version" }

    $adminDSN = "postgres://postgres:$password@$postgres`:5432/$database`?sslmode=disable"
    $goCommand = @'
set -eu
mkdir -p /tmp/home /tmp/go-build
unformatted="$(gofmt -l internal/finalityanchorwitnessconsumptionassemblyv2/*.go)"
if [ -n "$unformatted" ]; then
  echo "gofmt required: $unformatted" >&2
  exit 1
fi
go test -v -race -count=1 -timeout=240s ./internal/finalityanchorwitnessconsumptionassemblyv2
'@
    $goResult = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 360 `
      -AllowedExitCodes (0..255) -Arguments (
        @('run','--rm','--pull=never','--name',$goTest) + $labels + @(
          '--network',$network,'--read-only','--cap-drop','ALL',
          '--security-opt','no-new-privileges','--pids-limit','256',
          '--memory','2g','--memory-swap','2g','--cpus','3',
          '--tmpfs','/tmp:rw,exec,nosuid,nodev,size=1073741824',
          '--mount',"type=bind,src=$root,dst=/workspace,readonly",'--workdir','/workspace',
          '--mount',"type=volume,src=$moduleCache,dst=/gomod,readonly",
          '-e','CGO_ENABLED=1','-e','GOFLAGS=-mod=readonly','-e','GOTOOLCHAIN=local',
          '-e','GOMODCACHE=/gomod','-e','GOCACHE=/tmp/go-build','-e','HOME=/tmp/home',
          '-e',"W2CPAY_EXACT_PAID_ACTIVATION_ATTESTATION_REQUEST_RAW_ABI_A10_ADMIN_DSN=$adminDSN",
          $goImage,'sh','-euc',$goCommand
        )
      ) -Context 'run exact-paid activation A10 static, race and real PG16 evidence'
    if ($goResult.ExitCode -ne 0) {
      throw "exact-paid activation A10 Go/PG16 proof failed: $($goResult.StdErr)`n$($goResult.StdOut)"
    }
    $script:output = $goResult.StdOut + "`n" + $goResult.StdErr
  } catch {
    $failure = $_
    if ($postgresStarted) {
      try {
        $logs = Invoke-W2CDocker -DockerExecutable $run.DockerExecutable -TimeoutSeconds 20 `
          -AllowedExitCodes (0..255) -Arguments @('logs','--tail','300',$postgres) `
          -Context 'capture bounded exact-paid A10 PostgreSQL diagnostics'
        [Console]::Error.WriteLine(($logs.StdErr + "`n" + $logs.StdOut))
      } catch {
        [Console]::Error.WriteLine("exact-paid A10 PostgreSQL diagnostic capture failed: $($_.Exception.Message)")
      }
    }
    throw $failure
  }
}

if ($script:output -notmatch 'FINALITY_AUTHORITY_EXACT_PAID_ACTIVATION_ATTESTATION_REQUEST_RAW_ABI_A10_PG16_OK\|1') {
  throw 'exact-paid activation attestation/request A10 PG16 marker missing'
}
Write-Output $script:output
Write-Host "W2CPAY_TEST_RUN_ID=$($script:runId)"
Write-Host 'DOCKER_RESIDUE=0'
Write-Host 'H1_FINALITY_AUTHORITY_EXACT_PAID_ACTIVATION_ATTESTATION_REQUEST_RAW_ABI_A10_CANDIDATE_OK|1'
Write-Host 'H1_AUTHORITATIVE_CONSUMPTION_JOIN=ABSENT'
Write-Host 'H1_PRODUCTION_WORKFLOW_AUTHORITY=ABSENT'
Write-Host 'H1_STATUS=OPEN'
Write-Host 'SCHEMA_MAX=54'
