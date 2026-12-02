Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$fixture = Split-Path -Parent $MyInvocation.MyCommand.Path
$repositoryRoot = (Resolve-Path (Join-Path $fixture '..\..\..')).Path
$compose = Join-Path $fixture 'compose.yml'
$lifecycleModule = Join-Path $repositoryRoot 'tests\docker\W2CPayDockerTestLifecycle.psd1'
Import-Module $lifecycleModule -Force

$keepValue = $env:W2CPAY_KEEP_E2E
if ($null -ne $keepValue -and $keepValue -notin @('', '0', '1')) {
    throw 'W2CPAY_KEEP_E2E must be unset, 0, or 1'
}
$keepFixture = $keepValue -eq '1'
$cleanStaleValue = $env:W2CPAY_CLEAN_STALE_TEST_RESOURCES
if ($null -ne $cleanStaleValue -and $cleanStaleValue -notin @('', '0', '1')) {
    throw 'W2CPAY_CLEAN_STALE_TEST_RESOURCES must be unset, 0, or 1'
}

if ($cleanStaleValue -eq '1') {
    # Explicit maintenance opt-in: recover only exact-labelled, timestamped
    # runs older than one day. Normal tests clean only their own RunId.
    Remove-W2CStaleTestResources -MinimumAgeMinutes 1440 -Apply -Confirm:$false |
        ForEach-Object { Write-Host "stale_test_cleanup run_id=$($_.RunId) action=$($_.Action)" }
}

$run = New-W2CTestRun -NamePrefix 'w2cpay-wc-e2e'
$runId = $run.RunId
$createdAtUnix = $run.CreatedAtUnix
$project = "w2cpay-wc-e2e-$runId"
$composeArguments = @('--project-name', $project, '--project-directory', $fixture, '-f', $compose)
$resultsDirectory = Join-Path $repositoryRoot "test-results\woocommerce-e2e\$runId"
$previousTestRunId = [Environment]::GetEnvironmentVariable('W2CPAY_TEST_RUN_ID', 'Process')
$previousTestCreatedAt = [Environment]::GetEnvironmentVariable('W2CPAY_TEST_CREATED_AT_UNIX', 'Process')
$previousFixturePort = [Environment]::GetEnvironmentVariable('W2CPAY_WC_E2E_PORT', 'Process')
$environmentSet = $false
$projectOwnedByRun = $false
$runError = $null
$cleanupError = $null

function Invoke-DockerQuery {
    param(
        [Parameter(Mandatory)][string[]]$Arguments,
        [Parameter(Mandatory)][string]$Description
    )

    $result = Invoke-W2CDocker -Arguments $Arguments -TimeoutSeconds 30 -Context $Description
    return @($result.StdOut -split '\r?\n' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
}

function Assert-ComposeProjectUnused {
    param([Parameter(Mandatory)][string]$ProjectName)

    $containerNames = @(Invoke-DockerQuery -Arguments @('ps', '-a', '--format', '{{.Names}}') -Description 'Docker container inventory')
    $networkNames = @(Invoke-DockerQuery -Arguments @('network', 'ls', '--format', '{{.Name}}') -Description 'Docker network inventory')
    $volumeNames = @(Invoke-DockerQuery -Arguments @('volume', 'ls', '--format', '{{.Name}}') -Description 'Docker volume inventory')
    $label = "com.docker.compose.project=$ProjectName"

    $collisions = @(
        @(
            $containerNames | Where-Object { $_ -eq $ProjectName -or $_.StartsWith("$ProjectName-") -or $_.StartsWith("${ProjectName}_") }
            $networkNames | Where-Object { $_ -eq $ProjectName -or $_.StartsWith("$ProjectName-") -or $_.StartsWith("${ProjectName}_") }
            $volumeNames | Where-Object { $_ -eq $ProjectName -or $_.StartsWith("$ProjectName-") -or $_.StartsWith("${ProjectName}_") }
            Invoke-DockerQuery -Arguments @('ps', '-a', '--filter', "label=$label", '--format', 'container:{{.Names}}') -Description 'Compose-labelled container inventory'
            Invoke-DockerQuery -Arguments @('network', 'ls', '--filter', "label=$label", '--format', 'network:{{.Name}}') -Description 'Compose-labelled network inventory'
            Invoke-DockerQuery -Arguments @('volume', 'ls', '--filter', "label=$label", '--format', 'volume:{{.Name}}') -Description 'Compose-labelled volume inventory'
        ) | Where-Object { $_ } | Sort-Object -Unique
    )
    if ($collisions.Count -ne 0) {
        throw "Refusing to adopt pre-existing Docker resources for Compose project '$ProjectName': $($collisions -join ', ')"
    }
}

function Invoke-ComposeStep {
    param(
        [Parameter(Mandatory)][string[]]$Arguments,
        [Parameter(Mandatory)][string]$Description,
        [ValidateRange(1, 600)][int]$TimeoutSeconds = 120
    )

    return Invoke-W2CDocker -Arguments (@('compose') + $composeArguments + $Arguments) `
        -TimeoutSeconds $TimeoutSeconds -Context $Description
}

try {
    if ($null -ne $previousFixturePort -and $previousFixturePort -ne '') {
        $parsedPort=0
        if (-not [int]::TryParse($previousFixturePort,[ref]$parsedPort) -or $parsedPort -lt 1024 -or $parsedPort -gt 65535) {
            throw 'W2CPAY_WC_E2E_PORT must be an integer in 1024..65535'
        }
        $fixturePort=$parsedPort
    }
    else {
        $listener=[Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback,0)
        try { $listener.Start(); $fixturePort=([Net.IPEndPoint]$listener.LocalEndpoint).Port }
        finally { $listener.Stop() }
    }
    $env:W2CPAY_TEST_RUN_ID = $runId
    $env:W2CPAY_TEST_CREATED_AT_UNIX = $createdAtUnix.ToString()
    $env:W2CPAY_WC_E2E_PORT = $fixturePort.ToString()
    $environmentSet = $true

    Write-Host "WooCommerce E2E run_id=$runId compose_project=$project loopback_port=$fixturePort"
    if ($keepFixture) {
        Write-Warning 'W2CPAY_KEEP_E2E=1: this run will preserve its isolated fixture for debugging.'
    }

    Assert-ComposeProjectUnused -ProjectName $project
    $projectOwnedByRun = $true

    Invoke-ComposeStep -Arguments @('config', '--quiet') -Description 'WooCommerce fixture Compose validation' -TimeoutSeconds 30 | Out-Null
    Invoke-ComposeStep -Arguments @('up', '-d', '--wait', 'mariadb', 'wordpress') -Description 'WooCommerce fixture startup' -TimeoutSeconds 300 | Out-Null
    Invoke-ComposeStep -Arguments @('--profile', 'tools', 'run', '--rm', 'wpcli', '/fixture/init.sh') -Description 'WooCommerce fixture initialization' -TimeoutSeconds 600 | Out-Null
    Invoke-ComposeStep -Arguments @('--profile', 'tools', 'run', '--rm', 'wpcli', '/fixture/verify.sh') -Description 'WooCommerce fixture verification' -TimeoutSeconds 300 | Out-Null
}
catch {
    $runError = $_
    try {
        New-Item -ItemType Directory -Force -Path $resultsDirectory | Out-Null
        Set-Content -LiteralPath (Join-Path $resultsDirectory 'failure.txt') -Encoding utf8 -Value @(
            "run_id=$runId",
            "compose_project=$project",
            "compose_file=$compose",
            "failed_at=$([DateTimeOffset]::UtcNow.ToString('o'))",
            "error=$($_.Exception.Message)"
        )
        if ($projectOwnedByRun) {
            $logs = Invoke-W2CDocker -Arguments (
                @('compose') + $composeArguments + @('logs', '--no-color', '--timestamps', '--tail', '400')
            ) -TimeoutSeconds 60 -AllowedExitCodes @(0, 1) -Context 'collect bounded WooCommerce Compose logs'
            Set-Content -LiteralPath (Join-Path $resultsDirectory 'compose.log') -Encoding utf8 -Value ($logs.StdOut + $logs.StdErr)
        }
        Write-Warning "WooCommerce E2E failure artifacts: $resultsDirectory"
    }
    catch {
        Write-Warning "WooCommerce E2E failure diagnostics could not be written: $($_.Exception.Message)"
    }
}
finally {
    try {
        if ($projectOwnedByRun) {
            if ($keepFixture) {
                Write-Warning "Preserved WooCommerce E2E fixture: run_id=$runId compose_project=$project"
                Write-Host "Inspect: docker ps -a --filter `"label=w2cpay.test.run=$runId`""
                Write-Host "Compose inspect prerequisites: `$env:W2CPAY_TEST_RUN_ID='$runId'; `$env:W2CPAY_TEST_CREATED_AT_UNIX='$createdAtUnix'"
                Write-Host "Compose inspect: docker compose --project-name `"$project`" --project-directory `"$fixture`" -f `"$compose`" ps"
                Write-Host "Exact cleanup: pwsh -NoProfile -Command `"Import-Module '$lifecycleModule'; Remove-W2CTestRunResources -RunId '$runId'; Assert-NoW2CTestRunResidue -RunId '$runId'`""
            }
            else {
                try {
                    # The shared lifecycle first discovers the exact RunId,
                    # inspects every resource's ownership labels, and only
                    # then removes containers, networks, and volumes. Do not
                    # call `compose down` first: it would bypass that ownership
                    # verification contract.
                    Remove-W2CTestRunResources -Run $run
                    Assert-NoW2CTestRunResidue -Run $run
                }
                catch {
                    $cleanupError = $_
                }
            }
        }
    }
    finally {
        if ($environmentSet) {
            if ($null -eq $previousTestRunId) {
                [Environment]::SetEnvironmentVariable('W2CPAY_TEST_RUN_ID', $null, 'Process')
            }
            else {
                $env:W2CPAY_TEST_RUN_ID = $previousTestRunId
            }
            if ($null -eq $previousTestCreatedAt) {
                [Environment]::SetEnvironmentVariable('W2CPAY_TEST_CREATED_AT_UNIX', $null, 'Process')
            }
            else {
                $env:W2CPAY_TEST_CREATED_AT_UNIX = $previousTestCreatedAt
            }
            if ($null -eq $previousFixturePort) {
                [Environment]::SetEnvironmentVariable('W2CPAY_WC_E2E_PORT', $null, 'Process')
            }
            else {
                $env:W2CPAY_WC_E2E_PORT = $previousFixturePort
            }
        }
    }
}

if ($null -ne $runError -and $null -ne $cleanupError) {
    throw "WooCommerce E2E failed: $($runError.Exception.Message); cleanup failed: $($cleanupError.Exception.Message)"
}
if ($null -ne $runError) { throw $runError }
if ($null -ne $cleanupError) { throw $cleanupError }
if (-not $keepFixture) {
    Write-Host "WooCommerce E2E fixture passed and was removed: run_id=$runId compose_project=$project"
}
