$ErrorActionPreference = 'Stop'
$repositoryRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..\..\..\..')).Path
$runner = Join-Path $repositoryRoot 'tests\e2e\woocommerce\run.ps1'
if (-not (Test-Path -LiteralPath $runner -PathType Leaf)) {
    throw "Compliant WooCommerce E2E runner not found: $runner"
}

Write-Warning 'The legacy fixed-project runner is retired; forwarding to the exact-label shared-lifecycle suite.'
& pwsh -NoProfile -File $runner
if ($LASTEXITCODE -ne 0) { throw "Compliant WooCommerce E2E failed with exit code $LASTEXITCODE" }
