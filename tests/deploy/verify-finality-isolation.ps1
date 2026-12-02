$ErrorActionPreference='Stop'
$root=(Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
docker compose --env-file (Join-Path $root '.env.example') --profile finality-attestors config --quiet
if ($LASTEXITCODE -ne 0) { throw 'Compose finality profile invalid' }
$script='/workspace/deploy/finality/verify-independence-manifests.sh'
docker run --rm -v "${root}:/workspace:ro" alpine:3.24.1 /bin/sh $script /workspace/tests/deploy/fixtures/finality-a.env /workspace/tests/deploy/fixtures/finality-b.env
if ($LASTEXITCODE -ne 0) { throw 'valid A/B manifests rejected' }
$ErrorActionPreference='SilentlyContinue'
docker run --rm -v "${root}:/workspace:ro" alpine:3.24.1 /bin/sh $script /workspace/tests/deploy/fixtures/finality-a.env /workspace/tests/deploy/fixtures/finality-a.env 2>$null
$collisionExit=$LASTEXITCODE
docker run --rm -v "${root}:/workspace:ro" alpine:3.24.1 /bin/sh $script /workspace/deploy/finality/manifests/a.env.example /workspace/deploy/finality/manifests/b.env.example 2>$null
$placeholderExit=$LASTEXITCODE
$ErrorActionPreference='Stop'
if ($collisionExit -eq 0) { throw 'colliding manifests accepted' }
if ($placeholderExit -eq 0) { throw 'placeholder manifests accepted' }
$compose=Get-Content -Raw (Join-Path $root 'docker-compose.yml')
foreach($required in @('finality-collector-a','finality-collector-b','finality-egress-a','finality-egress-b','finality-database-a','finality-database-b','finality_attestor_a_database_url','finality_attestor_b_database_url','start-independent-slot.sh')) {
  if(-not $compose.Contains($required)){throw "missing Compose isolation contract: $required"}
}
Write-Output 'Finality deployment isolation contract: PASS'
