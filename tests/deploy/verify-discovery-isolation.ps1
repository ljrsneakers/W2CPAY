$ErrorActionPreference='Stop'
$root=(Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
$envFile=Join-Path $root '.env.example'

docker compose --env-file $envFile --profile production-discovery config --quiet
if ($LASTEXITCODE -ne 0) { throw 'production-discovery Compose profile invalid' }
$model=(docker compose --env-file $envFile --profile production-discovery config --format json | ConvertFrom-Json)
if ($LASTEXITCODE -ne 0) { throw 'cannot inspect production-discovery Compose profile' }

$a=$model.services.'discovery-collector-a'
$b=$model.services.'discovery-collector-b'
$aggregator=$model.services.'discovery-aggregator'
$promoter=$model.services.'discovery-promoter'
$defaultModel=(docker compose --env-file $envFile config --format json | ConvertFrom-Json)
foreach($serviceName in @($model.services.PSObject.Properties.Name)) {
  if($serviceName -match '(?i)recovery'){throw "recovery capability must not be deployed as a Compose service: $serviceName"}
}
foreach($forbidden in @('discovery-collector-a','discovery-collector-b','discovery-aggregator','discovery-promoter','watcher')) {
  if($defaultModel.services.PSObject.Properties.Name -contains $forbidden){throw "default topology unexpectedly starts $forbidden"}
}
foreach($pair in @(@($a,'A'),@($b,'B'))) {
  $service=$pair[0]; $slot=$pair[1]
  if($service.environment.W2CPAY_DISCOVERY_COLLECTOR_SLOT -ne $slot){throw "collector $slot slot mismatch"}
  if($service.secrets.Count -ne 1 -or $service.secrets[0].target -ne 'database_url'){throw "collector $slot DSN secret set mismatch"}
  $providerMount=@($service.volumes | Where-Object {$_.target -eq '/run/w2cpay-secrets/provider_api_key'})
  if($providerMount.Count -ne 1 -or $providerMount[0].type -ne 'bind' -or -not $providerMount[0].read_only){throw "collector $slot provider key is not one read-only file bind"}
  if($service.environment.W2CPAY_DISCOVERY_PROVIDER_AUTH_SCHEME -ne 'API_KEY_HEADER'){throw "collector $slot auth scheme mismatch"}
  if($service.environment.W2CPAY_DISCOVERY_PROVIDER_API_KEY_FILE -ne '/run/w2cpay-secrets/provider_api_key'){throw "collector $slot API key is not file-only"}
  if($service.environment.PSObject.Properties.Name -contains 'W2CPAY_DISCOVERY_PROVIDER_API_KEY'){throw "collector $slot contains plaintext provider API key environment"}
  $networks=@($service.networks.PSObject.Properties.Name)
  if($networks -notcontains "discovery-database-$($slot.ToLower())" -or $networks -notcontains "discovery-egress-$($slot.ToLower())"){throw "collector $slot network boundary missing"}
  if($networks -contains 'discovery-database-aggregator'){throw "collector $slot attached to aggregator database path"}
}
$aDsn=@($a.secrets | Where-Object {$_.target -eq 'database_url'})[0]
$bDsn=@($b.secrets | Where-Object {$_.target -eq 'database_url'})[0]
$aProvider=@($a.volumes | Where-Object {$_.target -eq '/run/w2cpay-secrets/provider_api_key'})[0]
$bProvider=@($b.volumes | Where-Object {$_.target -eq '/run/w2cpay-secrets/provider_api_key'})[0]
if($aDsn.source -eq $bDsn.source){throw 'collector A/B share one DSN secret'}
if($aProvider.source -eq $bProvider.source){throw 'collector A/B share one provider API key secret'}
if($a.environment.W2CPAY_DISCOVERY_PROVIDER_CREDENTIAL_REF -eq $b.environment.W2CPAY_DISCOVERY_PROVIDER_CREDENTIAL_REF){throw 'collector A/B share one provider credential reference'}
$dockerIgnore=Get-Content (Join-Path $root '.dockerignore') -Raw
if($dockerIgnore -notmatch '(?m)^deploy/secrets/\*$'){throw 'provider secret directory is not excluded from image build context'}
if($aggregator.secrets.Count -ne 1 -or $aggregator.secrets[0].target -ne 'database_url'){throw 'aggregator received excess secrets'}
$aggregatorNetworks=@($aggregator.networks.PSObject.Properties.Name)
if($aggregatorNetworks.Count -ne 1 -or $aggregatorNetworks[0] -ne 'discovery-database-aggregator'){throw 'aggregator is not database-only'}
$aggregatorText=$aggregator | ConvertTo-Json -Depth 20
if($aggregatorText -match '(?i)tron|provider|credential|api[_-]?key'){throw 'aggregator topology contains provider material'}
if($aggregator.environment.W2CPAY_DISCOVERY_PRODUCTION_GATE -ne 'BLOCKED'){throw 'production discovery must default to BLOCKED'}
if($promoter.secrets.Count -ne 1 -or $promoter.secrets[0].target -ne 'database_url'){throw 'promoter received excess secrets'}
$promoterNetworks=@($promoter.networks.PSObject.Properties.Name)
if($promoterNetworks.Count -ne 1 -or $promoterNetworks[0] -ne 'discovery-database-promoter'){throw 'promoter is not database-only'}
$promoterText=$promoter | ConvertTo-Json -Depth 20
if($promoterText -match '(?i)tron|provider|credential|api[_-]?key'){throw 'promoter topology contains provider material'}
if($promoter.secrets[0].source -eq $aggregator.secrets[0].source){throw 'promoter and aggregator share one DSN secret'}
if($promoter.environment.W2CPAY_DISCOVERY_PRODUCTION_GATE -ne 'BLOCKED'){throw 'promoter production gate must default to BLOCKED'}
$launcherPath=Join-Path $root 'deploy/discovery/start-production-discovery.sh'
if(-not (Test-Path $launcherPath)){throw 'audited production discovery launcher missing'}
$launcher=Get-Content $launcherPath -Raw
if($launcher -notmatch 'W2CPAY_DATABASE_DISCOVERY_PROMOTER_URL_FILE' -or $launcher -notmatch 'discovery-promoter'){
  throw 'audited production discovery launcher omits promoter preflight or service'
}
if($launcher -notmatch 'verify-provider-independence-attestation.sh' -or $launcher -notmatch 'verify-live-db-activation.sh' -or $launcher -notmatch 'W2CPAY_DISCOVERY_DB_ACTIVATION_ATTESTATION_FILE'){
  throw 'audited production discovery launcher omits signed activation attestation gate'
}
if($launcher -match 'W2CPAY_DISCOVERY_REVIEWER_[AB]_PUBLIC_KEY' -or $launcher -match 'W2CPAY_DISCOVERY_REVIEWER_[AB]_PUBLIC_KEY_SHA256'){
  throw 'reviewer trust roots remain environment-overridable'
}
$liveVerifier=Get-Content (Join-Path $root 'deploy/discovery/verify-live-db-activation.sh') -Raw
if($liveVerifier -notmatch 'PGSERVICEFILE' -or $liveVerifier -notmatch 'w2cpay_activation_verifier_login' -or $liveVerifier -match 'psql\s+"?\$\(cat'){
  throw 'live DB verifier does not use the secret-safe dedicated libpq service boundary'
}
$activationMigration=Get-Content (Join-Path $root 'migrations/000043_activation_revocation_health.up.sql') -Raw
foreach($requiredBoundary in @(
  'chain_activation_revoker_bindings_v1',
  'guard_activation_revoker_separation_v1',
  'r\.requester_login_role',
  'x\.approver_login_role',
  'NEW\.login_role_name',
  'NEW\.user_id'
)) {
  if($activationMigration -notmatch $requiredBoundary){
    throw "activation revocation duty-separation boundary missing: $requiredBoundary"
  }
}
$revoker=Get-Content (Join-Path $root 'deploy/discovery/revoke-production-activation.sh') -Raw
if($revoker -notmatch 'PGSERVICEFILE' -or $revoker -notmatch 'w2cpay_activation_revoker_login' -or $revoker -match 'psql\s+"?\$\(cat'){
  throw 'activation revoker does not use the secret-safe dedicated libpq service boundary'
}
$provenanceMigration=Get-Content (Join-Path $root 'migrations/000044_activation_attestation_provenance.up.sql') -Raw
if($provenanceMigration -notmatch "DEFAULT 'AMBIGUOUS'" -or
   $provenanceMigration -notmatch 'HISTORICAL_PAIR_TIME_OVERLAP' -or
   $provenanceMigration -match "(?is)UPDATE\s+chain\.chain_discovery_transaction_provenance_v1.+activation_attribution\s*=\s*'EXACT'"){
  throw 'historical activation provenance is not permanently ambiguous evidence-only'
}
$impactMigration=Get-Content (Join-Path $root 'migrations/000045_activation_retroactive_impact_containment.up.sql') -Raw
foreach($impactBoundary in @(
  "activation_attribution='EXACT'",
  'it\.actionable',
  'HOLD_REQUIRED',
  'DELIVERED_UNACKNOWLEDGED_RISK',
  'ACKNOWLEDGED_EXTERNAL_ACTION_REQUIRED',
  'ambiguous_candidate_count'
)) {
  if($impactMigration -notmatch $impactBoundary){throw "activation impact safety boundary missing: $impactBoundary"}
}
if($impactMigration -match "(?is)UPDATE\s+payments\.invoices" -or
   $impactMigration -match "(?is)DELETE\s+FROM\s+payments\.payment_allocations" -or
   $impactMigration -match "(?i)automatic_refund|auto_refund"){
  throw 'activation impact containment can roll back paid facts or refund automatically'
}
$dockerIgnore=Get-Content (Join-Path $root '.dockerignore') -Raw
if($dockerIgnore -notmatch '(?m)^deploy/discovery/attestations/\*$'){throw 'production attestation directory is not excluded from image build context'}

$verify='/workspace/deploy/discovery/verify-production-readiness.sh'
docker run --rm -v "${root}:/workspace:ro" alpine:3.24.1 /bin/sh $verify /workspace/tests/deploy/fixtures/discovery-a.env /workspace/tests/deploy/fixtures/discovery-b.env /workspace/tests/deploy/fixtures/discovery-dsn-a /workspace/tests/deploy/fixtures/discovery-dsn-b /workspace/tests/deploy/fixtures/discovery-dsn-aggregator /workspace/tests/deploy/fixtures/discovery-dsn-promoter
if ($LASTEXITCODE -ne 0) { throw 'valid production discovery readiness rejected' }

$ErrorActionPreference='SilentlyContinue'
docker run --rm -v "${root}:/workspace:ro" alpine:3.24.1 /bin/sh $verify /workspace/tests/deploy/fixtures/discovery-a.env /workspace/tests/deploy/fixtures/discovery-b.env /workspace/tests/deploy/fixtures/discovery-dsn-a /workspace/tests/deploy/fixtures/discovery-dsn-a /workspace/tests/deploy/fixtures/discovery-dsn-aggregator /workspace/tests/deploy/fixtures/discovery-dsn-promoter 2>$null
$sharedDsnExit=$LASTEXITCODE
docker run --rm -v "${root}:/workspace:ro" alpine:3.24.1 /bin/sh $verify /workspace/tests/deploy/fixtures/discovery-a.env /workspace/tests/deploy/fixtures/discovery-b.env /workspace/tests/deploy/fixtures/discovery-dsn-a /workspace/tests/deploy/fixtures/discovery-dsn-b-wrong-login /workspace/tests/deploy/fixtures/discovery-dsn-aggregator /workspace/tests/deploy/fixtures/discovery-dsn-promoter 2>$null
$sharedLoginExit=$LASTEXITCODE
docker run --rm -e W2CPAY_ENVIRONMENT=production -e W2CPAY_DISCOVERY_PRODUCTION_GATE=BLOCKED -e W2CPAY_DATABASE_URL_FILE=/run/secrets/database_url -e W2CPAY_DISCOVERY_COLLECTOR_SLOT=A -v "${root}/tests/deploy/fixtures/discovery-dsn-a:/run/secrets/database_url:ro" -v "${root}/deploy/discovery/start-discovery-role.sh:/start.sh:ro" alpine:3.24.1 /bin/sh /start.sh collector A /bin/true 2>$null
$blockedGateExit=$LASTEXITCODE
docker run --rm -e W2CPAY_ENVIRONMENT=production -e W2CPAY_DISCOVERY_PRODUCTION_GATE=INDEPENDENCE_REVIEWED -e W2CPAY_DATABASE_URL_FILE=/run/secrets/database_url -e W2CPAY_PROVIDER_TOKEN=forbidden -v "${root}/tests/deploy/fixtures/discovery-dsn-aggregator:/run/secrets/database_url:ro" -v "${root}/deploy/discovery/start-discovery-role.sh:/start.sh:ro" alpine:3.24.1 /bin/sh /start.sh aggregator NONE /bin/true 2>$null
$aggregatorSecretExit=$LASTEXITCODE
docker run --rm -e W2CPAY_ENVIRONMENT=production -e W2CPAY_DISCOVERY_PRODUCTION_GATE=INDEPENDENCE_REVIEWED -e W2CPAY_DATABASE_URL_FILE=/run/secrets/database_url -e W2CPAY_TRON_API_KEY=forbidden -v "${root}/tests/deploy/fixtures/discovery-dsn-promoter:/run/secrets/database_url:ro" -v "${root}/deploy/discovery/start-discovery-role.sh:/start.sh:ro" alpine:3.24.1 /bin/sh /start.sh promoter NONE /bin/true 2>$null
$promoterSecretExit=$LASTEXITCODE
$ErrorActionPreference='Stop'
if($sharedDsnExit -eq 0){throw 'shared A/B DSN accepted'}
if($sharedLoginExit -eq 0){throw 'shared A/B PostgreSQL LOGIN accepted'}
if($blockedGateExit -eq 0){throw 'BLOCKED production gate accepted'}
if($aggregatorSecretExit -eq 0){throw 'aggregator accepted provider credential environment'}
if($promoterSecretExit -eq 0){throw 'promoter accepted provider credential environment'}

docker run --rm -e W2CPAY_ENVIRONMENT=production -e W2CPAY_DISCOVERY_PRODUCTION_GATE=INDEPENDENCE_REVIEWED -e W2CPAY_DATABASE_URL_FILE=/run/secrets/database_url -v "${root}/tests/deploy/fixtures/discovery-dsn-aggregator:/run/secrets/database_url:ro" -v "${root}/deploy/discovery/start-discovery-role.sh:/start.sh:ro" alpine:3.24.1 /bin/sh /start.sh aggregator NONE /bin/true
if ($LASTEXITCODE -ne 0) { throw 'database-only aggregator startup rejected' }
docker run --rm -e W2CPAY_ENVIRONMENT=production -e W2CPAY_DISCOVERY_PRODUCTION_GATE=INDEPENDENCE_REVIEWED -e W2CPAY_DATABASE_URL_FILE=/run/secrets/database_url -v "${root}/tests/deploy/fixtures/discovery-dsn-promoter:/run/secrets/database_url:ro" -v "${root}/deploy/discovery/start-discovery-role.sh:/start.sh:ro" alpine:3.24.1 /bin/sh /start.sh promoter NONE /bin/true
if ($LASTEXITCODE -ne 0) { throw 'database-only promoter startup rejected' }

docker run --rm -v "${root}:/workspace:ro" alpine:3.24.1 /bin/sh /workspace/tests/deploy/verify-provider-auth-isolation.sh
if ($LASTEXITCODE -ne 0) { throw 'provider authentication isolation contract failed' }
docker run --rm --entrypoint /bin/sh -v "${root}:/workspace:ro" alpine/openssl:3.5.4 /workspace/tests/deploy/verify-provider-independence-attestation.sh
if ($LASTEXITCODE -ne 0) { throw 'signed provider independence attestation contract failed' }
docker run --rm -v "${root}:/workspace:ro" alpine:3.24.1 /bin/sh /workspace/tests/deploy/verify-activation-lifecycle-monitor.sh
if ($LASTEXITCODE -ne 0) { throw 'activation lifecycle monitor isolation contract failed' }
docker run --rm -v "${root}:/workspace:ro" alpine:3.24.1 /bin/sh /workspace/tests/deploy/verify-activation-payment-impact.sh
if ($LASTEXITCODE -ne 0) { throw 'activation payment impact isolation contract failed' }

Write-Output 'Discovery deployment isolation contract: PASS'
