param(
    [Parameter(Mandatory = $true)]
    [string]$Container
)

$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
$migration = Join-Path $root 'migrations/000031_webhook_endpoint_lifecycle.up.sql'

$paymentIntentProbe = docker exec $Container psql -v ON_ERROR_STOP=1 -U postgres -d w2cpay -Atc @'
WITH definition AS (
  SELECT pg_get_functiondef(p.oid) AS body
  FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
  WHERE n.nspname='payments' AND p.proname='create_payment_intent_unverified_v1'
)
SELECT position(E'\r\n' IN body)>0
  AND position('v_webhook_endpoint_id uuid' IN body)=0
  AND position('WEBHOOK_ENDPOINT_NOT_ALLOWED' IN body)>0
FROM definition;
'@
if ($LASTEXITCODE -ne 0 -or $paymentIntentProbe.Trim() -ne 't') {
    throw 'container is not an exact CRLF pre-v31 PaymentIntent fixture'
}

docker exec $Container psql -v ON_ERROR_STOP=1 -U postgres -d w2cpay -Atc @'
DO $regression$
DECLARE definition text;
BEGIN
  SELECT pg_get_functiondef(
    'webhook.materialize_outbox_events_v1(integer)'::regprocedure
  ) INTO definition;
  IF position(E'\r\n' IN definition) = 0 THEN
    RAISE EXCEPTION 'fixture must retain CRLF in the v30 materializer body';
  END IF;
  IF position('payments.payment_intents AS intent' IN definition) > 0 THEN
    RAISE EXCEPTION 'fixture is already patched by migration 31';
  END IF;
END
$regression$;
'@
if ($LASTEXITCODE -ne 0) { throw 'container is not an exact CRLF v30 fixture' }

docker cp $migration "${Container}:/tmp/000031-current.sql" | Out-Null
docker exec $Container psql -v ON_ERROR_STOP=1 -U postgres -d w2cpay -f /tmp/000031-current.sql | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'migration 31 rejected the CRLF v30 materializer' }

$result = docker exec $Container psql -v ON_ERROR_STOP=1 -U postgres -d w2cpay -Atc @'
WITH definition AS (
  SELECT pg_get_functiondef(
    'webhook.materialize_outbox_events_v1(integer)'::regprocedure
  ) AS body
)
SELECT
  position('JOIN payments.payment_intents AS intent' IN body) > 0
  AND position('endpoint.id = COALESCE(intent.webhook_endpoint_id, endpoint.id)' IN body) > 0
  AND position('(intent.webhook_endpoint_id IS NOT NULL OR endpoint.is_default)' IN body) > 0
  AND position('endpoint.status = ''ACTIVE''' IN body) > 0
  AND position('endpoint.activated_at <= outbox.created_at' IN body) > 0
FROM definition;
'@
if ($LASTEXITCODE -ne 0 -or $result.Trim() -ne 't') {
    throw 'migration 31 weakened or omitted the endpoint materializer binding'
}

$paymentIntentResult = docker exec $Container psql -v ON_ERROR_STOP=1 -U postgres -d w2cpay -Atc @'
WITH definition AS (
  SELECT pg_get_functiondef(p.oid) AS body
  FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
  WHERE n.nspname='payments' AND p.proname='create_payment_intent_unverified_v1'
)
SELECT position('v_webhook_endpoint_id uuid' IN body)>0
  AND position('endpoint.id INTO v_webhook_endpoint_id' IN body)>0
  AND position('endpoint.status = ''ACTIVE''' IN body)>0
  AND position('endpoint.verified_at IS NOT NULL' IN body)>0
  AND position('webhook_endpoint_id,' IN body)>0
  AND position('v_webhook_endpoint_id,' IN body)>0
  AND position('The Webhook endpoint aggregate is intentionally not invented' IN body)=0
FROM definition;
'@
if ($LASTEXITCODE -ne 0 -or $paymentIntentResult.Trim() -ne 't') {
    throw 'migration 31 weakened or omitted the PaymentIntent endpoint binding'
}

Write-Output 'Webhook materializer CRLF migration regression: PASS'
