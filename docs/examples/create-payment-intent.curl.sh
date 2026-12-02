#!/usr/bin/env bash
set -euo pipefail
: "${W2CPAY_URL:?}" "${W2CPAY_API_KEY:?}" "${W2CPAY_API_SECRET:?}"
path=/api/v1/payment-intents
body='{"order_id":"ORDER-1001","pricing":{"currency":"BTC","amount":"0.00125"},"payment_method":{"network":"TRON","asset":"USDT"}}'
timestamp=$(date +%s); nonce=$(openssl rand -base64 32 | tr '+/' '-_' | tr -d '=\n')
body_hash=$(printf %s "$body" | openssl dgst -sha256 -binary | xxd -p -c 256)
signing=$(printf 'POST\n%s\n%s\n%s\n%s' "$path" "$timestamp" "$nonce" "$body_hash")
signature=$(printf %s "$signing" | openssl dgst -sha256 -hmac "$W2CPAY_API_SECRET" -binary | xxd -p -c 256)
curl --fail-with-body --proto '=https' --max-time 15 -X POST "${W2CPAY_URL}${path}" -H 'Content-Type: application/json' -H "X-API-Key: ${W2CPAY_API_KEY}" -H "X-Timestamp: ${timestamp}" -H "X-Nonce: ${nonce}" -H "X-Signature: v1=${signature}" -H 'Idempotency-Key: order-1001-payment-create' --data-binary "$body"
# Never enable shell tracing: it would disclose W2CPAY_API_SECRET.
