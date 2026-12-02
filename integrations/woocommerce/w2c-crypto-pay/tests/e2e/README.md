# Isolated WooCommerce HTTP/E2E

This legacy path contains only a forwarding wrapper. The canonical suite lives at
`tests/e2e/woocommerce/run.ps1` and owns every Docker resource through the shared
exact-label lifecycle. It uses a unique Compose project and dynamic loopback port.

```powershell
pwsh ./integrations/woocommerce/w2c-crypto-pay/tests/e2e/run.ps1
```

Covered cases: endpoint challenge, raw-body HMAC, valid exact PAID, stable Delivery
replay, conflicting Delivery, stale PAID, same-version conflict, higher
MANUAL_REVIEW/REFUNDED/OVERPAID fencing, and PAID-only ACK Outbox creation.
The driver also invokes one ACK retry against the intentionally invalid gateway
configuration and verifies attempt accounting, token-fenced lease release, durable
error recording and future backoff without making an external request.

`DISABLE_WP_CRON` remains enabled and the driver never invokes the command consumer.
The order must remain `wc-pending`; no email, stock mutation, download grant,
warehouse call or other fulfillment side effect is allowed. Set `W2CPAY_KEEP_E2E=1`
only for local debugging; otherwise all containers and volumes are removed.
