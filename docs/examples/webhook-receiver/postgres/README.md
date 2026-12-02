# PostgreSQL Webhook Receiver Reference

This is a merchant-side reference, not a W2C Pay gateway migration. The HTTP
handler must first verify `X-W2CPay-Signature` against the exact raw body,
validate the timestamp tolerance, reject bodies outside `2..131072` bytes, and
parse the authenticated envelope without numeric coercion. It may then call
`receiver_example.ingest_webhook_v1` in PostgreSQL with the exact byte count.
The one-time Webhook Secret shown by the management API is canonical,
unpadded, 43-character base64url; decode it strictly to exactly 32 raw bytes
before HMAC. The displayed 43-byte text itself is not the HMAC key.

The database transaction provides these guarantees:

- `delivery_id` is the atomic inbox/idempotency key. Reuse with different data
  is rejected instead of being treated as a retry.
- Wire identifiers use the production forms `whd_<32 lowercase hex>`,
  `evt_<32 lowercase hex>`, and `inv_<26 Crockford Base32 ULID>`.
- `event_id` replay under a new delivery is recorded as `DUPLICATE` and cannot
  create a second fulfillment command.
- The authenticated `order_id` is persisted beside the public invoice number.
  The invoice-to-order relationship is immutable, the projected `order_id` is
  unique, and the claim worker rechecks the same binding before taking work.
- `invoice_version` is a JSON integer in `1..9007199254740991` and monotonic per invoice. Stale paid events and two distinct
  events claiming the same version are rejected and ACKed for manual review.
- Only an accepted `payment.paid` event with authenticated `status=PAID` and
  `funding_outcome=EXACT` creates one `READY` command per invoice. Those facts
  are persisted in both projection and command and rechecked by the worker.
  `payment.overpaid`, `payment.manual_review`, and every other event create no
  fulfillment eligibility. A newer unsafe event blocks an unclaimed command.
  A contradictory `payment.paid` event at or above the current invoice version
  also blocks an unclaimed command even though the event is rejected; a lower
  stale contradiction is retained for review without changing current work.
  A later, higher-version authoritative paid event may re-arm only a command
  that is still `BLOCKED` and has never been claimed (`claim_attempt_no=0`).
  `CLAIMED`, `COMPLETED`, and `FAILED` commands are never reopened.
- Only `payment.paid` deliveries create fulfillment ACK rows. The reference
  uses the platform-valid `ON_HOLD` merchant order status because durable
  receipt is not proof that goods were fulfilled. Risk-event deliveries must
  never call the paid-delivery ACK API.
- The receiver result and any paid-delivery ACK command are inserted in the
  same transaction.

This V1 receiver deliberately gates only the legacy `PAID` + `EXACT` contract.
It must not be enabled for a future cumulative-funding V2 payload until its
strict branch validator also proves `payment_success`, `fulfillment_ready`,
`risk_hold_required`, `review_required`, and the frozen transaction and
containment topology. Unknown contract versions fail closed at the HTTP layer.

The fulfillment worker must call `claim_fulfillment_v1`. It must not select
`READY` rows and ship before atomically claiming them. The returned
`invoice_no`, `order_id`, `event_id`, `invoice_version`, and
`claim_attempt_no` form the immutable claim identity. After the side effect,
the worker must pass that exact identity to `complete_fulfillment_v1`, or to
`fail_fulfillment_v1` with a bounded failure reason. Both are strict
compare-and-set operations from `CLAIMED`; stale attempts, wrong bindings,
replays, and terminal commands return zero rows without mutation. `FAILED` is
terminal in this reference and requires an explicit merchant operator workflow
for any retry. A claim means the merchant has durably taken responsibility for
its own once-only business side effect; it does not make W2C Pay's `PAID`
status evidence of shipment.

Run the reference contract with the repository's one-container, exact-label
test lifecycle. The runner always removes the fixture in `finally` and proves
zero residue:

```powershell
$env:W2CPAY_RUN_MERCHANT_RECEIVER_REFERENCE = `
  'I_UNDERSTAND_THIS_CREATES_AND_DESTROYS_ONE_DISPOSABLE_PG16_CONTAINER'
pwsh -NoProfile -File tests/sql/run_merchant_receiver_reference.ps1
```
