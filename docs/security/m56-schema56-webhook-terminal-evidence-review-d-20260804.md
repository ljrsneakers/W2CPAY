# Schema56 webhook terminal evidence and ACK boundary review D

Status: **REVIEWED DESIGN / CODECS AND OVERLAY NOT FROZEN / NOT DEPLOYABLE**  
Date: 2026-08-04  
Depends on: Schema56 Review B and Allocation Freeze C  
Production release ceiling: Schema54

This review closes two omissions in Review B: an Outbox row alone cannot prove
that publication never started, and `state = ACKNOWLEDGED` alone does not find
every durable ACK. It defines the minimum downstream evidence and ACK-bearing
guard that a future disposable Overlay must implement. It creates no SQL,
role, grant, runtime wiring or migration.

## 1. Why prior Outbox state is insufficient

`webhook.events` is immutable, but `webhook.deliveries` and
`webhook.delivery_attempts` evolve after Outbox publication. Any Attempt row,
including a later failed, expired, disabled or dead-letter outcome, proves that
sending may have started. A current Delivery status therefore cannot prove
pre-publication containment.

The effect bundle must record downstream before and after projections. A
`PRE_PUBLICATION_CONTAINED` decision is valid only while the source paid Outbox
is locked against materialization and the authoritative downstream set is
empty. A plain unlocked `NOT EXISTS` query is not evidence.

## 2. Proposed canonical row projections

All fields use Freeze C's LP/NULL, integer, UUID, digest and timestamp rules.
These exact lists are reviewed inputs for independent Go/PostgreSQL goldens;
they are not yet frozen codecs.

### Webhook Event V1

Domain:

```text
W2CPAY_SCHEMA56_WEBHOOK_EVENT_PROJECTION_V1\x00
```

Fields:

```text
id, event_id, source_outbox_event_id,
merchant_id, store_id, invoice_id, invoice_version, event_type,
payload_octet_length, payload_bytes_sha256,
created_at, materialized_at
```

Arbitrary JSON is not an effect preimage. PostgreSQL must prove
`payload_bytes = convert_to(payload_json::text,'UTF8')`, derive the exact byte
length and SHA-256, and separately rederive the typed logical payload contract.

### Webhook Delivery V1

Domain:

```text
W2CPAY_SCHEMA56_WEBHOOK_DELIVERY_PROJECTION_V1\x00
```

Fields:

```text
id, delivery_id, webhook_event_id, endpoint_id,
endpoint_config_version, secret_version,
callback_url_octet_length, callback_url_sha256,
status, attempt_count, next_attempt_at,
lease_owner NULLABLE, lease_generation, locked_until NULLABLE,
last_error_code NULLABLE, last_http_status NULLABLE,
delivered_at NULLABLE, created_at, updated_at
```

The callback URL body is not stored in the effect preimage. The builder hashes
the exact UTF-8 snapshot bytes after SSRF-safe endpoint materialization.

### Webhook Attempt V1

Domain:

```text
W2CPAY_SCHEMA56_WEBHOOK_ATTEMPT_PROJECTION_V1\x00
```

Fields:

```text
id, delivery_id, attempt_no, lease_generation, lease_owner,
request_timestamp, protocol_signature_version, secret_version,
started_at, lease_expires_at, completed_at NULLABLE,
duration_ms NULLABLE, outcome,
resolved_ip NULLABLE, remote_ip NULLABLE,
response_status NULLABLE, response_body_digest NULLABLE,
response_body_truncated_octet_length NULLABLE,
response_body_truncated_sha256 NULLABLE,
error_code NULLABLE, next_retry_at NULLABLE
```

An inet value is a typed nested value: one byte family (`4` or `6`), one byte
mask, then the raw 4- or 16-byte address. Response text itself is not an effect
preimage; exact UTF-8 length and SHA-256 are jointly NULL or non-null.

## 3. Proposed downstream set root

Domain:

```text
W2CPAY_SCHEMA56_WEBHOOK_DOWNSTREAM_SET_V1\x00
```

The exact shape is:

```text
source_paid_outbox_id
expected_invoice_id
expected_paid_invoice_version
"payment.paid"
event_count int32, sorted Event row hashes
delivery_count int32, sorted Delivery row hashes
attempt_count int32, sorted Attempt row hashes
```

There is at most one Event for the source paid Outbox. Events sort by raw Event
UUID; Deliveries by raw `(webhook_event_id, endpoint_id, delivery_id)`; Attempts
by raw `(delivery_id, attempt_no, attempt_id)`. No mutable status or timestamp
is a sort key. Counts and rows must be complete and untruncated.

Frozen review vector for the future absence test input:

```text
source paid Outbox  018f1234-5678-7abc-8def-0123456789aa
Invoice             018f1234-5678-7abc-8def-0123456789ab
paid version        7
event type          payment.paid
all three counts    0
preimage length     138
SHA-256             debc0d8453a77585662e47e3ffc250ab16060677649cb022422f72675742a307
```

This vector does not freeze the three non-empty row codecs. It is meaningful
only when the prior paid Outbox exists. If no prior paid Outbox exists, the
outer downstream digest must be SQL NULL rather than this absence digest.

## 4. Before/after and terminal rules

Review K section 4 is authoritative. The owner command locks in the global
class-11 order:

```text
delivery Attempts → Deliveries → immutable Event
→ infra.payment_outbox_version_slots_v1
→ paid/current/candidate Outbox rows → Hold
```

It closes materializer/dispatcher phantoms, computes the complete before set,
performs reviewed CAS containment, and recomputes the same closed set after.
The Outbox slot is never acquired with History-version slots. Every legacy/new
producer, materializer, dispatcher/retry, ACK/timeout and containment/recovery
writer either uses this order or is drained and replaced before activation.
The current absence vector does not bind the new slot and therefore remains
historical candidate evidence; the final downstream/outer successor binds the
slot row/root separately rather than silently changing these bytes.

- ACK evidence, a DELIVERED Delivery or a SUCCEEDED Attempt: preserve every
  downstream row; before equals after.
- PUBLISHED or send-outcome uncertain: identities and set membership never
  change. A reviewed CAS may disable a mutable retry and terminalize the one
  in-progress Attempt, so before may differ from after; this never means the
  request was recalled.
- PRE_PUBLICATION_CONTAINED: the root is the proven absence vector before and
  after; only the pristine paid Outbox moves from PENDING to DEAD.
- Event, Delivery or Attempt deletion, terminal-attempt mutation, historical
  replacement or a compensating fake Attempt is forbidden.

Restore validates allowed monotonic evolution. It must not require a mutable
current Delivery or Attempt to remain equal to an old effect snapshot forever.

## 5. Authoritative SQL joins

The deferred owner assertion must rederive, rather than accept, at least:

1. Outbox→Event source ID, public event ID, Invoice aggregate/version/type,
   tenant, creation timestamp and exact materialized bytes.
2. Event→Invoice tenant and the one historical `payment.paid` generation.
3. Event→Delivery endpoint tenant/config/secret snapshots and public IDs.
4. Delivery→Attempt count, contiguous `1..N`, lease generation/owner/expiry,
   secret version and at most one IN_PROGRESS row.
5. Status-specific latest Attempt agreement for PROCESSING, DELIVERED,
   RETRYING, DEAD_LETTER and DISABLED.
6. Hold internal/public Event and Delivery IDs, tenant, Invoice and version.

The Overlay must additionally make Delivery identity/delete/truncate
immutable, and make Attempt request/lease identity immutable with only one
IN_PROGRESS→terminal update. A terminal Attempt is whole-row immutable.

## 6. ACK-bearing Hold rule

An ACK-bearing Hold is:

```text
state = 'ACKNOWLEDGED' OR acknowledged_at IS NOT NULL
```

The second branch is mandatory: M34 can produce `MANUAL_REVIEW` with complete
REJECTED ACK evidence, and historical M34 synchronization may have changed an
ACCEPTED/DUPLICATE ACK Hold to MANUAL_REVIEW. Those rows still prove an
external action and must not be normalized back.

A future BEFORE UPDATE OR DELETE guard rejects every real change or deletion
of any ACK-bearing row with SQLSTATE `23514`. It protects all 22 columns;
logical no-op UPDATE behavior must be explicitly golden-tested. TRUNCATE of
the Hold ledger is rejected unconditionally because even non-ACK Holds may be
referenced by immutable effect receipts.

## 7. Unsafe legacy writers

The disposable Overlay must atomically perform all of the following after
writer backend drain and upgrade preflight:

- drop `payments.invoices.trg_invoice_sync_fulfillment_manual_review`;
- tombstone `fulfillment.sync_invoice_manual_review_v1()` with fixed SQLSTATE
  `55000` and `W2C56_LEGACY_INVOICE_HOLD_SYNC_DISABLED`;
- revoke and tombstone or safely replace
  `fulfillment.process_hold_timeouts_v1(integer)`, whose current
  Hold→Outbox order is reversed;
- tombstone or replace the REJECTED branch of `fulfillment.acknowledge_v1`,
  which also writes Hold→Outbox;
- install the ACK-bearing UPDATE/DELETE and unconditional TRUNCATE guards; and
- install downstream identity/terminal guards and the bundle deferred
  assertion in the same DDL transaction.

`create_paid_hold_v1` and `bind_paid_delivery_v1` may remain only if the
bundle assertion proves exact generation ownership and their Outbox→Hold lock
order. M45's definition may remain, but its runtime capability stays detached
during the dark Overlay.

## 8. Required acceptance tests

Before any freeze, PG16 two-session tests must cover ACK-first and
containment-first serialization; REJECTED ACK; M45/ACK; timeout/ACK/Schema56;
all 22 ACK field mutations; ACK-bearing MANUAL_REVIEW; DELETE/TRUNCATE/no-op;
binding before and after ACK; downstream absence against concurrent
materialization; Attempt creation against containment; terminal Delivery and
Attempt mutation; unknown commit; and backup/restore digest preservation.

Every rejected race must prove no partial Invoice, Finding, Case, History,
Outbox, Hold, Event, Delivery, Attempt or Audit write. No object described here
is authorized for production until those tests and the missing typed payment
payload contract are independently frozen.
