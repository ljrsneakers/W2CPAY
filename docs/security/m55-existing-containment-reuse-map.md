# M55 existing containment reuse map

## Scope and conclusion

This is a read-only design audit of the containment primitives introduced by M29, M34, M45, and the dispatcher boundary in M30. It does not propose changes to an existing migration.

M55 must orchestrate the existing primitives; it must not create a second manual-review ledger, a second fulfillment hold, or a second webhook/outbox lifecycle. The existing boundaries cover three different facts:

- M29 proves that a previously exact, final, paid allocation is no longer trustworthy and atomically moves the invoice to `MANUAL_REVIEW`.
- M45 proves which invoices were affected by a revoked production activation and atomically fences payment delivery that has not escaped.
- M34 records whether the merchant acknowledged processing a paid webhook. An ACK is evidence of merchant acknowledgement, not evidence that fulfillment did or did not occur.

The remaining M55 problem is orchestration and classification across those boundaries. In particular, M45 does not itself create an M29 reconciliation finding, change the invoice status, or create a corrective `payment.manual_review` event.

## Existing objects to reuse

| Existing object | Evidence | Reuse in M55 | Limit |
|---|---|---|---|
| `payments.payment_reconciliation_findings` | M29 lines 276-397 | Immutable evidence for a paid invoice contradiction, including the exact prior paid-outbox state, attempt count, lease, publish time, supersede time, and `paid_outbox_may_have_escaped`. | Its allowed finding types are limited to late-finality contradiction, canonical reorg conflict, and additional exact transfer. Do not insert an activation-revocation-shaped fact unless M29's validated type contract is deliberately extended in a new migration. |
| `payments.process_paid_reconciliation_v1` | M29 lines 3002-4014; especially 3536-3584 and 3851-3960 | Canonical invoice-level escalation path. It locks the original `payment.paid` outbox, snapshots delivery uncertainty, kills an unpublished paid event, changes the invoice to `MANUAL_REVIEW`, appends status history, and emits `payment.manual_review` in one database transaction. | It discovers only its defined M29 findings. M55 must not copy its update sequence into another function; either feed a supported finding or add an explicit, guarded extension point. |
| M29 finding/history/outbox guards | M29 lines 1570-2052, 2080-2304, 2735-3000, and triggers 4154-4214 | Preserve the one-to-one alignment between finding, manual-review case, invoice version, history, and corrective outbox; block silent recovery from reconciled `MANUAL_REVIEW`. | These guards are deliberately strict. Bypassing them with direct table updates would create an unverifiable second state machine. |
| `fulfillment.holds` | M34 lines 9-79 | The sole durable fulfillment-containment/ACK record per invoice. Reuse `HOLD_PENDING`, `ACKNOWLEDGED`, and `MANUAL_REVIEW`. | `ACKNOWLEDGED` means the merchant reported a processing result. It is not a reversal mechanism and cannot retract an already delivered webhook or shipped order. |
| `fulfillment.create_paid_hold_v1` + `trg_invoice_create_fulfillment_hold` | M34 lines 81-104 | Automatically and transactionally creates one hold when an invoice becomes `PAID`. | Do not create a second M55 hold table or independently insert duplicate holds. |
| `fulfillment.bind_paid_delivery_v1` + `trg_webhook_delivery_bind_fulfillment_hold` | M34 lines 106-129 | Binds the single paid event/delivery identity to the hold and enforces invoice/store/version alignment. | The binding occurs when a delivery row is materialized; before that, the hold legitimately has no delivery identity. |
| `fulfillment.sync_invoice_manual_review_v1` | M34 lines 131-150 | Reuse the invoice transition as the canonical signal to move either `HOLD_PENDING` or `ACKNOWLEDGED` to fulfillment `MANUAL_REVIEW`, with audit. | This is why M55 must not separately update the hold when it already invokes the M29 invoice transition. |
| `fulfillment.acknowledge_v1` | M34 lines 171-264 | Sole authenticated/idempotent ACK boundary. It locks the hold, verifies tenant/API-key/source identity, accepts ACK while delivery is `PROCESSING` or `DELIVERED`, records audit, and routes merchant rejection to manual review. | ACK can race with the HTTP response because it is explicitly allowed during `PROCESSING` (lines 234-238). ACK therefore cannot be interpreted as proof that the local delivery row was already `DELIVERED`. |
| `fulfillment.process_hold_timeouts_v1` | M34 lines 266-293 | Existing timeout escalation and alert outbox. | Do not add an M55-specific ACK timeout worker. |
| `chain.chain_activation_impact_assessments_v1` and impacted transaction/invoice tables | M45 lines 14-38 | Immutable assessor/approver evidence, exact versus ambiguous attribution, impacted invoice snapshot, and containment classification. | The invoice classification is a snapshot. Later dispatcher or ACK state must be re-read under lock before acting. |
| `chain.create_revoked_activation_impact_assessment_v1` | M45 lines 68-79 | Reuse assessment idempotency, advisory serialization, immutable impacted facts, and `HOLD_REQUIRED` / delivered-risk / acknowledged-external-action classification. | Assessment creation does not contain anything. It ends in `PENDING_APPROVAL`. |
| `chain.approve_revoked_activation_impact_v1` | M45 lines 81-92 | Reuse separation of duties and the atomic containment transaction. For `HOLD_REQUIRED`, it terminalizes in-progress attempts, disables deliveries, kills unpublished outbox rows, moves the hold to manual review, closes the assessment, and writes audit. | It changes the fulfillment hold but not `payments.invoices.status`; it emits no corrective invoice event/history. For `DELIVERED_UNACKNOWLEDGED_RISK`, it changes only a pending hold to manual review. For `ACKNOWLEDGED_EXTERNAL_ACTION_REQUIRED`, it records the count but cannot undo external action. |
| M45 contained delivery/outbox fences | M45 lines 94-103 | Permanent anti-resurrection guards for contained `payment.paid` deliveries (`DISABLED`) and outbox rows (`DEAD`). | The fences apply to assessment rows classified `HOLD_REQUIRED`; they do not turn already published/delivered/acknowledged effects into contained effects. |
| `webhook.materialize_outbox_v1` | M30 lines 280-376 | Existing atomic conversion of an eligible outbox row into immutable webhook event + delivery, followed by outbox `PUBLISHED`. `ON CONFLICT` makes replay idempotent. | `PUBLISHED` is a database publication/materialization boundary, not proof of HTTP delivery. |
| `webhook.claim_deliveries_v1`, `complete_delivery_v1`, failure path | M30 lines 378-489, 532-588, 600-683 | Existing lease/fencing, durable attempt evidence, `PROCESSING` claim, `DELIVERED` completion, retries, and dead-letter handling. | The HTTP call is necessarily outside the database transaction. Exactly-once external delivery is impossible; delivery IDs and merchant-side deduplication remain mandatory. |

## Missing capability M55 must supply

1. A single orchestrator that joins a terminal M45 impact decision to the relevant invoice, M29 finding/manual-review evidence, M34 hold, paid outbox, webhook event, delivery, attempt, and ACK state under a documented lock order.
2. A validated mapping from activation revocation to an M29-compatible reconciliation cause. Today M29 has no activation-revocation finding type. This must be an explicit schema/function extension, not an unguarded direct insert.
3. A durable containment result that distinguishes at least: `PRE_PUBLICATION_CONTAINED`, `MATERIALIZED_NOT_SENT`, `SEND_OUTCOME_UNCERTAIN`, `DELIVERED_UNACKNOWLEDGED`, and `ACKNOWLEDGED_EXTERNAL_ACTION_REQUIRED`.
4. A corrective notification policy for cases where `payment.paid` was already `PUBLISHED`. M29 already emits `payment.manual_review`; M55 should reuse that event and must not invent a competing “unpaid” event without a versioned merchant contract.
5. Operator workflow/evidence for acknowledged external action. No database transaction can unship goods, cancel a downstream license, or recover funds after the merchant ACK.
6. Re-evaluation at approval time. M45's assessment-time `containment_action` cannot safely be treated as current when a delivery or ACK can advance between assessment and approval.

## Things M55 must not implement again

- No second `manual_review_cases`, reconciliation-finding, invoice-status-history, fulfillment-hold, webhook-event, delivery-attempt, or ACK table.
- No direct “set invoice to manual review” path parallel to `payments.process_paid_reconciliation_v1` and its guards.
- No second outbox publisher or webhook retry scheduler.
- No alternate ACK endpoint that writes `fulfillment.holds` directly.
- No deletion or mutation of published facts to make an escaped event appear contained.
- No claim of exactly-once webhook delivery and no inference that HTTP `2xx`, `DELIVERED`, or ACK proves downstream fulfillment state.

## SERIALIZABLE single-transaction feasibility

### Verdict

M55 cannot, with the currently exposed functions and constraints, safely perform M45 containment plus the complete M29 invoice reconciliation in one `SERIALIZABLE` transaction. This is a hard incompatibility, not merely a performance preference:

1. `payments.process_paid_reconciliation_v1` explicitly rejects every isolation level except `READ COMMITTED` (M29 lines 3076-3083). Calling it inside an M55 `SERIALIZABLE` transaction fails with SQLSTATE `25001`.
2. M45 approval acquires its mutable suffix in the order active delivery attempts -> deliveries -> outbox -> fulfillment hold -> assessment update (M45 lines 83-90). M29 first holds its scan-state row and invoice, then an open manual-review case, then the paid outbox (M29 lines 3089-3092, 3195-3197, 3499-3504, and 3536-3544). Calling one boundary from the other would compose incompatible lock prefixes and can invert the global M55 order.
3. The M29 invoice transition cannot be split internally at an arbitrary point. Its deferred `ct_assert_paid_reconciliation_invoice` requires, at commit, one exact finding, one exact history row, and one exact `payment.manual_review` outbox row for the new invoice version (M29 lines 2735-2996 and 4248-4276).
4. The present M29 finding check constraint has no activation-revocation finding type (M29 lines 331-356). Directly inserting an invented type fails before the deferred transition checks are even reached.
5. M29 builder functions are not public construction APIs. `build_paid_reconciliation_history_v1(finding_id)` and `build_paid_reconciliation_outbox_v1(finding_id)` read an already inserted finding and its bound case; the outbox builder additionally reads the invoice and payment intent (M29 lines 2586-2733). Their execute privileges are revoked from runtime roles, including `w2cpay_reconciler` (M29 lines 4295-4322); only the owner-executed `SECURITY DEFINER` reconciliation function can use them as designed.

Therefore M55 should retain the two-transaction boundary already required by `m55-global-lock-contract.md`:

- Transaction 1, `SERIALIZABLE`: lock and reread activation/impact plus the M45 suffix; contain attempts/deliveries/unpublished paid outbox and move the existing fulfillment hold to manual review; commit the terminal assessment and audit evidence.
- Transaction 2, independently retried: consume the durable contained assessment/impacted-invoice fact and invoke a deliberately extended M29 reconciliation boundary that creates the case, finding, invoice transition, exact history, and single corrective outbox atomically under its supported isolation/lock contract.

M55 must not “solve” the isolation mismatch by weakening Transaction 1 to `READ COMMITTED`, changing the session isolation from inside a function, disabling deferred triggers, or duplicating M29 SQL in application code.

### No new handoff or attempt table is required

The two-transaction design does not require a new M55 handoff table. The durable handoff already exists as the terminal M45 assessment plus `chain.chain_activation_impacted_invoices_v1`. Transaction 2 can select contained impacted invoices whose payment invoice has not yet acquired the corresponding M29 reconciliation generation. A crash before Transaction 2 leaves that predicate true; a crash after commit leaves the immutable finding/invoice version/outbox tuple and makes replay a no-op/conflict-resolve path.

Likewise, no new M55 attempt table is needed for correctness. PostgreSQL serialization/deadlock retries are whole-transaction application retries; terminal success is observable from the assessment, impacted invoice, invoice version/status, finding, and outbox. Existing `audit.audit_logs` can record operator-visible failures if required. A dedicated attempt table would be justified only by a separately approved operational telemetry requirement, never as the source of payment or containment truth.

This handoff is viable only after a new migration deliberately extends the M29 finding contract for activation revocation and exposes one owner-controlled reconciliation entry point. With the schema exactly as it stands, M45 containment can complete, but M29 cannot represent the new cause; application code must fail closed and leave the invoice/hold for manual review rather than forge an existing finding type.

### Existing outbox contract that Transaction 2 must reuse

`infra.outbox_events` requires `event_id`, aggregate type/id/version, event type, and an object payload no larger than 65,536 bytes. `aggregate_version` must be at least one. It has two relevant uniqueness boundaries (core schema lines 1068-1104):

- global unique `event_id`;
- unique `(aggregate_type, aggregate_id, aggregate_version, event_type)`.

For M29, the deferred invoice assertion is stricter than the table key: it requires exactly one outbox event of any type at the new invoice version, and that row must be `payment.manual_review` with `jsonb` value equal to `build_paid_reconciliation_outbox_v1(finding_id)` (M29 lines 2971-2995). Transaction 2 must therefore use the post-increment `invoice_version` as `aggregate_version`; it cannot insert a placeholder event in Transaction 1, cannot emit two corrective event types at that version, and cannot substitute a generic M45 payload.

The M29 process creates `event_id` as a fresh `evt_` plus UUIDv7 and relies on the aggregate tuple for semantic idempotency (M29 lines 3942-3960). A retry should first resolve the durable finding/invoice generation and return the existing row; it must not generate a new invoice version merely because the caller lost the previous response.

### Required lock/commit ordering

For Transaction 1 use the M55 global order and M45 suffix exactly: immutable candidate pre-read; activation and revocation protection; invoice identity reread; then active delivery attempts, deliveries, paid outbox, and fulfillment hold in stable ID order. Commit without acquiring a new outbox row after the hold lock.

Transaction 2 starts with no Transaction-1 locks. Its extended M29 entry point owns its complete order and transaction: serialize the reconciliation work item/cursor, lock invoice, validate allocation/settlement/finality and existing case, lock the original paid outbox, insert or validate the case and immutable finding, preserve `PUBLISHED` or verify the already `DEAD` contained state, update invoice, let M34 synchronize the hold idempotently, insert exact history and corrective outbox, then commit. SQLSTATE `40001` or `40P01` retries the whole transaction from a fresh snapshot.

The original paid outbox and the corrective outbox are different aggregate versions and event types. M45's anti-resurrection trigger continues to fence the original contained `payment.paid`; M29's guard makes the original snapshot and corrective reconciliation identity immutable. Neither boundary should be relaxed to make the two functions callable in one transaction.

## Paid-event state sequences and crash points

The states below cross three ledgers. `PENDING/PROCESSING/PUBLISHED` are outbox states, `DELIVERED` is a webhook-delivery state, and `ACK` is represented by `fulfillment.holds.state='ACKNOWLEDGED'`. They are not one SQL enum or one transaction.

### 1. `PENDING` — atomic pre-publication containment

Normal creation transaction:

`invoice -> PAID` + status history + `payment.paid` outbox `PENDING` + fulfillment `HOLD_PENDING` (the hold is created by the M34 invoice trigger) -> commit.

Reconciliation/containment transaction:

lock invoice/finding inputs and the exact paid outbox row -> snapshot pristine `PENDING` evidence -> set paid outbox `DEAD` -> set invoice `MANUAL_REVIEW` -> M34 trigger moves the hold to `MANUAL_REVIEW` -> append history -> insert `payment.manual_review` outbox -> commit.

Crash points:

- Before commit: every change rolls back; the paid event remains eligible.
- After commit: the paid event is durably dead and the corrective event/history/hold transition are durable together.
- Concurrency: M29's `FOR UPDATE` plus compare-all-columns update fails with `40001` if the paid outbox changed (M29 lines 3536-3544 and 3855-3896).
- Only a pristine never-attempted `PENDING` row yields `paid_outbox_may_have_escaped=false` (M29 lines 3576-3584). A reused/failed/leased row is uncertain even if not published.

### 2. `PROCESSING` — leased outbox, one containment transaction but uncertain escape

Transaction A (publisher claim, where used): `PENDING/FAILED -> PROCESSING`, set lease owner/deadline, commit.

Transaction B (either publisher completion or containment) races on the same row:

- Publication path: materialize `webhook.events` + `webhook.deliveries`, set outbox `PUBLISHED`, commit.
- M29/M45 containment path: lock the row, set it `DEAD`, clear lease, record the reason, and commit with the relevant finding/hold/audit changes.

Crash points:

- Publisher crashes after claim but before materialization: lease expiry permits replay; no external HTTP effect is implied by outbox `PROCESSING` alone.
- Publisher materializes and commits first: containment observes `PUBLISHED` and must preserve the immutable paid event.
- Containment commits first: M45 fences prevent resurrection for its contained `HOLD_REQUIRED` set; M29 guards preserve its dead original event.
- Because M29 marks every non-pristine state as `paid_outbox_may_have_escaped=true`, M55 must report uncertainty rather than downgrade `PROCESSING` to “not sent.”

### 3. `PUBLISHED` — atomic materialization, no retraction

One database transaction in `webhook.materialize_outbox_v1` inserts/reuses the webhook event, inserts/reuses its delivery, and sets the outbox to `PUBLISHED` (M30 lines 336-368).

Containment is now a second transaction: preserve the published paid fact -> move invoice/hold to manual review through the existing guarded path -> publish the versioned corrective `payment.manual_review` event.

Crash points:

- Before materialization commit: neither webhook rows nor `PUBLISHED` survive.
- After materialization commit: the delivery is durable and eligible for dispatch; changing the original outbox to `DEAD` would falsify history. M29 explicitly leaves a prior `PUBLISHED` row untouched (M29 lines 3851-3854).
- Crash after publication but before corrective transaction: paid delivery may proceed. The reconciler must be idempotent and resume from durable finding/assessment evidence.

### 4. `DELIVERED` — two transactions around an external side effect

Transaction A: `claim_deliveries_v1` moves a delivery to `PROCESSING`, increments its attempt/lease generation, and inserts an `IN_PROGRESS` attempt -> commit.

External step: worker sends the signed HTTP request. The merchant may process it and may ACK while the response is still in flight.

Transaction B: on verified HTTP `2xx`, `complete_delivery_v1` changes `PROCESSING -> DELIVERED` and `IN_PROGRESS -> SUCCEEDED` under the matching lease generation -> commit.

Crash points:

- Before send: lease expiry causes another attempt; merchant deduplicates by delivery ID.
- During send / after merchant accepts but before Transaction B: local state remains `PROCESSING`; the outcome is unknowable and a retry can duplicate the HTTP request. This is the principal unavoidable crash window.
- After Transaction B: delivery evidence is durable, but it proves only HTTP acceptance, not fulfillment.
- M45 correctly classifies a delivered, unacknowledged paid event as `DELIVERED_UNACKNOWLEDGED_RISK`; it moves the hold to manual review but cannot retract the request (M45 lines 76 and 89).

### 5. `ACK` — separate authenticated merchant transaction

The merchant calls the ACK API using the bound invoice/event/delivery/version and an idempotency key. `fulfillment.acknowledge_v1` locks the hold, verifies active tenant and API-key versions, verifies the delivery is `PROCESSING` or `DELIVERED`, and atomically writes `ACKNOWLEDGED` (or `MANUAL_REVIEW` for `REJECTED`) plus audit; rejection also emits `fulfillment.manual_review` in the same transaction.

Crash points:

- Merchant fulfilled but crashed before ACK request: gateway remains `HOLD_PENDING`; timeout/manual review is correct because external state is unknown.
- ACK request reached the gateway but transaction rolled back: no ACK is durable; the same idempotency key safely retries.
- ACK transaction committed but response was lost: retry returns `REPLAYED` only when API key, idempotency hash, fingerprint, processing result, and order status match (M34 lines 212-229).
- ACK may commit while delivery remains `PROCESSING` (M34 lines 234-238). Therefore the state tuple can temporarily be `delivery=PROCESSING, hold=ACKNOWLEDGED`.
- Once ACK is durable, later activation containment is `ACKNOWLEDGED_EXTERNAL_ACTION_REQUIRED`; automated database containment is insufficient and an operator must reconcile downstream fulfillment (M45 lines 36 and 76).

## Required M55 decision matrix

| Observed durable state | Safe automatic action | Required result |
|---|---|---|
| Outbox pristine `PENDING`, no delivery/ACK | Kill paid outbox and invoke guarded invoice reconciliation atomically | `PRE_PUBLICATION_CONTAINED` |
| Outbox `PROCESSING`, no materialized delivery | Fence/kill under lock; retain uncertainty flag | `SEND_OUTCOME_UNCERTAIN` unless independent evidence proves no materialization/send |
| Outbox `PUBLISHED`, delivery `PENDING/RETRYING` | Disable delivery under the existing containment fence; preserve published outbox; emit corrective event | `MATERIALIZED_NOT_SENT` |
| Delivery `PROCESSING` | Terminalize attempt and disable only under the existing M45 transaction; assume HTTP may have escaped | `SEND_OUTCOME_UNCERTAIN` |
| Delivery `DELIVERED`, hold `HOLD_PENDING` | Move hold/invoice to manual review; preserve immutable delivery evidence | `DELIVERED_UNACKNOWLEDGED` |
| Hold `ACKNOWLEDGED` (delivery may be `PROCESSING` or `DELIVERED`) | Do not claim automatic containment; create operator evidence/work item | `ACKNOWLEDGED_EXTERNAL_ACTION_REQUIRED` |
| Hold already `MANUAL_REVIEW` | Idempotently append only new immutable cause evidence | `ALREADY_MANUAL_REVIEW` |

## Audit verdict

The reusable database foundation is substantial. M29 already supplies the correct atomic invoice reconciliation and immutable evidence model; M34 supplies the only acceptable hold and ACK boundary; M45 supplies assessment, separation of duties, pre-send fencing, and anti-resurrection guards. M55 should be a thin, lock-ordered orchestration and reporting layer plus a deliberate extension for activation-revocation reconciliation cause. Reimplementing any of those state machines would create contradictory sources of truth and weaken the existing crash-safety guarantees.
