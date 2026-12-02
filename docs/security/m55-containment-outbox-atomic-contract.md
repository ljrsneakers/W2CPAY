# M55 containment and Outbox atomic contract

> Schema56 precedence (2026-08-03): ADR-011 supersedes this draft's rule that
> a real post-paid additional transfer creates no Allocation and its rule that
> first surplus uses Invoice `MANUAL_REVIEW`. Schema56 records every confirmed
> transfer as immutable money, uses stable `OVERPAID` for first surplus, and
> uses `MANUAL_REVIEW` only after a historical PAID fact. Lock order, ACK
> whole-row immutability, Outbox fencing and external-action evidence here
> remain required. No Schema56 runtime capability is activated.

Status: **BLOCKED design input only**. This document creates no migration, grant
or runtime authority. Schema 54 and the matcher SQLSTATE `55000` gate remain
authoritative. The M34 trigger prerequisite below is unresolved in Schema 54;
M55 must not be implemented or activated before it is replaced and tested.

## Blocking M34 prerequisite

Schema 54 still has M34 `fulfillment.sync_invoice_manual_review_v1`, invoked by
`trg_invoice_sync_fulfillment_manual_review` during Invoice status UPDATE. It
updates `fulfillment.holds` before the owner command can finish the shared M45
attempts → deliveries → Outbox → hold sequence. It also changes both
`HOLD_PENDING` and `ACKNOWLEDGED` to `MANUAL_REVIEW`. This is a real lock-order
inversion and destroys irreversible acknowledgement evidence.

A prerequisite migration must remove that trigger behavior before M55:

* drop/replace `trg_invoice_sync_fulfillment_manual_review` and make the old
  function non-executable by runtime roles;
* centralize the hold transition inside the single owner command, after attempts,
  deliveries and Outbox are locked;
* permit only `HOLD_PENDING → MANUAL_REVIEW`; preserve `ACKNOWLEDGED` exactly;
* move the hold audit append into that owner command so Invoice, Finding, Outbox,
  hold and audit remain one atomic unit;
* add a deferred assertion that a PAID→MANUAL_REVIEW transition was produced by
  this complete owner-controlled bundle, not arbitrary Invoice UPDATE.

Until fresh/upgrade, two-session lock inversion and ACK immutability tests pass,
this document remains BLOCKED.

## Decision: one database transaction, no handoff queue

M55 must reuse M29 `payment_reconciliation_findings`, `manual_review_cases`,
Invoice history/payload builders and deferred assertions, together with the real
`infra.outbox_events` relation. It must not add a manual-review handoff table,
claim lease, attempt state machine or a second event queue.

The atomicity requirement is direct: the Invoice disposition, M29 Finding and
case, fulfillment safety state, audit record and the canonical
`payment.manual_review` Outbox row commit in one PostgreSQL transaction or all
roll back. A marker cannot substitute for the real Outbox row.

This is feasible only when the command follows the shared M45 suffix order:

```text
active delivery_attempts FOR UPDATE, id order
→ affected deliveries FOR UPDATE, id order
→ affected infra.outbox_events FOR UPDATE, id order
→ create-or-get payment.manual_review Outbox
→ fulfillment.holds FOR UPDATE, invoice id order
```

The command must not acquire delivery, Outbox or attempt locks after locking a
hold. Its Outbox insert occurs in the Outbox step, before the hold lock. M45
resurrection triggers remain the final database backstop.

## Two disjoint entry paths

### A. Pre-paid funding allocation

This is the only path that creates a new V3 cumulative Allocation. It accepts no
caller-certified evidence. Under `SERIALIZABLE`, it executes the global M55 lock
contract and rereads the complete V3 graph, allocation sum and Invoice state.

It is eligible only while the Invoice is in a pre-paid state such as `PENDING`,
`PARTIAL` or `CONFIRMING`. After inserting the Allocation and recomputing totals:

* exact funding follows the ordinary paid transition contract;
* underpayment remains partial according to the reviewed funding state machine;
* overpayment sets `funding_outcome='OVERPAID'`, but Invoice `status` transitions
  exactly once to `MANUAL_REVIEW`. It must not transition through an `OVERPAID`
  status and then transition again.

The overpaid branch creates/reuses one M29 manual-review case, appends one
Finding and one status-history record, inserts or verifies the one canonical
`payment.manual_review` Outbox row, then places a non-acknowledged fulfillment
hold into `MANUAL_REVIEW`. All are tied to the same resulting Invoice version.

### B. Post-paid reconciliation

An Invoice already `PAID` or already externally observable is never sent back
through the allocation path. A later transfer, finality contradiction, V3
revocation or canonical conflict enters an M29 reconciliation extension.

This path does not create a second funding Allocation for the post-paid trigger,
and the Finding cause is never an Allocation. It may reference the original
settlement Allocation only as immutable settlement context. It records the trigger
transaction/evidence in the Finding, as M29 already does for
`ADDITIONAL_EXACT_TRANSFER`, late finality contradiction and reorg conflict.

The Invoice transitions to `MANUAL_REVIEW` once. If it is already
`MANUAL_REVIEW`, reconciliation appends a new Finding only when the immutable
fingerprint is new; it does not repeat the status transition. Existing received
and confirmed amounts, paid time and original funding outcome remain evidence.

## External-effect and hold matrix

The transaction snapshots attempts, deliveries and prior `payment.paid` Outbox
before touching the hold:

| Existing external state | Required action |
|---|---|
| Paid Outbox `PENDING`, zero attempts, never locked | Atomically mark it `DEAD`, create manual-review Outbox, then move an unacknowledged hold to `MANUAL_REVIEW`. |
| Attempt `IN_PROGRESS`, delivery or Outbox `PROCESSING` | Preserve uncertainty evidence, stop future paid retry where M45 permits, create manual-review Outbox, and move only an unacknowledged hold to `MANUAL_REVIEW`. |
| Paid Outbox `PUBLISHED` or delivery `DELIVERED` | Preserve the immutable external effect and delivery evidence. Create manual-review Outbox; never pretend paid notification was recalled. |
| Hold `ACKNOWLEDGED` | Preserve `ACKNOWLEDGED` exactly. Never downgrade or rewrite it to `MANUAL_REVIEW`, `HOLD_PENDING` or another state. Record `ACKNOWLEDGED_EXTERNAL_ACTION_REQUIRED` in the Finding/case. |
| No prior paid effect | Create manual-review Outbox and move an unacknowledged hold to `MANUAL_REVIEW`. |

`PUBLISHED`, `DELIVERED` and `ACKNOWLEDGED` are irreversible facts. Invoice may
become `MANUAL_REVIEW`, but the hold/delivery/Outbox rows retain those facts.
There is never a second `payment.paid` event.

## Reused M29 persistence model

M55 extends `payments.payment_reconciliation_findings` with a disjoint V3 cause;
it does not replace the relation. A future migration may add nullable columns:

```sql
trigger_v3_provenance_transaction_id uuid
trigger_v3_aggregation_id uuid
trigger_v3_promotion_id uuid
trigger_v3_activation_id uuid
trigger_v3_finality_decision_id uuid
trigger_v3_cumulative_evidence_sha256 bytea
```

All are present only for `V3_CUMULATIVE_MANUAL_REVIEW` and absent for existing
M29 types. Composite foreign keys mirror M54 Allocation topology:
provenance↔transaction↔aggregation, promotion↔aggregation↔activation, and
finality decision↔transaction. The canonical evidence digest is exactly 32
bytes and is rebuilt from locked database facts.

No foreign key may reference `payments.invoices.invoice_version`: it is mutable.
Tenant identity is proven through existing stable relationships:

* Finding → Invoice by immutable Invoice ID;
* Finding → `manual_review_cases`, whose Merchant, Store and Invoice must equal
  the current locked Invoice tuple;
* Invoice → PaymentIntent using existing `(payment_intent_id,store_id,
  merchant_id)` foreign key;
* Outbox → Invoice is enforced by deferred assertion over `aggregate_type`,
  `aggregate_id`, `aggregate_version`, event type and payload, not by an FK to
  mutable Invoice version.

M29's unique `(invoice_id,review_invoice_version)` Finding constraint and
Outbox unique `(aggregate_type,aggregate_id,aggregate_version,event_type)` are
the generation/idempotency fences. The resulting Invoice version is captured as
immutable scalar evidence in Finding, history and Outbox; it is never an FK
parent key.

## Atomic database command blueprint

Two owner-controlled functions are sufficient; neither receives payload JSON,
status, amounts or event IDs from a caller:

```text
payments.process_v3_prepaid_funding_v1(limit)
  -> examined, allocated, paid, manual_reviewed, skipped

payments.process_v3_postpaid_reconciliation_v1(limit)
  -> examined, findings_appended, invoices_escalated, skipped
```

Both derive candidates and evidence inside PostgreSQL. The pre-paid function is
the future matcher and stays ungranted until its complete V3/security/concurrency
suite passes. The post-paid function should extend or delegate to M29
tables, canonical builders and deferred assertions. It must **not** call the old
`process_paid_reconciliation_v1` end-to-end because that function and M34's
Invoice trigger do not implement M55's M45 lock order. Only read-only builders,
stable evidence functions, tables and assertions may be reused inside the new
owner command after their lock assumptions are reviewed.

For each candidate, the function must:

1. lock and reread all authority facts;
2. establish whether it is the pre-paid allocation or post-paid reconciliation
   path before any write;
3. create/reuse the M29 case and construct the immutable Finding fingerprint;
4. snapshot and fence the prior paid effect in M45 order;
5. build the expected history and manual-review Outbox payload using M29
   database builders;
6. insert Finding, transition Invoice at most once, append history, create-or-get
   the exact Outbox row, apply hold action without downgrading irreversible
   states, and append audit evidence;
7. rely on deferred assertions to reject any incomplete combination at commit.

Create-or-get means `INSERT ... ON CONFLICT` may return the existing Outbox only
after verifying exact Invoice, aggregate version, event type and byte-equivalent
canonical payload. A collision mismatch is never treated as success and must
branch to the contained terminal-incident shape below instead of aborting away
the safety writes.

However, simply raising would also roll back containment and could release a
real payment risk. Activation therefore requires proving mismatch unreachable
for every ordinary writer: all manual-review producers must use the same
database builder, aggregate generation allocator and owner command; direct
Outbox DML is revoked; and a deferred assertion binds the canonical payload.

Defense in depth still handles a pre-existing corrupt/colliding row. The owner
command must not throw before containment. In the same transaction it:

1. preserves PUBLISHED/attempted collision evidence, or marks an unattempted
   conflicting row DEAD;
2. completes Invoice MANUAL_REVIEW, case, Finding and M45 hold containment;
3. records `V55_OUTBOX_COLLISION_TERMINAL` in the existing M29 Finding/case and
   appends an audit incident with both expected and observed payload digests;
4. emits no replacement event and no `payment.paid` event.

The prerequisite deferred assertion must accept this one terminal shape only
when exact collision evidence, contained hold disposition and audit incident
coexist. This is not a new queue or state machine: the durable terminal incident
is the existing Finding + case + audit bundle. It requires operator remediation
and can never be translated into notification success.

## Crash and concurrency semantics

There is no intermediate claim to recover:

* crash or SQL error before commit leaves no Allocation, disposition, Finding,
  case, history, Outbox, hold change or audit row;
* crash after commit leaves all of them, including the real Outbox, durable;
* retry derives the same Finding fingerprint and Invoice generation, verifies
  existing case/history/Outbox, and returns idempotently;
* two sessions serialize on Asset/Transaction/Invoice and M45 suffix locks;
  `40001` or `40P01` aborts the whole transaction and retries from candidate
  discovery with a new assertion clock;
* a uniqueness or payload mismatch is not retryable success.

## Restore design

No new handoff or attempt Restore domain is needed. The future schema revision
updates the existing M29 reconciliation Finding projection to include the V3
authority columns and digest. Existing domains for Invoices, Allocations,
manual-review cases, history, Outbox, holds and audit remain authoritative.

Restore verification must reject: V3 Finding without exact M54 topology;
MANUAL_REVIEW Invoice without its case/Finding/history/manual-review Outbox;
manual-review Outbox with tenant, generation or payload mismatch; a downgraded
ACKNOWLEDGED hold; duplicate paid event; or an Allocation created by the
post-paid reconciliation path. Rollback is refused once V3 Findings exist.

## Required tests before activation

Fresh and upgrade migration tests; pre-paid exact/partial/overpaid matrix;
post-paid additional transfer/finality/revocation/reorg matrix; one Invoice
transition only; mutable invoice-version FK absence; M45 lock-order two-session
tests; PENDING/PROCESSING/PUBLISHED/DELIVERED/ACKNOWLEDGED cases; no hold
downgrade; create-or-get collision; crash before and after commit; SERIALIZABLE
retry; Restore round trip; runtime ACL denial; and proof that every escalation
creates exactly one `payment.manual_review` and zero new `payment.paid` events.
