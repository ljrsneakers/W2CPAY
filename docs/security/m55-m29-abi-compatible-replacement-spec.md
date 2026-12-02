# M55 M29 ABI-compatible reconciliation replacement specification

> Schema56 precedence (2026-08-03): ADR-011 replaces the post-paid
> no-Allocation rule for a real additional transfer and the older first
> surplus status mapping. The remaining M29 evidence, ACK, lock and retry
> contracts continue to constrain the unactivated Schema56 candidate.

Status: **BLOCKED design specification**. No Schema 55 migration, function or
grant is created. Schema 54 behavior remains authoritative.

## Frozen public ABI and ACL

The replacement preserves exactly:

```sql
payments.process_paid_reconciliation_v1(integer)
RETURNS TABLE(examined bigint, escalated bigint, appended bigint, skipped bigint)
```

It remains VOLATILE, PARALLEL UNSAFE, SECURITY DEFINER, owned by
`w2cpay_state_owner`, with EXECUTE granted only to `w2cpay_reconciler`. Existing
stable result meanings and argument range remain compatible. No new relation
DML is granted to the Reconciler.

The ABI function becomes a thin database-owned router. It must not retain the
old monolithic writer body and must not depend on M34
`sync_invoice_manual_review_v1` to mutate a Hold.

## Separate entry points and isolation

Two callers share reviewed builders and assertions, not transaction entry:

```text
Legacy worker:
  process_paid_reconciliation_v1(limit)             READ COMMITTED
      → process_m29_reconciliation_bundle_rc_v2(limit)

Future M55 matcher:
  process_m55_containment_owner_v1(limit)            SERIALIZABLE
      → process_m55_prepaid_bundle_serializable_v1(...)
      → process_m29_postpaid_bundle_serializable_v1(...)
```

The READ COMMITTED ABI rejects any other isolation level as today. It performs
only post-paid Finding reconciliation and never creates a new funding
Allocation. The future M55 entry rejects non-SERIALIZABLE transactions and is
the only path that may run the pre-paid V3 allocator.

Neither entry calls the other, changes isolation mid-transaction, or retains a
snapshot/digest across retry. Shared internal helpers must be pure builders or
locked-row bundle routines whose lock preconditions are explicit.

## M34 replacement prerequisite

Before routing the ABI, a migration removes
`trg_invoice_sync_fulfillment_manual_review`. Its function becomes a revoked
`55000` tombstone. No generic Invoice trigger may write `fulfillment.holds`.

The centralized bundle exclusively decides Hold disposition. A deferred
constraint trigger may only verify the finished Invoice/Finding/case/history/
Outbox/Hold/audit bundle; it cannot UPDATE or repair anything.

ACK Hold rows are whole-row immutable. Attempted UPDATE with
`NEW IS DISTINCT FROM OLD`, DELETE, or TRUNCATE containing ACK raises `23514`.
An acknowledged post-paid finding therefore records
`ACKNOWLEDGED_EXTERNAL_ACTION_REQUIRED`; it never downgrades the Hold.

## Common bundle lock order

After candidate-specific authority locks, both reconciliation bundles use this
suffix for every affected Invoice, sorting each set by UUID:

1. M29 case and Finding rows `FOR UPDATE`;
2. active `webhook.delivery_attempts FOR UPDATE`;
3. affected `webhook.deliveries FOR UPDATE`;
4. prior paid and candidate manual-review `infra.outbox_events FOR UPDATE`;
5. create-or-get canonical manual-review Outbox while still in the Outbox step;
6. `fulfillment.holds FOR UPDATE`;
7. audit append and read-only explicit/deferred bundle assertions.

No Hold is locked before attempts, delivery and Outbox work. No Outbox row is
inserted after the Hold lock. Batch candidate keys are sorted before locking.

The legacy READ COMMITTED route uses row locks and existing uniqueness fences;
when a source row changes it returns/raises the existing serialization outcome.
The future M55 route additionally relies on SERIALIZABLE predicate protection
and whole-transaction `40001` retry. `40P01` always retries the complete outer
transaction, never an inner write.

## ABI-compatible post-paid bundle

The replacement preserves M29 candidate scan cursor and immutable Finding
fingerprints. For each PAID/MANUAL_REVIEW candidate it:

* locks/rereads the settlement context and trigger evidence;
* creates no Allocation for the trigger cause;
* reuses `payment_reconciliation_findings`, `manual_review_cases`,
  `build_paid_reconciliation_history_v1`,
  `build_paid_reconciliation_outbox_v1` and read-only deferred assertions;
* snapshots paid Outbox/delivery uncertainty in the Finding;
* transitions PAID→MANUAL_REVIEW once, or appends a new fingerprint Finding to
  an already MANUAL_REVIEW Invoice without inventing another status transition;
* creates exactly one canonical `payment.manual_review` Outbox for the resulting
  generation, or the contained terminal collision shape;
* changes only `HOLD_PENDING→MANUAL_REVIEW`; ACK stays byte-identical.

The returned counters retain M29 meanings: `escalated` counts PAID Invoices
newly moved to review, `appended` counts new evidence for an already reviewed
Invoice, and `skipped` includes ineligible/idempotent candidates according to
the current ABI contract.

## Future SERIALIZABLE M55 branch

The M55 entry first follows Asset→Transaction and the complete V3 lock/reread
contract. Pre-paid exact/partial funding follows the reviewed funding machine.
Pre-paid overpayment inserts the validated V3 Allocation, sets
`funding_outcome='OVERPAID'`, and transitions directly once to MANUAL_REVIEW,
then invokes the already-locked bundle suffix.

Post-paid evidence never invokes that allocator. It invokes the SERIALIZABLE
post-paid bundle with an explicit no-new-Allocation assertion.

## Outbox collision fail-safe

Create-or-get verifies exact aggregate type, Invoice ID, resulting version,
event type and canonical builder payload. Exact conflict is idempotent success.

Mismatch is not notification success and must not roll back containment. In the
same bundle transaction, preserve attempted/PUBLISHED evidence or mark only an
unattempted conflict DEAD; finish Invoice/case/Finding/history/Hold containment;
append `V55_OUTBOX_COLLISION_TERMINAL` with expected/observed payload hashes to
the existing Finding/case/audit evidence; emit neither an alternate queue row
nor `payment.paid`. Deferred assertions accept missing canonical manual-review
Outbox only for this exact contained incident shape.

## Required assertions

Explicit and deferred checks prove tenant identity, stable Invoice/Finding/case
binding, settlement and trigger evidence, no post-paid trigger Allocation,
single Invoice transition, exact M29 history/payload, exact Outbox or terminal
incident, no second paid event, and ACK byte identity. Assertions are read-only.

## Compatibility and crash tests

Before replacing the ABI: catalog signature/owner/ACL equality; all M29 result
counters and finding-type regressions; READ COMMITTED enforcement; M34 writer
absence; ACK whole-row negatives; attempts→deliveries→Outbox→Hold two-session
tests; Outbox replay/collision; crash before/after commit; MANUAL_REVIEW append;
M45 containment regression; zero post-paid Allocations; Restore round trip; and
unchanged M52 `55000`. Until then this specification remains BLOCKED.
