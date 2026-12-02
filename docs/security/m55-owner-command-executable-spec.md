# M55 centralized owner command executable database specification

> Schema56 precedence (2026-08-03): ADR-011 replaces this draft's
> no-post-paid-Allocation and first-surplus-to-`MANUAL_REVIEW` money semantics.
> Its lock, idempotency, ACK immutability and containment requirements remain
> inputs to the unactivated Schema56 candidate.

Status: **BLOCKED specification**. No Schema 55 migration or runtime grant exists.
This specifies the minimum database implementation required before the M52
matcher stub may be reconsidered.

## Command boundary

The only writer is a future `SECURITY DEFINER` function owned by
`w2cpay_table_owner`:

```sql
payments.process_m55_containment_owner_v1(p_limit integer)
RETURNS TABLE(examined bigint, allocated bigint, paid bigint,
              manual_reviewed bigint, incidents bigint, skipped bigint)
```

It derives candidates inside PostgreSQL. It accepts no Invoice status, amount,
payload, Hold state, Outbox ID or evidence digest from a caller. Initial
migration grants EXECUTE to nobody. A later activation migration may grant only
the dedicated matcher capability after the full test gate.

The function requires `SERIALIZABLE`, bounded `p_limit`, fixed UTC formatting
and the M55 global lock order. SQLSTATE `40001`/`40P01` abort the complete call.

## Replacing M34

The prerequisite migration must drop
`trg_invoice_sync_fulfillment_manual_review`. It must not replace it with an
immediate or deferred generic Invoice trigger that writes Holds.
`fulfillment.sync_invoice_manual_review_v1()` is revoked and replaced by a
fail-closed tombstone raising `55000`, so a stale dependency cannot mutate a
Hold. Only the owner command below may combine Invoice MANUAL_REVIEW with a Hold
decision.

A deferred assertion trigger may read and reject an incomplete bundle, but may
not repair or write it. It proves that every new PAID→MANUAL_REVIEW transition
has the exact Finding, case, history, Outbox or terminal collision incident,
Hold disposition and audit rows created by the owner command.

ACK evidence is whole-row immutable:

```plpgsql
IF OLD.state='ACKNOWLEDGED' AND NEW IS DISTINCT FROM OLD THEN
  RAISE EXCEPTION USING ERRCODE='23514';
END IF;
```

DELETE of an ACK row is rejected. TRUNCATE is rejected when an ACK exists.
There is no allow-list of mutable ACK columns.

## Candidate branches

The command determines the branch after locks and a complete reread.

### Prepaid

Invoice status is `PENDING`, `PARTIAL` or `CONFIRMING`. This branch alone may
insert a validated M54-shaped V3 Allocation. It recomputes the locked Allocation
SUM. Exact and partial outcomes follow their reviewed states. Overpayment writes
`funding_outcome='OVERPAID'` and transitions Invoice directly, once, to
`MANUAL_REVIEW`; `OVERPAID` is not an intermediate Invoice status.

The branch creates one M29 `manual_review_cases` row and one extended M29
Finding for the new Allocation/V3 authority graph.

### Postpaid

Invoice is `PAID` or already `MANUAL_REVIEW`. This branch inserts no Allocation.
The trigger transaction, contradiction, revocation or reorg is the Finding cause;
the original settlement Allocation is context only. The implementation extends
M29 Finding constraints for V3 cause columns but does not call
`process_paid_reconciliation_v1` end-to-end.

If status is PAID it transitions once to MANUAL_REVIEW. If already
MANUAL_REVIEW, a new immutable Finding fingerprint may append evidence without
another status transition or version transition invented solely to obtain an
event key.

## Use of M29

Reuse these pieces after reviewing their inputs:

* `payments.payment_reconciliation_findings` and `manual_review_cases`;
* canonical evidence/fingerprint functions;
* `build_paid_reconciliation_history_v1` and
  `build_paid_reconciliation_outbox_v1`;
* M29 deferred Invoice/Finding/history/Outbox assertions.

Do not call the old M29 processor as a nested writer. The new command reproduces
its reviewed evidence construction around the new lock order. Builders receive
only the just-inserted locked Finding ID. Their output is compared exactly with
history and Outbox payload.

## Per-candidate executable sequence

After the global authority locks and branch decision:

1. Lock existing relevant M29 case/Finding rows by `(created_at,id)`.
2. For prepaid, insert Allocation and recompute SUM; for postpaid, prove no new
   Allocation row is created.
3. Derive Finding fingerprint, evidence JSON/SHA-256, reason and resulting
   Invoice version; create-or-get exact case and Finding.
4. Lock active `webhook.delivery_attempts` UUID-ascending `FOR UPDATE`.
5. Lock affected `webhook.deliveries` UUID-ascending `FOR UPDATE`.
6. Lock prior paid and colliding manual-review `infra.outbox_events`
   UUID-ascending `FOR UPDATE`.
7. Classify prior paid effect. DEAD only an unattempted PENDING paid row;
   preserve PROCESSING uncertainty and PUBLISHED/DELIVERED facts.
8. Transition Invoice at most once and append exact M29 status history.
9. In the Outbox step, create-or-get the canonical `payment.manual_review` row
   using `(INVOICE,invoice_id,resulting_version,payment.manual_review)`.
10. Lock `fulfillment.holds` `FOR UPDATE`. Change only
    `HOLD_PENDING→MANUAL_REVIEW`. Read ACKNOWLEDGED byte-identically and record
    `ACKNOWLEDGED_EXTERNAL_ACTION_REQUIRED`; never update it.
11. Append audit rows, run explicit bundle assertions, and return. Deferred
    assertions re-run at commit. No earlier lock class is acquired after step 10.

For batches, all candidate keys and every relation-specific UUID set are sorted
before locking. The command must not call M29/M45 writers that acquire these
resources in another order.

## Outbox create-or-get and collision fail-safe

Normal create-or-get uses the existing unique Outbox aggregate key. On conflict,
the command locks the row and verifies aggregate type/ID/version, event type and
byte-equivalent canonical payload. Exact match is idempotent success.

A mismatch must not throw away containment. In the same transaction the command:

* marks an unattempted conflicting row DEAD, or preserves an attempted/PUBLISHED
  row as immutable uncertainty;
* completes Invoice MANUAL_REVIEW, Finding/case/history and Hold containment;
* writes reason `V55_OUTBOX_COLLISION_TERMINAL` into the existing Finding/case
  evidence and appends an audit incident containing expected and observed
  payload hashes and Outbox identity;
* creates no alternative queue row, no fake EMITTED marker and no paid event.

The deferred bundle assertion accepts missing canonical manual-review Outbox
only for this exact terminal incident shape. Normal mismatch should also be
proved unreachable by revoking direct Outbox DML and requiring all producers to
use one canonical builder/version allocator.

## Atomic assertions

Before return and at deferred commit, assert:

* Finding/Invoice/case Merchant and Store identity agree through stable FKs;
* prepaid Finding binds the new Allocation and complete M54 V3 topology;
* postpaid Finding has no trigger Allocation cause and created no Allocation;
* Invoice changed to MANUAL_REVIEW at most once and OVERPAID is funding outcome;
* history and payload equal M29 builders exactly;
* exactly one canonical manual-review Outbox exists, or exactly one durable
  terminal collision incident exists;
* no new `payment.paid` Outbox/event/delivery exists;
* ACK Hold row is byte-identical; otherwise an unacknowledged Hold is
  MANUAL_REVIEW;
* audit evidence contains Finding fingerprint and V3/collision digest.

Any ordinary assertion failure rolls back everything. Collision uses the
explicit terminal contained shape so safety writes are not rolled back.

## Crash and idempotency

There is one transaction and no claim state. Crash before commit leaves no new
facts. Crash after commit leaves the real Outbox or terminal incident alongside
containment. Retry derives the same Finding fingerprint/resulting version,
locks existing facts and returns idempotently. It never creates a second manual
review event and never creates a second paid event.

## Required migration/test gate

Fresh and upgrade PG16; M34 trigger absence/tombstone; generic Invoice UPDATE
cannot touch Hold; ACK whole-row UPDATE/DELETE/TRUNCATE negatives; real M29
postpaid regression; M45 two-session order; prepaid exact/partial/overpaid;
postpaid no-allocation proof; Outbox exact replay/collision terminal shapes;
crash before/after commit; SERIALIZABLE retry; deferred bundle negatives; ACL;
Restore round trip; and unchanged M52 `55000` stub. Until all pass, status is
BLOCKED.
