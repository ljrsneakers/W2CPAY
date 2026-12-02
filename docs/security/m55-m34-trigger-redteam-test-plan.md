# M55 replacement of the M34 Invoice-to-Hold trigger: red-team acceptance plan

Status: security test plan only. This document does not change a migration,
grant a runtime capability, or authorize the M55 matcher. Schema 54 and the
matcher SQLSTATE `55000` gate remain authoritative until every mandatory test
below passes on a fresh PostgreSQL 16 database.

## Threat being removed

M34's `fulfillment.sync_invoice_manual_review_v1` is an `AFTER UPDATE OF
status` trigger on `payments.invoices`. For `PAID -> MANUAL_REVIEW` it updates a
Hold while the Invoice update is still executing, and it changes both
`HOLD_PENDING` and `ACKNOWLEDGED` to `MANUAL_REVIEW`.

That behavior is unsafe for M55 for two independent reasons:

1. it acquires or updates the Hold before the shared M45 order of delivery
   attempts -> deliveries -> Outbox -> Hold; and
2. it destroys the distinction between a reversible pending hold and an
   acknowledged external fulfillment effect.

The replacement must remove implicit Hold mutation from a generic Invoice
trigger. Moving the same SQL into another trigger is not a fix.

## Non-negotiable state semantics

`ACKNOWLEDGED` is terminal evidence of an external action. No Invoice status
change, timeout, reconciliation, M55 matcher, administrator command, restore,
or retry may change it to `HOLD_PENDING` or `MANUAL_REVIEW`, clear its ACK
identity/timestamps, or replace its delivery binding. The safe result is:

* Invoice status `MANUAL_REVIEW`;
* Hold remains `ACKNOWLEDGED` byte-for-byte except fields explicitly allowed by
  an append-only audit mechanism;
* the M29 Finding/case records `ACKNOWLEDGED_EXTERNAL_ACTION_REQUIRED`; and
* the manual-review event reports uncertainty without claiming containment or
  undoing fulfillment.

For `HOLD_PENDING`, the owner command may transition the Hold once to
`MANUAL_REVIEW` after classifying attempts, deliveries and paid Outbox state.
An already `MANUAL_REVIEW` Hold is idempotently preserved. Missing Hold is a
separate explicit outcome; it must not be silently fabricated with a fake ACK
or paid-event binding.

## Sole mutation boundary

After replacement, a generic Invoice update must never mutate
`fulfillment.holds`. Hold containment for an M55/M29 reconciliation bundle is
allowed only inside one database-owner command that:

* is not executable by `PUBLIC`, API, worker, watcher, readonly, backup, or an
  administrator role;
* is initially ungranted at Schema 55;
* runs `SERIALIZABLE` and owns the whole transaction;
* accepts authority identifiers and expected versions, never caller-supplied
  Hold state, Outbox payload, event type, or final Invoice status;
* uses database-owned M29 canonical Finding/history/Outbox builders; and
* cannot emit, recreate, retry, or resurrect `payment.paid`.

The eventual dedicated capability may receive `EXECUTE` only after the full
M55 activation suite passes. It receives no direct DML on Invoice, Finding,
case, Outbox, webhook delivery, attempt, Hold, audit, or allocation tables.

Direct Hold updates by the table owner remain a migration/restore power, not a
runtime API. Deferred assertions and immutable/monotonic triggers must reject a
partially assembled bundle even when a bug exists inside the owner command.

## Required lock and write order

Candidate discovery is read-only. The owner command first acquires every lock
required by the M55 global contract and then discards the pre-read snapshot.
For the notification/fulfillment suffix it must use exactly:

1. active `webhook.delivery_attempts`, stable key order, `FOR UPDATE`;
2. `webhook.deliveries`, UUID order, `FOR UPDATE`;
3. relevant existing `payment.paid` and `payment.manual_review` Outbox rows,
   UUID order, `FOR UPDATE`;
4. create-or-get the canonical `payment.manual_review` Outbox row; and
5. `fulfillment.holds`, UUID order, `FOR UPDATE`, followed by the classified
   Hold transition or preservation.

The command must not update the Invoice while the old M34 trigger is installed:
that would acquire Hold at the Invoice write and invert this suffix. Migration
installation must atomically replace/drop the old trigger before exposing the
new command.

M29 Finding/case, Invoice history, audit and optional pre-paid Allocation may
be written only after the complete locked graph is reread. The Invoice makes
one version transition directly to `MANUAL_REVIEW`; an overpayment is recorded
in `funding_outcome`, not as an intermediate `OVERPAID` status update. Post-paid
reconciliation creates no ordinary Allocation for the new transaction.

M45 impact containment remains a separate transaction boundary. Neither M45
nor M55 may call the other while holding its locks. Shared rows use the same
attempt -> delivery -> Outbox -> Hold order.

## Deferred bundle assertion

A constraint trigger, deferred to transaction end, must reject a
`MANUAL_REVIEW` Invoice produced by the new cause unless exactly one complete
bundle exists for the new Invoice version. The assertion must bind:

* one Merchant, Store, Invoice and Invoice version;
* one M29 manual-review case and one exact reconciliation Finding/cause;
* the V3 transaction/finality/provenance/aggregation/promotion/activation
  evidence and canonical digest;
* the optional Allocation only for the reviewed pre-paid cause; no ordinary
  Allocation for a post-paid cause;
* one Invoice status-history row and required audit records;
* one canonical `payment.manual_review` Outbox row with aggregate `INVOICE`,
  the same Invoice ID/version, exact M29 payload and evidence; and
* the classified Hold result and the immutable snapshot of any prior paid
  Outbox, delivery, attempt and ACK evidence.

The assertion must distinguish at least these disjoint outcomes:

| Observed paid effect | Required bundle result |
|---|---|
| Unattempted `PENDING` paid Outbox | Exact row may be dead-lettered; Hold becomes/preserves `MANUAL_REVIEW`. |
| `PROCESSING` Outbox or `IN_PROGRESS` attempt | Preserve paid evidence; mark delivery uncertainty; never retry paid. |
| `PUBLISHED` or `DELIVERED` | Preserve evidence; Hold may move from `HOLD_PENDING` to `MANUAL_REVIEW`; record external uncertainty. |
| `ACKNOWLEDGED` Hold | Preserve the Hold and ACK evidence exactly; record external action required. |
| No paid effect/Hold | Record the explicit missing-effect outcome; create only the manual-review event. |

Any cross-tenant reference, wrong Invoice version, mismatched payload, missing
history/audit, duplicate event, second paid event, false Allocation, or Hold
classification mismatch aborts the transaction.

## Attack and concurrency matrix

Every row is mandatory. Tests must assert both the expected SQLSTATE/result and
the complete post-transaction state.

| ID | Attack/interleaving | Required result |
|---|---|---|
| A1 | Generic owner/API/admin updates PAID Invoice to MANUAL_REVIEW without the bundle command | Deferred assertion aborts; Hold and ACK unchanged. |
| A2 | ACKNOWLEDGED Hold exists; command processes late/contradictory funding | Invoice enters review, Hold/ACK/delivery binding remain byte-identical, external-action finding emitted. |
| A3 | Attempt to update ACKNOWLEDGED to MANUAL_REVIEW/HOLD_PENDING or clear ACK fields | Trigger/constraint rejects with no partial writes. |
| A4 | Forge manual-review Outbox UUID, payload, tenant, version or event type | Create-or-get/deferred assertion rejects; never marks success. |
| A5 | Pre-create colliding Outbox unique key with different payload | Security/terminal collision path contains the Invoice safely; it is never accepted as the canonical event and never creates paid. |
| A6 | Post-paid transaction supplied as a normal Allocation | Cause CHECK/deferred assertion rejects. |
| A7 | Pre-paid exact/overpaid cause omits or cross-binds Allocation/V3 evidence | Deferred assertion rejects. |
| A8 | Runtime roles call replacement/old trigger function or directly mutate Hold | Permission denied. |
| A9 | Restore injects ACK downgrade, incomplete bundle or mismatched tenant/version | Restore verification rejects before promotion. |
| C1 | M55 waits while webhook attempt goes IN_PROGRESS | Serializable retry or locked reread classifies uncertainty; no deadlock-success translation. |
| C2 | M55 races delivery PUBLISHED/DELIVERED | One serialization wins; loser restarts from pre-read and preserves committed effect. |
| C3 | M55 races fulfillment ACK | ACK winner is never downgraded; M55 reread records external action required. |
| C4 | M55 races M45 containment on the same Hold/Outbox | Shared order avoids cycle, or whole transaction returns 40001/40P01 and retries; no partial containment. |
| C5 | Two M55 sessions target same Invoice/transaction | One canonical bundle/event/version; loser returns idempotent result or retries and becomes ineligible. |
| C6 | Crash before commit at every write boundary | Entire bundle rolls back, including Outbox and Hold mutation. |
| C7 | Crash after commit before response | Replay create-or-get returns the exact existing bundle/event; no duplicate event/version/history. |
| C8 | Deadlock/serialization failure | Whole transaction aborts; retry uses a new clock, locks and evidence digest. |

The concurrency harness must use legal public/owner commands for competing
state changes. It must not manufacture a pass by directly changing immutable
facts or disabling triggers.

## Existing-function compatibility audit

Before migration acceptance, enumerate every dependency on
`fulfillment.sync_invoice_manual_review_v1` and every path that performs
`PAID -> MANUAL_REVIEW`, including M29 reconciliation, M34 timeout/ACK, M45
containment, restore and tests. Required outcomes:

* no function body, trigger, grant, restore projection or test expects the old
  trigger side effect;
* M29 uses its canonical builders/assertions but does not acquire Hold before
  attempts/deliveries/Outbox;
* M34 ACK and timeout commands retain their existing public contracts;
* M45 retains ACK-preserving classification and resurrection fences; and
* standalone legacy M29 tests either use the centralized command or prove a
  reviewed compatibility path with the same deferred bundle assertion.

Static text search is inventory evidence only. PostgreSQL execution is the
compatibility proof.

## Migration, ACL, Restore and down-migration gates

The future up migration must, in one transaction:

1. lock the affected tables against concurrent DDL/DML as required;
2. drop the M34 trigger and revoke/drop or rename its function so no callable
   stale entry point remains;
3. install the ACK-preserving Hold guard, centralized owner command and
   deferred bundle assertion;
4. revoke all new relation/function privileges from `PUBLIC` and every runtime
   role; and
5. update schema/restore manifests only for durable columns or relations that
   were actually added.

Restore projections must include the Finding cause, V3 evidence, prior paid
effect snapshot, canonical manual-review Outbox binding, Hold/ACK state,
history and audit identities. Restore verification must run the same bundle
assertion and reject an ACK downgrade or a missing/extra paid event.

The down migration must refuse rollback when any new-cause Finding/bundle
exists. When empty, it must reverse manifest metadata and constraints before
restoring the exact M34 trigger/function definition and ACL. A fresh up/down/up
test must compare function definitions, trigger enablement/owner/security
attributes and grants, not only relation existence.

## Acceptance evidence

Acceptance requires all of the following:

* fresh PostgreSQL 16 migrations 1 through the proposed schema;
* upgrade from Schema 54 and guarded downgrade back to 54;
* the attack/concurrency matrix above, including real two-session barriers;
* M29, M34 and M45 regression suites;
* Restore round trip and adversarial restore rejection;
* ACL/ownership/default-privilege inspection;
* zero new `payment.paid` events in every M55 test; and
* matcher still returning SQLSTATE `55000` until a separate activation review.

No static lint, unit test, or design approval alone satisfies these gates.

## Minimal owner-command interface acceptance gate

The minimum acceptable interface is one versioned database command. It may
take only authority IDs, expected immutable/version values, a reviewed cause
code and the caller's canonical evidence digest. It must not accept a desired
Invoice/Hold state, event type, Outbox payload, ACK classification, retry
decision, tenant identity independent of the locked Invoice, or an arbitrary
event UUID.

If implemented as `SECURITY DEFINER`, acceptance additionally requires:

* owner `w2cpay_table_owner`, a fully fixed schema-qualified `search_path`, UTC
  time settings and `row_security=on`;
* authorization from `session_user` and an exact dedicated capability/binding,
  never `current_user` (which is the definer);
* no dynamic SQL derived from arguments and no caller-controlled relation,
  function, operator or type lookup;
* explicit rejection unless `current_setting('transaction_isolation')` is
  `serializable`;
* initial `REVOKE ALL` from PUBLIC and every runtime role, with no direct DML
  grants on any participating table; and
* a capability role that can execute only this command, so a caller cannot
  compose an earlier/later privileged command around it and invert the global
  order.

Create-or-get is internal to this command. A unique-key hit is success only
when the existing row is byte-for-byte the database-rebuilt M29 event for the
same tenant, Invoice and new Invoice version. The command never accepts an
event ID. A collision with different content is a security incident, not an
idempotent result.

For post-paid reconciliation, rolling the entire transaction back on such a
collision would leave an already externally effective payment uncontained.
Acceptance therefore requires either (a) a proven database invariant making a
mismatched collision unreachable under normal upgrade, concurrency and
verified Restore, plus an independently reviewed emergency containment path,
or (b) an atomic terminal-collision branch that still commits the Finding,
Invoice review state and ACK-preserving Hold classification while recording a
durable notification incident. Merely catching `unique_violation`, logging it
and returning is blocked.

## ACK row immutability gate

"Preserve ACK" means the existing `fulfillment.holds` row is immutable once
`state='ACKNOWLEDGED'`. A BEFORE UPDATE/DELETE guard must reject every column
change, including state, version, timestamps, ACK/API-key identity,
idempotency/request fingerprints, processing result, merchant order status,
event/delivery binding and generic `updated_at` changes. TRUNCATE is rejected
when rows exist. The M55 command reads and snapshots the row but never updates
it. Audit and external-action-required evidence live in append-only audit/M29
relations, not in the acknowledged Hold.

Invoice and Hold intentionally diverge after an acknowledged external effect:

```text
Invoice.status = MANUAL_REVIEW
Hold.state      = ACKNOWLEDGED
Finding action  = ACKNOWLEDGED_EXTERNAL_ACTION_REQUIRED
```

This is a valid terminal uncertainty state, not an alignment error. Every
deferred assertion, dashboard query, Restore verifier and legacy test must be
updated to accept exactly this combination while continuing to reject an
Invoice falsely described as successfully contained.

## Generic-trigger inventory gate

Removing the M34 sync mutator is insufficient unless all implicit Hold locks
are considered:

* `trg_invoice_create_fulfillment_hold` inserts/locks a Hold when an Invoice
  becomes `PAID`;
* `trg_webhook_delivery_bind_fulfillment_hold` locks/updates a Hold after a paid
  delivery insert; and
* the current `trg_invoice_sync_fulfillment_manual_review` locks/updates a Hold
  during `PAID -> MANUAL_REVIEW`.

The centralized command must prove that its status/outbox writes cannot fire
the first two unexpectedly and must replace the third with an assertion-only
deferred constraint trigger. Tests must inspect `pg_trigger` and
`pg_get_functiondef`, then exercise behavior; checking an object name is not
enough. No new audit/history/outbox trigger may reach Hold after the command
has begun a different suffix order.

## M29 assertion compatibility gate

The current M29 deferred assertion is not automatically suitable for M55. It
requires the settlement Allocation/transaction binding, exact prior paid
Outbox handling, one case/Finding/history row and exactly one canonical
manual-review Outbox for the Invoice version. The replacement must add a
disjoint cause branch:

* legacy M29 causes retain every existing condition unchanged;
* M55 pre-paid causes require the reviewed V3 Allocation and cumulative
  evidence;
* M55 post-paid causes bind the new transaction/V3 evidence but require that no
  ordinary Allocation was created for that transaction; and
* all branches require the classified Hold/ACK snapshot and the same one-event
  invariant.

Do not weaken a common predicate to make a post-paid fixture pass. The cause
CHECK, recompute function, Finding fingerprint, history builder, Outbox builder
and deferred assertion must use the same disjoint branch and domain-separated
canonical evidence. Existing M29 `PUBLISHED` preservation and dead-letter
logic must be extended explicitly for PROCESSING/attempt/delivery uncertainty;
absence of a branch is not permission to treat it as unpublished.

## Explicit verdict rules

The replacement is **BLOCKED** if any of these is true:

* any generic Invoice/manual-review path can mutate or lock Hold before the
  M45 suffix;
* any UPDATE can change an ACKNOWLEDGED Hold;
* the owner command accepts caller-built payload/state/event identity;
* a mismatched Outbox collision can be accepted, or can roll back post-paid
  containment without a reviewed fail-safe;
* post-paid reconciliation creates an ordinary Allocation;
* legacy M29 assertions are weakened instead of extended with disjoint causes;
* Invoice MANUAL_REVIEW plus Hold ACKNOWLEDGED is rejected or mislabeled as
  contained;
* runtime roles retain direct DML or broad definer-function execution; or
* rollback/Restore can reintroduce ACK downgrade for existing M55 facts.

The replacement is **ACCEPTABLE AS A DISABLED FOUNDATION** only when the DDL,
ACL inspection, fresh upgrade/downgrade, Restore verification, full attack
matrix and real two-session tests prove all gates above, while the M55 matcher
still returns SQLSTATE `55000`. Production activation requires a separate
review of the complete owner command and its operational retry/monitoring path.

## Additional implementation blockers discovered during executable-spec review

### Concurrency harness isolation is part of the proof

Every harness attempt that invokes the owner command must explicitly execute:

```sql
BEGIN ISOLATION LEVEL SERIALIZABLE;
SELECT ...owner command or competing session function...;
COMMIT;
```

Running `psql -c 'SELECT ...'` at the default `READ COMMITTED` level is not an
M55 test. A fixture must not hide this defect by internally bypassing the owner
command's isolation check. On SQLSTATE `40001` or `40P01`, the connection must
leave the aborted transaction and retry the complete BEGIN/SELECT/COMMIT in a
new transaction. The `serialization_retry` scenario must prove at least one
real retry occurred; a verifier returning `PASS` without that observation is
insufficient.

### Legacy M29 entry point must survive trigger replacement safely

Turning `fulfillment.sync_invoice_manual_review_v1()` into a SQLSTATE `55000`
tombstone while leaving `payments.process_paid_reconciliation_v1(integer)`
unchanged is an H1 availability and containment failure. The legacy M29
processor updates a PAID Invoice to MANUAL_REVIEW, so the still-attached stale
trigger/tombstone would abort every reconciliation and the existing
`internal/paymentreconcilerpg` worker would stop containing paid anomalies.

The same migration that replaces the M34 trigger must choose and prove one of
these reviewed outcomes:

1. preserve the trigger name as the new deferred assertion-only trigger and
   refactor/version the M29 processor to perform the explicit M45-ordered Hold
   classification; or
2. route both legacy M29 and M55 candidates through one centralized owner
   command while retaining an ABI-compatible, narrowly granted M29 wrapper.

The old runtime function signature, worker grant, result contract,
idempotency, scan cursor and bounded batching behavior must either remain
compatible or be atomically updated with the Go caller and its tests. There may
be no upgrade interval in which the old worker calls a tombstoned path. A real
legacy M29 paid-reconciliation regression, including ACK preservation and
Outbox collision behavior, is a mandatory migration test.
