# M55 / M29 ABI-compatible reconciliation refactor: red-team contract

> Schema56 precedence (2026-08-03): ADR-011 supersedes only this draft's
> prohibition on recording a real post-paid additional transfer as an
> Allocation and its older first-surplus status mapping. ACK immutability,
> lock-order and containment findings remain mandatory; activation is blocked.

Status: design and acceptance gates only. No migration or runtime code is
authorized by this document. Schema 54 and the M52 SQLSTATE `55000` gate remain
authoritative.

## Why this is an ABI migration, not a body-only rewrite

The current Go repository calls exactly:

```sql
SELECT * FROM payments.process_paid_reconciliation_v1($1::integer)
```

and scans four `bigint` values in order: `examined`, `escalated`, `appended`,
`skipped`. The database function accepts limits 1 through 100, requires the
`w2cpay_reconciler` capability through `session_user`, is `SECURITY DEFINER`,
and currently rejects every isolation level except `READ COMMITTED`.

Replacing M34's implicit Hold-mutating trigger changes the transaction owned by
that function. Changing its isolation contract to `SERIALIZABLE` also changes
the Go call protocol. Treating this as a transparent `CREATE OR REPLACE` body
edit creates an upgrade outage or, worse, a period in which old callers execute
new privileged behavior under the old transaction contract.

## ABI that must remain stable unless deliberately versioned

The following are hard compatibility points for the existing v1 entry point:

* schema/name and input identity
  `payments.process_paid_reconciliation_v1(integer)`;
* input parameter meaning and bounds (`p_limit`, 1..100);
* `RETURNS TABLE` column count, names, order and PostgreSQL types:
  `examined bigint, escalated bigint, appended bigint, skipped bigint`;
* one output row per successful call;
* counter invariants used by Go:
  nonnegative, `examined <= p_limit`, every disposition `<= examined`, and
  `escalated + appended + skipped = examined`;
* candidate ownership inside PostgreSQL; callers supply no Invoice, amount,
  transaction, Hold, payload, event or evidence identity;
* exact `session_user` capability check for `w2cpay_reconciler`;
* function owner `w2cpay_table_owner`, `SECURITY DEFINER`, fixed search path,
  UTC/ISO settings and `row_security=on`;
* no direct table DML for the reconciler login/capability;
* the narrow existing EXECUTE grant and closed PUBLIC/API/worker/watcher ACL;
* bounded keyset scan cursor/generation and frozen upper-bound semantics; and
* idempotent replay: no duplicate Finding, history, manual-review event, audit
  generation or paid event.

PostgreSQL does not permit `CREATE OR REPLACE FUNCTION` to change the input type
identity or return row type. A fifth counter, reordered column, renamed output,
or changed type requires a new versioned function plus a coordinated Go change;
it must not be hidden behind the v1 name.

## Security semantics that must deliberately change

These are intentional contract changes and require versioning or a drained,
atomic application/database cutover:

1. the safe centralized path requires `SERIALIZABLE`, not the current
   `READ COMMITTED` check;
2. Hold mutation moves out of the generic M34 Invoice trigger and into the
   owner command after attempts -> deliveries -> Outbox;
3. an ACKNOWLEDGED Hold becomes whole-row immutable and coexists with an Invoice
   in MANUAL_REVIEW;
4. M29 deferred assertions gain disjoint legacy, M55 pre-paid and M55 post-paid
   branches without weakening legacy predicates; and
5. PROCESSING/PUBLISHED/DELIVERED/ACK uncertainty and Outbox payload collision
   receive explicit terminal outcomes.

The Go repository must begin an explicit SERIALIZABLE transaction, invoke the
database function, scan/validate the result, and commit. SQLSTATE `40001` and
`40P01` retry the entire transaction with bounded jitter and a new database
clock/evidence snapshot. It must never retry only the SELECT/INSERT within an
existing transaction and never translate either SQLSTATE to success.

## Safe rollout choices

Only two rollout strategies are acceptable.

### Preferred: versioned staged cutover

1. Add a new ungranted v2 owner command with the SERIALIZABLE contract and full
   M29/M34/M45 bundle assertions.
2. Test it with a dedicated non-production capability/login.
3. Deploy a Go repository that explicitly calls v2 in SERIALIZABLE mode and
   understands only the unchanged four-counter result (or a separately reviewed
   new result type).
4. Drain the legacy reconciler, atomically replace the M34 trigger and switch
   the narrow EXECUTE grant/capability to v2.
5. Keep v1 revoked/tombstoned only after no old process can call it.

### Allowed with downtime: drained atomic replacement

Stop and prove drained every reconciler process and transaction; migrate the
trigger, assertions and v1 body/ACL in one database transaction; deploy the
SERIALIZABLE-aware Go caller before resuming. Health checks must keep the worker
stopped if either side reports the old contract. There is no mixed-version
window.

An online `CREATE OR REPLACE v1` while old Go processes remain connected is
blocked. `CREATE OR REPLACE` preserves the function OID and existing grants, so
the old capability would immediately execute the new body.

## Function-definition and privilege gates

Whether v1 or v2 is selected, catalog tests must prove:

* `prosecdef=true`, exact owner, expected `proconfig`, non-leakproof and
  non-parallel-unsafe settings appropriate to a writer;
* fixed `search_path` contains only reviewed schemas plus `pg_temp` last; every
  security-sensitive operator/function is schema-qualified;
* authorization uses `session_user`, never definer `current_user`;
* no caller-controlled dynamic SQL, relation/type/function/operator name;
* PUBLIC and unrelated roles lack EXECUTE; the capability role has no LOGIN,
  inheritance escalation, SET/admin option or table DML;
* no default-privilege grant reopens the function; and
* Restore/backup roles have read-only projections, not function execution.

The migration must snapshot and compare ACL before/after replacement. Explicitly
revoke and regrant the intended graph; do not rely only on OID preservation.

## Cursor, batching and concurrency contract

The paid reconciliation singleton scan state, frozen `scan_through_paid_at` /
Invoice ID upper bound and `(paid_at,id)` keyset behavior are part of the ABI.
The refactor must preserve eventual revisit of older MANUAL_REVIEW invoices and
must not reset/skip a generation merely because one candidate serializes.

`SKIP LOCKED` is an optimization, not evidence of processing. Required tests:

* two workers on the same generation never double-count or permanently skip;
* a skipped locked Invoice is revisited in a later bounded sweep;
* a 40001/40P01 rolls back cursor movement and counters with the bundle;
* retry returns counters from the committed attempt only;
* continuous new PAID rows do not starve the frozen historical prefix; and
* batch limits and Go counter validation remain unchanged.

If the centralized M55 command uses a different candidate universe, it must not
silently share or advance the legacy M29 cursor unless one reviewed ordering and
counter contract covers both.

## Bundle and irreversibility contract after M34 removal

Dropping/tombstoning `sync_invoice_manual_review_v1()` without rewriting the
legacy M29 processor makes every PAID -> MANUAL_REVIEW reconciliation fail or
omit Hold containment. The replacement migration must update the active M29
entry point in the same cutover.

For each candidate the command locks and rereads the complete evidence, then
uses the shared suffix:

```text
delivery attempts -> deliveries -> paid/corrective Outbox -> Hold
```

Only `HOLD_PENDING` may become `MANUAL_REVIEW`. `ACKNOWLEDGED` remains
byte-identical; the Invoice may become `MANUAL_REVIEW` and the Finding records
`ACKNOWLEDGED_EXTERNAL_ACTION_REQUIRED`. Generic Invoice, history, audit and
Outbox triggers may assert but may not write Hold.

M29's existing deferred constraints remain exact for legacy causes. New M55
pre-paid and post-paid causes are XOR branches: pre-paid requires the new V3
Allocation; post-paid forbids an ordinary Allocation for the trigger
transaction. All require one tenant-bound case/Finding/history generation and
one exact canonical `payment.manual_review` event, except the separately exact
terminal collision shape.

## Outbox collision and M45 coexistence

Create-or-get accepts a unique-key hit only when tenant, Invoice/version,
event type and canonical M29 payload/evidence are byte-equivalent. It never
accepts a caller event UUID or creates an alternative `payment.paid` event.

A mismatched collision must not roll back an already necessary post-paid
containment. It produces the reviewed terminal collision Finding/audit shape,
preserves attempted/published evidence, and leaves Invoice/Hold safely
classified. The deferred assertion must make that exceptional shape disjoint
from normal success.

M45 approval and reconciliation use the same attempt -> delivery -> Outbox ->
Hold order. Neither calls the other while locks are held. Real two-session tests
must cover ACK, dispatcher, M45 approval and collision races; 40001/40P01 abort
the entire unit.

## Attack matrix

| ID | Attack or compatibility failure | Required result |
|---|---|---|
| ABI1 | Replace v1 with different return columns/types | Migration rejected or new function version required. |
| ABI2 | Old Go calls new SERIALIZABLE-only body at READ COMMITTED | Cutover health gate prevents call; no mixed-version runtime. |
| ABI3 | New Go calls old READ-COMMITTED-only body in SERIALIZABLE tx | Cutover health gate prevents call; no retry loop/outage hidden as success. |
| ABI4 | CREATE OR REPLACE preserves an unintended old EXECUTE grant | ACL test fails migration/activation. |
| SEC1 | Definer body authorizes with current_user or resolves caller objects | Permission/definition audit fails. |
| SEC2 | Reconciler role performs direct Hold/Outbox/Finding DML | Permission denied. |
| CUR1 | Worker crashes after cursor update but before bundle commit | Whole transaction rolls back; candidate is revisited. |
| CUR2 | SKIP LOCKED candidate is skipped across generation rollover | Test fails; later sweep must process it. |
| ACK1 | Reconciliation races ACK | ACK winner remains byte-identical; loser rereads/classifies. |
| ACK2 | Generic Invoice update fires an implicit Hold writer | Deferred/trigger inventory gate fails. |
| BOX1 | Exact manual-review Outbox already exists | Idempotent exact reuse, one event. |
| BOX2 | Same key has different payload/evidence | Terminal contained collision; never accepted or rolled back to unsafe PAID. |
| M451 | M45 and M29/M55 target the same Invoice | Common order or whole-transaction retry; compatible terminal evidence. |
| BND1 | Legacy M29 cause passes by weakening Allocation/finality predicates | Deferred assertion rejects. |
| BND2 | M55 post-paid cause creates ordinary Allocation | Deferred assertion rejects. |
| EVT1 | Any path creates a new payment.paid event | Test and activation fail. |

## Down, Restore and observability

Rollback is refused once any new-cause Finding, ACK-preserving split state,
terminal collision or new-version bundle exists. Reinstating the old M34 body
would downgrade ACK and is not a safe data-bearing rollback.

Restore must verify function version/ACL contract, cursor state, case/Finding,
history, exact Outbox/collision shape, ACK snapshot, audit and V3 evidence. It
rejects cross-tenant or mixed-version bundles before promotion.

Metrics/logs distinguish examined/escalated/appended/skipped, serialization
retry exhaustion, terminal collision, ACK external-action-required and cursor
lag. They contain no secret or raw sensitive payload and are not the audit
authority.

## Explicit BLOCK / ACCEPT gates

The refactor is **BLOCKED** if it changes the v1 return ABI in place, exposes a
mixed READ-COMMITTED/SERIALIZABLE deployment, relies on inherited grants,
breaks the legacy Go call silently, loses cursor work, leaves any implicit Hold
writer, mutates ACK, weakens M29 assertions, rolls back required containment on
Outbox collision, inverts M45 order, or emits a new paid event.

It is **ACCEPTABLE AS A DISABLED FOUNDATION** only after catalog/ACL tests,
fresh and upgrade PG16 tests, coordinated Go integration, bounded cursor and
real concurrency suites, ACK/collision/M45 attacks, Restore and guarded down
tests all pass while the M52 matcher remains SQLSTATE `55000`. Production grant
or matcher activation is a separate review.
