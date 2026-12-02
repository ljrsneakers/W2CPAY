# M56 Schema56 isolated database candidate design

Status: **DESIGN ONLY / BLOCKED / NOT PRODUCTION READY**  
Date: 2026-08-03  
Target ABI name: `schema56_confirmed_cumulative_funding_candidate_v1`

> 2026-08-04 precedence note: the reviewed partial physical freeze is
> `m56-schema56-physical-abi-freeze-a-20260804.md`. It supersedes this design's
> M29 V2 ledger name, fingerprint-bearing resolver and three database statuses.
> M29 V2 remains `paid_reconciliation_invocations_v2`, UUID-only resolution and
> database `COMMITTED`/`ABSENT`. Review K is now the sole Schema56 global lock
> order and supersedes section 5.2 below, including the immutable payment
> Outbox version slot and quarantine admission fence. This file remains useful
> for the wider candidate design, but its conflicting physical names or lock
> sequence must not be copied into SQL.

This document is an independent design audit for the next disposable
PostgreSQL candidate. It creates no `000056` migration, changes no
`schema_migrations` row, changes no release ceiling, grants no runtime
capability and authorizes no production deployment. The released ceiling stays
Schema54. Schema55 remains an explicitly authorized repair candidate only.

ADR-011 is authoritative for money semantics. Older M55 drafts remain useful
for unknown-commit, Outbox fencing and ACK immutability evidence only where
ADR-011 and Review K did not supersede them; they are no longer Schema56 lock-
order authority.

## 1. Facts the candidate must preserve

The accepted SQL088 witness contains two different successful, confirmed and
independently finalized transfers for one Invoice:

* the V2-discovered transfer has a V1 exact Allocation and established the
  historical `PAID + EXACT` generation;
* the V3-discovered transfer has a different txid, the same destination and the
  same amount, and remains `UNMATCHED`;
* durable chain money is therefore `2 * expected`, not one provider replay;
* Schema55 has one `payment.paid`; the candidate must never create another.

The correct candidate behavior is to insert one immutable confirmed contract-2
Allocation for the V3 transfer, recompute the complete sum, append an M29 V2
finding, move the Invoice to `MANUAL_REVIEW + OVERPAID`, preserve the old paid
fact, apply fulfillment containment and emit one higher-version
`payment.manual_review` event.

The existing M52 columns and M54 V3 foreign-key topology are foundations, not
authorization. `process_finalized_tron_cumulative_matches_v2(integer)` still
raises SQLSTATE `55000`; existing V28 assertions reject contract-2 facts; M29
V1 assumes one V1 exact Allocation; and M34 can rewrite an `ACKNOWLEDGED` Hold.
All four conditions must remain fail-closed until the complete candidate
overlay is installed in a disposable database.

## 2. Two isolated test tracks

The candidate is split into two independent tracks so behavior evidence cannot
be mistaken for migration authority.

### Track A: clean-V55 upgrade refusal

1. Create a disposable PostgreSQL 16 database with a random RunId embedded in
   the database comment.
2. Apply only canonical migrations through exact clean Schema55 using the
   explicit candidate authorization for 55.
3. Load SQL088 and commit its two-transfer witness.
4. Invoke the target-56 business preflight through a test-only migration-driver
   hook after the underlying PostgreSQL migration lock is held and before any
   `SetVersion` call.
5. Require fixed SQLSTATE `55000` and reason
   `W2C56_PAID_INVOICE_HAS_UNALLOCATED_AUTHORITY_MONEY`.
6. Compare complete pre/post catalog, business-table and migration-metadata
   fingerprints. Version must remain clean 55 and every fingerprint must be
   identical.

This track applies no Schema56 DDL. It proves refusal and clean metadata only.

### Track B: behavior overlay

1. Create a different disposable PostgreSQL 16 database and install clean
   Schema55.
2. Verify that the business database is empty and that its RunId/database-name
   sentinel matches the runner.
3. Apply an unnumbered file under `tests/candidates/schema56/` in one explicit
   transaction. The file may alter real candidate tables/functions because the
   whole database is disposable, but it must not write `schema_migrations`.
4. Load positive and negative fixtures after the overlay is installed. The
   mixed-money behavior fixture is derived from SQL088 but does not execute
   SQL088's final assertions that deliberately require M29 V2 to be absent.
5. Call candidate functions explicitly through an owner-only test harness;
   verify committed results from a new connection.
6. Destroy the database and prove there are no leftover containers, networks or
   volumes.

The overlay filename, runner and expected catalog manifest must contain the
word `candidate`; no production script, Compose service or image startup path
may reference them.

## 3. Mandatory driver-lock business preflight

### 3.1 Why the current guard is insufficient

The current `forwardGuardDriver.Lock` correctly validates version, dirty state,
direction and the release ceiling after acquiring the golang-migrate
PostgreSQL lock. It has no target-specific catalog/business preflight.

More importantly, the migration lock serializes migrations only. It does not
stop Watcher, discovery aggregation/promotion, finality, Matcher, Reconciler,
expiry or administrative database functions. A plain query after `Lock()` can
therefore pass and then become false before golang-migrate writes the dirty
marker. Adding only a callback query would not close this money-data TOCTOU.

### 3.2 Required preflight/quiescence sequence

A future candidate-capable driver must run this exact sequence while retaining
the underlying migration-driver lock:

1. Verify writable primary, PostgreSQL 16, one clean Schema55 migration row and
   the exact approved Schema55 catalog/source/owner/ACL manifest.
2. Begin a dedicated preflight transaction and acquire relation locks in the
   published global order. The locks must drain all already-running chain
   evidence and money writers.
3. Revoke, in that same transaction, EXECUTE from every runtime capability that
   can create or change discovery, promotion, activation, finality, matching,
   reconciliation, Invoice expiry/cancellation or fulfillment-dispatch facts.
   Direct table DML must already be absent. Owner roles must be `NOLOGIN` and
   excluded from runtime membership.
4. Recheck the ACL graph and prove that no active backend still holds one of the
   drained capabilities. A scheduler/container stop assertion remains an
   operational prerequisite, but catalog revocation is the database fence.
5. Run all catalog and business checks below from the drained snapshot.
6. On any refusal, roll back the preflight transaction. This restores every ACL
   byte and leaves clean V55 unchanged.
7. On success, commit the capability revocation, keep the migration-driver lock,
   and only then allow golang-migrate to call `SetVersion` and execute the future
   candidate body.

If the process crashes after step 7 but before the migration begins, the safe
state is clean V55 with money/evidence capabilities revoked. Recovery may resume
the exact approved upgrade; it must not silently restore old writers. This
stopped-safe state needs an explicit operator runbook before a canonical
migration can exist.

The driver interface currently exposes neither this target-specific hook nor a
reviewed way to retain the quiescence evidence through `SetVersion`. That is a
P0 blocker, not candidate overlay work.

### 3.3 Exact preflight checks

All refusal codes use SQLSTATE `55000`. The preflight must reject before any
schema marker mutation when any condition below is true:

* `schema_migrations` is not exactly one clean row at 55;
* any frozen M52/M53/M54/V28/V29/V34/V35/V38/V44/V45/V55 function, trigger,
  constraint, index, owner, ACL or restore-domain definition differs from the
  approved manifest;
* the M52 cumulative stub is executable by a runtime role, does not raise its
  exact `55000`, or any M29 V2 signature already exists;
* any `match_contract_version=2` Allocation exists before the approved writer;
* any event has more than one Allocation, or `match_status='ALLOCATED'` is not
  equivalent to exactly one immutable confirmed V1 Allocation;
* any funded Invoice amount, decimal projection, funding outcome, status,
  History or Outbox differs from the complete confirmed Allocation sum and its
  applicable V28/M29 contract;
* a paid fact lacks exactly one original `payment.paid` generation or that
  generation/payload cannot be reconstructed byte-for-byte;
* a PAID or M29-MANUAL_REVIEW Invoice has any positive, successful, confirmed,
  `SATISFIED`, unallocated V2 `SHARED` or complete V3 promoted/activated
  authority fact for its settlement asset and destination in its immutable
  reservation/matching window;
* a same event key has conflicting discovery, block, amount, contract, address,
  receipt or finality evidence;
* an ACK Hold fails its M34 binding/lifecycle contract, or a prior containment
  fact claims an ACK was automatically reversed;
* restore-manifest evidence does not reproduce the same business fingerprint.

The paid-unallocated check is deliberately not restricted to an amount equal
to `expected`. Any positive authoritative transfer is money and must block a
silent upgrade. SQL088 is the mandatory negative fixture.

## 4. Candidate persistence model

### 4.1 No second money ledger

The candidate does not add a balance table or funding ledger. Authoritative
money remains:

1. immutable confirmed `payments.payment_allocations` rows;
2. the `payments.invoices` aggregate projection;
3. immutable `payments.invoice_status_history` generations; and
4. exact `infra.outbox_events` generated in the same transaction.

The paid-generation keyset is stored in the existing immutable PAID History
snapshot and the matching `payment.paid` Outbox payload. A read-only restore
projection may expose it, but no caller-maintained paid-generation table is
allowed.

### 4.2 Contract-2 Allocation

The existing M52/M54 columns are retained. Every automatically written row is:

```text
match_contract_version = 2
match_method            = CUMULATIVE_ATOMIC
status                  = CONFIRMED
allocated_amount_atomic = transaction.amount_atomic
```

The V2 assertion must derive and validate all of these from locked database
facts:

* exact `(network,txid,event_index)` identity and one global Allocation owner;
* TRON mainnet, official USDT contract, canonical address and six decimals;
* successful receipt, confirmed transaction and current `SATISFIED` independent
  finality decision with immutable policy/evidence;
* either V2 `SHARED` committed discovery or complete V3 provenance,
  aggregation, `PROMOTED` promotion and exact non-revoked activation;
* current Invoice/intent/reservation/wallet/asset/destination binding;
* one exact, current `CLEAR` compliance fact;
* full transaction atomic amount, never a split or remainder;
* database-derived eligibility class, allocation sequence, idempotency digest
  and cumulative evidence digest.

`idempotency_key_sha256` is derived from the Invoice and canonical event key;
it is not a scheduler input. `cumulative_evidence_sha256` binds the prior
Invoice version, the complete sorted post-insert Allocation set and this row's
full authority graph with a fixed domain-separated, length-prefixed encoding.

Contract-2 rows receive UPDATE/DELETE/TRUNCATE immutability equal to or stronger
than V28. A same-key exact replay returns the existing row; a field mismatch is
a non-retryable conflict and the whole transaction aborts.

### 4.3 Paid-generation keyset and digest

On the first exact PAID generation, database builders query the complete locked
Allocation set, sort by `(network COLLATE "C", txid COLLATE "C", event_index,
allocation_id)`, and create:

```json
{
  "funding_contract_version": 2,
  "paid_allocation_keys": [
    {
      "allocation_id": "uuid",
      "network": "TRON",
      "txid": "64-lowercase-hex",
      "event_index": 0
    }
  ],
  "paid_allocation_set_sha256": "64-lowercase-hex",
  "confirmed_amount_atomic": "canonical-base10"
}
```

The exact object is embedded in both the PAID History snapshot and
`payment.paid` payload. The digest uses a documented domain tag, typed
length-prefixed fields, canonical positive base-10 atomic amounts and the same
sort order. JSON text itself is not the digest input.

Deferred assertions recompute the keyset and digest from Allocation and chain
rows and require:

* every key appears exactly once;
* the referenced Allocations sum exactly to `expected_amount_atomic`;
* no Allocation outside the keyset existed in the complete locked set at that
  generation;
* History and Outbox carry byte-equivalent keysets/digests;
* there is exactly one `payment.paid` across all Invoice versions.

Later transfers never alter this historical keyset. M29 V2 reads it from the
immutable PAID generation and compares the current complete set to find new
money.

The candidate must define and test a maximum encodable PAID keyset before
activation. If the complete exact set exceeds the reviewed History/Outbox size
budget, all transfers are still allocated and summed, but the Invoice is
contained in `MANUAL_REVIEW` and emits no paid event. Silently truncating the
keyset or transaction list is forbidden. The Go oracle and database policy must
agree on this branch before runtime work begins.

### 4.4 Unknown-commit request ledgers

Two immutable request ledgers are required because an integer-only command
cannot resolve an ambiguous commit:

* `payments.cumulative_funding_requests_v2` for the cumulative writer;
* `payments.paid_reconciliation_requests_v2` for reorg/finality/activation
  reconciliation that is not triggered by insertion of new money.

Each row contains a caller-generated internal UUID, protocol version, command
kind, limit, capability identity snapshot, request fingerprint, typed result
counters, result digest, committed timestamp and bundle-root digest. A child
effect projection binds each affected Invoice/version, Allocation-set digest,
Finding (where applicable), History and Outbox identity. Both header and effects
are immutable; there is no independently committed `IN_PROGRESS` state.

Request advisory fences are acquired before business locks. Exact UUID and
fingerprint equality, not an advisory hash, is the identity authority. Resolver
functions read only the writable primary and return exactly
`COMMITTED`, `DEFINITIVELY_ABSENT` or `STILL_UNKNOWN`.

These ledgers are idempotency/effect evidence, not a source of Invoice money.

### 4.5 Physical object inventory

| Object | Candidate action | Mandatory authority |
|---|---|---|
| `payments.payment_allocations` | reuse M52/M54 columns; replace checks/immutability/deferred dispatch | only confirmed full-event V1/V2 rows are money |
| `payments.invoices` | no new balance columns; replace funding deferred dispatch | exact projection of complete confirmed Allocation sum |
| `payments.invoice_status_history` | reuse; V2 builders add complete-set/paid-generation evidence to snapshot | immutable aggregate generation |
| `infra.outbox_events` | reuse existing unique aggregate key; add V2 canonical builders/guards | only same-transaction external event authority |
| `payments.payment_reconciliation_findings` | extend with disjoint contract-2 paid-generation, authority and containment fields/checks | M29 V1 and V2 dispatch remain non-interchangeable |
| `payments.manual_review_cases` | reuse; tighten V2 tenant/generation alignment | one open review case per Invoice |
| `fulfillment.holds` | reuse; remove M34 automatic writer and add ACK whole-row guards | one Hold and irreversible ACK per Invoice |
| `payments.cumulative_funding_requests_v2` plus effects | new immutable command ledger | funding unknown-commit/idempotency evidence only |
| `payments.paid_reconciliation_requests_v2` plus effects | new immutable command ledger | reconciliation unknown-commit/idempotency evidence only |
| candidate restore views | new read-only projections | expose paid keysets, contract-2 evidence and ledger/bundle bindings |

No generic status-update function, handoff queue, replacement balance table,
negative Allocation or caller-writable generation record is permitted.

## 5. Candidate functions and deferred dispatch

### 5.1 Owner commands

The disabled candidate exposes these owner-controlled functions with EXECUTE
granted to nobody:

```text
payments.process_confirmed_cumulative_funding_v2(request_id uuid, limit integer)
payments.resolve_confirmed_cumulative_funding_v2(request_id uuid, request_fingerprint bytea)
payments.process_paid_reconciliation_v2(request_id uuid, limit integer)
payments.resolve_paid_reconciliation_v2(request_id uuid, request_fingerprint bytea)
```

Only internal scheduler UUIDs and bounded Invoice limits are inputs. No function
accepts an Invoice ID, transaction ID, amount, status, outcome, provider result,
payload, digest, clock value, Hold state or Outbox ID from the caller.

The cumulative command owns both pre-paid money and a newly discovered
post-paid transfer. For the latter it inserts the real Allocation and constructs
the complete M29 V2 containment bundle in the same transaction. The separate
M29 V2 command handles contradictions/reorgs/revocations against already
allocated money and never invents a negative or replacement Allocation.

### 5.2 Complete-set transaction

Each command requires `SERIALIZABLE`. `limit` counts candidate Invoices only.
For each Invoice it materializes every currently eligible immutable event and
every existing Allocation without pagination while holding the Invoice row
lock. It retries the entire read-and-reduce operation on `40001`/`40P01`; it
never resumes from a transfer cursor.

The following was the historical candidate order and is rejected/superseded by
`m56-schema56-history-case-outer-effect-review-k-20260804.md` section 4:

1. request advisory fence;
2. chain asset/finality policy;
3. transaction, finality evidence and discovery authority graph;
4. reservations in deterministic tuple order;
5. wallet, payment intent and Invoice;
6. Allocations ordered by sequence/event identity;
7. M29 case/Finding rows;
8. active delivery attempts, deliveries and Outbox rows by UUID;
9. fulfillment Hold;
10. History, audit and command-ledger effects.

No earlier lock class is acquired after the Hold. The complete sum is recomputed
before and after inserts and must equal the Invoice atomic and decimal
projections at commit.

It must not be implemented. In particular, it omitted immutable Event and
`infra.payment_outbox_version_slots_v1`, placed History after downstream work,
and had no pre-authority quarantine advisory fence. The only current sequence
is Review K's relation-class order and class-11 suffix:

```text
Attempts -> Deliveries -> immutable Event -> payment Outbox version slot
-> paid/current/candidate Outbox rows -> Hold
```

### 5.3 V1/V2 assertion dispatch

The candidate replaces the current V28-only deferred boundary with explicit
dispatch, not a permissive bypass:

* legacy contract-1 Allocations continue to satisfy the exact V28 evidence and
  byte-identical money/payload rules;
* contract-2 Allocations execute a new full V2/V3 authority assertion;
* transaction `ALLOCATED` requires exactly one confirmed Allocation across
  contract versions;
* Invoice funding changes execute either the exact legacy V1 assertion or the
  complete-set V2 assertion selected from immutable database facts;
* M29 V1 findings keep their old builder/assertion contract;
* M29 V2 findings use disjoint checks/builders and cannot be mistaken for V1.

A function that merely returns early for contract 2 without a second deferred
assertion is blocked. Trigger functions and all tables they protect have PUBLIC
and runtime EXECUTE/DML revoked; table owners cannot commit an incomplete
bundle.

## 6. Status and Outbox contract

One complete-set reduction creates at most one stable Invoice generation:

| Complete confirmed sum / context | Stable result | Outbox |
|---|---|---|
| zero | `PENDING` or clock `EXPIRED` | no money event / `payment.expired` |
| in-window below expected | `PARTIAL` | one `payment.partial` |
| first in-window exact | `PAID + EXACT` | exactly one `payment.paid` |
| first in-window surplus | `OVERPAID`, review required | one `payment.overpaid`, no paid |
| late/cancelled funding | `MANUAL_REVIEW` | one `payment.manual_review` |
| new funding after paid fact | `MANUAL_REVIEW + OVERPAID` | one higher-version `payment.manual_review` |
| reorg/finality/activation conflict after paid | `MANUAL_REVIEW` | one higher-version `payment.manual_review` |

The candidate takes the simple ADR-011 option for exact funding: it commits the
stable PAID generation directly. It does not persist transient DETECTED or
CONFIRMING balances. This matches the one-reduction behavior of
`paymentmodel.ApplyCompleteSet` and avoids three externally visible generations
for one already-finalized closed set.

Every V2 payload contains string atomic amounts, settlement asset/network,
funding outcome, Invoice version, sorted transaction facts and the applicable
Allocation-set digest. `payment.paid` contains the paid-generation keyset.
`payment.manual_review` additionally contains the original paid generation,
current cumulative digest, M29 V2 Finding, containment disposition and delivery
uncertainty. Payload equality is enforced by database builders, not caller JSON.

## 7. M29 V2 and ACK containment

### 7.1 Finding model

M29 V2 extends `payments.payment_reconciliation_findings`; it does not create a
parallel review state machine. Existing V1 rows remain valid. The physical
dispatch must allow V2 rows to replace the V1-only singular settlement context
with a paid-generation keyset:

* `reconciliation_contract_version` (`1` or `2`);
* original paid Invoice version and paid Allocation-set digest;
* trigger/affected Allocation and transaction where applicable;
* V2 batch or complete V3 provenance/aggregation/promotion/activation keys;
* finality decision/evidence and revocation/contradiction identity;
* complete aggregate-before and aggregate-after digests/totals;
* prior paid Outbox snapshot and delivery uncertainty;
* Hold identity, immutable pre-state digest and containment disposition;
* Finding/evidence fingerprints and the resulting review Invoice version.

For V2, the existing singular `allocation_id` and
`settlement_transaction_id` cannot be treated as the paid authority because an
exact paid generation may contain multiple Allocations. V1 keeps both mandatory;
V2 uses the immutable paid keyset/digest and disjoint trigger fields. Constraints,
builders and deferred assertions must dispatch on the contract version.

At minimum, V2 causes cover post-paid additional transfer, late finality
contradiction, canonical reorg conflict and activation revocation. Every real
additional transfer has a new immutable Allocation; the Finding is containment
evidence, never a substitute for money.

### 7.2 Replacing the unsafe M34 trigger

The overlay must drop `trg_invoice_sync_fulfillment_manual_review` and replace
`fulfillment.sync_invoice_manual_review_v1()` with an ungranted tombstone that
raises `55000`. A generic Invoice trigger must not write Holds.

It adds whole-row guards:

* UPDATE of `OLD.state='ACKNOWLEDGED'` is rejected unless `NEW IS NOT DISTINCT
  FROM OLD`;
* DELETE of an acknowledged Hold is rejected;
* TRUNCATE is rejected when any acknowledged Hold exists.

Per the Review K supersession, the owner performs containment only after
locking Attempts, Deliveries, immutable Event, the payment Outbox version slot
and Outbox rows, before finally locking Hold:

| Existing fact | Required disposition |
|---|---|
| pristine paid Outbox PENDING | mark DEAD atomically; `PRE_PUBLICATION_CONTAINED` |
| attempted/PROCESSING | preserve snapshot and stop safe future retry; `SEND_OUTCOME_UNCERTAIN` |
| PUBLISHED or DELIVERED | preserve external effect; `DELIVERED_OR_PUBLISHED_EXTERNAL_ACTION_REQUIRED` |
| Hold `HOLD_PENDING` | transition once to `MANUAL_REVIEW` with audit |
| Hold `ACKNOWLEDGED` | do not update one byte; `ACKNOWLEDGED_EXTERNAL_ACTION_REQUIRED` in immutable Finding/audit |

The new deferred bundle assertion proves the exact Finding/case, aggregate
change, History, canonical manual-review Outbox or explicit terminal collision,
Hold disposition and audit record. No branch creates a second paid event.

## 8. Restore and ACL candidate requirements

The candidate Restore manifest must add reviewed projections for:

* contract-2 cumulative Allocations including V2/V3 authority columns;
* paid-generation keyset/digest extracted from History/Outbox;
* M29 V2 Finding/containment evidence;
* cumulative and reconciliation request ledgers/effects;
* ACK-preservation/audit evidence needed to prove external-action-required.

Restore rejects a missing/extra Allocation, aggregate mismatch, changed paid
keyset, duplicate paid event, M29 V2 row without exact authority topology,
downgraded ACK, ledger without bundle, bundle without ledger or mismatched
payload. Down is unconditionally refused after any contract-2 Allocation,
M29 V2 Finding or request-ledger evidence exists.

Initial overlay ACLs grant no runtime EXECUTE. PUBLIC, API, worker, watcher,
matcher, reconciler, finality, readonly and backup receive no writer function
capability and no direct table DML. Backup receives only reviewed read-only
projections. Candidate tests must prove effective privileges through role
membership, not only direct `proacl` text.

## 9. Executable acceptance checklist

Every success forces deferred constraints, commits, and verifies from a fresh
connection. Every negative test compares complete pre/post fingerprints. No
test may disable triggers, change `session_replication_role` or insert money as
a table owner.

### Migration/preflight

* clean empty V55 preflight success followed only by overlay test execution;
* SQL088 evidence-bearing V55 refusal with clean version and identical hashes;
* unauthorized contract-2 row, catalog/source/owner/ACL drift and dirty-state
  refusals;
* active writer drain/revocation race with real barriers, not sleeps;
* crash after successful quiescence but before dirty marker leaves stopped-safe
  clean V55 and supports exact resume;
* direct raw migration remains unsupported and cannot be acceptance evidence.

### Money and identity

* `40`, `40+59`, `40+60`, `40+59+1`, `40+61`, `100+1`, `100+100`;
* the SQL088-derived V1+V3 witness becomes `2*expected`, MANUAL_REVIEW, two
  Allocations and one historical paid event;
* same event V2-to-V3 and V3-to-V2 counts once;
* same key with changed amount/address/contract/block/evidence fails atomically;
* two event indexes in one tx count twice; two txids with equal amount count
  twice;
* observed, one-source, pending and conflicting finality create zero Allocation;
* USD, EUR and USDT pricing-currency orders share settlement-asset matching.

### Complete-set/concurrency

* Invoice limit never truncates transfers; result-page size cannot affect money;
* same-event, split-exact, exact/surplus, V1/V2, expiry/cancel and revocation
  races use real overlap barriers;
* duplicate page, command replay, serialization retry, process restart and
  unknown Commit produce one serially equivalent result;
* request UUID conflict, resolver primary-only behavior and
  COMMITTED/ABSENT/UNKNOWN failover matrix;
* keyset-size boundary takes the reviewed containment branch without losing an
  Allocation.

### Outbox/fulfillment/ACK

* pristine PENDING, FAILED, PROCESSING, PUBLISHED, DELIVERED and ACKNOWLEDGED
  matrices;
* acknowledged Hold whole-row UPDATE/DELETE/TRUNCATE rejection;
* ACK/reconciliation and dispatcher/reconciliation two-session races;
* exact Outbox replay, payload collision terminal containment and anti-
  resurrection;
* exactly one historical paid event and one corrective manual-review event;
* no browser redirect or webhook result can change Invoice money.

### Restore/security

* fresh/upgrade overlay catalog manifest, runtime ACL denial and owner `NOLOGIN`;
* backup/restore round trip with paid keyset and request ledgers;
* missing member, changed digest, changed ACK and ledger/bundle mismatch
  negatives;
* irreversible down checks before any dirty marker.

## 10. Blocking findings and ordered next work

### P0

1. **No driver-locked business-preflight/quiescence hook.** The current driver
   checks migration metadata only; adding a query without capability drain
   leaves a money-data TOCTOU.
2. **Existing deferred assertions are V1-only.** Contract-2 Allocation or
   cumulative partial/overpaid state cannot commit safely.
3. **M29 V1 cannot represent a split paid generation or a V3 post-paid
   Allocation.** Its singular settlement context and money-preserving assertion
   are incompatible with ADR-011.
4. **M34 can destroy ACK evidence and invert the required lock suffix.** It must
   be tombstoned and replaced by owner-command containment plus whole-row ACK
   guards.
5. **No unknown-commit ledger/resolver.** An integer-only batch function could
   replay money/containment after an ambiguous Commit.
6. **No database proof of the complete unpaginated SERIALIZABLE set.** The Go
   `CompleteSetProof` booleans are assertions, not locks.

### P1

1. The exact portable encoding for Allocation evidence, cumulative set and paid
   generation digests is not frozen.
2. PAID keyset/payload cardinality and the non-truncating containment branch are
   not frozen or represented in the Go oracle.
3. M29 V2 cause/check/builder/deferred-dispatch definitions and terminal Outbox
   collision shape are not implemented.
4. Candidate restore projections/domain ordering and request-ledger retention
   are not implemented.
5. No real PostgreSQL overlap, backend-termination, failover or ACK race suite
   exists for this candidate.
6. No Schema57 single-writer cutover, compatible Go caller, startup manifest or
   production grant plan is accepted.

### Ordered implementation plan

1. Implement and independently test the driver-lock preflight/quiescence hook
   without adding a migration file.
2. Freeze canonical digest encodings, result-counter ABIs, keyset size policy
   and M29 V2/ACK physical checks in a reviewed SQL specification.
3. Create the unnumbered disposable overlay and exact catalog manifest under
   `tests/candidates/schema56/`; keep every candidate function ungranted.
4. Build the complete-set writer, V1/V2 deferred dispatch, request ledgers and
   PostgreSQL golden traces against `paymentmodel.ApplyCompleteSet`.
5. Add M29 V2, Outbox fencing, M34 tombstone, ACK guards and the full
   concurrency/unknown-commit matrix.
6. Add candidate Restore/DR evidence and rerun SQL088 refusal plus overlay
   behavior in separate databases.
7. Only after all P0/P1 items pass may a review decide whether a canonical
   `000056` should be authored. Production activation remains a separate
   Schema57 decision with one writer and one reconciler capability.

Until then the only accurate project status is **NOT PRODUCTION READY**.
