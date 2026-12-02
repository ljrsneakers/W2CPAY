# M5 late-evidence tombstone audit for production Schema 54

Date: 2026-08-04

Scope: production Schema 54 and the production Go call graph

Status: **capability-disabled design audit; not an implementation or release approval**

## 1. Decision

The `no-valid-payment` manual-review resolution capability must remain disabled.
Production Schema 54 has no durable settlement generation, no late-evidence
tombstone, no claim epoch, and no single exclusion fence shared by every money
path writer. Enabling either the historical resolver or the current candidate
would allow delayed, replayed, recovered, or newly finalized chain evidence to
cross the resolution boundary.

This document does not authorize any of the following:

- enabling `payments.resolve_manual_review_no_valid_payment(...)`;
- registering the candidate HTTP handler or granting it runtime SQL privileges;
- deploying a production `000056` migration;
- increasing `internal/platform/migration.ReleaseSchemaMax` above `54`;
- modifying frozen production Go files or an existing Go contract document.

The manual-review resolution candidate remains **capability-disabled** until a
separately reviewed forward candidate implements and proves the complete
protocol described below.

## 2. Current reachability and evidence

### 2.1 No production M5 mutation is currently reachable

The historical function exists in
`migrations/000003_invoice_security.up.sql:559`, but its runtime grant is
revoked by `migrations/000016_admin_step_up_grants.up.sql:11-21`. The
architecture record also identifies the revoked API execute capability at
`docs/architecture/04-api-and-state-machine.md:361-363`.

The Go package under `internal/manualreviewresolution` is explicitly an
unregistered candidate:

- `internal/manualreviewresolution/types.go:1-7` describes the package as a
  candidate boundary;
- `internal/manualreviewresolution/http.go:50-54` rejects use without an
  injected candidate service;
- `cmd/api/admin_step_up_actions.go:114-121,620-637` only binds and validates
  the step-up action. It does not execute a payment-state mutation.

The SQL candidate is also deliberately inert:

- `tests/candidates/manual_review_resolution/README.md:1-24` marks it as
  capability-disabled and non-deployable;
- `tests/candidates/manual_review_resolution/candidate.sql:365-404` defines a
  stub, revokes privileges, and raises SQLSTATE `55000` rather than resolving
  an invoice.

Therefore this audit reports activation blockers, not a presently exposed M5
HTTP exploit.

### 2.2 Schema 54 has no durable evidence generation or tombstone

`invoices.invoice_version` exists at
`migrations/000002_core_schema.up.sql:665-682`, but it is an optimistic state
version, not a settlement-evidence generation. The chain and allocation rows
also have no invoice-generation binding:

- `blockchain_transactions` is unique only by
  `(network, txid, event_index)` at
  `migrations/000002_core_schema.up.sql:854-895`;
- `payment_allocations` identifies an invoice and transaction but has no
  settlement generation at `migrations/000002_core_schema.up.sql:902-923`.

A repository search found no production implementation of
`settlement_generation`, `evidence_generation`, `payment_generation`, or an
invoice late-evidence tombstone. Consequently an old transaction can be
rediscovered after a manual decision without a durable record proving which
invoice evidence generation was closed.

### 2.3 The historical absence proof is neither authoritative nor reachable

The historical resolver checks only `manual_review_cases.watcher_safe_at` and
`pending_chain_work` before clearing received amounts and active allocations;
see `migrations/000003_invoice_security.up.sql:621-644`. It then permits target
states `PENDING`, `EXPIRED`, and `CANCELLED` at `:665-676`.

Those fields do not constitute an authoritative chain boundary:

- their defaults are `watcher_safe_at = NULL` and
  `pending_chain_work = true` at
  `migrations/000002_core_schema.up.sql:925-961`;
- V29 creates reconciliation cases with those unsafe values at
  `migrations/000029_paid_payment_reconciliation.up.sql:3703-3759`;
- the V29 lifecycle trigger rejects a resolved status, rejects clearing
  `pending_chain_work`, and rejects a non-NULL `watcher_safe_at` at
  `migrations/000029_paid_payment_reconciliation.up.sql:1119-1153`;
- no production writer was found that establishes an independently attested
  safe-through boundary in those columns.

A real V29 case therefore cannot safely be resolved by the old function or by
a replacement that merely changes these two fields.

## 3. P0 findings

### P0-1: `PENDING` and `EXPIRED` remain automatically payable

`payments.process_finalized_tron_exact_matches_v1(integer)` selects invoices
whose state is `PENDING` **or** `EXPIRED` at
`migrations/000028_finalized_payment_matcher.up.sql:1339-1382` and repeats the
condition while revalidating the candidate at `:1467-1510`.

The function then:

1. inserts a confirmed allocation at `:1632-1664`;
2. marks the transaction allocated at `:1666-1668`;
3. advances the invoice through `DETECTED`, `CONFIRMING`, and `PAID`, including
   history and outbox effects, at `:1671-1727`.

Matching uses the immutable chain `block_timestamp` against the invoice's
original time window, not `first_seen_at` or the time at which a provider
returned the event. A rewind or delayed provider response can therefore make
historical evidence eligible after a manual decision.

Minimum V1 rule: a no-valid-payment decision must not reopen directly to
`PENDING`. Returning to `EXPIRED` is not sufficient protection because V28
also matches `EXPIRED`; it still requires a durable tombstone. `CANCELLED` is
not a V28 candidate today, but late evidence against a cancelled generation
must still become a manual-review incident rather than disappear.

### P0-2: the V27/V2 discovery capability reaches the active matcher

`chain.commit_tron_discovery_window_v2(...)` is defined at
`migrations/000027_tron_dual_source_discovery.up.sql:1110` and retains runtime
grant evidence at `:5576-5609`. It inserts chain transactions with
`discovery_contract_version = 2` and creates finality work.

The Schema 54 matcher consumes version 2 transactions at
`migrations/000028_finalized_payment_matcher.up.sql:950,1819`. Runtime role
provisioning also makes `w2cpay_matcher` a member of `w2cpay_watcher` at
`db/provision-runtime-logins.sql:635`, so V27 must be treated as a callable SQL
capability even though the normal current watcher process uses V3.

The old Go caller remains at `internal/chainscanner/dual_postgres.go:98`. The
normal watcher wiring uses the V3 repository at
`internal/platform/process/watcher.go:47-55,106-119`, and the legacy watcher is
profile-gated in `docker-compose.yml:873-901`. Those deployment facts do not
revoke the database capability.

Before M5 can be enabled, V27 must either participate in the complete epoch,
fence, and tombstone protocol or have all runtime execution capability revoked
with an ACL regression contract.

### P0-3: every claim/commit pipeline can cross the decision boundary

There is no common claim epoch today. Work claimed before a manual decision
can be committed after it by the following pipelines:

```text
V27 discovery -> chain transaction V2 -> finality -> V28 matcher -> allocation/PAID

V37 observation -> V37 aggregation -> V38 promotion -> chain transaction V3
                    -> current/future finality and matching consumers

V49 recovery -> replay aggregation -> V38 promotion

PAID transaction/allocation -> V29 reconciliation -> MANUAL_REVIEW finding/case
```

The current runtime-disposition trigger is a DML-time assertion. It does not
invalidate work already leased, and compatible shared locks do not prove that
no money-path work remains. The existing lock evidence and current inversion
are documented at
`docs/security/m5-money-path-schema54-lock-audit-20260804.md:13-108`.

### P0-4: finality can make old evidence newly matchable

The finality pipeline has independent claim, ingest, completion, and owner-side
evaluation stages:

- `chain.claim_chain_finality_probes_v1` at
  `migrations/000025_tron_finality_pipeline.up.sql:1458-1719`;
- `chain.ingest_chain_finality_attestation_v1` at `:2203-2235` for replay and
  append behavior;
- `chain.complete_chain_finality_probe_v1` at `:2328`;
- `chain.evaluate_chain_finality_v1` at `:2600-3063` writes the decision,
  evidence, and satisfied transaction state;
- Schema 54 reaches owner-side evaluation through
  `chain.process_pending_finality_for_matcher_v1` before invoking the matcher.

The Go calls are in `internal/finalityattestor/postgres.go:52-98`,
`internal/finalityattestor/runner.go:191-247,280-405`, and
`internal/paymentmatcherpg/postgres.go:25-31,121-207`.

A transaction known before M5 but finalized after it is late evidence and must
not silently allocate to a closed invoice generation.

### P0-5: V29 reconciliation is eventual detection, not an absence proof

`payments.process_paid_reconciliation_v1(integer)` begins at
`migrations/000029_paid_payment_reconciliation.up.sql:3002`. It scans paid or
manual-review invoices and exact V1 allocations, creates or appends findings
and cases at `:3703-3849`, suppresses pending paid outbox rows at `:3851-3897`,
and transitions to `MANUAL_REVIEW` with history/outbox effects at `:3899-3960`.

Its Go caller is `internal/paymentreconcilerpg/postgres.go:24-26,199-247`, wired
by `internal/platform/process/reconciler.go:47-113`.

This asynchronous repair path can race with M5 and can discover contradictory
evidence after the decision. It cannot prove synchronously that valid payment
evidence does not exist.

## 4. Minimum safe protocol

Two separate generations are required. They solve different races and must not
be collapsed into `invoice_version`.

### 4.1 Global money-path epoch

Introduce one durable runtime singleton containing a monotonic
`money_path_epoch`.

Every money-path claim must copy the current epoch into its lease. Every
commit, fail, complete, retry, replay, cursor advance, and safe-height advance
must verify that the stored epoch still equals the current epoch.

M5 must, within one `SERIALIZABLE` transaction:

1. acquire the common global gate in exclusive mode;
2. wait for or invalidate all older work;
3. advance `money_path_epoch`;
4. establish the independently verified safe-through boundary;
5. create the per-invoice generation tombstone;
6. update the invoice/case and append audit, history, and outbox records;
7. commit all effects atomically.

Claims from the previous epoch must fail closed after step 3. Their failure
paths must not advance a cursor or publish a false safe height.

All ordinary money-path writers take the same gate in shared mode and obey one
canonical order:

1. runtime singleton and global gate;
2. global shared/exclusive money-path fence;
3. chain assets in canonical key order;
4. exact invoice matching tuple;
5. transaction, invoice, allocation, review, history, and outbox rows.

### 4.2 Per-invoice settlement generation

Each invoice requires a monotonic `settlement_generation`. Every allocation
and invoice/transaction evidence disposition must bind to that generation.

M5 closes generation `g` with an immutable tombstone unique on
`(invoice_id, closed_generation)`. The tombstone must bind at least:

- invoice, review case, resolution command, actor, and idempotency identity;
- pre-decision invoice version and status;
- exact matching tuple: chain asset ID, canonical address, expected atomic
  amount, invoice creation time, and matching cutoff;
- independently confirmed safe-through block height, block hash, timestamp,
  provider groups/manifests, and observation identifiers;
- global money-path epoch and primary-database durability witness;
- digest of relevant transaction, finality, allocation, and reconciliation
  evidence visible at the decision;
- target state and, where applicable, the next settlement generation;
- audit, state-history, review-resolution, and outbox IDs or digests.

The tombstone is append-only. It must not be deleted or rewritten when late
evidence arrives.

### 4.3 Evidence disposition ledger

Canonical chain transactions remain durable facts; the gateway must not hide
or discard them. Add an immutable ledger logically equivalent to:

```text
invoice_id
settlement_generation
blockchain_transaction_id
classification
tombstone_id
created_at
```

Enforce uniqueness for the invoice/generation/transaction association. A
confirmed allocation is forbidden when the referenced generation has a
tombstone.

At minimum, classification must distinguish:

- `CURRENT_ELIGIBLE`;
- `CURRENT_PARTIAL`;
- `CURRENT_OVERPAID`;
- `LATE_TOMBSTONED`;
- `AMBIGUOUS_CUTOVER`;
- `UNRELATED`.

### 4.4 Reopening rule

The safest first release has no `PENDING` resolution target. It closes the
generation into a terminal disposition while preserving the ability to open a
manual-review incident.

If a future design must reopen payment, it creates generation `g+1`. Evidence
may enter `g+1` only when independent finalized heads prove that both its block
and timestamp are strictly after the recorded cutover. Evidence at or before
the cutover, or evidence whose generation cannot be proven, is
`LATE_TOMBSTONED` or `AMBIGUOUS_CUTOVER`; processing time must never decide the
generation.

## 5. Late-evidence state and side-effect rules

When a transaction matches the address, asset, amount, and historical window
of a tombstoned generation, its ingestion and canonical chain record may
succeed, but invoice settlement must atomically do all of the following:

1. insert or replay exactly one `LATE_TOMBSTONED` disposition;
2. create or append exactly one manual-review finding/case;
3. keep the invoice in `MANUAL_REVIEW`, or transition it back to
   `MANUAL_REVIEW` if a terminal presentation state had been selected;
4. append one state-history/audit record and one
   `payment.manual_review` outbox event;
5. create no confirmed allocation;
6. emit no `payment.detected`, `payment.confirming`, or `payment.paid` event;
7. never transition through `DETECTED`, `CONFIRMING`, or `PAID` for the closed
   generation.

Repeated discovery, finality attestations, recovery replays, matcher retries,
or API retries must return the committed disposition without duplicating the
case, history, audit, or outbox effects.

If the invoice's current state differs from the state immediately after the
original resolution because late evidence reopened review, an idempotent API
replay must expose both the original resolution result and current invoice
state. It must not misleadingly present the stale terminal state as current.

## 6. Complete SQL writer inventory requiring coverage

The common fence, epoch, and late-evidence contract must cover every function
below, including claim and failure paths rather than only final commits.

### Discovery V2

- `chain.claim_tron_discovery_window_v2`
- `chain.commit_tron_discovery_window_v2`
- `chain.fail_tron_discovery_window_v2`
- the internal V2 dual-source observation insertion path

### Independent discovery V3

- `chain.claim_tron_discovery_window_v3`
- `chain.list_tron_discovery_targets_v3`
- `chain.submit_tron_discovery_observation_v3`
- `chain.fail_tron_discovery_window_v3`
- `chain.claim_tron_discovery_aggregation_v3`
- `chain.commit_tron_discovery_aggregation_v3`

The definitions and grants are in
`migrations/000037_tron_independent_discovery_boundary.up.sql:110-193`.

### Promotion and finality

- `chain.claim_tron_discovery_promotion_v1`
- `chain.commit_tron_discovery_promotion_v1`
- `chain.claim_chain_finality_probes_v1`
- `chain.ingest_chain_finality_attestation_v1`
- `chain.complete_chain_finality_probe_v1`
- owner-side `chain.evaluate_chain_finality_v1`
- `chain.process_pending_finality_for_matcher_v1`

Promotion writes V3 transactions and provenance in
`migrations/000038_tron_discovery_promotion.up.sql:91-173`. V28 currently
filters for V2, so the V3 route is not presently an automatic-payment proof;
it must nevertheless be fenced before any future consumer is activated.

### Settlement and reconciliation

- `payments.process_finalized_tron_exact_matches_v1`
- `payments.process_paid_reconciliation_v1`
- future M5 resolver and its idempotent replay/readback function

### Recovery, activation, and policy mutation

- `chain.request_blocked_promotion_recovery_v2`
- `chain.decide_blocked_promotion_recovery_v2`
- `chain.execute_blocked_promotion_recovery_v2`
- `chain.revoke_production_activation_v1`
- revoked-activation impact assessment creation and approval functions
- finality configuration and policy update functions
- discovery cohort update functions
- M44 activation/provenance enforcement triggers

V49 recovery can abandon old promotion/aggregation rows and create a fresh
committed replay aggregation; see
`migrations/000049_blocked_promotion_recovery_v2.up.sql:68-97`. The later
promoter must preserve the original epoch and generation disposition rather
than treating replay as new economic evidence.

### Competing invoice writers

- payment-intent/invoice creation;
- `payments.cancel_unfunded_invoice` at
  `migrations/000003_invoice_security.up.sql:330-445`;
- `payments.expire_unfunded_invoice` at `:447-555`;
- manual-review finding/case writers and resolution writers.

### Retired and disabled capabilities

Contracts must continue to prove that old V1 discovery, the historical M3
resolver, disabled cumulative writers, and any superseded direct evaluator are
sealed from runtime roles.

The existing money-path inventory in
`tests/candidates/money_path_fence/contract.sql:267-329` must explicitly add:

- `chain.submit_tron_discovery_observation_v3`, because it accepts new external
  chain evidence;
- `chain.complete_chain_finality_probe_v1`, because it can extend/requeue work
  that later makes evidence matchable.

## 7. Production Go paths requiring contract coverage

- `internal/chainscanner/postgres_v3.go:16-41,135-145`
- retained legacy caller `internal/chainscanner/dual_postgres.go:98`
- `internal/discoveryaggregator/aggregator.go:81-106,194-197`
- `internal/discoverypromoter/promoter.go:112-148,235-237`
- `internal/finalityattestor/postgres.go:52-98,213-396`
- `internal/finalityattestor/runner.go:191-247,280-405`
- `internal/paymentmatcherpg/postgres.go:25-31,121-207`
- `internal/platform/process/matcher.go:47-114`
- `internal/paymentreconcilerpg/postgres.go:24-26,199-247`
- `internal/platform/process/reconciler.go:47-113`
- `internal/discoveryrecovery/client.go:106-181`
- `cmd/discovery-recovery/main.go:35-54,162-182`
- `internal/activationimpact/client.go:94-151`
- the future M5 repository adapter and API route, only after the SQL contract
  is independently approved.

Current V3 discovery services are profile/configuration gated in
`docker-compose.yml:497-641`. That operational block is defense in depth, not
a substitute for database fencing or generation classification.

## 8. Required concurrency and replay matrix

All cases require deterministic barriers rather than timing sleeps. Each test
must assert final invoice state, generation, tombstone, transaction,
allocation, finding/case, history, audit, cursor, lease, and outbox rows.

1. **M5 versus V27 commit:** evidence-first makes M5 abort/retry; M5-first
   stores the transaction as late evidence with zero allocation and no paid
   transition.
2. **M5 versus V37 submit:** cover claim-before/submit-after and both commit
   orders; stale epoch cannot advance the discovery cursor.
3. **M5 versus V37 aggregation commit:** an old aggregation lease cannot cross
   the epoch; replay retains its original evidence disposition.
4. **M5 versus V38 promotion:** cover claim-before/commit-after and both lock
   orders; no deadlock and no generation laundering.
5. **M5 versus V49 recovery:** request/decision/execute before and after M5,
   followed by promoter replay; recovered work stays old-generation evidence.
6. **M5 versus finality:** separately race claim, ingest, complete, evaluate,
   and the matcher wrapper. A known but pending transaction either blocks the
   absence decision or later becomes one late-evidence incident.
7. **M5 versus V28 matcher:** test both `PENDING` and `EXPIRED`; neither may
   become `PAID` after the tombstone in any serialization order.
8. **M5 versus V29 finding:** finding-first blocks the decision; M5-first
   appends/reopens manual review without deleting or invalidating the
   tombstone.
9. **Duplicate and replay:** V27 rewind, V3 duplicate observation/promotion,
   and same/different finality external IDs create exactly one disposition and
   no allocation.
10. **Generation boundary:** close `g`, commit stale `g` work, perform a second
    decision, and admit to `g+1` only evidence proven strictly after both block
    and time cutovers; ambiguous evidence enters review.
11. **Reorg and activation revocation:** contradictory evidence arriving after
    M5 appends a finding and cannot resurrect a paid path.
12. **Unknown commit result:** database commit followed by client timeout and
    retry returns the same resolution/tombstone with no duplicate history,
    audit, case, or outbox row.
13. **Rollback and backend termination:** cancellation at each barrier leaves
    neither a partial tombstone nor a partially incremented generation; locks
    and leases recover safely.
14. **Lock-order matrix:** multiple assets, reverse input order, and the known
    V38 asset-to-transaction versus V28 transaction-to-asset inversion complete
    without deadlock under the canonical order.
15. **Restore/restart/rewind:** restored tombstones, epochs, and dispositions
    survive; a full rescan cannot auto-pay a closed generation.
16. **ACL/direct DML:** runtime roles cannot bypass the owner boundary; V27 is
    either fully fenced or fully revoked; retired functions fail closed.
17. **Webhook effects:** late evidence emits only the deduplicated
    `payment.manual_review` event and never creates `payment.paid` delivery.
18. **Pre-increment leases:** every commit/fail/complete using a claim from the
    previous epoch is rejected and cannot publish a safe height.
19. **Absence-proof phantom:** no discovery, promotion, finality, allocation,
    or finding row can appear between the absence proof and tombstone commit,
    including under the callers' ordinary `READ COMMITTED` transactions.
20. **Invoice lifecycle races:** create/reissue, cancel, expire, and M5 against
    the same exact address/amount tuple have one deterministic winner and route
    all losing late evidence to review.

## 9. P1 findings and operational requirements

1. **Version mismatch can create false confidence.** Schema 54 V28 consumes
   V2, while the normal Go discovery process writes V3 and the cumulative V3
   matcher candidate remains disabled. V3 test success does not prove the
   reachable V27/V2 path safe.
2. **Idempotent presentation can become stale.** Resolution replay must report
   the immutable original disposition and the current invoice state after a
   late-evidence incident.
3. **Published and in-flight effects need fencing.** A paid outbox row or
   webhook already claimed before M5 must be cancelled or epoch-validated;
   deleting only pending rows is insufficient once delivery is in flight.
4. **Backups are part of the safety proof.** Restore procedures must preserve
   the runtime epoch, invoice generations, tombstones, evidence dispositions,
   and their audit/history/outbox identities. Restoring invoices without these
   rows can resurrect an old payment window.
5. **Safe-through evidence requires independent sources.** A finality or
   discovery result corroborated only by the same provider group cannot close
   a generation. Provider identity, manifest, block hash, and durable
   observation evidence must be bound into the tombstone.
6. **Batch work must use canonical ordering.** The known V38/V28 lock inversion
   and multi-asset batches require explicit deadlock and retry contracts; an
   application retry loop is not a substitute for a consistent database lock
   order.

## 10. Activation exit criteria

The capability may be reconsidered only after all of the following are true:

- every listed SQL writer participates in the common gate and epoch contract;
- every allocation and evidence disposition is generation-bound;
- the tombstone and late-evidence state rules are enforced in the database,
  not only in Go;
- V27 is fenced or its runtime capability is proven revoked;
- the full concurrency matrix passes against an isolated forward candidate;
- role/ACL, restore, outbox/webhook, and restart tests pass;
- independent security review approves the migration and production Go call
  graph;
- a separately authorized release process decides whether any future schema
  candidate can proceed.

Until those conditions are met, Schema 54 remains the production maximum, M5
remains capability-disabled, and no production `000056` artifact or release
ceiling change is permitted by this audit.
