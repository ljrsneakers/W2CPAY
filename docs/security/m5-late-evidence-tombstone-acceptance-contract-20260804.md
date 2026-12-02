# M5 late-evidence tombstone acceptance contract

Date: 2026-08-04

Status: **capability-disabled candidate acceptance contract**

This contract narrows the Schema 54 audit into testable safety invariants. It
does not authorize a production migration, a runtime grant, an HTTP route, or a
change to `ReleaseSchemaMax = 54`.

## 1. First-release decision

The first release candidate has one database-derived no-valid-payment result:
`EXPIRED`.

- The caller cannot provide a target status.
- The database must prove, after taking the protocol locks, that database time
  is strictly later than the locked invoice `matching_until` value.
- The command closes the current settlement generation.
- It does not create generation `g+1`, reopen payment, or return `PENDING`.
- `CANCELLED` belongs to a different cancellation command and authority model.
- Any later relevant transfer returns the invoice to `MANUAL_REVIEW`; it never
  advances the closed generation to `DETECTED`, `CONFIRMING`, or `PAID`.

Accepting `PENDING`, accepting a caller-selected target, or deriving
`CANCELLED` from a mutable boolean is a release blocker.

## 2. Mandatory lock and epoch protocol

The versioned advisory key is not an exclusion protocol by itself. This
candidate uses a separate money-epoch singleton and one unambiguous order:
existing runtime-disposition row, stable global gate derived from the locked
runtime generation, money-epoch row, activity rows, then business scope. It
does not reuse the M46 runtime `generation` as a per-closure epoch and does not
derive an advisory key from a claim epoch. Every participating command must use
the following order in one transaction.

Ordinary money-path writers:

1. lock the existing runtime-disposition row `FOR SHARE`;
2. derive and acquire the stable shared global gate from its locked runtime
   generation;
3. lock the separate money-epoch row `FOR SHARE` and read the current epoch;
4. lock and increment the applicable evidence-activity/version scope;
5. take canonical asset, matching-tuple, and business-row locks;
6. perform the evidence, cursor, settlement, audit, or outbox effects;
7. retain all locks until commit.

M5 closure:

1. run at `SERIALIZABLE`;
2. lock the existing runtime-disposition row `FOR SHARE` as its first database
   lock;
3. derive and acquire the stable exclusive global gate from its locked runtime
   generation;
4. lock the separate money-epoch row `FOR UPDATE`;
5. lock, verify, and increment the applicable evidence-activity/version scope;
6. derive the complete invoice/evidence scope from locked database roots;
7. verify absence, finality, webhook escape, and authority facts;
8. advance only the separate money epoch;
9. insert the tombstone, command ledger, history, audit, and outbox effects;
10. close the invoice generation as `EXPIRED` and commit atomically.

A stale commit, fail, complete, renew, replay, cursor advance, or safe-height
advance must first lock the current runtime-disposition row, acquire its stable
global gate, lock the current money-epoch row, and then compare its immutable
claim epoch with the current money epoch. It must never choose a gate from the
claim's old epoch. An old worker cannot clean up its own lease; only a
current-epoch reaper can do so.

The stale check must abort before business or failure-path DML. It must use a
transaction-aborting SQLSTATE that existing business exception handlers cannot
convert to `BLOCKED` or another successful disposition. In particular, the V38
promotion exception handler cannot be allowed to consume an epoch mismatch.

## 3. Serializable visibility and phantom prevention

Waiting for the exclusive advisory gate does not refresh a PostgreSQL
`SERIALIZABLE` snapshot. Therefore the candidate cannot claim that an
anti-join taken after the wait sees every transaction that committed while the
M5 statement was blocked.

Every evidence-producing path and M5 itself must increment an unavoidable,
durable
evidence-activity/version row in the same transaction as each evidence insert
or transition. The scope is derived completely from locked database roots; the
caller cannot provide a smaller scope. Multiple assets/scopes use canonical
signed key order, and missing scope or a cross-domain key collision fails
closed. M5 must lock and bind the monotonic version and complete scope-set
count/digest. If an older shared writer commits after the M5 snapshot was
established, the activity-row conflict must abort M5 with `40001`; the complete
command may retry with the same immutable command ID and a new
transaction/snapshot.

Row locks over existing evidence are insufficient for an empty predicate.
Direct evidence insertion that bypasses the activity row is a release blocker.

## 4. Settlement generation and immutable tombstone

`settlement_generation` is monotonic and distinct from the general invoice
version. Every allocation and evidence disposition is generation-bound.

One tombstone is unique on `(invoice_id, closed_generation)`, independent of
the command ID. It binds at least:

- invoice, review case, actor, command, authority, and idempotency identities;
- pre-decision invoice status/version and closed settlement generation;
- chain asset UUID plus locked network, chain ID, token-contract canonical
  identity and decimals; wallet and reservation identity/version/reuse-after;
  canonical address, expected atomic amount, and the inclusive historical
  matching window `[created_at, matching_until]` (never `expires_at`);
- independently verified safe-through heads and observation manifests;
- global epoch, evidence-activity version, database deployment and cluster
  incarnation, primary fencing epoch, transaction identity, observed WAL
  position, and the pre-COMMIT execution snapshot;
- transaction, finality, allocation, reconciliation, and payment-side-effect
  snapshot digests;
- the fixed `EXPIRED` result and audit/history/outbox effect identities.

The tombstone and pre-COMMIT command ledger cannot contain their own commit
record LSN because that value does not exist until commit. An independent
post-COMMIT resolver creates an immutable resolution proof that binds the exact
commit LSN, timeline ancestry, synchronous standby set/quorum/apply LSN and
external fencing lease back to the exact tombstone and ledger proof.

The tombstone and command ledger are append-only. `UPDATE`, `DELETE`,
`TRUNCATE`, cascading deletion, and runtime/owner direct DML must be denied.
Foreign keys from dispositions use restrictive deletion semantics.

## 5. Late and ambiguous evidence

The classifier considers every positive inbound transfer sharing the closed
asset, canonical address, and historical window. It cannot restrict protection
to `amount == expected_amount`.

This includes:

- exact payment;
- partial payment;
- multiple partial payments whose cumulative amount is relevant;
- overpayment;
- replayed, recovered, newly finalized, or reorg-affected evidence.

A transaction that has more than one plausible invoice or generation because
of address reuse, amount reuse, overlapping windows, or an unprovable cutover
must be `AMBIGUOUS_CUTOVER`. The complete plausible candidate set is locked and
bound by count and digest. Each plausible invoice/generation receives an
immutable disposition/incident, or one immutable incident binds the entire
candidate set. The implementation cannot use `LIMIT 1`, creation order,
ingestion time, or processing time to choose a winner.

Discovery, aggregation, promotion, finality, and recovery/replay preserve an
immutable origin/earliest evidence epoch and provenance. A later claim or
replay cannot replace it with the current epoch. Repeated observations of one
transaction use the earliest fact or another deterministic database-derived
rule that cannot launder evidence into a newer generation.

For `LATE_TOMBSTONED` and `AMBIGUOUS_CUTOVER`, one atomic owner command must:

1. preserve the canonical chain transaction;
2. insert or replay immutable generation-bound dispositions for the complete
   candidate set;
3. create or append the candidate-set-bound manual-review incident(s);
4. set or keep every plausible invoice at `MANUAL_REVIEW`;
5. emit exactly one manual-review history, audit, and outbox effect for each
   affected invoice/disposition, even when one incident binds the entire
   candidate set;
6. create no active `PROVISIONAL` or `CONFIRMED` allocation;
7. emit no partial, overpaid, detected, confirming, paid, or fulfillment
   effect, and never enter those states for a closed generation.

Uniqueness must cover invoice, generation, and transaction. Replays return the
committed disposition and current invoice state without duplicating effects.

## 6. Payment side-effect escape fence

No-valid-payment closure must reject an invoice when a paid effect may already
have escaped the database.

At minimum, M5 locks the applicable paid outbox rows and rejects closure when
it observes any of the following:

- a materialized webhook event or delivery;
- a delivery attempt;
- `PROCESSING` or `PUBLISHED` state;
- a positive attempt count;
- a fulfillment hold/release record;
- any other may-have-escaped marker.

If the design permits an unmaterialized `PENDING` paid outbox to be suppressed,
M5 must atomically move it to a terminal non-deliverable state while holding
the same lock. The materializer must lock first and recheck state. A webhook
claim that may already be executing HTTP cannot be recalled by incrementing an
epoch.

## 7. Commit outcome and durability

The command ID is the immutable idempotency-ledger key. Serialization retries
reuse that ID and rerun the whole owner command in a new transaction. A commit
transport error is resolved only from the authoritative writable primary's
immutable ledger.

- Exact committed ledger and tombstone proof wins over a racing post-call
  cancellation.
- `ABSENT` or `UNKNOWN` after an ambiguous commit cannot cause a blind replay.
- A non-zero epoch or `synchronous_commit = remote_apply` is not a durability
  proof.
- The resolution proof must bind deployment UUID, system identity, external
  primary fencing lease/epoch, timeline ancestry, commit LSN, synchronous
  standby set/quorum, and minimum applied LSN.

The external primary lease continuously covers owner-transaction start,
commit, and resolver validation and is enforced at the database/storage write
boundary rather than accepted as a function-input assertion. The resolver
must independently confirm that it is reading the authoritative, writable,
non-recovery primary.

Restore and failover must preserve epoch, generation, tombstone, disposition,
command ledger, audit, history, and outbox state atomically. A restored clone
or promoted primary receives a new deployment/cluster incarnation and an
externally fenced primary epoch, then advances the money epoch before accepting
work. It cannot reuse a deployment UUID, cluster incarnation, primary epoch,
Redis lease, or external lease merely because its bigint epoch matches an old
system.

## 8. Writer and capability closure

The production activation inventory must machine-diff all executable
`SECURITY DEFINER` functions, overloads, triggers, direct table privileges, and
role inheritance. It includes, but is not limited to:

- V27 discovery V2 claim/commit/fail and
  `insert_tron_dual_source_observations_v2`;
- V37 V3 claim, observation submission, fail, and aggregation claim/commit;
- V38 promotion claim/commit;
- finality claim, attestation ingestion, complete, evaluation, and matcher
  handoff;
- V28 matching and V29 reconciliation;
- V49 recovery request/decision/execution;
- activation, provenance, finality policy, wallet/asset, invoice
  create/cancel/expire, and reorg paths;
- V30 paid-outbox materialize, claim, renew, complete, fail, and requeue paths;
- fulfillment hold, bind, sync, acknowledge, and timeout paths;
- `submit_tron_discovery_observation_v3` and
  `complete_chain_finality_probe_v1`, which were missing from the earlier
  24-writer list.

Old V1 discovery, the historical M3 resolver, and superseded evaluators must
remain sealed. V52's cumulative mutator must remain hard-disabled and
ungranted, and V53's classifier must remain read-only. A future partial/split-
payment route is not safe until it is generation- and tombstone-aware.

Safe-through evidence must bind two provider groups with independent operators,
trust roots, and infrastructure control, plus complete manifests, heads,
hashes, and observation identities. Repeating a query to one provider is not
independent evidence.

The successful closure emits one deduplicated `payment.expired` merchant event.
Late or ambiguous evidence emits one deduplicated `payment.manual_review` event
per affected invoice/disposition. Neither path may revive or emit an old paid
delivery.

## 9. Minimum executable test gates

The isolated candidate must prove at least:

1. claim-before/M5-before-commit rejects the stale commit before any DML;
2. an old shared writer that commits a pure evidence insert after the M5
   snapshot forces an activity-version serialization retry;
3. M5-first prevents a new old-epoch claim;
4. old fail/complete/renew cannot write or advance progress;
5. exact, partial, split, and overpaid late evidence route to manual review;
6. overlapping candidate windows classify all plausible candidates as
   ambiguous without allocation;
7. repeated discovery/finality/recovery/matcher input creates one disposition
   and one manual-review effect set;
8. tombstone and disposition update/delete/truncate/cascade attempts fail;
9. pending paid-outbox materialization racing M5 is serialized, while any
   possibly escaped delivery makes M5 fail;
10. M5 rejects a not-yet-expired matching window and always derives `EXPIRED`;
11. rollback, backend termination, ambiguous commit, retry, restart, restore,
    and rewind cannot produce half a tombstone or a paid transition;
12. reverse asset ordering and global/asset key collision tests do not
    deadlock;
13. under-declared caller scope, reverse scope order, and advisory key
    collisions fail closed;
14. the same M5 command ID and fingerprint returns the original tombstone plus
    current invoice state; the same ID with different payload/authority fails;
    two different command IDs racing on one `(invoice, generation)` yield one
    winner and no duplicate tombstone or effects;
15. V27 commit, V37 observation/aggregation, V38 promotion including its
    exception handler, V49 request/decision/execute/replay, all finality phases,
    V28 matching for `PENDING` and `EXPIRED`, V29 findings, reorg/activation,
    and invoice create/cancel/expire each have a claim-before/M5 race test;
16. direct-DML and role-inheritance checks fail closed;
17. catalog fingerprints prove the overlay did not patch production writers;
18. static checks prove there is no constructor, function, field, or path that
    creates `g+1`, returns `PENDING`, or reuses the closed tuple;
19. two-source tests prove provider/operator/trust-root/infrastructure
    independence rather than two responses from one provider;
20. the test lifecycle leaves zero owned containers, networks, volumes, and
    test-only images.

## 10. Non-authorization

Passing an isolated candidate does not authorize production activation. The
following remain prohibited until separately reviewed and approved:

- creating or deploying production migration `000056`;
- raising `ReleaseSchemaMax` above `54`;
- registering the old or candidate manual-review HTTP handler;
- granting runtime execution or direct table access;
- claiming that simulated provider, fencing, failover, or synchronous standby
  evidence is a production durability witness.
