# M55 global lock and linearization contract

> Schema56 precedence (2026-08-03): ADR-011 requires a real post-paid
> additional transfer to become immutable Allocation money and maps first
> surplus to stable Invoice `OVERPAID`. This document's deterministic lock,
> phantom-protection and ACK containment requirements remain mandatory; its
> older no-write wording does not override ADR-011.

Status: design prerequisite only. Schema 54 does not enable the V3 cumulative
matcher. `payments.process_finalized_tron_cumulative_matches_v2(integer)` stays
fail-closed; this document grants no allocation authority.

## Existing ordering anchors

The future matcher must compose with, and never invert, these existing orders:

* V25 `chain.evaluate_chain_finality_v1`: transaction `FOR UPDATE`, current
  finality policy `FOR SHARE`, decision `FOR UPDATE`, then current provider
  groups, providers and endpoints `FOR SHARE`, each UUID-ascending. Only after
  those locks does it take its authoritative clock and rebuild quorum. V25
  reads the asset but does not explicitly lock it; M55 must not copy that gap.
* M38 `chain.commit_tron_discovery_promotion_v1`: promotion `FOR UPDATE`,
  aggregation `FOR SHARE`, chain asset `FOR UPDATE`, prior promotion
  `FOR SHARE`, then existing transactions `FOR UPDATE`. Promotion claims order
  aggregations by `scan_from_block`; transaction events are processed in their
  canonical event order.
* M44 activation attribution is performed by
  `chain.assert_activation_pair_for_money_path_v1` from the exact ordered
  `(group A, manifest A, group B, manifest B)` pair. Its current implementation
  validates active, unique, non-revoked evidence but does not lock it. Therefore
  the matcher must lock and reread activation evidence itself.
* M45 serializes assessment creation with
  `pg_advisory_xact_lock(hashtextextended('W2CPAY_IMPACT|' || attestation_id,0))`.
  Approval locks the assessment `FOR UPDATE`, then fences payment delivery in
  the order delivery attempts, deliveries, outbox, fulfillment hold, assessment.
  `contained_paid_delivery_fence` and `contained_paid_outbox_fence` prevent
  resurrection after containment.

## Required M55 matcher order

Before the first blocking lock, a matcher may perform only a candidate pre-read.
That pre-read must produce immutable scalar keys: `transaction_id`,
`chain_asset_id`, `finality_decision_id`, `provenance_transaction_id`,
`aggregation_id`, `promotion_id`, `activation_attestation_id`, `invoice_id`,
`payment_intent_id`, `reservation_id`, `wallet_id`, and the latest compliance
check candidate ID. A missing or ambiguous key is ineligible, not guessed.

For a batch, sort candidates by `(invoice_id, transaction_id)`. For every
candidate acquire and retain locks until commit in this exact order:

Asset-before-transaction matches M38's asset/transaction relative order;
M55's asset `FOR SHARE` is compatible with that contract while still conflicting
with asset configuration updates. V25 lacks an explicit asset lock. The M28 V2
matcher's transaction-first order is a different, disabled path and must never
be invoked or composed in the same transaction as M55.

1. `chain.chain_assets[id] FOR SHARE`, UUID ascending.
2. `chain.blockchain_transactions[id] FOR UPDATE`, UUID ascending; then
   `chain.chain_finality_policies[chain_asset_id] FOR SHARE`.
3. `chain.chain_finality_decisions[id] FOR UPDATE`.
4. Finality provider groups, providers and endpoints referenced by fresh
   attestations, each relation separately with UUID ascending `FOR SHARE`.
5. `chain.chain_discovery_transaction_provenance_v1[blockchain_transaction_id]
   FOR SHARE`, aggregation `FOR SHARE`, promotion `FOR SHARE`.
6. Source observations A then B by the aggregation's semantic slots (never by
   caller order), `FOR SHARE`; lock provider groups UUID-ascending `FOR SHARE`,
   then provider manifests UUID-ascending `FOR UPDATE`. Manifest rows are first
   acquired here and must not be acquired again later.
7. After every manifest lock, lock the production activation attestation
   `FOR UPDATE`, then its activation request `FOR UPDATE`. The fixed order is
   Manifest → Activation → Request. These parent-row locks block concurrent
   FK-backed activation and manifest-revocation inserts.
8. Wallet `FOR UPDATE`, latest compliance check `FOR SHARE`, Store and Merchant
   `FOR SHARE`.
9. PaymentIntent `FOR UPDATE`, then Invoice `FOR UPDATE`.
10. Reservation `FOR UPDATE`, then active suffix policy `FOR SHARE`.
11. Existing invoice allocations `FOR UPDATE`, ordered by
    `(allocation_sequence NULLS FIRST, id)`. Compute `SUM(allocated_amount_atomic)`
    only after this lock.
12. Match M45 exactly: active delivery attempts, deliveries, unpublished outbox,
    then fulfillment hold, each `FOR UPDATE` and ID-ascending. If this cannot be
    composed without inversion, finish allocation first and run notification or
    containment in a new transaction; never acquire this suffix partially.

No path may acquire an earlier resource after a later one. In particular:
promotion code must never call the matcher; finality evaluation must finish
before matcher entry; impact containment must not be invoked while matcher
locks are held. New code that needs both sides must commit one transaction and
retry the other as a new transaction.

## Phantom and revocation protection

Row locks do not protect absence. Every activating matcher transaction must use
`SERIALIZABLE` isolation and retry SQLSTATE `40001`. An advisory lock with no
common writer protocol is not a substitute and is forbidden.

Serializable predicate protection covers: a newer compliance check, a new allocation for the same
invoice or transaction, a manifest or activation revocation, a competing active
activation, fresh contradictory finality evidence, and post-paid cancellation
or containment facts. Ordinary `READ COMMITTED` plus locks on currently visible
rows is forbidden because it cannot protect those phantoms.

## Mandatory reread after the last lock

The matcher must discard every pre-read value and reread the complete M55
IN_WINDOW graph: current Merchant/Store/API intent versions and statuses;
Invoice status/address/asset/time tuple; reservation base, suffix, expiry,
reuse and policy tuple; wallet ownership/health and exactly one current CLEAR
compliance result; transaction success/address/amount/window and V3 canonical
digest; provenance/aggregation/promotion exact topology and M38 aggregation
digest; ordered observations, current provider configuration and independent
manifest identities; activation request `ATTESTED`, exact pair, validity and no
revocation; current finality policy, satisfied decision, distinct fresh quorum,
fingerprint equality and absence of contradiction; and allocation sum/sequence.

If Invoice is already `PAID`, `OVERPAID`, `CANCELLED` or `EXPIRED`, the
IN_WINDOW allocator must not write. The post-paid path is a separate containment
transition with this mandatory notification matrix:

| Existing paid effect | Required result |
|---|---|
| Outbox `PENDING` and no active processing | Atomically dead-letter it, enter `MANUAL_REVIEW`, and record that a manual-review event is required. |
| Delivery/outbox `PROCESSING` or an attempt `IN_PROGRESS` | Delivery outcome is uncertain: do not publish or retry paid; enter `MANUAL_REVIEW` and require reconciliation. |
| Outbox `PUBLISHED`, delivery `DELIVERED`, or hold `ACKNOWLEDGED` | Immutable external effect: preserve evidence, enter `MANUAL_REVIEW`, and record that a manual-review event is required. |
| No paid effect exists | Enter `MANUAL_REVIEW`; record that a manual-review event is required and no paid event is allowed. |

There is never a second `payment.paid` event. Before applying the matrix, lock
in M45 order: attempts, deliveries, outbox, hold. M45 resurrection triggers
remain the final database backstop. The containment/hold transaction must then
commit without inserting any new outbox row after the hold lock. Only after
that commit may a new transaction create the single manual-review event, using
a database-enforced idempotency/outbox key derived from `(invoice_id,
manual_review_generation)`. A retry reuses that key; conflict returns the
existing event. This second transaction may lock outbox rows because it holds
none of the first transaction's M45 suffix locks.

## Two-session linearization and retry boundary

Session A and B selecting the same transaction or invoice converge at step 1
or step 9. The winner locks allocations, recomputes the sum and commits one
sequence. The loser resumes, discards its snapshot, rereads, and either uses the
next sequence or returns already allocated/ineligible. A unique transaction
allocation constraint remains mandatory; application-side checking is not the
linearization point.

Deadlock SQLSTATE `40P01` and serialization SQLSTATE `40001` abort the whole
database transaction. Retry starts from candidate pre-read with a new
transaction and bounded jitter. Never retry only the final INSERT, never retain
an old assertion clock or digest, and never translate either SQLSTATE into
payment success. Constraint, signature, evidence or authorization failures are
not retryable.
