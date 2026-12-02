# H1 V28 Exact-Paid SQL Source and Atomic Cutover Requirements

Status: **requirements approved; SQL source and production cutover unassigned**

```text
EXACT_PAID_SQL_SOURCE_REQUIREMENTS=V28_EXACT_PAID_SQL_SOURCE_AND_ATOMIC_CUTOVER_V1
EXACT_PAID_SQL_SOURCE_REQUIREMENTS_SHA256=6227e418d8477cf816e4e1a3c7c6c1d8a008efa938c27201e84b2b57f2c9cb52
EXACT_PAID_SQL_SOURCE=UNASSIGNED
EXACT_PAID_M28_CUTOVER_REQUIREMENT=OLD_WRITER_UNUSABLE_BEFORE_NEW_RUNTIME_GRANT
EXACT_PAID_M34_CUTOVER_REQUIREMENT=LEGACY_HOLD_MUTATOR_REPLACED_BEFORE_NEW_RUNTIME_GRANT
EXACT_PAID_CUTOVER_ATOMICITY=ONE_DRAINED_SCHEMA57_TRANSACTION
MIGRATION_SOURCE_APPROVAL=UNASSIGNED
RUNTIME_ROLE_IDENTITIES=UNASSIGNED
COORDINATOR_EXECUTABLE=UNASSIGNED
RELEASE_SCHEMA_MAX=54
H1_AUTHORITATIVE_CONSUMPTION_JOIN=ABSENT
H1_PRODUCTION_WORKFLOW_AUTHORITY=ABSENT
H1_STATUS=OPEN
```

This document freezes the minimum review gate for a future SQL source. It does
not contain SQL, approve a migration, name a production login, register a
descriptor or activate the grouped exact-paid generation plan.

## Sole facade boundary

The only admissible runtime entry remains the exact regprocedure
`apply_or_resolve_v28_exact_paid_v1(text,text)`. It accepts only
`claimed_business_root` and `claimed_effect_id`, and returns only `status`,
`receipt_raw` and `commit_required`. It must be a fixed-search-path
`SECURITY DEFINER` function owned by the future Workflow owner. A caller cannot
provide a row, payload, identifier, version, status, timestamp, digest, SQL,
callback or transaction capability.

The source must acquire and continuously hold the external migration, admin
and HA authorities and the drained runtime state. It must lock authority first,
then use the code-owned global money lock order, reload the owner rows, take one
post-lock owner clock and reproduce the frozen grouped plan, constituent
codecs, receipt and this exact write order:

```text
allocation-and-transaction-state
invoice-detected-history-outbox
invoice-confirming-history-outbox
invoice-paid-history-outbox
fulfillment-hold
workflow-receipt
protected-consumer-outbox-ack
force-deferred-constraints
```

Allocation and transaction state, all three Invoice/History/Outbox generations,
the explicit Hold creation, Workflow receipt and protected ACK must commit or
roll back together. The Hold insert must use the pre-generated Hold and ACK
identities and the same owner clock. Exact replay returns the permanent receipt
without business mutation. A commit-capable ambiguity may be resolved only by
a fresh facade invocation; the facade cannot retry its callback or mutation.

## Atomic Schema57 cutover requirement

A future reviewed Schema57 unit must perform this order in one drained database
transaction:

1. prove the external migration/admin/HA authority, drain and exact old/new
   catalog fingerprints;
2. install and verify the owner-only new facade while runtime `EXECUTE` remains zero;
3. make `payments.process_finalized_tron_exact_matches_v1(integer)` unusable to
   `w2cpay_matcher` and every direct, inherited, membership and `SET ROLE` path;
4. replace or disable `payments.invoices` trigger
   `trg_invoice_create_fulfillment_hold` and its mutator
   `fulfillment.create_paid_hold_v1()`; the owner source must explicitly insert
   and reload the canonical Hold;
5. force the exact-bundle deferred assertions and validate the complete
   business, catalog and ACL post-state;
6. only then grant the exact facade to the reviewed runtime identity and commit.

Failure at any point rolls the transaction back, restoring the old writer and
trigger. Schema56 foundation installation cannot modify the production M34
side effect or create a dual-writer interval. Source bytes, catalog ABI, down
behavior, restore/PITR, failover and operational cutover must be reviewed as
one unit.

## Explicit refusals

This gate refuses all of the following:

- copying or wrapping the M28 matcher as a second writer;
- leaving the M34 mutating trigger active or swallowing its generated Hold with
  `ON CONFLICT`;
- an early grant, a dual-writer interval, or a split business/receipt/ACK
  transaction;
- a second facade, caller-selected transition, caller row/payload/digest/time,
  default UUID/time or multiple owner clocks;
- removing the trigger without explicit owner insert/reload and a deferred
  exact-bundle assertion;
- `row::text`, `jsonb::text`, fixture hashes or caller digests as authority;
- retrying an ambiguous commit inside the function or callback;
- modifying released M28/M34 migrations or creating/registering Schema56/57 in
  this review;
- production roles, grants, commands, deployment wiring, a release-ceiling
  change or any H1 closure claim.

The code-owned requirement inventory and its digest are package-private. The
approval accessor remains an unconditional refusal. Passing its tests proves
only that the future source and cutover cannot silently weaken these
requirements.
