# M51 cumulative funding database blueprint (design only)

Status: **not an implementation and not authorization to migrate production**.
This document deliberately lives outside `migrations/`.  M51 may be created only
after its SQL fixtures, Go contract tests, restore-manifest integration, and
fulfillment containment tests pass together.

## 1. Non-negotiable invariants inherited from V28/V29/V45

1. An allocation is never chain evidence. It may reference a transfer only after
   the existing V28 finality decision, dual-discovery `SHARED` fact, official
   TRC20 USDT asset, destination, execution result and wallet-compliance
   validators all succeed.
2. A blockchain event belongs to at most one invoice. Allocation rows are
   append-only; no update/delete/truncate and no negative or compensating row.
3. `confirmed_amount_atomic` is derived only as `SUM(allocated_amount_atomic)`
   over immutable, `CONFIRMED`, contract-version-2 allocations. It is never a
   caller parameter. Decimal display values are derived from the atomic sum and
   asset decimals.
4. `PAID` means confirmed chain funding reached the expectation. It is not a
   fulfillment acknowledgement. `OVERPAID` is never a fulfillment signal.
5. A transfer whose block time is after `expires_at`, or which arrives after an
   invoice was cancelled/paid, enters containment and `MANUAL_REVIEW`; it cannot
   silently resurrect, replace, or augment a prior `payment.paid` fact.
6. Existing V28/V29 evidence remains immutable and verifiable. M51 does not
   rewrite a contract-version-1 allocation, history, outbox event or settlement.
7. All aggregate changes commit with consecutive `invoice_version`, status
   history, public event and outbox facts. No side table becomes a second money
   truth.

## 2. Legal schema evolution

Keep `ck_payment_allocation_v28_evidence`,
`uq_v28_exact_reservation_allocation`, V28 guards and V29 reconciliation
constraints unchanged for `match_contract_version = 1`.

Add a disjoint V2 branch to the allocation evidence check:

- `match_contract_version = 2`;
- `match_method = 'CUMULATIVE_ATOMIC'`;
- all V28 provenance columns remain mandatory;
- add immutable `allocation_sequence bigint`, `funding_contract_id uuid`,
  `eligibility_class` (`IN_WINDOW`, `LATE`, `POST_PAID`, `POST_CANCELLED`) and a
  versioned evidence digest;
- `allocated_amount_atomic = blockchain_transactions.amount_atomic > 0`;
- finality/compliance/discovery evidence must be evaluated at the allocation's
  `confirmed_at`, not at request time.

Add, do not replace, these uniqueness rules:

```sql
UNIQUE (blockchain_transaction_id) WHERE status = 'CONFIRMED';
UNIQUE (invoice_id, allocation_sequence) WHERE match_contract_version = 2;
```

The first rule must cover V1 and V2 so an event cannot cross contract versions.
Do **not** retain V28's reservation uniqueness for V2: several transfers may
fund one reservation. The reservation itself stays active and immutable.

Add an append-only `payments.invoice_funding_transitions_v2` ledger only as
transition evidence, never as an alternative balance. It binds invoice,
from/to aggregate version, prior/new atomic sums, outcome, status, allocation,
history, event/outbox IDs, finality decision, compliance check, evidence digest,
and containment case/hold IDs when required.

## 3. Single atomic command and lock order

Expose one `SECURITY DEFINER` command owned by the existing state owner; Matcher
retains no relation privileges. The caller supplies only transaction ID and an
idempotency key. It cannot supply invoice, amounts, state, timestamps, outcome,
finality, compliance or fulfillment decisions.

Use `READ COMMITTED`; reject explicit non-default isolation if the V28 functions
do so. Acquire locks in this global order in every automatic and manual path:

1. chain asset and current finality policy/evidence rows (`FOR SHARE`);
2. blockchain transaction (`FOR UPDATE`), then immutable discovery decision,
   finality decision/policy snapshot and compliance rows (`FOR SHARE`);
3. candidate reservations ordered by `(payment_address_canonical,
   expected_amount_atomic, invoice_id)` (`FOR UPDATE`);
4. chosen invoice (`FOR UPDATE`), payment intent (`FOR UPDATE`), wallet
   (`FOR SHARE`), then funding-contract singleton (`FOR UPDATE`);
5. existing allocations for the invoice ordered by
   `(allocation_sequence, blockchain_transaction_id)` (`FOR SHARE`);
6. fulfillment hold/case, history, event and outbox rows in UUID/order-version
   order before mutation.

After the invoice lock, recompute the V2 confirmed sum in the same transaction:

```sql
SELECT coalesce(sum(a.allocated_amount_atomic), 0)
FROM payments.payment_allocations a
WHERE a.invoice_id = v_invoice.id
  AND a.status = 'CONFIRMED'
  AND a.match_contract_version IN (1, 2);
```

Then insert the new immutable allocation, recompute the sum again, and derive:

- `0` -> `NONE`;
- `0 < sum < expected` -> `PARTIAL`;
- `sum = expected` -> `EXACT` and eligible for `PAID`;
- `sum > expected` -> `OVERPAID` and review/hold required.

The deferred aggregate constraint repeats this SUM and requires invoice atomic
and decimal amounts, transition ledger, history, event and outbox to agree at
commit. `received_*` must not exceed confirmed values in M51 because only fully
finalized allocations are accepted by this command; observed/unconfirmed facts
stay in chain tables and do not become allocations.

## 4. Reuse, never clone, the money validators

Refactor V28's long assertion into stable internal helpers without weakening its
contract:

- `assert_official_tron_usdt_transfer_v2(transaction, invoice)`;
- `assert_current_independent_finality_v2(transaction, decision)` including the
  immutable policy snapshot and conflict search;
- `assert_shared_discovery_v2(transaction, batch)`;
- `assert_wallet_compliance_at_v2(wallet, check, confirmed_at)`;
- `compute_cumulative_match_evidence_v2(...)`.

V28 assertions should call the common helpers plus their exact-only checks.
M51 calls the same helpers plus cumulative classification. Never copy a reduced
provider-count check into M51, accept `PENDING` finality, or treat dual discovery
as a substitute for independent finality attestations.

## 5. Late and post-paid containment

`block_timestamp > expires_at` is `LATE` even if first seen earlier/later.
Invoices already `EXPIRED` or `CANCELLED`, and any extra transfer after `PAID`,
must atomically:

- append the allocation and preserve the real confirmed sum;
- create an immutable review/incident bound to the transaction and evidence;
- transition to `MANUAL_REVIEW` (funding outcome remains the arithmetic result);
- create or enforce a fulfillment hold;
- terminally fence every unpublished `payment.paid` outbox/delivery using the
  V29/V45 non-resurrection mechanisms;
- if `payment.paid` may already have escaped or fulfillment was acknowledged,
  record `ACKNOWLEDGED_EXTERNAL_ACTION_REQUIRED` and never claim containment
  stopped external action;
- emit only `payment.partial`, `payment.overpaid`, or
  `payment.manual_review` as appropriate. No second `payment.paid`.

For in-window partial funding, expiry changes `PARTIAL -> MANUAL_REVIEW`, not
`EXPIRED`. For an in-window allocation that makes the sum exact, `payment.paid`
may be created once only after all contributing allocations individually satisfy
the validator. A later surplus always revokes automatic fulfillment eligibility.

## 6. Restore Manifest V2

The existing 29-domain list omits three V29 relations that are material to the
validity and containment of paid money facts. Schema 51 must first add them
(version-gated from 51; historical schema 47-50 roots remain unchanged):

30. `chain.chain_finality_decision_policy_snapshots`
31. `payments.paid_reconciliation_scan_state`
32. `payments.payment_reconciliation_findings`

Then add a domain for every new durable M51 fact, at minimum:

33. `payments.invoice_funding_transitions_v2`
34. cumulative funding contracts/idempotency ledger (if persisted separately)
35. late/post-paid funding incidents (if not represented by the now-included
    V29 finding domain)
36. cumulative containment bindings (only if not represented by the existing
    `fulfillment.holds` domain)

Before choosing 35/36, audit the existing 29 base domain list: a table already
hashed must not be duplicated, but every newly introduced relation must be
included. Do not hard-code `36` until the additive design is frozen; derive and
assert the exact eligible-domain count from the immutable versioned catalog.
Schema 51 roots must require the resulting exact domain count; schema
47-50 historical roots remain valid with their versioned counts. Restore marker,
stage, finalize, verify, production-release gate and DR evidence must all move to
clean schema 51 together.

## 7. Migration split and safe order

1. **Fixture A — read-only inventory:** assert clean schema 50; inventory V1
   allocations, funded invoices, V29 findings, fulfillment holds, outbox and
   manifest domains. Reject unexplained legacy money state.
2. **Fixture B — additive schema:** create V2 columns/check branch, transition
   ledger, cross-version event uniqueness, immutable triggers and principals.
   No runtime grants.
3. **Fixture C — validators:** extract common validators; prove unchanged V28
   golden successes/failures and digest behavior.
4. **Fixture D — cumulative command:** implement locking, idempotency, SUM and
   deferred aggregate constraints. Still no production capability grant.
5. **Fixture E — containment:** integrate V29/V45 hold and non-resurrection
   fences; prove escaped-delivery classifications.
6. **Fixture F — manifest/recovery:** version-gated domains, schema/version gates,
   backup/restore/DR fixtures.
7. **Go integration:** models, repository narrow command, checkout/webhook
   projections and fulfillment consumer semantics.
8. Only after all fixtures pass on fresh 1->50 and restored evidence-bearing
   databases, compose the actual `000051` migration and grant Matcher execute.

Rollback is schema-only and must refuse with SQLSTATE `55000` if any V2
allocation, transition, incident, history/event/outbox or manifest-51 evidence
exists.

## 8. Red-team invariants and test matrix

### PostgreSQL behavioral tests

| Area | Required cases |
|---|---|
| Provenance | wrong network/contract/address/decimals; failed receipt; non-SHARED discovery; one provider; same trust domain twice; stale/missing snapshot; finality conflict; stale/non-CLEAR compliance all fail |
| Atomic arithmetic | 40+60 exact; 40+59 partial; 40+61 overpaid; three parts; max atomic values without overflow; decimal projection exact; caller cannot inject amounts |
| Ownership | same tx raced across two invoices; V1 versus V2 race; replay same idempotency; different request with same key; exactly one allocation succeeds |
| Concurrency | two parts concurrently cross exact; exact and surplus race; expiry races final part; cancellation races transfer; deterministic lock order produces no deadlock and correct final SUM |
| State/event | consecutive invoice versions; one history/event/outbox per transition; `payment.paid` exactly once; partial/overpaid never fulfills; commit fails when any companion fact is omitted/tampered |
| Late containment | block-time after expiry; EXPIRED/CANCELLED funding; extra payment before/after paid outbox publish; delivery in PROCESSING/PUBLISHED; fulfillment ACK already present; no resurrection |
| Immutability | update/delete/truncate allocations/transitions/incidents rejected; negative compensation rejected; V1 facts unchanged; contract-version downgrade rejected |
| Restore | every new table changes manifest root; omitted domain blocks finalize; schema 50 historical root still verifies; schema 51 requires exact new count; restored DB recomputes identical SUM and gates runtime |
| Authorization | direct table DML denied; Matcher only executes narrow command; state owner cannot bypass deferred constraints; manual role cannot fabricate finality or paid state |

### Go model/repository tests

- Atomic amount type only (`int64` with checked addition, or arbitrary precision
  integer at boundaries); API/checkout amounts remain canonical strings and no
  `float64` field exists.
- `FundingOutcome`: `NONE/PARTIAL/EXACT/OVERPAID`; unknown DB value fails closed.
- `EligibilityClass`: in-window/late/post-paid/post-cancelled; unknown fails.
- Repository accepts transaction ID + idempotency only and maps SQLSTATE
  `23505/23514/40001/40P01/55000/42501` without retrying permanent money errors.
- Checkout exposes confirmed cumulative amount and `requires_review`; only
  status `PAID` yields `payment_success=true`; `OVERPAID` and review never do.
- Webhook golden payload versions cover each cumulative transition; consumer
  deduplicates delivery ID and accepts monotonically newer invoice versions.
- Fulfillment tests prove only once-only `payment.paid` unlocks eligibility and
  any later hold/review supersedes pending work without claiming recall of an
  already acknowledged external action.
- Fault injection after allocation, invoice update, history, event, outbox and
  hold writes proves total transaction rollback.

## 9. H1 rejection conditions

Reject M51 if any implementation: mutates V1 evidence; computes balance from
caller input; allocates before independent finality; allows an event in two
invoices/versions; emits PAID for surplus/late/post-paid funding; lacks a durable
hold before handling an extra post-paid transfer; permits paid outbox
resurrection; omits a new money relation from restore manifests; or grants the
Matcher direct table access.
