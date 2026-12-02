# ADR-011: Schema56 confirmed-only cumulative funding contract

Status: **frozen for candidate implementation; production activation blocked**  
ABI: `schema56_confirmed_cumulative_funding_candidate_v1`  
Date: 2026-08-03

This ADR resolves the incompatible money semantics found after Schema55. It
supersedes the provisional-allocation portions of ADR-010 for the Schema56
automatic matcher. It also supersedes the older M55 draft rules that (a)
forbade an Allocation for a real post-paid additional transfer or (b) mapped a
first in-window surplus directly to Invoice `MANUAL_REVIEW`. Under this ADR,
the immutable extra transfer is always represented as money, first surplus is
stable Invoice `OVERPAID`, and only a surplus discovered after historical
`PAID` uses Invoice `MANUAL_REVIEW`. The older M55 lock order, ACK immutability,
outbox fencing and external-action evidence requirements remain mandatory.
This precedence applies only to the unactivated Schema56 candidate; it does not
authorize a production grant, release, or runtime cutover.

## 1. Defect being fixed

Schema55 can contain two different successful, confirmed and independently
finalized transfers for the same invoice. The accepted SQL088 witness has one
V2 transfer and one V3 transfer, each equal to the expected amount. The V28
matcher allocates only V2, marks the invoice `PAID + EXACT`, and leaves V3
`UNMATCHED`; durable chain truth is `2 * expected` while the invoice reports
only `expected`.

This is not a duplicate-provider observation. SQL088 uses different txids for
two real transfers. The correct result is cumulative overpayment containment,
not deduplication or deletion of the V3 fact.

## 2. One canonical event identity

The chain event key is exactly `(network, txid, event_index)`.

- The same key observed through V2 and V3 is one transfer and may have at most
  one `blockchain_transactions` row and one Allocation.
- A same-key replay must bind the same asset, contract, from/to addresses,
  atomic amount, block number/hash/time, receipt result and canonical evidence.
- A changed field for the same key is a conflict. It never becomes a second
  amount and cannot overwrite the first fact.
- Two event indexes under one txid are two transfers and may both contribute.
- Two different txids with the same amount are two transfers and both
  contribute.

Discovery and finality evidence may be append-only from multiple contracts and
providers, but evidence multiplicity must not multiply money.

## 3. Confirmed-only Allocation

Schema56 automatic funding writes an Allocation only after all of the following
are locked and revalidated:

- TRON mainnet and the official USDT-TRC20 contract/decimals;
- successful receipt and confirmed transaction;
- current `SATISFIED` finality decision from the required independent provider
  groups, including immutable policy/evidence and contradiction checks;
- authoritative V2 `SHARED` discovery or complete V3 provenance, committed
  aggregation, promoted fact and exact non-revoked activation;
- exact asset and destination binding to one current invoice/reservation;
- one current, valid, `CLEAR` wallet compliance fact;
- globally unique event ownership.

The inserted row is always:

```text
match_contract_version = 2
match_method            = CUMULATIVE_ATOMIC
status                  = CONFIRMED
allocated_amount_atomic = full transaction amount_atomic
```

`OBSERVED`, one-source, pending or conflicting finality remains chain evidence.
It creates no Allocation and changes no invoice money. Consequently, on the
Schema56 automatic path:

```text
received_amount_atomic == confirmed_amount_atomic
                       == SUM(all immutable confirmed V1/V2 allocations)
```

There is no provisional money writer in Schema56. `DETECTED` and `CONFIRMING`
may remain consecutive audit transitions for a newly exact finalized payment,
but they are not a separately committed unconfirmed balance.

## 4. Arithmetic outcome and invoice status are separate

`funding_outcome` is derived only from the confirmed allocation sum:

| Sum | funding_outcome |
|---|---|
| `0` | `NONE` |
| `0 < sum < expected` | `PARTIAL` |
| `sum = expected` | `EXACT` |
| `sum > expected` | `OVERPAID` |

Stable status rules:

| Situation | Required status and effect |
|---|---|
| in-window partial | `PARTIAL`; `payment.partial`; never fulfill |
| first in-window exact | `PAID + EXACT`; exactly one `payment.paid` |
| first in-window surplus | `OVERPAID`, `review_required=true`; `payment.overpaid`; no paid event |
| expired/cancelled or block-time-late funding | `MANUAL_REVIEW`; allocation retained; no paid event |
| extra transfer after historical PAID | `MANUAL_REVIEW`; allocation retained; aggregate normally becomes `OVERPAID`; no second paid event |
| post-allocation reorg/finality contradiction | retain allocation and paid history; append reconciliation evidence; `MANUAL_REVIEW` and containment |

Administrator acceptance of overpayment is not an automatic Matcher operation
in Schema56. A later audited manual command must require RBAC, step-up, reason
and a separate fulfillment decision. It cannot relabel the arithmetic outcome
or reuse an old paid event.

## 5. Paid fact and containment are monotonic

Historical `invoice_status_history.to_status = 'PAID'` is the paid fact. Once it
exists it is never deleted or concealed.

For post-paid extra funding or reorg/finality conflict, one transaction must:

1. retain every original Allocation, History and Outbox row;
2. append the newly validated Allocation when it is a real additional transfer;
3. append the M29 V2 finding and immutable evidence;
4. update the invoice sum/outcome and transition `PAID -> MANUAL_REVIEW`;
5. dead-letter/fence an unpublished paid Outbox where possible;
6. create or maintain the fulfillment hold;
7. record delivery uncertainty or external-action-required if paid delivery or
   ACK may already have escaped;
8. emit a higher-version `payment.manual_review`, never another
   `payment.paid`.

An allocation is money evidence, not a reversible cache. Reconciliation never
updates it to `REVOKED`, deletes it, or inserts a negative compensation row.

The current M34 invoice-to-hold synchronization is not sufficient for this
contract because it rewrites an `ACKNOWLEDGED` hold to `MANUAL_REVIEW`.
Schema56 must preserve an acknowledged hold byte-for-byte and record
`ACKNOWLEDGED_EXTERNAL_ACTION_REQUIRED` in immutable reconciliation/incident
evidence. Only a still-pending hold may transition to manual review.

## 6. Candidate writer and lock order

The scheduler limit counts candidate Invoices, never transfers or result
pages. After selecting one Invoice, the writer must materialize every currently
eligible immutable event for that Invoice without pagination in the same
`SERIALIZABLE` transaction while holding its row lock. A serialization or CAS
failure retries the complete read-and-reduce operation; it never resumes from
a transfer cursor. The caller supplies only that bounded Invoice limit or an
internal work identity plus an idempotency key. It cannot supply invoice
identity, amount, outcome, status, provider result or timestamps.

All automatic money paths use one lock order and repeat validation after locks:

1. chain asset and finality policy;
2. transaction, finality decision/evidence and discovery authority graph;
3. candidate reservations in deterministic tuple order;
4. wallet, payment intent and chosen invoice;
5. existing allocations ordered by sequence/event identity;
6. finding, hold, history and outbox facts in deterministic order.

The command recomputes the full sum before and after insertion. It never trusts
an incremental caller balance or a page asserted to be complete. The set of
Allocation event keys that established the first `PAID` generation, plus its
canonical digest, is bound into the immutable PAID History/Outbox generation;
restart reconstruction may not accept a caller-provided replacement key set.
Same-event and same-invoice races must be serially equivalent, must not
deadlock, and may emit paid at most once.

`internal/paymentmodel.ApplyCompleteSet` is the executable arithmetic oracle.
Its `CompleteSetProof` fields are an assertion made by a persistence adapter,
not a database lock. No runtime adapter is approved until a PostgreSQL test
proves the SERIALIZABLE, row-lock and unpaginated closed-set conditions with a
real overlap barrier.

## 7. Deferred assertion dispatch

Schema56 must not merely replace the M52 `55000` body. The existing V28
assertions reject every contract-2 fact. The migration must install exact V1/V2
dispatch while preserving the V1 ABI:

- V1 Allocation assertions continue to require one full V28 exact fact and
  byte-identical legacy evidence;
- V2 Allocation assertions validate the complete V2 or V3 authority graph,
  sequence, idempotency and cumulative digest;
- transaction `ALLOCATED` requires exactly one confirmed Allocation across
  contract versions;
- invoice atomic/decimal values must equal the complete confirmed Allocation
  sum, with exactly bound History/Outbox/containment facts;
- V2 rows are immutable under update/delete/truncate guards;
- state/table owners cannot bypass commit-time assertions.

## 8. Schema56 and Schema57 split

### Schema56: maintenance/candidate capability

- exact Schema55 catalog/source/ACL preflight and business-data audit;
- V1/V2 deferred assertion dispatch and V2 immutability;
- confirmed-only cumulative writer and M29 V2 reconciliation implementation;
- restore-manifest domains for every new durable fact;
- no runtime EXECUTE grant and no Compose scheduler wiring;
- old V1 writer/reconciler remain the released ABI only at the Schema54 release
  ceiling; Schema56 itself remains blocked from production startup;
- irreversible down guard, especially after any V2 Allocation/finding/evidence.

### Schema57: separately approved activation cutover

Only after database, Go, restore/DR, webhook/ACK and concurrency acceptance:

- quiesce all money runtimes;
- revoke V1 Matcher and M29 V1 runtime EXECUTE;
- grant exactly one cumulative Matcher and one M29 V2 reconciler capability;
- deploy their compatible Go callers before admitting traffic;
- update image compatibility range, startup/release gates, restore tooling and
  production evidence together.

Capability creation and production grant must not occur in the same migration.
There is never a period with two independent invoice money writers.

## 9. Upgrade and rollback gates

Schema56 up must reject with fixed SQLSTATE `55000` before mutation when:

- Schema55 is dirty or any frozen M52/M53/M54/V28/V35 function, trigger,
  constraint, owner or ACL drifts;
- an unauthorized contract-2 Allocation already exists;
- a legacy funded invoice/allocation/history/outbox graph is inconsistent;
- a paid invoice already has an unallocated positive V2/V3 authority fact.

The canonical upgrade itself never silently books money. Before any future
`000056` body is handed to golang-migrate, the W2C runner must perform this
business-data refusal while holding the same underlying migration-driver lock
that protects direction and dirty state. A refusal inside the SQL body alone is
invalid because golang-migrate writes the dirty target marker first. Direct raw
migration execution is unsupported and cannot be cited as preserving clean
V55.

An approved negative
upgrade fixture starts from SQL088 evidence, where V1 is already paid and an
independent V3 extra transfer remains unmatched. `55->56` must refuse with fixed
`55000`, leave the complete database fingerprint unchanged and preserve clean
V55 migration metadata. A separate disposable candidate-overlay test may invoke
the not-granted Schema56 functions explicitly to prove the desired post-paid
result (`2 * expected`, `MANUAL_REVIEW`, one new Allocation/finding/hold action,
no second paid event); that behavior test is not migration authority.

Schema56 down is fail-closed. Direct SQL and the Go runner must refuse before a
dirty marker. A test-only V57 proves concurrent down serialization.

## 10. Required acceptance matrix

- distinct-provider positive path plus same-group/control/manifest/config and
  activation negative paths;
- same event V2->V3 and V3->V2 replay counts once;
- same key with changed amount/address/contract/block identity fails closed;
- `40`, `40+59`, `40+60`, `40+59+1`, `40+61`, `101` arithmetic;
- two event indexes in one tx are distinct;
- observed, one-source and conflicting finality create zero Allocation;
- late, cancelled, post-paid and three reorg timings;
- duplicate page, matcher replay, unknown commit and restart idempotency;
- exact/partial ambiguity and exact-first candidate classification;
- same-event, split exact, exact/surplus, V1/V2, expiry/cancel/revocation races
  with a real overlap barrier;
- fresh `1->56`, clean `55->56`, SQL088 evidence-bearing `55->56`, drift
  rejection and irreversible down;
- USD, EUR and USDT pricing-currency invoices settling in TRON-USDT, proving
  matching is based on the settlement asset and atomic amount rather than a
  fiat-only order model.

Every success forces deferred constraints, commits, and is verified from a new
connection. Every negative case compares pre/post row-count and digest
fingerprints. No fixture may disable triggers, use `session_replication_role`,
or directly fabricate money facts through an owner role.

## 11. Explicitly rejected alternatives

- deduplicating two different txids because their amounts are equal;
- counting provider observations as separate money;
- provisional Allocation or caller-supplied received amount;
- enabling M52 while V28 assertions still accept only contract 1;
- running V1 exact and V2 cumulative writers concurrently;
- marking V3 extra funding only in a finding while omitting it from Allocation
  and invoice totals;
- deleting/revoking allocations after a reorg;
- emitting `payment.paid` for first surplus, late, cancelled or post-paid money;
- activating the writer before M29 V2 and fulfillment containment exist;
- treating USDT settlement as a fiat-only invoice model.
