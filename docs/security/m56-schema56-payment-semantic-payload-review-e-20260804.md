# Schema56 payment semantic payload review E

Status: **REVIEWED INVENTORY / LEGACY FREEZE F + TRANSACTION CHILD FREEZE G / CUMULATIVE V2 NOT FROZEN / NOT DEPLOYABLE**  
Date: 2026-08-04  
Depends on: Freeze A, Review B, Allocation Freeze C and terminal Review D  
Production release ceiling: Schema54

This review separates payload contracts that actually exist in Schema54/55
from future cumulative payloads that have never been defined. An opaque digest
provided by a caller is not a payment payload contract. The dark Go Outbox
candidate now uses a package-sealed semantic-payload interface so external
callers cannot inject such a digest; no production implementation exists yet.
Freeze F supersedes this review's proposed legacy domain and freezes the three
typed legacy branches plus two V29 topology goldens. Freeze G now freezes the
shared Allocation-bound block-location Fact/Set child, including complete
totals and empty/single/mixed goldens. It does not freeze a public transaction
array or prove contract/address/SUCCESS/finality. The cumulative-V2 family and
owner-side authoritative builders remain blockers.

Review H supersedes the provisional cumulative family below with five money
branches (separate pre/post-paid manual review) plus a zero-delta finality
reconciliation branch. Freeze J defines the public receipt candidate, and
Review K reopens the outer effect ABI needed to bind those payloads.

## 1. Existing legacy payloads

Only the following database-built payment payload families can be extracted
from current migrations.

### V28 single exact `payment.paid`

The original M28 builder emits, in builder order:

```text
match_contract_version = 1
payment_id
invoice_no
order_id
status = PAID
invoice_version
network
asset
token_contract
address
expected_amount_atomic
received_amount_atomic
txid
event_index
block_number
block_timestamp
paid_at
```

M35 inserted `funding_outcome = EXACT` immediately after `status`; M55 repaired
the deferred assertion to that same shape. Until a database inventory proves
that no pre-M35 immutable Event remains, the two shapes must be distinct strict
sum-type branches rather than silently normalized:

```text
W2CPAY_LEGACY_V28_PAYMENT_PAID_PAYLOAD_ORIGINAL_V1\x00
W2CPAY_LEGACY_V28_PAYMENT_PAID_PAYLOAD_FUNDING_FACT_V1\x00
```

The typed codec must derive the event type and contract discriminator, reject
extra/missing keys, parse numeric and timestamp text into canonical types, and
recompute from the locked Invoice, Intent, Allocation and transaction rows.

### V29 reconciliation `payment.manual_review`

`payments.build_paid_reconciliation_outbox_v1` emits, in exact builder order:

```text
reconciliation_contract_version = 1
fulfillment_hold_required = true
payment_id
invoice_no
order_id
status = MANUAL_REVIEW
invoice_version
network
asset
token_contract
address
expected_amount_atomic
received_amount_atomic
confirmed_amount_atomic
paid_at
review_required = true
finding_no
finding_type
reason_code
prior_paid_outbox_id
prior_paid_outbox_aggregate_version
prior_paid_outbox_state
paid_outbox_superseded_at NULLABLE
paid_outbox_may_have_escaped
delivery_uncertainty
evidence_sha256
manual_review_case_no
```

Freeze F domain (superseding the earlier proposal):

```text
W2CPAY_SCHEMA56_LEGACY_V29_MANUAL_REVIEW_PAYLOAD_V1\x00
```

`delivery_uncertainty` is derived from
`paid_outbox_may_have_escaped`; it is not independent caller text.
`paid_outbox_superseded_at` is NULL only for a PUBLISHED prior Outbox. The
Finding, Case, Invoice and prior Outbox must be joined and recomputed by the
owner builder.

## 2. Payloads that do not exist yet

M28 creates detected, confirming and paid single-transfer events. M29 adds its
reconciliation manual-review event. M52 is a capability-disabled stub and M54
adds provenance topology without a matcher writer. Consequently there is no
implemented legacy builder for:

```text
payment.partial
payment.overpaid
any cumulative funding contract V2 event
```

No code or review may invent a legacy partial/overpaid branch.

## 3. Required closed sum type

The future semantic codec is a closed family, not `{event_type, version,
digest}` supplied by a caller:

```text
LegacyV28PaidOriginalV1
LegacyV28PaidFundingFactV1
LegacyV29ManualReviewV1
CumulativePartialV2
CumulativePaidV2
CumulativeOverpaidV2
CumulativeManualReviewPrePaidV2
CumulativeManualReviewPostPaidV2
FinalityReconciliationV2
```

The five `Cumulative*` members are the complete money-effect family. The sixth
is the only zero-delta reconciliation family; `SKIPPED` is not a payload type.
For reconciliation, the complete Allocation/Transaction/public/binding roots
are preserved, all four delta roots are NULL, and a separate non-null typed
reconciliation-evidence root is required.

Current Invoice status is subordinate to immutable predecessor facts:

| Predecessor fact/current condition | Positive delta result |
|---|---|
| PAID History exists | `CumulativeManualReviewPostPaidV2` |
| no PAID; CANCELLED or EXPIRED History exists | `CumulativeManualReviewPrePaidV2` |
| no terminal History; current MANUAL_REVIEW | `CumulativeManualReviewPrePaidV2`, absorbing |
| no terminal History; PENDING/DETECTED/CONFIRMING/PARTIAL/OVERPAID | Partial/Paid/Overpaid by complete arithmetic and gates |

An existing Allocation with contradictory finality/reorg evidence selects
`FinalityReconciliationV2` without a money delta. `POST_PAID` and
`POST_CANCELLED` come from the immutable predecessor-fact snapshot; neither is
inferred from a mutable current status or from an earlier member in the same
effect. Missing/incompatible History for a terminal-looking status fails
closed.

Each member owns its event type, discriminator, exact typed field order,
validation and digest. Multiple discriminators, an event/type mismatch,
unknown or extra fields, arbitrary JSON and unreviewed `jsonb::text` all fail
closed.

## 4. Decisions still required for cumulative V2

Freeze A's PAID Allocation keyset is one nested object, not a complete Webhook
payload. Before any of the five money variants and the separate reconciliation
variant can be frozen, the follow-up reviews and implementations must decide:

> Review H, Freeze J and Review K resolve several policy items in this
> historical list. Exact branch payload codecs, owner joins and PG16 physical
> bytes remain open.

- the exact key set and typed field order for each event;
- the public transaction/allocation representation built over Freeze G,
  including whether it is a complete list, delta or count/digest/query model;
- the immutable Allocation-discovery-binding roots that commit the selected
  Review-I journal evidence ID, kind and contract version in every complete and
  delta Transaction/public/version/History/Outbox/effect projection;
- whether public transaction items also expose asset, contract, address and
  SUCCESS/finality facts that the Freeze G child leaves to the owner join;
- the exact meanings of received versus confirmed atomic amounts, including
  zero before funding;
- paid time, review flag, public IDs, address and token-contract inclusion;
- pre-paid versus post-paid manual-review NULL matrices;
- Finding/Case, original PAID generation, current cumulative digest,
  containment disposition and downstream uncertainty bindings;
- the first-PAID generation's indivisible complete C/G/J/discovery-binding/
  membership tuple and equality with PAID History/Outbox/effect;
- exact JSON rendering, maximum sizes and no-truncation behavior;
- owner hard-work budgets plus deterministic quarantine/continuation behavior;
- independent Go/PostgreSQL preimages and goldens for every branch.

The SQL owner builder must derive the same typed payload from authoritative
rows and the deferred assertion must reject a stored JSON/byte/digest mismatch.
Until then, the dark Logical Outbox/Hold Go candidate is test scaffolding only
and cannot be used by a migration, writer, effect bundle or restore authority.
