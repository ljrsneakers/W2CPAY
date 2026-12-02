# Schema56 eligibility and public wire review H

Status: **REVIEWED DECISION FREEZE / CLASSIFIER + PUBLIC WIRE POLICY / PAYLOAD CODECS NOT FROZEN / NOT DEPLOYABLE**  
Date: 2026-08-04  
Depends on: Freeze A, Review B, Allocation Freeze C, terminal Review D,
payload Review E, legacy Freeze F and Transaction Freeze G  
Production release ceiling: Schema54

This review closes the two policy choices that blocked the cumulative V2
payload family: eligibility/expiry precedence and the representation of an
unbounded confirmed transaction set on a bounded Webhook. It does not freeze
the final semantic payload preimages or PostgreSQL JSON bytes, create a SQL
owner builder, or authorize a Schema56 writer.

## 1. Eligibility is predecessor context plus block time

The owner first validates the Invoice matching envelope. Only a canonical
event whose block time is inside the closed interval
`[created_at, matching_until]` may become an Allocation for that Invoice.

```text
block_timestamp < created_at       -> OUTSIDE_BEFORE; no Allocation
block_timestamp > matching_until   -> OUTSIDE_AFTER; no Allocation
```

For a new event inside that envelope, use one Invoice predecessor-fact snapshot
locked before any member of the complete batch is reduced:

```text
PAID history exists                  -> POST_PAID
else valid CANCELLED history exists  -> POST_CANCELLED
else block_timestamp > expires_at    -> LATE
else                                 -> IN_WINDOW
```

`PAID history exists` and `valid CANCELLED history exists` are immutable
predecessor facts, not aliases for the current Invoice status. They are captured
once before the effect and cannot be created by processing an earlier member of
the same batch. The precedence is therefore:

```text
POST_PAID > POST_CANCELLED > LATE > IN_WINDOW
```

`created_at`, `expires_at` and `matching_until` are inclusive. At exactly
`expires_at` the result is `IN_WINDOW`. At exactly `matching_until` the result
is `LATE`, except when `matching_until = expires_at`, where it is
`IN_WINDOW`. Invoice times and block time must be canonical UTC microseconds
with `created_at <= expires_at <= matching_until`.

`confirmed_at`, first-seen time, scanner time, request time and database wall
clock do not participate in eligibility. They can decide whether evidence is
ready to consume, but cannot relabel an on-time chain event.

An exact replay keeps the Allocation's immutable stored class. It is not
reclassified using a later predecessor. All newly inserted members of one
complete-set effect use the same predecessor snapshot: an exact transfer plus
an extra transfer discovered together are both `IN_WINDOW` and reduce directly
to `OVERPAID`; the second is not fabricated as `POST_PAID`.

If paid and valid-cancel History facts coexist, admission fails. Runtime may
fail safe as post-paid containment, but the database is not accepted as a
normal topology.

## 2. State consequences

Eligibility describes a chain fact; it does not alone authorize a state
transition.

| Locked predecessor | Eligibility / complete sum | Result | Event |
|---|---|---|---|
| PENDING/PARTIAL, no terminal fact | IN_WINDOW and `0 < sum < expected` | PARTIAL | `payment.partial` |
| PENDING/PARTIAL, no terminal fact | IN_WINDOW and `sum = expected` | PAID + EXACT | the only `payment.paid` |
| PENDING/PARTIAL/OVERPAID, no terminal fact | IN_WINDOW and `sum > expected` | OVERPAID | `payment.overpaid` |
| any unpaid predecessor | LATE | MANUAL_REVIEW | `payment.manual_review` |
| EXPIRED History exists | IN_WINDOW or LATE | MANUAL_REVIEW | `payment.manual_review` |
| CANCELLED History exists | POST_CANCELLED | MANUAL_REVIEW | `payment.manual_review` |
| PAID History exists and a new event arrives | POST_PAID | MANUAL_REVIEW | `payment.manual_review`; never a second paid event |
| MANUAL_REVIEW | any existing/new complete set | remain MANUAL_REVIEW | emit only when the aggregate evidence/version changes |
| post-Allocation finality contradiction | do not reclassify or erase money | MANUAL_REVIEW | `payment.manual_review` |

`funding_outcome` remains the arithmetic result `PARTIAL/EXACT/OVERPAID` even
when status is MANUAL_REVIEW. Review status must not conceal the complete sum.

The clock/state race has two allowed serial results:

- matcher wins the Invoice lock: an in-window exact set may become PAID and
  the expiry command then skips it;
- expiry wins and commits EXPIRED: later confirmed money is retained but can
  only move the Invoice to MANUAL_REVIEW.

Wall-clock elapsed without an immutable EXPIRED History fact remains distinct:
an in-window exact set may become PAID, surplus becomes OVERPAID, while an
incomplete partial set becomes MANUAL_REVIEW because it cannot finish inside
the window. A future SQL model must not use one ambiguous boolean for both
wall-clock elapsed and historical EXPIRED fact.

The pure `paymentmodel` reference now rejects automatic EXPIRED-to-PAID and
makes MANUAL_REVIEW absorbing. It also deterministically preserves the
paid-keyset-budget reason on a no-op replay. This is reference-model evidence,
not a production database writer.

## 3. Existing Webhook envelope remains fixed

The physical envelope remains exactly:

```json
{
  "id": "evt_...",
  "type": "payment.partial|payment.paid|payment.overpaid|payment.manual_review",
  "created_at": "2026-08-04T12:34:56.123456Z",
  "data": {}
}
```

`delivery_id` exists only in `X-W2CPay-Delivery`. The wire header version is
`2026-07-28`; the signature scheme remains `v1`. Neither value is a cumulative
funding contract discriminator.

Every cumulative V2 `data` object will contain these keys, including explicit
JSON nulls:

```text
cumulative_funding_contract_version = 2
payment_id
invoice_no
order_id
invoice_attempt_no
status
funding_outcome
invoice_version
pricing
settlement
payment_success
fulfillment_ready
risk_hold_required
review_required
transaction_set
transaction_delta
paid_generation NULLABLE
review NULLABLE
containment NULLABLE
```

`invoice_version` remains a JSON number for existing PHP, Node, WooCommerce and
PostgreSQL receiver compatibility, but every preflight, owner builder and
materializer must enforce:

```text
1 <= invoice_version <= 9007199254740991
```

Node receivers must use `Number.isSafeInteger`. Exceeding the bound fails
before any money/effect row is written.

`invoice_attempt_no` is derived from the locked
`payments.invoices.attempt_no` created under the immutable
`(payment_intent_id, attempt_no)` reissue sequence. It is unrelated to a
Webhook Delivery/Attempt row and must never be sourced from
`webhook_delivery_attempts.attempt_no`, a retry counter, or caller input.

## 4. Pricing and settlement are orthogonal

The order is not a fiat-only order. Pricing is currency-neutral:

```json
{"currency":"USD","kind":"FIAT","amount":"129.99"}
```

or:

```json
{"currency":"BTC","kind":"CRYPTO","amount":"0.00125"}
```

The exact pricing keys are `currency`, `kind` and `amount`; kind is `FIAT` or
`CRYPTO`. Names such as `fiat_amount` are forbidden.

Settlement is a separate object with exact network/asset/contract/address and
asset-decimal snapshot plus expected/received/confirmed display and atomic
amount strings. For the confirmed-only Schema56 family:

```text
received_amount_atomic = confirmed_amount_atomic
                       = complete confirmed Allocation sum
```

Pricing currency may itself be USDT or another crypto asset and still must not
be merged with or used to infer the settlement chain asset.

## 5. Complete set summary and effect delta

No field named `transactions` may contain a fragment. Every event carries a
constant-size complete-set identity:

```text
transaction_set.count
transaction_set.allocation_projection_sha256     (Freeze C)
transaction_set.transaction_projection_sha256    (Freeze G)
transaction_set.public_transactions_sha256       (journal-aware Review J successor)
transaction_set.discovery_binding_sha256          (Review I / Freeze C successor)
transaction_set.query_path                       (Invoice + version snapshot)
```

The inline list is explicitly the newly inserted subset for this effect:

```text
transaction_delta.count
transaction_delta.allocation_projection_sha256
transaction_delta.transaction_projection_sha256
transaction_delta.public_transactions_sha256
transaction_delta.discovery_binding_sha256
transaction_delta.representation = COMPLETE_DELTA | SUMMARY_ONLY
transaction_delta.query_path
transaction_delta.items = array | null
```

`COMPLETE_DELTA` requires `items.length = count`. `SUMMARY_ONLY` requires
`items = null`; an empty array, missing key or first-N slice is invalid. A
positive delta has nonzero lower-hex digests. A money event requires nonempty
complete and inserted sets.

A `FINALITY_RECONCILIATION` payload has no transaction delta: count is zero and
the Freeze C, Freeze G, Freeze J and discovery-binding delta roots are all JSON
null/SQL NULL. It carries a separate non-null
`reconciliation_evidence_sha256`, derived from the typed contradictory
finality/reorg evidence. An empty-set digest is not a substitute.

Whenever `paid_generation` is non-null, it binds one indivisible original-PAID
complete tuple: member count, Freeze-C root, journal-aware Freeze-G root,
journal-aware Freeze-J root, Allocation-discovery-binding root and immutable
version-membership root. The tuple must equal the original PAID History and
`payment.paid` Outbox tuple. A later event may reference that generation but
cannot reconstruct it from legacy C/G/J roots while omitting or substituting
the discovery-binding root.

The public item contains no internal database UUID. It will bind contract,
destination, SUCCESS/final state, txid/event, atomic/display amount,
block number/hash/time, confirmation time and nullable V1/V2
sequence/eligibility. Its exact typed codec and digest remain a blocker because
Freeze G is internal and deliberately omits several self-contained receipt
facts.

## 6. V1 bounded representation policy

Inline representation is permitted only when all are true:

```text
complete transaction count <= 48
delta transaction count <= 48
exact PG16 envelope UTF-8 bytes <= 49152
```

Otherwise the only valid result is:

```text
representation = SUMMARY_ONLY
items = JSON null
status = MANUAL_REVIEW
event = payment.manual_review
```

No Allocation or amount is discarded. The complete count and roots remain in
the event, and the complete public membership is obtained from the versioned
query API. For an exact set over the PAID-generation budget, no PAID fact,
`paid_at` or `payment.paid` is created.

This fixed platform policy deliberately accepts a dust-DoS tradeoff: a 49th
transfer can force review. It prioritizes bounded immutable evidence and no
ambiguous fulfillment over automatic availability. The limit is protocol
owned and cannot be relaxed per Merchant or Store. A later contract version
may choose summary-only PARTIAL/OVERPAID without review after separate threat
analysis; V2 does not.

The three byte fences are independent:

```text
complete envelope UTF-8 octets        <= 49152  active safety budget
Outbox data pg_column_size            <= 65536  physical fence
Webhook payload_bytes UTF-8 octets    <= 131072 transport fence
```

These payload limits are not an owner-work limit. The future owner also needs
protocol-fixed maxima for candidate Invoices, source events, discovery/finality
rows, downstream rows and authoritative bytes touched by one transaction. It
must probe `limit + 1` in canonical order before taking the next relation class
of locks. Crossing a hard work limit must not turn the first page into a
complete set: the Invoice is deterministically quarantined under a typed
`OWNER_WORK_BUDGET_EXCEEDED` record, with source high-water mark, reason,
measured counts/bytes and continuation cursor bound to the same authority
snapshot. A bounded continuation may stage canonical chunks, but only a final
closed-set owner transaction may create Allocations or a semantic payment
event. Until completion, fulfillment remains blocked and no money fragment is
discarded or called complete. Exact limits and quarantine/chunk/finalization
codecs are activation blockers.

“Fulfillment remains blocked” is implemented by Review K's durable
per-Invoice quarantine fence, not inferred from the absence of a new Outbox.
Matcher, semantic/Webhook materializers, dispatcher, retry/lease reclaim and
ACK owner all check the same fence before their irreversible boundary. For a
historically PAID or already-dequeued Invoice, the bounded paid-emergency
containment receipt preserves ACK/delivered/published/uncertain evidence and
stops future sends without pretending that an in-flight request was recalled.
The quarantine record alone is not a valid blocking implementation.

## 7. Closed branch matrix

| Concrete type | Event | status/outcome | success/ready | risk/review | paid generation | review | containment |
|---|---|---|---|---|---|---|---|
| CumulativePartialV2 | payment.partial | PARTIAL/PARTIAL | false/false | false/false | null | null | null |
| CumulativePaidV2 | payment.paid | PAID/EXACT | true/true | false/false | required | null | null |
| CumulativeOverpaidV2 | payment.overpaid | OVERPAID/OVERPAID | false/false | true/true | null | null | null |
| CumulativeManualReviewPrePaidV2 | payment.manual_review | MANUAL_REVIEW/arithmetic outcome | false/false | true/true | null | required | null |
| CumulativeManualReviewPostPaidV2 | payment.manual_review | MANUAL_REVIEW/OVERPAID | false/false | true/true | historical required | required | required |
| FinalityReconciliationV2 | payment.manual_review | MANUAL_REVIEW/preserved arithmetic outcome | false/false | true/true | historical if one exists | reconciliation required | required only when historical PAID |

The first five rows are the complete money-effect sum type. The sixth is the
only zero-delta reconciliation type. The post-paid cumulative branch is only for newly confirmed money, so its
complete sum is OVERPAID. A reorg/finality contradiction can retain EXACT with
zero delta and therefore needs a distinct reconciliation concrete type; it
must not be smuggled into this matrix by weakening the money-event rules.

`risk_hold_required` means public risk blocking. It is not the internal PAID
ACK gate and not the post-paid containment disposition. Legacy
`fulfillment_hold_required` remains unchanged in Freeze F payloads.

## 8. Versioned query is an immutable snapshot

The query contract is:

```text
GET /api/v1/invoices/{invoice_no}/versions/{invoice_version}/transactions
    ?scope=complete|delta&limit=...&cursor=...
```

It requires Store HMAC authentication and tenant binding. Cursor state binds
Store, Invoice, version, scope, root digest and last canonical sort key. Every
page comes from immutable Event/version membership; querying the current
Allocation table after a later post-paid transfer is forbidden.

Schema54 does not record the Invoice version at which each Allocation joined
the event membership. A new append-only version-to-Allocation projection,
restore domain, ACL, owner assertion and paginated query evidence are therefore
hard blockers before SUMMARY_ONLY can be deployable.

## 9. PostgreSQL 16 wire rules

The current physical serializer remains:

```sql
convert_to(envelope_jsonb::text, 'UTF8')
```

The database is UTF-8 with `TimeZone=UTC` and `DateStyle='ISO, YMD'`. Times are
preformatted with exactly six fractional digits. Amounts are canonical strings
and never floats or exponential JSON numbers. Nullable keys are JSON null, not
SQL NULL or omitted. Arrays use the frozen canonical member order.

PostgreSQL 16 `jsonb::text` owns key ordering, spacing and escaping. Go, PHP
and Node must never remarshal before signing. HMAC covers the stored exact
`payload_bytes`. Typed semantic digests and physical JSON bytes are separate
ABIs and the future owner assertion must bind both to the same locked facts.

## 10. Remaining gates

Before the five cumulative money codecs can be frozen, the project still
requires:

- replacement Freeze J item/set/delta goldens that include the immutable
  discovery-binding root (the current Go/PostgreSQL V1 parity is historical);
- exact Finding/Case/reason enums for pre/post-paid and budget review;
- immutable per-version membership and authenticated query pagination;
- 0/1/48 worst-case/49/large PG16 JSON and HMAC goldens;
- five branch exact-key/type/null topology tests and six post-paid containment
  dispositions;
- receiver tests for the future five exact V2 branch payloads; the SDK,
  WooCommerce and PostgreSQL references now enforce the 128 KiB transport
  fence, safe Invoice Version and forged-PAID rejection;
- Review K's revised History/Finding/Case, owner-side locked builders,
  deferred assertions and complete Outbox/Hold/downstream/outer-effect
  binding; and
- Review I's append-only V2/first-V3 discovery-evidence journal, typed children,
  consumer cutover and restore/ACL implementation; and
- hard owner-work limits plus deterministic quarantine/continuation codecs,
  the durable consumer-enforced quarantine fence, bounded paid-emergency
  containment and fault tests; and
- immutable payment Outbox aggregate-version slot backfill/closure and one
  class-11 lock order across every producer, materializer, dispatcher, retry,
  ACK, timeout and recovery path.

This review creates no `000056`, target-forward descriptor, role, LOGIN,
grant, runtime writer, scheduler or release-ceiling change.
