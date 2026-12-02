# Schema56 effect bundle and terminal containment review B

Status: **REVIEWED DESIGN / LEGACY ALLOCATION CODEC FROZEN SEPARATELY / OUTER ABI REOPENED / NOT DEPLOYABLE**  
Date: 2026-08-04  
Depends on: `m56-schema56-physical-abi-freeze-a-20260804.md`
Production release ceiling: Schema54

This review closes the broad shape of the per-Invoice effect ledger and the
mutually exclusive ACK/Outbox containment decisions. It intentionally does not
authorize SQL. At the time of this review, all six exact typed projection
codecs still needed independent golden vectors; the follow-up below changes
only the Allocation item.

> 2026-08-04 follow-up: Freeze C now freezes the Allocation row/set codec only.
> History, typed logical Outbox payload, downstream webhook sets, Finding,
> Case, Hold and the outer effect envelope remain open. Candidate Go code for
> an Outbox/Hold encoding is exploratory and is not a frozen ABI.

> 2026-08-04 evidence update: Freeze G and Review J now have V1 Go/PostgreSQL
> golden parity for their historical block-location/public projections. Review
> I's selected evidence journal requires a new immutable discovery-binding root,
> so those V1 bytes are not sufficient to close the outer ABI.

> 2026-08-04 correction: Review K reopens the proposed 35-column outer ABI.
> Finality/reorg reconciliation is a non-SKIPPED, zero-delta effect, so the
> blanket requirement that every non-SKIPPED row insert an Allocation is not
> valid. Review K's `MONEY_COMPLETE_SET` versus `FINALITY_RECONCILIATION`
> topology and expanded evidence requirements are authoritative. The 35-column
> list and `CUMULATIVE_EFFECT_V1` preimage below are retained only as rejected
> design history and must not appear in a migration, restore manifest or grant.

## 1. Proposed effect relation

The relation name is:

```text
payments.confirmed_cumulative_funding_invocation_effects_v2
```

One row exists for every examined Invoice, including `SKIPPED`. The primary key
is `(request_id, effect_ordinal)`, `(request_id, invoice_id)` is unique, and the
request FK is deferred to the invocation header. Rows are ordered by raw
Invoice UUID bytes; ordinals are contiguous `1..examined`.

The reopened, non-authoritative historical column order was:

```text
 1 request_id uuid
 2 effect_ordinal integer
 3 invoice_id uuid
 4 disposition varchar(24)
 5 candidate_evidence_sha256 bytea
 6 invoice_version_before bigint
 7 invoice_version_after bigint
 8 invoice_status_before varchar(24)
 9 invoice_status_after varchar(24)
10 funding_outcome_before varchar(16)
11 funding_outcome_after varchar(16)
12 paid_fact_before boolean
13 paid_fact_after boolean
14 confirmed_amount_atomic_before numeric(78,0)
15 confirmed_amount_atomic_after numeric(78,0)
16 complete_allocation_set_before_sha256 bytea
17 complete_allocation_set_after_sha256 bytea
18 inserted_allocation_count bigint
19 inserted_allocation_set_sha256 bytea NULL
20 history_id uuid NULL
21 history_effect_sha256 bytea NULL
22 current_outbox_id uuid NULL
23 current_outbox_effect_sha256 bytea NULL
24 prior_paid_outbox_id uuid NULL
25 prior_paid_outbox_before_sha256 bytea NULL
26 prior_paid_outbox_after_sha256 bytea NULL
27 finding_id uuid NULL
28 finding_effect_sha256 bytea NULL
29 manual_review_case_id uuid NULL
30 manual_review_case_effect_sha256 bytea NULL
31 hold_id uuid NULL
32 hold_disposition varchar(48)
33 hold_before_sha256 bytea NULL
34 hold_after_sha256 bytea NULL
35 effect_sha256 bytea
```

That historical list used `PARTIAL`, `PAID`, `OVERPAID`, `MANUAL_REVIEWED` and
`SKIPPED`. It is superseded by five money branches
(`Partial`, `Paid`, `Overpaid`, `ManualPrePaid`, `ManualPostPaid`) plus the
separate zero-delta `FinalityReconciliation` branch. Revised counters and the
outer field list remain open.

The proposed Hold dispositions are `NONE`, `CREATED_HOLD_PENDING`,
`MOVED_TO_MANUAL_REVIEW` and `ACKNOWLEDGED_PRESERVED`. Any additional physical
state requires a new review rather than reuse of one of these labels.

### SKIPPED contract

`SKIPPED` is classification evidence, not a business effect:

- before and after version/status/outcome/paid fact/amount/allocation digest are
  identical;
- inserted count is zero and inserted digest is null;
- History, Outbox, prior paid Outbox, Finding, Case and Hold IDs/digests are
  null;
- Hold disposition is `NONE`;
- no money, status, History, Outbox, Hold, Case or Finding row is written.

### Non-skipped contract (money effects only; corrected by Review K)

Every non-skipped `MONEY_COMPLETE_SET` row increments the Invoice version
exactly once, inserts at least one immutable confirmed Allocation, and binds a
History/current-Outbox pair. Review K separately permits a non-skipped,
zero-delta `FINALITY_RECONCILIATION`. `PAID` is the only false-to-true paid fact
and ends `PAID/EXACT`.
`OVERPAID` has no prior paid fact and ends `OVERPAID/OVERPAID`. `PARTIAL` ends
`PARTIAL/PARTIAL`. `MANUAL_REVIEWED` ends `MANUAL_REVIEW` and binds a Finding
and Case; a post-paid branch also binds the prior paid Outbox before/after
projection. `ACKNOWLEDGED_PRESERVED` requires the whole Hold before/after
digests to be equal.

All ID/digest pairs are jointly null or non-null. Deferred assertions must
recompute every projection from authoritative rows; caller-supplied hashes are
never authority.

### Current-status supersession and closed effect kinds

Current status is never the sole branch selector. Immutable predecessor facts
supersede it in this order:

| Locked predecessor authority | Positive money delta | Required branch |
|---|---|---|
| PAID History exists | yes | `ManualPostPaid` |
| no PAID; CANCELLED or EXPIRED History exists | yes | `ManualPrePaid` |
| no terminal History; current MANUAL_REVIEW | yes | `ManualPrePaid` and remain absorbing |
| no terminal History; current PENDING/DETECTED/CONFIRMING/PARTIAL/OVERPAID | yes | arithmetic `Partial`, `Paid` or `Overpaid`, subject to eligibility/budgets |
| existing Allocation obtains finality/reorg contradiction | no | `FinalityReconciliation` |

`POST_PAID` and `POST_CANCELLED` are classifications from the immutable
predecessor snapshot, not current-status labels. A terminal-looking current
status without its required History, or incompatible PAID/CANCELLED facts,
fails closed as corruption. `SKIPPED` is invocation accounting and is not a
sixth money payload.

For `FinalityReconciliation`, complete C/G/J and discovery-binding roots are
unchanged before/after; every delta count is zero and every delta root is SQL
NULL. A separate non-null typed reconciliation-evidence root is mandatory.

## 2. Proposed effect envelope

Every field is `u32be(length) || value`. NULL is the four-byte sentinel
`0xffffffff` with no following bytes; empty non-null values are forbidden.
UUID is raw 16 bytes; integers are signed big-endian; booleans are one byte
`00/01`; atomic numbers are canonical positive base-10 ASCII; enums are ASCII;
digests are raw 32 bytes.

```text
effect_sha256 = SHA256(
  LP("W2CPAY_SCHEMA56_CUMULATIVE_EFFECT_V1\x00") ||
  LP(columns 1..34 in exact order)
)

effects_digest = SHA256(
  LP("W2CPAY_SCHEMA56_CUMULATIVE_EFFECTS_V1\x00") ||
  LP(request_id raw16) ||
  LP(request_limit int32) ||
  LP(examined int64) ||
  for each ordinal: LP(ordinal int32) || LP(effect_sha256 raw32)
)
```

An empty batch has no ordinal pair but still has one deterministic aggregate
digest. The proof digest from Freeze A binds this `effects_digest` and all six
counters.

This envelope is not yet frozen because its nested object projections remain
open. Each projection needs an exact domain, field order, NULL encoding and
Go/PostgreSQL golden before the envelope can prove more than possession of an
opaque 32-byte value.

## 3. Required nested projections

- Allocation-set projections bind Allocation ID, canonical chain event key,
  full atomic amount, contract version and cumulative evidence digest, sorted
  by the PAID-keyset order. The inserted set is the invocation's new subset.
- History binds ID, Invoice, from/to status, version, cause/reason and a
  database-built canonical snapshot projection.
- Current Outbox binds ID, event ID, aggregate identity/version, event type and
  canonical logical payload. Later delivery state is not event identity.
- The immutable payment Outbox aggregate-version slot binds that same Outbox
  ID/event/type/typed-payload digest and is the declarative one-event-across-
  all-payment-types authority for one Invoice version.
- Prior paid Outbox before/after projections additionally bind state, attempts,
  lease/lock, error and published fields.
- Finding binds contract/cause, Invoice generations, finding fingerprint and
  immutable evidence digest.
- Case binds ID, Invoice, status, reason and a canonical risk projection.
- Hold is a whole-row projection including state/version, all nullable ACK
  identities/timestamps and processing result.
- Terminal containment also requires a complete downstream Webhook Event,
  Delivery and Attempt set projection before/after. Review D defines its
  minimum shape; a prior Outbox row by itself cannot prove non-publication.
- Every complete/delta Allocation, Transaction and public-receipt root has a
  matching immutable Allocation-discovery-binding root that commits the Review-I
  journal evidence ID, kind and contract version.

Neither arbitrary JSON nor unreviewed `jsonb::text` output may be used as a
cross-runtime digest contract.

## 4. Mutually exclusive terminal containment

Review K section 4 is the sole global authority lock order; this section defines
only the already-locked containment suborder. The writer locks Attempts,
Deliveries, immutable Event, the payment Outbox aggregate-version slot,
paid/current/candidate Outbox rows and Hold in that order, then chooses exactly
one highest-priority disposition. The slot belongs only to this downstream
lock class; it is never acquired with History-version slots:

1. `ACKNOWLEDGED_EXTERNAL_ACTION_REQUIRED`: Hold is `ACKNOWLEDGED`, or a
   `MANUAL_REVIEW` Hold has non-null ACK evidence. Preserve the Hold byte for
   byte; retain all paid/delivery evidence; record ACK identity and Hold digest.
2. `DELIVERED_EXTERNAL_ACTION_REQUIRED`: no ACK, but a paid delivery is
   `DELIVERED` or an attempt is `SUCCEEDED`. Successful delivery evidence is
   immutable; a pending Hold may move to `MANUAL_REVIEW`.
3. `PUBLISHED_EXTERNAL_ACTION_REQUIRED`: neither above applies, but the paid
   Outbox is `PUBLISHED`. It cannot be recalled. Future mutable deliveries may
   be disabled, while in-flight uncertainty is retained.
4. `SEND_OUTCOME_UNCERTAIN`: paid Outbox is `PROCESSING`, `FAILED` or `DEAD`,
   or any attempt/lease/error/lock/delivery evidence shows publication may have
   started. Preserve the pre-state; stop future retries where mutable; never
   claim the paid event was recalled.
5. `PRE_PUBLICATION_CONTAINED`: the only safe pre-publication branch. Paid
   Outbox is pristine `PENDING`, attempt count is zero, lock/error/published
   fields are null, and no webhook event, delivery or attempt exists. CAS it to
   `DEAD` with the fixed Schema56 supersession reason.
6. `NO_FULFILLMENT_RECORD_TERMINAL`: a historical paid fact has no Hold and no
   higher-priority evidence. This is an integrity incident, not proof that no
   external action occurred.

`FAILED` and `DEAD` are never downgraded to pristine merely because their
current attempt count appears to be zero. ACK evidence has priority even when a
delivery is simultaneously `PROCESSING`.

Every branch retains real new money, writes the Finding/Case/audit bundle,
transitions the Invoice to `MANUAL_REVIEW`, appends exactly one History row and
never creates a second `payment.paid`.

## 5. Candidate manual-review Outbox collision

Creating the higher-version `payment.manual_review` event follows create-or-
get semantics:

- no existing identity: insert the canonical event;
- same aggregate/version, event type, event identity and typed payload digest:
  idempotent success;
- same aggregate/version with a different event type, event identity or payload:
  `V56_OUTBOX_COLLISION_TERMINAL`.

The payment semantic namespace must enforce at most one event across **all
payment event types** for one `(aggregate_type, aggregate_id,
aggregate_version)`. Event type is not part of the uniqueness escape hatch. A
future `infra.payment_outbox_version_slots_v1` immutable relation, specified by
Review K section 10, must enforce this independently of application checks and
must be paired one-to-one with every Schema54-backfilled or new payment Outbox.
A
cross-type collision is terminal: Partial/Paid/Overpaid effects roll back and
hold the writer fence; only the reviewed manual-review containment exception
may commit complete collision evidence without inventing another version/type.

A pristine, never-attempted conflicting row may be marked `DEAD`. Any attempted,
processing, published, failed or dead conflicting row remains immutable
evidence. No alternate event type/version/queue row may be invented. The
Finding, Case, History, Hold containment and incident evidence still commit,
and the terminal bundle records expected/observed payload digests and the full
collision fingerprint.

This is the only reviewed exception where a complete containment bundle may
lack the canonical manual-review Outbox.

## 6. History collision is not recoverable in-band

An exact existing canonical History row is an idempotent replay. A mismatched
row for the target Invoice version is core-ledger corruption and may not use
the Outbox terminal exception. The writer must not overwrite it, skip a
version, or update the Invoice without History. Preflight/Restore must refuse
activation; a runtime discovery must fail closed and preserve the global money-
writer fence.

## 7. Next acceptance work

Before an unnumbered SQL overlay is safe, freeze and independently golden-test
all six nested projections, then prove:

- effect ordinals, child count and invocation counters agree at deferred-check
  time;
- every terminal branch is mutually exclusive under real two-session races;
- acknowledged Holds are whole-row immutable;
- pristine detection is invalidated by any concurrent materializer/dispatcher
  effect;
- terminal Outbox collision commits containment without permitting a History
  collision exception; and
- payment Outbox slot/row backfill has empty anti-joins in both directions and
  every old/new writer obeys the one class-11 lock order;
- an active owner-work quarantine fence is checked by matcher, materializers,
  dispatcher, retry and ACK paths, including the bounded paid-emergency branch;
  and
- unknown Commit resolves to the exact invocation/effect bundle.

The replacement outer ABI must add an effect UUID, effect kind, complete/delta
discovery-binding roots, reconciliation root, immutable version membership,
the paid-generation complete C/G/J/binding tuple, owner-work measurements/
quarantine-fence identity, Outbox version-slot root and all expanded
containment/collision evidence. Consequently the historical 35 columns are insufficient
and no document may describe them as frozen.

The current status remains **NOT PRODUCTION READY**.
This review creates no `000056`, target-56 descriptor, role, grant, runtime
writer or release-ceiling change; `ReleaseSchemaMax` remains 54.
