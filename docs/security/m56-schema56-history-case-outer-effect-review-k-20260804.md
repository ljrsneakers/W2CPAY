# Schema56 History, Case and outer-effect review K

Status: **REVIEWED CORRECTION / OUTER EFFECT ABI REOPENED / NO SQL AUTHORITY / NOT DEPLOYABLE**  
Date: 2026-08-04  
Depends on: Review B, Freeze C, Review D, Freeze G, Review H, Review I and Freeze J  
Production release ceiling: Schema54

This review corrects an incompatibility between Review B's proposed 35-column
effect and Review H's finality/reorg reconciliation rule. It fixes the reviewed
orchestration and branch boundaries, but deliberately does **not** freeze a
final column list or effect digest. The nested History, Finding, Case, downstream,
membership and reconciliation codecs must be completed first.

## 1. Review B outer ABI is reopened

Review B stated that every non-SKIPPED effect inserts at least one Allocation.
Review H correctly requires a different effect when an already allocated
transaction later obtains contradictory finality, activation or reorg
evidence:

```text
do not delete or mutate the Allocation
do not subtract or hide confirmed money
transaction delta count = 0
Invoice version increments once
Invoice enters or remains MANUAL_REVIEW
Finding + Case + History + containment + manual-review event are retained
```

The outer effect therefore requires an exact kind discriminator:

```text
MONEY_COMPLETE_SET
FINALITY_RECONCILIATION
```

Only `FINALITY_RECONCILIATION` can be non-SKIPPED with
`inserted_allocation_count = 0` and null inserted-set root. Every
`MONEY_COMPLETE_SET` effect has a positive delta. A zero-delta contradiction
cannot be represented as a fake money event or a SKIPPED row.

The Review B 35 columns and V1 outer digest are reopened and insufficient; they
must never be described as frozen or copied into SQL. A replacement must
also bind, at minimum:

- complete/delta Freeze C, Freeze G and Freeze J roots;
- complete/delta immutable Allocation-discovery-binding roots, including the
  selected Review-I journal evidence ID, kind and contract version;
- immutable Invoice-version membership and public receipt snapshot;
- paid-generation facts;
- downstream Event/Delivery/Attempt before/after roots;
- the six-way terminal containment disposition;
- expected/observed manual-review Outbox collision identity, payload digests
  and collision fingerprint;
- contradiction evidence for reconciliation;
- audit receipt;
- actual count and byte-budget measurements;
- hard owner-work measurements, quarantine/continuation identity and reason;
- a standalone effect UUID usable by real foreign keys.

## 2. M29 Finding remains legacy-only

`payment_reconciliation_findings` cannot be widened into the Schema56
cumulative Finding. It assumes one Allocation and one settlement transaction,
an existing PAID fact, prior EXACT outcome, unchanged money, a prior paid
Outbox and one of three M29 finding types.

It cannot represent partial funding, first overpayment, multiple new
Allocations, expiry/late funding, count/byte budget review or post-paid money
growth. M29 remains immutable legacy evidence. Schema56 needs a new V2 Finding
plus typed evidence members.

## 3. Transaction and request boundary

The owner command runs only inside a caller-opened PostgreSQL 16
`SERIALIZABLE` transaction.

1. Validate request UUID, limit `1..100` and isolation level.
2. Acquire the request advisory transaction lock.
3. Resolve the invocation:
   - same request and limit: return durable committed result;
   - same request with another limit: `22023`;
   - absent: continue.
4. Candidate discovery reads only Invoice IDs; it does not pre-lock Invoice
   rows ahead of chain authority.
5. Sort candidate Invoice UUIDs by raw bytes.

All blocking rows for the whole batch are then acquired by relation class and
stable key. The writer does not fully process Invoice A and then begin locking
Invoice B in a different relation order.

## 4. Global authority lock order

This is the sole lock order for Review B/C/E/G/H/I/J/K. Local reviews may refine
ordering inside one class but must not acquire a later class and return to an
earlier one. The operation fence and request/cursor advisory lock from section
3 precede all relation locks.

1. Chain asset, provider/finality policy/config, manifests and revocations,
   sorted by stable raw IDs/version.
2. Per-event advisory keys sorted by network ASCII/C, raw txid and event index;
   then base Blockchain Transaction rows in that order.
3. M25 finality decision/evidence, attestations and policy snapshot for those
   Transactions.
4. Discovery authority:
   - V2 batch, observations and decision;
   - V3 observations, aggregation, promotion and provenance/evidence journal;
   - activation attestation, request and revocation.
5. Reservation/bucket in canonical reservation order.
6. Wallet, Store wallet, compliance and Payment Intent.
7. Invoice by raw UUID, `FOR UPDATE`.
8. Existing Allocation and immutable discovery binding in Freeze C order:

   ```text
   network ASCII/C -> raw txid -> event_index -> raw Allocation UUID
   ```

9. predecessor PAID, CANCELLED and EXPIRED History, followed by current/target
   **History-version** collision slots. This class never contains a payment
   Outbox aggregate-version slot or Outbox row.
10. existing V2 Finding, Case generation and paid generation.
11. for every payment-semantic Outbox operation, including post-paid
    containment, Review D order (the downstream prefixes may be empty but are
    still predicate-protected):

   ```text
    Attempts -> Deliveries -> immutable Event
    -> payment Outbox aggregate-version slot
    -> paid/current/candidate Outbox rows -> Hold
   ```

Mutable rows use `FOR UPDATE`; immutable authority and history use the narrowest
adequate share lock. An empty downstream set is protected by SERIALIZABLE
predicate locks, the source Outbox lock and the materializer using the same
order. An unlocked `NOT EXISTS` is not evidence of pristine non-publication.
The aggregate-version slot is defined in section 10 and belongs **only** to
class 11. Speculative reads may discover the IDs needed to construct the lock
set, but no result is authoritative until all rows/gaps are locked in this
order and reread. No implementation may lock the slot in class 9 and later
return to Attempts, Deliveries or Event.

After all locks, the owner rereads and revalidates every input. CAS failure,
`40001` or `40P01` restarts the complete request, not a transfer cursor tail.

## 5. Authoritative input closure

The locked builder derives:

- full Invoice before projection, version, state, totals, window and address;
- currency-neutral Payment Intent pricing;
- immutable PAID/CANCELLED/EXPIRED History facts;
- complete Allocation before membership;
- every currently consumable canonical event, without pagination;
- official contract, destination, atomic amount, SUCCESS receipt, block
  identity and independent finality for each event;
- V2/first-V3 discovery and exact non-revoked V3 activation;
- reservation, wallet and current CLEAR compliance;
- stored eligibility for replays and one predecessor snapshot for every new
  member in the effect;
- complete/delta Freeze C/G/J and immutable discovery-binding roots;
- prior paid generation and keyset;
- prior paid Outbox, complete downstream and all Hold columns;
- target History collision slot plus the separately class-11-locked payment
  Outbox aggregate-version slot/current Outbox;
- exact PG16 payload bytes and all three byte budgets; and
- separate facts for wall-clock deadline elapsed and immutable EXPIRED
  History.

Confirmed/first-seen/scanner/current time does not relabel eligibility.
Paid+cancelled History coexistence is an admission failure, not a normal
manual-review branch.

### 5.1 Hard owner-work budget and deterministic continuation

`request limit <= 100` bounds only candidate Invoices; it does not bound source
events, journal/finality rows, downstream attempts or bytes. Before acquiring
the next relation class, the owner performs a canonical `limit + 1` probe and
records protocol-fixed hard maxima for every such class and total authoritative
bytes. `statement_timeout`, `lock_timeout` and memory/work-file ceilings are
defence-in-depth, not a substitute for deterministic row/byte budgets.

If any hard maximum is crossed, the owner must not lock/process a prefix and
call it complete. It creates or exactly replays one typed
`OWNER_WORK_BUDGET_EXCEEDED` quarantine record keyed by Invoice and authority
snapshot, binding measured counts/bytes, the first over-budget canonical key,
source high-water mark, reason and a continuation identity. No Allocation,
Invoice version, History or semantic Outbox is created from that fragment.

That record is paired with an immutable-identity, monotonic
`payments.owner_work_quarantine_fences_v1` row. Before class 1, every candidate
Invoice is sorted by raw UUID, protected by the
`W2CPAY_QUARANTINE|<raw invoice UUID>` advisory transaction key, and checked
for an existing `OPEN/STAGING/READY_TO_FINALIZE/INVALIDATED` fence. Creating a
new fence uses the same key, so an absent-row race is not protected by an unlocked
`NOT EXISTS`. Identity, Invoice, first authority-snapshot root, reason and
creation time are immutable; state may move only
`OPEN -> STAGING -> READY_TO_FINALIZE -> RESOLVED` or to `INVALIDATED`, and an
invalidated continuation is replaced under the still-active blocking fence.
The fence, its generations and every transition are restore-covered and
effect/audit bound.

Every state except `RESOLVED` is blocking. `INVALIDATED` records why one staged
generation cannot finalize; it never opens fulfillment between generations.

The fence is an executable admission rule, not monitoring metadata. Matcher,
semantic-Outbox materializer, Webhook Event materializer, Delivery dispatcher,
Delivery retry/lease reclaim and fulfillment ACK owner all acquire the same
advisory key and reread it immediately before creating money, publishing,
claiming, sending or releasing fulfillment. While active:

- Matcher creates no Allocation/effect from the fragment.
- Materializers create no new payment Webhook Event or Delivery.
- Dispatcher/retry does not claim or send, and rechecks after a lease is
  obtained and immediately before network I/O.
- ACK validation may retain an immutable signed ACK receipt because it proves
  possible external action, but ACK processing cannot clear the fence, release
  fulfillment or downgrade risk.

For an Invoice that already has PAID History, a paid Outbox, a Delivery lease
or downstream evidence, fence creation also writes one bounded
`PAID_QUARANTINE_EMERGENCY_CONTAINMENT_V1` receipt. It locks only the
protocol-capped authority needed for containment: Invoice in class 7,
predecessor PAID History in class 9, then the active lease/Outbox/Hold frontier
in class-11 order, with no return to an earlier class. It stops
future claims through the fence, preserves every ACK/delivered/published fact,
and selects the same six-way containment priority. Anything already past the
final pre-send check is `SEND_OUTCOME_UNCERTAIN`; it is never called pristine
or recalled. If even that capped frontier is exceeded, the per-Invoice send
fence still commits and the receipt records the exact limit-plus-one witness
plus `EMERGENCY_FRONTIER_BUDGET_EXCEEDED`; it does not enumerate or claim a
complete downstream set. Thus an over-budget post-paid or reconciliation
Invoice cannot continue fulfillment merely because its full authority set
could not be reduced.

A continuation worker may stage bounded, immutable canonical chunks under the
same snapshot and global lock order. Chunk ordinals/roots must be contiguous,
replay-exact and restore-covered. Only after a deferred assertion proves the
closed source set and all chunk roots may one final owner transaction apply the
whole effect. Source drift invalidates the continuation and deterministically
restarts/quarantines it; it never reuses partial money. Exact limits and the
quarantine/chunk/finalization codecs remain blockers, so this design does not
claim deployability.

Only the designated finalizer may bypass an active fence, only while holding
the same advisory key and observing `READY_TO_FINALIZE`. It changes the fence
to `RESOLVED` in the same transaction and only after the complete effect and
all deferred assertions succeed. Rollback leaves the prior blocking state
active.

The quarantine-only command is not a non-SKIPPED money/reconciliation effect:
after computing its fence/receipt identities, it writes the fence, bounded
emergency receipt if applicable and audit transition, forces their deferred
constraints, commits and exits. It never enters section 6's normal effect write
order or increments Invoice Version. Finalization later enters section 6 only
after the closed source set is proved.

## 6. Strict write order

All IDs, payloads, after projections and digests are computed before the first
write.

1. Mark newly consumed transactions as uniquely allocated and insert all new
   confirmed Allocations.
2. Insert the immutable Allocation-discovery binding, Allocation joined-version,
   immutable public receipt and delta membership; all roots bind the selected
   Review-I journal ID/kind/version.
3. On first PAID only, insert paid-generation/keyset evidence. The generation
   stores and deferred-checks the exact same complete-after tuple
   `(Freeze-C root, journal-aware Freeze-G root, journal-aware Freeze-J root,
   Allocation-discovery-binding root, membership root, count)` used by target
   History and semantic Outbox. A legacy C/G/J root without the binding root
   cannot authorize a paid generation.
4. For post-paid/reconciliation containment, perform already-locked CAS in
   this order:

   ```text
   Attempt terminalization
   -> Delivery disable
   -> prior paid Outbox containment
   -> Hold transition or byte-preserving ACK branch
   ```

5. Create-or-get the operational Case; append immutable V2 Finding and
   Case-generation/risk evidence.
6. Insert the unique target-version History row.
7. Create-or-get the target payment Outbox aggregate-version slot, then insert
   or exactly verify its target-version Outbox, or record the one reviewed
   terminal manual-review collision. The slot-to-Outbox FK may be deferred, but
   slot write precedes Outbox write and both are checked before commit.
8. CAS the Invoice from its complete before projection with exactly
   `version + 1`.
9. PAID creates `HOLD_PENDING` only after the paid Outbox identity exists.
10. Insert downstream/Hold/effect child snapshots.
11. Insert an effect-bound audit receipt.
12. Insert the per-Invoice outer effect.
13. Insert the invocation header last.
14. Force all deferred constraints and recompute counts, roots, effects digest,
    proof digest and invocation counters.
15. Commit.

History and Outbox may precede the Invoice update because none is externally
visible before commit and deferred assertions bind the complete topology. The
Overlay must not allow the legacy manual-review trigger to mutate an
ACK-bearing Hold.

## 7. Invoice Version and History

Every non-SKIPPED effect has exactly one target History and exactly one Invoice
version increment. Version remains in `1..9007199254740991`.

`from_status` may equal `to_status` for PARTIAL→PARTIAL or
MANUAL_REVIEW→MANUAL_REVIEW when new evidence changes the aggregate version.
History binds the effect UUID, complete/delta roots, before/after totals,
Finding/Case, paid generation and containment summary.

The canonical History snapshot has an active `pg_column_size <= 15360` budget
inside the existing 16384 physical fence. `to_status=PAID` is the only paid
fact, and a new partial unique constraint/deferred assertion limits each
Invoice to one PAID History.

History collision is never repaired in-band. Exact replay is idempotent;
different facts at the target version roll back the whole effect and preserve
the global money-writer fence.

The outer effect needs `effect_id UUID UNIQUE`; polymorphic `cause_id` cannot
strictly reference Review B's composite request/ordinal key.

Exact `detected_at` and `paid_at` source-time rules remain a codec blocker.
Post-paid and reconciliation always preserve the original `paid_at`.

## 8. Closed branch matrix

The matrix is evaluated after immutable predecessor facts supersede mutable
current status:

| Authority precedence | Positive delta selection |
|---|---|
| PAID History | `ManualPostPaid`, regardless of current status |
| no PAID; CANCELLED or EXPIRED History | `ManualPrePaid` |
| no terminal History; current MANUAL_REVIEW | `ManualPrePaid`, remain absorbing |
| no terminal History; PENDING/DETECTED/CONFIRMING/PARTIAL/OVERPAID | Partial/Paid/Overpaid arithmetic branch, subject to gates |

An existing Allocation contradiction with zero delta selects
`FinalityReconciliation`. `POST_PAID`/`POST_CANCELLED` are predecessor-fact
classes, not mutable status tests. A terminal-looking status without its
required History, or incompatible terminal histories, is corruption and fails
closed.

| Branch | Preconditions | Result | Finding/Case | Outbox/Hold |
|---|---|---|---|---|
| Partial | no terminal/MR; all new money IN_WINDOW; `0 < sum < expected`; still time to continue | PARTIAL/PARTIAL | none | `payment.partial`; no ACK Hold |
| Paid | no terminal/MR; IN_WINDOW; exact sum; all budgets pass | PAID/EXACT; one paid generation | none | only `payment.paid`; create HOLD_PENDING |
| Overpaid | no paid fact; IN_WINDOW; surplus; budgets pass | OVERPAID/OVERPAID | none | `payment.overpaid`; public risk flag only |
| ManualPrePaid | late/cancelled/expired/partial-after-deadline/existing MR/mixed class/closed-set payload or keyset budget breach/pre-paid contradiction | MANUAL_REVIEW with true arithmetic outcome | required | manual-review event or controlled collision; normally no ACK Hold |
| ManualPostPaid | positive delta after historical PAID | MANUAL_REVIEW/OVERPAID; preserve paid generation/time | required | manual-review event; six-way containment |
| FinalityReconciliation | contradiction on existing Allocation; zero delta | MANUAL_REVIEW; preserve money and outcome | reconciliation subtype required | separate manual-review payload; containment only when historical PAID |

For `FinalityReconciliation`, complete-before and complete-after C/G/J and
discovery-binding roots are identical; every corresponding delta count is zero
and delta root is SQL NULL. A separate non-null typed reconciliation-evidence
root binds the contradictory M25/finality/reorg authority. It is not an empty
transaction-set digest.

Only wall-clock elapsed without EXPIRED History allows exact→PAID or
surplus→OVERPAID; an incomplete partial goes to review. Matching-horizon
outside events create no Allocation. Count/byte over-budget never discards or
truncates money; after a closed set is proved, payload/keyset over-budget
produces SUMMARY_ONLY + MANUAL_REVIEW. A hard owner-work breach occurs earlier
and follows section 5.1 quarantine/continuation without a fragmentary effect.

## 9. Post-paid containment priority

The mutually exclusive order remains:

1. `ACKNOWLEDGED_EXTERNAL_ACTION_REQUIRED`
2. `DELIVERED_EXTERNAL_ACTION_REQUIRED`
3. `PUBLISHED_EXTERNAL_ACTION_REQUIRED`
4. `SEND_OUTCOME_UNCERTAIN`
5. `PRE_PUBLICATION_CONTAINED`
6. `NO_FULFILLMENT_RECORD_TERMINAL`

ACK-bearing means `state=ACKNOWLEDGED` or non-null ACK identity/time. Such a
Hold is byte-for-byte immutable. A SUCCEEDED Attempt proves delivery even if a
mutable Delivery row later differs. Any Attempt defeats pristine status.

Only a pristine PENDING paid Outbox with zero attempts, null lease/error/
published fields and an empty downstream set can be terminalized DEAD as
pre-publication containment. A missing Hold is an integrity incident, not
proof that no external effect escaped. Whether to create a retroactive Hold in
that branch is still an explicit unresolved policy.

## 10. Outbox collision

The future immutable slot relation is
`infra.payment_outbox_version_slots_v1`. Its minimum authoritative fields are:

```text
aggregate_type = INVOICE
aggregate_id UUID
aggregate_version BIGINT in 1..9007199254740991
outbox_id UUID UNIQUE
event_id canonical payment event identity UNIQUE
event_type closed payment semantic event type
typed_payload_sha256 non-zero BYTEA(32)
created_at TIMESTAMPTZ(6)
PRIMARY KEY(aggregate_type, aggregate_id, aggregate_version)
deferred FK to the exact Outbox
deferred assertion that every copied identity/digest equals that Outbox
```

The slot is owner-built and whole-row immutable; DELETE/TRUNCATE and runtime
direct DML are absent. Existing Schema54 payment Outboxes receive one exact
slot during fenced backfill before any new owner is attached. A slot without
its exact Outbox, an Outbox without its slot, two Outboxes for one slot, or a
slot whose type/event/payload differs is activation-fatal. The slot is locked
only in global class 11, after immutable Event and before every paid, current or
candidate Outbox row. Legacy M28/M29 writers, cumulative owners, materializer,
dispatcher/retry, ACK/timeout owners and recovery/containment writers must
either use this same order or be drained, revoked and replaced; there is no
compatibility lock order.

Partial/Paid/Overpaid History or Outbox collision rolls back the entire
effect. Manual-review Outbox uses:

- absent: insert canonical event;
- same aggregate/version, event type, identity and typed payload: idempotent
  success;
- same aggregate version with a different event type, event identity or
  payload: only a
  complete terminal containment bundle may commit, recording expected and
  observed identity, payload digests, row projection and collision
  fingerprint.

The payment-semantic Outbox has at most one event across all payment event types
for one `(aggregate_type, aggregate_id, aggregate_version)`; event type is not
part of the uniqueness escape hatch. A partial unique constraint or immutable
aggregate-version slot relation, not an application-only check, enforces it. A
cross-event-type row is therefore a
terminal collision, not a second legitimate event. It may not change event
type, skip version or invent another queue record.
History has no equivalent exception.

Any validation, FK, uniqueness, deferred assertion, CAS, serialization or
deadlock failure rolls back Allocations, Invoice, Finding/Case, History,
Outbox, Hold/downstream, audit, effect and invocation. Unknown Commit is
resolved only by the same locked request UUID; a new request ID is forbidden.

## 11. Schema54 gaps

Durable relations still absent include:

- invocation header and revised outer effect;
- Allocation joined-version and public receipt membership;
- immutable Allocation-discovery binding and complete/delta binding roots;
- paid generation/keyset;
- cumulative V2 Finding and Case-generation evidence;
- finality/reorg contradiction evidence;
- downstream/Hold generation snapshots;
- terminal Outbox collision/incident evidence;
- immutable payment Outbox aggregate-version slots;
- effect-bound audit receipt; and
- owner-work quarantine/continuation/chunk fences and bounded paid-emergency
  containment evidence.

Missing constraints include complete Allocation sum, V1/V2 assertion dispatch,
V2 Allocation immutability, branch matrix, version continuity/safe maximum,
one PAID History, History/Outbox/effect closure, version membership, payload
digest/JSON/bytes equality, paid-generation count/root/budget, child
ordinals/counters/proof, ACK-bearing whole-row protection, six-way containment
exclusivity, payment Outbox slot closure, quarantine admission enforcement and
zero-delta reconciliation topology.

Schema54 also lacks the required real foreign keys among effect, History,
Finding, Case, Hold, paid generation, membership, public receipt, downstream
and contradiction evidence.

## 12. Capability, restore and monitoring gates

M52 stays an ungranted `55000` stub. Before any Overlay, drain/detach the M25
finality decision writer, M27 dual-discovery commit writer, M38 promotion
writer, V1 matcher/reconciler, M45 assessor/approver, materializer, ACK and
timeout writers whose lock or mutation contracts conflict. This inventory also
includes M44 live-activation binding triggers, M49 blocked-promotion recovery
requester/decision/executor paths, M53 base-version classifier, legacy
job/lease recovery functions and every SECURITY DEFINER, trigger, rule or
scheduler path that can transitively reach those mutations. In particular, the
legacy
manual-review sync can mutate acknowledged Holds and older timeout/ACK paths
can acquire Hold before Outbox.

The cutover runs under the operation fence: disable new claims, wait for all
leases/in-flight transactions to finish or expire, revoke runtime EXECUTE and
scheduler paths, verify catalog/role/function/trigger reachability is empty,
perform journal/binding/Outbox-slot backfill and restore preflight, then attach
only the replacement atomic source+journal owners defined by Review I plus the
single cumulative money owner. The catalog proof is allow-list based and
covers role memberships, `proacl`, SECURITY DEFINER call reachability, ordinary
and event triggers, rules, extension/job-scheduler commands and live backend
queries/locks; a text deny-list is insufficient. M25/M27/M38 old and
journal-aware writers may never overlap. Startup fails while any old path or
backend remains, or if the replacement producer set is incomplete.

An unnumbered dark Overlay grants no runtime, readonly, backup or PUBLIC
capability. A future owner receives only the minimum internal privileges after
the whole gate passes.

Every new relation requires a restore domain, FK closure, root recomputation,
membership/paid-generation validation, downstream/Hold monotonic validation,
collision preservation, forward-only guard and old-target restore refusal.

Monitoring must detect effect/header/root drift, Allocation without immutable
discovery binding or version membership, Invoice/allocation sum mismatch,
version gaps, multiple paid
generations, unreconciled authority contradictions, ACK-Hold mutation,
downstream-pristine lies, Outbox collision, version-query root mismatch,
Outbox-slot/row drift, missing quarantine consumer guard, 49-transfer
dust/budget spikes, stuck/restarted quarantine continuations,
unknown-commit backlog, reachable old M25/M27/M38 writers and restore/ACL drift.

## 13. Required implementation sequence

1. Freeze the immutable Allocation-discovery-binding row/set and journal-aware
   G/J successors; freeze the binding backfill equations and first-PAID
   complete tuple; then resolve retroactive Hold policy and hard owner-work/
   quarantine-fence/emergency-containment contracts.
2. Freeze revised outer physical fields only after adding
   `effect_kind/effect_id`, binding/budget/reconciliation roots and proving the
   historical 35-column proposal is unused.
3. Freeze History reasons, time rules and six-branch null topology with Go/PG16
   goldens.
4. Freeze V2 Finding, Case generation and reconciliation projections.
5. Freeze Review D Event/Delivery/Attempt, immutable payment Outbox version
   slot and Hold before/after codecs, with the sole class-11 lock order.
6. Freeze the revised outer effect/effects digest across all money branches,
   six post-paid dispositions, zero-delta contradiction and Outbox collision.
7. Freeze and behavior-test Review I's replacement atomic M25/M27/M38
   source+journal owners plus complete old-writer catalog reachability/drain.
8. Only then build one disposable, zero-grant, unnumbered PG16 Overlay for
   tables, owner builders, deferred assertions and fault tests.

This review creates no `000056`, role, LOGIN, grant, runtime writer, scheduler,
Compose wiring or release-ceiling change.
