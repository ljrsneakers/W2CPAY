# Schema56 V2/V3 discovery-evidence journal review I

Status: **REVIEWED DESIGN FREEZE / NO SQL OR RUNTIME AUTHORITY / NOT DEPLOYABLE**  
Date: 2026-08-04  
Depends on: Freeze A, Review B, Allocation Freeze C, terminal Review D,
payload Review E, legacy Freeze F, Transaction Freeze G and Review H  
Production release ceiling: Schema54

This review closes the topology decision for one canonical TRON event that is
observed through V1/V2 discovery and the **first currently representable V3
safe-promotion evidence** in either order. V2 batch evidence may grow; the
transaction and its money Allocation must not. Schema54 cannot honestly
represent an unbounded sequence of later V3 provider generations, so this
contract does not claim that it can.
It does not create a migration, grant an app role, change a startup ceiling or
authorize a matcher.

## 1. Decision

The future owner must use one append-only parent evidence journal with typed
V2 and V3 children. The following shortcuts are rejected:

- rewriting the base transaction from V2 to V3 or from V3 to V2;
- filling both raw and canonical evidence digests on the base row;
- treating `blockchain_transactions.discovery_contract_version` as the set of
  all evidence currently known;
- creating one transaction or Allocation per observation;
- reusing the singleton M38 provenance row as an unbounded V3 journal; or
- using `ON CONFLICT DO NOTHING` without comparing the complete natural-key
  fact.

The base row remains the one canonical chain-event identity. Its discovery
columns become an immutable first-writer snapshot. All later discovery
evidence admitted by the closed scope in section 6 is represented only by
journal rows.

## 2. Why the existing topology cannot coexist

The base relations already have the correct money identities:

```text
blockchain_transactions UNIQUE(network, txid, event_index)
payment_allocations      UNIQUE(blockchain_transaction_id)
```

M27 event observations and decisions are genuinely multi-batch, append-only
evidence. However, the existing-row path accepts only base discovery versions
1 or 2. A V3-first transaction is therefore rejected even when all common
chain-event facts are identical.

M38 has two different singleton constraints:

- base raw-response and canonical-evidence digests are mutually exclusive;
- `chain_discovery_transaction_provenance_v1` has
  `blockchain_transaction_id` as its primary key.

The M38 existing-row comparison also requires the base canonical digest to
equal the incoming promotion digest. V2-first has NULL in that column, and a
second valid V3 promotion can have a different promotion-level canonical
digest. Both cases fail.

Changing the legacy provenance primary key in place is not safe. M44 candidate
foreign keys, M45 impact queries and four M54 provenance/aggregation/activation
foreign-key paths all rely on its singleton shape.

## 3. Frozen base-row meaning

For rows admitted through a proved discovery contract:

| First writer | Base version | Base raw digest | Base canonical digest |
|---|---:|---|---|
| V1/V2 | 1 or 2 | required | NULL |
| V3 | 3 | NULL | required |

Provider group, provider, endpoint, raw payload and their configuration
versions also remain the first-writer snapshot. They are not rewritten when a
new evidence family arrives.

All common event facts must remain equal across every journal member:

```text
network
chain_asset_id and official token contract
txid and event_index
block_number and block_hash
block_timestamp
from/to display and canonical addresses
amount_atomic
transaction_status = SUCCESS
discovery_event_fingerprint_sha256
```

Consumers must query the typed journal to ask which evidence families exist.
They must not infer that answer from the base first-writer version.

## 4. Minimum append-only relations

### 4.1 Parent

`chain.chain_transaction_discovery_evidence_v1`

```text
id UUID PRIMARY KEY
blockchain_transaction_id UUID NOT NULL FK ON DELETE RESTRICT
evidence_kind TEXT NOT NULL: V2_DUAL_BATCH | V3_SAFE_PROMOTION
evidence_contract_version SMALLINT NOT NULL: 2 | 3
event_fingerprint_sha256 BYTEA NOT NULL CHECK octet_length = 32
evidence_identity_sha256 BYTEA NOT NULL UNIQUE CHECK octet_length = 32
recorded_at TIMESTAMPTZ(6) NOT NULL
CHECK (
  (evidence_kind = V2_DUAL_BATCH AND evidence_contract_version = 2) OR
  (evidence_kind = V3_SAFE_PROMOTION AND evidence_contract_version = 3)
)
UNIQUE(id, blockchain_transaction_id, evidence_kind,
       evidence_contract_version)
```

The closed first-V3 scope is also a physical invariant, not merely an owner
branch. The parent has this partial unique index (with an equivalent named
constraint/restore assertion where PostgreSQL cannot target the index by FK):

```sql
CREATE UNIQUE INDEX uq_chain_tx_discovery_evidence_first_v3
ON chain.chain_transaction_discovery_evidence_v1
   (blockchain_transaction_id)
WHERE evidence_kind = 'V3_SAFE_PROMOTION'
  AND evidence_contract_version = 3;
```

The V3 child and legacy first-V3 compatibility anchor are deferred-asserted
one-to-one for that Transaction. A second promotion/provider generation for
the same Transaction therefore loses at the declarative uniqueness fence even
if an owner or restore bug bypasses the expected replay branch. V2 remains
multi-batch and is not covered by this partial uniqueness rule.

`evidence_identity_sha256` is owner-derived from a typed preimage. It is not a
caller-supplied opaque digest. A deferred complete-set assertion requires every
parent to have exactly one typed child: one V2 child and no V3 child for the
`V2_DUAL_BATCH/2` pair, or one V3 child and no V2 child for the
`V3_SAFE_PROMOTION/3` pair. A parent with zero children, both children, or a
wrong-family child is invalid at constraint time.

### 4.2 V2 child

`chain.chain_transaction_v2_evidence_v1`

```text
evidence_id UUID PRIMARY KEY
blockchain_transaction_id UUID NOT NULL
evidence_kind = V2_DUAL_BATCH
evidence_contract_version = 2
batch_id UUID NOT NULL
txid raw/canonical identity
event_index INTEGER
```

The child has a deferred composite foreign key
`(evidence_id, blockchain_transaction_id, evidence_kind,
evidence_contract_version)` to the parent's four-column unique key and a
foreign key to the M27 decision. The M27 decision needs a declarative unique
key including
`batch_id`, `blockchain_transaction_id`, `txid` and `event_index`, so the child
cannot bind a decision to a different base transaction. The V2 child natural
key is unique per batch/event.

### 4.3 V3 child

`chain.chain_transaction_v3_evidence_v1`

```text
evidence_id UUID PRIMARY KEY
blockchain_transaction_id UUID NOT NULL
evidence_kind = V3_SAFE_PROMOTION
evidence_contract_version = 3
aggregation_id UUID NOT NULL
promotion_id UUID NOT NULL
source_a_observation_id UUID NOT NULL
source_b_observation_id UUID NOT NULL
canonical_evidence_sha256 BYTEA(32)
activation_attribution EXACT | AMBIGUOUS
activation_attestation_id UUID NULLABLE by attribution
UNIQUE(promotion_id, blockchain_transaction_id)
```

The V3 child uses the same deferred four-column composite parent FK. Composite
source foreign keys and a deferred assertion must prove aggregation slots,
both observations, promotion, canonical digest and activation attribution.
The two observations must be independently owned according to the current
provider/manifest policy; two endpoints of one operator are not quorum.

### 4.4 Activation and impact sidecars

M44/M45 need evidence-level sidecars instead of collapsing all provenance for
one transaction:

```text
chain_transaction_v3_activation_candidates_v1
  (evidence_id, activation_attestation_id, reason, ...)

chain_activation_impacted_discovery_evidence_v1
  (assessment_id, evidence_id, blockchain_transaction_id, impact_basis, ...)
```

The legacy `chain_discovery_transaction_provenance_v1` remains immutable as a
first-V3 compatibility anchor. The only V3 journal member admitted by this
contract is the member that exactly corresponds to that first legacy
provenance. It may create the compatibility anchor when the V3 writer wins the
first-write race; it never replaces an existing anchor.

## 5. Allocation binding

A future immutable `ALLOCATION_DISCOVERY_BINDING_V1` bridge binds one
Allocation to exactly one selected primary evidence row. Corroborating journal
members remain discoverable for audit, but are not silently substituted into
the Allocation's historical authority. The bridge binds the Allocation ID,
Blockchain Transaction ID, journal evidence ID, evidence kind, evidence
contract version and evidence identity digest; its composite foreign keys prove
that all identities name the same transaction. Freeze C defines the legacy
Allocation projection and this required future binding boundary.

Evidence multiplicity never changes money:

```text
one canonical transaction
one Allocation at most
one allocated amount counted at most once
many append-only discovery-evidence members allowed
```

The existing transaction and Allocation uniqueness constraints remain the
last declarative no-double-count fence.

## 6. Owner APIs

The future owner boundary exposes only derived, atomic source-plus-journal
operations:

```text
chain.decide_tron_finality_and_bind_event_v2(
  p_finality_candidate_id UUID, p_request_id UUID)
chain.commit_tron_dual_batch_and_journal_v2(
  p_batch_id UUID, p_request_id UUID)
chain.promote_first_tron_v3_and_journal_v2(
  p_promotion_id UUID, p_request_id UUID)
```

The finality owner replaces the old M25 decision writer and atomically creates
or exactly replays the finality decision/evidence plus its canonical event
identity. The dual-batch owner replaces the old M27 commit writer and commits
the complete batch/decision, base event identities and all corresponding V2
parent/children in the same transaction. The V3 owner replaces the old M38
promotion path and atomically promotes the aggregation, creates or validates
the legacy first-V3 compatibility anchor, base event identities and the one V3
parent/child. There is no committed-source-but-missing-journal interval and no
journal member over an uncommitted source.

Private helpers may still be named `ensure_tron_event_identity` or
`append_*_evidence`, but they have no runtime EXECUTE grant and may run only
inside one of these three owner transactions. The owner reads durable
observations/candidates itself. It does not accept provider identity,
activation, raw/canonical digest or common event facts as arbitrary caller
text. Exact replay compares the complete source, base, journal and compatibility
anchor topology before returning.

Natural-key replay rules are exact:

- the same natural key and identical typed bytes returns the existing evidence
  ID without adding a row;
- the same natural key with any different fact raises SQLSTATE `55000`;
- a new V2 batch with the same common event facts appends a new child;
- the first legacy-compatible V3 promotion appends or exactly replays the one
  V3 child, while a later V3 provider generation is rejected; and
- a NULL/unproved base discovery version is rejected rather than laundered by
  later evidence.

For an existing base row, V2 and the admitted first V3 evidence compare all common immutable event facts,
including block timestamp and event fingerprint. They do not compare the
incoming evidence digest with the base first-writer digest.

This append scope is deliberately narrow. A future contract that accepts a
second V3 provider generation must first version the upstream promotion,
aggregation, provider-generation, activation-attribution and impact topology;
include that generation in a new typed journal identity; and provide new
restore, replay and revocation goldens. Reusing the V1 journal kind or natural
key for that expansion is forbidden.

## 7. Common lock order and old-writer detachment

Review K section 4 is the single global authority lock order. Discovery append
functions do not define a competing order. After the operation fence and
request/cursor advisory lock, they acquire chain asset and policy/config/
manifest/revocation rows; sort canonical events by raw txid then event index;
acquire the shared per-event advisory keys; lock base Transaction and M25
finality authority; lock M27 batch/observations/decision or M38 aggregation/
promotion/observations; then lock journal/activation authority. Reservation,
Invoice, Allocation, History and downstream locks follow only in the order
defined by Review K. Every multi-row relation is sorted by its canonical raw
key before any row in the next relation class is acquired.

M25, M27 and M38 were written with older, mutually incompatible lock and/or
base-mutation contracts. Activation therefore requires one fenced cutover:

1. stop claims and revoke/detach scheduler and runtime EXECUTE paths for the
   legacy M25 decision, M27 commit and M38 promotion writers, including the
   M44 live-activation provenance/promotion triggers, every M49 blocked-
   promotion recovery requester/decision/executor path, M53 base-version
   classifier and every wrapper that can reach them transitively;
2. wait for every lease and in-flight transaction to finish or expire, and
   prove no old backend still holds a relevant lock;
3. backfill and validate journal/binding/source immutability under the operation
   fence;
4. verify from an allow-listed catalog closure that no role membership,
   `proacl`, SECURITY DEFINER call path, ordinary/event trigger, rule,
   extension/job-scheduler command or live backend can reach an old writer;
5. install and behavior-test the three replacement atomic owners from section
   6 with no runtime grant, proving each can produce new source evidence rather
   than merely consume a pre-cutover M25/M27/M38 ID; and
6. only then grant the reviewed producer roles and enable the cumulative money
   owner using the global lock order.

Old and new writers may never be concurrently callable. M38's unsorted multi-
event loop, M44 trigger side effects and every M49 recovery mutation are
activation blockers, not tolerated compatibility paths. Activation/request
and revocation producers that are intentionally retained must be positively
proved lock-compatible and unable to call a detached mutation; otherwise they
too are replaced. A deny-list of three historical function names is not a
reachability proof.

## 8. Replay and conflict matrix

| First writer | Later observation | Required result |
|---|---|---|
| V2 | same batch and bytes | return existing evidence |
| V2 | new V2 batch, same common facts | append V2 child |
| V2 | V3 promotion, same common facts | append V3 child; base remains V2/raw |
| V3 | V2 batch, same common facts | append V2 child; base remains V3/canonical |
| V3 | same promotion and bytes | return existing evidence |
| V3 | later V3 promotion/provider generation | reject; requires a new upstream topology and journal contract |
| V1 | proved V2 or V3 | append child; base remains V1/raw |
| any | amount/address/block/time/fingerprint conflict | atomic `55000`; append nothing |
| NULL/unproved | any | reject |
| concurrent V2/V3 first writer | identical common facts | one base plus both evidence rows |
| unknown commit retry | same natural key | read durable truth and replay exactly |

## 9. Existing consumer cutover

The following classes of consumers currently infer evidence authority from the
base version and must move to the journal:

- M28/M29 V2-only matcher and reconciliation filters;
- M53 cumulative candidate classifier;
- Schema56 PostgreSQL preflight V2/V3 authority CTEs;
- `internal/v3funding` base-version assumptions; and
- shell gates that grep function text instead of checking catalog topology and
  behavior.

The old M28/M29 money writer must be drained and revoked before a
journal-aware cumulative owner is enabled. Old and new writers cannot race on
different definitions of the complete money set.

M44 attribution becomes evidence-specific. M45 keeps one summary impact per
assessment/transaction and counts `DISTINCT blockchain_transaction_id`, while
the new junction retains every impacted evidence member. Multiple evidence
rows must not multiply invoice impacts. Revocation of any selected exact
evidence for an allocated transaction is conservatively containable.

M52 remains a no-grant `55000` stub. M54's singleton provenance foreign keys
remain historical topology until a future numbered migration moves new
Allocation evidence selection to journal IDs.

## 10. Restore, ACL and immutability

At minimum, restore authority must include the parent, both typed children,
activation candidates and impact-evidence junction. It must also include all
M27/M38 source facts, either as their individual relations or as a complete
typed recovery projection. Row counts alone are insufficient: restore
verification recomputes parent identities and branch facts.

The base Transaction first-writer identity is also protected source evidence.
An owner trigger must reject UPDATE of its canonical event identity, block,
address, atomic amount, SUCCESS status, discovery version/provider/config/
endpoint snapshot, event fingerprint, raw-or-canonical digest matrix and source
creation times once a journal member exists. Parent foreign keys use
`ON DELETE RESTRICT`; explicit guards reject DELETE/TRUNCATE of participating
base rows. Mutable finality/match workflow columns are outside this identity
guard but remain owner-only.

The ACL and mutation contract is:

```text
owner                         w2cpay_table_owner
runtime direct SELECT/DML     none
runtime EXECUTE               none until activation review
w2cpay_backup                 SELECT only
PUBLIC                        none
UPDATE/DELETE/TRUNCATE        rejected on parent, children and sidecars
foreign-key deletion          ON DELETE RESTRICT
append path                   owner function only
```

Approved backup currently accepts only clean Schema54. Until schema frame,
signed backup metadata, domain count and restore drill are upgraded, the
journal can exist only in an isolated candidate database.

Restore preflight must recompute the complete base first-writer projection and
every journal identity, prove the raw/canonical matrix and provider snapshot,
run both parent/child anti-joins, reject disabled immutability triggers or
unvalidated constraints, and compare restored roots/counts with signed backup
metadata before any writer is attached. It must never repair identity drift by
updating the base row.

## 11. Activation preflight

Inside an operation fence, the future migration must prove:

1. M25/M27/M38 writers, leases, decisions and promotions are drained and their
   scheduler/EXECUTE paths detached;
2. no contract-2 Allocation exists before cutover;
3. every **in-scope M27 event decision** selected from a terminal COMMITTED
   dual-source batch, present in that batch's complete union event ledger and
   linked to a proved base Transaction, equals its base common facts and
   fingerprint; nonterminal, rejected, conflict-witness-only and unlinked M27
   rows are not silently counted as V2 journal candidates;
4. each in-scope M27 batch key count equals its declared `union_event_count`;
5. every legacy V3 provenance equals aggregation, observations, promotion,
   digest and activation topology;
6. every base first-writer raw/canonical matrix is valid;
7. no journal candidate has a NULL/unproved base version;
8. M44 exact/ambiguous/candidate topology has no orphan;
9. all relevant constraints are validated and triggers enabled;
10. after backfill, V2-child count equals the precisely scoped M27 decision
    count, V3-child count equals legacy first-V3 provenance count, and
    `parent_count = v2_child_count + v3_child_count`;
11. both directions of every relationship anti-join are empty: no parent lacks
    its exact typed child, no child lacks or mismatches its parent, and no
    in-scope source candidate lacks or duplicates its journal child;
12. Freeze C section 2.2's Allocation-binding equations also hold: eligible
    confirmed Allocation count equals binding count and each distinct
    Allocation, Transaction and selected evidence count; Allocation-to-binding,
    binding-to-Allocation, binding-to-parent/typed-child and selected-source-to-
    binding anti-joins are empty;
13. every binding row digest and per-Invoice complete binding-set root is
    independently recomputed, and every immutable version membership plus
    first-PAID generation references the exact same complete C/G/J/binding
    tuple as its History, semantic Outbox and outer effect;
14. the partial first-V3 index contains exactly one V3 parent for each legacy
    compatibility anchor and no Transaction has a second V3 parent;
15. startup remains blocked while any old writer or base-version consumer is
    callable; and
16. startup remains blocked until backup/restore supports the new domains,
    replacement atomic producers and all recomputed binding/tuple roots.

## 12. Required PostgreSQL tests

The isolated PG16 suite must cover:

- V2-first→V3 and V3-first→V2;
- V1-first→both evidence families;
- same V2 batch and same V3 promotion exact replay;
- new V2 batch append and later V3 provider-generation rejection by both owner
  replay logic and the partial per-Transaction unique index;
- same natural key with changed digest or common event fact;
- NULL provenance rejection;
- two-session V2/V3 first-writer race;
- reverse multi-event order without deadlock;
- failure and unknown-commit replay;
- many evidence rows with exactly one Allocation and one money count;
- wrong-transaction evidence bridge rejection;
- activation revocation racing append;
- M45 distinct-transaction impact accounting;
- immutable/ACL/backup/restore exactness;
- parent-to-child and child-to-parent anti-join failures;
- base first-writer UPDATE/DELETE/TRUNCATE rejection and restore identity drift;
- startup blocking while an M25/M27/M38 writer or old consumer remains;
- replacement M25/M27/M38 source+journal owner success/replay/rollback tests,
  plus positive catalog detection of M44 trigger, M49 recovery and transitive
  SECURITY DEFINER/job reachability;
- Allocation-binding count equations, all four bidirectional/scoped anti-joins,
  wrong-batch/wrong-transaction binding rejection, row/set digest recomputation
  and first-PAID C/G/J/binding tuple equality.

## 13. Rollback and non-authorization

After journal backfill or any mixed evidence commits, returning to the old
M27/M38/M44/M45 consumers is unsafe: V3-first V2 evidence, V2-first V3
evidence, evidence-specific impacts and new restore domains would disappear from
their authority model. The eventual numbered migration is therefore
forward-only after evidence exists.

This review creates no `000056`, target-forward descriptor, role, LOGIN,
grant, runtime writer, scheduler, Compose service or release-ceiling change.
`ReleaseSchemaMax` remains 54.
