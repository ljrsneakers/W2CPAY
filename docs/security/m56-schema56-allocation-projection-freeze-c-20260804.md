# Schema56 Allocation projection freeze C

Status: **LEGACY-ONLY CODEC FREEZE / FUTURE DISCOVERY BINDING OPEN / NOT DEPLOYABLE**  
Date: 2026-08-04  
Depends on: `m56-schema56-physical-abi-freeze-a-20260804.md`,
`m56-schema56-effect-and-containment-review-b-20260804.md`  
Production release ceiling: Schema54

This review freezes only the **legacy-source-topology** canonical Allocation row
and Allocation-set projection. Its bytes remain useful for historical evidence
and regression tests, but are not sufficient authority for a journal-aware
Schema56 writer. It does not freeze the History, Outbox, Finding, Case, Hold,
downstream webhook or outer effect projections. It does not authorize a
Schema56 migration or writer.

## 1. Canonical primitives

Every field is `u32be(length) || bytes`. SQL NULL is exactly `ffffffff` with
no payload; a non-null empty value is rejected. The domain's trailing NUL is
inside its length-prefixed value.

```text
UUID        raw 16 bytes, non-zero, RFC 4122 variant, version 1..8
smallint    signed two-byte big-endian
integer     signed four-byte big-endian
bigint      signed eight-byte big-endian
numeric     1..78 positive base-10 ASCII digits, no leading zero
digest      raw 32 bytes, non-zero
timestamp   finite UTC Unix microseconds, exact microsecond precision,
            year 1..9999
text        UTF-8 or the stricter ASCII enum grammar stated below
```

The future Overlay and upgrade preflight must enforce this canonical subset.
Schema54's generic PostgreSQL types do not yet reject every zero digest,
noncanonical UUID or out-of-range timestamp accepted by their wider physical
domains.

## 2. Allocation row V1 (legacy-only)

The exact domain is:

```text
W2CPAY_SCHEMA56_ALLOCATION_PROJECTION_V1\x00
```

The exact 27-field order is:

```text
 1 domain
 2 allocation id
 3 invoice id
 4 blockchain_transaction_id
 5 joined transaction network
 6 decoded transaction txid, raw 32 bytes
 7 transaction event_index
 8 allocated_amount_atomic
 9 match_method
10 status
11 match_contract_version
12 reservation_id
13 discovery_batch_id NULLABLE
14 finality_decision_id
15 wallet_compliance_check_id
16 match_evidence_sha256 NULLABLE
17 confirmed_at
18 allocation_sequence NULLABLE
19 eligibility_class NULLABLE
20 idempotency_key_sha256 NULLABLE
21 cumulative_evidence_sha256 NULLABLE
22 discovery_evidence_contract_version NULLABLE
23 discovery_provenance_transaction_id NULLABLE
24 discovery_aggregation_id NULLABLE
25 discovery_promotion_id NULLABLE
26 activation_attestation_id NULLABLE
27 created_at
```

`blockchain_transactions.amount_atomic` is a mandatory validation input and
must equal `allocated_amount_atomic`; the amount is encoded once, not twice.
The Invoice ID must equal the set's Invoice ID. Allocation UUID,
blockchain-transaction UUID and joined event identity must each be unique
across the complete set. `event_index >= 0`, `status = CONFIRMED`, and
`confirmed_at >= created_at`.

The legacy topology is closed:

- V1: `EXACT_AMOUNT`, discovery batch and match-evidence digest are present;
  every M52/M54 cumulative/discovery-V3 field is NULL.
- V2 cumulative with discovery V2: `CUMULATIVE_ATOMIC`, sequence at least one,
  one of `IN_WINDOW/LATE/POST_PAID/POST_CANCELLED`, idempotency and cumulative
  digests present, discovery batch present, and V3 provenance fields NULL.
- V2 cumulative with discovery V3: the same cumulative fields, no discovery
  batch, provenance transaction equal to the Allocation transaction, and
  aggregation, promotion and activation-attestation IDs all present.

Any other combination fails before bytes are emitted.

Even the `match_contract_version=2` shapes above bind the legacy singleton
M27/M38 source columns, not Review I's evidence journal. They must not be used
to claim that a selected journal member, its kind, or its contract version was
bound to an Allocation.

### 2.1 Required immutable `ALLOCATION_DISCOVERY_BINDING_V1`

A future journal-aware owner requires a separate immutable relation, proposed
as `payments.allocation_discovery_bindings_v1`:

```text
allocation_id UUID PRIMARY KEY
invoice_id UUID NOT NULL
blockchain_transaction_id UUID NOT NULL UNIQUE
discovery_evidence_id UUID NOT NULL UNIQUE
evidence_kind TEXT NOT NULL: V2_DUAL_BATCH | V3_SAFE_PROMOTION
evidence_contract_version SMALLINT NOT NULL: 2 | 3
evidence_identity_sha256 BYTEA NOT NULL CHECK octet_length = 32
bound_at TIMESTAMPTZ(6) NOT NULL
CHECK exact kind/version pair
UNIQUE(allocation_id, blockchain_transaction_id)
FK Allocation(allocation_id, invoice_id, blockchain_transaction_id)
FK Review-I parent(discovery_evidence_id, blockchain_transaction_id,
                   evidence_kind, evidence_contract_version)
```

The owner derives all fields from locked Allocation, base Transaction and
journal rows. UPDATE/DELETE/TRUNCATE are rejected, foreign-key deletion is
`RESTRICT`, runtime direct DML is absent, and replay compares every field. One
Allocation has exactly one selected primary discovery authority; later
corroboration does not rewrite this historical binding.

The Allocation triple FK requires a new declarative unique key on
`payment_allocations(id, invoice_id, blockchain_transaction_id)`; a trigger-only
join check is insufficient.

Its proposed typed row domain is
`W2CPAY_SCHEMA56_ALLOCATION_DISCOVERY_BINDING_V1\x00` and binds, in order,
domain, Allocation ID, Invoice ID, Blockchain Transaction ID, journal evidence
ID, evidence kind, evidence contract version and evidence identity digest. A
companion set domain is proposed as
`W2CPAY_SCHEMA56_ALLOCATION_DISCOVERY_BINDING_SET_V1\x00`; it binds Invoice ID,
member count and the sorted row hashes in the exact Allocation-set order. Both
domain proposals and their exact bytes remain **unfrozen** until independent
Go/PostgreSQL goldens exist; this design does not silently amend the frozen
legacy V1 bytes. A deferred assertion also compares
`evidence_identity_sha256` with the referenced parent rather than trusting the
copied digest.

Every future Freeze G Transaction root, Freeze J public receipt root, immutable
Invoice-version membership, History, semantic Outbox and outer effect must bind
the applicable complete/delta discovery-binding root. Merely carrying the
legacy Allocation digest is insufficient.

The first-PAID generation is also an independently consumable fulfillment
authority. It must store and deferred-check one indivisible complete tuple:

```text
confirmed member count
Freeze-C complete Allocation root
journal-aware Freeze-G complete Transaction root
journal-aware Freeze-J complete public-receipt root
complete Allocation-discovery-binding root
immutable Invoice-version membership root
```

Target History, `payment.paid` semantic Outbox, paid generation and outer
effect must all reference the same tuple. A correct C/G/J root cannot be paired
with another generation's binding or membership root. Finding/Case,
containment, downstream and audit children either bind this tuple directly or
have a real foreign key to the one effect that does; an unlinked copied digest
is not closure.

### 2.2 Required binding backfill acceptance formula

The future fenced upgrade defines `eligible_allocation` as every authoritative
confirmed legacy Allocation whose exact Allocation/Transaction/source topology
passes preflight. For an M28/M29 legacy Allocation, its immutable
`discovery_batch_id`, Transaction and event key select exactly the
`V2_DUAL_BATCH/2` journal member for that same M27 decision. A future V3
Allocation selects only the transaction's first legacy-compatible
`V3_SAFE_PROMOTION/3` member. Ambiguous, unproved or out-of-scope rows fail the
upgrade; they are not assigned an arbitrary member.

Before writer attachment, all of these equations and anti-joins must hold in
one fenced authority snapshot:

```text
eligible_allocation_count = binding_count
eligible_allocation_count = count(DISTINCT binding.allocation_id)
eligible_allocation_count = count(DISTINCT binding.blockchain_transaction_id)
eligible_allocation_count = count(DISTINCT binding.discovery_evidence_id)

eligible Allocation LEFT ANTI JOIN binding = empty
binding LEFT ANTI JOIN eligible Allocation = empty
binding LEFT ANTI JOIN exact Review-I parent/typed child = empty
in-scope selected journal member LEFT ANTI JOIN binding = empty

binding.invoice_id/allocation_id/transaction_id = exact locked Allocation triple
binding kind/version/identity digest = exact selected journal parent
```

The last source-to-binding anti-join is scoped to journal members selected by
an Allocation; corroborating unselected V2 journal members are allowed and do
not require a binding. Backfill recomputes every binding row preimage/digest,
every per-Invoice complete binding-set count/root, and every versioned complete
or delta root from authoritative membership. Stored copied hashes are compared
but never trusted. Both row/set codecs require independent Go/PostgreSQL
goldens before this formula can become an executable Overlay gate.

## 3. Allocation set V1

The exact domain is:

```text
W2CPAY_SCHEMA56_ALLOCATION_SET_PROJECTION_V1\x00
```

Rows sort by:

```text
network ASCII/C order,
decoded txid bytes,
event_index,
allocation UUID raw bytes
```

Each exact row preimage is SHA-256 hashed. The set preimage is:

```text
LP(domain) || LP(invoice UUID) || LP(count int32) ||
for each sorted row: LP(row SHA-256)
```

The same subset always has the same digest; labels such as before, after and
inserted are not inputs. The complete before-set may be empty and has a frozen
digest. In the outer effect, however, `inserted_allocation_count = 0` requires
the inserted-set digest to be SQL NULL. The empty complete-set digest must not
be substituted. The 48-entry PAID payload/keyset budget does not limit this
complete money projection, and no confirmed Allocation may be truncated.

For `FINALITY_RECONCILIATION`, complete-before and complete-after Allocation
roots are equal, while the Allocation delta count is zero and its delta root is
SQL NULL. The contradiction is carried by a separate, non-null typed
reconciliation-evidence root; it is never encoded as an empty Allocation set.

Excluded from V1 are `allocation.updated_at`, mutable transaction
confirmation/finality/match fields, display decimals, `raw_payload`, display
block metadata, `ctid`, `xmin` and other PostgreSQL implementation fields.

## 4. Frozen golden vectors

```text
V3 Allocation row preimage length   483
V3 Allocation row SHA-256           d63b81897623e6076bdc8dcfa44c6361aa2ef57adf163f28e52bdffc440e9eb4
one-row set preimage length          113
one-row set SHA-256                  b96948d8d1f727daa442e1b038020e018bc992cc20be0897dff64befdc3d1714
empty set preimage length             77
empty set SHA-256                    b5236bb17040857e5dd27745cb4597bd0c3929a4bc26fd98f7fde8374e293e36
```

The independent implementations are:

- `internal/schema56projection/allocation.go` and its Go tests;
- `tests/candidates/schema56/allocation_projection_golden.sql` on disposable
  PostgreSQL 16.14; and
- `tests/candidates/schema56/run_allocation_projection_golden.ps1`, which uses
  exact ownership labels, an internal network, no host port, a test-owned
  volume, bounded failure diagnostics, `finally` cleanup and zero-residue
  assertion.

The SQL golden is a literal codec comparison. It does not install Schema54,
query authoritative production-shaped rows, prove ACLs or implement an
Overlay owner builder.

## 5. Evidence scope and remaining negative tests

Current Go evidence covers the legacy V3 and empty exact goldens, mixed V1/V2
input-order invariance, duplicate Allocation/transaction/event rejection, malformed
topology, amount mismatch, sub-microsecond timestamps and 78-digit amounts.
Current PostgreSQL evidence covers the exact V3 and empty preimages and hashes.

Before an Overlay may rely on this codec, PostgreSQL tests must additionally
cover V1, mixed V1/V2 ordering, every NULL topology, 78 digits, single-field
mutation, RFC UUID rejection, zero-digest rejection, noncanonical network and
non-finite/out-of-range timestamps. A database owner builder must recompute
the projection from actual Schema54 authoritative rows, and a deferred
assertion must reject a caller-supplied mismatch.

## 6. Explicit non-authorization

This freeze creates or authorizes none of the following:

- `000056`, any numbered migration, target-56 descriptor, factory or CLI
  admission;
- a change to `ReleaseSchemaMax`, which remains 54;
- a role, LOGIN, grant, runtime EXECUTE privilege or table DML capability;
- API, Worker, Watcher, Matcher, Reconciler, scheduler, Compose or startup
  wiring;
- backup/restore activation, a production deployment, or a Schema57 writer
  cutover.

There is currently no authorized Schema56 SQL body. The discovery-binding row
and set codecs, their Go/PostgreSQL goldens, and their inclusion in every
version/History/Outbox/effect root and first-PAID complete tuple are new hard
blockers. The exact binding backfill equations, bidirectional anti-joins and
row/set/root recomputation in section 2.2 are acceptance gates, not optional
post-deployment monitoring. The remaining nested
projections, typed Outbox payload builders, webhook event/delivery/attempt set
evidence, terminal ACK guards, outer effect/effects digest, unknown-commit
persistence and actual disposable Overlay remain blockers.
