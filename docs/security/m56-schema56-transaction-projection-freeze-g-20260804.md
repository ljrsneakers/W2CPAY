# Schema56 transaction fact/set projection freeze G

Status: **LEGACY-BINDING PARTIAL FREEZE / JOURNAL-AWARE V2 ROOT OPEN / NOT DEPLOYABLE**  
Date: 2026-08-04  
Depends on: Freeze A, Review B, Allocation Freeze C, terminal Review D,
payload Review E and legacy Freeze F  
Production release ceiling: Schema54

This freeze fixes a legacy-source-topology canonical child projection that a
future cumulative payment payload may use only after it is paired with the
required journal-aware successor. It binds the complete confirmed Allocation set to
stable block-location facts. It is not a complete chain receipt, successful
transaction proof, cumulative V2 payload, SQL owner builder or deployable
Schema56 capability.

## 1. Frozen scope and primitives

Freeze C's primitives apply: every non-NULL value is
`u32be(length) || bytes`, and SQL NULL is the bare four-byte sentinel
`ffffffff`. UUIDs and digests are raw bytes, signed integers use their stated
big-endian width, timestamps are UTC Unix microseconds and atomic amounts are
canonical base-10 ASCII.

This freeze covers only:

- the `TransactionFact V1` domain, field order and validation;
- its nested binding to the exact Freeze C Allocation row digest;
- one Fact per member of the complete Allocation set;
- the canonical Fact order and complete-set digest;
- received and confirmed totals derived from the complete typed set; and
- a deterministic empty complete-before set.

It does not decide the public Webhook transaction array, event branch,
eligibility classifier, pricing projection, History, Finding, Case, Outbox,
Hold, downstream evidence or outer effect.

## 2. TransactionFact V1

The exact domain is:

```text
W2CPAY_SCHEMA56_TRANSACTION_FACT_PROJECTION_V1\x00
```

The exact 15-field order is:

```text
 1 domain
 2 invoice UUID
 3 allocation UUID
 4 Freeze C Allocation row SHA-256
 5 match_contract_version, int16
 6 network
 7 decoded txid, raw 32 bytes
 8 event_index, int32
 9 allocated_amount_atomic
10 block_number, int64
11 decoded block_hash, raw 32 bytes
12 block_timestamp, UTC Unix microseconds
13 Allocation confirmed_at, UTC Unix microseconds
14 allocation_sequence NULLABLE, int64
15 eligibility_class NULLABLE
```

Fields 2 through 9 and 13 through 15 are derived from an already validated
Freeze C Allocation. The caller supplies only the Allocation ID and block
number/hash/time, and every Fact must align with exactly one member of the
typed Allocation set. The block number is positive, the hash is exactly 64
lowercase hexadecimal characters, both timestamps have exact microsecond
precision, and `confirmed_at >= block_timestamp`.

For a V1 Allocation, sequence and eligibility encode as NULL. For a cumulative
V2 Allocation they are the non-NULL values already accepted by Freeze C. This
codec transports the stored eligibility value; it does not prove the value was
classified correctly.

The nested Allocation digest binds `blockchain_transaction_id`, money amount,
matching topology, finality-decision ID, compliance-check ID and discovery
authority IDs. It does not inline those authority rows.

Because Freeze C's V1 Allocation digest is now explicitly legacy-only,
`TransactionFact V1` is also insufficient as the final Schema56 authority. A
future `TransactionFact V2` must use a new domain and append, after the current
fields, the immutable Allocation-discovery-binding row digest plus the selected
Review-I journal evidence ID, evidence kind and evidence contract version. The
future `TransactionSet V2` must additionally bind the complete/delta
Allocation-discovery-binding set root. These fields are direct root inputs, not
metadata looked up after hashing. Their exact bytes and goldens remain open;
the V1 domain and existing goldens are historical regression evidence and may
not be silently widened.

## 3. TransactionSet V1

The exact domain is:

```text
W2CPAY_SCHEMA56_TRANSACTION_SET_PROJECTION_V1\x00
```

The exact preimage is:

```text
LP(domain)
LP(invoice UUID)
LP(complete Freeze C AllocationSet SHA-256)
LP(fact count as int32)
for each sorted member: LP(TransactionFact SHA-256)
LP(derived received_amount_atomic)
LP(derived confirmed_amount_atomic)
```

The Fact order is exactly Freeze C's order:

```text
network in ASCII/C order,
decoded txid bytes,
event_index,
raw allocation UUID bytes
```

Input slice order, insertion order, database collation and block height do not
affect the digest. Allocation UUID, blockchain-transaction UUID and
`(network, txid, event_index)` must each be unique across the complete set.
Every Allocation has exactly one Fact; a missing, extra or duplicate Fact
fails before bytes are emitted.

Both totals are independently present in the preimage but are derived from the
same sum of every immutable `CONFIRMED` Allocation. The caller cannot provide
either total. A sum longer than 78 digits fails closed. An empty complete set
is valid and encodes both totals as `"0"`; a future money-event branch must
separately require a nonempty after-set.

For `FINALITY_RECONCILIATION`, complete-before and complete-after Transaction
roots are equal. Transaction delta count is zero and the C/G/J delta roots are
all SQL NULL, not hashes of empty sets. A separate typed, non-null
reconciliation-evidence root binds the contradiction.

There is no 48-member limit here. The 48-key limit belongs only to the PAID
generation keyset and History/Outbox budget. A complete TransactionSet must
never omit or truncate a confirmed Allocation.

## 4. Frozen golden vectors

```text
V3 TransactionFact preimage length       293
V3 TransactionFact SHA-256               85a9eca350e810f7d767ca0124618840a107ba45c6bb2e8976b07e3a216024c2
V1 TransactionFact preimage length       276
V1 TransactionFact SHA-256               abd3b7c3e48b007720b6a0d0874d859aad4c33134496aa14c2c96d7b7bf97f08
single-V3 TransactionSet length          172
single-V3 TransactionSet SHA-256          3f0c8795a610bc486641fa77601a6f2ffc784a3d9b79bc0c13ecf13db3adbbcc
mixed-V1/V2 TransactionSet length        208
mixed-V1/V2 TransactionSet SHA-256        fa566a8327ee80d6644110e3579584600f683c3dc635b552f0a8fd3fb647b8e7
empty TransactionSet length              124
empty TransactionSet SHA-256              c294b5deabff74f2b47da5a97463d04febc623d57ef6720d5f6aea7b0389efd6
```

The independent implementations are:

- `internal/schema56projection/transaction.go` and its Go tests; and
- `tests/candidates/schema56/transaction_projection_golden.sql` on
  PostgreSQL 16.14.

The existing projection runner executes Allocation, Transaction and legacy
payload goldens in one randomly labelled PostgreSQL fixture. It exposes no
host port, removes the container/network/volume in `finally`, and asserts zero
run residue. Evidence covers empty/single/mixed sets, caller-order invariance,
same txid with distinct events, same amount on distinct transactions, 78-digit
amounts and overflow, one-field mutation, invalid block locations and
duplicate/misaligned facts.

## 5. What this digest does not prove

`TransactionFact` is deliberately an Allocation-bound block-location
projection. It does not directly encode `chain_asset_id`, token contract,
source/destination address, transaction status or the independent-provider
finality evidence rows. Consequently its digest alone does not prove:

- that the transfer is successful, uses official USDT-TRC20 or pays the
  Invoice address;
- that two independent trust domains agreed on the block and transaction;
- that the source rows were read under the Invoice lock in a SERIALIZABLE,
  unpaginated, closed-set transaction;
- that finality, compliance, discovery V2/V3 and activation authority rows
  are valid at `confirmed_at`;
- that eligibility, Invoice totals, status, outcome or event branch are
  correct; or
- that a public JSON body or stored Outbox bytes correspond to this digest.

A future owner builder must join and lock every authoritative row, compare the
transaction asset/contract/address/amount/status and block identity to the
Invoice and Allocation, recompute this projection, and install deferred
assertions that reject any closed-set, authority, payload or digest drift.
Schema54's `block_hash` and `block_number` physical domains are wider than this
codec; the upgrade preflight must fail closed on noncanonical historical rows
rather than rewrite evidence.

## 6. Blocking semantic conflicts

### 6.1 V2 to V3 discovery replay

ADR-011 requires one money event and one Allocation for a canonical
`(network, txid, event_index)`, while allowing stronger corroborating evidence
to arrive later without counting the transfer again. Current M38 cannot meet
that rule:

- a discovery V2 base transaction requires a raw-response digest and a NULL
  canonical-evidence digest;
- a discovery V3 base transaction requires the opposite topology;
- V3 promotion of an existing V2 row requires its NULL canonical digest to
  equal the new V3 digest and therefore raises `55000`; and
- the provenance relation has one row per blockchain-transaction UUID.

M54 selects one V2 or V3 authority branch for an Allocation; it does not make
the underlying discovery evidence coexist. Before an Overlay writer exists,
stable canonical transaction identity must be separated from append-only V2
and V3 evidence, with V2-to-V3, V3-to-V2, concurrent replay and conflict tests.

Review I freezes that future topology as an append-only parent discovery-
evidence journal with V2/V3 typed children, while preserving the base row and
legacy M38 provenance as immutable first-writer/first-V3 compatibility facts.
Its migration, consumer cutover, restore domains and runtime authority remain
unimplemented blockers.

### 6.2 Expiry and eligibility

Review H resolves this policy for the future cumulative V2 family. The text
below records the conflict that existed at Freeze G time; Review H is the
authoritative precedence and expiry decision.

The stored enum is currently limited to
`IN_WINDOW/LATE/POST_PAID/POST_CANCELLED`, but no authoritative classifier has
been frozen. The future precedence must be explicit; the current candidate is:

```text
POST_PAID > POST_CANCELLED > LATE > IN_WINDOW
```

`POST_PAID` and `POST_CANCELLED` are classifications from immutable predecessor
History facts captured before the effect; they are not derived from current
Invoice status and are never fabricated from an earlier member in the same
batch. `LATE` means `block_timestamp > expires_at`. An Invoice with immutable
EXPIRED History and a block timestamp still inside the payment window must not
be silently relabelled LATE. ADR-011 requires expired funding to enter review,
whereas the current in-memory payment oracle can make exact or overpaid
funding automatic after `ExpiredByClock`. This conflict requires a separate
decision and expiry/matcher race tests. Freeze G merely encodes the selected
Allocation value.

### 6.3 Public list and byte budget

Review H resolves the V2 representation as complete count/roots plus a bounded
`COMPLETE_DELTA`, with explicit `SUMMARY_ONLY + MANUAL_REVIEW` above the fixed
count or byte budget. Freeze J now has Go/PostgreSQL parity for its historical
V1 public item/set bytes, but that V1 omits the immutable discovery binding.
The journal-aware public successor and immutable versioned query membership are
still implementation blockers.

Complete partial, overpaid and manual-review sets may exceed 48 members.
Before cumulative V2 JSON is frozen, the public contract must choose an exact
complete list, an explicit delta, or `count + complete-set digest + query API`.
It must also define an over-budget result. Silent `LIMIT`, slicing or calling a
fragment a complete transaction list is forbidden.

### 6.4 Pricing is not funding

This projection contains settlement atomic money only. It is unchanged
whether the order pricing currency is USD, EUR, USDT or another registered
FIAT/CRYPTO currency. A future payload may add a separate currency-neutral
`pricing` object, but must not infer the settlement asset from pricing or call
the order a fiat-only order.

## 7. Explicit non-authorization

This freeze does not create or authorize `000056`, a target-56 descriptor,
role, LOGIN, grant, DML/EXECUTE capability, runtime adapter, Compose service or
release-ceiling change. `ReleaseSchemaMax` remains 54. It does not claim to
solve V2/V3 evidence coexistence, the journal-aware Transaction V2 codec,
cumulative payload JSON, owner assertions,
History/Finding/Case/Outbox/Hold/downstream evidence, ACK guards or the outer
effect bundle.
