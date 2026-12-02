# Schema56 public transaction receipt freeze J

Status: **V1 GO/POSTGRESQL PARITY / JOURNAL-BINDING SUCCESSOR REQUIRED / NOT DEPLOYABLE**  
Date: 2026-08-04  
Depends on: Freeze C, Transaction Freeze G, Review H and evidence-journal Review I  
Production release ceiling: Schema54

This review defines the public, non-sensitive transaction receipt that can be
embedded in a cumulative V2 Webhook or returned by the authenticated immutable
version query. It is not an explorer result and is not a self-contained SPV
proof. The gateway may emit it only after an owner join proves every hidden
authority fact described below.

The 23-key JSON view remains the candidate public surface. The current typed
`ITEM_V1/SET_V1` bytes have independent Go/PostgreSQL parity, but they predate
Review I's immutable Allocation-discovery binding. They are therefore
historical candidate goldens, not the final Schema56 authority roots. Section 3
defines the mandatory V2 successor boundary; no migration or writer may use V1
alone.

## 1. Exact public JSON item

An item has exactly 23 keys. Missing keys, extra keys, alternate names and
dynamic extensions are invalid.

| Key | JSON type | Contract |
|---|---|---|
| `network` | string | `TRON` |
| `chain_id` | string | `mainnet` |
| `asset` | string | `USDT` |
| `token_standard` | string | `TRC20` |
| `token_contract` | string | `TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t` |
| `asset_decimals` | number | `6` |
| `to_address` | string | canonical TRON Base58Check Invoice address |
| `transaction_status` | string | `SUCCESS` |
| `confirmation_status` | string | `CONFIRMED` |
| `finality_status` | string | `SATISFIED` |
| `finality_policy` | string | `SOLIDIFIED` |
| `independent_finality_source_count` | number | `2..5`, selected independent groups |
| `txid` | string | 64 lower-hex characters |
| `event_index` | number | `0..2147483647` |
| `amount` | string | unique six-decimal display rendering |
| `amount_atomic` | string | canonical positive integer |
| `block_number` | string | canonical positive integer; never a JSON number |
| `block_hash` | string | 64 lower-hex characters |
| `block_timestamp` | string | UTC with six fractional digits; last three are `000` |
| `confirmed_at` | string | Allocation confirmation, UTC six fractional digits |
| `match_contract_version` | number | `1` or `2` |
| `allocation_sequence` | string or null | V1 null; V2 positive canonical integer |
| `eligibility_class` | string or null | V1 null; V2 frozen class |

`amount` is derived only from `amount_atomic` with six decimals:

```text
130000700 -> 130.0007
1000000   -> 1
1         -> 0.000001
```

It uses ordinary decimal notation, removes unnecessary fractional trailing
zeros and never contains a plus sign, exponent, integer leading zero or
trailing decimal point.

The match-version topology is closed:

```text
match_contract_version = 1
  allocation_sequence = null
  eligibility_class = null

match_contract_version = 2
  allocation_sequence is a positive int64 rendered as a string
  eligibility_class is exactly one of:
    IN_WINDOW | LATE | POST_PAID | POST_CANCELLED
```

For V2, `POST_PAID` and `POST_CANCELLED` are stored classifications derived
from immutable PAID/CANCELLED predecessor History captured before the whole
effect. They are not inferred from current Invoice status or from transaction
ordering inside the same delta.

`confirmed_at` means the time at which the gateway included this transfer in
an immutable confirmed Allocation. It is not provider observation time,
browser query time, scanner time or Webhook creation time.

## 2. Typed item preimage

Domain:

```text
W2CPAY_SCHEMA56_PUBLIC_TRANSACTION_ITEM_V1\x00
```

The codec uses Freeze C's `u32be(length) || value`, raw UUID/digest, signed
big-endian integer, UTC-microsecond and NULL-sentinel rules. Exact field order:

```text
 1 domain
 2 payment_id UTF-8
 3 invoice_no UTF-8
 4 network
 5 chain_id
 6 asset
 7 token_standard
 8 asset_decimals int16
 9 token_contract UTF-8
10 token_contract canonical raw21
11 to_address UTF-8
12 to_address canonical raw21
13 transaction_status
14 confirmation_status
15 finality_status
16 finality_policy
17 independent_finality_source_count int16
18 txid decoded raw32
19 event_index int32
20 display amount ASCII
21 amount_atomic ASCII
22 block_number int64
23 block_hash decoded raw32
24 block_timestamp Unix microseconds int64
25 Allocation confirmed_at Unix microseconds int64
26 match_contract_version int16
27 allocation_sequence nullable int64
28 eligibility_class nullable ASCII
```

`payment_id` and `invoice_no` are parent context. They are not duplicated in
each JSON item, but they are included in every leaf digest so a receipt cannot
be transplanted across payments or invoices.

Validation also proves:

- `payment_id` is `pi_` plus 26 canonical Crockford-ULID characters;
- `invoice_no` is `inv_` plus 26 canonical Crockford-ULID characters;
- Base58Check text decodes to raw21 and re-encodes to exactly the same text;
- the official contract raw21 is
  `41a614f803b6fd780986a42c78ec9c7f77e6ded13c`;
- address raw21 starts with TRON mainnet prefix `0x41`;
- txid raw32 is not all zero;
- destination raw21 is neither the official token-contract address nor the
  TRON zero-account `41` followed by twenty zero bytes;
- the first eight decoded block-hash bytes equal signed big-endian block
  number;
- block timestamp has millisecond precision and is after the Unix epoch;
- the leaf codec proves only that `confirmed_at` is not before block timestamp;
  the locked owner join additionally proves it is not before the authoritative
  Transaction confirmation time or finality-decision time, whose hidden values
  are deliberately not leaf inputs;
- atomic amount is positive, canonical and strictly less than `2^256`; and
- the rendered amount round-trips exactly to the atomic amount.

## 3. Public set roots

Domain:

```text
W2CPAY_SCHEMA56_PUBLIC_TRANSACTION_SET_V1\x00
```

Exact preimage:

```text
LP(domain)
LP(payment_id)
LP(invoice_no)
LP(invoice_version int64)
LP(scope = COMPLETE | DELTA)
LP(count int32)
for each canonical member:
    LP(public item SHA-256 raw32)
```

Members sort by network ASCII/C order, decoded txid raw bytes, then event
index. Allocation UUID is deliberately absent from public sorting. A duplicate
`(network, txid, event_index)` is invalid; Freeze C also forbids two
Allocations for that event.

Invoice Version is a JSON-safe positive integer:

```text
1 <= invoice_version <= 9007199254740991
```

`transaction_set.public_transactions_sha256` is the `COMPLETE` root.
`transaction_delta.public_transactions_sha256` is the `DELTA` root. Scope is
inside the preimage, so the roots cannot be substituted for one another even
when their current membership happens to match.

### 3.1 Mandatory journal-aware successor

The deployable successor needs new `ItemV2` and `SetV2` codecs; their exact
domain spellings remain open. The V2 item retains the exact 23-key JSON view but
appends hidden typed inputs after V1 field 28:

```text
29 Allocation-discovery-binding row SHA-256
30 selected Review-I journal evidence UUID
31 evidence_kind
32 evidence_contract_version
```

The V2 set adds the matching complete/delta Allocation-discovery-binding set
root before member count. Thus every public item/root commits to the selected
journal ID/kind/version without exposing those internal identifiers in JSON.
Invoice-version membership, History, semantic Outbox and outer effect bind the
same root. The exact V2 domain spelling, bytes and hashes are not frozen until
new independent Go/PostgreSQL goldens replace the V1 authority claim.

On first PAID, paid-generation evidence stores the same complete member count,
Freeze-C root, journal-aware Freeze-G root, this journal-aware Freeze-J root,
Allocation-discovery-binding root and version-membership root as the PAID
History and semantic Outbox. Those six values are one deferred-checked tuple;
no consumer or restore path may validate the public root while substituting or
omitting its matching discovery-binding root.

Current V1 parity evidence is:

```text
ITEM_V1 preimage length  511
ITEM_V1 SHA-256          93e877254f0d3b3aba48736eeca7d9f6ccad657890aa779d3ea2e36b41c13e7f
DELTA SET_V1 length      178
DELTA SET_V1 SHA-256     6204317dffd2a62120b939975a632715376fb73cf6766a83912208fdcc6d463d
```

`internal/schema56projection/public_transaction.go` and its tests, plus
`tests/candidates/schema56/public_transaction_projection_golden.sql`, pin
these same values. That is real cross-runtime parity for V1, but it does not
cover the required journal-aware V2 fields.

## 4. Required owner joins

No item may be generated from `blockchain_transactions` alone. A locked owner
builder must join and revalidate, at minimum:

1. immutable Invoice-version membership;
2. Invoice, Payment Intent, Wallet, Reservation and Chain Asset;
3. Allocation and its unique Blockchain Transaction;
4. Freeze C Allocation row/set and Freeze G Transaction Fact/set;
5. finality decision, selected evidence, attestations and approved provider
   manifests;
6. the selected V1/V2 or first-V3 discovery authority graph, using Review I's
   immutable Allocation-discovery binding and exact journal ID/kind/version
   rather than base first-writer version;
7. activation request/attestation/revocation for V3;
8. official contract, destination, atomic amount, success receipt and block
   identity;
9. immutable predecessor PAID/CANCELLED/EXPIRED History used by the stored
   eligibility class; and
10. the same-version History, effect and Outbox payload.

### 4.1 Independent finality

The builder proves:

- Allocation and Transaction reference the same finality decision;
- Transaction is `SUCCESS/CONFIRMED/SATISFIED` and decision is `SATISFIED`;
- the decision fingerprint equals a freshly computed M25 TRON-USDT event
  fingerprint;
- selected decision evidence count equals `required_independent_groups`;
- every selected attestation is PRESENT, receipt-successful, solidified and
  fact-equal to the Transaction;
- attestations and manifests were valid at `decided_at` and remain
  non-revoked for this effect;
- provider group, operator, trust root, infrastructure control and deployment
  control all reach the required independent count; and
- no later conflict, revocation or reorg fact remains unreconciled.

Only the independent count is public. Provider identities and infrastructure
details are not.

### 4.2 V1 and V2 discovery

The V1 exact branch and cumulative V2 discovery-evidence version 2 branch
prove a COMMITTED dual-source batch, SHARED decision, exactly two A/B event
observations, complete solidified block observations, equal transfer facts and
independent authority. They recompute the fact fingerprint and match evidence
instead of trusting opaque stored digests.

### 4.3 V3 discovery

The V3 branch proves the same transaction through COMMITTED aggregation,
PROMOTED promotion, source A/B observations, canonical evidence digest, exact
activation attribution, ATTESTED activation request and absence of activation
or manifest revocation. The event appears exactly once in each observation.

Review I permits later V2 corroborating evidence, but only the first currently
representable V3 evidence. The public item is bound to the exact authority
branch selected by the Allocation/effect. Base
`discovery_contract_version` alone is never sufficient.

## 5. COMPLETE_DELTA and SUMMARY_ONLY

Representation is deterministic:

```text
complete count <= 48
AND delta count <= 48
AND hypothetical COMPLETE_DELTA PG16 envelope <= 49152 UTF-8 bytes
    => COMPLETE_DELTA

otherwise
    => SUMMARY_ONLY + MANUAL_REVIEW
```

`COMPLETE_DELTA` has an array whose length equals delta count, uses public
canonical order and contains exactly the inserted Allocation membership.

`SUMMARY_ONLY` has explicit JSON null for `items`. Missing key, empty array,
first-N slice and truncated root input are forbidden. Count, full DELTA root
and immutable version query path remain present. The actual summary envelope
must itself fit the active 49152-byte budget. It never creates a PAID fact.

For every money effect:

```text
delta is nonempty
delta is a subset of complete-after
complete-after = complete-before UNION delta
complete-before INTERSECT delta = empty
Freeze C, Freeze G and public roots use exactly the same memberships
sum(item amount_atomic) = sum(Allocation allocated_amount_atomic)
complete sum = settlement received/confirmed atomic amount
```

Finality/reorg contradiction has zero delta and uses a separate reconciliation
concrete type. Its Allocation, Transaction, public-receipt and discovery-
binding delta roots are all SQL/JSON NULL, never empty-set hashes. Complete-
before and complete-after roots remain equal, and a separate non-null typed
`reconciliation_evidence_sha256` binds the contradiction authority. It cannot
weaken the five cumulative money payload contracts.

## 6. Forbidden inference

The owner must never infer payment truth from any one of these values:

- token contract, destination, transaction status, confirmation/finality
  status or finality required count on a base row;
- txid lookup success or an explorer page;
- raw payload, raw-response digest or canonical-evidence digest;
- block number/hash/time without the independent authority graph;
- display/numeric amount instead of canonical atomic amount;
- opaque match/cumulative evidence digest;
- current Invoice state/time when reconstructing historical eligibility; or
- current Allocations when serving an older Invoice version.

The raw txid proof chain is:

```text
public lower-hex txid
-> decoded raw32 canonical event key
-> Allocation transaction FK
-> discovery observation/provenance journal
-> finality attestations
-> recomputed event fingerprint
```

Internal transaction UUID, raw provider payload and explorer URL are not part
of that proof.

## 7. Privacy boundary

The public item excludes sender address, internal Invoice/Allocation/
Transaction UUIDs, provider/manifest/attestation IDs, hostnames, operator and
trust domains, credential/deployment fingerprints, reservation/wallet/
compliance IDs, raw provider responses, client IP, merchant metadata and
internal errors.

It may expose the canonical event key, block identity/time, official contract,
merchant-public destination, exact settlement amount and minimal independent
finality summary. Complete items are available only in signed merchant
Webhooks and Store-HMAC authenticated version queries; the public checkout does
not automatically receive this evidence object.

Because provider identities and sender are deliberately omitted, this receipt
is a gateway-signed payment statement rather than a receiver-recomputable
Merkle/SPV proof.

## 8. Remaining gates

- journal-aware ITEM_V2/SET_V2 Go and PostgreSQL implementations plus parity
  goldens; current V1 parity is historical candidate evidence only;
- frozen PostgreSQL TRON Base58Check text/raw21 validation and negative parity
  for all-zero txid, contract-as-destination and TRON zero-account rejection
  already enforced by the Go candidate;
- Review I evidence-journal implementation;
- immutable Invoice-version-to-Allocation membership and public snapshot;
- first-PAID generation C/G/J/binding/membership tuple closure and backfill
  anti-joins;
- owner locked builder and deferred assertion;
- finality/discovery contradiction containment;
- authenticated pagination with cursor/root binding;
- 0/1/48/49/large-envelope, mutation and cross-invoice transplant tests;
- final cumulative V2 payload codecs and PG16 JSON bytes; and
- strict SDK/Woo/PostgreSQL validation of exact keys, null topology and roots.

This review creates no `000056`, role, LOGIN, grant, runtime writer, scheduler,
Compose service or release-ceiling change.
