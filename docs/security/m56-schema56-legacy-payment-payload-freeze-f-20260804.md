# Schema56 legacy payment payload freeze F

Status: **REVIEWED PARTIAL FREEZE / LEGACY TYPED CODECS ONLY / DISPOSABLE EVIDENCE / NOT DEPLOYABLE**  
Date: 2026-08-04  
Depends on: Freeze A, Review B, Allocation Freeze C, terminal Review D and payload Review E  
Production release ceiling: Schema54

This freeze fixes the canonical byte encodings for the two historical V28
`payment.paid` payload shapes and the V29 reconciliation
`payment.manual_review` payload. It does not freeze cumulative funding V2,
JSON owner builders, History/Finding/Case/Outbox/Hold/downstream set roots or
the outer effect bundle. It creates no migration, role, grant or runtime path.

## 1. Shared encoding and ownership

Freeze C's canonical primitives apply. Every non-NULL field is
`u32be(length) || bytes`; SQL NULL is the bare four-byte sentinel `ffffffff`.
Integers are signed big-endian at the width stated below, booleans are one
length-prefixed byte (`00` or `01`), timestamps are signed Unix microseconds,
UUIDs and digests are raw bytes, and the trailing NUL in each domain is inside
the length-prefixed domain value.

The Go Outbox candidate accepts only package-sealed typed payloads. A payload
derives its event type, contract version, Invoice aggregate version and digest;
`LogicalOutbox.AggregateVersion` must equal that derived Invoice version.
External packages cannot inject an opaque digest or implement another payload
branch. The Invoice UUID is not present in any legacy JSON payload, so its
equality to the outer `aggregate_id` remains an owner-builder/deferred-
assertion obligation and is not proven by these codecs.

## 2. V28 exact-paid branches

The pre-M35 and M35 shapes are separate sum-type members. They must never be
normalized based on a later Invoice row.

Domains:

```text
W2CPAY_LEGACY_V28_PAYMENT_PAID_PAYLOAD_ORIGINAL_V1\x00
W2CPAY_LEGACY_V28_PAYMENT_PAID_PAYLOAD_FUNDING_FACT_V1\x00
```

Original branch, 18 fields:

```text
domain, int16 contract=1,
payment_id, invoice_no, order_id, PAID,
int64 invoice_version, network, asset, token_contract, address,
expected_amount_atomic, received_amount_atomic,
raw32 txid, int32 event_index, int64 block_number,
int64 block_timestamp_us, int64 paid_at_us
```

Funding-fact branch, 19 fields, inserts encoder-owned `EXACT` immediately after
`PAID`; every later field retains the same order and type.

Both branches require canonical `pi_`/`inv_` Crockford-ULID public IDs,
non-empty bounded UTF-8 order/contract/address text, canonical uppercase
network and asset names, positive 1..78 digit atomic amounts with
`expected = received`, a 64-character lowercase hex txid decoded to raw 32
bytes, non-negative event/block numbers and exact microsecond timestamps.

## 3. V29 reconciliation branch

Domain:

```text
W2CPAY_SCHEMA56_LEGACY_V29_MANUAL_REVIEW_PAYLOAD_V1\x00
```

The exact 28-field order is:

```text
 1 domain
 2 int32 reconciliation contract = 1
 3 fulfillment_hold_required = true
 4 payment_id
 5 invoice_no
 6 order_id
 7 MANUAL_REVIEW
 8 int64 invoice_version
 9 network
10 asset
11 token_contract
12 address
13 expected_amount_atomic
14 received_amount_atomic
15 confirmed_amount_atomic
16 int64 paid_at_us
17 review_required = true
18 finding_no
19 finding_type
20 reason_code
21 raw UUID prior_paid_outbox_id
22 int64 prior_paid_outbox_aggregate_version
23 prior_paid_outbox_state
24 paid_outbox_superseded_at_us NULLABLE
25 paid_outbox_may_have_escaped
26 derived delivery_uncertainty
27 raw32 evidence_sha256
28 manual_review_case_no
```

The codec requires all three amounts to be equal, the Finding type/reason pair
to be one of the three M29 pairs, and Evidence SHA-256 to be non-zero.
`delivery_uncertainty` is derived rather than accepted from the caller.

The prior-Outbox topology is closed:

- `PUBLISHED` requires a NULL superseded timestamp and `escaped=true`;
- every non-PUBLISHED state requires a non-NULL superseded timestamp; and
- `escaped=false` is valid only for `PENDING`.

Finding and Case IDs use canonical `pfr_`/`case_` plus 32 lowercase hex
characters. Because older physical tables do not enforce every codec
restriction, an upgrade preflight must reject any referenced historical row
whose payment/invoice/case public ID, text, timestamp, UUID or digest cannot be
represented canonically. It must not rewrite immutable evidence to make it fit.

## 4. Frozen golden vectors

```text
V28 original                    369 bytes
SHA-256  3257329f5840efe2f07497ffd96533f1a6e59c24d79a43a803cefd2d3645f586

V28 M35 funding fact            382 bytes
SHA-256  8d7dc3f697286569f003f5c6d344d6c22eaec065c986f226c3fac18a50f72fc2

V29 PENDING/non-escaped         605 bytes
SHA-256  f755bf7983f594b1eb3d8f18512a72d60c0d2815083ae3695a3f2f6fa3ba80e2

V29 PUBLISHED/NULL/escaped      605 bytes
SHA-256  f42393b9ab7c7320e7b77368e453f7380a589cee8e3c5a91ef5a660b22f44e0c
```

The implementations are `internal/schema56projection/legacy_payload.go` and
`tests/candidates/schema56/legacy_payload_golden.sql`. The latter independently
constructs all four preimages on PostgreSQL 16.14. The PUBLISHED vector proves
that the NULL sentinel is written bare, not as a length-prefixed four-byte
value. The disposable combined runner passed as run
`92e5f94f5d6a43ff9474363a427ab92e`; the complete Go 1.26.5 suite passed as run
`2a2a3e5a989241e9985ad85151bb0960`. Both runs asserted zero owned Docker
residue.

## 5. Historical upgrade inventory

`tests/candidates/schema56/legacy_paid_payload_inventory.sql` is a read-only,
repeatable-read inventory over Schema54/55 Outbox and materialized Webhook
rows. It classifies exact JSON key/type sets as `PRE_M35_EXACT` or
`M35_PATCHED_EXACT`, rejects every `UNKNOWN_*` shape, verifies materialized
event metadata/body/stored bytes, and rejects `PUBLISHED` without exactly one
matching Webhook Event. A pre-M35 row selects the original branch explicitly;
current Invoice state is never used to infer its immutable funding fact.

Its minimal syntax/classification fixture passed as run
`6da4e19f43db478b92e67ed99ed19034` with zero residue. That fixture is not a
production-data attestation. Activation still requires running the inventory
against a read-only copy of the real database and resolving every hard reject
without mutating historical evidence.

## 6. Remaining blockers and non-authorization

This freeze does not provide an exact-key JSON parser or an owner-side SQL
builder that locks and rederives legacy payloads from Invoice, Intent,
Allocation, transaction, Finding, Case and prior Outbox rows. It also does not
freeze any cumulative V2 payload (`partial`, `paid`, `overpaid` or
`manual_review`) or the terminal downstream/effect projections.

Nothing here authorizes:

- migration `000056`, a target-56 descriptor/factory/CLI or any increase of
  `ReleaseSchemaMax` above 54;
- a production role, LOGIN, grant, DML/EXECUTE capability or scheduler;
- API, Worker, Watcher, Matcher, Reconciler, Compose or startup wiring; or
- backup/restore activation, automatic money movement or production rollout.

The next design gate is the complete cumulative-V2 typed payload family,
including exact JSON rendering and transaction/allocation-set ownership. Only
after that may History/Finding/Case, downstream/ACK guards and the outer effect
bundle be frozen and exercised in an unnumbered zero-grant Overlay.
