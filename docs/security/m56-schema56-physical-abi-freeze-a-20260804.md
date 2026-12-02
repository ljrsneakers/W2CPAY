# Schema56 cumulative funding physical ABI freeze A

Status: **REVIEWED PARTIAL FREEZE / DARK CANDIDATE ONLY / NOT DEPLOYABLE**  
Date: 2026-08-04  
Architecture authority: ADR-011  
Production release ceiling: Schema54

This document freezes the result ABI, unknown-commit header protocol and PAID
allocation-keyset encoding needed by the future unnumbered Schema56 overlay. It
does not create a migration, database function, role, LOGIN, grant, scheduler
or production adapter. The effect-row encoding and stopped-safe migration
executor remain blocking work; therefore neither an overlay SQL body nor a
canonical `000056` is authorized by this review.

## 1. Precedence and the M29 V2 conflict

ADR-011 changes only the representation of a real additional confirmed
transfer: the transfer must receive an immutable Allocation. It does not
replace the already frozen M29 V2 invocation and resolver protocol.

The authoritative M29 V2 ABI remains:

```sql
payments.process_paid_reconciliation_v2(uuid, integer)
RETURNS TABLE (
  examined bigint,
  reconciled bigint,
  escalated bigint,
  appended bigint,
  incidents bigint,
  skipped bigint
);

payments.lock_paid_reconciliation_request_v2(uuid);
payments.resolve_paid_reconciliation_v2(uuid); -- exact 14-column result
```

Its ledger remains `payments.paid_reconciliation_invocations_v2`; the database
returns only `COMMITTED` or `ABSENT`; and `UNKNOWN` remains a client transport
outcome. The names `payments.paid_reconciliation_requests_v2`, the resolver
signature `(uuid, bytea)`, and database statuses `DEFINITIVELY_ABSENT` and
`STILL_UNKNOWN` in the earlier Schema56 design are superseded and must not be
implemented. The exact M29 proof, role and ACL contract remains in
`m55-m29-v2-db-runtime-contract.md`.

## 2. Cumulative funding command and result counters

The future owner command is exactly:

```sql
payments.process_confirmed_cumulative_funding_v2(
  request_id uuid,
  limit integer
)
RETURNS TABLE (
  examined bigint,
  partial bigint,
  paid bigint,
  overpaid bigint,
  manual_reviewed bigint,
  skipped bigint
);
```

`limit` is an Invoice limit in `[1,100]`; it is never a transfer, Allocation or
result-page limit. The command must run in a caller-opened `SERIALIZABLE`
transaction and reject any other isolation level with SQLSTATE `25001`.

Every examined Invoice contributes to exactly one terminal counter:

- `partial`: a complete committed bundle whose stable status is `PARTIAL`;
- `paid`: the first historical PAID fact and the one `payment.paid` event were
  created in the bundle;
- `overpaid`: no historical paid fact exists and the stable result is
  `OVERPAID`;
- `manual_reviewed`: the stable result is `MANUAL_REVIEW`, including late,
  cancelled, post-paid, PAID-keyset-budget and contained terminal-collision
  branches;
- `skipped`: lock-time revalidation proved an idempotent/competitive no-op with
  no new Allocation and no side effect.

An authority conflict, incomplete effect bundle or unclassified incident may
not be hidden in `skipped`. If a future reviewed branch can commit an incident
without a `MANUAL_REVIEW` Invoice, it requires a new ABI with an explicit
`incidents` counter.

The exact partition is:

```text
partial + paid + overpaid + manual_reviewed + skipped = examined
0 <= each counter <= examined <= limit
```

Implementations validate this by bounded subtraction rather than by adding
untrusted signed integers. The pure executable contract is
`internal/cumulativefundingv2`.

## 3. Invocation header and locked resolver

The immutable header relation is named exactly:

```text
payments.confirmed_cumulative_funding_invocations_v2
```

Its exact ordered logical columns are:

```text
request_id uuid PRIMARY KEY
request_limit integer
examined bigint
partial bigint
paid bigint
overpaid bigint
manual_reviewed bigint
skipped bigint
abi_version integer
evidence_version integer
effects_digest bytea
proof_digest bytea
committed_at timestamptz
```

`abi_version = 2`, `evidence_version = 1`, and both digests are exactly 32
bytes. The header and all money/effect rows commit in one SERIALIZABLE
transaction. There is no independently committed `STARTED` or `IN_PROGRESS`
row. Reusing a request UUID with a different limit rejects with SQLSTATE
`22023`.

The resolver is UUID-only and exactly 14 columns:

```sql
payments.lock_confirmed_cumulative_funding_request_v2(uuid);

payments.resolve_confirmed_cumulative_funding_v2(uuid)
RETURNS TABLE (
  resolution_status text,
  request_id uuid,
  request_limit integer,
  examined bigint,
  partial bigint,
  paid bigint,
  overpaid bigint,
  manual_reviewed bigint,
  skipped bigint,
  abi_version integer,
  evidence_version integer,
  effects_digest bytea,
  proof_digest bytea,
  committed_at timestamptz
);
```

The database returns only:

- `COMMITTED`: every value is non-null and the counters/digests revalidate;
- `ABSENT`: the input request UUID is returned and every other value is null.

`UNKNOWN` is a client-only state. Resolution uses a distinct primary
connection and exactly two statements so the second statement receives a new
READ COMMITTED snapshot after the advisory fence:

```sql
BEGIN ISOLATION LEVEL READ COMMITTED READ ONLY;
SELECT payments.lock_confirmed_cumulative_funding_request_v2($1);
SELECT * FROM payments.resolve_confirmed_cumulative_funding_v2($1);
COMMIT;
```

## 4. Cumulative proof encoding

Every field is `uint32 big-endian length || field bytes`, in this exact order:

```text
"W2CPAY_SCHEMA56_CUMULATIVE_FUNDING_V2_PROOF\x00"
request_id                 raw UUID, 16 bytes
request_limit              signed int32 big-endian
examined                   signed int64 big-endian
partial                    signed int64 big-endian
paid                       signed int64 big-endian
overpaid                   signed int64 big-endian
manual_reviewed            signed int64 big-endian
skipped                    signed int64 big-endian
abi_version                signed int32 big-endian
evidence_version           signed int32 big-endian
effects_digest             raw 32 bytes
```

`proof_digest = SHA256(preimage)`. `committed_at` is not digest input.

Golden vector:

```text
request_id       = 018f1234-5678-7abc-8def-0123456789ab
request_limit    = 100
counters         = 5,1,1,1,1,1
abi/evidence     = 2/1
effects_digest   = 000102...1f
encoded_length   = 200
proof_digest     = 0b397ce7b746b56d178a02ae34e763a2bcff786f50ba67550ece002e278d52e2
```

The future effect relation and the encoding that produces `effects_digest`
are still open blockers. Treating an arbitrary caller digest as authority is
forbidden.

## 5. PAID allocation keyset encoding

The PAID generation is sorted exactly by:

```text
network COLLATE "C" ASC,
txid COLLATE "C" ASC,
event_index ASC,
allocation_id ASC
```

Go uses network ASCII bytes, decoded txid bytes, nonnegative signed int32 event
index, and raw UUID bytes. Inputs are canonical:

- network: `[A-Z][A-Z0-9_-]{0,19}`;
- txid: exactly 64 lowercase hex characters;
- UUID: canonical lowercase hyphenated text, encoded as raw 16 bytes;
- atomic amount: `[1-9][0-9]{0,77}`.

Every field is `uint32 big-endian length || field bytes`, in this exact order:

```text
"W2CPAY_SCHEMA56_PAID_ALLOCATION_SET_V2\x00"
funding_contract_version       signed int32 = 2
invoice_id                     raw UUID, 16 bytes
paid_invoice_version           signed int64, > 0
allocation_count               signed int32
for each sorted Allocation:
  allocation_id                raw UUID, 16 bytes
  network                      canonical ASCII
  txid                         decoded raw 32 bytes
  event_index                  signed int32, >= 0
  allocated_amount_atomic      canonical decimal ASCII
confirmed_amount_atomic        canonical decimal ASCII
```

The sum of entry amounts must equal both the final confirmed sum and expected
amount. JSON is never digest input.

Golden vector:

```text
invoice_id       = 018f1234-5678-7abc-8def-0123456789ab
paid_version     = 7
allocation 1     = ...89ac, TRON, 00*32, event 0, amount 40
allocation 2     = ...89ad, TRON, ff*32, event 1, amount 60
confirmed total  = 100
encoded_length   = 254
sha256           = 03832d50f14565750f3e22964cab87ddad52cbd2ef48580c021181ed46aba559
```

The reviewed limits are:

```text
MAX_PAID_ALLOCATION_KEYS          = 48
MAX_CANONICAL_PREIMAGE_BYTES      = 12288
MAX_COMPLETE_HISTORY_SNAPSHOT     = 15360 bytes
MAX_COMPLETE_PAID_OUTBOX_PAYLOAD  = 49152 bytes
```

The current database constraints, 16384 bytes for History snapshot and 65536
bytes for Outbox payload, remain hard second fences. The database builder must
measure the complete objects with `pg_column_size`; the keyset budget alone is
not sufficient. Any `transactions` array in the paid payload is the same
bounded set, not an independent unbounded list.

## 6. Non-truncating budget containment

When a complete exact set exceeds any count or byte budget, the same
SERIALIZABLE Invoice transaction must still:

1. validate and insert every eligible immutable confirmed Allocation;
2. update the complete confirmed aggregate and retain `funding_outcome=EXACT`;
3. set Invoice `MANUAL_REVIEW` and `review_required=true` with reason
   `PAID_KEYSET_BUDGET_EXCEEDED`;
4. record measured count/preimage/snapshot/payload sizes in bounded evidence;
5. create no PAID history fact, set no `paid_at`, and emit no `payment.paid`;
6. remain idempotently contained on replay.

No list may be silently truncated. `internal/paymentmodel` now models the
48-key branch and preserves every Allocation while refusing to establish the
paid fact.

## 7. Dark ACL boundary

All future functions are `SECURITY DEFINER`, `VOLATILE`, `PARALLEL UNSAFE`,
non-leakproof, owner `w2cpay_state_owner`, with fixed
`search_path=pg_catalog, payments`, UTC, ISO date style and `row_security=on`.
Relations and immutability guards are owned by `w2cpay_table_owner`.

Schema56 creates no LOGIN and grants no runtime EXECUTE. PUBLIC and every
legacy/runtime/readonly/backup identity have neither function EXECUTE nor
relation/column/sequence access. The exact future Matcher capability and LOGIN
name are deliberately left to the separately reviewed Schema57 single-writer
cutover.

## 8. Remaining blockers

The next safe work is, in order:

1. freeze the effect child relation, per-Invoice effect encoding, ordering,
   `effects_digest` golden vector and bundle/deferred-assertion bindings;
2. freeze every terminal collision and ACK/History/Outbox containment shape;
3. implement PostgreSQL/Go cross-runtime golden tests in an unnumbered,
   disposable, zero-grant overlay;
4. implement the target-forward hard physical disconnect, exact backend
   disappearance proof, goroutine join and crash/resume owner contract;
5. pass PG16 overlap, unknown-commit, restore, SQL088 and SQL088-refusal tests;
6. obtain a separate review before authoring canonical `000056`; and
7. perform all production grants and the single-writer switch only in a later
   Schema57 activation.

Until every item passes, the accurate status remains **NOT PRODUCTION READY**.
