# Schema54 money-path lock audit for M5

Decision: **M5 remains capability-disabled.** Schema54 cannot safely resolve a
`MANUAL_REVIEW` Invoice as `NO_VALID_PAYMENT`, because the active money writers
do not share an outermost linearization fence and no durable rule prevents
late evidence from auto-paying a reopened Invoice.

This is a read-only audit of the deployed Schema54 contract. It does not
authorize a production migration, grant, resolver adapter or runtime wiring.

## P0 blockers

### 1. There is no common outermost writer fence

`infra.assert_runtime_live_v1()` takes the runtime-disposition singleton row
`FOR SHARE` (`000046`, line 114), but the M46 statement triggers run only when a
covered table first receives DML (`000046`, lines 258-269). By then important
paths have already acquired business locks:

- V38 promotion has locked promotion, aggregation, asset and transaction rows
  (`000038`, lines 116-166).
- V29 reconciliation has locked the global scan cursor and up to 100 Invoices
  (`000029`, lines 3085-3197).
- V45 approval has locked its assessment (`000045`, lines 81-89).

The singleton `FOR SHARE` locks of ordinary writers are mutually compatible.
They isolate restore disposition changes, but do not serialize money writers
or make an absence-of-payment observation stable.

### 2. V27 is still an active production writer

Schema54 still grants the watcher V2 discovery claim, commit and fail entry
points (`000027`, lines 5593-5609). `commit_tron_discovery_window_v2` directly
inserts or updates blockchain transactions. Fencing only the V3 collector,
aggregator or promoter leaves a complete unfenced ingestion path.

### 3. A temporary lock cannot make a negative finding durable

After an M5 transaction releases a fence, evidence can still arrive through a
V27 rewind, delayed V37/V38 aggregation and promotion, V25 finality work or V49
recovery. V28 explicitly accepts `PENDING` and `EXPIRED` Invoices (`000028`,
lines 1356-1366) and writes allocation plus the detected, confirming and paid
transitions (`000028`, lines 1632-1727).

A safe design therefore requires an immutable, generation-bound
`NO_VALID_PAYMENT` tombstone written atomically with the M5 resolution. A later
transfer covered by that resolution must create a finding and return the
Invoice to `MANUAL_REVIEW`; it must never allocate or auto-transition to
`PAID`.

## Current lock-order inventory

| Path | Effective order and notable behavior |
| --- | --- |
| V27 discovery | Claim locks the cursor with `FOR UPDATE SKIP LOCKED`. Commit takes cursor update, shared configuration/policy locks, several advisory domains, then transaction update/insert. A commit can retain locks for up to 1,000 heights and many transactions. Event order is normalized by block, txid and event index. See `000027`, lines 1426-1467, 2002-2033, 2363-2373, 2505-2528, 2780-2815, 2869-2883 and 4990-5218. |
| V37/V38 V3 discovery | Submit and aggregation use separate claim/commit transactions. Promotion takes promotion update, aggregation share, unlocked observation reads, asset update, prior-promotion share, then transaction update/insert and provenance writes. Its event loop follows input JSON order. See `000037`, lines 129-187 and `000038`, lines 116-166. |
| V25 finality | Attestation takes transaction key-share, probe update and policy/provider shares before insert. Evaluation takes transaction update, policy share, decision update/insert, provider shares, evidence insert and transaction update. See `000025`, lines 1553-1640, 1865-1949, 2235, 2421-2468, 2559, 2648-2853 and 3030-3063. V28 has revoked direct watcher access to the evaluator (`000028`, lines 386-395). |
| V28 matcher | Transaction update, exact advisory, discovery-conflict advisory share, asset/finality facts share, wallet update, intent update, Invoice update, reservation update, compliance share, allocation insert, transaction/Invoice/wallet updates. It runs at READ COMMITTED, permits batches up to 100 and currently consumes V2 evidence only. See `000028`, lines 923-950, 1206-1457 and 1632-1745. |
| V29 reconciliation | Global scan-state update, up to 100 ordered Invoice updates, unlocked evidence reads, review-case/outbox updates, findings, Invoice `MANUAL_REVIEW`, history and outbox. It is an eventual-consistency detector, not an instantaneous absence proof. See `000029`, lines 3085-3960. |
| Invoice writers | Creation locks quote/configuration, idempotency, external-order advisory, wallet, daily counter and suffix bucket before intent/Invoice/reservation inserts. Cancel and expire lock Invoice before checking allocation and writing history/outbox. See `000022`, lines 1245-1401 and 1830-2009; `000023`, lines 307-438; `000003`, lines 344-549. Schema16 revoked the historical resolver from runtime roles. |
| V43/V45/V49 | Revocation locks activation attestation before inserting revocation. V45 approval locks assessment before delivery/outbox/hold work. V49 request uses advisory then expired request row, while execute uses request row then the same advisory. See `000043`, lines 10-16; `000045`, lines 68-90; `000049`, lines 68-85. |

Schema54 has no active cumulative-allocation writer: M52 is a `55000`, ungranted
stub (`000052`, lines 1-6 and 168-191), M53 is read-only (`000053`, lines
56-58), and M54 explicitly adds no writer (`000054`, lines 167-171). V28 is
the only automatic allocation writer in this schema ceiling.

## P1 concurrency and coverage risks

- V38 takes asset before transaction, while V28 takes transaction before asset;
  replaying the same transfer can form a real deadlock cycle.
- V49 request can take advisory before request row while execute takes request
  row before advisory at the expiry boundary.
- V28 batches retain multiple transaction, exact-key, wallet and Invoice locks;
  different workers can later visit shared targets in opposite order.
- V29's singleton cursor serializes reconcilers but its 100-Invoice batch
  creates a long lock convoy with external writers.
- V38 rechecks wallet destinations without locking wallet rows, while API roles
  retain wallet DML capability in Schema54 (`000004`, line 49).
- M46's trigger list omits wallets, V27 discovery tables and post-M46 recovery
  tables (`000046`, lines 262-266).
- V43 revocation, V44 activation/provenance assertions, V45 impact handling and
  V38 promotion have no common fence.

## Required common protocol

Every security-definer money writer, configuration writer, claim/fail/recovery
entry point and future M5 resolver must use the same prefix in this order:

1. Explicitly acquire the runtime-disposition singleton `FOR SHARE` at function
   entry; retain M46 triggers only as a backstop.
2. Acquire a versioned global money gate. Ordinary ingestion, finality,
   matching, reconciliation and configuration commands take it shared; M5,
   activation revocation and destructive recovery take it exclusive.
3. Resolve immutable chain-asset UUIDs and acquire versioned per-asset
   transaction advisory locks in the database-derived signed-`bigint` order.
   A batch must reject key collisions and either lock all distinct assets in
   canonical order or restrict itself to one asset per transaction.
4. Acquire exact settlement-tuple locks in canonical asset, address and atomic
   amount order where applicable.
5. Re-read and row-lock all authoritative targets after the fence, then follow
   one operation-specific row-lock order. No path may acquire a prefix lock
   after taking a downstream lock.

Runtime roles must lose direct table DML. A statement-level database guard
should reject covered DML unless the current backend already owns the expected
transaction advisory fence. Claims, failure handlers and recovery commands are
in scope; otherwise they remain bypasses.

## M5 exclusive-gate proof and effects

The future owner-only command must run as one `SERIALIZABLE` transaction. After
all fences are held, it must recheck:

- Invoice, intent, reservation and wallet identity, version, state, canonical
  asset/address/amount and the complete allocation window;
- all allocation versions and every V2/V3 transfer affecting the tuple;
- probes, decisions, attestations, conflicts and reorg evidence;
- V27 safe cursor coverage with no active lease or unresolved conflict;
- two-source V3 windows, committed aggregation, promotion and safe-through
  height with no leased or blocked work;
- V49 recovery requests and unpromoted fresh replay evidence;
- activation/revocation and unresolved V45 impact assessments;
- V29 findings/cases and any uncertain fulfillment, outbox or delivery effect;
- actor, live scope, permission, step-up binding, idempotency and reason.

The same transaction must write the Invoice transition, immutable resolution
generation/tombstone, review-case resolution, status history, audit event,
outbox events, safe-through height and canonical evidence digest.

## Safe rollout order

1. Quiesce affected runtime writers and drain open transactions.
2. Land one reviewed migration that covers V2/V3 discovery, finality, matcher,
   reconciliation, recovery, wallet/configuration writers and their claim/fail
   paths.
3. Add the database DML guard and immutable late-evidence tombstone behavior.
4. Prove cross-path blocking, deterministic batch order, drift abort,
   rollback/cancellation cleanup, backend termination cleanup and zero
   session-lock residue on PostgreSQL 16.
5. Re-audit grants and runtime entry points.
6. Only then implement and grant the M5 owner command.

Until all six steps pass together, neither the Go M5 candidate nor the common
fence contracts are production capabilities.
