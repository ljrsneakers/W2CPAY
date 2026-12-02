# Schema54 money-path fence candidate

This directory is an isolated PostgreSQL 16 / exact clean Schema54 experiment.
It is **not a migration and not production wiring**. It does not change
`ReleaseSchemaMax`, migration descriptors, runtime grants, or any production
writer. Its promoter, matcher, finality, reorg and M5 wrappers mutate only
disposable tables in `money_path_fence_candidate`.

## Proposed lock protocol

The protocol is a global-prefix plus per-asset hierarchy, in this fixed order:

1. lock and validate the singleton runtime disposition through the
   table-owner `lock_live_runtime_disposition_v1()` command;
2. derive a gate from the returned monotonic runtime generation and take its
   transaction advisory lock: ordinary paths use `ShareLock`, while REORG and
   M5 use `ExclusiveLock` and must already be in `SERIALIZABLE` isolation;
3. resolve and derive every per-asset key;
4. before any asset lock, reject a global/asset key collision with SQLSTATE
   `55000` and prove through `pg_locks` that this backend/database holds the
   exact granted global key in `ShareLock` or `ExclusiveLock` mode;
5. acquire per-asset transaction advisory locks in actual signed-`bigint`
   ascending order;
6. lock and re-read the asset scope, compare identity and CAS version, and fail
   with `40001` before event or money-path DML if any fact drifted;
7. only then lock and mutate downstream rows.

The canonical asset scope is `(network, chain_id, chain_asset_id)`. Network and
chain ID are validated canonical metadata, but the V1 asset lock identity is
derived only from the immutable, nonzero asset UUID. This prevents mutable
metadata from splitting one asset across old and new advisory keys. The PG16
mapping uses a length-prefixed `W2CPAY_MONEY_PATH_FENCE_V1` domain and a frozen
`hashtextextended` seed; callers never submit a precomputed asset key.

The relevant helpers are:

- `infra.money_path_global_gate_key_v1(bigint)` and
  `infra.acquire_money_path_global_gate_v1(bigint,varchar)`;
- `infra.money_path_fence_key_v1(varchar,varchar,uuid)`;
- `infra.acquire_money_path_fence_v1(varchar,varchar,uuid,bigint)`;
- `infra.acquire_money_path_fences_v1(jsonb,bigint)` for 1..16 exact scopes.

The batch helper validates the complete input and derives all keys before its
first asset lock. It rejects duplicate scopes, distinct-scope hash collisions,
and global/asset cross-domain collisions, then uses signed key order with the
canonical tuple only as a deterministic tie-break. Reverse input order therefore
cannot reverse actual advisory-lock order.

The global and asset helpers are owned by the trusted `w2cpay_state_owner`;
the runtime-disposition bridge is owned by `w2cpay_table_owner` because Schema54
intentionally gives the state owner no direct singleton or
`assert_runtime_live_v1()` access. Candidate wrappers are security invokers.
PUBLIC and runtime execution is revoked, temporary CREATE privileges are
removed, and the overlay does not expand production ACLs.

## Production adoption boundary

Every conflicting writer must adopt the complete protocol atomically. Installing
helpers alone, omitting the runtime/global prefix, or fencing only a later nested
call provides no safety. The reviewed Schema54 inventory currently covers 24
known configuration, request/decision, claim/fail, promotion, matcher, finality,
reorg and containment entry points across V25, V27, V28, V29, V37, V38, V43,
V45 and V49. This is a reviewed core inventory, not a proof that no other writer
exists.

V49 still contains opposing advisory/request-row order, and V27/V38 promotion
and claim paths must enter the same hierarchy. In particular,
`chain.process_pending_finality_for_matcher_v1` must fence before its existing
transaction row lock; fencing only inside its later evaluate call is too late.
V43 activation revocation/configuration is cross-asset and must use the global
exclusive path or another reviewed globally ordered design.

Any future exact-settlement advisory key (amount, invoice or allocation key)
must join the same pre-lock derivation set: check collisions against the global
gate and every asset/settlement key, then acquire all real keys in one total
order. A preferable alternative is a deliberately non-overlapping PostgreSQL
advisory-key space (for example, a reviewed two-`int4` hierarchical namespace)
so lock domains cannot alias. This candidate proves only the current
global-plus-asset subset.

## Evidence and hard remaining gate

Successful model writes persist database-internal evidence: runtime generation,
global key/mode, asset and re-derived keys, CAS version/re-read time, backend PID
and `pg_stat_activity.backend_start`, database OID, session/current user,
transaction isolation/read-only state, row-security state, effective search
path and transaction ID. No caller-supplied backend timestamp is accepted.

This fence linearizes only one transaction interval. It does **not** close the
late-evidence problem: after M5 releases its locks, a rewind or delayed
promotion/finality decision can make the matcher recognize funding for an
invoice already moved toward `PENDING`/`EXPIRED`. Production enablement remains
blocked at P0 until a durable no-valid-payment generation/tombstone is written
in the same destructive transaction and all later evidence is forced to
`MANUAL_REVIEW`. That tombstone is deliberately not implemented here.

## Contract coverage

The disposable runner proves:

- exact clean Schema54 on `postgres:16.14-alpine3.23`;
- function owner, invoker/definer, volatility, parallel, fixed search path,
  row-security and least-privilege ACL contracts;
- PG16 golden asset key, metadata-independent UUID identity, invalid input,
  duplicate and collision fail-closed behavior;
- runtime-row first, global shared/exclusive second, cross-domain/held-gate
  checks third, sorted per-asset locks fourth, locked scope re-read fifth, and
  downstream row locks last;
- direct asset-helper calls without a held global gate fail with `55000`;
- REORG and M5 reject non-`SERIALIZABLE` execution with `25001`;
- reverse row-order promoter/matcher, finality/reorg and reorg/M5 pairs
  serialize without `40P01`; exact `pg_locks` tuples, modes and blocker PIDs are
  asserted;
- different ordinary assets simultaneously hold the shared global gate and
  distinct exclusive asset locks;
- version, network and chain-ID races fail with `40001` before transactional
  DML, with a nontransactional attempt sequence proving no DML was attempted;
- reverse-input overlapping batches use identical real signed-key order;
- rollback and forced backend termination release runtime, global and asset
  locks, followed by zero matching sessions/locks;
- pre/post fingerprints of existing production function definitions, triggers,
  ACLs and dependencies are identical. Only five exact overlay signatures are
  excluded; prefix wildcards are forbidden;
- one lifecycle-owned PostgreSQL fixture, internal network and explicit volume
  leave zero exact-run-label Docker residue.

Run from the repository root:

```powershell
$env:W2CPAY_RUN_MONEY_PATH_FENCE_CANDIDATE = 'I_UNDERSTAND_THIS_CREATES_AND_DESTROYS_ONE_DISPOSABLE_SCHEMA54_PG16_FIXTURE'
try {
  & tests/candidates/money_path_fence/run.ps1
} finally {
  Remove-Item Env:W2CPAY_RUN_MONEY_PATH_FENCE_CANDIDATE -ErrorAction SilentlyContinue
}
```

The runner uses `tests/docker/W2CPayDockerTestLifecycle.psd1`, creates one
PostgreSQL fixture for the suite, applies migrations 1..54, captures bounded
diagnostics on failure, and always performs exact-label verified cleanup.
