# M55 audit of the M29 reconciliation ABI and Go call chain

Status: read-only audit. No migration, SQL function, Go source, grant, or runtime configuration is changed by this document.

## Executive finding

The current reconciler is tightly bound to `payments.process_paid_reconciliation_v1(integer)` at five layers: SQL name/signature, four-column result shape, `READ COMMITTED` execution, reconciler-only identity/ACL, and four-counter scheduler telemetry. It is not a generic function runner.

The future M55 Owner Command cannot replace M29 transparently if it retains the specified `SERIALIZABLE` requirement and six-column return type. The safest zero-Go-change strategy is to leave the existing V29 reconciler and process untouched and activate M55 through a separate, initially ungranted database/runtime boundary. If the existing reconciler process must invoke M55, a small but explicit Go ABI version is required; silently replacing the SQL function body is unsafe.

## PostgreSQL ABI

### Input and execution contract

M29 declares:

```sql
payments.process_paid_reconciliation_v1(p_limit integer)
RETURNS TABLE (
  examined bigint,
  escalated bigint,
  appended bigint,
  skipped bigint
)
```

The function accepts exactly one integer. It rejects NULL or values outside 1..100 and requires membership in `w2cpay_reconciler` (M29 lines 3002-3074). It is `SECURITY DEFINER`, fixes `search_path`, UTC timezone, ISO/YMD date style, and enables row security.

It explicitly requires `current_setting('transaction_isolation') = 'read committed'`; every other isolation level fails with SQLSTATE `25001` (M29 lines 3076-3083). The Go repository issues one `QueryRow` through `pgxpool` without an explicit transaction, so the function executes as one atomic autocommit statement under the connection/server default, expected to be `READ COMMITTED`.

### Return ABI

The repository executes `SELECT * FROM payments.process_paid_reconciliation_v1($1::integer)` and scans positionally into four Go `int64` variables in this exact order:

1. `examined`
2. `escalated`
3. `appended`
4. `skipped`

Column names are not consulted, but count, order, PostgreSQL-to-pgx integer compatibility, NULLability, and cardinality are ABI. The function must return exactly one row; no row maps to invalid contract. Extra/reordered columns cause Scan failure. NULL counters also fail scanning.

Both repository and domain layers enforce:

```text
0 <= examined <= limit
0 <= escalated, appended, skipped <= examined
escalated + appended + skipped == examined
```

Changing the meaning so categories overlap, adding an incident category without remapping, or returning cumulative rather than per-call counters stops the process as contract drift.

## Role and grant ABI

M29 creates/normalizes capability role `w2cpay_reconciler` as `NOLOGIN NOINHERIT`, non-superuser, no database/role creation, replication, or RLS bypass, unlimited connection limit, infinite validity, no password, and exact role search path `pg_catalog, payments` (M29 lines 35-118).

The runtime login is `w2cpay_reconciler_login`. The preflight in `internal/paymentreconcilerpg` requires:

- `session_user` and `current_user` both equal that login;
- login is LOGIN/INHERIT but otherwise unprivileged, with exact search path and no role settings drift;
- capability is NOLOGIN/NOINHERIT and otherwise unprivileged;
- exactly the expected inherited, non-admin, non-SET membership edge exists;
- no unexpected role edge involving either role exists;
- `max_prepared_transactions=0`.

M29 revokes the function from all runtime/capability roles, then grants execute only to `w2cpay_reconciler`; it grants schema usage to that capability (M29 lines 4324-4344). Production/staging configuration separately rejects a database URL whose username is not `w2cpay_reconciler_login` (`config.go` lines 1485-1505).

Consequently, granting an M55 function to worker/watcher, adding a second capability membership to the login, using `SET ROLE`, changing search path, or enabling prepared transactions breaks preflight before reconciliation.

## Go call chain

```text
cmd/reconciler/main.go
  -> process.RunReconcilerProcess
  -> config.Load(ComponentReconciler)
  -> postgres.Open as w2cpay_reconciler_login
  -> paymentreconcilerpg.NewRepository
  -> paymentreconciler.NewRunner
  -> Runner.runCycle
       -> Repository.CheckBoundary
       -> Repository.Reconcile(batch size)
            -> SELECT * FROM process_paid_reconciliation_v1($1::integer)
  -> Snapshot/readiness heartbeat and structured logs
```

This is a dedicated `cmd/reconciler` process, not `cmd/worker`. The worker does not call the M29 function. Treating it as a worker task would bypass the dedicated login, role graph, health loop, configuration validation, and failure policy.

Defaults are poll interval 10 seconds, run timeout 8 seconds, batch 100, and initial backoff 1 second. Validation permits poll 1s..1m, run timeout 100ms..30s and not greater than poll/shutdown ceilings, batch 1..100, and initial backoff 100ms..poll interval.

Each cycle creates a context deadline, performs boundary preflight, then one reconciliation statement. Saturation is `examined == batch_size`; saturated success schedules another jittered initial-backoff cycle, while a short batch waits the poll interval.

## Transaction and retry behavior

There is no explicit `pgx.Tx`, `BeginTx`, savepoint, or statement-local retry. Atomicity belongs to the single PostgreSQL function statement.

`paymentreconcilerpg.databaseError` classifies SQLSTATE `40001`, `40P01`, `57014`, `57P01`, `57P02`, `57P03`, `58030`, class `08`, and class `53` as `ErrDatabaseUnavailable`. Network retry-safe/timeout/EOF errors receive the same classification. Other PostgreSQL errors, including `25001`, `42501`, `42883`, constraint failures, and internal errors, become `ErrInvalidContract`. Raw database error detail is deliberately redacted.

The runner treats configuration/contract errors as fatal and exits the scheduler. Database/transient errors are retried as a new cycle after bounded full-jitter exponential backoff up to the poll interval. There is no fixed retry-count ceiling; the process context, shutdown, and per-cycle run timeout bound individual attempts/lifetime. A retry reruns boundary preflight and the complete aggregate function, which relies on database idempotency.

Important M55 consequence: `SERIALIZABLE` must be established before the statement with `pgx.BeginTx(...IsoLevel: Serializable)` or equivalent. A PostgreSQL function cannot upgrade its already-started transaction. Merely changing the called function name while retaining `pool.QueryRow` does not satisfy the M55 isolation contract.

## Metrics, readiness, and logging ABI

Success logs exactly four integer fields:

- `reconciliation_examined_count`
- `reconciliation_escalated_count`
- `reconciliation_appended_count`
- `reconciliation_skipped_count`

plus boolean `saturated`. The in-memory Snapshot exposes last attempt, last success, consecutive failures, the same `BatchResult`, and saturation. Readiness requires an initial completed cycle, a successful database ping, and a non-stale last success; stale-after is poll interval + run timeout + heartbeat interval.

Failure logs expose only normalized `failure_kind`, retryability, and retry delay. Fatal termination in `cmd/reconciler` logs only the Go failure type. No invoice, transaction, address, amount, PostgreSQL message/detail, or SQLSTATE is logged. There is no evidence in this call chain of direct Prometheus counters; operational consumers currently depend on structured logs, Snapshot health, and heartbeat readiness.

Changing four result categories requires coordinated updates to `BatchResult`, both invariant validators, Snapshot, success logs, saturation semantics, runner tests, repository SQL mocks, and monitoring queries/dashboards.

## Compatibility strategies

### Strategy A — no Go change (recommended during M55 introduction)

Keep `process_paid_reconciliation_v1(integer)` unchanged in name, signature, four-column semantics, isolation, owner, grant, and evidence domain. Keep `cmd/reconciler` dedicated to existing M29 findings.

Introduce `payments.process_m55_containment_owner_v1(integer)` as the separate, initially ungranted Owner Command specified by M55. Do not grant it to the existing reconciler login while preflight forbids extra memberships. Activate it only through a separately reviewed process/capability after its PG16 and concurrency gate.

This preserves every current Go test and operational signal and avoids presenting M55 counters as M29 counters. It is the only honest zero-Go-change option consistent with M55 `SERIALIZABLE`.

### Strategy B — minimal Go change to reuse the reconciler scheduler

If one process must run M55, version the repository explicitly rather than replacing M29 invisibly:

1. Add a repository method/implementation that begins a pgx transaction with `Serializable`, calls only `payments.process_m55_containment_owner_v1($1::integer)`, scans all six specified counters, and commits. Roll back on every error; a commit error is classified through the same redacted database boundary.
2. Preserve whole-transaction retry: `40001/40P01` returns the transient sentinel and the runner starts a new transaction/candidate derivation. Never retry only SELECT or COMMIT inside the old snapshot.
3. Add an M55 result type with `examined, allocated, paid, manual_reviewed, incidents, skipped`. Define and test its exact partition invariant before using saturation. Do not squeeze these into `escalated/appended` without a published semantic mapping.
4. Either create a dedicated M55 runner/process and metrics namespace (smaller risk), or version Runner/Snapshot/log fields together. Keep old M29 monitoring stable until decommissioned.
5. Add an M55-specific boundary preflight and capability/login. Reusing `w2cpay_reconciler_login` requires intentionally changing its exact role graph and corresponding preflight tests; this is not a grant-only database change.

The smallest safe code delta is therefore a parallel `m55containmentpg` repository and runner composition reusing generic timing/error helpers, not modifying `paymentreconcilerpg` in place.

### Rejected compatibility shortcuts

- Replacing M29's body with an M55 call: fails isolation and return semantics, and mislabels telemetry.
- Creating a four-column SQL wrapper around M55 while retaining autocommit `READ COMMITTED`: violates M55 isolation.
- Letting the wrapper start/commit a transaction: PostgreSQL functions cannot control their surrounding transaction.
- Mapping six counters to four without versioned invariants: can mark overlapping/omitted work as valid.
- Granting M55 to worker/watcher or adding memberships silently: violates current identity preflight and separation of capability.
- Treating `25001` as transient: retrying the same wrong isolation never succeeds; current fatal classification is correct.

## Tests that pin the ABI

- `internal/paymentreconcilerpg/postgres_test.go`: exact SQL function name/cast, one argument, four scan destinations, impossible-counter rejection, redacted error classes, and repository input surface.
- `internal/paymentreconciler/runner_test.go`: boundary-before-call order, retry/fatal classification, jitter/backoff, saturation, readiness, counter logging, and single-use runner.
- `internal/platform/process/reconciler_test.go`: process readiness, heartbeat/shutdown, database failure, and redaction behavior.
- `internal/platform/config/reconciler_test.go`: defaults, limits, no unrelated secrets, and mandatory reconciler login URL.
- `tests/sql/034_paid_payment_reconciliation_security.sql` and `035_reconciler_capability_boundary.sql`: SQL behavior, supported outbox states, isolation/capability/ACL and identity graph.

Any database compatibility claim must run all five groups. A function-level SQL test alone cannot prove the Go positional Scan, role preflight, retry policy, or metrics ABI.
