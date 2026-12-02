# M55 `paymentreconcilerv2pg` red-team acceptance contract

Status: review of an unwired client boundary only. The package is not runtime
authorization, Schema 55, or permission to enable the M52 matcher.

## Current verdict

**BLOCKED.** The first candidate opens a real pgx SERIALIZABLE transaction and
uses a fresh transaction for row-level SQLSTATE `40001`/`40P01` retries, but it
does not safely classify unknown commit outcome, does not verify the security
boundary on the same pooled connection/transaction, and does not yet define a
sound six-counter contract.

## Transaction and retry acceptance gates

Every attempt must:

1. acquire one pool connection by beginning `pgx.Tx` with
   `pgx.TxOptions{IsoLevel: pgx.Serializable}`;
2. verify the complete identity/function/ACL boundary through that same `tx`;
3. invoke the owner function exactly once;
4. validate its one-row result before commit;
5. commit once; and
6. start a new transaction for a retry only after a definite transaction abort.

Query/scan errors with SQLSTATE `40001` or `40P01` and commit errors carrying
those PostgreSQL abort codes are safe bounded retries. Each retry gets a new
transaction, database clock and authoritative snapshot. Add bounded jitter;
an immediate tight loop is not the operational contract.

All other commit errors are **outcome unknown**. A timeout, context cancellation,
EOF, connection reset or SQLSTATE class 08 after Commit may mean PostgreSQL
committed but the acknowledgement was lost. The repository must return a
dedicated `ErrCommitOutcomeUnknown`, must not retry, must not return counters as
committed success, and must not replace that error with `ctx.Err()`. Recovery
uses database idempotency/evidence reconciliation, never blind replay.

Rollback after a failed query is best-effort cleanup. It uses a fresh bounded
cleanup context; `context.WithoutCancel` without a deadline can hang a worker.
Rollback failure is recorded but does not turn an unknown commit into a known
abort.

Required tests cover begin failure, query cancellation, invalid counters,
query 40001/40P01, commit 40001/40P01, commit network error, commit deadline,
rollback error/hang, retry exhaustion and success after fresh transactions.

## Same-transaction boundary identity

A separate `CheckBoundary` call through `pgxpool.Pool.QueryRow` is diagnostic
only. A pool may return a different physical connection for `BeginTx`, and
connection-local role/search-path state can drift. The authoritative boundary
check must execute inside every new SERIALIZABLE transaction before the owner
function.

It must prove at least:

* exact `session_user=current_user=w2cpay_reconciler_v2_login`;
* login is LOGIN+INHERIT but not superuser, CREATEDB, CREATEROLE, replication or
  BYPASSRLS, with reviewed connection limit, validity and role config;
* capability is NOLOGIN+NOINHERIT, not privileged, with reviewed config;
* exactly one membership edge, without admin/SET option and with intended
  inherit option; no residual memberships involving either role;
* exact session and role `search_path`, and `max_prepared_transactions=0`;
* target regprocedure exists with exact input/return ABI;
* target owner is the frozen contract owner `w2cpay_state_owner`,
  `prosecdef=true`, reviewed volatility,
  parallel setting and exact `proconfig` including fixed search path, UTC and
  row security;
* only the dedicated capability has EXECUTE; PUBLIC and all unrelated roles do
  not; and
* capability/login have no direct DML or CREATE privileges on participating
  schemas/tables.

The owner function still performs its own `session_user` capability check. Go
preflight is defense in depth, not the authorization point.

Catalog checks are exact-set checks, not containment checks. `proconfig @>
expected` is blocked because an attacker or drifted migration can append an
unreviewed function setting. Login/capability connection limit, validity,
`rolconfig`, every membership edge in either direction, and EXECUTE grants to
legacy/unrelated roles are checked explicitly.

## Six-counter ABI

The result must be one row of six `bigint` columns in a frozen order. Before
wiring, choose one of these explicit models:

* **mutually exclusive dispositions** whose sum equals `examined`; names must
  reflect mutually exclusive outcomes, not overlapping actions; or
* **mixed action/outcome metrics**, where `allocated` may overlap `paid` or
  `manual_reviewed`; in that case only disposition columns sum to `examined`
  and action counters have separately documented bounds.

The current names allow an exact pre-paid candidate to both insert an
Allocation and become PAID, so assuming all five counters are mutually
exclusive is blocked until the database contract says otherwise. Go must check
all values before converting from `int64` to `int`, reject extra/missing rows
and reject a second row.

For the currently proposed post-paid V2 ABI
`examined,reconciled,escalated,appended,incidents,skipped`, the minimum exact
partition is:

```text
escalated + appended = reconciled
reconciled + incidents + skipped = examined
```

All six values are between zero and `examined`. `escalated` and `appended` are
both disjoint and exhaustive sub-classifications, while `reconciled`,
`incidents` and `skipped` are disjoint and exhaustive final dispositions. A
less-than-or-equal total permits silently lost examined rows and is blocked.
If a legitimate fourth disposition exists, add and version an explicit counter
instead of hiding it in the inequality. Go validation must avoid integer
overflow while checking these equations.

Idempotent replay returns the counters for the committed invocation contract;
it must not count an already-existing bundle as newly allocated/paid unless the
ABI explicitly defines that disposition. Metrics are not money evidence.

`pgx.QueryRow` is insufficient to prove result cardinality: it scans the first
row and discards later rows. The adapter must use `Query`, require exactly one
`Next`, scan six non-null `int64` values, require the second `Next` to be false,
check `Rows.Err`, and close rows before Commit. Zero rows and two-or-more rows
are contract failures and roll back. A PostgreSQL function drifting to duplicate
result rows must never be reported as one successful batch.

## Nil, context and error mapping

Constructors reject nil/typed-nil pool dependencies and invalid retry counts.
Methods reject nil repository/dependencies/context and out-of-range limits.
Canceled context before Begin opens no transaction. Cancellation before Commit
rolls back; cancellation during/after Commit is outcome unknown.

Database unavailable, invalid database contract, retry exhaustion and unknown
commit outcome are distinct errors. Preserve the underlying error for logs and
classification without exposing secrets. An error wrapper that discards the
cause and labels every connection error `ErrInvalidContract` is blocked.

## Proof that the package is unwired

Until cutover, repository-wide import/reference tests must show
`paymentreconcilerv2pg` appears only in its own package/tests and reviewed docs.
No `cmd`, platform process, scheduler, dependency injection, config, health
check or role grant may construct it. The future database owner function and
capability must also be absent/ungranted. A package comment is not proof.

## Drained atomic cutover gate

Because the old M29 function requires READ COMMITTED while v2 requires
SERIALIZABLE, an in-place live swap is forbidden. Cutover acceptance requires:

1. deploy code containing v2 but keep it unwired;
2. stop scheduler admission and prove all v1 reconciler transactions/connections
   drained;
3. take the reviewed migration/advisory maintenance fence;
4. atomically install the M34 replacement, M29-compatible owner command,
   deferred assertions, ACK guard and exact v2 ACL;
5. run catalog/ACL/schema health checks using the future login without executing
   money mutation;
6. switch configuration/wiring to v2 and start one canary;
7. require same-transaction boundary check before its first owner call;
8. monitor serialization, unknown-commit and cursor/idempotency signals before
   broader start; and
9. keep M52 matcher SQLSTATE `55000` until separate activation approval.

Failure before step 6 rolls database objects back or keeps workers stopped.
Failure after a possible commit never blindly falls back to v1. Rollback to the
old M34 ACK-downgrading semantics is refused once new facts exist.

## Mandatory attack tests

* pool CheckBoundary succeeds on connection A while transaction B has a drifted
  role/search path: transaction-local check must reject;
* capability/login gains each dangerous role attribute or an extra membership:
  reject;
* target function is SECURITY INVOKER, wrong-owner, wrong-config or broadly
  executable: reject;
* target function returns zero rows or duplicate rows: reject and roll back;
* query and commit serialization failures use fresh transactions;
* commit returns EOF/context deadline after the server applies the transaction:
  return outcome-unknown and create no automatic second call;
* six-counter overlap/overflow/extra-row/missing-row cases: reject according to
  the frozen ABI;
* canceled contexts and typed-nil dependencies do not panic or leak a tx;
* repository import graph remains unwired; and
* the complete Go test/vet/race suite and real PostgreSQL 16 integration pass.

## Acceptance rule

The package is acceptable as an **unwired foundation** only after all H1 gates
above are implemented and tested. Wiring, grants, migration activation and
production traffic require the drained cutover evidence and a separate final
review.
