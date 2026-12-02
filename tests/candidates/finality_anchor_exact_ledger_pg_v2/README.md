# Finality anchor exact-ledger PostgreSQL Store V2 candidate

Status: **isolated, non-authorizing candidate; H1 remains open**.

This directory exercises `internal/finalityanchorexactledgerpgv2`, a pgx
implementation of the pure
`finalityanchorexactledgerv2.TransactionalStoreV2` boundary. It is deliberately
absent from production migrations, `ReleaseSchemaMax`, HTTP/mTLS, Workflow,
payment, and deployment wiring.

## Boundary

- A Store is fixed at construction to one protected principal and one mode:
  `MUTATOR` or `RESOLVER`.
- Every callback uses one explicit PostgreSQL `READ COMMITTED READ WRITE`
  transaction. Resolver transactions are write-capable only because the pure
  Store contract requires an authoritative state row lock; the resolver role
  still has no mutation primitive or table DML.
- `begin_key_v2` binds `session_user` to the configured principal/mode, forces
  `synchronous_commit=on`, and obtains the same transaction advisory barrier
  for missing, completed, and tombstoned keys.
- Authorization, Trust, namespace state, and ancestry are loaded and locked by
  fixed-search-path `SECURITY DEFINER` primitives. Protected time comes only
  from `clock_timestamp()` at UTC microsecond precision.
- Runtime Go executes only fixed `SELECT` calls to primitives. Runtime roles
  have no table, sequence, helper-function, or general DML authority.
- `publish_v2` and `publish_transition_v2` are two fine-grained calls in the
  same transaction. A deferred foreign key makes COMMIT impossible unless both
  the immutable Record/state version and its exact Transition exist. The Go
  method also rejects callback completion after a reservation without both
  calls.
- `publish_v2` is a narrow MUTATOR façade over owner-only `_publish_core_v2`.
  The core contains the single canonical Record/request/State/CAS
  implementation and is not executable by PUBLIC or either exact-ledger
  runtime. A separately installed admission owner may receive only this fixed
  primitive so it does not duplicate ledger validation logic.
- The Store never retries the callback. A PostgreSQL ErrorResponse or
  `pgx.ErrTxCommitRollback` is treated as known only when it supplies positive
  rollback, constraint, permission, CAS, or invariant evidence.
  `pgconn.SafeToRetry` is used only as evidence that COMMIT was not sent.
  Timeout/EOF/connection loss, `FATAL`/`PANIC`, SQLSTATE classes 08/57, and any
  unclassified PostgreSQL error after a possible send become
  `ErrCommitUnknown`; the only permitted next action is a fresh exact Resolve.

The SQL candidate verifies relational, exact-byte digest, state-CAS, pending
tuple, record/request/transition, ACL, and immutability invariants. Canonical Go
parsing and threshold Ed25519 verification remain above this Store. There is
still no real Witness server, leader/failover proof, or externally protected
restore high-water/root manifest.

## Test scope

The runner checks:

- gofmt and race-enabled unit tests for the pure ledger and pgx Store, plus an
  independent atomic statement-coverage gate of at least 80% for the pgx Store;
- explicit READ COMMITTED options and single callback execution;
- known rollback versus unknown COMMIT error classification;
- single-principal and resolver-mode mutation rejection;
- candidate SQL installation, fixed `SECURITY DEFINER` search paths, exact
  runtime grants, absence of runtime table DML, shared key barrier, policy and
  state locking, missing lookup/reservation, isolation rejection, and identical
  authorization failures for both existent foreign and missing namespaces;
- a live Go Engine -> pgx Store -> PostgreSQL Prepare and Finalize, followed by
  byte-identical mutation replay and an independent resolver-role exact
  Resolve. The factory signs inside the two protected `clock_timestamp()`
  samples and is called exactly once for each mutation.
- a one-shot PostgreSQL wire proxy carrying a complete real pgx mutation. It
  starts suppressing only when pgx executes `COMMIT`, requires the upstream
  server's `CommandComplete(COMMIT)` and idle `ReadyForQuery`, and closes the
  client without delivering either acknowledgement. The Store must expose
  `ErrCommitUnknown`, the Engine must return `UNAVAILABLE`, and a newly opened
  resolver connection directly to PostgreSQL must return the exact pre-COMMIT
  Record bytes. Database cardinality and byte checks prove one Factory call,
  one Record, one Transition, and one state advance; the test never calls
  Execute again after the ambiguous result;
- two named, real mutator connections contending on the same principal/key.
  `pg_stat_activity` must prove that the second backend is waiting on the
  PostgreSQL advisory lock; after the first synchronous commit it may return
  only the byte-identical exact replay, and the shared Factory count remains
  exactly one;
- two different keys contending from the same before-state. The second backend
  must be observed waiting on the protected namespace/state lock; the first
  publishes one Record/state/Transition and the loser returns a stable conflict
  without a slot, state-version, or Transition orphan;
- a callback fault after a successful, transaction-locally visible
  `publish_v2` and before `publish_transition_v2`. The callback error forces
  rollback, a fresh resolver-role Resolve returns `NOT_FOUND`, and protected
  table counts prove zero side effects;
- two real `protected_now_v2` samples in one transaction are nondecreasing and
  reflect at least 50 ms of elapsed time. A separately named administrator
  connection updating the Trust policy is observed blocked on the transaction's
  policy `FOR SHARE` lock and proceeds only after that transaction ends.

The candidate still stops short of a real Witness HTTP/mTLS authority,
leader/failover testing, and external restore-floor enforcement. Those remain
required before production integration.

Run only with the repository lifecycle and local digest-pinned images:

```powershell
$env:W2CPAY_RUN_FINALITY_ANCHOR_EXACT_LEDGER_PG_V2_CANDIDATE = `
  'I_UNDERSTAND_THIS_CREATES_AND_DESTROYS_ONE_DISPOSABLE_EXACT_LEDGER_PG16_FIXTURE'
pwsh -NoProfile -File tests/candidates/finality_anchor_exact_ledger_pg_v2/run.ps1
```

The runner owns one PostgreSQL fixture, one explicit data volume, one disposable
Go module-cache volume, one internal network, and one short-lived one-shot proxy
container. The lost-ACK case uses a fresh database in that same fixture. The
runner performs one bounded module download/verification step, then runs unit
tests with no network and integration with only the internal PostgreSQL network.
It publishes no port, labels every resource with the exact random run ID,
captures bounded logs on failure, and performs exact-run cleanup. It never
performs broad pruning.
