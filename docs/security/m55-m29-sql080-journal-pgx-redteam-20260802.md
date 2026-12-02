# M55 / M29 SQL080 and journal pgx integration red-team review

## Verdict

**BLOCK — SQL080 is not yet an acceptable pg_temp model baseline, and the
integration test does not consume SQL080.** It provides no production evidence.

Reviewed artifacts:

- `tests/sql/080_m55_m29_v2_journal_exact_abi_behavior.sql` SHA-256
  `B993CE3D8A299303D036B4EF67AE9FF28A3C018C3FD206359F4B2233118F8498`
- journal runtime/test artifacts at review time:
  `71DEE227D8AF5809CCB84E787BBC8E0BC0107EC06BABD0C6756889CA87AAEE09`,
  `0353DAFBCDFD9FC58DB025598669847B5E19EFB3C1831C293975565F3FC9493A`,
  `24136BD1B81E36E1DE287573086733C0F2EF5DC2A1FC9EBD30CE8AEAAC38CDAF`.

No migration or existing implementation artifact was modified by this review.

## H1 findings

### H1 — integration cannot consume SQL080 across sessions

The integration test opens a fresh pgx connection and immediately inspects and
calls hard-coded `infra.*` functions. It never executes SQL080. SQL080 creates
session-local pg_temp objects and rolls back its transaction. Running it with
psql or another pool/session therefore leaves nothing visible to the test.
Further, SQL080 defines `pg_temp.*`, while the client calls `infra.*`; merely
sharing a session would still not exercise the client's exact SQL.

**Gate:** choose one honest test mode:

1. test the exact reviewed production-candidate `infra.*` migration on a fresh
   PostgreSQL 16 database; or
2. load a same-session rollback fixture that creates temporary backing tables
   but exposes transaction-local `infra.*` functions with the exact ABI, then
   run `NewTx` on that same pgx transaction and roll back.

Do not rewrite client queries to pg_temp. Do not claim SQL080 is the fixture
unless the test itself loads a suitable fixture resource and proves its
provenance. Psql meta-commands and an internal BEGIN/ROLLBACK must be separated
from any fixture body executed by pgx.

### H1 — NULL and bound validation permits unsafe behavior

PL/pgSQL `IF` does not enter when its condition evaluates NULL. Current model
functions consequently have several invalid paths:

- NULL claim batch bypasses validation and `LIMIT NULL` is unbounded;
- NULL owner or lease can produce NULL result/storage fields;
- claim accepts positive durations below the frozen server minimum;
- enqueue does not enforce the maximum request limit;
- heartbeat does not validate extension NULL, bounds or precision and may set a
  matching lease expiry to NULL;
- NULL epoch expected value bypasses `olde <> $1` and advances the epoch;
- epoch reason is not validated; mutator UUID/generation/token/epoch shape and
  exact 32-byte token length are not consistently rejected.

**Gate:** every owner function begins with explicit `IS NULL` plus exact range,
length and precision validation. Add a table-driven negative matrix for every
argument position, including NULL, zero, negative, maximum+1, sub-microsecond/
sub-minimum duration, over-maximum interval, malformed token and UUID. Invalid
arguments raise the reviewed SQLSTATE with zero mutation and never become
LOST_FENCE.

### H1 — claim ordering omits RESOLVING tie priority

SQL080 orders by `next_attempt_at, created_at, request_id`; it does not place
RESOLVING ahead of other eligible states when next-attempt time ties. Existing
fixtures contain no competing tied rows and cannot detect this drift.

**Gate:** freeze the exact order explicitly (next-attempt, RESOLVING priority,
created-at, request UUID) and test inverse insertion order, equal timestamps,
multiple states, batch truncation and locked-oldest behavior. Real multi-session
tests remain necessary for SKIP LOCKED and starvation.

### H1 — ledger is queried before lease fence, creating an existence oracle

Requeue checks ledger existence before authenticating the live lease fence.
Complete also reads the ledger before fencing. A dispatcher holding any invalid
or stale credential can distinguish ledger existence from the difference
between `55000`/proof-required and LOST_FENCE. This violates the non-informative
LOST_FENCE boundary and performs authoritative work for an unauthenticated
request.

**Gate:** first lock the journal row and validate exact live request,
generation, token digest, current epoch, state and deadline without returning
hidden fields. On failure return the one-row NULL-only LOST_FENCE. Only the
authenticated live fence may then lock/reread ledger in the same transaction.
Ledger presence/absence controls the transition only after that point.

### H1 — completion model does not bind the complete ledger proof

SQL080 stores only `completion_proof_digest`. Its ledger lookup selects only the
proof digest, and the model lacks the complete nullable projection and deferred
assertion required by the contract. It does not prove equality of six counters,
ABI/evidence versions, effects digest, proof digest and committed timestamp, nor
does it validate canonical proof/counter invariants at commit.

**Gate:** model the complete projection, exact deferrable FK and deferred owner
assertion. Completion must lock/reread the immutable ledger after validating
the fence and copy every authoritative field atomically. Add one-field-at-a-time
tamper, missing ledger, orphan FK, deferred commit failure, rollback and
ledger-present/journal-incomplete healing tests. Caller proof remains forbidden.

## Additional model gaps

- Terminalize always returns LOST_FENCE and therefore does not model the frozen
  maximum-attempt transition, ledger-absence guard or successful NULL pattern.
- The model has no transition audit and only partial state/NULL constraints;
  direct SQL can construct combinations the contract declares impossible.
- Token persistence inspection is useful, but the script does not prove raw
  tokens are absent from PostgreSQL error/server/statement logs.
- Epoch advancement invalidates deadlines and the singleton check blocks stale
  epochs, but overflow, reason, audit and capability behavior are incomplete.
- Single-session SQL080 cannot establish multi-worker ABA, SKIP LOCKED,
  starvation, primary failover, replica lag or restore fencing.

## pgx constructor assessment

The package-owned pool and transaction adapters make public `New(*pgxpool.Pool)`
and `NewTx(pgx.Tx)` genuinely callable; this closes the earlier unexported-rows
integration blocker.

`Repository` and `PromotionRepository` are distinct Go types, but both accept
arbitrary pools/transactions. This is useful wiring separation, not a security
boundary. Production acceptance still requires distinct credentials/pools,
startup role/capability assertions and catalog tests proving dispatcher cannot
advance epoch and promotion cannot dispatch. The integration suite must exercise
both sides with their intended roles; using one superuser transaction for both
would weaken rather than prove isolation.

## Test labeling gate

SQL080's final output and CI job must say `PG_TEMP MODEL PASS — NOT PRODUCTION`.
The Go integration test must report whether it used a model fixture or the exact
production-candidate migration and include migration/catalog provenance. A
skipped opt-in test, a pre-existing unspecified external fixture or SQL080 run
in another session is no evidence. SQL079 must continue proving production
objects absent until a separately reviewed migration intentionally replaces the
absence baseline.

Re-review requires exact new hashes plus evidence that the Go integration test
executes the intended fixture/migration in the same database/session scope.
