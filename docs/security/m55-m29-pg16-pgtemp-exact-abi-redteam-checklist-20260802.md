# M55 / M29 PostgreSQL 16 pg_temp exact-ABI red-team checklist

## Scope and current verdict

This checklist governs the next **model/baseline** artifact. It does not review
or authorize a production migration. SQL079 correctly proves that Schema 54 has
none of the journal, epoch, dispatcher or payment-proof objects. A future
`pg_temp` test may demonstrate a self-consistent model, but cannot establish
that production owner functions, privileges, logging, indexes, failover or
restore are safe.

Current status remains **BLOCKED/absent by design** until DB and runtime
artifacts exist and are reviewed together. No existing file was modified in
preparing this checklist.

Reference artifacts:

- journal contract:
  `3AAF67B0C27D9C6D4BE6ED03D6D4A7F09A374E87455AD4DEED20ACF71427265F`
- SQL079 absence baseline:
  `B12F70E9523373991D1EF0C2BB861C840FFE7F3FFF21BCA7C45484E926CC8D51`
- journal client acceptance:
  `3554FE56E3F96A73918EF6F36F6B6DBF73196BA9ECB9A21549DB81AB6D5600AC`

## A. Model provenance — prevent a test model impersonating production

- [ ] Script title and final echo say `PG_TEMP MODEL`, never implementation,
  migration, activation, production or security PASS.
- [ ] Run in an explicit transaction with `ON_ERROR_STOP`; create only temporary
  relations/functions and roll back at the end.
- [ ] Assert before and after the test that every SQL079 production relation,
  function and role remains absent.
- [ ] Do not create `infra.*`, `payments.*`, permanent roles, grants, extensions
  or persistent configuration. Do not modify migration/version metadata.
- [ ] Document each property the model cannot prove: SECURITY DEFINER ownership,
  real ACL, fixed search path, server logs, planner/index use, cross-session
  concurrency, primary identity, backup/restore and downgrade behavior.
- [ ] Test output has separate labels: `MODEL_CONTRACT_PASS` versus later
  `PRODUCTION_CANDIDATE_PASS`; automation cannot substitute one for the other.
- [ ] Runtime is not pointed at pg_temp by replacing its hard-coded `infra.*`
  SQL. A query rewrite/mock would test a different client contract.

**BLOCK:** any permanent object/change, any activation claim, or any release
gate that accepts pg_temp success in place of a reviewed migration.

## B. Exact ABI and cardinality

- [ ] The client has an actually callable PostgreSQL constructor/adapter. The
  current internal `database.Query(...)(rows,error)` uses a package-private
  return type, so `*pgxpool.Pool` does not satisfy it and an external package
  cannot implement the exact method. Provide a package-owned pgx adapter or
  explicit constructors accepting `*pgxpool.Pool`; prove a real query reaches
  PostgreSQL. Do not export the mock seam as the production API.
- [ ] Dispatcher and promotion constructors accept/configure distinct pools or
  capability-specific adapters. A generic pool cannot be silently reused for
  both roles; startup verifies the connected role/capability before use.
- [ ] Freeze all eight signatures, input OIDs, result column names/order/OIDs,
  no defaults, no overloads and no variadic arguments exactly as the contract.
- [ ] Enqueue returns exactly one all-non-null row; same UUID/limit replays the
  immutable row; another limit raises `22023` without mutation.
- [ ] Claim returns zero through requested bounded batch rows. Zero rows alone
  means `NO_WORK`; more than batch, duplicate request IDs or nullable fields
  fail the test.
- [ ] Every post-claim mutator returns exactly one row, including lost authority.
  A missing row is never interpreted as LOST_FENCE.
- [ ] Epoch advance returns exactly one all-non-null row; expected mismatch has
  the frozen retry/error behavior and cannot be represented by zero rows.
- [ ] Invalid/unknown state and status strings, extra rows, wrong column order,
  wrong NULL patterns and malformed UUID/interval/digest inputs are negatives.

**BLOCK:** no usable real-pgx construction path, a shared dispatcher/promotion
pool, or a mutator using `UPDATE ... RETURNING` without wrapping zero affected
rows into the required one-row LOST_FENCE projection.

## C. Token confidentiality — H1

- [ ] Claim generates a fresh unpredictable 32-byte token inside PostgreSQL
  using the reviewed cryptographic RNG.
- [ ] Only the one claim result contains raw token bytes. Journal, audit,
  diagnostics, retry tables and proof ledger contain only a non-null 32-byte
  SHA-256 token digest (or no token field where prohibited).
- [ ] Every reclaim uses a new token and invalidates the previous digest in the
  same transaction as generation increment.
- [ ] Mutators hash the supplied raw token internally and compare the digest;
  they never write the raw input to any relation or audit payload.
- [ ] Enqueue, heartbeat, resolve transition, requeue, complete, terminalize,
  epoch advance, reads and LOST_FENCE never return the token or its digest as an
  oracle.
- [ ] Deliberately trigger invalid token, invalid state, constraint and internal
  errors; client-visible error, DETAIL/HINT/CONTEXT, server log capture,
  `pg_stat_activity`, statement/audit extensions and application telemetry do
  not contain raw token hex/base64/bytea.
- [ ] Production configuration explicitly disables bind-parameter values on
  errors/logs and is tested; function exceptions use fixed messages and never
  concatenate token arguments.

**BLOCK:** any raw token persists, reaches audit/log/error text, is reused after
reclaim, or is returned outside claim. pg_temp table inspection alone cannot
prove server-log confidentiality.

## D. Epoch and ABA fencing — H1

- [ ] Exactly one positive primary epoch row exists and is locked during claim,
  mutation and advancement as required.
- [ ] Claim atomically increments a positive non-wrapping bigint generation,
  rotates token and captures current epoch. Overflow refuses without mutation.
- [ ] Every mutator requires exact request ID, live generation, token digest,
  current epoch and unexpired DB-clock lease. Worker UUID alone has no authority.
- [ ] Reclaim followed by stale heartbeat/mark/requeue/complete/terminalize from
  the old generation returns one-row LOST_FENCE and changes nothing.
- [ ] Epoch advancement is compare-and-swap, refuses MaxInt64, increments once,
  invalidates/clears all old leases atomically and records an audit event.
- [ ] Old tokens from the same worker and correct generation from an old epoch
  remain powerless. Advancing twice with the same expected epoch cannot succeed.
- [ ] Dispatcher cannot execute epoch advance; promotion capability cannot claim
  or mutate. This separation is a later real catalog test, not a pg_temp claim.

**BLOCK:** generation/token/epoch checked outside the mutating statement, any
wrap/reset/reuse, or epoch advancement available through dispatcher capability.

## E. Claim order, SKIP LOCKED and starvation — H1

- [ ] Eligibility is computed from one captured primary DB timestamp, not caller
  time or multiple drifting calls.
- [ ] Exact stable order is next-attempt time, RESOLVING-first on a time tie,
  created time, then request UUID. The SQL and expected rows make this order
  unambiguous.
- [ ] Claim uses a bounded candidate set and locks the same selected rows with
  `FOR UPDATE SKIP LOCKED`; generation/token/state update is atomic with return.
- [ ] LEASED expiry reclaims as LEASED; RESOLVING expiry remains RESOLVING.
- [ ] Multi-session tests hold the oldest row lock, prove another worker skips
  it without treating it as absence, then prove it returns to the front after
  unlock. Single-session pg_temp SQL cannot prove this race.
- [ ] Real candidate indexes support the complete predicate/order. EXPLAIN is
  evidence only with realistic cardinality and must not freeze one incidental
  plan.
- [ ] Poison-row bounded backoff, oldest-ready age metric and halt/alert SLA are
  exercised so continuous contention cannot silently starve old work.

**BLOCK:** unordered LIMIT, order after locking a different set, lock skipping
treated as completion/no durable work, or no production starvation control.

## F. LOST_FENCE and illegal-state semantics — H1

- [ ] Missing request, expired lease, wrong generation, wrong token or stale
  epoch each return exactly one row: echoed request UUID, non-null
  `LOST_FENCE`, and every later field NULL.
- [ ] LOST_FENCE performs no journal/audit/payment mutation and reveals no
  current generation, epoch, state, deadline or token/digest.
- [ ] Successful statuses have their exact operation-specific state and NULL
  patterns. A status legal for one mutator is rejected by every other mutator.
- [ ] Illegal graph transitions, malformed arguments and ledger contradictions
  raise reviewed errors; they do not masquerade as LOST_FENCE.
- [ ] Zero rows, two rows and a LOST_FENCE row containing one non-null trailing
  field are explicit negative fixtures against client parsing.

**BLOCK:** zero-row ambiguity, information-bearing LOST_FENCE, or an illegal
state silently downgraded to lost authority.

## G. Completion and ledger authority — H1

- [ ] Completion locks/rereads the journal and immutable invocation ledger in
  one transaction under owner rights; caller supplies no proof material.
- [ ] COMPLETED is possible only for exact request/limit, six counters,
  ABI/evidence versions, 32-byte effects/proof digests and committed timestamp.
- [ ] A DEFERRABLE binding plus deferred assertion rejects a manufactured,
  partial, orphaned or mismatched completion at commit.
- [ ] Journal completion projection equals the ledger byte-for-byte; journal is
  a cache/index and no payment consumer reads it as payment truth.
- [ ] Missing ledger, ABSENT, invalid proof, mismatched limit/counter/version/
  digest or journal COMPLETE without ledger raises a contract incident and
  leaves no successful transition.
- [ ] Ledger COMMITTED with journal RESOLVING can heal journal completion without
  invoking payment work again.
- [ ] Requeue and terminalize lock/reread ledger absence. Ledger presence raises
  `55000`; it never produces REQUEUED, TERMINALIZED or LOST_FENCE.
- [ ] Completion, ledger write/effects and transition audit have rollback tests
  proving there is no partial success.

**BLOCK:** completion trusts caller/runtime proof, checks ledger before but not
under the final transaction lock, lacks deferred cross-row binding, or can
commit COMPLETE without the authoritative ledger.

## H. Production-candidate evidence required after pg_temp

- [ ] Real package-owned pgx adapters/constructors compile and run against
  PostgreSQL 16. Compile-time assertions cover the internal adapter, while an
  integration test proves both dispatcher and promotion constructors use their
  separately privileged pools. Mocks using the package-private `rows` seam are
  not evidence of runtime callability.
- [ ] Fresh and upgrade PostgreSQL 16 migration tests plus refusal-to-down.
- [ ] Exact `pg_proc` ABI, function owner, SECURITY DEFINER/invoker flags,
  volatility/parallel/leakproof configuration and fixed safe `search_path`.
- [ ] PUBLIC revocation, exact dispatcher/reconciler/promotion grants, relation
  DML/TRUNCATE denial and no dangerous transitive memberships.
- [ ] Real concurrent sessions for enqueue conflict, claim SKIP LOCKED, ABA,
  heartbeat/expiry, epoch promotion and unknown commit recovery.
- [ ] Real resolver/ledger integration and all crash matrix positions.
- [ ] Backup/restore/PITR, replica lag, promotion and old-primary split-brain
  drills with readiness epoch checks.
- [ ] Real server/application log capture proving raw-token absence.
- [ ] Restore validator rejects orphan proof, missing audit, regressed generation
  and COMPLETE/ledger disagreement before workers are enabled.

## Decision rule

The pg_temp baseline is **ACCEPTED AS A MODEL ONLY** when sections A–G pass and
the script explicitly preserves SQL079's production absence. It remains
**BLOCKED FOR IMPLEMENTATION/PRODUCTION** until every applicable item in H is
demonstrated against the exact reviewed migration and runtime hashes.
