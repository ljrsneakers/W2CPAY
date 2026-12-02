# M55 / M29 V2 locked resolver independent red-team gate

Date: 2026-08-02  
Scope: candidate locked resolver only; no production wiring, migration, role provisioning or activation  
Disposition until every mandatory item has reproducible evidence: **REJECT**

This checklist freezes the minimum evidence needed to accept an **unwired** Go
adapter for `payments.resolve_paid_reconciliation_v2(uuid)`. Acceptance of this
substage does not establish Schema 55 readiness or authorize production use.

## 1. Transaction and connection protocol — H1

- [ ] One attempt acquires a fresh connection from the dedicated reconciler
  pool. It is not the writer connection/backend and cannot inherit its snapshot.
- [ ] Live PostgreSQL evidence proves writer and resolver use different
  `pg_backend_pid()` values on the same primary/database/epoch.
- [ ] Transaction is exactly `READ COMMITTED READ ONLY`; replica/recovery,
  read-write, `REPEATABLE READ`, `SERIALIZABLE`, wrong identity or capability
  fail closed.
- [ ] Exactly two SQL statements execute, ordered as: frozen lock helper, then
  frozen resolver function. Transaction-control commands do not count. No CTE,
  semicolon batch, pre/post-read, combined call, retry query or unlocked fallback.
- [ ] Both statements use bound typed UUID parameters.
- [ ] Helper and writer acquire the same exact transaction advisory key for one
  request UUID; a different UUID does not contend.
- [ ] Direct resolver invocation without the already-held exact key fails with
  frozen SQLSTATE `55000`, never `ABSENT`.

## 2. Blocking and fresh-snapshot proof — H1

Tests use two real concurrent backends, database-observable synchronization
(sleep is not the correctness condition), and a bounded external timeout.

- [ ] Writer holds the request lock and uncommitted ledger result. Resolver
  statement 1 is observed blocked on that key; statement 2 has not run early.
- [ ] Writer **COMMIT** releases the lock; statement 2 receives a fresh READ
  COMMITTED snapshot and returns exactly one valid `COMMITTED` ledger row.
- [ ] Writer **ROLLBACK** releases the lock; statement 2 receives a fresh
  snapshot and returns exactly one valid `ABSENT` row.
- [ ] A one-statement lock-and-read negative control is rejected or demonstrates
  the stale statement-snapshot hazard; it is never accepted as equivalent.
- [ ] Resolver transaction commits only after complete validation. Query, scan,
  cardinality, semantic and proof failures roll back.

## 3. Exact 14-column ABI and cardinality — H1

The exact ordered result is:

1. `resolution_status text`
2. `request_id uuid`
3. `request_limit integer`
4. `examined bigint`
5. `reconciled bigint`
6. `escalated bigint`
7. `appended bigint`
8. `incidents bigint`
9. `skipped bigint`
10. `abi_version integer`
11. `evidence_version integer`
12. `effects_digest bytea`
13. `proof_digest bytea`
14. `committed_at timestamptz`

- [ ] SQL and scan use these exact 14 columns in this order. Catalog/OID evidence
  rejects implicit text coercion and extra, dropped or reordered columns.
- [ ] Exactly one row is required. Zero/multiple rows, unread trailing results
  or scan misuse are invalid contract, not `ABSENT` or replay authorization.
- [ ] `COMMITTED`: all fields after status are non-null; UUID equals input;
  limit equals expected command limit; versions equal frozen supported values;
  both digests are nonzero exact 32-byte values; timestamp is valid; all six
  counters are nonnegative, individually limit-bounded and satisfy all frozen
  partition identities without overflow.
- [ ] `ABSENT`: UUID equals input and columns 3–14 are SQL NULL. Zero values,
  empty slices and epoch timestamps cannot masquerade as NULL.
- [ ] Unknown/case/space status, malformed nulls, wrong UUID/limit, counter
  violation, unsupported version, bad digest or timestamp is `INVALID_CONTRACT`
  (or equivalent quarantine), never ABSENT, UNKNOWN, success or replay.

## 4. Proof binding — H1

- [ ] Go recomputes the digest with the exact frozen domain plus terminal NUL,
  field order and four-byte network-order length prefixes.
- [ ] Digest binds request UUID, expected limit, six counters, ABI/evidence
  versions and exact effects digest; comparison is constant-time.
- [ ] One SQL/Go golden vector passes; mutation of every bound field individually
  fails. Digest slices have safe ownership/lifetime.
- [ ] A valid proof establishes only the ledger result; it is not raw chain
  evidence and never creates payment truth.

## 5. Outcome and replay boundary — H1

- [ ] Database returns only valid `COMMITTED` or fenced `ABSENT`; `UNKNOWN` is a
  Go transport/control outcome only.
- [ ] Timeout, deadline/cancel, pool failure, connection loss, server death,
  ambiguous resolver COMMIT, rollback failure or unreadable response are
  `UNKNOWN`, never ABSENT, success or replay permission.
- [ ] Malformed output is `INVALID_CONTRACT`, distinct from ABSENT/UNKNOWN; it
  fails closed and cannot replay owner work.
- [ ] Only fenced ABSENT after ambiguous writer COMMIT may authorize bounded
  replay with the same UUID and limit. Fresh UUID is forbidden.
- [ ] COMMITTED never replays. Acknowledged writer COMMIT followed by ABSENT is
  a contract incident and never replay authorization.
- [ ] Resolution has an independent finite context so caller cancellation does
  not abandon proof but cannot block indefinitely.

## 6. Error, log and resource safety — H1

- [ ] Errors are typed/bounded. No raw DB error, SQL, DSN, password, connection
  string, authorization data or raw journal token reaches API/log/metrics.
- [ ] Logs use allowlisted fields; metrics use bounded labels and exclude UUID,
  error text, DSN, digest and token labels.
- [ ] Canary DSN/token values injected into every failure path are absent from
  stdout, stderr, captured logs and test artifacts.
- [ ] Success, ABSENT, malformed, timeout, cancel, scan/connection/rollback
  failures leak no transaction, connection or goroutine; reused sessions cleanly
  satisfy the next request. Race and repeated-concurrency tests pass.

## 7. Zero wiring and zero migration — H1

- [ ] Diff proves no migrations, SQL functions, role provisioning, `cmd/`,
  Compose/Docker, service registration, production constructor, feature flag,
  environment template or deployment/runbook change.
- [ ] No production path imports/instantiates the adapter; there is no init/global
  registration or hidden fallback. Construction remains isolated/injectable.
- [ ] Existing V1/V2 runtime tests pass unchanged. Acceptance is foundation-only.

## Required evidence bundle

1. Exact changed-file list and SHA-256 hashes.
2. Unit evidence for every 14-column/null/cardinality/proof mutation.
3. PostgreSQL 16 COMMIT/ROLLBACK transcripts with backend IDs, lock wait,
   isolation/read-only state and final result, without secrets.
4. One-statement negative-control evidence.
5. Timeout/cancel/connection-loss/rollback-failure UNKNOWN evidence.
6. Malformed-output invalid-contract and zero-replay evidence.
7. Leak scan, race test and relevant regressions.
8. Diff-based zero-wiring/zero-migration attestation.

## Decision rule

Any unchecked H1 is rejection. Passing all items permits only:

> **ACCEPT — unwired locked-resolver foundation**

It does not approve Schema 55 migration, roles, journal dispatcher, payment
reconciliation cutover, production configuration or activation.
