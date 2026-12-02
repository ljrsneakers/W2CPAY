# M55 / M29 V2 DB contract and runtime re-review (2026-08-02)

## Verdict

**HOLD — the runtime must not be wired to a scheduler, worker or production
database role.**  The reviewed implementation does not yet provide a
recoverable invocation identity or a result proof bound to the invocation.
Consequently a process crash or an ambiguous commit can cause an operator to
lose the only lookup key, accept a result belonging to a different invocation,
or replay work without first proving absence.

Reviewed artifacts (SHA-256):

- `internal/paymentreconcilerv2pg/postgres.go`:
  `22D51B2C0AB74DAE71A51406894A1DA5AF1BF9DF20E09252E609A94C764E0512`
- `internal/paymentreconcilerv2pg/postgres_test.go`:
  `33CE276C9D39A9A4BC1DE46F5AD3BEEAC10A94BAB06FCC644D21E2F5CC0AFC0B`
- `docs/security/m55-m29-v2-db-runtime-contract.md`:
  `7963DB56D36154084B66793418A3B3CC44A609E769A0274C626FC7F3FE0C842E`

The Go test suite could not be executed on this host because `go` is not on
`PATH`; this verdict is source review only and is not a test pass.

## H1 findings

### H1-1 — Request ID is generated inside Repository and is lost on restart

`M29V2Reconciler` and `ProcessPaidReconciliationV2` accept only `limit`; the
Repository generates the UUID immediately before the transaction.  Reuse
inside one in-memory retry loop is insufficient.  If the process dies after
the database commits but before the caller receives the result, the new
process has no durable UUID with which to resolve the ledger and will create a
new logical invocation.

This also contradicts the documented public contract, which requires the
caller to pass `requestID`.

**Release gate:** the public method must accept a non-zero caller-generated
`RequestID`; no production path may generate or replace it inside Repository.
The scheduler/outbox must durably record `{request_id, limit, state}` before
calling the Repository and retain it through success, unknown outcome, restart
and manual recovery.  The same ID and limit must be used for every retry.

### H1-2 — A normal Commit returns without resolving the ledger

When `Commit` returns nil, the runtime immediately returns the pre-commit row.
It never obtains the authoritative committed ledger proof.  This bypasses the
specified evidence digest and leaves normal and ambiguous commits with
different acceptance standards.

**Release gate:** after every successful commit, resolve the same request on a
fresh primary connection and return success only for a structurally valid
`COMMITTED` proof bound to the request and pre-commit result.  Resolver timeout,
cancellation, connection failure or `PENDING` must produce a durable
verification-pending/unknown outcome; it must never trigger a fresh request or
be reported as successful reconciliation.  `ABSENT_AFTER_FENCE` after a
reported-success commit is a contract incident, not permission to replay.

### H1-3 — COMMITTED is not bound to limit, pre-commit result or digest

`CommitResolution` contains only status and six counters.  On `COMMITTED`, the
runtime merely validates the counter equations against the local limit and
then returns the resolver counters.  It cannot verify the ledger's bound
limit, 32-byte evidence digest, ABI/evidence version or commit timestamp, and
it does not require exact equality with the result returned before commit.
Thus a resolver bug, wrong-row read, stale ABI or tampered ledger can be
accepted as success as long as six numbers are arithmetically plausible.

**Release gate:** a committed proof must contain at least `request_id`, bound
`request_limit`, all six counters, non-null 32-byte `evidence_digest`, supported
ABI/evidence versions and `committed_at`.  Runtime must compare request ID and
limit exactly, compare all six counters in constant field order to the
pre-commit result, validate the counter bounds without overflowing, validate
digest length/version, and validate or recompute a canonical result/request
digest.  Any mismatch is `ErrInvalidContract` plus a security/health incident;
it must never be converted to retry or success.

### H1-4 — Resolver inherits an already cancelled request context

The ambiguous-commit path calls `resolver.Resolve(ctx, requestID)`.  Commit
ambiguity commonly accompanies deadline expiry or connection loss, so `ctx`
may already be cancelled.  Resolution can therefore be skipped precisely when
it is mandatory.  Cancellation/error is then collapsed to
`ErrCommitOutcomeUnknown`, without a durable recovery handle in the API.

**Release gate:** resolution must use a separately bounded recovery context
derived with cancellation detached (for example `context.WithTimeout(
context.WithoutCancel(ctx), configuredResolveTimeout)`), while still applying a
strict small timeout.  Caller cancellation must stop waiting but must not erase
the durable unresolved invocation.  Resolver cancellation/timeout is exactly
`UNKNOWN`, never `ABSENT_AFTER_FENCE`; only the complete locked primary fence
may prove absence.  A later worker must resume resolution using the persisted
same request ID.

## Mandatory interface shape

The exact names may differ, but the semantics must be equivalent to:

```go
ProcessPaidReconciliationV2(
    ctx context.Context,
    requestID RequestID,
    limit int32,
) (M29V2Result, error)

ResolvePaidReconciliationV2(
    ctx context.Context,
    requestID RequestID,
) (M29V2Resolution, error)
```

`M29V2Resolution` must expose the complete committed proof, not just counters.
The caller must receive the request ID even when an operation is unknown; in
production that ID must already be durable before the call begins.

## Required tests before re-review

1. Kill the process after owner-function execution and after database commit;
   restart and resolve the persisted same UUID without creating a new UUID.
2. Serialization/deadlock retries reuse the same UUID and limit; a different
   limit for that UUID fails closed.
3. A nil Commit is followed by a fresh-primary ledger resolution; success is
   withheld on resolver timeout/cancellation.
4. `COMMITTED` with wrong UUID, wrong limit, any one changed counter, missing or
   non-32-byte digest, unsupported version or mismatched canonical digest fails
   closed and emits an incident.
5. A resolver started after the request context deadline still receives its
   bounded recovery opportunity; timeout remains `UNKNOWN` and is recoverable
   after restart.
6. Only a completed locked primary visibility fence may emit
   `ABSENT_AFTER_FENCE`; replica reads, plain absence, connection errors and
   cancellation cannot.
7. `ABSENT_AFTER_FENCE` replays the same UUID only, within a bounded attempt
   policy.  `COMMITTED`, `PENDING` and `UNKNOWN` never replay owner work.
8. Concurrent duplicate callers with the same UUID/limit obtain the identical
   committed proof and do not process candidates twice.

## Re-review entry criteria

Re-review begins only when the runtime implementation, resolver implementation,
durable scheduler/request journal, database migration and catalog/ACL tests are
all present.  Unit mocks alone cannot release this boundary.  Provide hashes
and runnable evidence for fresh install, upgrade, restart-after-commit and
primary-failover/timeout cases.
