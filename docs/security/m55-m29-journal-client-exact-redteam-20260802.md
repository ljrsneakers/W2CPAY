# M55 / M29 journal client exact red-team review (2026-08-02)

## Verdict

**BLOCK — not yet acceptable even as an unwired foundation.**

Reviewed exact artifacts:

- `internal/paymentreconcilerjournalpg/postgres.go` SHA-256
  `E0537C56ABFA0DB6955B560880D1A420B5014E6AF1E6ADEF90D54B58C47204EE`
- `internal/paymentreconcilerjournalpg/postgres_test.go` SHA-256
  `30D02B27FA3096EAC568475CC15712DF18C1429C2D275437FF9B638753CD0CAF`
- `docs/security/m55-m29-v2-durable-caller-journal-contract.md` SHA-256
  `3AAF67B0C27D9C6D4BE6ED03D6D4A7F09A374E87455AD4DEED20ACF71427265F`

No migration was modified by this review.

## Blocking findings

### H1 — promotion epoch capability is mixed into the dispatcher Repository

The same `Repository` and injected `database` expose enqueue, claim, every
lease mutation **and** `AdvancePrimaryEpoch`.  The frozen contract requires
epoch advancement to be separately controlled and never available to a runtime
worker.  A shared client surface makes a wrong pool/role configuration or a
future interface grant sufficient to invalidate every worker lease.

**Gate:** remove epoch advancement from the dispatcher Repository/interface.
Place it in a distinct promotion/failover Repository constructed from a
distinct database capability and provisioned role.  Dispatcher catalog tests
must prove it lacks EXECUTE; promotion tests must prove it lacks claim and
ordinary mutation APIs.  Do not rely only on the server eventually returning
permission denied.

### H1 — epoch arithmetic can overflow

`AdvancePrimaryEpoch` accepts `math.MaxInt64` and validates the result using
`expected+1`.  Go wraps that expression to `MinInt64`, so a malicious/broken
result with a negative epoch can satisfy the comparison even though the DB
contract requires overflow refusal and positive monotonic epochs.

**Gate:** reject `expected >= math.MaxInt64`; require previous and returned
epochs positive, returned epoch greater than previous, and only then compare
against the safely computed increment.  Add boundary tests for MaxInt64,
MaxInt64-1, zero and negative returned values.

### H1 — raw lease credentials are easy to leak and cannot be lifecycle-erased

`LeaseToken` is an exported array carried in exported `Claim` and `Fence`
values.  Default formatting and JSON serialization can expose all 32 bytes.
Value copying produces uncontrolled token copies.  Mutators pass a slice over a
Fence copy to the database and return raw database errors; the implementation
has no explicit redaction/zeroization lifecycle.

**Gate:** expose an opaque credential that redacts `String`, `GoString`, JSON
and text serialization.  Logs/errors must never include it.  Use a short-lived
parameter copy, wipe it after `Query` returns, and provide an explicit
best-effort destroy operation for the caller-owned credential while documenting
Go's copy/GC limitations.  Avoid APIs that encourage Fence value copies.  Tests
must cover `%v`, `%+v`, `%#v`, JSON, error wrapping and post-call parameter
retention.  A database error must remain classifiable without echoing bind
values.

### H1 — nil and context handling can panic instead of failing closed

`New` detects only a literally nil interface, not a typed-nil database. Public
methods do not reject nil contexts, and a nil Repository receiver dereferences
immediately.  These paths can panic a dispatcher or enter driver-specific
undefined behavior.

**Gate:** reject typed nil dependencies, nil contexts and nil/invalid receiver
state in every public method before any query. Tests must assert zero database
calls and no panic for each path.

### Contract gap — enqueue state/status correlation

Enqueue accepts any valid journal state with `ENQUEUED`.  A newly inserted row
must be `PENDING`; accepting `ENQUEUED/COMPLETED`, for example, hides a broken
owner function.  `REPLAY` may return the immutable existing valid state.

**Gate:** enforce `ENQUEUED => PENDING` and test every invalid combination.

### Contract gap — claim ordering is not checked

The client correctly accepts zero through `batch` rows, rejects duplicates and
rejects a row beyond batch.  It does not reject an obviously decreasing
`next_attempt_at` order or enforce the RESOLVING tie preference.  The full
`(next_attempt_at, created_at, request_id)` order cannot be reconstructed from
the frozen claim ABI because `created_at` is not returned.

**Gate:** validate every ordering property visible in the result, including
nondecreasing next-attempt time and applicable tie rules.  Prove the complete
order, stable UUID tie-break, index use, SKIP LOCKED behavior and starvation
handling in real SQL concurrency tests.  Do not change the frozen ABI merely to
duplicate a database invariant in this client without a new contract review.

## Findings that pass source review

- Lease duration is bounded and restricted to exact PostgreSQL microsecond
  precision; the five-minute maximum makes microsecond conversion safe.
- Claim validates UUIDs, limits, owner echo, states, positive generation/epoch,
  exact nonzero 32-byte token, timestamps, positive attempts, duplicate IDs and
  maximum row cardinality. Zero rows correctly means no work.
- LOST_FENCE requires all later fields null. Successful mutation statuses are
  operation-allowlisted and their state/timestamp null patterns are checked.
- Complete takes no caller-supplied proof, preserving the requirement that the
  database reread authoritative ledger evidence.
- Mutators supply UUID, generation, token and epoch; worker UUID is not used as
  mutation authorization.

## Re-review threshold

Re-review requires fixes and negative tests for every blocker above. Unwired
foundation acceptance still does not authorize production use: owner
functions, relation constraints, SECURITY DEFINER/catalog ACL tests, real
PostgreSQL 16 ABI tests, multi-worker fencing, resolver integration,
restart/failover/restore drills and durable scheduler wiring remain separate
production gates.
