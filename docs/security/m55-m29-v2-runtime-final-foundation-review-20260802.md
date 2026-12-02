# M55 / M29 V2 runtime final foundation review (2026-08-02)

## Verdict

**HOLD — not an acceptable production foundation yet.**

Reviewed exact artifacts:

- `internal/paymentreconcilerv2pg/postgres.go` SHA-256
  `B6169B13D3EA27479FE2CFD08A6B580B3C0BDC7262B1FD79D2A9FC2135F0B863`
- `internal/paymentreconcilerv2pg/postgres_test.go` SHA-256
  `8F9BD15DBA7D2FA90AACBF094504AA88387DD69814E3D1DCBBC9EA675A3AE1CD`

The changes correctly move RequestID ownership to the caller, detach the
resolver timeout from caller cancellation, require resolution after a nil
Commit, and compare the returned counters and limit.  Three release blockers
remain.

## H1-1: nil Commit plus ABSENT must never replay

The implementation sends both known-success and ambiguous commits through the
same resolver switch.  `M29V2Absent` retries regardless of `commitErr`.

If `Commit` returned nil, PostgreSQL has positively acknowledged the
transaction.  The invocation ledger is required to be inserted atomically in
that transaction.  A correctly fenced primary resolver therefore cannot
legitimately return ABSENT.  ABSENT here proves a broken resolver/fence,
non-atomic owner function, missing ledger row, wrong database/primary, or
protocol corruption.  Replaying hides the incident and can process new work
under an invocation already acknowledged as committed.

**Gate:** retain whether commit outcome was known successful.  For a nil
Commit, only an exact COMMITTED proof can succeed; ABSENT must return
`ErrInvalidContract`, emit a high-severity incident and make readiness
unhealthy.  Only an ambiguous non-serialization Commit error followed by a
complete locked-primary fence proving ABSENT may replay the same RequestID and
limit.  Add a test asserting nil Commit + ABSENT performs one Begin only.

## H1-2: RequestID PostgreSQL encoding is not established

`RequestID` is a custom named `[16]byte` and is passed directly as the `$1`
parameter of `$1::uuid`.  Mock tests only compare the Go value; they do not
exercise pgx's UUID codec.  A SQL cast does not create a client-side encode
plan.  Without an explicit supported UUID representation/valuer or a real pgx
integration test, production may fail before invoking the function.

**Gate:** use an explicitly pgx-supported UUID value (`pgtype.UUID` or another
type proven to implement the required pgx UUID interface), or pass a canonical
UUID string produced by reviewed formatting.  Add a PostgreSQL 16 integration
test through a real `pgxpool.Pool` that executes the exact parameterized
function call and proves byte-for-byte UUID round trip.  Include invalid/zero
UUID rejection.  Unit mocks and compilation are not sufficient evidence.

## H1-3: proof binding is incomplete

The proof contains limit, counters, digest and committed time.  Runtime checks
limit and exact counters, but the proof does not return RequestID or
ABI/evidence versions, and the digest check only rejects the all-zero value.
Any arbitrary non-zero 32 bytes pass.  Consequently the runtime does not prove
that the digest is the canonical commitment to this RequestID, limit, counters
and evidence under the expected protocol version.

**Gate:** resolver proof must carry and runtime must exactly validate
RequestID, limit, six counters, supported ABI version, supported evidence
format version, non-zero committed timestamp and canonical 32-byte digest.
Either recompute the specified canonical digest from all required inputs and
constant-time compare it, or validate a separately specified signed/database
attested commitment whose security is equivalent.  A mismatched request,
version, result or digest is `ErrInvalidContract` and is never retryable.
Tests must mutate every bound field and every digest byte independently.

## Foundation acceptance conditions

Foundation status may change to conditional PASS only after all three gates
are implemented and the following evidence is supplied:

1. `go test` and `go vet` for the package at the reviewed hashes.
2. Real PostgreSQL 16 UUID encoding/round-trip integration test.
3. Nil Commit + ABSENT fail-closed/no-replay test.
4. Ambiguous Commit + fenced ABSENT same-ID bounded replay test.
5. Full proof-field and canonical-digest mutation tests.
6. Resolver implementation and DB migration/catalog/ACL tests, not runtime
   mocks alone.
