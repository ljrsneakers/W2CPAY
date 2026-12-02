# M55 / M29 V2 locked resolver — second independent red-team review

Date: 2026-08-02  
Reviewed SQL084 SHA-256: `994589E03AB60312CC8E4BD4E12D1F94364F61E1C215CA9DFB8156816B80DFCD`  
Status: **REJECT pending candidate freeze and closure of H1 findings**

This is a static second-pass review. No candidate Go, SQL, runner, migration or
wiring file was modified by this review.

## H1-1 — connection loss during `Scan` is classified as invalid contract

`LockedResolver.Resolve` sends every non-context `rs.Scan` error to
`resolverContractFailure`, which returns `ErrInvalidContract`. PostgreSQL/pgx
does not guarantee that all transport and protocol read failures surface only
from `Query`, `Next` or `Rows.Err`; a connection failure can be observed while
decoding/scanning the current row. Such a failure is an indeterminate resolver
transport outcome, not proof that the database returned malformed evidence.

Impact: transport uncertainty can be reported as contract corruption. This
breaks the frozen separation among `ABSENT`, invalid contract and `UNKNOWN` and
can invoke the wrong quarantine/incident policy.

Required closure:

- classify scan-time cancellation/deadline/connection/protocol transport as
  UNKNOWN-facing transport failure while retaining type/OID/null/decode shape
  violations as invalid contract;
- add a deterministic connection-loss-during-row-read/scan test and prove it
  never becomes `ABSENT`, `COMMITTED` or replay authorization;
- prove the failed connection is discarded and the pool has no acquired-conn or
  goroutine leak.

## H1-2 — runner cleanup does not own the Go test container

Both runners start the Go integration test using anonymous `docker run --rm`.
Their cleanup handlers name and delete only the PostgreSQL container and
network. If the runner or Docker client is interrupted while the test container
continues, that container can retain the network and the password-bearing DSN
environment. Network removal can fail and the disposable secret can remain in
container metadata until that process exits.

Required closure:

- give the Go test container a unique validated name and explicitly remove it
  before the PostgreSQL container/network in every trap/finally path;
- pass the test DSN through a restrictive temporary env file (or an equivalently
  reviewed mechanism), erase/remove it, and never print it;
- add an interruption/failed-test cleanup assertion proving zero matching
  containers and networks and a canary secret scan of captured output.

## Evidence gaps that still block final acceptance

1. No connection-loss test at query/row-read/scan/commit boundaries.
2. `cancelNow` cancels before invocation and can stop at pool acquisition; it
   does not prove cancellation of a backend blocked on the advisory lock.
3. Rollback failure is unit-tested but not shown against a disposable live
   backend/session lifecycle.
4. Pool statistics cover acquired connections, but there is no bounded
   goroutine-leak evidence under repeated timeout/cancel/connection loss.
5. No runner interruption cleanup transcript or secret-canary output scan.
6. Final changed-file/hash manifest and explicit zero-wiring/zero-migration diff
   evidence must be captured only after candidate freeze.

## Positive static observations (not acceptance)

- SQL084 freezes the exact 14-column ABI and expected OID arrays.
- Candidate uses a separately acquired pooled connection, explicit READ
  COMMITTED READ ONLY transaction, lock statement followed by resolve statement,
  exact 14-destination scan and cardinality validation.
- Rows are explicitly closed before commit and scanned digest buffers are
  cleared on exit.
- Current search found no production constructor/wiring or migration reference
  to `NewLockedResolver`; test-only fixture injection remains isolated.

These observations do not override either H1 finding or the missing live
evidence. Final verdict remains **REJECT** until a frozen candidate is rerun and
independently reviewed.
