# M55 / M29 V2 locked resolver — final independent acceptance

Date: 2026-08-02  
Verdict: **ACCEPT — unwired locked-resolver foundation only**  
Production activation: **NOT AUTHORIZED**

This report records an independent third-pass review and an actual execution of
the disposable PostgreSQL 16 runner. No candidate Go, SQL, migration, runner or
wiring file was modified by this review.

## Frozen evidence hashes

| Artifact | SHA-256 |
|---|---|
| `tests/sql/084_m55_m29_v2_locked_resolver_fixture.sql` | `3C3319B3D11DC8EA52B64C83D5EF5B3A74BD0204740A97FF207ABBD9566CE134` |
| `internal/paymentreconcilerv2pg/locked_resolver.go` | `BA4C4590CA39D1766BD42C9E5781B59C323E6C6C5249CEF4017F0E3024178BB8` |
| `internal/paymentreconcilerv2pg/locked_resolver_test.go` | `93A60F3720A98BA3FB4907CB46B9BFD7F30C5C1DC3FF6CC84DB166674466719E` |
| `internal/paymentreconcilerv2pg/locked_resolver_integration_test.go` | `9030EAE219548F8DF7F1E2C76DCCA9DB072B5CE58BFCBE9506EDB116C8DFE1CC` |
| `tests/deploy/run_m55_locked_resolver.ps1` | `2FC00C61EA09FBC866A53CA7EF75CFE7884673B5EB025E3C3D132765718120EA` |
| `tests/deploy/run_m55_locked_resolver.sh` | `914C029DBC67C365745AA8F4AA51DF908ED30E875AB9D6EC0BEADF38000968B3` |

Any hash change invalidates this acceptance.

## Actual independent execution

The PowerShell runner was invoked with the exact destructive disposable-container
opt-in. It exited `0` in 77.7 seconds. Evidence observed:

- PostgreSQL fixture guard accepted PostgreSQL 16 and the exact disposable
  database/GUC; SQL084 compiled and printed its smoke PASS marker.
- Exact catalog check accepted the resolver's one UUID input, exact 14 ordered
  table outputs and exact `proallargtypes` OIDs
  (`text,uuid,int4,6*int8,int4,int4,bytea,bytea,timestamptz`).
- Exact proof and signed advisory-key golden checks passed.
- Writer and resolver ran on distinct PostgreSQL backends and the observer was a
  third backend.
- Resolver was database-observed waiting for the same advisory key before the
  writer was released.
- Writer COMMIT produced a valid `COMMITTED` proof through statement 2's fresh
  READ COMMITTED snapshot; writer ROLLBACK produced exact `ABSENT`.
- The one-statement negative control retained stale ABSENT after writer COMMIT,
  while the candidate two-statement protocol then observed COMMITTED.
- Tampered proof, non-null ABSENT field and duplicate-row/cardinality faults were
  rejected as invalid contract.
- A backend blocked on the advisory lock was separately tested for deadline and
  explicit cancellation; both returned the corresponding control outcome and
  the pooled connection was reusable.
- `pg_terminate_backend` against the blocked resolver produced a redacted
  non-contract/UNKNOWN-facing failure. The pool replaced the backend and
  subsequent resolution succeeded.
- Integration test ran with Go race instrumentation and all ten subtests passed
  (`ok ... 1.701s`).

Independent follow-up checks:

- `bash -n tests/deploy/run_m55_locked_resolver.sh`: PASS.
- `go test -race ./internal/paymentreconcilerv2pg -count=1` in the pinned Go
  container: PASS (`ok ... 1.045s`).
- `go vet ./internal/paymentreconcilerv2pg` in the pinned Go container: PASS.
- After the official runner, matching resolver containers: `0`; matching
  resolver networks: `0`.
- One initial independent package-race container exceeded the outer orchestration
  timeout while downloading modules. It was explicitly removed and zero
  matching final-test containers were verified before a clean successful rerun.

## Closure of second-pass H1 findings

### H1-1 scan-time connection failure classification — CLOSED

The frozen resolver now distinguishes context cancellation/deadline, EOF and
unexpected EOF, closed network, retry-safe pgconn failures, `net.Error` and
`PgError` from local scan-shape failures. Transport failures are redacted and do
not become `ErrInvalidContract`; malformed shape remains invalid contract.
Focused tests cover row-stream failure, scan-time `net.ErrClosed`, SQLSTATE
classification and secret-detail redaction. Live backend termination proves the
UNKNOWN-facing path and pool recovery. None of these paths emits ABSENT or
authorizes replay.

### H1-2 runner ownership, cleanup and secret handling — CLOSED

Both runners give the Go test container a unique name and explicitly remove it
before PostgreSQL and network cleanup. PostgreSQL and test DSNs are supplied via
separate temporary env files, overwritten before removal. Captured test output
is checked against the generated password canary before it is printed. Cleanup
then asserts absence of both named containers and the network. Independent
post-run enumeration confirmed zero residue.

## Static protocol and safety findings

1. Resolver uses a separately acquired pool connection and begins an explicit
   `pgx.ReadCommitted` / `pgx.ReadOnly` transaction.
2. Its only business SQL statements are the bound UUID lock helper followed by
   the bound UUID resolver query. Test-only SQL substitution is unexported.
3. It scans exactly 14 destinations, rejects zero/multiple rows, checks row error,
   explicitly closes rows before COMMIT and retains deferred close for failures.
4. COMMITTED binds the request, expected limit, six validated counters, frozen
   ABI/evidence versions, nonzero 32-byte effects digest, proof digest and
   timestamp. The frozen proof is recomputed and constant-time compared.
5. ABSENT binds the request and requires columns 3–14 to be SQL NULL. Unit tests
   mutate every one of those columns.
6. Every non-commit path attempts bounded rollback. Rollback failure replaces a
   prior result with redacted UNKNOWN-facing transport failure. Digest scan
   buffers are cleared on every post-declaration exit; proof owns copies.
7. Errors contain only bounded stage names. Raw PgError, DSN, password and token
   data are not returned or printed by the reviewed paths.

## Zero migration and zero production wiring

- Migration inventory still ends at `000054_v3_funding_evidence_foundation`; no
  Schema55 migration was added.
- Repository-wide non-document search found no production reference to
  `NewLockedResolver`, test constructor, fixture opt-in or fixture schema outside
  the candidate and its SQL084/runner test assets.
- No `cmd`, service registration, Docker Compose, environment template, role
  provisioning, production migration or activation path instantiates this
  adapter.

## Acceptance boundary

The accepted unit is an isolated resolver client and disposable evidence fixture.
This report does **not** accept or authorize:

- Schema55 database migration or role provisioning;
- durable journal dispatcher/recovery service;
- M29 V2 production pool/catalog/ACL/epoch preflight;
- reconciliation cutover or payment-truth changes;
- production configuration, deployment or activation.

Those remain subject to the broader Schema55 production-candidate gates.
