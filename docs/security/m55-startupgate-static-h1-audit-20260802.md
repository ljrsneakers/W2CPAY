# M55 startup gate candidate — read-only H1 static audit

Date: 2026-08-02  
Reviewed scope: `internal/m55startupgate/{types.go,gate.go,gate_test.go,gate_integration_test.go}`  
SQL reference: SQL085 SHA-256 `FD2197FBF48FB2F3A1FF3DA27976FBA30D8F0CAE694463D69A8770845E962A32`  
Verdict: **REJECT; do not enter the PG runner yet**

No candidate file was modified by this review.

## P0 findings

### P0-1 — the 13-function predicate cannot describe the real Schema54→55 upgrade

`gate.go:22-36` hashes every function in both `infra` and `payments`, then
requires the same set to have exactly 13 rows and every function to be owned by
`w2cpay_state_owner`, SECURITY DEFINER and parallel unsafe (`gate.go:36`). SQL085
creates fresh toy schemas containing exactly its 13 candidate functions and
assigns all of them that owner (`SQL085:128-140`).

The real migration baseline already defines at least 38 `payments.*` function
creation sites across Schema54, with multiple established owners/flags. Schema55
must preserve those existing functions. Therefore the current probe either:

- always rejects a real upgraded database; or
- requires destructive catalog/ownership normalization outside the reviewed
  Schema55 contract.

The SQL085 disposable runner can pass while proving only a clean-room model,
not upgrade compatibility.

Required correction and tests:

1. Derive an exact production allowlist from a Schema54 database upgraded by the
   proposed Schema55 migration. Do not use `count(*)=13` over whole schemas.
2. Validate each protected regprocedure's individual frozen owner/flags/ABI and
   separately reject unexpected callable M55 helpers/overloads.
3. Run a Schema54→55 upgrade fixture preserving all legacy functions, then prove
   the three non-superuser probes pass without altering their owners/ACLs.
4. Mutate every candidate and protected legacy function individually and prove
   rejection; add an unrelated but legitimate preserved function and prove the
   gate follows the frozen production manifest rather than toy-schema count.

### P0-2 — `SecretProvider` is an executable, self-attesting trust bypass

`types.go:53-56` accepts any caller implementation. `validateInputs` trusts its
self-reported, repeatable `Identity()` (`types.go:201-205`), while `loadSecrets`
accepts the returned slice without copying (`gate.go:189-212`). One provider
object can be placed in multiple slots, return different identities and/or
different secrets per call, mutate the slices concurrently, panic with secret
text, or return an alias to provider-owned reusable memory. Actual-byte equality
detects only equal bytes at the instant of these three sequential loads; it does
not prove provider non-aliasing or immutable credential ownership.

The gate later clears the returned slice (`gate.go:103-107,194-207`) despite no
interface ownership contract, potentially corrupting provider state or racing a
provider. Conversely, conversion to `string` leaves the pgx password resident
for pool lifetime (`gate.go:145`).

Required correction and tests:

1. Replace the open interface with a sealed/gate-owned secret handle/provider
   produced by a reviewed factory, or otherwise make a fresh-owned-buffer and
   immutable provider-identity contract enforceable rather than documentary.
2. Copy returned bytes immediately; define exactly which buffer each side clears.
   Never invoke caller code after configuration validation begins.
3. Reject same provider handle across slots independently of returned identities
   and bytes.
4. Tests: forged/changing Identity, same provider returning three different
   secrets, alternating Load, aliased mutable buffer, concurrent mutation,
   provider panic containing a canary, cancellation and partial-load cleanup.
5. Race and log scans must prove no secret output and no mutation of caller-owned
   buffers.

### P0-3 — environment-derived pgx configuration is not eliminated

`buildConfig` calls `pgxpool.ParseConfig(base)` (`gate.go:138-143`). pgx parsing
starts from library/environment defaults; the code then overwrites several known
fields (`gate.go:145-159`) but cannot prove that service/passfile/environment or
future pgx fields left no residual behavior. This contradicts the frozen typed
ConnectionSpec ruling. Clearing current Fallbacks and common hooks does not make
an environment-derived config gate-owned.

Required correction and tests:

1. Construct the pinned-version config through a reviewed environment-free
   builder/path, or temporarily isolated parsing mechanism with exhaustive exact
   post-build equality to a gate-owned closed configuration. The production
   process environment must not influence any field.
2. Set every `PG*` variable supported by the pinned pgx version (service,
   passfile, password, SSL, target session attrs, options, timeouts, Kerberos and
   fallbacks) to hostile values; resulting config and connection behavior must be
   byte/semantic equivalent to a clean environment.
3. Use malicious service/pass files and prove they are neither opened nor used.
4. Freeze the pgx version and add a compile-time/review tripwire when its config
   surface changes.

### P0-4 — shared mutable CA input permits validation/build TOCTOU

`ConnectionSpec.RootCAs` is a caller-owned pointer (`types.go:43`). The fixtures
themselves reuse one pointer for all three specs (`gate_test.go:40-45` and
`gate_integration_test.go:72-80`). `validSpec` only checks non-nil
(`types.go:211-219`); each pool clones that pointer later and sequentially
(`gate.go:108-118,146`). A concurrent caller mutation can give the three pools
different trust roots or race `CertPool.Clone`. There is no input ownership or
immutability boundary.

Required correction and tests:

1. Accept immutable CA bytes/factory-owned trust handles, validate and deep-copy
   all three before any pool creation; do not retain caller pointers.
2. Reject/normalize shared mutable handles according to the frozen spec.
3. Race a caller mutation during Open and prove it cannot change any constructed
   TLS config; mutate after Open and prove no effect.
4. Test wrong CA, empty CA, wrong server name, IP SAN/DNS SAN mismatch and
   verify-full failure for every pool.

### P0-5 — the probe expands all three capabilities to `public.digest`

The outer statement calls `public.digest` twice and `acl_check` requires each
runtime LOGIN to execute it (`gate.go:22-38`). SQL085 explicitly revokes PUBLIC
then grants `public.digest(bytea,text)` to all three M55 capabilities
(`SQL085:154-155`). The accepted A20829 ruling allowed adding exactly the narrow
identity function; it did not approve a second generic shared function surface.

Required architecture decision before Runner:

- Prefer returning canonical documents and hashing them in Go with SHA-256, with
  strict size bounds and buffer cleanup; or
- separately red-team and freeze the `public.digest` grant as an explicit fourth
  shared surface, including exact overload ACL/default ACL and denial of other
  pgcrypto functions.

Tests must show the gate works with no new generic helper grant if client-side
hashing is chosen, and that document-size exhaustion is bounded.

## P1 findings

### P1-1 — 31-column ABI is positional but lacks a frozen independent parity test

The SELECT at `gate.go:38` returns 31 positional facts and `rows.Scan` at
`gate.go:242` has 31 destinations. SQL085 only builds the canonical digest model;
it does not independently freeze the entire 31-column names/order/OIDs/nullability
as the Go runtime scans them. A fixture self-consistent with the same copied query
can mask drift.

Required tests:

- a SQL catalog description/golden for every outer output OID/order and exactly
  one row;
- Go tests for zero, duplicate, NULL and wrong OID/value in every position;
- an independent normalized comparison proving Go catalog/ACL JSON projections
  are byte-identical to SQL085 canonical projections; and
- size limits before accepting catalog/ACL documents/digests.

### P1-2 — rollback failure is not independently classified or tested

`attest` correctly starts REPEATABLE READ READ ONLY (`gate.go:215-216`) and uses
bounded background rollback (`gate.go:220-230`). But rollback error replaces the
result only when `retErr == nil` (`gate.go:224`); nearly every rollback path
already has a non-nil return error. The rollback failure is consequently ignored.
The call still fails closed, but pool connection health/discard behavior is not
proved.

Required tests: rollback failure after scan/contract/cancel/transport errors,
connection discard, zero acquired-connection leak and redacted error. Decide
whether rollback failure must dominate as transport/cleanup failure, then freeze
that classification.

### P1-3 — reset/reuse semantics have no adversarial coverage

`AfterRelease` deallocates, executes `DISCARD ALL`, then restores settings
(`gate.go:174-184`); `PrepareConn` attests again (`gate.go:167-173`). This is the
right structural direction but current tests only assert callbacks are non-nil
(`gate_test.go:48-63`). The integration test performs no session pollution.

Required live tests dirty: search path, application name, timezone, date style,
encoding where possible, row security, timeouts, prepared statements, temp
objects, LISTEN state, advisory session locks and aborted/open transaction. For
each, prove either complete reset plus fresh attestation or physical connection
destruction. Reset timeout/cancel/server termination must not return a dirty
connection.

### P1-4 — Close and exported repository lifetime need race/liveness evidence

Capabilities return repositories backed by the internal pools
(`types.go:142-175`). `Close` marks the owner closed and then calls three blocking
`pool.Close()` operations without context (`types.go:121-139`). A repository
created just before Close can be returned successfully while Close starts; an
in-flight operation can delay Close. Previously returned repositories are not
logically revoked, only rendered unusable when pool closure completes.

Required tests: concurrent every constructor/operation versus repeated/copy Close
under `-race`; Close with an acquired/blocked connection and a bounded shutdown
policy; after Close returns every old and new repository operation must fail
without reconnecting; zero pool/connection/goroutine leak.

### P1-5 — cohort and callback fault matrix is incomplete

The gate pins three connections, attests twice and stores a cohort pin
(`gate.go:121-135,269-308`), while AfterConnect/PrepareConn enforce expected/pin
(`gate.go:160-173`). Current tests do not exercise failover between collect and
recheck, later physical connection mismatch, mixed DNS answers, PID reuse,
timeline/epoch/catalog drift during callbacks or partial pool creation cleanup.

Required live fault tests at each boundary, plus proof that no partial capability
is returned and all pools close. A later wrong connection must fail readiness,
not merely be retried indefinitely behind a healthy old connection.

### P1-6 — typed capability containment is structural but incompletely proved

The exported capabilities expose only role-specific repository constructors,
and zero-value method calls fail through the nil owner check. This is positive.
However tests cover only dispatcher after Close (`gate_test.go:124-134`), not all
zero values, copied handles, cross-type construction attempts, previously issued
repositories or reflection/formatting secret exposure.

Required compile-time/external-package tests for the complete capability surface,
all zero/copied/closed handles and absence of raw pool/config/DSN access.

## Positive observations (not acceptance)

- Explicit gate-owned TLS config uses roots, server name and TLS >=1.2 and clears
  pgx fallbacks/common hooks (`gate.go:138-159`).
- Attestation is one outer statement inside explicit REPEATABLE READ READ ONLY,
  with exact cardinality, rows close, digest-buffer clearing and bounded rollback
  (`gate.go:215-262`).
- The gate pins distinct backend PIDs, compares initial/recheck cohort evidence
  and atomically returns all three handles only after success
  (`gate.go:121-135,269-308`).
- Errors are generally collapsed to bounded sentinels; current exported handles
  do not expose raw pools.

## Runner decision

**Do not enter the PostgreSQL runner.** P0-1 means a passing SQL085 runner would
validate a fresh 13-function toy schema that is incompatible with the real
Schema54 upgrade surface. P0-2 through P0-5 leave credential, environment, TLS
input and capability-expansion trust boundaries unresolved. Unit/race/vet may be
run for diagnostics, but no PG runner PASS may be treated as acceptance until all
P0 items are revised and the candidate/hash set is frozen again.
