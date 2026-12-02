# M55 startup gate — post-fix static re-review

Date: 2026-08-02  
Mode: read-only; PostgreSQL runner not executed  
Disposition: **REJECT — foundation still has open H1 items; no production ACCEPT**

## Initial snapshot

| Artifact | Initial SHA-256 |
|---|---|
| `internal/m55startupgate/types.go` | `69C7C916894AFAB17185FDAADEDA746C1AC1077CB74DBDFA1A691716A8F63BDE` |
| `internal/m55startupgate/gate.go` | `2B18F6A30046BD63010CD810375DDFA06CC69A04FF7294327788D3B843EF7F84` |
| `internal/m55startupgate/gate_test.go` | `535139F8589224915F8EB6A9397FD45ED8D9668727F8726A0A11EEA934296902` |
| `internal/m55startupgate/gate_integration_test.go` | `BBC8088204BCF3D9E810867A00796084851B2B38656F0FFDD5EB8D864CA99119` |
| `tests/sql/085_m55_three_pool_startup_gate_fixture.sql` | `C11B23811C7DB83B4FF93858CB557EAAC7E70721AFAC3C9AC6F94FAAD83F24E3` |
| `go.mod` | `F187D0B4017D1E4B046CA20F225C8D9FE8D5C6CAF987A946474D1BD09E08867D` |
| `go.sum` | `7E37FEC976DBCDCD312AD229FB8249814A82A6FFAE7B3861AC31C5CA546E5004` |

`go.mod` pins `github.com/jackc/pgx/v5 v5.7.6`.

## Prior P0 closure matrix

### Prior P0-1: clean-room 13-function assumption — **CLEARED statically**

`gate.go:27-45` now builds an exact 12-regprocedure manifest and hashes only
those targets plus four target relations. It separately rejects same-name
overloads and any non-target function executable by the session. SQL085's
canonical projection (`SQL085:286-379`) uses the same exact manifest and
explicitly states that Schema54 legacy hashes remain a separate upgrade gate.
It no longer imposes the disposable schema's total function count on a populated
deployment.

Still required before later acceptance: automated normalized Go/SQL projection
parity and a real Schema54→55 upgrade fixture; this does not reopen the original
specific count defect.

### Prior P0-2: forgeable SecretProvider/alias — **CLEARED statically**

The open interface has been replaced by `*SecretLease` with an unexported state
and gate factory (`types.go:53-80`). Construction copies caller bytes; `take` is
single-use and transfers the owned slice. Direct pointer reuse is rejected
(`types.go:237-243`); copied wrappers sharing state fail on the second `take`;
distinct leases containing equal bytes are constant-time rejected
(`gate.go:221-244`). Buffers are cleared on all shown Open paths.

Tests should still freeze copied-wrapper, concurrent take/Open, retry-after-
failure semantics and caller-buffer non-mutation, but arbitrary executable
provider code is gone.

### Prior P0-3: environment-derived pgx config — **OPEN H1**

`Open` rejects a hard-coded list of PG variables (`gate.go:86-89,212-219`) but
`buildConfig` still calls environment-aware `pgxpool.ParseConfig`
(`gate.go:146-153`). Two blockers remain:

1. check-then-parse is a process-global TOCTOU: another goroutine can call
   `os.Setenv` after `postgresEnvironmentPresent` and before any of the three
   sequential ParseConfig calls; and
2. a handwritten denylist cannot prove coverage of every v5.7.6/future
   environment/service/config input.

The gate must use an environment-free owned builder/parser or a pgx API with an
explicit empty environment/service source. A global environment check is not an
adequate security boundary. Mandatory tests must change every supported PG
variable concurrently at each of the three build points and prove invariant
config/behavior without relying on test-process serialization.

### Prior P0-4: mutable caller CertPool — **CLEARED statically**

`NewTrustBundlePEM` copies/clears input PEM, constructs a private CertPool and
returns a type whose roots are not externally accessible (`types.go:82-92`).
`buildConfig` clones that private pool per connection (`gate.go:159`). Sharing
the immutable TrustBundle is no longer caller-mutable CertPool aliasing.

### Prior P0-5: generic `public.digest` grant — **CLEARED statically**

The probe and SQL085 now use core `pg_catalog.sha256`; no `public.digest` call or
three-capability grant remains. This closes the previously unapproved generic
pgcrypto surface.

## Additional requested review

### H1-6: BuildContextWatcher package ownership — **CLEARED after final reread**

The candidate changed during review. The frozen reread shows an explicit
package-owned builder returning
`DeadlineContextWatcherHandler{Conn: pgConn.Conn(), DeadlineDelay: 0}`
(`gate.go:159-163`), rather than retaining the parser default. It explicitly
forbids `CancelRequestContextWatcherHandler`: PostgreSQL CancelRequest would open
a second non-TLS socket carrying backend PID and secret key. Static ownership
and the TLS-only cancellation design are now clear. Runtime cancellation/deadline
behavior still requires later evidence, but this specific defect is closed.

### H1-7: no pgx v5.7.6 complete config field-shape golden — **OPEN**

The only config test checks a small subset (`gate_test.go:36-50`). It does not
reflect/freeze every exported `pgxpool.Config`, `pgx.ConnConfig` and embedded
`pgconn.Config` field or prove each value/function is gate-owned. Fields such as
context watcher, frontend builder, lookup/dial functions, error handler,
SSL negotiation, Kerberos fields and query/cache behavior were added manually
in `gate.go:154-180`, but no golden fails when the dependency surface changes.

Required test: exact v5.7.6 reflected field-name/type manifest and an exhaustive
post-build classification of every field as frozen scalar, immutable copied
data, gate-owned callback or explicitly reviewed pgx-owned primitive. A pgx
upgrade must fail this golden before compilation/runtime acceptance.

### H1-8: gate-owned total startup timeout — **PARTIALLY CLEARED / OPEN H1**

The final snapshot derives a 30-second gate-owned context and respects an earlier
caller deadline (`gate.go:90-95`), so normal startup work is capped. However,
failure cleanup and public Close still call context-free `pool.Close()`
(`gate.go:103-110`, `types.go:157-175`). Thus the full Open call, including
cleanup, is not yet proven to obey the total wall-clock bound.

Required revision: derive a gate-owned maximum total deadline capped by a frozen
constant (while respecting an earlier caller deadline), and separately bound
cleanup. Tests must stall DNS, dial, TLS, AfterConnect, Acquire, facts query,
recheck and partial-pool close at each position and prove the total wall-clock
bound, no partial capability and zero connection/goroutine leak.

### H1-9: host canonicalization **CLEARED**; resolver ownership **OPEN H1**

The final `validHost` requires exact `net.ParseIP(...).String()` for IP literals
and lower-case canonical DNS syntax (`types.go:282-299`), and TLS name remains
exactly bound to that host. This closes the textual canonicalization defect.
`buildConfig` still binds `net.DefaultResolver.LookupHost` (`gate.go:166-168`);
`net.DefaultResolver` is a mutable process-global resolver, not gate-owned.

Required revision: normalize DNS to a frozen lower-case ASCII form and IP with
`netip.ParseAddr(...).Unmap().String()`, reject noncanonical input (including
ambiguous trailing-dot/IPv4 forms), bind TLS name to the canonical value, and use
a private reviewed resolver/dial policy. Tests cover uppercase, trailing dot,
IPv4 leading zeros, IPv4-mapped IPv6, bracketed IPv6, Unicode/IDNA, whitespace,
DNS answer changes and mutation/replacement of `net.DefaultResolver`.

### H1-10: Close/repository race and bounded liveness — **OPEN**

`pool()` returns a raw pool pointer after releasing the owner read lock
(`types.go:120-130`); a repository constructor can race with Close between that
return and repository construction (`types.go:157-175,178-212`). Previously
issued repositories outlive the capability handle and rely solely on eventual
pool closure. `Close` calls three blocking `pool.Close()` operations with no
deadline. Current tests only close an empty owner twice and check dispatcher
construction (`gate_test.go:112-123`).

Required tests/revision:

- all constructors and real repository operations racing Close under `-race`;
- repository obtained immediately before Close, in-flight/acquired connection,
  blocked operation and copied Capabilities/typed handles;
- bounded shutdown or an explicit lifecycle contract that prevents indefinite
  Close while guaranteeing no operation/reconnect after Close returns; and
- all three pools/old repositories/zero-value handles show no escape or leak.

### P1-11: integration diagnostic raw PgError message — **CLEARED after frozen reread**

The frozen integration helper now returns only `PgError.Code` or the bounded
`non-pg` class (`gate_integration_test.go:95-100`). Raw `Message` is no longer
included. A canary output scan remains desirable runtime evidence.

### P1-12: 31-column facts ABI still lacks an independent exact golden — **OPEN**

The runtime still scans 31 positional fields (`gate.go:25-46,274`). SQL085
freezes the digest projection but not a separately asserted 31-output
name/order/OID/nullability contract. Add an independent PG16 description/golden,
zero/duplicate/NULL/wrong-OID tests for every position and exact normalized
SQL085/runtime projection parity.

## Status summary

| Item | Status |
|---|---|
| Prior P0-1 exact production target manifest | CLEARED statically |
| Prior P0-2 SecretProvider/alias | CLEARED statically |
| Prior P0-3 environment-free config | **OPEN H1** |
| Prior P0-4 caller-mutable CertPool | CLEARED statically |
| Prior P0-5 `public.digest` expansion | CLEARED statically |
| BuildContextWatcher ownership | CLEARED statically after reread |
| pgx v5.7.6 full field-shape golden | **OPEN H1** |
| gate-owned total timeout | PARTIAL; cleanup remains **OPEN H1** |
| host canonicalization | CLEARED statically after reread |
| private resolver ownership | **OPEN H1** |
| Close/repository race/liveness | **OPEN H1** |
| raw diagnostic message | CLEARED statically after frozen reread |
| independent 31-column golden | OPEN P1 |

The post-fix candidate is materially improved, but it remains an unwired rejected
foundation. No PostgreSQL runner or production acceptance is authorized by this
review.

## Final frozen reread snapshot

The implementation changed twice during this review. After the runtime owner
declared freeze, all changed files were read again. These hashes supersede all
earlier entries:

| Artifact | Final SHA-256 |
|---|---|
| `internal/m55startupgate/types.go` | `4555BA2D61BBAAEB480C3391E1D4B5EBB7E1AD2E61877F6BC120E890FF217516` |
| `internal/m55startupgate/gate.go` | `578B211A8F53325D294A97C7EB00F2FD01DB618ED4A2C5B2E0CC534A25AB9417` |
| `internal/m55startupgate/gate_test.go` | `C80E8AD9146553BA0CC2958E42CE03A526D6CE94CEB801CA60CEB287A7333B8B` |
| `internal/m55startupgate/gate_integration_test.go` | `559E5DE9B401843C106D13D3844FDC993102AEB73ED32B84C670634E8F147E9F` |
| `tests/sql/085_m55_three_pool_startup_gate_fixture.sql` | `C11B23811C7DB83B4FF93858CB557EAAC7E70721AFAC3C9AC6F94FAAD83F24E3` |
| `go.mod` | `F187D0B4017D1E4B046CA20F225C8D9FE8D5C6CAF987A946474D1BD09E08867D` |
| `go.sum` | `7E37FEC976DBCDCD312AD229FB8249814A82A6FFAE7B3861AC31C5CA546E5004` |

The frozen `factsSQL` also replaced eager `regclass` casts for target relations
with an exact namespace/name join manifest (`gate.go:31-32`). A missing target
now produces divergent canonical relation/column/security evidence and therefore
fails the externally pinned ACL digest without turning query parsing into the
policy oracle. The runtime and SQL085 canonical target set remain aligned by
name; independent projection parity remains required under P1-12.

## Frozen foundation verdict

**REJECT — not yet an accepted unwired foundation.** The five original P0s are
now four statically cleared and one still open (`ParseConfig` environment TOCTOU).
Additional H1 blockers remain: incomplete full pgx/pgxpool config-shape ownership,
total timeout not covering blocking pool cleanup, mutable global DNS resolver,
and Close/repository race/liveness. No PostgreSQL run was performed, and no
production acceptance, migration, wiring or activation is granted.
