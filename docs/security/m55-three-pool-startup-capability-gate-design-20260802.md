# M55 three-pool startup capability gate design

Status: **unwired design candidate**. This package does not authorize Schema
55, credentials, grants, migration or runtime activation.

## Boundary and objective

The gate accepts one sanitized `ConfigTemplate` plus three purpose-specific
typed `ConnectionSpec` values and constructs each effective `pgxpool.Config`
internally. No deployment DSN, service file, passfile,
fallback list or caller networking callback enters the boundary. It installs
the reviewed lifecycle callbacks and creates pools for dispatcher, reconciler
and primary promoter. It fails closed unless three independently
acquired PostgreSQL sessions prove the frozen M55 identity, membership,
catalog, ACL, primary and epoch contract. Typed handles are returned only after
all three probes and the cross-pool comparison complete.

The package does not parse DSNs, create LOGINs, grant roles or wire a process.
The caller supplies a parsed CA-only `TrustBundle` and three single-use
`SecretLease` values. The gate constructs `verify-full` TLS configuration,
network callbacks, exact startup settings and pool callbacks itself.

## Pool ownership decision

The earlier API accepting three prebuilt `*pgxpool.Pool` values is rejected.
`pgxpool.Pool` does not provide an attested description of the callbacks that
created it. A gate cannot install or prove `AfterConnect`, `BeforeAcquire` and
`AfterRelease` on an already-created pool, so a successful startup probe could
be followed by an unprobed or dirty physical connection.

Two API shapes were compared:

| API | Benefit | Blocking weakness |
|---|---|---|
| A. Gate accepts and owns three typed `ConnectionSpec` values | It constructs configs, installs mandatory callbacks before pool creation, creates every physical connection itself and owns shutdown | It deliberately excludes dynamic credential providers in V1 |
| B. Gate accepts an opaque audited `PoolBinding` | It could support an external pool factory | Without a separate trusted constructor or cryptographic attestation, callback proof is forgeable and merely moves the same problem |

**Decision: API A with typed connection inputs and one provenance seed.** pgx
requires private parser provenance markers before `NewWithConfig`. The caller
therefore parses the exported, credential-free `ParserSeedDSN` exactly once and
passes it to `NewConfigTemplate`. The constructor rejects every other
`ConnString`, immediately copies the config and sanitizes every public pgconn,
pgx and pgxpool field, including password, endpoint, TLS, runtime parameters
and callbacks. The retained private connString is consequently the exact public
seed, never a real DSN, password or service path. A future provider-backed
credential constructor may be added only as a separately audited input type.
The gate accepts no caller callbacks and never mutates a pool it does not own.

## Minimal Go API

```go
type Expected struct {
    Database          string
    DatabaseOID       uint32
    SystemIdentifier  int64
    TimelineID        int32
    ClusterIdentity   [16]byte
    DeploymentEpoch   int64
    CatalogVersion    int32
    CatalogDigest     [32]byte
    ACLDigest         [32]byte
}

type Inputs struct {
    Template   *ConfigTemplate
    Dispatcher ConnectionSpec
    Reconciler ConnectionSpec
    Promoter   ConnectionSpec
}

func Open(context.Context, Inputs, Expected) (*Capabilities, error)
func (*Capabilities) Close(context.Context) error
```

`Open` never calls `ParseConfig`, `Connect(string)`, `New(connString)` or an OS
environment API. It makes three safe copies of the same owned template, then
overwrites and validates the complete effective public config surface before
calling only `pgxpool.NewWithConfig`. It copies the three value specs and clones
TLS configuration before pool creation. The caller may subsequently change its
originals without affecting the gate. Capability
structs contain an unexported pointer to one shared cohort owner and do not
expose a generic pool getter. Narrow constructors create only the repository
appropriate to the handle: dispatcher journal repository, reconciler
repository (which constructs its locked resolver internally) and promoter repository. This prevents a dispatcher
handle from constructing a payment-truth or epoch adapter.

`Capabilities.Close(ctx)` is idempotent across both pointers and value copies:
the shared cohort owner, rather than a copyable handle, owns the once-state and
completion channel. It takes the write lock, closes repository-constructor
admission and detaches all three pools before asynchronous physical close
starts. Repository construction holds the matching read lock through the whole
typed constructor, so construction and shutdown have one linearization order;
no constructor can succeed after close admission wins. Every caller waits on
the same completion and may bound its own wait with a context. A timeout does
not cancel or restart physical close; a later call observes the same eventual
completion. Partial startup closes every pool already created; there are no
individually owned handles and no raw pool escape hatch.

Already returned repositories contain pgx adapters backed by the owned pool.
Pool close rejects later acquisitions and waits for already acquired
connections to return. The gate cannot forcibly cancel arbitrary caller query
contexts; a caller that never releases an acquired connection can delay
physical completion, while `Close(ctx)` itself remains bounded and reports the
caller's context error. This is a lifecycle contract, not proof that arbitrary
application work is cancellable.

Configuration errors and rejected database contracts have stable sentinel
errors. Raw PostgreSQL, DSN, role, host and TLS errors are never returned.

## Configuration, TLS and secret alias checks

Each internally constructed config must have the exact expected database, exact purpose LOGIN,
safe startup `search_path=pg_catalog`, exact purpose-specific
`application_name`, bounded connect timeout and a non-nil TLS configuration
whose server name and minimum TLS version satisfy deployment policy. The gate
overwrites the two safe runtime parameters with reviewed constants after
validation; it never accepts `sslmode=disable/prefer/allow` semantics.

The three specs have distinct LOGINs and distinct single-use `SecretLease`
objects. During `Open`, the gate takes three owned mutable byte slices and compares
the actual secret bytes pairwise in constant time before clearing them; distinct
lease objects cannot conceal an aliased credential. Hosts must be canonical
lowercase DNS names or canonical IP literals. A gate-owned Go resolver is bound
to each config, so replacement of `net.DefaultResolver` does not alter lookup
behavior. Multiple-host fallback lists, service files and passfiles are not
accepted as typed inputs. The current code does not pre-resolve or pin an IP
set; cross-pool identities are proven after connection. Provider failover
requires a later typed, audited provider binding.

Config structs necessarily retain driver credential strings. The gate neither
duplicates nor formats them and clears mutable byte scratch used for comparison;
Go cannot guarantee erasure of immutable strings. Errors contain only a stable
stage and pool kind, never `ConnString`, host, user, password, SQL text or raw
PostgreSQL diagnostics.

## Production ABI blocker and alternatives

The earlier SQL085 15-column probe was fixture-only and was rejected as a
production ABI. The frozen production amendment is instead the narrow
four-column `infra.read_paid_reconciliation_runtime_identity_v2()` function.
The existing production candidate gives none of the three LOGINs direct
`SELECT` on `infra.paid_reconciliation_primary_epoch_v2`.
Dispatcher claim results expose an epoch only after mutating/claiming work;
reconciler functions expose no epoch; and the promoter API advances rather than
reads it. A read-only startup gate cannot safely obtain a common epoch using
the currently frozen surface.

Two production designs require contract review:

1. **Rejected shared 15-column SECURITY DEFINER probe.** Promoting the old shape to a
   production `infra.probe_paid_reconciliation_startup_v2(...)` function and
   grant it to all three capabilities. This gives one atomic database verdict
   and epoch snapshot, but materially expands every exact function allowlist,
   concentrates a large catalog/ACL policy inside one privileged function and
   makes catalog evolution tightly coupled to its implementation.
2. **Frozen minimal identity probe plus Go catalog checks.** Add one
   narrow, read-only SECURITY DEFINER function callable by all three
   capabilities. It validates the calling LOGIN-to-capability binding and
   returns only a version, pool kind, immutable cluster identity, current epoch
   and database identity. Go independently verifies PG16, primary/TLS/session
   settings, role graph, exact function OIDs/metadata and positive/negative
   ACLs through `pg_catalog`. This still expands each allowlist by one reviewed
   function, but keeps epoch-table access narrow and makes every catalog
   comparison explicit and unit-testable in Go.

Direct epoch-table `SELECT`, inferring epoch from a claim, invoking promotion,
or treating a fixture-only READY probe as production are rejected. The Go-owned
outer SELECT currently returns 31 typed facts; this does not widen the four-column
SECURITY DEFINER ABI.

## Disposable per-pool probe evidence

SQL085 validates the intended policy in a disposable cluster. Each pool gets
one dedicated connection during verification. The four-column identity row is
joined by one Go-owned outer statement to caller-visible backend, role,
catalog, ACL, canonical-digest and complete session-profile facts. The current
scan has 31 typed columns; this remains a Go-owned query rather than a wider
SECURITY DEFINER ABI. It covers:

The ABI is frozen in `facts_abi.go` before `Next` or `Scan`: exact field count,
ordinal, explicit SQL alias and PostgreSQL OID must match. Scan destinations
are independently checked against this ordered contract:

| # | SQL alias | PG type | Go destination |
|---:|---|---|---|
| 1-3 | session_login, current_role, database_name | text | `*string` |
| 4 | database_oid | int8 | `*int64` |
| 5 | server_major | int4 | `*int32` |
| 6-7 | in_recovery, transaction_read_only | bool | `*bool` |
| 8-9 | search_path, application_name | text | `*string` |
| 10 | system_identifier | int8 | `*int64` |
| 11-12 | timeline_id, previous_timeline_id | int4 | `*int32` |
| 13 | tls_in_use | bool | `*bool` |
| 14 | cluster_identity | uuid | `*pgtype.UUID` |
| 15 | deployment_epoch | int8 | `*int64` |
| 16 | catalog_version | int4 | `*int32` |
| 17 | identity_observed_at | timestamptz | `*time.Time` |
| 18 | membership_count | int8 | `*int64` |
| 19-21 | role_graph_ok, function_catalog_ok, acl_surface_ok | bool | `*bool` |
| 22-23 | catalog_digest, acl_digest | bytea | `*[]byte` |
| 24 | default_transaction_read_only | bool | `*bool` |
| 25-31 | timezone, datestyle, client_encoding, row_security, statement_timeout, lock_timeout, idle_in_transaction_session_timeout | text | `*string` |

Primitive destinations reject SQL NULL. UUID validity and both digest lengths
are checked separately. Zero rows, a second row, or a row-stream error reject
the attestation.

The function-presence predicate is scoped to the exact twelve production M55
regprocedures. It must never assert that `infra` and `payments` contain only the
clean-room fixture functions: Schema 54 already has a large established
surface. Canonical catalog and ACL digests may cover wider protected schemas,
but their expected values are deployment/overlay specific. SQL085 proves
clean-room mechanics only; it is not Schema54 upgrade-overlay evidence.

- PostgreSQL major 16, exact database and non-recovery primary;
- session and current identity, exact LOGIN attributes and the single expected
  capability membership edge with `ADMIN FALSE`, `INHERIT TRUE`, `SET FALSE`;
- TLS in use, exact `application_name`, safe search path, read-write default and
  no unexpected session authorization or role;
- exact capability role attributes and membership isolation;
- exact schemas, relations, functions, ordered input/output OIDs, owner,
  SECURITY DEFINER flags, volatility, parallel safety and fixed `proconfig`;
- exact positive schema/function allowlist and negative PUBLIC, legacy role,
  cross-capability, relation, sequence, DDL and TEMP privileges;
- one positive primary epoch and a primary identity value shared by all pools.

PostgreSQL 16.14 direct-TCP evidence confirms that an ordinary LOGIN can call
`pg_control_system()` and `pg_control_checkpoint()` with their default ACLs;
the former exposes `system_identifier bigint` and the latter `timeline_id int`.
The same LOGIN can see its own `pg_stat_ssl` row. The one-statement probe
therefore also validates the externally supplied expected database OID,
PostgreSQL system identifier and timeline without an extra grant. Database name
alone is insufficient because a replacement database with the same name must
not pass. The minimal identity function supplies only
the application cluster UUID, application epoch, catalog version and observed
time. Both identities are required: system identifier/timeline distinguish the
physical PostgreSQL primary lineage, while the application UUID/epoch bind the
reviewed restore and promotion domain.

All booleans must be true, all identity/epoch echoes must match the caller and
all three sessions must have distinct backend PIDs.

## Three-pool cohort collection

`Open` acquires and holds one connection from each new pool. During bootstrap,
callbacks validate immutable external expectations but cannot yet compare a
cohort pin. No pool or handle is exposed in this state. It collects one
statement-snapshot evidence row per connection, including database, system
identifier, timeline, application cluster UUID, epoch, catalog version and
catalog/ACL digests. It then rechecks all three held connections before
releasing any of them. Acceptance requires both rounds and all three pools to
match exactly.

There is no distributed snapshot across three PostgreSQL sessions. The current
implementation performs one complete collect and one complete recheck under a
gate-owned 30-second total deadline. Any evidence change fails closed; there is
no startup retry or jitter. A successful
cohort is atomically pinned inside the owner before handles become visible.
Every later `AfterConnect` and `BeforeAcquire`
probe must match that pin. A mismatch retires the connection and makes cohort
acquisition fail; one pool never silently advances the pin on its own. There is
no automatic complete three-pool recovery/re-pin path. A permanent epoch,
timeline or catalog transition requires a fresh `Open` (normally process
restart) with independently reviewed new expectations.

## Session reset proof

The gate installs its own callbacks before pool creation. `AfterConnect` runs
the one-statement physical-connection probe. `BeforeAcquire` reruns it against
the pinned cohort and rejects/retire mismatches. `AfterRelease` executes the
reviewed reset (`DISCARD ALL` followed by restoration of exact application name
and safe startup settings) with a short independent timeout; reset failure
returns false so pgxpool destroys the connection.

The PUBLIC TEST ONLY one-slot integration pool now proves deterministic reuse:
it contaminates application name, search path, row security and all three
timeouts, then creates a prepared statement, LISTEN registration and advisory
lock. Release and reacquire retain the same backend PID, pass the complete
pinned attestation, and show zero prepared statement, listening channel and
advisory-lock residue. This proves the installed reset callback on a live PG16
connection; `Open` itself still does not run this destructive exercise before
returning handles.

The same live test releases a connection with an open transaction and proves
that it is retired, not reused. A bounded `pg_sleep` is interrupted only by the
deadline context watcher on the existing TLS socket (no PostgreSQL
CancelRequest connection); the dead socket is retired and a replacement with a
different PID passes pin attestation. Explicitly closing the underlying socket
likewise produces a different, fully attested replacement.

The disposable integration fixture uses one-slot pools to make reuse
deterministic. Production pools may be larger because every physical connection
passes the same callbacks; a future wired composition still requires a
separate load, cancellation and shutdown review.

## Failure and lifecycle rules

- Nil or aliased configs, empty expected values, duplicate application names or a
  non-positive deployment epoch are rejected before I/O.
- Every acquired connection is released on every path; partial success never
  returns a handle.
- Context cancellation and deadline identity are preserved. All other failures
  are redacted and fail closed.
- Probe zero/multiple rows, nulls, ABI version drift, unexpected booleans,
  backend reuse across pools, epoch/primary disagreement and reset failure are
  contract failures.
- Verification does not cache success globally. Handles are bound to the exact
  internally-created pools and immutable cohort pin that passed `Open`.

## Disposable evidence plan

SQL085 owns a disposable PostgreSQL 16 database, three LOGINs and three
capabilities. The verify-full TLS runner passes the allow path, all five
non-identity permutations of the three slot inputs, and mismatched database
OID, cluster identity, epoch, timeline, catalog digest and ACL digest. Unit
tests reject missing/extra/reordered/renamed/type-drifted ABI columns, NULL in
each of the 31 positions, scan arity drift, duplicate backend PID, cohort and
cross-round evidence drift, and every cross-slot identity substitution. The
broader live ACL mutation, TLS-off and recovery/read-only matrix remains
unimplemented. The
runner uses fixed values explicitly labelled `PUBLIC TEST ONLY`, passed one by
one with Docker `-e`; it creates no host credential files. The test binary is
built before runtime networking, then runs with `GOPROXY=off` on a random
Docker `--internal` network with no published ports. Fresh named certificate
and PostgreSQL data volumes are removed with both builder/test images on every
exit path. `POSTGRES_INITDB_ARGS=--auth-host=scram-sha-256` is independently
checked through `pg_hba_file_rules` (zero host trust and at least one host
SCRAM rule), and each of the three LOGINs rejects both a fixed wrong credential
and another slot's credential. The gate's positive path still requires
verify-full CA/hostname validation and attests `pg_stat_ssl.ssl=true`.

The PowerShell entrypoint supervises the real runner in a separate child
process with a hard 12-minute wall-clock deadline. Every Docker object also
carries an exact random run label. PostgreSQL, the race-enabled gate process,
the certificate helper and credential probes have explicit CPU, memory, swap,
PID and (for PostgreSQL) shared-memory limits. Child and supervisor cleanup
remove only that run's exact objects and fail if any labelled container,
network, volume or image remains. A deliberate after-start failure has passed
this supervised zero-residue check. BuildKit work is bounded by the outer
deadline but is not claimed to obey the runtime-container cgroup limits.

## Current blockers and rejected workarounds

This candidate remains **REJECT / unwired**. The earlier in-gate
environment-aware `ParseConfig` path and its `os.Setenv` time-of-check/time-of-use
race have been removed. A regression test sets every variable in pgx v5.7.6's
exact `parseEnvSettings` map to malicious values after template validation and
proves all three effective endpoints,
identities, TLS policy, timeouts, runtime parameters and callbacks remain
unchanged. A separate AST regression rejects production calls to DSN parsers,
string connection constructors and OS environment readers. Parsing the public
seed may fail closed if the caller's ambient environment makes pgx reject its
input. Before `NewConfigTemplate` receives it, upstream pgx parsing may also
attempt ambient service/pass/certificate file reads; this remains a caller-side
availability and local-file-read boundary for future wiring. None of those
values is retained after template sanitization or can alter a connection
accepted by the gate. Real DSNs are explicitly rejected by `NewConfigTemplate`.

`unsafe`, `linkname`, temporary `os.Clearenv`, and package/global mutexes remain
rejected; none is used.

Additional blockers are the remaining live ACL/TLS-off/recovery failure
matrix and independent review
of production Schema54 catalog/ACL digests.

There is deliberately no reference from `cmd`, `internal/platform`, config,
Compose or migrations.
