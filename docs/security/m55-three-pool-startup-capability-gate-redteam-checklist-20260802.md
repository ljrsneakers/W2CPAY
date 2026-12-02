# M55 three-pool startup capability gate — independent H1 red-team checklist

Date: 2026-08-02  
Scope: unwired startup/capability gate candidate only  
Default verdict: **REJECT until every H1 item has reproducible evidence**

The gate must return three opaque, capability-specific handles only after one
coherent startup cohort has passed. A boolean health check, three successful
`Ping` calls, or three independently cached preflight results are insufficient.
Acceptance of this component does not authorize Schema55 migration, role
provisioning, runtime wiring, cutover or production activation.

## 1. Pool, credential and identity non-aliasing — H1

- [ ] Dispatcher, reconciler and promoter inputs are three non-nil, distinct
  pool objects. Pointer/interface aliasing, wrapper aliasing and a shared
  underlying pool fail before any capability handle is issued.
- [ ] The three pools use three distinct LOGIN identities and distinct credential
  material. Equal username, equal password/secret reference, client-certificate
  private key reuse or credential-provider alias is rejected.
- [ ] Endpoints may legitimately identify the same PostgreSQL primary, but raw
  DSN equality is rejected because it necessarily aliases the login. DSNs are
  parsed/canonicalized; differences in key order, percent escaping, aliases,
  defaults or URI/key-value syntax cannot conceal equal credentials/identity.
- [ ] Credential values are never retained in an attestation, error, log or
  metric. Comparison uses a one-way/keyed fingerprint or provider identity, not
  a printable secret. Mutable caller-owned config/slices are copied.
- [ ] Every ordered identity swap fails: dispatcher↔reconciler,
  dispatcher↔promoter and reconciler↔promoter, including all six wrong-expected
  DSN placements. A valid pool duplicated into a second slot fails.
- [ ] Pool maximums/minimums cannot allow a “three pool” configuration to become
  one session through an external proxy using transaction pooling unless that
  proxy preserves required session identity/settings and has an independently
  reviewed binding. Unverifiable proxy mode fails closed.

## 2. Server, primary and epoch cohort — H1

Each physical connection used by the gate must prove:

- [ ] PostgreSQL major is exactly 16 and the exact expected database name/OID is
  selected. A database with the right name in a wrong cluster fails.
- [ ] An operator-provisioned expected `system_identifier` is matched. The check
  must not grant broad `pg_monitor`, superuser or filesystem/control-function
  access to runtime logins; use a narrowly reviewed attestation surface.
- [ ] Exact timeline/primary generation is matched and common to all three
  connections. Timeline regressions, divergent timeline, stale restored clone
  and unapproved promotion fail.
- [ ] `pg_is_in_recovery() = false`, transaction/session read-only is off for the
  startup connection, and a hot standby or read-only proxy fails.
- [ ] Exact database primary epoch is nonzero and equals the externally approved
  deployment epoch. All three pools return the same epoch and the same cluster
  fingerprint.
- [ ] Restore/PITR with copied database epoch but stale external epoch fails.
  Epoch monotonicity is checked outside the restored database; database state
  alone cannot attest freshness.
- [ ] No gate query mutates production state or advances the epoch. Promoter
  capability possession is not permission to promote during startup.

## 3. Exact runtime identities and role graph — H1

For every pool:

- [ ] `session_user = current_user =` its one exact expected LOGIN. `SET ROLE`,
  `SET SESSION AUTHORIZATION`, SECURITY DEFINER leakage and proxy impersonation
  cannot satisfy the check.
- [ ] LOGIN attributes are exact: LOGIN enabled; NOSUPERUSER, NOCREATEDB,
  NOCREATEROLE, NOREPLICATION, NOBYPASSRLS; bounded connection limit; approved
  validity policy; no unexpected role-level/database-level settings.
- [ ] The expected capability is NOLOGIN, NOINHERIT, NOSUPERUSER, NOCREATEDB,
  NOCREATEROLE, NOREPLICATION and NOBYPASSRLS, with the exact frozen owner.
- [ ] Direct membership is exactly one expected edge with `ADMIN FALSE`,
  `INHERIT TRUE`, `SET FALSE` under PostgreSQL 16 `pg_auth_members` semantics.
- [ ] The LOGIN has no other direct or transitive effective role, capability,
  owner membership or PUBLIC-derived privilege beyond the allowlist. Cycles and
  indirect membership fail.
- [ ] The three LOGINs and three capabilities are pairwise distinct. Cross-role
  membership, capability-to-capability membership and ownership by a runtime
  LOGIN fail.
- [ ] Dispatcher can inherit only dispatcher authority, reconciler only
  reconciler authority and promoter only epoch-promotion authority. Every
  cross-capability function execution is negatively tested.

## 4. Exact function and catalog ABI — H1

- [ ] A frozen allowlist identifies every callable journal dispatcher function,
  reconciliation command/lock/resolver function and primary-epoch promotion
  function by exact `regprocedure` input OIDs.
- [ ] Ordered TABLE output names, modes and OIDs are exact. In particular the
  locked resolver has exactly 14 outputs; overloads, defaults and variadics are
  forbidden unless explicitly frozen.
- [ ] Every function has exact namespace, non-runtime owner, language,
  `SECURITY DEFINER` flag, volatility, strictness, parallel flag, leakproof flag
  and fixed `proconfig`. `search_path` is exact and begins with trusted
  `pg_catalog`; no writable/untrusted schema is reachable.
- [ ] Function source/definition has a frozen digest or equivalent versioned
  catalog attestation. Matching name and OIDs alone is insufficient.
- [ ] `PUBLIC EXECUTE` is absent, including PostgreSQL's default function grant.
  EXECUTE grantees equal the exact capability/owner allowlist; legacy roles and
  the other two M55 capabilities have none.
- [ ] No unreviewed helper, debug function, alternate overload, unlocked resolver
  or raw-token/evidence function is executable by any runtime LOGIN/capability.
- [ ] Catalog reads themselves are bounded, parameterized and fail on zero or
  duplicate expected rows. Unknown future catalog shape/version fails closed.

## 5. Schema, relation, sequence and DDL negative capability — H1

- [ ] Database CONNECT and schema USAGE are exact and minimal. PUBLIC and legacy
  roles do not manufacture extra access.
- [ ] Runtime LOGINs/capabilities have no direct relation or sequence privileges,
  including through ownership, PUBLIC, inherited roles or default privileges.
  Controlled operations occur only through the frozen functions.
- [ ] Dispatcher cannot read payment ledger/evidence or invoke reconciliation;
  reconciler cannot mutate/read journal beyond its frozen surface; promoter
  cannot read payment/journal data or run worker operations.
- [ ] Negative live tests cover SELECT/INSERT/UPDATE/DELETE/TRUNCATE, sequence
  USAGE/SELECT/UPDATE, CREATE/ALTER/DROP schema/table/function, CREATE TEMP,
  COPY/program/server-file functions, extension/FDW/large-object operations,
  role/session authorization changes and advisory-lock helpers outside the
  allowlist.
- [ ] Default privileges are audited for every relevant owner/schema, not merely
  current ACLs. Newly created function/table/sequence defaults cannot silently
  grant PUBLIC or a runtime role.
- [ ] RLS owner/bypass behavior cannot be used by a runtime identity. SECURITY
  DEFINER functions enforce their tenant/request boundaries internally and do
  not rely on caller-controlled session variables.

## 6. Transport and startup session contract — H1

- [ ] Production mode requires TLS with full hostname and CA verification (and
  reviewed client certificate identity where used). `sslmode=disable`,
  `require` without identity verification, insecure fallback and channel
  downgrade fail.
- [ ] Connection evidence records TLS active, expected server-name/certificate
  binding and channel-binding policy without logging certificate private data.
- [ ] Exact allowlisted `application_name` is set per pool and verified server
  side. User-supplied application-name injection or truncation fails.
- [ ] Session `search_path` is exactly frozen (normally `pg_catalog`) and not
  caller/DSN-controlled. `role`, `session_authorization`, statement/lock/idle
  timeouts, timezone, encoding and other security-relevant settings equal the
  frozen profile.
- [ ] Dirty-session tests alter search path, role, authorization attempt,
  transaction state, GUCs, prepared statements, temp objects and advisory locks;
  checkout/reset must reject or fully sanitize the connection before reuse.
- [ ] `AfterConnect` (or equivalent) validates every newly established physical
  connection. Startup success cannot bless later reconnects to a wrong cluster,
  replica, identity or epoch.
- [ ] Pool reuse never relies only on the first connection's attestation. A
  mixed-endpoint pool where connection A is valid and B is wrong must fail and
  never yield a capability handle for B.

## 7. TOCTOU and cross-connection atomic cohort — H1

- [ ] The gate uses one pinned connection per pool during a cohort evaluation;
  pool-wide `QueryRow` calls cannot silently hop between sessions.
- [ ] Each pinned connection performs its catalog/identity/cluster checks in one
  bounded read-only transaction with the documented isolation and snapshot.
- [ ] Because three PostgreSQL transactions cannot share one atomic snapshot,
  the coordinator uses a begin/end fence: collect all attestations, then re-read
  cluster fingerprint/timeline/database epoch/role/catalog generation on every
  connection before publishing any handle. Any drift restarts/fails the cohort.
- [ ] Handles are published atomically only after all three pass. Partial success
  is discarded; no caller can obtain dispatcher while reconciler/promoter failed.
- [ ] Attestation includes an immutable cohort ID and exact pool identity. A
  handle cannot be paired later with a different pool or replayed after epoch,
  catalog, credential or topology change.
- [ ] Post-startup reconnect validation and readiness invalidation are defined.
  A failed new-connection attestation makes the affected service unhealthy and
  prevents sensitive work; it is not only logged.
- [ ] Failover during each boundary (before first check, between pools, between
  collect/recheck, after recheck/before publish, and first use) is fault-tested.

## 8. API design and capability containment — H1

- [ ] Constructor accepts typed pool/config roles rather than an unordered slice
  or map that permits slot confusion. Returned handle types are distinct and
  expose only their authorized repository constructors/operations.
- [ ] Raw `*pgxpool.Pool`, DSN, credential provider and mutable attestation are not
  recoverable from a handle. No generic `Exec`/`Query` escape hatch exists.
- [ ] Handles are single-cohort, non-forgeable within normal package boundaries
  and cannot be constructed by zero values or copied config without validation.
- [ ] Gate is read-only. It does not provision roles, grant ACLs, run migrations,
  promote epochs, start workers or mutate journals as a side effect.

## 9. Failure, redaction and cleanup — H1

- [ ] Every probe has bounded acquire, statement, lock and total-cohort timeouts.
  Caller cancellation is honored; cleanup uses its own bounded context.
- [ ] Timeout, cancellation, connection loss, catalog decoding error and mixed
  snapshot return typed fail-closed errors. There is no degraded/skip-success
  mode and no cached success after failure.
- [ ] Errors/logs/metrics never expose raw PostgreSQL errors, SQL, DSN, username
  plus host tuple, password, TLS key material, journal token, digest, complete
  role graph or connection string. Logs use allowlisted pool role, stage and
  bounded error class only.
- [ ] Canary credentials/tokens embedded in all failure sources are absent from
  returned errors, stdout/stderr, structured logs, panic output and test reports.
- [ ] Every success/failure/cancel/panic path rolls back transactions and releases
  all three connections. Repeated/race tests show zero acquired-connection and
  goroutine leaks.
- [ ] Disposable runners name and remove every container/network/volume, erase
  temporary credential files and assert zero residue even on signal/interruption.

## 10. Zero wiring, migration and activation — H1

- [ ] Candidate changes are confined to a new unwired package and test/fixture
  assets. No migration, role provisioning, `cmd`, service constructor, Compose,
  environment template, release gate or production runbook is changed.
- [ ] Repository-wide search proves no production package imports/constructs the
  gate or consumes its handles. No `init`, global registry, feature flag or
  reflection/plugin path activates it.
- [ ] Migration inventory still ends at Schema54. Tests use a disposable model,
  never create production Schema55 objects or roles in an existing database.
- [ ] Acceptance wording remains “unwired startup capability gate foundation”.
  Production use requires separate Schema55 migration, provisioning, runtime
  integration and whole-system red-team approval.

## Mandatory fault matrix

At minimum, automated tests must reject:

1. nil pool and every pairwise pool-pointer alias;
2. canonical-equivalent DSNs, repeated credential/provider and all six identity
   swaps;
3. PG15/17, wrong database, same-name restored clone, wrong system identifier,
   timeline divergence, replica, read-only server, zero/stale/divergent epoch;
4. session/current-user mismatch and every dangerous LOGIN/capability attribute;
5. extra/missing/indirect membership and ADMIN/INHERIT/SET option mutation;
6. each function input/output OID, output order/name, owner, security, volatility,
   parallel, proconfig/source and ACL mutation;
7. PUBLIC/default privilege, schema, relation, sequence, DDL and cross-capability
   grant injection;
8. TLS downgrade, wrong certificate/server name, application-name/search-path
   injection, dirty pooled session and wrong later physical connection;
9. failover/epoch/catalog drift at every collect/recheck/publish boundary;
10. timeout, cancel, connection loss, malformed catalog, rollback failure and
    secret-bearing error; and
11. runner interruption with zero container/network/temp-secret residue.

Each negative must fail before any capability handle or production side effect
exists. Tests that assert only `err != nil` must additionally prove zero handle,
zero side effect and redacted output.

## Required frozen evidence bundle

1. Candidate/test/fixture/runner file list with SHA-256 hashes.
2. Exact design note for credential comparison, cluster/timeline attestation and
   the cohort collect/recheck algorithm.
3. Unit/race/vet results covering aliasing, parsing, classification and cleanup.
4. Disposable PostgreSQL 16 non-superuser allow/deny integration transcript.
5. Multi-connection mixed-endpoint, failover and session-pollution transcript.
6. Exact catalog/OID/owner/proconfig/ACL/default-privilege dump with mutations.
7. TLS good/bad certificate and application/session-profile evidence.
8. Secret-canary scan and zero-residue report.
9. Repository-wide zero-wiring/zero-migration attestation.

## Independent static-audit execution plan

Before running any candidate fixture, the reviewer will:

1. Freeze hashes and enumerate the complete changed-file set without relying on
   an implementation author's manifest.
2. Trace pool/config ownership from public constructor to every acquire, begin,
   query, rollback and release path; build an alias/slot matrix and confirm typed
   handles cannot expose raw pools.
3. Enumerate every SQL literal and compare it with a separately derived catalog
   allowlist: exact regprocedure OIDs, outputs, owner, flags, proconfig, source
   digest, ACL/default ACL, schema/relation/sequence privileges and role graph.
4. Trace the cohort state machine and mark all TOCTOU windows, partial-success
   returns, cached attestations, reconnect paths and readiness invalidation.
5. Trace every error edge for raw-error wrapping and every defer/cleanup edge for
   transaction, connection, goroutine and credential-buffer lifetime.
6. Search non-test production paths, migrations, deployment and configuration
   for imports, constructors, flags, environment keys or activation references.
7. Only after the candidate freezes, independently run the full negative matrix
   in disposable PG16/TLS/mixed-endpoint fixtures and compare observed evidence
   with this checklist. Implementation-authored PASS summaries are not accepted
   as substitutes for raw bounded transcripts.

## Decision rule

Any unchecked H1 or missing fault/evidence item is **REJECT**. Passing all gates
permits only:

> **ACCEPT — unwired three-pool startup capability gate foundation**

It never independently authorizes Schema55 installation, role grants, payment
processing, journal recovery, service wiring, deployment or activation.
