# M55 / M29 non-superuser ACL and independent-pool acceptance checklist

## Scope and decision boundary

This checklist governs the next disposable PostgreSQL 16 role/capability test
for Dispatcher, Reconciler and Promotion. Passing it can establish a
non-superuser ACL/pool **model foundation only**. It does not authorize a
production migration or scheduler wiring. No SQL or Go implementation file was
modified when preparing this checklist.

## 1. Fixture safety and provenance

- [ ] Require PostgreSQL major 16, an exact disposable database name, explicit
  fixture-mode GUC and destructive-test opt-in before creating cluster-global
  roles.
- [ ] Refuse a development/staging/production-looking host/database and refuse
  an existing non-fixture role/object collision.
- [ ] Use randomized container/network/role suffixes or an entire disposable
  cluster. Trap pass, error, timeout and signals; remove roles, database,
  container and network in dependency-safe order.
- [ ] Post-run verification proves zero fixture databases, roles, containers and
  networks remain. Cleanup failures fail the test instead of being silently
  suppressed in the security evidence run.
- [ ] Output says `NON-SUPERUSER ACL/POOL MODEL ONLY — NOT PRODUCTION` and records
  PostgreSQL version plus exact SQL/Go/runner hashes.

## 2. Role inventory and attributes

Create an explicit matrix for owner, capability and LOGIN roles. For every role
assert all relevant `pg_roles` fields, not merely the role name.

- [ ] SECURITY DEFINER owner is NOLOGIN, NOSUPERUSER, NOCREATEDB, NOCREATEROLE,
  NOREPLICATION and NOBYPASSRLS. It is not a member of any LOGIN, PUBLIC-like,
  backup or runtime role.
- [ ] Dispatcher, Reconciler and Promotion capability roles are NOLOGIN and have
  the same non-privileged attributes. They are pairwise distinct.
- [ ] Each test LOGIN is NOSUPERUSER, NOCREATEDB, NOCREATEROLE, NOREPLICATION,
  NOBYPASSRLS, has a bounded connection limit and no dangerous configuration
  settings.
- [ ] No test/runtime role owns the database, `infra`, `payments`, `public`, an
  extension, relation, sequence or SECURITY DEFINER function.
- [ ] Recursively inspect membership. No path reaches superuser, database owner,
  function owner, `pg_*` elevated roles, backup, readonly-with-hidden-access or
  legacy runtime capabilities.

**BLOCK:** any runtime LOGIN/capability has SUPERUSER, BYPASSRLS, CREATEDB,
CREATEROLE, REPLICATION, object ownership or a transitive privileged membership.

## 3. PostgreSQL 16 membership options

PostgreSQL 16 membership edges carry independent ADMIN, INHERIT and SET
options. Test all three in `pg_auth_members`.

- [ ] Every runtime membership has `admin_option=false`; LOGIN cannot grant or
  revoke the capability.
- [ ] `set_option=false` unless a separately reviewed operational flow strictly
  requires SET ROLE. Normal pools must not be able to become another
  capability/owner with `SET ROLE`.
- [ ] `inherit_option` is explicitly chosen. If true, the LOGIN inherits only
  its one intended capability. If false, production code must not rely on SET
  ROLE when set_option is false.
- [ ] Dispatcher LOGIN cannot SET ROLE Reconciler, Promotion or owner;
  Reconciler cannot become Dispatcher/Promotion/owner; Promotion cannot become
  any runtime/owner role.
- [ ] Attempt `SET ROLE`, `SET SESSION AUTHORIZATION`, membership GRANT and role
  ALTER from every LOGIN and assert permission denial plus unchanged identity.
- [ ] Reconnect after every role-manipulation negative so a failed test cannot
  contaminate later pool evidence.

**BLOCK:** ADMIN or SET option is accidentally true, membership inheritance
combines capabilities, or any LOGIN can assume owner/promotion privileges.

## 4. Schema boundary

- [ ] PUBLIC and every runtime/capability/LOGIN lack CREATE on `infra`,
  `payments`, `public` and the database's temporary/untrusted schemas.
- [ ] Each capability has USAGE only on schemas containing its allowlisted
  functions. Schema USAGE alone is not treated as function permission.
- [ ] Test CREATE TABLE/FUNCTION/TYPE/OPERATOR in `infra`, `payments` and
  `public`; all runtime LOGIN attempts fail.
- [ ] Verify database TEMP privilege policy. A SECURITY DEFINER function must
  remain safe even if caller can create temporary objects.
- [ ] Extension schemas are not caller-writable. Calls such as digest/RNG are
  explicitly schema-qualified and extension ownership is infrastructure-only.

## 5. Relation, column and sequence denial

- [ ] PUBLIC, all capability roles and all LOGINs have no direct SELECT, INSERT,
  UPDATE, DELETE, TRUNCATE, REFERENCES or TRIGGER privilege on journal, audit,
  epoch, invocation ledger, effects or payment relations.
- [ ] Check table-level and column-level ACLs. A column grant must not bypass the
  intended relation denial.
- [ ] Check every backing identity/serial sequence: no USAGE, SELECT or UPDATE.
- [ ] Attempt direct DML, COPY, sequence access, `currval/nextval/setval`, lock,
  trigger creation and TRUNCATE as each LOGIN.
- [ ] Views/materialized views and helper functions do not provide a transitive
  read/write escape.
- [ ] RLS is not used as a substitute for missing revocation. Owners and
  SECURITY DEFINER paths are reviewed with their RLS behavior explicitly.

## 6. SECURITY DEFINER owner functions

For every exact production-candidate signature assert catalog identity and
security configuration.

- [ ] Owner is the dedicated NOLOGIN owner, not migration LOGIN, postgres,
  dispatcher, reconciler or promotion.
- [ ] `prosecdef=true`; no unexpected overload/default/variadic signature exists.
- [ ] Exact safe `proconfig` includes fixed search path with `pg_catalog` first
  and only trusted schemas. Dangerous caller-controlled configuration is reset
  or overridden.
- [ ] Every relation, function, operator where needed, sequence and extension
  reference in the body is schema-qualified. Fixed search path alone is not
  sufficient because temporary objects and writable schemas can shadow
  unqualified names.
- [ ] PUBLIC EXECUTE is explicitly revoked for every function. PostgreSQL grants
  EXECUTE on new functions to PUBLIC by default; creation and revocation occur
  safely before commit/exposure.
- [ ] Owner's ALTER DEFAULT PRIVILEGES policy prevents future functions from
  silently restoring PUBLIC EXECUTE, while exact per-function grants remain
  migration-reviewed.
- [ ] Error, DETAIL, HINT and CONTEXT do not leak raw lease token, token digest,
  password, DSN or hidden ledger existence to a stale fence.

**BLOCK:** relying on defaults, an unqualified object reference, a caller-
writable search-path schema, PUBLIC EXECUTE or runtime ownership.

## 7. Exact capability allowlist

Build positive and negative execution matrices using the actual LOGINs, never a
superuser followed by assumptions.

### Dispatcher

- [ ] May execute only reviewed enqueue, claim, heartbeat and journal transition
  functions required by the frozen dispatcher contract.
- [ ] Cannot execute payment process/resolver, epoch advancement, raw-token
  helper, owner-read/debug/restore functions or direct relations.

### Reconciler

- [ ] May execute only the reviewed payment process and locked resolver/helper
  APIs required for reconciliation.
- [ ] Cannot claim/advance epoch/directly mutate journal or read hidden raw
  journal/ledger relations beyond exact approved APIs.

### Promotion

- [ ] May execute only epoch read/advance operations required by the controlled
  failover plane.
- [ ] Cannot enqueue, claim, mutate, process, resolve, read tokens or access
  journal/payment relations.

- [ ] PUBLIC, anonymous/unknown LOGIN, readonly, backup, legacy API/worker/
  watcher roles and unrelated service roles execute none of these APIs.
- [ ] `has_function_privilege`, `aclexplode`, actual calls and expected permission
  errors agree. Catalog checks alone are insufficient.

## 8. Independent connection pools

- [ ] Dispatcher, Reconciler and Promotion use three independently constructed
  pgx pools with distinct DSNs/credentials and distinct expected `session_user`.
- [ ] Startup/AfterConnect verifies `session_user`, `current_user`, server major,
  database identity, primary/read-write state and exact positive/negative
  capability probes. Mismatch closes the connection and keeps readiness false.
- [ ] Pools have distinct `application_name`, bounded sizes/timeouts and secret
  sources. No generic global pool, fallback superuser DSN or automatic
  dispatcher-to-promotion reuse exists.
- [ ] Deliberately swap every DSN/pool. Constructors may still type-check, but
  startup must reject before any enqueue, process or epoch operation.
- [ ] Attempt to construct both Repository and PromotionRepository with the same
  pool/transaction. Database capability probes/ACL must prevent cross-use; Go
  type separation is defense-in-depth, not authorization.
- [ ] Pool release/reacquire cannot retain `SET ROLE`, altered search path,
  session authorization, temp objects, prepared statements or security-relevant
  GUCs from the prior borrower. Test dirty-session return and reuse.
- [ ] Transaction constructors are not exposed to production composition with a
  privileged generic transaction that can instantiate multiple capabilities.

## 9. Password and DSN confidentiality

- [ ] LOGIN passwords are generated randomly, SCRAM-protected and injected via a
  secret mechanism; no literal password appears in repository files, process
  arguments, fixture output or test reports.
- [ ] DSNs and pgx config errors are redacted before logs. Deliberately induce
  authentication, DNS, TLS and startup-probe errors and scan output for password
  and encoded password forms.
- [ ] Environment dumps, Docker inspect output, CI annotations and shell tracing
  are excluded/redacted. Runners never enable `set -x` around secrets.
- [ ] Tests do not print `pg_authid.rolpassword`. A privileged fixture may verify
  SCRAM format/nonnull state without returning the verifier to application logs.
- [ ] Production requires TLS verification and host identity; disposable local
  `sslmode=disable` is visibly fixture-only.
- [ ] Rotate/revoke fixture credentials on cleanup and prove old connections or
  passwords cannot be reused after teardown/promotion.

## 10. Pool/role concurrency and fail-closed behavior

- [ ] Run concurrent positive operations through each correct pool while all
  incorrect pools attempt the same APIs; no privilege/cache bleed occurs.
- [ ] Revoke a capability while connections are pooled. New and reused
  connections fail closed and readiness reflects revocation.
- [ ] Role or ACL drift detected at startup/periodic readiness prevents claim,
  payment command and epoch advancement rather than falling back.
- [ ] Permission errors remain non-success and are never translated into
  LOST_FENCE, ABSENT, retryable payment completion or journal success.
- [ ] Promotion pool is never available to the ordinary worker process/container
  or its secret namespace.

## ACCEPT threshold

Limited acceptance requires exact SQL/Go/runner hashes, a disposable PG16 run
as the three real non-superuser LOGINs, full positive/negative matrices,
membership-option evidence, dirty-pool reuse tests, password-log scans and zero
resource residue.

The maximum verdict is **ACCEPT — non-superuser ACL and independent-pool model
foundation only**. Production remains blocked until the exact migration,
deployment secret/role provisioning, operational rotation, failover/restore,
monitoring and complete runtime wiring are separately reviewed.
