# M55 / M29 non-superuser ACL and pool final acceptance

## Verdict

**ACCEPT — disposable non-superuser ACL and independent-pool model foundation
only. Production remains BLOCKED.**

Reviewed exact artifacts:

- SQL083:
  `B5E0928E95187A798C6D79E054C279FC854CFED3D4EF06A1C178160DC901842B`
- Go ACL integration:
  `EAA3AB431035520EE2C557432C3F65FAC9975C7909227D2218108F3CEA888997`
- PowerShell runner:
  `28AC9B2DA271C6876584F4884E88AC74D6144733648C7C0180E8949601AC4CE6`
- bash runner:
  `CAF453384A5DCD74144D7DCFD7832DEF9405DE8FA4DCE1281AF18C72E33F04DE`

Independent execution on this review turn:

- PowerShell runner exit code 0;
- fixture printed its exact SQL083 hash and MODEL ONLY warning;
- PostgreSQL `16.14`;
- SQL083 role/ACL fixture PASS;
- Go `TestPostgres16JournalNonSuperuserACL` PASS in 1.31 seconds;
- secret-output scan did not trigger;
- `bash -n tests/deploy/run_m55_journal_acl.sh` PASS;
- post-run matching containers: 0; matching networks: 0.

## Checklist results — real disposable non-superuser PASS

### Role attributes and membership options

- Dedicated dispatcher, reconciler and promoter capabilities plus journal,
  payment and epoch owners are NOLOGIN, NOINHERIT, NOSUPERUSER, NOCREATEDB,
  NOCREATEROLE, NOREPLICATION and NOBYPASSRLS.
- Four real LOGINs (dispatcher, reconciler, promoter and outsider) authenticate
  independently and are INHERIT but otherwise non-privileged, connection-limited
  and time-limited.
- PostgreSQL 16 membership edges are exactly ADMIN FALSE, INHERIT TRUE and SET
  FALSE. SQL verifies only three expected edges exist.
- Actual LOGIN sessions fail SET ROLE across every dispatcher/reconciler/
  promoter/owner target. Go additionally rejects SET SESSION AUTHORIZATION,
  membership GRANT and self-elevation attempts with `42501`.
- Capability/owner roles have no passwords; all four LOGIN password verifiers
  are SCRAM-SHA-256 in the disposable fixture.

### PUBLIC, schema, function and owner boundary

- SQL083 explicitly revokes PUBLIC schema access, relation/sequence privileges
  and the PostgreSQL-default PUBLIC EXECUTE from all ten fixture functions.
- The fixture revokes PUBLIC CREATE on `public`; actual LOGIN attempts to create
  in the fixture and public schemas fail.
- All ten functions are SECURITY DEFINER, have no defaults/variadics/overloads,
  use exact fixed `pg_catalog, fixture-schema` search paths and are owned by the
  corresponding NOLOGIN journal/payment/epoch owner.
- Function ACL expansion contains the exact owner plus one intended capability
  for each function; no outsider/PUBLIC function privilege remains.

### Complete function and relation matrices

- The Go matrix calls all ten functions as all four LOGINs: seven dispatcher
  APIs, two reconciler APIs and one promotion API. Every intended call succeeds;
  every cross-capability and outsider call returns `42501`.
- All four relations are tested from every LOGIN for table/column SELECT,
  INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER, COPY and explicit lock
  denial.
- Identity sequence nextval/setval/read access is denied.
- SQL catalog checks independently confirm no table, column or sequence direct
  privileges for the three runtime LOGINs and no schema/function capability for
  outsider.

### Independent pools, swap and dirty reuse

- Four separately parsed DSNs construct four pgx pools. Acquired backend PIDs
  are distinct and session/current user, search path, connection limit and key
  role attributes are checked from the actual non-superuser sessions.
- `AfterConnect` verifies PostgreSQL 16, the exact disposable database and
  fixture GUC, `pg_is_in_recovery()=false`, read-write transaction state,
  session/current user, fixed search path and the exact SET FALSE membership
  edge. Any mismatch rejects the connection.
- Dispatcher, reconciler and promoter valid credentials are tested against each
  wrong expected identity in all six ordered permutations (`i != j`); every
  swapped pool fails startup/Ping closed.
- `AfterRelease` performs DISCARD ALL and restores the fixed search path.
  Deliberately dirtied search path, application name, prepared statement and
  temporary table are absent after release/reacquire.
- Database ACL, not Go Repository type, is the ultimate cross-use boundary; the
  full call matrix proves wrong pools cannot execute another capability.

### Guard and cleanup

- The runners require explicit destructive opt-in. SQL083 independently guards
  PostgreSQL 16, the exact disposable database name and fixture-mode GUC; it has
  no external opt-in variable of its own.
- Random container/network names prevent collision. SQL refuses existing role
  or schema collisions.
- Both runners use secret files for Docker invocation rather than putting
  generated passwords/DSNs directly in host command arguments. Role rotation is
  supplied to psql over stdin.
- PowerShell overwrites/removes both secret files, destroys the unique container
  and network and fails if either named resource remains.
- Bash traps EXIT/INT/TERM, preserves the original result unless cleanup fails,
  then forces failure; it also overwrites/removes secret files and verifies
  named resources are absent.

## Passed only as a disposable model

The following evidence is useful but must not be generalized to production:

- Functions are simplified stubs and the test is initially provisioned by
  PostgreSQL superuser; it does not exercise real journal/payment semantics.
- SSL is disabled inside the isolated Docker network.
- Generated passwords and DSNs are absent from host argv and captured output,
  but are supplied through Docker env files and consequently exist in the
  disposable containers' environment while they run. A privileged Docker
  operator can inspect them. This is accepted only for the destroyed fixture,
  not as a production secret-delivery design.
- SQL's `SET SESSION AUTHORIZATION` positives are fixture-superuser setup used to
  exercise LOGIN behavior; production code receives no such capability.

## Not covered / production blockers

Production remains blocked until all of the following are supplied against the
exact migration and deployment:

1. Real production functions/tables/owners and exact migration upgrade,
   rollback refusal, default-privilege and catalog tests.
2. Real deployment provisioning with distinct dispatcher, reconciler and
   promotion LOGIN secrets/pools; promoter secret must be absent from ordinary
   worker containers and namespaces.
3. Production startup/readiness must preserve the tested PG major, exact
   database/GUC, writable-primary, identity and membership checks, and add
   periodic ACL-drift/complete positive-and-negative capability readiness. The
   fixture performs the complete function matrix after startup, not as periodic
   production readiness.
4. Production secrets must use the approved secret manager/file/FD mechanism,
   TLS verification and rotation. They must not be visible through container
   environment, Docker inspect, process argv, CI environment dumps or error
   logs.
5. Password, DSN, raw lease-token and bind-parameter absence must be verified in
   PostgreSQL/application/audit/server logs under deliberately induced auth,
   network, TLS, SQL and startup-probe errors.
6. Full recursive membership/ownership checks must cover all pre-existing
   production roles and transitive memberships, not only a fresh disposable
   cluster.
7. Dirty production pool tests must include cancellation, aborted/open
   transactions, LISTEN, advisory/session locks and role/authorization attempts,
   with unsafe connections destroyed rather than reused.
8. Revoke/rotate capabilities while pools are live and prove readiness and
   pooled sessions fail closed without fallback credentials.
9. Integrate these pools with the real journal, process/resolver, advisory lock,
   failover epoch and unknown-commit recovery paths.
10. Complete failover/restore/PITR, monitoring, shadow operation, cutover and
    rollback evidence.

Any change to role graph/options, function allowlist/owner/search path,
connection-pool identity policy, secret transport or cleanup semantics requires
re-review.
