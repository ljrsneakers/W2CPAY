# M55 three-pool startup probe contract amendment

Date: 2026-08-02  
Status: **design candidate, red-team review required**  
Scope: future Schema 55 production contract and unwired startup preflight only

This amendment creates no migration, role, LOGIN, grant, runtime wiring or
activation. Schema 54 remains authoritative.

## Why the frozen surface is insufficient

The frozen capability surface gives the dispatcher seven journal commands, the
reconciler three payment functions and the promoter one epoch-advance command.
None is a safe read-only source of the current primary identity and epoch.

The three LOGINs intentionally have no relation or column privileges. Therefore
a startup client cannot select `infra.paid_reconciliation_primary_epoch_v2`
directly. Granting SELECT would widen the relation surface, expose implementation
shape, complicate future column additions and contradict the function-only
runtime boundary.

Calling an existing business function is not an alternative:

* dispatcher functions claim or mutate durable work;
* the payment command can create payment-side effects;
* the resolver establishes only request-ledger visibility and has no cluster
  epoch ABI;
* the promotion function advances the epoch and is inherently mutating.

`pg_catalog` can prove backend/database/recovery/role/function metadata, but it
does not contain the application-owned deployment epoch. PostgreSQL's system
identifier is also not a substitute for the promoted application epoch. On
PostgreSQL 16.14 an ordinary real TCP LOGIN can, by default and without
`pg_monitor` or an extra grant, execute the narrow builtins
`pg_catalog.pg_control_system()` and `pg_catalog.pg_control_checkpoint()`;
`system_identifier` is `bigint` and the current/previous timeline identifiers
are `integer`. The startup statement may consume those default builtin results
directly, together with the current backend's one `pg_stat_ssl` row. It must not
grant broader monitoring capabilities, and a revoked or changed builtin ACL/ABI
causes startup to fail closed.
Consequently, **the existing ABI cannot implement the required startup gate
without either a new read-only function or a direct relation grant**. The latter
is rejected.

## Proposed minimal production amendment

Extend the singleton `infra.paid_reconciliation_primary_epoch_v2` relation with
an immutable, non-secret `cluster_identity uuid NOT NULL`. It is created once
during reviewed bootstrap/restore promotion. Changing it is owner-only and must
be audited; ordinary epoch advancement changes only the positive monotonic
`cluster_epoch` and promotion metadata.

Add one shared, read-only production function:

```sql
infra.read_paid_reconciliation_runtime_identity_v2()
RETURNS TABLE(
  cluster_identity uuid,
  cluster_epoch bigint,
  catalog_version integer,
  observed_at timestamptz
)
```

Exact contract:

* no input arguments, defaults, variadic arguments or overloads;
* exactly one row and four columns with OIDs `uuid`, `int8`, `int4`,
  `timestamptz` in that order;
* `cluster_identity` is non-null/nonzero; `cluster_epoch > 0`;
  `catalog_version` equals the frozen Schema 55 startup-catalog version;
  `observed_at` is the database statement timestamp and is non-null;
* SQL-language `STABLE`, `SECURITY DEFINER`, non-leakproof, parallel unsafe;
* owner `w2cpay_state_owner`; fixed `search_path=pg_catalog, infra`,
  `TimeZone=UTC`, `DateStyle=ISO, YMD`, `row_security=on`;
* its single SQL statement reads only the singleton epoch relation and fails
  closed on zero, duplicate or malformed rows;
* EXECUTE is granted exactly to `w2cpay_m55_request_dispatcher`,
  `w2cpay_m55_reconciler`, `w2cpay_m55_primary_promoter` and the owner;
  PUBLIC, legacy roles, owners other than the reviewed owner, and all other
  runtime capabilities receive no EXECUTE;
* each of the three frozen capability allowlists is amended to include this
  function. There is still no relation/column SELECT grant;
* the function returns no LOGIN name, token, DSN, tenant, request, payment or
  wallet data and performs no mutation.

Because this is `SECURITY DEFINER`, its body necessarily observes the owner as
`current_user`. The function therefore validates `session_user` and its exact
single reviewed capability membership; the outer caller-scoped statement must
first require `session_user = current_user` before invoking it. Membership uses
`ADMIN FALSE, INHERIT TRUE, SET FALSE`. Together these checks make identity
exchange, dual-capability membership and `SET ROLE` fail closed, while Go
independently verifies the complete role graph.

## Startup preflight composition

The Go preflight should execute one bound, read-only catalog statement per new
connection. That statement combines the identity function with `pg_catalog`
checks for:

* PostgreSQL 16, exact database, `pg_is_in_recovery() = false` and
  `transaction_read_only = off` before accepting a writable primary pool;
* exact `session_user = current_user`, expected LOGIN attributes, sole expected
  capability membership and membership options;
* safe search path and exact allowlisted application name;
* actual TLS state from the current backend's `pg_stat_ssl` row;
* the default narrow `pg_control_system`/`pg_control_checkpoint` ABI and ACL,
  system identifier, current/previous timeline and current database OID;
* exact function OIDs/ordered result OIDs, owners, security flags, proconfig,
  lack of overload/defaults and exact ACLs;
* no relation, sequence, schema-CREATE, cross-capability, PUBLIC or legacy-role
  privilege;
* the four-column identity row and expected deployment cluster identity/epoch.

All three pools must return the same database, cluster identity, epoch and
catalog version. A configured deployment epoch must equal the database epoch.
The promoter pool is opened only by the separate promotion component.

The probe runs again after the reviewed pool reset (`DISCARD ALL`, restore
application name and safe search path) before a reused connection is accepted.
Any mismatch closes that connection; it is never repaired silently with
`SET ROLE` or a fallback DSN.

## Central 15-column probe versus minimal identity ABI

| Property | Central SECURITY DEFINER probe | Minimal identity + Go catalog statement |
|---|---|---|
| Privilege | Needs broad catalog and relation inspection inside a powerful function | SECURITY DEFINER reads only the epoch singleton; ordinary catalog visibility remains caller-scoped |
| ABI stability | Every new catalog check can change a wide result ABI | Four business identity fields stay stable; validation policy evolves in unwired Go |
| TOCTOU | A PL/pgSQL probe with multiple SPI statements may observe multiple READ COMMITTED snapshots | One outer SQL statement receives one statement snapshot for identity and catalog evidence |
| Trust concentration | A single boolean/`READY` asks Go to trust hidden server-side policy | Go validates typed raw facts and exact expected constants fail closed |
| Testability | Fault injection tends to require hidden modes or mutation inside the probe | Each returned fact and catalog predicate can be mutated independently in a disposable fixture |
| ACL audit | Shared broad probe becomes a large fourth runtime surface | Shared function is a narrow, non-secret read-only exception explicitly added to all three allowlists |
| Session pollution | Can accidentally normalize or conceal dirty state | Caller-visible catalog statement detects dirty state before accepting the connection |

The central 15-column design is rejected as the production contract. It mixes
application identity with changeable catalog policy, creates a high-authority
oracle and encourages a single `READY` decision whose internals are difficult
for the client to verify. A disposable fixture may expose extra diagnostic
columns, but the runtime must not depend on a fixture-only ABI.

## TOCTOU boundary and limitations

No startup probe permanently freezes catalog or role state. A privileged owner
can change ACLs after preflight. Mitigation is defense in depth:

1. one-statement snapshot validation on every physical connection;
2. transaction-local command boundary checks for high-risk payment commands;
3. exact migration/catalog hashes and deployment drain during DDL;
4. periodic readiness revalidation and fail-closed pool retirement;
5. database audit/monitoring for role, ACL and function-definition changes.

The identity function does not establish payment truth and must never be used
as chain, ledger or invoice evidence.

## Mandatory red-team evidence before implementation

1. Review and freeze the four-column ABI, OIDs, owner and three-capability ACL.
2. Prove the single SQL statement has one row/cardinality and one statement
   snapshot; zero/duplicate/malformed identity fails closed.
3. Exercise all three real non-superuser LOGINs against one PG16 primary.
4. Reject identity swaps, dual/wrong capability, wrong database/cluster/epoch,
   recovery/read-only/TLS mismatch and unsafe application/search path.
5. Reject catalog ABI/owner/ACL/role-graph mutation and all direct relation or
   sequence access.
6. Dirty and reuse each pool connection; only the reviewed reset plus a fresh
   preflight may return it to service.
7. Prove zero Schema 55 migration, production provisioning and runtime wiring
   until this amendment and its fixture are independently accepted.
