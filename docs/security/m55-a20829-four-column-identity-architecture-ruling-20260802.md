# M55 A20829 four-column runtime identity — H1 architecture ruling

Date: 2026-08-02  
Scope: architecture decision only; no implementation, SQL or migration change  
Decision: **CONDITIONALLY ACCEPT the four-column application ABI; REJECT arbitrary prebuilt pools**

## Verified premise

Independent PG16.14 evidence supplied for this ruling establishes that an
ordinary LOGIN has default EXECUTE on `pg_catalog.pg_control_system()` and
`pg_catalog.pg_control_checkpoint()` and can read `system_identifier` and the
current checkpoint timeline without `pg_monitor` or an additional grant.

This removes the earlier reason to put PostgreSQL control identity inside the
application SECURITY DEFINER function. The Go probe can read control facts and
the application identity in one outer SQL statement and therefore one statement
snapshot. The query must use fully qualified `pg_catalog` functions and the gate
must still verify it is PostgreSQL 16 and that these exact built-ins are the
called catalog objects.

## Ruling 1 — the four-column ABI is sufficient, but only for application identity

The proposed exact ABI remains:

```sql
infra.read_paid_reconciliation_runtime_identity_v2()
RETURNS TABLE(
  cluster_identity uuid,
  cluster_epoch bigint,
  catalog_version integer,
  observed_at timestamptz
)
```

**Accept this ABI unchanged.** It is sufficient to expose the only facts that
cannot be obtained safely from caller-visible `pg_catalog`: application cluster
UUID, application promotion epoch, application catalog version and the statement
observation timestamp.

It is not sufficient as a complete startup probe by itself. Acceptance requires
one outer statement which combines the four-column row with independently typed
facts for database, server control identity, timeline, primary/read-only state,
session identity, role graph, TLS/session profile and exact catalog/ACL policy.
Go—not a server-returned READY boolean—compares every fact with frozen expected
values.

### Facts that must not be added to the function ABI

- **`pool_kind`: do not add.** Pool kind is a caller-side expected capability,
  not durable database identity. Returning it would invite trusting a label
  generated from the same potentially swapped connection. The outer statement
  returns the actual `session_user`, `current_user` and exact membership row;
  Go binds those facts to the typed dispatcher/reconciler/promoter input slot.
- **database name/OID: do not add.** Read exact `current_database()` plus its
  catalog OID in the same outer statement and compare both with configuration.
- **PostgreSQL `system_identifier`: do not add.** Read it directly from the
  fully qualified PG16 control function in the outer statement.
- **timeline: do not add.** Read checkpoint timeline directly from the fully
  qualified PG16 control function in that same statement. Compare it across the
  three connections and with the approved deployment/failover record where one
  exists.
- **recovery/read-only/server version/TLS/application name/search path: do not
  add.** These are current-backend/session facts and belong in the outer probe.

This split prevents application ABI churn while ensuring the four fields are
never mistaken for the complete capability decision.

## Ruling 2 — shared capability allowlist expansion is acceptable under exact limits

Adding this one function to all three capability allowlists is an acceptable,
minimal expansion because no direct epoch-relation SELECT is granted and the
function exposes no payment, tenant, request, wallet, credential or token data.
It is accepted only if all following H1 conditions hold:

1. exactly one no-argument regprocedure, exactly four ordered outputs with OIDs
   `uuid,int8,int4,timestamptz`; no overload, defaults or variadic form;
2. exactly one non-null row; nonzero UUID, positive epoch, frozen catalog version
   and statement timestamp; zero, duplicate or malformed state fails;
3. owner is the frozen NOLOGIN state owner; exact SECURITY DEFINER/language/
   volatility/parallel/leakproof/strictness and exact fixed `proconfig`;
4. function reads only the singleton identity/epoch relation and cannot mutate;
5. EXECUTE grantees are exactly the owner and the three M55 capability roles;
   PUBLIC, runtime LOGINs directly, legacy roles and other capabilities have no
   EXECUTE; default privileges cannot recreate access;
6. the function independently rejects `session_user <> current_user`, zero,
   dual, wrong or indirect capability membership, or membership options other
   than `ADMIN FALSE, INHERIT TRUE, SET FALSE`;
7. each pool's allowlist is expanded by exactly this regprocedure and no generic
   catalog, relation, helper or debug surface; and
8. ordinary access to PG16 control functions remains PostgreSQL's reviewed
   built-in default. Do not add `pg_monitor`, superuser or new grants merely for
   system/timeline reads.

The shared read function is an identity/readiness fact source only. It is not
payment truth and cannot authorize journal replay, reconciliation or promotion.

## Ruling 3 — accepting arbitrary prebuilt pools is an H1 design contradiction

A constructor taking arbitrary `*pgxpool.Pool` values cannot prove that required
`AfterConnect`/checkout-reset/`BeforeAcquire` semantics were installed. A pool
may pass three startup probes and later create a physical connection to a wrong
backend, reuse a polluted session, or skip revalidation. `pool.Config()` returning
non-nil callback fields proves only that some closures exist; function-pointer
comparison cannot prove closure configuration or behavior. A one-time wrapper
probe cannot intercept every future physical connection or checkout.

Therefore an API that both:

- accepts general prebuilt pools; and
- claims to guarantee callback-based connection lifecycle validation

is **REJECTED at H1**.

### Required primary design

The startup-gate package should own reviewed `pgxpool.Config` values and construct
the three pools itself:

1. accept typed dispatcher/reconciler/promoter configuration inputs, expected
   identities and a credential source;
2. deep-copy and validate each config before opening a connection;
3. reject pool/credential/config aliasing and all identity-slot swaps;
4. install package-owned `AfterConnect`, checkout/reset/`BeforeAcquire` and close
   behavior, composing only explicitly reviewed user hooks in a fixed order (or
   rejecting user hooks entirely for V1);
5. validate every physical connection with the one-statement probe;
6. run the three-connection collect/recheck cohort before atomically publishing
   typed handles; and
7. on any failure, close all pools and return no partial handle.

This is the preferred and least ambiguous contract.

### Narrow alternative if prebuilt pools are operationally mandatory

Do not accept a raw pool. Accept only an opaque `ValidatedPoolBinding` minted by
the same reviewed factory that created the pool and installed the callbacks. The
binding must cryptographically or structurally bind:

- exact pool instance and typed pool kind;
- canonical endpoint and credential-provider identity without exposing secrets;
- expected database/system identifier/timeline policy/application epoch;
- callback policy version and immutable gate configuration; and
- a single-use cohort nonce.

The gate must verify the binding cannot be forged, zero-constructed, copied to a
different pool, replayed after closure/epoch change or used in the wrong slot.
Merely documenting “the caller already installed callbacks,” accepting an
interface with a `CallbacksInstalled() bool`, inspecting non-nil callbacks or
requiring an operator assertion is not acceptable evidence.

## Required one-statement fact set

On each pinned connection, one bounded outer SELECT must return typed raw facts
covering at least:

- four application identity columns with exact one-row cardinality;
- PG16 version number, database name and OID;
- `system_identifier` and checkpoint timeline;
- recovery and transaction/session read-only state;
- `session_user`, `current_user`, exact LOGIN attributes and exact sole
  membership including ADMIN/INHERIT/SET options;
- TLS state/binding, application name and security-relevant GUCs;
- exact allowlisted function/catalog/owner/proconfig/ACL/default-ACL facts; and
- negative schema/relation/sequence/cross-capability privilege predicates.

The result may be a typed internal Go scan surface wider than four columns. That
does not expand the public production identity-function ABI. A single aggregate
boolean is forbidden; Go must validate raw typed facts and exact cardinality.

## Cohort and reconnect requirements

One statement gives atomic visibility only on one backend. It does not make the
three connections atomic. The coordinator must:

1. pin one independently created connection per typed pool;
2. collect all three attestations;
3. compare database OID, system identifier, timeline, application cluster UUID,
   epoch and catalog version;
4. re-read those changing cohort facts on all three pinned connections;
5. discard everything on drift/failover; and
6. publish all three typed handles atomically only after the recheck.

Every later physical connection must repeat the full one-statement validation.
Every checkout must enforce the reviewed reset/revalidation policy. A reconnect
or session-pollution failure retires the connection and makes readiness fail;
startup success is not a permanent waiver.

## Mandatory revision to the A20829 contract

The design candidate may retain the exact four-column SQL ABI and shared read-only
allowlist addition. Before implementation it must revise its Go ownership text
and API so that one of these is normative:

- **preferred:** the gate owns three `pgxpool.Config` values and creates/closes
  all pools; or
- **exceptional:** the gate accepts only factory-issued opaque validated bindings,
  never arbitrary prebuilt pools.

Any wording that accepts raw prebuilt pools while promising callback guarantees
is an unresolved H1 and blocks implementation acceptance.

## Final architecture disposition

| Question | Decision |
|---|---|
| Is the four-column ABI enough? | **Yes for application identity; no as a standalone startup decision.** |
| Add `pool_kind` to ABI? | **No; bind actual role facts to a typed caller slot in Go.** |
| Add database/system identifier/timeline to ABI? | **No; read them from fully qualified PG16 catalog/control functions in the same outer statement.** |
| Expand all three capability allowlists by this function? | **Conditionally yes, with the exact ACL/internal membership constraints above.** |
| Accept arbitrary prebuilt pools? | **No — H1 rejection. Gate-owned configs/pools are preferred; opaque factory bindings are the only acceptable exception.** |

This ruling authorizes design refinement only. It does not authorize Schema55,
role provisioning, pool construction in production, runtime wiring or activation.
