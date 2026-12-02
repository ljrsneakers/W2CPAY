# Finality-anchor Witness dispatch PostgreSQL v2 candidate

This directory and `internal/finalityanchorwitnessdispatchpgv2` are an isolated
candidate only. They are not a production migration, Workflow adapter, payment
path, or production command. H1 remains open.

The add-on must be loaded after
`tests/candidates/finality_anchor_witness_intent_pg_v2/candidate.sql`. It adds a
separate NOLOGIN dispatch owner and `DISPATCHER` login binding. The owner gets
only exact base-schema `USAGE`, table `SELECT`/required FK `REFERENCES`, and
named barrier/invariant helper `EXECUTE`; it gets no base-table DML. The login
gets only dispatch-schema `USAGE` plus one fixed `SECURITY DEFINER` load/lock
primitive and has no direct table, creator, revocation, provisioning, TEMP, or
helper authority.

Base-table row locks are acquired only inside two fixed-search-path,
base-owner `SECURITY DEFINER` helpers. The independent dispatch owner receives
only `EXECUTE` on those helpers, so it never receives the `UPDATE` privilege
that PostgreSQL otherwise requires for `FOR SHARE`.

## Frozen source contract

`StoreV2` accepts only the complete scalar `CurrentEndpointSelectorV2` produced
by the dispatch bridge. Config fixes the database-login-bound principal and
`DISPATCHER` mode; neither Config nor selector can choose a CA, certificate,
credential locator, signer, or client.

One explicit READ COMMITTED read/write transaction uses one shared four-second
pre-callback context for BeginTx, SQL acquisition, public validation, and
signer acquisition, with fixed local `statement_timeout=4s`, `lock_timeout=3s`,
`idle_in_transaction_session_timeout=70s`, and `synchronous_commit=on`. The
lock order is:

1. dispatch runtime binding `FOR SHARE`;
2. the intent candidate's three domain-separated advisory IDs, deduplicated and
   sorted as signed `bigint` values;
3. current policy root/revocation row `FOR SHARE`;
4. active effect authorization `FOR SHARE`;
5. exact immutable manifest `FOR SHARE`;
6. exact CA generation and canonical CA material `FOR SHARE`;
7. current client-SPKI mapping and immutable credential generation `FOR SHARE`;
8. durable intent, global effect, and `(principal,idempotency)` unique paths
   `FOR SHARE`, all required to resolve to the same exact row.

The SQL returns one exact row. Go rejects zero or multiple rows, independently
parses the canonical durable intent, request, manifest, CA bundle, and public
certificate chain, and compares every selector scalar, raw byte string, digest,
revision, generation, and mapping. Only after all public material passes does a
local preconfigured credential-provider allowlist receive the DB-locked opaque
locator/principal/generation/SPKI comparator. Locators are IDs, never paths or
URIs. PostgreSQL stores no private key or PKCS#8.

The provider lease must pin one signer until synchronous callback completion.
`SignerV2`, `crypto.Signer.Public`, `crypto.Signer.Sign`, and idempotent
`ReleaseV2` must be stable, concurrency-safe, non-wire, and internally hard
bounded; `Public` has no context and therefore cannot be made safe by the Store
alone. The callback is invoked exactly once and never retried. The read/lock
transaction never commits: both callback success and callback error require a
known-successful signer release and PostgreSQL rollback. Only then is success
returned or the callback error returned by exact interface identity. Any
release/rollback ambiguity becomes `ErrCompletionUnknownV2`; raw transport,
provider, or PostgreSQL errors never escape.

Permit consumption occurs before any Store/provider call. Therefore every
pre-callback Store failure burns availability but cannot authorize another
wire attempt.

## Opt-in candidate evidence

The stable runner uses the repository Docker lifecycle, one disposable PG16
fixture, pinned PostgreSQL and Go images, an explicit data volume, bounded
failure diagnostics, and exact run-label cleanup. It installs the intent base,
this add-on, and the SQL contract before running the race-enabled package and
real-pgx tests. It is deliberately opt-in:

```powershell
$env:W2CPAY_RUN_FINALITY_ANCHOR_WITNESS_DISPATCH_PG_V2_CANDIDATE = `
  'I_UNDERSTAND_THIS_CREATES_AND_DESTROYS_ONE_DISPOSABLE_WITNESS_DISPATCH_PG16_FIXTURE'
./tests/candidates/finality_anchor_witness_dispatch_pg_v2/run.ps1
```

The real fixture proves a canonical CA/client certificate/durable-intent load,
one synchronous callback, signer release plus acknowledged rollback, and that
the runtime binding, root, effect, manifest, CA generation/material, client
mapping/credential, and durable row remain writer-blocking through the
callback. It also runs three differential calls to the base advisory helper,
each sharing only the intent, effect, or `(principal,idempotency)` domain, plus
the protected revoker on separate administrator connections.
`pg_blocking_pids` must identify the exact dispatch backend as blocker, and all
four calls must succeed only after callback completion. A committed
revocation-first case must invoke neither provider nor callback.

The backend-termination case deliberately kills the Store transaction while
the callback is still active, proves a protected row becomes writable before
the callback returns, and requires `ErrCompletionUnknownV2`. This composes with
the bridge package's source-error tests, which require UNKNOWN and a zero
observation; it does not claim that PostgreSQL supplied a continuous HA fence.

The Go AST contract also freezes the adapter's complete exported declaration
surface: its sole pool constructor, Config and Store layouts, pointer/value
receivers, the credential provider and lease interfaces, the redacted locator
accessors and serialization refusals, constants, and fixed error initializers.
Exported methods on unexported database adapters are included. Adding a raw
pool/transaction accessor, second signer acquisition route, mutable locator,
or caller-selected endpoint capability therefore requires an explicit
security-contract change.

## STOPs before production

- Ordinary PostgreSQL row/advisory locks are not an HA fence. Backend
  termination, database restart, idle-transaction kill, or primary failover can
  release locks while the callback's Witness mutation or detached recovery is
  still running. Detecting rollback failure afterwards yields UNKNOWN and zero
  observation, but cannot restore the lost current-policy proof. Production
  needs a durable lease/fencing epoch that the Witness verifies, or an
  equivalent crash protocol.
- The current mapping is immutable in this candidate. There is intentionally no
  rotation/provisioning writer. Any future writer must be a sole protected
  entry point using runtime binding -> advisory barrier -> root -> effect ->
  manifest/CA -> mapping order, with direct mutation denied and bidirectional
  deadlock/revocation tests.
- A production credential/HSM adapter must prove the signer and lease bounds;
  arbitrary `crypto.Signer` implementations can ignore cancellation or block.
- Restore is fail-closed. A restored database must keep all `DISPATCHER`
  bindings disabled until operators fence the old primary and reconcile
  Witness idempotency results plus policy, CA, and credential high-water marks.
  Backups may contain public certificate chains and opaque locator IDs only,
  never private-key material. This candidate has no restore/re-enable protocol.
- No Workflow/DB migration/production-command integration is authorized by
  this candidate.
- The entry point rechecks the login/owner role flags, memberships, TEMP,
  direct relation grants, and forbidden helper grants on every call. PostgreSQL
  catalogs do not provide a fence against a concurrent administrator
  `GRANT`/`ALTER ROLE`; a production control plane must serialize and monitor
  ACL changes outside this transaction.

Do not run this candidate with ad-hoc Docker commands. Use only the opt-in
runner above. Its `pg_terminate_backend` mid-callback evidence demonstrates
UNKNOWN/permit-spent behavior rather than claiming uninterrupted locks.
