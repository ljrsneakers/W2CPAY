# M5 money-path owner-command Go contract candidate v2

Decision: **capability-disabled, unregistered and not deployable**.

`internal/moneypathfence` freezes an application-side ABI for a future
database-owned money-path command. It has no PostgreSQL adapter, migration,
database function, grant, `cmd` import, route, worker registration or production
constructor. The owner-function names in the registry are reserved contract
identities only; none is made reachable by this change.

## Closed command boundary

The v1 multi-call transaction protocol was rejected. It let a caller label an
arbitrary callback with a different operation, submit an incomplete chain-asset
list and self-report row locks, fingerprints and commit state.

V2 has no `Request`, caller-selected `Operation`, `ChainAssetIDs`, advisory key,
generic transaction or `Work` callback. `Command` is a sealed Go interface with
one concrete type per compiled registry entry. Every constructor accepts only:

1. `CommandID`: a canonical UUID which is also the immutable idempotency-ledger
   key; and
2. `BusinessRootIdentity`: the authoritative root UUID, expected non-zero
   generation, immutable intent digest and immutable authority digest.

The concrete command type fixes command kind, root kind, owner function,
isolation, database identities, GUC values and retry policy. External packages
cannot implement `Command` or initialize its private fields. A zero command is
invalid.

The intent digest canonically covers the requested transition and its payload.
The authority digest canonically covers merchant/tenant, actor, capability,
step-up, approvals, separation-of-duty evidence and reason, as applicable.
These are database-verifiable claims, not authority: the owner command derives
both from the locked root and rejects any mismatch before DML. The expected
generation pins every retry to the same immutable request snapshot.

The root is not a claimed fence scope. Examples are a discovery window,
finality probe, blockchain transaction, Invoice, recovery request or activation
impact assessment. The database owner command must resolve the root, authorize
it and derive the complete chain-asset/downstream-row closure. No application
input can add, remove or reorder an asset.

## Single registry

`commandRegistry()` is the package's only command inventory. Tests iterate that
registry and validate its invariants; they do not maintain another copied list
called “all money writers”. A separate database/grant inventory comparison is
still required before activation because Go cannot discover unregistered SQL
writers by itself.

All entries currently require `SERIALIZABLE`. No `READ COMMITTED` exception is
approved by this candidate. Registry descriptors reserve eleven distinct
executor login identities by responsibility: discovery, finality, matching,
reorg, reconciliation, manual review, Invoice lifecycle, wallet configuration,
chain-asset configuration, activation revocation and activation impact. The
post-COMMIT resolver reserves a different read-only login. This package exposes
no generic executor or executor constructor; the package-internal validator is
test-only and unreachable. Future operation-specific facades/pools/grants are
an activation prerequisite. Sharing one credential across these capabilities
is not an activation option.

| Command kind | Authoritative root |
| --- | --- |
| `DISCOVERY_WINDOW_MUTATION` | discovery window |
| `DISCOVERY_OBSERVATION_INGESTION` | discovery window |
| `DISCOVERY_AGGREGATION` | discovery aggregation |
| `DISCOVERY_PROMOTION` | discovery promotion |
| `FINALITY_PROBE_MUTATION` | finality probe |
| `FINALITY_ATTESTATION` | finality probe |
| `FINALITY_EVALUATION` | blockchain transaction |
| `FINALIZED_PAYMENT_MATCH` | blockchain transaction |
| `REORG_CONTAINMENT` | blockchain transaction |
| `PAYMENT_RECONCILIATION` | reconciliation work item |
| `DISCOVERY_RECOVERY` | discovery recovery request |
| `MANUAL_REVIEW_RESOLUTION` | manual-review case |
| `INVOICE_CREATION` | payment intent |
| `INVOICE_CANCELLATION` | Invoice |
| `INVOICE_EXPIRATION` | Invoice |
| `WALLET_CONFIGURATION` | wallet |
| `CHAIN_ASSET_CONFIGURATION` | chain asset |
| `ACTIVATION_REVOCATION` | activation attestation |
| `ACTIVATION_IMPACT_CONTAINMENT` | activation impact assessment |

The last five groups prevent configuration, activation containment and Invoice
lifecycle paths from silently existing outside the future common-fence review.

## One owner-command repository ABI

`Repository` exposes exactly one method:

```text
ExecuteOwnerCommand(context, CommandView) -> databaseResult
```

It does not expose `Begin`, `Tx`, `Exec`, scope resolution, fence acquisition or
an application callback. A production implementation must issue only the
registry-selected, owner-owned function. Inside one database transaction that
function must:

1. consume and verify the exact CommandID, root generation, intent digest and
   authority digest;
2. lock/create the immutable CommandID ledger entry;
3. derive the complete chain-asset closure from authoritative database joins;
4. derive all common advisory keys inside PostgreSQL, reject batch collisions
   and acquire signed `bigint` keys in numeric ascending order;
5. re-read and row-lock every scope after all common fences are held;
6. lock the complete operation-specific downstream set in the reviewed global
   order;
7. re-evaluate all money, finality, activation and authorization facts;
8. require non-empty, bounded target, mutation, audit and outbox effects and a
   strictly advanced root generation;
9. perform the business DML, audit append and outbox append atomically; and
10. store the typed ledger fields and `LedgerProofDigest` in the idempotency
   ledger before commit; post-COMMIT resolver fields are generated only later.

Splitting those phases into independently callable Go repository methods is not
an activation option.

The method's `databaseResult` return type is package-private. Consequently an
external package cannot implement `Repository` by manufacturing application
evidence. A future PostgreSQL adapter must live in this reviewed package and
scan the exact database ABI; this candidate deliberately provides no adapter or
constructor.

The generic `executor` and its constructor/method are package-private. Exported
typed command constructors are inert without a package-owned execution facade.
Production wiring must not export the generic validator or a repository that
can select a privileged login from caller-chosen command metadata.

Every registry entry also fixes the post-commit resolver identity to
`infra.resolve_money_path_command_v1`. That function name is reserved only; it
does not exist or receive a grant in this change.

## Database proof

Success requires an exact package-private `databaseResult` whose two proofs
bind:

- contract and owner-command ABI versions;
- command kind, CommandID, root kind/UUID, expected and resulting root
  generations, immutable intent digest and immutable authority digest;
- the fixed owner-function and resolver-function identities and command
  fingerprint;
- a 1..1024 count and digest of the complete database-derived chain-asset
  scope; zero or an unbounded scope is fail-closed;
- non-zero bounded counts plus canonical target-set, mutation, audit and outbox
  digests (targets/mutations up to 4096, audit entries up to 256 and outbox
  entries up to 1024); a non-zero digest of an empty set is not sufficient;
- a retry-trace digest and bounded attempt count;
- separate owner-command and post-commit resolver backend PID/start time,
  database OID and transaction ID snapshots;
- database deployment UUID, PostgreSQL `system_identifier`, externally fenced
  primary epoch/lease digest, timeline and observed WAL position;
- exact `session_user`, `current_user`, isolation, read-only state,
  `synchronous_commit`, `row_security` and canonical `search_path`;
- immutable-ledger binding, committed status and resolution mode; and
- ledger/resolution timestamps.
- a post-COMMIT `DurabilityWitness` containing the exact transactional commit
  marker/LSN, timeline ancestry, synchronous standby identity/policy digest,
  required and confirmed quorum, minimum standby apply LSN, external fencing
  authority/key version, lease validity window, validation time and external
  attestation digest.

Each registry descriptor carries operation-specific minimum effect counts;
this candidate sets every minimum to one. A future owner command may raise its
own minima only through a versioned registry/ABI review. The owner function
must enforce these minima before COMMIT; Go validation is a transport/contract
backstop and cannot undo an already committed defective function.

The required authority snapshot is currently:

```text
session_user = registry-selected operation capability login
current_user = w2cpay_state_owner
transaction_isolation = SERIALIZABLE
transaction_read_only = off
synchronous_commit = remote_apply
row_security = on
search_path = pg_catalog, pg_temp
```

The owner command is read-write `SERIALIZABLE`. The mandatory post-commit ledger
resolver uses the separate `w2cpay_money_path_resolver_login`, an independent
connection identity (PID plus backend start cannot equal the executor pair), a
distinct transaction ID, the same database OID/deployment UUID/system ID,
primary epoch/lease and timeline, and read-only `READ COMMITTED`. Its observed
WAL position cannot precede the executor's position. Both phases require
`synchronous_commit=remote_apply`, `current_user=w2cpay_state_owner`, exact
`row_security`/`search_path`, and `pg_is_in_recovery() = false`; replica or
cross-durability-domain evidence is rejected.

The owner/resolver `ObservedWALLSN` samples are not treated as the transaction's
commit LSN. Success additionally requires the resolver-only durability witness:
its commit LSN must follow the owner sample, the resolver sample and minimum
synchronous-standby apply LSN must cover that commit, confirmed standbys must
meet a non-zero quorum, and the externally fenced lease must cover the entire
owner-transaction-start through resolution window.

The deployment UUID must not be copied when restoring or cloning a cluster.
The primary epoch and lease digest must come from a reviewed external fencing
authority and be revalidated inside the owner/resolver functions. Merely
storing self-asserted values in the same database does not prevent split brain.

These identities do not create roles or grants. A future deployment may change
them only by incrementing the contract/ABI version and repeating the security
review.

Every string and byte field is domain-separated and length-prefixed. Times use
UTC PostgreSQL microsecond precision. The two phases are deliberately separate:

1. `LedgerProofDigest` is derived and stored by the owner command before COMMIT.
   It binds command/root generation/intent/authority/function identity, the
   complete scope and counted effect digests, retry trace/attempt count,
   executor durability identity, ledger binding and ledger timestamp. It
   contains no post-COMMIT fact.
2. `ResolutionProofDigest` is derived only after an independent primary
   resolver observes that immutable ledger. It binds the exact ledger proof,
   CommandID/fingerprint, resolver identity/function, the complete durability
   witness, committed status, resolution mode and resolution timestamp.

Changing a non-zero target or mutation digest without the corresponding ledger
and resolution proofs is rejected; non-zero booleans or arbitrary SHA-256
values are not authority. The proof digests detect field splicing, transport
drift and ABI mismatch. They are not signatures and cannot make an untrusted
adapter trustworthy. Authority comes only from the reviewed package-private
adapter scanning an exact owner-function ledger result and independently
resolving it on the authoritative primary. Until that adapter and PG16 evidence
exist, syntactically valid proof bytes are only contract-test data.

`ACKNOWLEDGED_COMMIT_LEDGER` and `AMBIGUOUS_COMMIT_LEDGER` are the only success
resolution modes. Even an acknowledged COMMIT requires an exact ledger proof;
the client-side return value alone is not payment truth.

## Retry and unknown COMMIT

The stable CommandID is created before the first transaction and is reused for
the complete logical invocation.

- Only SQLSTATE `40001` and `40P01` may retry.
- A retry starts a fresh `SERIALIZABLE` transaction and re-executes the complete
  owner command, never an individual statement or COMMIT.
- At most three attempts are allowed.
- The result carries a fixed two-slot SQLSTATE trace: exactly `attempt_count-1`
  entries must be `40001` or `40P01`, and all unused entries must be empty.
- Retry is permitted only because every registry entry requires an immutable
  CommandID ledger in the same transaction/durability domain as all effects.
- Cancellation stops new attempts. The package-internal executor never performs
  its own retry.

A non-abort COMMIT error, connection loss, timeout, panic or indeterminate
failover is not retry permission. Repository must resolve the same CommandID on
the authoritative writable primary after acquiring the reviewed command fence:

```text
COMMITTED + exact immutable proof -> return the stored result
DEFINITIVELY ABSENT -> unresolved recovery/manual-review state, no automatic replay
UNKNOWN / timeout / mismatch -> ErrCommitOutcomeUnknown, no replay
```

Replica absence is never authoritative. Failover with possible acknowledged
transaction loss remains UNKNOWN unless an RPO-zero or separately reviewed
timeline/external-effect protocol proves safe replay.

The package-internal executor converts every repository panic, including `panic(nil)`, to
`ErrCommitOutcomeUnknown`. Cancellation before the repository call stops the
command. If cancellation races with a normally returned exact COMMITTED proof,
the durable proof wins and Executor returns the Receipt; it must not mislabel a
commit as a pre-COMMIT cancellation. An invalid proof racing cancellation
preserves both error classifications. Recovery must reuse and resolve the
original CommandID.

## Activation blockers

No production writer may use this package until one reviewed rollout provides:

1. real owner functions and immutable CommandID ledgers for every registry
   entry, including reviewed canonical encoders for root intent/authority and
   all counted effect sets;
2. a database helper for common UUID fence derivation, batch collision refusal
   and signed-key ordering;
3. an authoritative primary resolver for ambiguous COMMIT which independently
   verifies the typed durability witness: unique deployment ID, exact commit
   marker/LSN, timeline ancestry, synchronous standby identities/quorum/apply
   positions and external fencing attestation. The lease must be continuously
   enforced at the storage/database-write boundary for the full transaction and
   COMMIT window; a function-entry check is insufficient;
4. a machine-generated comparison between all money-writing functions/grants
   and the Go registry, with unknown writers failing deployment;
5. PostgreSQL 16 multi-session tests for every cross-path pair, scope drift,
   cancellation/panic rollback, serializable retry, connection loss, failover
   ambiguity and zero advisory/session-lock residue;
6. a typed reviewed implementation identity/manifest added to the versioned
   contract, plus independent per-connection or per-activation catalog checks
   for regprocedure identity arguments, function OID/definition, language,
   `prosrc`/`probin`, deployment generation, owner, `SECURITY DEFINER`, fixed
   `proconfig` and least-privilege ACLs. Function names or self-reported digests
   are insufficient, and the offline migration role/DDL boundary must prevent
   catalog drift after verification;
7. operation-specific runtime facades, connection pools/secrets and EXECUTE
   grants so no process holding one capability can select manual-review,
   configuration or activation commands outside that capability; and
8. separate review of migration, grants, runtime wiring, monitoring and
   rollback.

Until then this package remains a compile-time contract and proof validator,
not a deployable payment capability.
