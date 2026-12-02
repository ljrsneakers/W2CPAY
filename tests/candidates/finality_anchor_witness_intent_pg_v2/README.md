# Finality anchor Witness durable-intent PostgreSQL Store V2 candidate

Status: **isolated, non-authorizing candidate; H1 remains open**.

This directory exercises `internal/finalityanchorwitnessintentpgv2`, a pgx
implementation of the isolated
`finalityanchorwitnessintentv2.TransactionalStoreV2` boundary. The candidate is
absent from production migrations, `ReleaseSchemaMax`, Workflow, the Witness
HTTP client/server, admission, payment effects, and deployment wiring.

## Frozen boundary

- A Store is constructed for one protected database principal and the sole
  `CREATOR` mode. Request JSON cannot choose either value. PostgreSQL binds
  `session_user` independently to that principal and mode.
- Every creation uses one explicit `READ COMMITTED READ WRITE` transaction,
  forces `synchronous_commit=on`, invokes the core callback exactly once, and
  never transparently retries `COMMIT` or the callback. This setting proves
  only the configured current primary's local WAL-flush acknowledgement; it is
  not HA replication, failover, backup, or restore durability evidence.
- Before any authority load, `begin_creation_v2` obtains domain-separated
  transaction advisory barriers for IntentID, global EffectID, and
  `(principal,idempotency)`. Hash collisions are deduplicated and all signed
  bigint lock IDs are acquired in global ascending order.
- Protected authority is loaded only from locked PostgreSQL rows. The current
  policy root, exact business-effect authorization, immutable endpoint
  manifest, CA-bundle generation, request bytes/digest, principal binding,
  namespace, operation, idempotency key, EffectID, and policy revision must all
  agree. `insert_or_load_resolve_only_v2` revalidates the same authority inside
  the same transaction; it does not trust the earlier Go snapshot.
- A single `durable_intents` row carries canonical raw bytes and every scalar.
  Its primary/unique constraints enforce `UNIQUE(intent_id)`, global
  `UNIQUE(effect_id)` across principal rotation, and
  `UNIQUE(principal_id,idempotency_key)`. The insert-or-load primitive looks up
  all three keys and accepts `EXACT_EXISTING` only when all resolve to the same
  byte-identical, self-consistent row. A complete different binding is a stable
  conflict; malformed, partial, or digest-inconsistent protected state is a
  Store invariant failure. Neither case grants a permit.
- The row starts at `RESOLVE_ONLY` on its first known commit. Only a known
  successful commit of a genuinely new insert lets the pure Creator mint one
  process-local, sealed permit. Existing exact rows, failed/rolled-back
  transactions, and ambiguous commit acknowledgements expose no permit.
- Runtime Go issues only `SELECT` calls to three fixed-search-path
  `SECURITY DEFINER` primitives. Runtime roles have no table/sequence DML,
  TEMPORARY, helper-function, provisioning, or revocation authority.
- `ErrCommitUnknownV2` dominates mixed/wrapped error trees unless every branch
  carries positive no-send/rollback evidence. `SafeToRetry` is examined on the
  exact wrapper where pgx records it; a safe sibling never hides EOF or another
  ambiguous branch. Unknown commit recovery may only re-enter creation with the
  exact stored spec behind the same barriers: committed means
  `EXACT_EXISTING`/no permit, rolled back means a later known-new insert may mint
  the sole permit.

The one-shot gate proves only that dispatch material was released once by this
process. It does not prove physical Witness wire-attempt cardinality. A future
trusted bridge must consume it directly into the strict one-shot mTLS client;
no repeatable raw-request accessor is provided here.

## Protected writer and production STOPs

The candidate-only `revoke_effect_authorization_v2` demonstrates the required
lock order: policy root first, then effect authorization. Direct effect updates
are trigger-rejected. Provisioning in the fixture remains owner-only test SQL.
A production protected provisioning/revocation writer, its authorization
model, and its root-to-effect-to-manifest lock protocol are still a STOP; the
candidate must not be promoted by copying fixture DML.

Additional production STOPs remain:

- no sealed endpoint-manifest bridge proves that intent creation, the actual
  mTLS client configuration/result, and admission use the same canonical CA
  DER bundle, server/client SPKI mappings, authority/SNI/ALPN/path profile, and
  policy digest;
- no protected business-effect adapter derives the global EffectID and exact
  request authorization from production business state;
- no trusted dispatch sink connects the process-local permit to one physical
  network attempt;
- no local consumption/admission transaction is wired to Workflow or payment
  effects;
- no leader/failover fencing, restore high-water manifest, production
  migration, operational key rotation, or production monitoring exists.

Consequently the package remains non-authorizing and cannot be used as a
Workflow or payment authority.

## Test evidence

The lifecycle runner verifies:

- gofmt, race-enabled unit/AST tests, a separate atomic statement-coverage gate
  of at least 80% for the pgx Store, and absence of production imports;
- fixed SQL ABI, callback-once behavior, defensive canonical comparisons,
  384 KiB durable-document scan bounds, and conservative joined/wrapped COMMIT
  classification;
- catalog ownership, fixed `SECURITY DEFINER` search paths, exact runtime
  EXECUTE grants, no runtime table DML/TEMPORARY privilege, three-key database
  uniqueness, synchronous commit, runtime principal binding, and isolation
  rejection;
- 100 real concurrent same-spec creators producing exactly one known-new
  process-local permit, 99 exact resolve-only outcomes, one durable row, and no
  permit for same-key/different-body, same-intent/different-effect, or
  cross-principal reuse of the global EffectID;
- a real rollback leader holding the stable barrier while a follower waits;
  only after rollback may the follower insert known-new, and a third call is
  exact existing with no permit;
- policy-root, effect-authorization, and endpoint-manifest locks held through
  synchronous commit; protected revocation both after and before creation;
- fail-closed handling of canonical-row tampering and a missing protected
  association;
- a one-shot PostgreSQL wire proxy that forwards a complete real pgx
  transaction, observes upstream `CommandComplete(COMMIT)` and idle
  `ReadyForQuery`, then suppresses both from the client. The first Creator must
  return `UNKNOWN` with no permit; a fresh direct Creator must return the exact
  stored row as `EXISTING_RESOLVE_ONLY`, still with no permit and cardinality
  one; a second one-shot proxy/fresh database uses a deferred COMMIT constraint
  to prove the opposite terminal state: upstream emits ErrorResponse plus idle
  ReadyForQuery with no COMMIT CommandComplete, both are suppressed, the first
  result remains `UNKNOWN`/no permit with zero rows, and only a fresh exact
  attempt may become the single known-new permit before all later exact calls
  become resolve-only.

Run only with repository-owned, digest-pinned disposable lifecycle resources:

```powershell
$env:W2CPAY_RUN_FINALITY_ANCHOR_WITNESS_INTENT_PG_V2_CANDIDATE = `
  'I_UNDERSTAND_THIS_CREATES_AND_DESTROYS_ONE_DISPOSABLE_WITNESS_INTENT_PG16_FIXTURE'
pwsh -NoProfile -File tests/candidates/finality_anchor_witness_intent_pg_v2/run.ps1
```

The runner owns one PostgreSQL fixture, one explicit PostgreSQL data volume,
one disposable Go module-cache volume, one internal network, and two sequential
short-lived one-shot proxy containers. The committed and rolled-back lost-ack
cases each use a fresh database in that same fixture. Every resource has the
exact run labels required by `AGENTS.md`; logs
are bounded, cleanup verifies exact ownership, and residue must be zero. The
runner never performs broad pruning and never keeps a fixed long-lived fixture.
