# H1 protected external-receipt import contract

Status: **FROZEN DESIGN CANDIDATE — NO PRODUCTION AUTHORIZATION**

This contract defines the missing boundary between the release-built external
finality verifier/anchor chain and the isolated database activation fence. It
does not create a production migration, database role, grant, service, secret,
deployment or payment authorization.

## 1. Safety property

An external finality receipt becomes eligible for database settlement checks
only if one protected importer transaction:

1. verifies every canonical artifact and digest locally using pinned code and
   protected trust inputs;
2. proves the verifier handoff was consumed by the current monotonic trust
   floor and committed by the independently administered anchor witness set;
3. imports the complete immutable receipt projection, not caller-selected
   booleans or individual fields;
4. consumes the import nonce and advances the database checkpoint in the same
   transaction that creates the external-receipt row;
5. returns a deterministic readback receipt so an unknown commit is recoverable
   without repeating or reminting trust; and
6. holds the database trust fence until commit.

Any missing, stale, noncanonical, inconsistent, replayed, rolled-back,
unanchored or revoked artifact fails closed and creates no settlement-eligible
receipt.

## 2. Trust boundary and roles

The future importer is a one-shot, release-built Linux process. It runs outside
the API, worker, watcher and administrator processes. It must have:

- a dedicated non-superuser PostgreSQL login with no inherited membership;
- `CONNECT` plus `EXECUTE` on exactly one import entry point and one readback
  entry point;
- no schema `CREATE`, table DML, sequence, migration, settlement, outbox,
  invalidation or role-management capability;
- a direct TLS connection with full server certificate verification and a
  distinct client certificate bound to the database principal;
- protected absolute paths for its executable, configuration, trust stores,
  anchor CA, client certificate/key and input artifacts;
- owner, type, link-count and mode validation before and after use;
- an empty proxy environment, bounded context timeout, bounded input/output and
  no shell execution.

The API, worker, watcher, merchant, administrator and migration runtime roles
must not execute the import entry point or write import state.

The importer is not allowed to trust a digest merely because the same caller
provided both bytes and digest. Executable, policy, reviewer trust, handoff
trust, anchor trust, database server identity and client identity pins must
come from the protected runner authority.

## 3. Canonical ImportPackageV1 ABI

Schema: `w2cpay.finality-protected-import-package.v1`.

The package is strict canonical JSON: UTF-8, no BOM, no duplicate or unknown
members, no trailing bytes, bounded depth and size, and exact byte-for-byte
round trip. Binary canonical artifacts use unpadded strict base64url plus an
independent lowercase SHA-256 field.

The logical field order is frozen as:

1. `schema`, `verification_policy_version`, `import_id`, `import_nonce`;
2. `operation` (exactly `ACTIVATE_EXTERNAL_RECEIPT`);
3. `created_at`, `not_before`, `expires_at`;
4. `independence_bundle`, `independence_bundle_sha256`;
5. `stage1_receipt`, `stage1_receipt_sha256`;
6. `live_binding_receipt`, `live_binding_receipt_sha256`;
7. `signed_control_receipt`, `signed_control_receipt_sha256`;
8. `network_provenance_receipt`, `network_provenance_receipt_sha256`;
9. `second_routing_receipt`, `second_routing_receipt_sha256`;
10. `runtime_binding_receipt`, `runtime_binding_receipt_sha256`;
11. `egress_receipt`, `egress_receipt_sha256`;
12. `egress_network_receipt`, `egress_network_receipt_sha256`;
13. `admission_manifest`, `admission_manifest_sha256`;
14. `handoff_receipt`, `handoff_receipt_sha256`;
15. `composed_receipt_file`, `composed_receipt_file_sha256`;
16. `previous_floor_state_v5`, `previous_floor_state_v5_sha256`;
17. `floor_state_v5`, `floor_state_v5_sha256`;
18. `anchor_prepare`, `anchor_prepare_sha256`;
19. `anchor_checkpoint`, `anchor_checkpoint_sha256`;
20. `anchor_trust_store_sha256`, `handoff_trust_store_sha256`;
21. `verifier_build_sha256`, `importer_build_sha256`;
22. `database_target_sha256`;
23. `package_sha256`.

`database_target_sha256` is the domain-separated digest of the normalized
database name, server certificate SPKI, importer principal and exact import
routine identity. It prevents a valid package prepared for one authority from
being replayed into another database.

`package_sha256` is SHA-256 over:

```text
ASCII("W2CPAY_FINALITY_PROTECTED_IMPORT_PACKAGE_V1") || 0x00 ||
canonical_package_without_package_sha256
```

The package contains exact canonical artifact bytes. A projection containing
only parsed fields or `signature_verified=true` is never an acceptable input.

## 4. Required cross-artifact bindings

Before opening the import transaction, the importer must verify all existing
schema-specific ABIs and then prove:

- every embedded artifact digest equals its exact bytes;
- Stage 1 bundle/receipt, live binding, signed control, network provenance and
  egress receipts refer to the same bundle, source set and policy version;
- the handoff receipt's `receipt_file_sha256` equals the exact final composed
  receipt file carried by the package and its `expected_floor_sha256` equals
  the proposed floor;
- the handoff verifier build, verifier ID, trust root and key are authorized and
  unrevoked by the protected handoff trust store;
- the composed receipt file is a canonical trust-distribution receipt and
  `StateV5.current_bundle_sha256` equals that receipt's bundle digest; this
  trust-distribution bundle is distinct from the Stage 1 independence bundle
  and the two digests must not be conflated;
- the canonical admission manifest binds the exact Stage 1, live, network,
  second-routing, signed-control, runtime, egress and egress-network receipt
  digests; package field `admission_manifest_sha256` is SHA-256 of the exact
  canonical manifest file, while the manifest's own `manifest_sha256` is its
  domain-separated semantic digest. The trust-distribution receipt's
  `observer_manifest_sha256` equals the latter, so the anchored trust bundle
  commits the exact admission chain rather than merely coexisting with it;
- the previous StateV5 bytes equal the protected import checkpoint's current
  state digest; the handoff expected floor equals the exact previous StateV5
  byte digest, while Prepare current/next floors equal the corresponding
  `AnchorFloorSHA256V5` projections;
- `StateV5` contains the consumed handoff challenge and that challenge is still
  within its accepted validity model;
- `StateV5.pending_prepare_sha256` is zero in the finalized import state;
- `StateV5.anchor_epoch` and `anchor_checkpoint_sha256` equal the supplied
  canonical checkpoint;
- the supplied canonical Prepare binds the previous checkpoint, current floor,
  next floor, handoff receipt, operation and nonce, and the finalized checkpoint
  binds the exact Prepare digest;
- the checkpoint floor equals `AnchorFloorSHA256V5(StateV5)`, its threshold
  signatures are valid, and it extends the previous database checkpoint;
- none of the bundle, build, key, trust root or receipt targets appears in the
  cumulative revocation set;
- all validity windows exceed database admission time by strictly more than 30
  seconds.

## 5. Database candidate state

The isolated import candidate must add only a test schema containing:

- a singleton import checkpoint with anchor witness-set ID, epoch, checkpoint
  digest, floor digest, bundle sequence, bundle digest, rotation sequence,
  revocation sequence, generation and update time;
- an append-only import journal keyed by `import_id`, with unique nonzero
  `import_nonce_sha256` and `package_sha256`;
- immutable canonical-artifact records containing exact bytes and digests;
- one immutable projection linked to the existing candidate
  `external_receipts` row;
- one deterministic import result containing disposition, external receipt ID,
  checkpoint before/after, package digest, committed database time and result
  digest.

Raw private keys, passwords, bearer tokens and complete database connection
strings are prohibited.

## 6. Atomic import protocol

The only mutating entry point is conceptually:

```text
import_external_receipt_v1(import_id, canonical_package_bytes)
```

It must run at PostgreSQL `READ COMMITTED` and perform, in order:

1. acquire a transaction advisory lock derived from `import_id` without
   blocking indefinitely;
2. lock the shared finality trust-fence singleton `FOR UPDATE` because import
   advances trusted state;
3. lock the import checkpoint singleton `FOR UPDATE`;
4. read database time and validate the strict validity margin;
5. reject a different package under an existing `import_id` with SQLSTATE
   `23505` and return no success-shaped result;
6. return readback-only for a byte-identical committed import;
7. require checkpoint witness-set equality, exact previous-checkpoint digest,
   `next_epoch = current_epoch + 1`, nondecreasing bundle/rotation/revocation
   sequences, and cumulative revocation preservation;
8. consume the unique nonce, persist exact artifacts and create the derived
   external-receipt projection;
9. advance the import checkpoint and finality trust-fence generation exactly
   once;
10. create the immutable result digest and return it;
11. retain all locks until commit.

The database never parses arbitrary nested evidence into caller-selectable
trust facts. The importer supplies one canonical package and the database uses
a separately frozen deterministic projection ABI. The SQL candidate must
recompute every digest it can using `digest(..., 'sha256')` and compare all
redundant bindings.

## 7. Idempotency and unknown commit

`import_id` identifies one intended operation; `package_sha256` identifies its
exact contents. Outcomes are:

- absent ID: attempt one import;
- same ID and same package: read back the committed result with
  `result_authorized=false`;
- same ID and different package: conflict;
- same package under a different ID or repeated nonce: replay conflict;
- concurrent same ID: one winner; loser receives bounded retry classification;
- connection loss after commit: reconnect and read back by `import_id` plus
  `package_sha256`; never submit a replacement nonce or reconstructed package.

Readback proves database state only. It does not authorize a second settlement,
send or external effect.

## 8. Rollback and revocation behavior

An import cannot reduce anchor epoch, bundle floor, rotation sequence or
revocation sequence, change witness set, omit an earlier cumulative revocation,
or return to an earlier checkpoint digest. Restore procedures must compare the
database checkpoint with the independently held anchor before reopening import
or settlement. Database-behind-anchor and anchor-behind-database both fail
closed and require the existing ambiguous recovery protocol.

A newly imported revocation that affects an existing external receipt is a
covered trust invalidation. In the same exclusive fence transaction it must
invoke the unified containment protocol: unpublished effects become held and
published, acknowledged or uncertain effects become immutable escaped-risk
records before the import returns.

## 9. Required isolated tests

At minimum:

1. one complete canonical anchored package imports exactly once;
2. every embedded digest, schema and cross-artifact binding mismatch fails;
3. duplicate/unknown JSON members, padding, noncanonical timestamps and
   noncanonical artifact bytes fail;
4. stale package, receipt, key, trust, checkpoint and exact 30-second boundary
   fail;
5. wrong database target, importer build, verifier build, witness set or policy
   fails;
6. repeated nonce, repeated package, same-ID/different-package and
   different-ID/same-package fail as specified;
7. checkpoint rollback, epoch gap, fork, skipped previous digest and cumulative
   revocation omission fail;
8. two concurrent imports serialize without deadlock or partial state;
9. import/revocation versus settlement and sender ordering uses the same trust
   fence and proves exact containment;
10. connection loss after commit recovers one byte-identical result;
11. transaction rollback leaves no nonce, artifact, projection, checkpoint or
    generation change;
12. public and every existing runtime/provisioner role have zero capability;
13. production catalog fingerprint and `ReleaseSchemaMax=54` remain unchanged;
14. exactly one labeled PostgreSQL 16 fixture is cleaned with zero residue.

Tests must prove blocking with session IDs and lock evidence, never `sleep` as
the lock proof. Every failure asserts its SQLSTATE and zero unintended effects.

## 10. Non-claims and activation gate

A passing import candidate does not prove real source independence, protected
production key custody, live anchor administration, correct deployment,
database production readiness or safe merchant fulfilment. It must emit:

```text
H1_PROTECTED_IMPORT_CANDIDATE_OK|1
H1_PRODUCTION_IMPORT_AUTHORITY=ABSENT
H1_STATUS=OPEN
SCHEMA_MAX=54
```

Production activation requires a separate reviewed migration, catalog/ACL
manifest, protected importer deployment, live trust ceremony, backup/restore
and revocation drills, and explicit approval. Nothing in this contract
authorizes those actions.
