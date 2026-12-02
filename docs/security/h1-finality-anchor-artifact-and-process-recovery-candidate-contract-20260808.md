# H1 finality anchor artifact and process recovery candidate contract

Status: **candidate only; H1 remains open**. This package is not wired into production commands, deployment manifests, migrations, or payment processing.

## Protected artifact store

- The store root is an absolute, clean Linux path owned by the configured UID with exact mode `0700`.
- Lock, temporary, and artifact files are regular files owned by the configured UID with exact mode `0600`; symbolic links are rejected.
- Artifact identifiers are lowercase SHA-256 digests. Final names are `<digest>.artifact` and reads rehash content before returning it.
- Empty artifacts and artifacts larger than 256 KiB are rejected.
- A store-wide advisory lock serializes recovery and writes. Lock acquisition observes context cancellation.
- Writes use an exclusive temporary file, file `fsync`, atomic rename, and directory `fsync`.
- A durable `.artifact.next` left by process termination is recovered to its content-addressed final name. If the final artifact already exists, byte equality is required before the temporary file is removed.
- Existing artifacts are immutable and idempotent: digest or byte disagreement fails closed.

Stable failure exits are 169 through 173 for path, digest, conflict, size, and I/O failure classes.

## Workflow crash boundaries

The candidate workflow is process-tested at all four boundaries after the durable side effect and artifact persistence but before the corresponding Journal advance:

1. remote prepare before `REMOTE_PREPARED`;
2. local commit before `LOCAL_COMMITTED`;
3. remote finalize before `REMOTE_FINALIZED`;
4. local finalize before `LOCAL_FINALIZED`.

For each boundary, a subprocess exits immediately with code 77. A new process opens the same protected Journal and artifact directory, calls the phase's `OrRecover` operation again, and reaches `LOCAL_FINALIZED`. Test effects are create-once durable files; the target phase has exactly two attempts but one materialized effect.

The local commit phase now resolves the exact canonical Handoff Receipt through
the Journal's content-addressed digest before invoking the operator. The Store
independently derives the receipt from signed evidence, and the Adapter rejects
operator output unless it contains the same bytes. Crash replay therefore
cannot substitute a self-consistent temporary receipt.

## Required verification

- Linux race-enabled tests for `finalityanchorartifact` and `finalityanchorworkflow` must pass.
- Artifact-store statement coverage must remain at least 80%.
- Workflow statement coverage must remain at least 80%.
- Operator Client, Local Operator Adapter, recovery command, and Floor Operator
  statement coverage must each remain at least 80%.
- Every Docker test run must use the W2CPAY lifecycle labels and finish with zero owned resource residue.

The managed runner uses one foreground, offline, non-root, read-only-source
container pinned by digest, checks formatting without rewriting the workspace,
uses `-count=1` plus atomic race coverage, and applies each enforced threshold
to an independent package profile. The six-package gate currently covers the
Artifact Store, Workflow, Operator Client, Local Operator, recovery command, and
Floor Operator; aggregate coverage cannot hide a weak package.
