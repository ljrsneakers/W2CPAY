# Protected controller verifier contract V2

This contract closes the gap between `ControllerAttestationV2` and the
PostgreSQL restore state machine. It is a design gate, not production authority.

## Trust boundary

PostgreSQL 16 `pgcrypto` does not provide Ed25519 signature verification. The
database therefore MUST NOT accept a caller-supplied public key, verification
time, `verified` boolean, or unsealed manifest as reconciliation authority.

A dedicated verifier process owns the only database login permitted to record
reconciliation. That login is a capability and MUST be unavailable to API,
Workflow, dispatcher, and general application processes. The verifier obtains
the controller public key from a protected immutable generation binding (HSM,
KMS, or externally durable controller registry), never from the request.

## Required verifier transaction

One explicit transaction MUST perform the following sequence without retrying
the callback or changing primaries:

1. lock the exact restore runtime binding and disabled incarnation;
2. lock the current controller-key pointer and immutable key generation;
3. sample `verified_at` once from the primary database clock;
4. return only key ID, Ed25519 public key, generation, and sampled time to the
   in-process verifier;
5. parse and verify the canonical `ControllerAttestationV2` and its manifest;
6. compare deployment, principal, incarnation, backup/cluster identities,
   controller key ID/generation, and evidence horizon;
7. recheck policy root, endpoint manifest, CA/client mapping high-water,
   unresolved intents, ARMED fences, admission journal, and Witness results;
8. atomically persist attestation raw/SHA, manifest raw/SHA, controller key ID,
   controller key generation, `verified_at`, and `valid_through`, transitioning
   only `DISABLED -> RECONCILED`;
9. synchronously commit with `synchronous_commit=on`.

Any error after COMMIT is sent is `UNKNOWN`. A fresh resolver must lock the same
incarnation and return only an exact persisted reconciliation or conflict. It
must never repeat Witness mutation or mint dispatch authority.

## Database capability shape

The existing controller login MUST lose direct `EXECUTE` on
`record_reconciliation_v2(..., manifest_raw)`. The replacement verifier login
has no table, sequence, schema-create, TEMP, role-membership, or generic helper
privileges. Its only reconciliation entry is a fixed-shape SECURITY DEFINER
transaction primitive used by the audited verifier adapter.

The primitive MUST require the complete canonical attestation and manifest
digests plus the locked controller-key generation. It must independently
reparse/recompute all bytes and compare them with the current protected rows.
This SQL comparison does not replace Ed25519 verification; the verifier login
and audited adapter are part of the trusted computing base until PostgreSQL is
fronted by a separately attested verification service.

## Rotation and restore rules

- Controller keys are immutable by `(deployment_root_id, key_generation)`.
- Rotation advances a protected current-key pointer monotonically and conflicts
  with reconciliation through the same deployment-root lock.
- Old keys may verify historical evidence only; they cannot reconcile a new
  incarnation after the pointer advances.
- A restored database starts with the verifier login disabled. External
  incarnation authority and controller-key high-water must be reconciled before
  the login is re-enabled.
- Private controller keys never enter PostgreSQL, backups, logs, test fixtures,
  or application configuration.

## Required executable evidence

The implementation runner MUST prove:

1. valid current-key attestation records the exact reconciliation;
2. wrong key, old generation, bad signature, noncanonical bytes, future-issued,
   expired, or post-verification-expired evidence records nothing;
3. key rotation and reconciliation serialize in both orders without deadlock;
4. commit acknowledgement loss resolves committed and rolled-back outcomes;
5. direct raw-manifest submission and all legacy entry points return `42501`;
6. controller/verifier ACL drift fails closed dynamically;
7. restore from an older key-pointer snapshot remains disabled;
8. race tests, atomic coverage at least 80%, bounded diagnostics, and exact
   Docker lifecycle residue zero.

Until this contract has a concrete protected key source, audited Go adapter,
PostgreSQL schema/ACL implementation, and the complete runner evidence,
`H1_RESTORE_REENABLE_PROTOCOL` remains `ABSENT`.
