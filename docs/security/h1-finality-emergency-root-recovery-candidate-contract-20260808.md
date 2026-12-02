# H1 Stage 2d4 Emergency Root recovery candidate contract

Date: 2026-08-08. Status: frozen isolated candidate, not production admission.

## Scope

This candidate recovers from an explicitly revoked Active Root. Recovery is
authorized by a separately controlled Emergency Root and simultaneously
introduces a new Active Root and a new threshold-signed Trust Bundle. It has no
filesystem, TPM, database, payment or outbound capability. H1 remains open.

## Preconditions

The complete protected floor binds the compromised and Emergency roots,
current Bundle digest/sequence, current Root-rotation digest/sequence, current
Revocation digest/sequence and cumulative revoked targets. A `ROOT` target for
the exact compromised Active Root is mandatory; recovery cannot be used as an
ordinary Root-rotation shortcut.

Compromised, Emergency and new roots are pairwise isolated across root ID, key
ID, operator-control ID, trust-root ID and Ed25519 public key. Each root has
unique keys and threshold-separated operators/trust roots.

## Recovery statement

Canonical schema: `w2cpay.finality-emergency-recovery-statement.v1`.

The Emergency Root threshold signs a statement binding:

- exact next Root-rotation sequence and predecessor digest;
- current Revocation sequence and digest;
- compromised, Emergency and new Root digests;
- previous Bundle digest/sequence;
- new canonical Bundle digest and strictly higher sequence;
- issue/effective/expiry window of at most 24 hours.

Signature preimage:

`W2CPAY_FINALITY_EMERGENCY_RECOVERY_V1 || 0x00 || canonical_statement`

## New Bundle proof

The new Bundle is independently verified with the new Root threshold. It must
chain directly from the current Bundle floor and exactly match the digest and
sequence in the Emergency-signed recovery statement. This proves possession of
the new Root keys and prevents retaining a Bundle authorized only by the
compromised Root.

Recovery rejects a new Root, signer key, Bundle, verifier build or observer
manifest that appears in cumulative revoked targets. Historical revocations
cannot be erased by recovery.

## Receipt and stable failures

The canonical self-hashed receipt binds the recovery envelope, complete
rotation/revocation/floor context, all three roots, old/new Bundle facts,
Emergency signers, new Root Bundle signers, manifest/build pins and effective
window.

Exits 129..138 represent compromised Root, Emergency Root, new Root,
canonical, Emergency threshold, new Bundle, time, rollback, binding and
internal failures respectively.

## Remaining blockers

The isolated V3 candidate now provides an atomic floor transition that installs
the new Root and Bundle together. Production still requires protected new-root
material installation, TPM/verified boot, offline ceremony, power-loss and
restore testing, continuous revocation distribution and Stage 3
database/outbound fencing. These candidates do not restore production
authority.
