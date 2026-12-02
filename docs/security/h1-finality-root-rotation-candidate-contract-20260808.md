# H1 Stage 2d4 offline-root rotation candidate contract

Date: 2026-08-08. Status: frozen isolated candidate, not production admission.

## Scope

Stage 2d4 validates an offline-root transition using both the old and new root
thresholds. It has no filesystem, TPM, network, database, payment, webhook,
settlement, migration or deployment capability. H1 remains open.

## Roots and independence

Both roots use canonical `w2cpay.finality-offline-root.v1` documents. The old
root bytes must match the externally protected current root SHA-256. Each root
has a threshold of at least two, ordered unique key IDs, unique Ed25519 public
keys, and enough distinct operator and trust-root identities to satisfy its
threshold.

Old and new roots must have different root IDs and SHA-256 digests. Key IDs,
trust-root IDs and cryptographic public keys cannot overlap across the roots.
Operator continuity is permitted, but control of only the old or only the new
root cannot authorize rotation.

## Rotation statement

The canonical statement schema is
`w2cpay.finality-root-rotation-statement.v1`. It binds rotation ID, exact next
rotation sequence, previous rotation-envelope SHA-256, old/new root digests,
current trust-bundle digest and minimum sequence, and the issue/effective/
expiry timestamps.

The lifetime is no more than seven days. Verification occurs only from the
effective time until, but excluding, expiry. The complete floor binding must
equal protected current state. Rotation sequence cannot skip, repeat or
regress.

Both signature sets cover:

`W2CPAY_FINALITY_ROOT_ROTATION_V1 || 0x00 || canonical_statement`

Each set is ordered by key ID, has no duplicate signer, uses canonical Raw URL
Base64 Ed25519 signatures, is valid for the full effective window and reaches
its root threshold using distinct operator and trust-root identities.

## Receipt

The canonical self-hashed receipt schema is
`w2cpay.finality-root-rotation-receipt.v1`. It binds the exact envelope digest,
rotation chain, old/new roots, current trust-bundle floor, both signer sets and
effective window. It contains no status or production-admission Boolean.

## Stable exits

| Exit | Class |
|---:|---|
| 112 | `ROOT_ROTATION_OLD_ROOT_INVALID` |
| 113 | `ROOT_ROTATION_NEW_ROOT_INVALID` |
| 114 | `ROOT_ROTATION_CANONICAL_INVALID` |
| 115 | `ROOT_ROTATION_OLD_THRESHOLD_INVALID` |
| 116 | `ROOT_ROTATION_NEW_THRESHOLD_INVALID` |
| 117 | `ROOT_ROTATION_TIME_INVALID` |
| 118 | `ROOT_ROTATION_ROLLBACK` |
| 119 | `ROOT_ROTATION_BINDING_INVALID` |
| 120 | `ROOT_ROTATION_INTERNAL_UNAVAILABLE` |

## Remaining blockers

Production still requires a protected rotation floor, an atomic update that
changes root and rotation sequence together, offline key ceremony,
hardware-backed key custody, emergency compromise handling, TPM/verified-boot
binding, power-loss testing, independently reviewed packaging and Stage 3
admission. This candidate remains unwired.
