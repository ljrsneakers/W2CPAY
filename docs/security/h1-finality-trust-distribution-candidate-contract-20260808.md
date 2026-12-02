# H1 Stage 2d3 signed trust-distribution candidate contract

Date: 2026-08-08. Status: frozen isolated candidate, not production admission.

## Scope

Stage 2d3 authenticates a trust bundle that pins the Stage 2d2 observer
manifest and verifier build. It provides canonical encoding, an offline
Ed25519 threshold, signer control separation, explicit validity, append-only
digest chaining, key revocation sequence and a caller-supplied monotonic floor.

It has no network, database, payment, webhook, settlement, migration, Compose,
secret-loading or filesystem mutation capability. H1 remains open.

## Offline root

The canonical root schema is `w2cpay.finality-offline-root.v1`. The complete
canonical bytes are pinned by SHA-256 outside this package. The root contains
2..16 keys and a threshold of at least two. Every threshold-sized set must be
capable of using distinct operator and trust-root identities. Keys are ordered
by key ID and bind algorithm, canonical Raw URL Base64 Ed25519 public key,
validity and optional terminal revocation sequence.

Key IDs and cryptographic public keys are independently unique. Re-registering
one Ed25519 public key under multiple identities never contributes multiple
threshold votes.

Replacing the pinned root, persisting it on an unprotected path, or supplying
its pin beside attacker-controlled input is outside this candidate's trust
claim.

## Trust bundle

The statement schema is `w2cpay.finality-trust-bundle.v1`. It binds bundle ID,
strictly positive sequence, previous canonical bundle SHA-256, exact observer
manifest SHA-256, exact verifier build SHA-256, issue/not-before/expiry times
and policy version. Lifetime is at most 30 days.

Each detached signature covers:

`W2CPAY_FINALITY_TRUST_BUNDLE_V1 || 0x00 || canonical_statement`

Signatures are ordered by key ID, unique, canonical Raw URL Base64, valid for
the entire bundle window, and must reach the root threshold with distinct
operators and trust roots. A key whose nonzero revocation sequence is less
than or equal to the bundle sequence cannot sign that bundle.

## Rollback floor

The caller provides `(minimum_sequence, current_bundle_sha256)` from protected,
monotonic state. A bundle below the floor is rejected. A bundle at the floor
must equal the current digest. A bundle above the floor must name the current
digest as its predecessor. Skipping this atomic persistence step, restoring an
old floor, or updating the floor before verification voids the anti-rollback
claim.

## Receipt

The canonical self-hashed receipt schema is
`w2cpay.finality-trust-bundle-receipt.v1`. It binds the root and bundle digests,
sequence and predecessor, observer manifest and verifier build pins, exact
signer key IDs and expiry. It contains no generic verified/status/admission
boolean.

## Stable failures

| Exit | Class |
|---:|---|
| 100 | `TRUST_ROOT_INVALID` |
| 101 | `TRUST_BUNDLE_CANONICAL_INVALID` |
| 102 | `TRUST_BUNDLE_SIGNATURE_INVALID` |
| 103 | `TRUST_BUNDLE_TIME_INVALID` |
| 104 | `TRUST_BUNDLE_ROLLBACK_DETECTED` |
| 105 | `TRUST_BUNDLE_BINDING_INVALID` |
| 106 | `TRUST_BUNDLE_INTERNAL_UNAVAILABLE` |

## Required tests and remaining blockers

Tests cover threshold success, signer identity separation, signature tamper,
revocation, expiry, canonical member duplication, ordering, exact-current
floor, rollback, successor chaining, receipt self-hash, race execution and
Docker zero residue.

Production still requires an immutable/verified-boot executable and bootstrap
root, TPM or equivalent monotonic floor storage, atomic crash-safe floor
advance, emergency root/key revocation, signed build provenance, operational
key ceremonies, continuous re-attestation and fail-closed Stage 3 database and
outbound admission. No part of Stage 2d3 is wired to those paths.
