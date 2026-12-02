# H1 Stage 2d4 emergency-revocation candidate contract

Date: 2026-08-08. Status: frozen isolated candidate, not production admission.

## Scope

This candidate verifies an emergency revocation package using a dedicated
Emergency Root. It records revocation evidence only; until a protected floor
and every verifier consume that evidence fail-closed, it does not itself stop
payment, webhooks or other outbound effects. H1 remains open.

## Emergency-root independence

Active and Emergency roots are canonical offline-root V1 documents with
thresholds of at least two. Within each root, key IDs and Ed25519 public keys
are unique and threshold votes require distinct operator and trust-root IDs.

Across the two roots, root ID, key ID, operator-control ID, trust-root ID and
cryptographic public key cannot overlap. Compromise of the Active Root control
plane must not imply control of the emergency brake.

## Statement and targets

Canonical statement schema:
`w2cpay.finality-emergency-revocation-statement.v1`.

It binds the exact next revocation sequence, previous revocation-envelope
SHA-256, current Active Root, current Bundle digest/minimum sequence, sorted
unique targets and an issue/effective/expiry window no longer than 24 hours.

Allowed targets are:

- `ROOT` — must identify the current Active Root;
- `ROOT_KEY` — must identify a key in the Active Root;
- `TRUST_BUNDLE` — must identify the current Bundle;
- `VERIFIER_BUILD` — exact revoked build SHA-256;
- `OBSERVER_MANIFEST` — exact revoked manifest SHA-256.

The Emergency Root threshold signs:

`W2CPAY_FINALITY_EMERGENCY_REVOCATION_V1 || 0x00 || canonical_statement`

Signatures are ordered, unique, canonical Raw URL Base64 Ed25519 signatures,
valid for the complete effective window and threshold-separated by operator
and trust-root identity.

## Floor and receipt

The caller supplies current Active Root, Bundle floor, revocation sequence and
current revocation digest. Sequence must advance exactly by one and predecessor
must match. Verification succeeds only while
`effective_at <= now < expires_at`.

The self-hashed canonical receipt binds the complete envelope digest, Active
and Emergency roots, Bundle floor, revocation chain, exact targets, signer key
IDs and effective window. It contains no generic status/admission Boolean.

## Stable exits

Exits 121..128 map respectively to Active Root, Emergency Root, canonical,
threshold, time, rollback, binding and internal failure classes.

## Remaining blockers

Production still requires atomic persistence with Root/Bundle/Rotation state,
target evaluation in every verifier, emergency-root hardware custody,
protected initialization, replay-resistant distribution, continuous
revocation refresh, power-loss testing and the Stage 3 database/outbound fence.
This isolated receipt is not authority to mark or release a payment.
