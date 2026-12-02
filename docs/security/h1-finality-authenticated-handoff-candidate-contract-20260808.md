# H1 authenticated verifier-to-floor handoff candidate contract

Date: 2026-08-08. Status: frozen isolated candidate, not production admission.

## Scope

This package authenticates a verifier result before a protected-floor operator
may consider an operation receipt. It replaces reliance on a forgeable
self-hashed operation receipt with an Ed25519 verifier identity anchored in an
exactly pinned, canonical trust store. It has no filesystem, database, network,
payment, webhook, outbox or floor-mutation capability. H1 remains open.

## Canonical objects

All objects are exact canonical JSON, reject duplicate or unknown members, and
are limited to 256 KiB. Raw URL-safe base64 decoding is strict.

- Trust store: `w2cpay.finality-verifier-handoff-trust-store.v1`.
- Challenge: `w2cpay.finality-verifier-handoff-challenge.v1`.
- Attestation: `w2cpay.finality-verifier-handoff-attestation.v1`.
- Receipt: `w2cpay.finality-verifier-handoff-receipt.v1`.

The caller supplies the exact lowercase SHA-256 pin of the trust-store bytes.
The store has a monotonic sequence, a maximum 365-day validity window and at
most 32 keys. Keys are strictly sorted, public keys are unique, and operation
and build allowlists are strictly sorted without duplicates. A revocation
sequence at or below the store sequence makes a key unusable.

## Challenge and signed binding

The operator challenge contains an unpredictable 32-byte nonce, one permitted
floor operation, the exact pre-operation Floor snapshot SHA-256 and a validity
window of at most five minutes. The verifier attestation binds:

- SHA-256 of the exact canonical challenge;
- SHA-256 of the exact operation receipt file;
- operation and expected pre-operation Floor snapshot SHA-256;
- exact verifier build SHA-256;
- verifier, trust-root and key identities;
- signed-at and expiry timestamps, with a maximum five-minute lifetime.

Signature preimage:

`W2CPAY_FINALITY_VERIFIER_HANDOFF_V1 || 0x00 || canonical_attestation_without_signature`

The attestation expiry cannot exceed the challenge, trust-store or verifier-key
expiry. Verification rejects future signatures, expired objects, unauthorized
builds or operations, revoked keys, identity substitution, and any receipt,
challenge, operation, Floor or build mismatch.

## Receipt and stable failures

The canonical self-hashed handoff receipt records all authenticated bindings
and is valid only until the signed attestation expires. Its digest domain is:

`W2CPAY_FINALITY_VERIFIER_HANDOFF_RECEIPT_V1 || 0x00 || canonical_receipt_without_receipt_sha256`

Stable exits 139..145 represent trust store, challenge, attestation, signature,
time, binding and internal failures respectively.

## Mandatory operator integration still open

This isolated core does not consume challenges. The protected-floor operator
must generate and durably record each nonce, compare the challenge Floor digest
to a post-lock snapshot, validate the operation-specific receipt itself, and
atomically consume the nonce with the Floor transition. Reuse after success,
failure ambiguity or process restart must fail closed. Trust-store/build pins
must come from protected deployment configuration rather than unrestricted CLI
flags.

Until that integration and its crash/replay tests exist, an authenticated
handoff receipt grants no production authority and cannot enable PAID,
webhooks, outbox release or any money-path transition.
