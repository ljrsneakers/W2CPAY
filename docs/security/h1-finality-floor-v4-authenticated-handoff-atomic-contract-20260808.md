# H1 Floor V4 authenticated handoff atomic contract

Date: 2026-08-08. Status: frozen isolated candidate, not production admission.

## Scope

Floor V4 combines verifier-handoff authentication, post-lock Floor binding,
operation-specific receipt validation, replay consumption and the protected
Floor transition. It remains isolated from production payment, database,
outbox, webhook and deployment paths. H1 remains open.

Canonical state schema: `w2cpay.finality-trust-floor.v4`.

## Locked verification and transition

`CommitAuthenticatedV4` obtains the exclusive Floor lock before reading the
current state. Under that lock it:

1. compares the complete current state with the caller's expected state;
2. authenticates the canonical trust store, challenge, verifier attestation and
   exact operation receipt through the pinned verifier-handoff policy;
3. recomputes SHA-256 from the actual locked canonical Floor bytes and compares
   it to the verifier-signed expected Floor digest;
4. rejects an already-consumed challenge digest;
5. parses and applies exactly one bundle, rotation, revocation or recovery
   receipt using the V3 monotonic, time-window and cumulative-revocation rules;
6. records the challenge digest and signed expiry in the next Floor state;
7. atomically replaces the single protected Floor file.

No separate replay database or nonce file exists. Consequently a successful
Floor advance and challenge consumption cannot diverge across two filesystem
commits. A failed validation or failed transition writes neither result.

## Replay ledger

Consumed handoffs are strictly sorted unique challenge SHA-256 values. Entries
remain until their signed attestation expiry and are then eligible for pruning.
Expired attestations already fail cryptographic handoff verification, so
pruning does not reopen their replay window. The live ledger is bounded at 1024
entries; capacity exhaustion fails closed.

## Remaining blockers

The existing operator CLI is still V3 and is not yet wired to this method. The
next candidate must expose only authenticated V4 commit commands, source the
trust-store and verifier-build pins from protected deployment configuration,
and test concurrent replay, kill points, restart and restoration. V1-V3 APIs
remain compatibility candidates and grant no production authority.
