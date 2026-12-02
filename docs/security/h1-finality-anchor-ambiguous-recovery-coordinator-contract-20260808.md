# H1 anchor ambiguous-result recovery coordinator contract

Date: 2026-08-08. Status: frozen isolated candidate, not production admission.

## Purpose

The coordinator prevents blind retries after a remote witness prepare/finalize
may have reached the server but the response was lost, malformed or timed out.
It operates above the pinned mutual-TLS client and never weakens its transport,
canonical or evidence-digest checks.

## Authoritative witness state

Canonical evidence schema:
`w2cpay.finality-anchor-witness-state.v1`.

It binds the current checkpoint SHA-256, positive epoch and optional pending
mutation. Pending evidence binds request ID, idempotency key, expected
checkpoint SHA-256, evidence SHA-256 and mutation kind. The remote `latest`
operation is required to be linearizable with prepare/finalize compare-and-swap
writes; a stale replica response is not acceptable for this protocol.

## Prepare recovery

After an ambiguous prepare result:

- exact matching pending state is coordination evidence that the prepare likely
  reached the witness, but it is not the signed Prepare result artifact and
  therefore cannot advance the local workflow;
- a different pending mutation or changed checkpoint requires manual recovery;
- unchanged checkpoint with no pending allows exactly one retry using the same
  canonical request and idempotency key;
- a second ambiguous result triggers another authoritative query, never a
  second blind retry;
- matching pending after that query remains fail-closed until the witness can
  replay the exact idempotency result; every other state conflicts.

## Finalize recovery

After an ambiguous finalize result:

- unchanged expected checkpoint with a pending transition permits exactly one
  retry of the same canonical finalize request;
- changed/divergent checkpoint or missing pending state requires manual
  recovery;
- a second ambiguous result is inspected with another latest query, but no
  latest-state shape is converted into a finalized Checkpoint artifact;
- the request evidence digest identifies the finalize input wrapper and is not
  the digest of the resulting canonical Checkpoint.

The witness remains responsible for verifying signed prepare/checkpoint
evidence and enforcing its own idempotency and CAS rules. The coordinator never
turns conflicting evidence into success. `/latest` returns only canonical
`WitnessStateV1` coordination state; that response is never stored in the
mutation-artifact response slot or unpacked as a signed Prepare/Checkpoint.
Automatic recovery requires a future linearizable endpoint that replays the
byte-identical result artifact for the exact operation, request digest, and
idempotency key.

The additive wire, transaction, retention, and test proposal is documented in
`h1-finality-anchor-exact-result-replay-v2-design-20260809.md`. It is a draft,
not an implemented Witness capability.

## Outcomes and failures

Outcomes are direct success, retried success, recovered pending and manual
recovery required. `RECOVERED_SUCCESS` is reserved for a future exact
idempotency-result artifact and is never synthesized from `/latest`. Workflow
adaptation treats pending/manual as remote failure and accepts recovered success
only when a strict `RemoteArtifactV1` is present and verified. Stable exits
154..157 represent input, witness-state, conflict and unavailable failures.

## Boundary

Tests use a scripted linearizable witness client and cover direct success,
first/second ambiguity, safe single retry, pending fail-closure, rejection of a
latest snapshot as a mutation artifact, malformed state, definite TLS failure
and divergence. A real witness CAS server with atomic exact-result replay,
operator CLI orchestration and crash tests between every remote/local phase
remain open. H1 remains open.
