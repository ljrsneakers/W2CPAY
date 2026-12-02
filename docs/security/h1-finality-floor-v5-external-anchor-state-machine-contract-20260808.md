# H1 Floor V5 external-anchor state machine contract

Date: 2026-08-08. Status: frozen isolated candidate, not production admission.

## State and anchor projection

Canonical state schema: `w2cpay.finality-trust-floor.v5`.

V5 extends the complete V4 state with a positive anchor epoch, finalized anchor
checkpoint SHA-256 and pending prepare SHA-256. The anchor signs an exact
canonical projection containing the complete V4 operational state and anchor
epoch. The projection deliberately excludes checkpoint and pending-prepare
digests, avoiding a circular digest dependency while retaining all money-safety
and replay-relevant Floor fields.

Projection schema:
`w2cpay.finality-trust-floor-anchor-projection.v1`.

## Anchored commit

`CommitAnchoredV5` executes under the exclusive Floor lock and requires no
existing pending prepare. It verifies:

1. exact compare-and-swap of the complete current V5 state;
2. current external checkpoint epoch, projection digest and locally pinned
   checkpoint digest;
3. authenticated verifier handoff against the exact locked V5 bytes;
4. operation receipt and consumed-challenge replay rules;
5. external prepare binding the current checkpoint/projection, deterministic
   next projection, next epoch, handoff receipt digest and operation.

It then atomically writes the operational transition, consumed challenge,
incremented anchor epoch and pending prepare digest. It retains the previous
finalized checkpoint digest until finalization.

## Finalization and recovery

`FinalizeAnchorV5` verifies the threshold-signed next checkpoint chains from the
previous checkpoint and exact prepare, then matches its epoch and Floor digest
to the pending local state. One atomic local replacement installs the new
checkpoint digest and clears pending state.

Additive `CommitAnchoredV5OrRecover` and `FinalizeAnchorV5OrRecover` entry points
preserve the strict APIs while closing the lost-response crash window. They
canonicalize the caller's exact pre-state, derive one deterministic post-state,
and compare the locked file bytes against only those two complete canonical
states. Exact pre-state performs fresh verification and may write once; exact
post-state replays the historical signed evidence and returns without writing;
every near miss conflicts.

Commit recovery uses the verified Handoff attestation `SignedAt` as the sole
deterministic operation and consumed-ledger cutoff. Fresh verification still
uses the current Store clock and enforces `SignedAt <= Prepare.IssuedAt <=
observedNow` plus the strict overlap `Prepare.IssuedAt < Handoff.ValidUntil`.
Equality fails closed, so historical recovery can never compose two documents
that were individually valid but never valid at the same instant. The caller
must supply the durable expected canonical Handoff
Receipt bytes. The Store validates that artifact and requires byte-for-byte
equality with the independently derived signed receipt before any write.
Finalize recovery uses the signed next checkpoint's `IssuedAt` for historical
replay and the current Store clock for a fresh write.

A signed checkpoint created within the prepare authorization window may be
reconciled after the short prepare window expires. This prevents a process
outage from permanently stranding a legitimately finalized transition.

While pending, ordinary validation and new commits fail closed. The legacy
strict APIs continue to conflict on repeats. The additive recovery APIs accept
only the exact deterministic post-state and never rewrite it.

## Restore fence

`ValidateAnchorV5` compares a finalized local Floor against the independently
supplied latest witness checkpoint. Epoch, projection digest and checkpoint
digest must all match exactly. A restored epoch-1 Floor presented with the
latest epoch-2 checkpoint is dynamically rejected as rollback.

## Remaining boundary

The tests use deterministic signed witness fixtures; they do not implement a
real non-rollback witness. Production still requires TPM NV or an independently
operated durable compare-and-swap witness, exact remote idempotency-result
replay, authenticated transport, protected trust provisioning, and availability
policy. The recovery commands are isolated candidate wiring only; V5 remains
unwired from production deployment and all money paths. H1 remains open.
