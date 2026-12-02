# H1 external Floor anchor protocol candidate contract

Date: 2026-08-08. Status: frozen isolated protocol core, not a deployed witness.

## Purpose and boundary

This candidate verifies evidence from an independently persisted,
non-rollback witness. It does not store witness state locally and does not claim
that an ordinary file, database row or container volume is rollback resistant.
It has no TPM, network, payment, webhook, outbox or production deployment
wiring. H1 remains open.

## Trust policy

Canonical trust schema: `w2cpay.finality-floor-anchor-trust.v1`.

The exact trust bytes are SHA-256 pinned. The witness set requires an Ed25519
threshold of at least two. Accepted signatures must use unique keys and must
also represent distinct operator-control IDs and distinct trust-root IDs.
Trust/key validity and revocation sequence are verified. Public keys and key IDs
are canonical, unique and strictly ordered.

## Checkpoint

Canonical schema: `w2cpay.finality-floor-anchor-checkpoint.v1`.

A threshold-signed checkpoint binds:

- witness-set ID;
- positive monotonic epoch;
- exact canonical Floor SHA-256;
- previous checkpoint SHA-256;
- authorizing prepare SHA-256;
- issue and expiry times.

Epoch one is the genesis checkpoint and uses zero predecessor/prepare digests.
Every later checkpoint requires non-zero predecessor and prepare digests.

Signature domain:

`W2CPAY_FINALITY_FLOOR_ANCHOR_CHECKPOINT_V1 || 0x00 || canonical_checkpoint_without_signatures`

## Prepare transition

Canonical schema: `w2cpay.finality-floor-anchor-prepare.v1`.

Before changing the local Floor, the external witness signs and durably records
a prepare statement binding the exact current checkpoint, current epoch/Floor,
next epoch/Floor, authenticated handoff-receipt digest, operation, unpredictable
32-byte nonce and a maximum five-minute validity window. The next epoch must be
exactly current plus one and the Floor digest must change.

Signature domain:

`W2CPAY_FINALITY_FLOOR_ANCHOR_PREPARE_V1 || 0x00 || canonical_prepare_without_signatures`

## Finalization and recovery states

The finalized checkpoint must chain to the exact current checkpoint and exact
prepare statement. Its epoch and Floor digest must equal the prepared next
values. This yields three distinguishable states:

- witness current, local current: safe to prepare;
- witness prepare pending, local current: complete or cancel according to the
  external witness policy; never create an unrelated transition;
- witness prepare pending or finalized, local next: finalize/reconcile only;
- witness ahead while local is older: restored local backup is detected and
  ordinary commits remain blocked.

## Stable failures and remaining work

Stable exits 146..153 represent trust, canonical, threshold, time, rollback,
binding, transition and internal failures.

This package only verifies signed protocol evidence. Production still requires
a real TPM NV or independently administered remote-witness implementation with
durable compare-and-swap, authenticated transport, quorum availability,
prepare cancellation policy, disaster recovery ceremony and integration with
Floor V4/V5 atomic transitions. Until then the external anchor is not present
and H1 remains open.
