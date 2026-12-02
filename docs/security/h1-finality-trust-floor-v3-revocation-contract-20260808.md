# H1 Stage 2d4 atomic revocation floor V3 contract

Date: 2026-08-08. Status: frozen Linux-only isolated candidate.

## Compatibility and scope

V1 and V2 ABIs remain unchanged. V3 uses
`w2cpay.finality-trust-floor.v3` and atomically combines Trust Bundle, Root
rotation and Emergency Revocation state. Versions are never interpreted as
each other. The candidate remains absent from production payment and outbound
paths; H1 remains open.

## Exact state

V3 binds:

- current Active Root and dedicated Emergency Root SHA-256 digests;
- current Bundle digest and minimum sequence;
- current Root-rotation digest and sequence;
- current Emergency Revocation digest and sequence;
- a canonical sorted unique cumulative set of revoked targets.

The revocation set is never replaced by only the newest package. It supports
at most 1024 targets and preserves earlier targets across Bundle advances and
Root rotations. At sequence zero, rotation/revocation digests are exactly 64
lowercase zero characters.

## Atomic operations

All operations use the complete expected-state CAS and existing protected
path, lock, temporary-write, file-sync, atomic-rename and directory-sync
contract.

`ApplyRevocationV3` requires a canonical self-hashed emergency receipt bound to
the current Active/Emergency roots and Bundle floor, the exact next revocation
sequence and current revocation predecessor. Persistence rechecks its effective
window. Targets are unioned, sorted and deduplicated in the same atomic update.

`AdvanceBundleV3` rejects a receipt matching a revoked Active Root, signer key,
new Bundle, verifier build or observer manifest.

`RotateRootV3` rejects normal dual-threshold rotation when the old Active Root,
an old signer key or current Bundle is revoked. A compromised-root recovery
requires a separate Emergency-Root-authorized recovery contract and cannot
silently reuse normal rotation.

Neither successful Bundle advance nor Root rotation removes any revocation.

## Remaining blockers

All upstream candidate verifiers must consume a protected V3 snapshot before
performing expensive work and again at admission. Production also requires an
Emergency-Root recovery transition, TPM/verified-boot sealing, protected
initialization, continuous revocation refresh, power-loss/restore testing and
the Stage 3 database/outbound serialization fence. V3 is not production
authority.
