# H1 Stage 2d4 atomic root-rotation floor V2 contract

Date: 2026-08-08. Status: frozen Linux-only isolated candidate.

## Compatibility and scope

V1 remains unchanged for the Stage 2d3 Bundle-only candidate. V2 uses the new
canonical schema `w2cpay.finality-trust-floor.v2` and atomically binds Bundle
and Root-rotation state. V1 and V2 documents are never interpreted as each
other.

This package remains absent from production API, payment, webhook, database,
worker, watcher and Compose paths. H1 remains open.

## Exact state

V2 contains exactly:

- current offline-root SHA-256;
- minimum accepted Bundle sequence;
- current canonical Bundle SHA-256;
- current Root-rotation sequence;
- current canonical rotation-envelope SHA-256.

At rotation sequence zero, the rotation digest must be exactly 64 lowercase
zero characters. All other digests are lowercase SHA-256 values and the Bundle
sequence is strictly positive.

## Bundle advance

Under an exclusive lock, the store compares the complete caller-supplied V2
snapshot with current disk state. A canonical self-hashed Stage 2d3 receipt
must bind the current root, a strictly higher Bundle sequence and the current
Bundle digest as predecessor. Only the Bundle sequence/digest fields change;
rotation fields remain byte-equivalent.

## Root rotation

Under the same exclusive lock and complete-state CAS, a canonical self-hashed
Stage 2d4 receipt must bind:

- the current root as old root;
- unchanged current Bundle digest and minimum Bundle sequence;
- exactly the next rotation sequence;
- current rotation digest as predecessor;
- a different new root and rotation digest.

The receipt is rechecked at persistence time and must satisfy
`effective_at <= now < expires_at`. Root SHA, rotation sequence and rotation
digest change in the same file replacement; Bundle fields remain unchanged.

Writing uses the existing protected UID/mode/path checks, exclusive advisory
lock, same-directory temporary file, file `fsync`, atomic rename and directory
`fsync`. A stale caller receives conflict and cannot overwrite a concurrent
Bundle advance or Root rotation.

## Remaining blockers

The V2 state is filesystem monotonic, not hardware monotonic. Production still
requires TPM/verified-boot sealing, protected initialization and V1-to-V2
ceremony, root material installation coordinated with the atomic state change,
power-loss and rollback fault injection, backup/restore rules, emergency
revocation, reviewed CLI packaging and Stage 3 admission. This candidate is
not authority to rotate production trust.
