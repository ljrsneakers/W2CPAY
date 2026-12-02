# H1 Stage 2d3 monotonic trust-floor candidate contract

Date: 2026-08-08. Status: frozen Linux-only isolated candidate.

## Scope and non-authority

This component persists the rollback floor consumed by the signed Stage 2d3
trust-bundle verifier. It does not initialize trust, rotate an offline root,
verify a bundle, authorize payment, access PostgreSQL, publish webhooks, change
Compose or expose a network service. It is not wired to production and H1
remains open.

## State ABI

Canonical schema: `w2cpay.finality-trust-floor.v1`.

The exact state contains:

- pinned offline-root SHA-256;
- strictly positive minimum accepted sequence;
- exact current canonical trust-bundle SHA-256.

Unknown members, noncanonical JSON, trailing bytes, invalid digests, zero
sequence and oversized documents fail closed.

## Protected path

The path must be absolute and canonical. The containing directory and state
file must be owned by the configured Linux UID. The directory cannot be group
or world writable. The state and lock files must be regular files with exact
mode `0600`. All state, lock, temporary and rename operations are relative to
an `os.Root` directory handle. Symbolic links and traversal outside that root
are rejected.

These checks do not replace verified boot, read-only executable protection,
TPM sealing, MAC policy, mount protection or a separately administered UID.

## Read and advance

Reads take a shared advisory lock. Advances take an exclusive advisory lock
and perform compare-and-swap against the complete expected state.

An advance accepts only a canonical self-hashed Stage 2d3 receipt where:

- root SHA equals the persisted root;
- sequence is strictly greater than the persisted floor;
- receipt predecessor equals the persisted current bundle digest.

The successor state is written to a same-directory exclusive `0600` temporary
file, fully written, file-synced, atomically renamed, then directory-synced.
Only a canonical, UID-owned `0600` crash temporary file may be removed while
holding the exclusive lock. Any other residue fails closed.

An error after rename but before successful directory sync is an ambiguous
advance. Callers must reload; they must never infer rollback or overwrite the
new state from the error alone.

## Failure classes

- `TRUST_FLOOR_PATH_INVALID`
- `TRUST_FLOOR_STATE_INVALID`
- `TRUST_FLOOR_CONFLICT`
- `TRUST_FLOOR_ROLLBACK`
- `TRUST_FLOOR_IO_UNAVAILABLE`

## Evidence and remaining blockers

The isolated suite covers canonical state, permission and symlink rejection,
shared/exclusive lock cancellation, stale compare-and-swap, rollback, wrong
root/predecessor, receipt tamper, canonical crash-residue recovery, malformed
residue, atomic update, race execution and exact Docker-run cleanup.

Production still requires a privileged one-time initialization ceremony,
TPM/monotonic hardware binding, verified-boot root and executable pins,
power-loss/filesystem fault injection, backup/restore anti-rollback policy,
emergency revocation and a reviewed CLI/service boundary. No payment or
outbound admission may consume this candidate before those controls exist.
