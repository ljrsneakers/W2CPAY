# H1 Stage 2d3 trust-distribution CLI candidate contract

Date: 2026-08-08. Status: frozen Linux-only isolated candidate.

## Boundary

`finality-trust-distribution-verifier` exposes two commands only: `verify` and
`advance`. It is not installed in a production image, service, Compose file,
payment path, webhook path or database admission path. H1 remains open.

Every input path is absolute and canonical. Inputs must be UID-owned regular
files with exact mode `0600`; relative paths, symbolic links, file replacement
during reads, empty/oversized input and unexpected flags fail closed. The
configured UID must equal the effective process UID.

## Verify phase

`verify` requires exactly one each of:

- `--root`
- `--root-sha256`
- `--bundle`
- `--floor`
- `--uid`

It loads the protected floor under a shared lock, requires the floor root to
equal the CLI root pin, verifies the canonical offline root and threshold
signed trust bundle, applies the current monotonic floor and prints exactly one
canonical self-hashed Stage 2d3 receipt followed by LF. It never mutates floor
state.

## Advance phase

`advance` requires exactly one each of:

- `--floor`
- `--uid`
- `--expected-floor`
- `--expected-floor-sha256`
- `--receipt`

The expected-floor document is the exact snapshot used by the caller before
verification and is independently SHA-pinned. The receipt must be canonical
and self-hash valid. The floor store then takes an exclusive lock and performs
a complete-state compare-and-swap, root/sequence/predecessor validation and
durable atomic update. Success prints the new canonical floor followed by LF.

Stale expected state returns conflict. An error after a possible rename is
ambiguous; operators must reload the floor and never blindly retry with a
fabricated expected snapshot.

## Stable exits

- 100..106: Stage 2d3 root/bundle verification classes;
- 107: `TRUST_FLOOR_PATH_INVALID`;
- 108: `TRUST_FLOOR_STATE_INVALID`;
- 109: `TRUST_FLOOR_CONFLICT`;
- 110: `TRUST_FLOOR_ROLLBACK`;
- 111: `TRUST_FLOOR_IO_UNAVAILABLE`.

Errors emit only `{"class":"..."}` and LF. They do not disclose paths,
signatures, key material, file metadata or internal error strings.

## Remaining blockers

The CLI root SHA is still an input, not an immutable boot-time trust anchor.
Production requires verified executable/root provisioning, TPM or equivalent
sealing, an offline initialization and rotation ceremony, emergency
revocation, power-loss fault injection, protected clock, reviewed packaging
and Stage 3 admission integration. This candidate must remain unwired until
those controls and the full finality chain are independently reviewed.
