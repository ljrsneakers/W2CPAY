# H1 Floor V5 anchored operator CLI contract

Date: 2026-08-08. Status: frozen isolated candidate, not production admission.

## Commands

- `snapshot-v5`
- `commit-v5-bundle`
- `commit-v5-rotation`
- `commit-v5-revocation`
- `commit-v5-recovery`
- `finalize-v5`

All flags are exact: unknown, duplicate or omitted flags fail closed. Every
input is an absolute, mode-0600, expected-UID-owned stable regular file.

## Protected policy V2

Canonical schema: `w2cpay.finality-floor-operator-policy.v2`.

The policy independently fixes:

- handoff trust-store absolute path and exact SHA-256;
- authorized verifier build SHA-256;
- anchor witness trust-store absolute path and exact SHA-256.

None of these pins can be supplied or overridden through commit/finalize CLI
flags.

## Anchored commit

The commit command requires the expected V5 Floor, operation receipt, verifier
challenge/attestation, current anchor checkpoint and signed prepare. The Store
performs all verification while holding the Floor lock and writes a pending V5
transition atomically.

Canonical output schema:
`w2cpay.finality-floor-operator-anchored-output.v1`. It contains the complete
pending V5 state and authenticated handoff receipt.

## Finalization

`finalize-v5` requires the exact pending Floor, previous checkpoint, prepare and
new threshold-signed checkpoint. It validates the complete anchor chain and
atomically installs the finalized checkpoint digest while clearing pending.

Anchor protocol errors preserve exits 146..153; handoff errors preserve
139..145; Floor errors preserve 107..111.

## Boundary

The CLI consumes signed witness evidence files but does not yet contact a
remote witness or TPM. Evidence acquisition, mutual TLS, endpoint pinning,
compare-and-swap requests, retry semantics and quorum availability remain the
next isolated candidate. No V5 command is present in production Compose,
migrations or payment paths. H1 remains open.
