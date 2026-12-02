# H1 Floor V4 authenticated operator CLI contract

Date: 2026-08-08. Status: frozen isolated candidate, not production admission.

## Commands

- `snapshot-v4`
- `commit-v4-bundle`
- `commit-v4-rotation`
- `commit-v4-revocation`
- `commit-v4-recovery`

The V4 commit commands accept only the Floor path, expected Floor file,
operation receipt, operator policy, challenge, attestation and current UID.
Unknown, duplicate or omitted flags fail closed. Trust-store pins and verifier
build pins are deliberately not CLI parameters.

## Protected policy

Canonical schema: `w2cpay.finality-floor-operator-policy.v1`.

The policy binds an absolute trust-store path, its exact lowercase SHA-256 and
the authorized verifier build SHA-256. The policy and every referenced input
must be an absolute regular file, mode `0600`, owned by the expected effective
UID, stable across open/read/stat and no larger than its bounded input limit.

The trust-store pin and verifier-build pin therefore come from a protected
deployment artifact rather than unrestricted command-line flags. Deployment
installation, immutable-path enforcement, TPM measurement and verified boot
remain outside this isolated candidate.

## Commit output

Canonical output schema:
`w2cpay.finality-floor-operator-authenticated-output.v1`.

It contains the complete next V4 Floor state and the authenticated handoff
receipt. The Floor store performs signature verification, locked Floor binding,
operation validation, challenge replay consumption and state transition as one
atomic protected-file replacement.

Handoff failures retain stable exits 139..145. Floor path, state, conflict,
rollback and I/O failures retain exits 107..111.

## Isolation

Legacy V3 commands cannot parse or mutate a V4 Floor. This CLI remains absent
from production Compose, payment admission, PAID transitions, webhook release,
outbox release and database migrations. H1 remains open pending protected
deployment provisioning, crash/kill-point validation, concurrent replay tests,
restore rollback resistance and Stage 3 money-path fencing.
