# H1 Floor V3 operator CLI candidate contract

Date: 2026-08-08. Status: frozen Linux-only isolated candidate.

## Two-phase boundary

`finality-trust-floor-operator` separates evidence verification from durable
state mutation. It never creates or signs a receipt. A verifier first produces
a canonical self-hashed receipt; the operator then snapshots exact V3 state
and submits both to one explicit commit command.

Commands:

- `snapshot`
- `commit-bundle`
- `commit-rotation`
- `commit-revocation`
- `commit-recovery`

## Snapshot

`snapshot --floor ... --uid ...` takes the shared floor lock and emits exactly
one canonical V3 document followed by LF. The caller stores those exact bytes
and computes their SHA-256.

## Commit contract

Every commit requires exactly one each of `--floor`, `--uid`,
`--expected-floor`, `--expected-floor-sha256` and `--receipt`.

The expected snapshot and receipt must be absolute, canonical, effective-UID
owned regular files with exact mode `0600`. Symlinks, replacement during read,
empty/oversized input, unknown/duplicate flags and pin mismatch fail closed.
The configured UID must equal the process effective UID.

The receipt is parsed by its operation-specific canonical parser. Floor V3
then performs complete-state CAS and the operation-specific root, Bundle,
rotation, revocation, recovery, target and post-lock time checks. Stale state
returns `TRUST_FLOOR_CONFLICT`; the CLI never refreshes and retries implicitly.

Success emits the new canonical V3 state followed by LF. Errors emit only the
stable class document. Output short writes fail closed.

## Non-authority and blockers

The CLI is not installed or referenced by production images, Compose, API,
payment, webhook, worker, watcher or database code. It does not verify the
origin of an externally supplied receipt beyond its canonical self-hash; the
separate cryptographic verifier must run first.

Production still requires protected executable and root provisioning,
TPM/verified-boot floor sealing, authenticated handoff between verifier and
operator, offline ceremony, power-loss tests, packaging and Stage 3
database/outbound admission. H1 remains open.
