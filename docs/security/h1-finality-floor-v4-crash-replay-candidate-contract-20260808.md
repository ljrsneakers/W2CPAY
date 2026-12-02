# H1 Floor V4 crash and replay candidate contract

Date: 2026-08-08. Status: frozen isolated candidate, not production admission.

## Verified properties

The managed race suite executes two independent Store instances concurrently
against one protected Floor and one authenticated challenge. Exactly one commit
succeeds; the other observes a locked compare-and-swap conflict. The durable
result contains one state transition and one consumed challenge.

Real subprocess termination is injected at two persistence boundaries:

- after the fully written and fsynced `.next` state, before rename;
- after atomic rename, before directory fsync.

For a pre-rename termination the old Floor remains authoritative. On restart,
the valid V4 crash temporary is verified, removed, and the authenticated commit
can safely run once. For a post-rename termination the new Floor contains both
the transition and consumed challenge; restart loads that state and rejects the
same handoff as a replay/conflict.

This stage also fixes V4 crash recovery: `removeCrashTemp` now recognizes a
canonical V4 `.next` file. Previously it recognized only V1-V3, so a legitimate
V4 pre-rename crash temporary could permanently block later commits.

## Fail-closed ambiguity

An I/O error reported after rename may mean the state is already committed.
The operator must snapshot V4 after any ambiguous failure and must never issue
a replacement challenge until the protected state has been reconciled. A retry
of the original handoff either completes the old-state transition or conflicts
with the already committed state.

## Backup rollback remains open

A single filesystem state cannot prove that an administrator restored an older
but otherwise authentic Floor backup. Such a restore can remove both the state
advance and its consumed challenge. This cannot be honestly solved by another
ordinary sidecar file because both files can be rolled back together or diverge
across a crash.

Production admission therefore still requires an external non-rollback anchor,
such as a TPM NV monotonic policy or equivalent independently protected remote
witness, binding the V4 Floor digest and monotonic epoch. Restore must compare
against that anchor before any commit. Until this exists, H1 remains open and
V4 grants no production money-path authority.
