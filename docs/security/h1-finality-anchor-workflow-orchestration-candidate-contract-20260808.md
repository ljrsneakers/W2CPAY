# H1 anchor workflow orchestration candidate contract

Date: 2026-08-08. Status: frozen isolated core, not production admission.

## Composition

The workflow composes four durability-aware capabilities:

- monotonic recovery Journal;
- content-addressed Artifact Store;
- remote prepare/finalize `OrRecover` operations;
- local Floor commit/finalize `OrRecover` operations.

It never assumes that an error means a remote or local side effect did not
happen. On restart it loads the Journal phase and executes only the matching
idempotent recovery operation.

## Phase execution

For every phase the order is strict:

1. load and hash-verify all prerequisite artifacts;
2. perform or reconcile exactly one remote/local effect;
3. durably store returned evidence by SHA-256;
4. advance the Journal through complete-record CAS.

The mapping is:

- `CREATED`: remote prepare or recover, store signed prepare;
- `REMOTE_PREPARED`: local V5 commit or recover, store pending Floor;
- `LOCAL_COMMITTED`: build exact finalize request, remote finalize or recover,
  store next checkpoint;
- `REMOTE_FINALIZED`: local V5 finalize or recover, store finalized Floor;
- terminal/manual states: perform no side effect.

If an effect succeeds but artifact or Journal persistence fails, restart repeats
the corresponding `OrRecover` operation. Remote recovery uses authoritative
Witness state only to coordinate a bounded retry and fails closed without the
exact result artifact. Local recovery compares the actual locked Floor bytes to
the exact canonical pre/post states.

## Artifact and time contracts

Artifact Store `Put` must be durable before returning and must return the exact
content SHA-256. `Get` bytes are rehashed by the workflow. Missing, empty,
corrupt or wrongly addressed artifacts fail closed.

Before local commit, the Adapter resolves `Journal.HandoffReceiptSHA256` from
the Artifact Store, re-hashes and canonically parses that exact derived Handoff
Receipt, materializes it as a protected `0600` operator input, and passes it to
the additive `commit-v5-*-or-recover` command. Store independently derives the
same receipt from signed inputs; operator output must also contain byte-identical
receipt bytes. Journal digest, durable artifact, Store derivation, and operator
output therefore form one four-way binding. Finalization uses
`finalize-v5-or-recover`.

Operator stdout is not accepted as proof of a local effect. Commit output is
bound to the exact current State, signed Prepare, current Checkpoint, next floor,
epoch, pending digest, and retained checkpoint. Finalize output must be the exact
pending State clone with only the signed next-checkpoint digest installed and
pending cleared. After either command, the Adapter independently opens the
protected Floor Store, takes its shared lock, and requires canonical on-disk
bytes to equal stdout before returning to Workflow.

The Journal time check was corrected for real execution: caller time must be
monotonic and may not be more than two seconds ahead of the post-lock Store
clock. Exact microsecond equality between pre-lock and post-lock clocks is no
longer required.

Stable workflow exits 163..168 represent configuration, artifact, remote,
local, Journal and terminal failures.

## Evidence and remaining work

Race tests restart the workflow at every phase and inject a failure after a
remote effect but before Journal advancement. Recovery completes without
skipping phases or issuing an unrestricted retry. Tests also cover missing,
tampered, noncanonical and self-hash-invalid Handoff artifacts, wrong operator
output, corrupt phase artifacts, and remote/local/builder/Journal failures.

The command integration uses the protected filesystem content-addressed store
and process termination at every Journal boundary. A production witness with
atomic exact idempotency-result replay, protected authority provisioning, and
deployment wiring remain open. Production deployment and money paths remain
unwired. H1 remains open.
