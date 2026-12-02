# Finality anchor exact-result replay V2 ABI candidate

This is an isolated, non-authorizing Go ABI candidate for the first
implementation step in
`docs/security/h1-finality-anchor-exact-result-replay-v2-design-20260809.md`.

It provides strict canonical Request V2, Response V2 and Result Query V1
build/parse functions, exact-whitelist Prepare/Finalize evidence schemas, the
domain-separated complete-request digest, the ordinary canonical-response
digest, query derivation from immutable request snapshots, and operation-typed
response/request binding. Prepare responses contain a canonical signed Prepare
artifact and rebind its current/next epoch and Floor, Handoff receipt, and
transition operation. Prepare evidence also commits the exact nonzero pending
State identity that the signed-result layer must carry forward. Finalize
responses contain a canonical signed Checkpoint
artifact and rebind its previous checkpoint, Prepare, epoch, and Floor. The
Finalize request evidence digest remains an input-wrapper digest and is never
compared with the resulting Checkpoint digest. Public byte inputs and request
RawMessage evidence are snapshotted before validation and hashing.

Request V2 also commits the state namespace, opaque principal binding, exact
before-state sequence, current checkpoint, and before-pending Prepare digest.
Prepare requires a zero before-pending digest; Finalize requires the nonzero
digest named by its typed evidence. Response verification requires the exact
next state sequence without uint64 wraparound. Result Query V1 carries the
namespace and principal binding and is produced from, or verified against, the
same immutable canonical request; there is no public caller-supplied query
builder.

Every persisted or SQL-compared counter is restricted to PostgreSQL `bigint`
range (`1..math.MaxInt64`). This includes request/response state sequences and
typed Prepare/Finalize epochs. A request at the terminal `math.MaxInt64`
sequence remains canonically representable for exact replay, but verification
fails closed because no in-range next sequence exists.

The package has no client, Coordinator, Workflow, Witness server, network,
Store, database, CAS, signing, signature-threshold, or authorization behavior.
Its successful result is consistency evidence only. In particular, it cannot
prove immutable result persistence, linearizable resolve, atomic state and
artifact commit, failover, retention, tombstones, or principal authorization.
The ABI is not frozen or connected to production and H1 remains open.

Run the offline, read-only, non-root, pinned-image race and coverage gate with:

```powershell
pwsh -NoProfile -File tests/candidates/finality_anchor_exact_result_v2/run.ps1
```

The runner uses the shared W2CPAY Docker lifecycle and removes every resource
owned by its exact random run ID before returning.
