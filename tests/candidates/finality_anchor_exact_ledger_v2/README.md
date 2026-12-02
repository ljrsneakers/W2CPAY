# Finality anchor exact-result ledger V2 candidate

Status: **isolated, non-authorizing candidate; H1 remains open**.

This runner covers only the pure Go state-machine and canonical persistence
contract in `internal/finalityanchorexactledgerv2`. It intentionally has no
network handler, Workflow consumer, production Store, database migration,
signing-key access, or payment authority.

## Security boundary

`TransactionalStoreV2.WithLinearizableKeyTransaction` is a hard security
boundary. A conforming implementation must acquire the stable
`(principal_id, idempotency_key)` barrier before invoking the callback, reserve
a missing mutation key in that same transaction, lock the authoritative state,
call `LoadProtectedVerificationForShare` to read and lock the current
authorization/principal mapping and Trust policy revision, and synchronously
commit state CAS + exact immutable Record + Transition as one decision. Resolve
uses the same barrier and does not reserve a missing key. Engine accepts an
opaque principal value and cannot accept a caller-selectable clock or a
pre-transaction authorization/Trust snapshot. The candidate's public
constructor proves value integrity, not mTLS authentication; a production
adapter must privately derive that value from the authenticated session and
must never accept a principal ID from request bytes. The transaction separately
supplies an authoritative monotonic/database clock.
Every call must read its current value with bounded staleness and UTC
microsecond precision, and two reads must be nondecreasing while reflecting
elapsed time. PostgreSQL must use `clock_timestamp()` or an equivalent
protected source; `now()`, `transaction_timestamp()`, and other
transaction-frozen values are forbidden.

For a new mutation, Engine reads that clock immediately before Factory and
passes Factory an opaque, read-only `SigningContextV2`, reads the clock again
after Factory, rejects rollback, requires the receipt completion time to be in
the inclusive protected interval, and rejects a Factory interval longer than
`MaximumFactoryDurationV2` (30 seconds). Production should normally enforce a
shorter request timeout. The post-Factory admission verifier also rechecks the
receipt signer Trust/keys and the signed anchor/Prepare chain at the second
clock value; interval membership alone is not current-admission proof. Replay
and Resolve instead use a fresh protected clock with the historical verifier
and do not invent a new lower completion-time bound.

The missing-key path locks and binds the authoritative state before reserving
or signing. If its sequence is already `math.MaxInt64`, Engine fails closed
with no reservation and never calls Factory; repeated requests therefore
cannot generate unpublishable signed-result orphans at the SQL `bigint` limit.

A process-local mutex does not satisfy this contract. The deterministic fake
in unit tests simulates the callback ordering only; it is not a production or
cross-process implementation. External artifact signing may leave an
unreferenced orphan if a transaction rolls back, but Engine never returns it,
and no state/result/transition becomes observable before a commit. A nil Store
result means known synchronous commit. `ErrCommitUnknown` means the commit ACK
was lost and the transaction may already be durable; it must be resolved by
exact key, and callers must not rerun the Factory, re-sign, or blindly resubmit.

Inside the same Store callback, existing exact replay reloads and locks current
authorization and Trust policy, then validates the immutable Record, historical
checkpoint/Prepare bytes, canonical request/response/artifact, threshold-signed
receipt, and authoritative state rollback floor. If current state has advanced,
`AssertStateVersionAncestor` must prove the stored after-state is its immutable
ancestor; sequence comparison alone is forbidden. `/latest` reconstruction is
never part of this API.

## Run

The compliance runner uses the repository-owned Docker test lifecycle and a
locally available Go image pinned by digest:

```powershell
pwsh tests/candidates/finality_anchor_exact_ledger_v2/run.ps1
```

It does not use the host Go toolchain or network access. The test container is
read-only, non-root, capability-free, limited, and labelled with its exact
random W2CPAY run ID. A `finally` block performs exact-run cleanup and asserts
zero owned residue; the runner never uses broad pruning. It enforces
`GOTOOLCHAIN=local`, `GOFLAGS=-mod=readonly`, `gofmt`, `-race`, `-count=1`, the
AST security-contract test, and an independent atomic coverage floor of 80%.
It also freezes `ReleaseSchemaMax=54` and prints the absent production
authorities explicitly.
