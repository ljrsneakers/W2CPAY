# Workflow Authority PostgreSQL V2 candidate

This isolated candidate implements one local, transactional operation:
`advance-finality-journal`. The runtime supplies only a sealed business-root /
global-effect handle. A fixed-search-path SECURITY DEFINER function reloads and
cross-checks the durable intent, Admission journal/tombstone/state transition/
consumer outbox, and exact CONSUMED fence before locking the local journal
projection.

The authorization linearization point atomically:

1. CAS-advances the finality-journal projection by exactly one version;
2. writes one immutable canonical workflow receipt;
3. writes one permanent global-effect tombstone/receipt row; and
4. acknowledges the exact Admission consumer outbox row.

Exact replay reloads the complete authority join and returns the same receipt
without a second transition. Partial facts, stale aggregate state, payload or
fence drift, unknown fields, unsupported operations, and ACL mismatch fail
closed. After COMMIT is attempted, ambiguous completion is exposed only as
`UNKNOWN_COMMIT`; callers may invoke the same `ApplyOrResolve` handle but may
not rebuild the effect.

The runner also supplies wire-level committed-but-ACK-lost evidence. The first
apply returns `UNKNOWN_COMMIT`; a fresh sealed consumption-and-Workflow
coordinator call starts again from the original intent handle and expected
Record comparator, reloads the exact consumed fence, derives the effect handle
internally, and reloads the immutable receipt and outbox ACK. The caller never
receives or rebuilds the effect handle, while the aggregate remains advanced
exactly once.

The SECURITY DEFINER entry also revalidates the runtime LOGIN attributes,
database TEMP privilege, bidirectional role membership, and direct relation
privileges on every call. The real PG test grants TEMP after installation and
proves the call is rejected before any journal or receipt write, then revokes
it before the authorized path.
The same call boundary revalidates the NOLOGIN owner. A real negative flips the
owner to LOGIN and proves zero business writes before restoring NOLOGIN.
Unexpected USAGE on any other `w2cpay_*` schema or any extra function EXECUTE
inside the sole allowed schema is also rejected at the call boundary. The real
test injects a newly introduced credential-rotation schema grant (rather than
one of the previously enumerated base schemas), then an extra local function
grant, and observes zero journal writes before revoking each capability.
After ACK-loss recovery, the real test also submits 100 concurrent copies of
the same original intent handle and expected Record through the sealed
coordinator. Every call independently reloads Admission and Fence authority,
derives the effect handle internally, and must return the identical receipt
while the aggregate advances once and both permanent receipt tables remain
single-row.
Terminal replay first reloads the immutable receipt without taking the mutation
advisory lock, then still reloads and validates the complete authoritative join.
Only an absent receipt takes the lock and repeats the receipt lookup before any
state transition. The real test holds that advisory lock on another connection
and proves an exact terminal replay still returns the same receipt.

The real PostgreSQL suite also corrupts the authoritative join under a
superuser-only test seam. Before the first workflow apply it removes the
permanent effect tombstone, then replaces the consumer-outbox payload and its
digest with a different but internally self-consistent value. Both cases must
return manual conflict and leave the journal, receipt, and acknowledgement
counts unchanged. After the exact apply it removes the terminal outbox
acknowledgement; replay must again return manual conflict without exposing the
otherwise-present receipt. Each fact is restored exactly before the next case.
These checks prove the workflow entry does not authorize from a caller handle,
a bare receipt, or an internally consistent subset of the Admission facts.

The Go package also has a repository-wide AST contract. Until a reviewed
production assembly explicitly changes that contract, no production package
may import this PostgreSQL candidate. Its public construction surface remains
the single `New` function and its only business method remains
`ApplyOrResolve`; that method is frozen to one transaction, one fixed
SECURITY DEFINER call, one COMMIT attempt, no retry loop, and no goroutine.
The gate also freezes the complete exported declaration surface and exact Go
signatures: `ConfigV2` remains only the business-root and fixed mode selector,
`StoreV2` exposes no pool, transaction, SQL, payload, receipt, or outbox
accessor, and no second apply path can be added without failing the contract.
The comparator core now applies the same import isolation to the entire
repository rather than only `internal/`; `cmd` and other production roots
cannot substitute another Store implementation. The release-boundary gate
also fixes `ReleaseSchemaMax=54` and scans every non-test production `.go` and
`.sql` file. Only the exact Workflow-authority PostgreSQL candidate directory
may contain its schema, adapter import, fixed apply function, projection,
receipt, or outbox-ack relation names. Test and candidate SQL fixtures remain
isolated under `tests`; copying the candidate authority into another internal,
migration, command, payment, webhook, or fulfillment path fails the gate.

The dispatch-fence PG runner provides the current end-to-end evidence:

```text
actual EngineV2.Admit
  -> authoritative StoredConsumption facts
  -> exact CONSUMED fence
  -> one journal CAS + receipt + outbox ACK
  -> exact receipt replay
```

This remains candidate evidence. There is no reviewed migration, production
runtime assembly, external webhook/queue authority, HA/split-brain fence, or
restore/re-enable protocol. `H1_PRODUCTION_WORKFLOW_AUTHORITY` remains OPEN.

The production-activation dependency, ACL, and unique-entry review is tracked
in
`docs/security/h1-authoritative-consumption-workflow-production-activation-contract-20260820.md`.
That review deliberately leaves the migration assignment, production runtime
authority, lifecycle owner, and business-effect delivery unassigned. Its PASS
marker is a fail-closed design-review gate, not permission to create Schema56
or Schema57, raise the release ceiling, import this adapter from production, or
close either authoritative-consumption or Workflow-authority H1.
The same contract records the approved architecture topology: Schema56
authority foundation, Schema57 operational cutover, three isolated runtime
pools, and a dedicated coordinator. Migration bytes, role identities,
credentials, the coordinator executable, business delivery, and deployment
wiring remain `UNASSIGNED`. A sealed nonactivated PostgreSQL composition
candidate now wires the three distinct pools and uses a narrow Fence
consumption constructor without acquiring HSM/dispatch Go capability. No
executable, migration, role, grant, route, or deployment service exists; the
topology and composition markers cannot be used as production authority. The
candidate now uses a distinct `FENCE_CONSUMPTION` login/pool with exactly the
three consumption facades, while dispatcher logins retain only the three
Arm/dispatch facades. This proves candidate capability separation, but does
not select production role identities, credentials, or activation grants.
After the manual-adapter real-PG path creates the terminal Workflow receipt,
the managed runner constructs the sealed coordinator through the actual
three-pool PostgreSQL factory and resolves an exact terminal replay. It then
force-recreates the exact disposable database in the same lifecycle-managed
PostgreSQL fixture, reinstalls the candidate objects, creates fresh Admission
facts and an unconsumed ARMED fence, and calls the factory from a projection at
version 7 with zero receipts and acknowledgements. The factory must establish
CONSUMED, projection version 8, exactly one immutable receipt and outbox ACK,
then survive 100 concurrent exact replays with the same receipt SHA and no fact
increments. Workflow and Fence commit-ACK-loss cases also remain evidence for
the manually assembled candidate path. Each factory ACK-loss case uses another
independent database reset. For the Fence commit boundary, a one-shot proxy
suppresses the committed Fence acknowledgement, the factory returns UNKNOWN
with no receipt, the durable middle state is CONSUMED while
projection/receipt/ACK remain at 7/0/0, and a fresh direct coordinator then
applies exactly one Workflow effect. For the Workflow commit boundary,
Admission and Fence use direct pools while a one-shot proxy suppresses only the
committed Workflow acknowledgement. The factory again returns UNKNOWN with no
receipt, but the durable middle state is already CONSUMED with
projection/receipt/ACK at 8/1/1. A newly constructed direct coordinator resolves
the exact immutable receipt and a further replay proves that none of those
facts change. A fourth independent reset covers the Admission resolver's
positive permanent-consumption join. A proxy attached only to the Admission
pool suppresses the successful ROLLBACK acknowledgement after the complete
immutable join has been loaded and validated. Because that transaction staged
no write, the factory preserves `EXACT_CONSUMED`, completes Fence and Workflow,
and returns the exact receipt with projection/receipt/ACK at 8/1/1. A fresh
three-direct-pool replay returns the same receipt without changing any fact.

A fifth independent reset proves that this optimization cannot authorize the
negative path. It seeds only a locked `RESOLVE_ONLY` intent with all consumption,
Fence, receipt, and ACK facts absent. Losing the Admission ROLLBACK
acknowledgement must still return UNKNOWN and expose no retry Record. Only a
fresh direct resolver may re-establish the absence proof and return the
Store-pinned Record; Fence and Workflow remain untouched.

A sixth independent reset covers the complementary Fence rollback outcome at
the COMMIT boundary. The candidate installs a test-local deferred constraint
trigger that raises `P2199` when the Fence update attempts to commit, while a
one-shot proxy suppresses the rollback/error response. The factory must return
UNKNOWN without a receipt and fresh catalog reads must still show the exact
ARMED, version-7, zero-receipt, zero-ACK predecessor. Only after that state is
proved and the test fault is removed may a newly constructed three-direct-pool
coordinator establish CONSUMED, projection version 8, one immutable receipt,
and one ACK. A final replay proves the recovered terminal facts do not change.

A seventh independent reset covers the same database-rollback ambiguity at the
Workflow write boundary. Admission and Fence use direct pools, while only the
Workflow pool passes through a one-shot proxy. A deferred constraint trigger
on the first immutable receipt insert raises `P2199` during COMMIT, so the
projection update, receipt, and acknowledgement roll back together even though
the Fence is already durably CONSUMED. The proxy suppresses that rollback/error
response; the factory must return UNKNOWN without a receipt, and fresh catalog
reads must show CONSUMED with the original version-7 projection and zero
Workflow receipts or ACKs. After proving that predecessor and removing the
test-only fault, a new all-direct coordinator applies the effect exactly once,
and a subsequent replay leaves every terminal fact unchanged.

An eighth independent reset covers the Workflow terminal fast path. An
all-direct coordinator first establishes the immutable CONSUMED, version-8,
one-receipt, one-ACK terminal state. A second coordinator keeps Admission and
Fence direct but routes Workflow through a one-shot proxy that suppresses the
successful ROLLBACK response used to close the no-write terminal transaction.
Because the permanent Receipt was already read and verified and the transaction
does not mutate business state, the result remains `WorkflowAppliedExactV2`
rather than UNKNOWN. Its Receipt SHA and every terminal fact must remain exact;
another newly constructed all-direct coordinator proves the same exact replay
after the proxy connection is discarded.

A ninth independent reset covers the Fence terminal `ExistingExact` path.
A direct factory first establishes the exact CONSUMED, version-8, one-receipt,
one-ACK terminal state. A second factory keeps Admission and Workflow direct
but routes only the Fence consumption pool through a one-shot proxy. The Fence
adapter independently reloads and locks the permanent CONSUMED row, stages no
write, and therefore closes this branch with a detached bounded ROLLBACK. The
proxy proves PostgreSQL completed that ROLLBACK and suppresses its
acknowledgement. Because no COMMIT was attempted and the exact terminal was
already verified, the result remains `WorkflowAppliedExactV2`; its Receipt SHA
and all permanent facts stay unchanged. A fresh all-direct factory proves the
same exact replay after the proxy connection is discarded.
