# Finality Anchor Witness Workflow Authority V2

This directory freezes the production-authority boundary that must sit after
Witness admission and durable fence terminalization. It is a design candidate,
not a migration, command, payment adapter, or production grant. `H1` remains
open.

The existing `internal/finalityanchorworkflow` V1 remote interface is not an
acceptable consumer. It accepts ordinary remote artifacts and predates the V2
durable intent, ARMED fence, exact signed Record, protected admission, and
consumer-outbox commitments. Wiring `DispatchObservationV2`, a raw Record, or
that V1 interface directly to a business action would bypass the authority
chain.

The only admissible source is the current primary's authoritative join of:

- one immutable durable intent and its global effect/request associations;
- one exact admission consumption journal and effect tombstone;
- one exact state-transition association and committed exact-ledger state;
- one exact immutable consumer outbox row;
- one exact CONSUMED dispatch fence that binds the same durable intent,
  effect, principal, request, policy, Record, and StoredConsumption outcome.

Caller-provided handles, StoredConsumption values, Records, observations, and
payloads are comparators only. The authority transaction must independently
reload all facts under the shared barrier/root-first lock order.

The pure-core AST contract freezes that caller boundary: `EffectHandleV2`
contains only the business-root ID, global effect ID, and seal; `StoreV2`
exposes only `ApplyOrResolve(context, handle)`. Adding a payload, Record,
timestamp, callback, or retry authority to that interface fails the gate.
The same contract now freezes the complete exported declaration surface,
every public function and method signature, all exported struct fields and
their JSON tags, the sole interface method, constants, variables, aliases,
and the `ResultStatusV2` underlying type. A same-name alternate signature or
new exported authority therefore fails before it can become a caller-selected
payload, receipt, outbox, time, callback, or raw Store escape hatch.

## Frozen state machine

```text
PENDING --atomic local business transaction--> APPLIED
PENDING --permanent contract/policy mismatch--> MANUAL
```

`APPLIED` and `MANUAL` are permanent tombstones. There is no TTL, deletion,
reset, takeover, or recreation under the same immutable business-effect key.
An unavailable or commit-unknown transaction remains unresolved; it must be
resolved from the authoritative row before any subsequent attempt.

The first production version is restricted to a local PostgreSQL business
effect that can be committed in the same transaction as `APPLIED`. It does not
authorize an arbitrary Go callback, HTTP webhook, queue publish, HSM call, or
other external side effect. Such delivery needs a separately fenced,
idempotent protocol and cannot inherit authority from this candidate.

## Required typed payload ABI

The current admission candidate deliberately stores opaque `payload_raw`.
Production wiring is blocked until a canonical payload schema is selected and
validated at the protected effect-authorization creation boundary. At minimum
it must commit:

- immutable business root or tenant ID;
- globally unique, content-derived business-effect key;
- operation ID and an allowlisted operation kind;
- target aggregate ID and exact expected aggregate version/state digest;
- exact transition/result digest;
- durable intent ID/SHA and mutation-request SHA;
- canonical payload SHA and schema version.

The payload is authorized before the Witness Record exists, so it must not
claim a future Record SHA or StoredConsumption outcome SHA. The immutable
workflow receipt binds those later authoritative values after admission; this
avoids a time-order violation and a circular payload/outcome commitment.

No field may be inferred from a caller at consumption time. Unknown fields,
noncanonical bytes, unsupported operations, stale aggregate versions, and any
join mismatch fail closed without applying an effect.

## Transaction and lock contract

The sole SECURITY DEFINER entry must use a fixed trusted search path and a
NOLOGIN owner. The runtime login receives only EXECUTE on that entry, no table
access, helper access, TEMP, role membership, or general DML.

The transaction must acquire locks in this order:

1. authenticated runtime binding;
2. domain-separated, sorted advisory barriers for intent, global effect, and
   `(principal,idempotency)`;
3. current policy root and protected effect authorization;
4. durable intent through all three unique paths;
5. exact admission journal, tombstone, transition, exact-ledger state, and
   consumer outbox;
6. exact CONSUMED fence;
7. immutable business aggregate/effect tombstone and workflow receipt.

The SQL entry performs the allowlisted local transition, writes the permanent
effect tombstone and canonical workflow receipt, and acknowledges the consumer
outbox in one statement/transaction. A callback must not perform the business
write after these locks are released.

After COMMIT is attempted, EOF, deadline, cancellation, connection loss,
failover, and mixed/joined errors are `UNKNOWN`; they never authorize another
effect attempt. A fresh resolver locks the permanent effect key and returns
exact APPLIED, exact MANUAL, still PENDING/known rollback, conflict, or
unavailable. Missing-row reads without the stable barrier are not rollback
proof.

## Acceptance gates

- canonical payload, receipt, and sealed result tamper/alias tests;
- repository-wide AST isolation from raw dispatch/admission clients and the V1
  Workflow remote interface;
- real PostgreSQL happy path from actual `EngineV2.Admit` through CONSUMED
  fence to exactly one local business transition and receipt;
- 100-way duplicate/concurrent delivery with exactly one APPLIED transition;
- same effect across principal/credential rotation remains globally unique;
- stale aggregate CAS, wrong Record/outcome/fence, partial joins, and malformed
  payload reach zero business writes;
- commit-ack-lost committed/rolled-back branches resolved under the stable
  effect barrier;
- revocation/rotation/restore races and exact blocker-PID lock evidence;
- runtime ACL and dynamic privilege-drift fail-closed tests;
- lifecycle-owned PG16 runner, race tests, atomic coverage at least 80%, bounded
  diagnostics, and exact-label residue zero.

## Production STOPs

The unregistered `finalityanchorwitnessconsumptionassemblyv2` package now
provides the functional upstream composition boundary. It resolves Admission
from a fresh sealed `ConsumptionResolutionV2`, extracts the Store-produced
`StoredConsumptionV2`, and only then invokes the authoritative fence
terminalizer. Callers cannot supply a `StoredConsumptionV2` to this assembly;
rollback, first terminalization, exact replay, conflict, unavailable, and
commit-unknown are kept distinct and neither resolver is retried. This is a
candidate assembly seam, not a production activation or migration.

- The canonical business payload and allowlisted transition are not yet chosen.
- No reviewed migration or runtime role exists.
- PostgreSQL HA/split-brain and restore/re-enable fencing remain open.
- External webhook/queue/payment delivery is outside this local-transaction
  authority and has no protocol here.
- Production startup, shutdown, Workflow assembly, and operator runbooks are
  absent.
