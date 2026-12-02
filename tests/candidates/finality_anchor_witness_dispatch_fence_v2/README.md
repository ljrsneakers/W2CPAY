# Durable Witness dispatch fence V2 pure-Go candidate

This candidate inserts a permanent local dispatch fence between the existing
durable intent permit and the protected endpoint callback. It is pure Go: no
PostgreSQL adapter, migration, Workflow wiring, or production constructor is
included here.

The only durable phases are `ARMED` and `CONSUMED`. `ARMED` means a known Arm
commit has made the exact mutation eligible to have been sent; it does not
claim that a physical wire attempt occurred. There is no READY, CLAIMED,
OBSERVED, reset, lease, negative/404 terminal, or mutation outbox.

## Budget and ordering contract

The dispatch bridge owns 75 seconds. Before any Arm Store call the fenced
wrapper requires at least 70 seconds remaining. Arm receives its own child
context capped at 10 seconds. After a known Arm commit the wrapper rechecks for
at least 60 seconds before delegation, preserving the protected endpoint
acquisition slice and dispatch's immutable 55-second callback threshold. If
that post-Arm check fails, the fence remains `ARMED`, the delegate is not
called, and dispatch is `UNKNOWN`.

Arm callback lifecycle is exact-once, synchronous, non-concurrent, and
non-escaping. The core gate rejects zero, duplicate, concurrent, panicking, or
post-return callback shapes and waits for an in-flight callback before
classification. This gate detects callback misuse; it cannot independently
prove that an adapter truthfully reported a known database commit.

Only `NEW_ARMED` plus known commit mints an opaque process-local permit.
`EXISTING_ARMED`, any commit ambiguity, and every conflict mint none. A
constructor-bound armed delegate must use the identical trusted ArmEngine to
consume the permit against the exact fence before any database, endpoint,
credential-provider, or other early-return path. A parsed ArmedFence alone is
never a send capability. A `CONSUMED` slot is permanent conflict for Arm and
must never be projected as `EXISTING_ARMED`.

After a known Arm, every delegate return with zero callbacks maps to fence
pending and therefore dispatch `UNKNOWN`, including missing/CONSUMED/mismatch,
provider failure, and a nil zero-callback return. The original delegate error
is deliberately not exposed on that path.

## Consumption lock order and exact terminal

The resolver accepts only a sealed `StoredConsumptionV2` comparator. Its Store
independently loads the complete authoritative admission join first, then the
fence row last, following the global runtime/advisory/root/effect/authority
lock order. Both remain locked through synchronous commit or rollback.

The original canonical `DurableIntentSHA256` and the later
`LockedConsumptionIntentV2` `IntentSHA256` are distinct sealed fields and both
must match. `ARMED` may advance only to exact `CONSUMED`; an already exact
`CONSUMED` row is idempotent. Missing, partial, negative, or mismatched evidence
never creates a terminal.

The core contract also freezes the complete exported Go capability surface:
constructors, pointer/value receiver methods, transaction interfaces, sealed
field types, embedded fields, status and budget constants, and fixed error
initializers. The scanner fails on an unknown AST type instead of collapsing
distinct signatures. Adding an alternate permit accessor, Store entry point,
caller-selected authority field, or serialization path therefore requires an
explicit security-contract change.

## Explicit STOPs

- There is no PostgreSQL Arm/delegate/consumption Store in this candidate.
- There is no production admission PostgreSQL loader for the complete sealed
  `StoredConsumptionV2` join.
- A local database fence is not an HA, split-brain, restore, application, or
  signer/HSM fence. H1 remains OPEN. Production still requires either a
  Witness-visible monotonic epoch/token, or a proved combination of old-primary
  plus old-application/signer fencing, RPO-zero synchronous durability, restore
  disabled by default, and mandatory post-restore reconciliation.
- HA process restart cannot reconstruct a lost one-shot permit.
- Witness-visible same-fence provenance is not claimed; the token is local.
- No Workflow, payment, or remote client may import this package directly.

`run.ps1` uses the repository-owned Docker test lifecycle only to execute a
pinned, network-disabled Go toolchain. It checks formatting, race behavior,
AST isolation, and at least 80 percent atomic coverage. It does not start
PostgreSQL or any long-running service fixture.
