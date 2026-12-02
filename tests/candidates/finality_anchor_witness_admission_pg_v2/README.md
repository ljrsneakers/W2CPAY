# Finality-anchor Witness admission PostgreSQL v2 candidate

This directory starts the authoritative PostgreSQL side of Witness admission.
It is isolated and is not a migration, production command, Workflow/payment
authority, or dispatch-fence terminal implementation yet.

The schema deliberately normalizes a consumed outcome into four permanent
facts: the consumption journal, global-effect tombstone, state-transition
association, and consumer outbox. A fifth immutable protected relation binds
each business effect to its pre-authorized outbox ID and payload, so the final
consume statement accepts neither value from its caller. The admission owner exposes one owner-only,
fixed-search-path loader that locks and complete-joins all four rows. No
runtime login receives table access or loader execution in this first slice.

The candidate now also contains an owner-only `_consume_verified_v2` statement.
It takes the common advisory and root/effect/durable locks, checks the current
policy and exact durable intent, samples `clock_timestamp()` once, enforces the
end-exclusive validity interval, derives the canonical Go-compatible outcome
digest from that protected timestamp, and inserts all four facts atomically.
It deliberately remains ungranted until its dedicated real-PostgreSQL runner
proves canonical digest parity and commit-unknown behavior. Only after that may
the fence owner receive `EXECUTE` on a narrower nested loader and implement
`ARMED -> CONSUMED`.

The Store add-on now installs one candidate `ADMISSION` runtime binding and a
three-function façade: `begin_admission_v2`, `load_admission_snapshot_v2`, and
`_consume_verified_with_state_v2`. The runtime has no relation privileges or
helper access. Snapshot loading returns both the immutable endpoint-manifest
digest and the Witness-policy digest; conflating those identities is rejected.
The combined consume first executes exact-ledger `_publish_core_v2`, then writes
the four admission facts in the same transaction.

A repository-wide Go AST contract keeps the adapter isolated while production
migration and assembly remain unapproved. No production package may import the
PG candidate. Its exported Store authority is frozen to one admission callback,
one barrier transaction and one COMMIT attempt with no retry loop or goroutine;
the 5-argument barrier, 22-column snapshot, protected database clock, and
19-argument atomic consume SQL ABIs are exact regression gates.

Current executable evidence now includes a real canonical
`EngineV2 -> StoreV2` transaction, exact-ledger owner-controlled State CAS,
atomic journal/tombstone/transition/outbox persistence, an independent
authoritative complete-join reload, `ARMED -> CONSUMED` fence termination, and
exact Workflow journal application/replay. The fence resolver treats caller
`StoredConsumptionV2` only as a sealed comparator and reloads all current facts
inside its own transaction before changing the terminal fence.

Production STOPs remain:

- none of these candidate schemas or runtime grants is a production migration;
- COMMIT-ack-loss for the final consumption transaction now has candidate
  wire-level evidence: PostgreSQL reports committed and idle, the proxy drops
  that acknowledgement, the Engine returns commit-unknown, a fresh direct
  transaction reloads the complete journal/outbox facts, and exact replay
  cannot consume the intent again. This remains candidate evidence rather than
  a production recovery service;
- production Workflow/payment assembly and operational outbox delivery remain
  outside the candidate;
- HA, old-primary/application fencing, and Witness-visible epoch enforcement
  remain absent.

`STORE_ADAPTER_CONTRACT.md` freezes the remaining implementation boundary. The
candidate now has the set-once observed-Record pin. The separate
`store_authority_candidate.sql` add-on also defines an exact-ledger-owner
`SECURITY DEFINER` helper that locks and returns the principal authorization,
Trust policy and canonical current State. Only the NOLOGIN admission owner gets
EXECUTE; PUBLIC and exact-ledger runtime logins do not. `_consume_verified_v2`
alone remains a test primitive and must not be advertised as a conforming
`EngineV2` Store; only the combined State-CAS wrapper is used by the Go adapter.
