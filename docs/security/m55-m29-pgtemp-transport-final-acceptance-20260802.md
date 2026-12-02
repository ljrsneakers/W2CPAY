# M55 / M29 pg_temp model and disposable pgx transport final acceptance

## Verdict

**ACCEPT — pg_temp behavior model plus disposable pgx transport foundation
only.  Production remains BLOCKED.**

Reviewed exact artifacts:

- SQL078 golden:
  `B4BB4DED8C04082185A777AD588848A9B5E3B0478EB44EB1EB661692EBE7E8EE`
- SQL080 model:
  `24F112F698609FCE1CE6DFAF3A33C586A9BA044FD8052CFD2068234D344CBBF7`
- SQL081 disposable fixture:
  `DA4F144E22A806587F297E4244E15D288F1796EA6EB4B675AF08A76F89841BD3`
- Go integration:
  `A6C4C80C697832A169371654AC73BE76C92B7130BDF9B81753005B13497C22E9`
- public pgx constructors/runtime:
  `24136BD1B81E36E1DE287573086733C0F2EF5DC2A1FC9EBD30CE8AEAAC38CDAF`

The independently reported PostgreSQL 16.14 SQL080, runner integration, unit,
vet and formatting passes are consistent with the reviewed source. Acceptance
is deliberately limited to model/transport scope.

## Closed H1 findings

### Advisory key and absence-transition fence

The request key hashes the exact non-NUL domain bytes
`W2CPAY_M29_V2_INVOCATION` followed by `uuid_send` network-order bytes, takes
the first eight SHA-256 bytes and interprets them as signed network-order int64.
Independent recomputation for the frozen UUID produces
`ccf496f8f26cea98` / `-3678148999691572584`, matching SQL080.

Ledger insertion and absence-dependent requeue/terminalization use that same
transaction advisory key. The transition path first validates and locks the
live journal fence; a stale credential returns NULL-only LOST_FENCE before any
ledger read. A live path then acquires the request key, rereads ledger and
mutates within the transaction. This closes both the earlier existence oracle
and the missing-row check/use race in the model.

The modeled order is journal-row lock then request advisory lock, while the
ledger writer takes the request lock and does not require the journal row. No
reverse edge exists in this model, so no cycle is introduced. The production
owner command's full global lock graph still requires separate review.

### Canonical proof binding

SQL080 reconstructs exactly the SQL078/Go proof encoding: terminal-NUL proof
domain, UUID/int4/int8 network bytes, frozen field order, four-byte network-order
length prefixes and effects digest. Its golden result is the same
`94d73e38039906eb8f3464c6d9a2a04baee2434729511cb012f04f99d5948523`.

Completion copies the complete ledger projection and a deferred assertion
checks request limit, all six counters, ABI/evidence versions, both digests and
commit time. Counter partition, canonical proof digest, supported versions,
request-limit range, `examined <= request_limit`, effects-digest length and
nonzero effects digest are now validated. The over-limit fixture uses a
correctly recomputed canonical digest and otherwise valid partition; the zero
effects fixture also recomputes its canonical digest. Both fail, aligning the
DB model with Go's acceptance set.

### Token persistence and rotation

SQL081 constrains a persisted token digest to NULL or exactly 32 bytes and has
no raw-token column. The Go test copies the returned raw credential before
destruction, independently computes SHA-256, constant-time compares it with the
stored digest, and proves stored bytes differ from raw bytes. After forced lease
expiry, reclaim proves generation increment, new raw token, new matching digest
and replacement of the old digest. Temporary byte slices are cleared and
credential objects are destroyed on the successful path.

### Other accepted model/transport properties

- Explicit NULL/range/length validation prevents NULL batch from becoming an
  unbounded claim and enforces lease limits.
- Claim order includes next-attempt time, RESOLVING tie priority, created time
  and request UUID; the priority has an inverse-insertion fixture.
- LOST_FENCE is exactly one row with no trailing information.
- Epoch, generation and token form the modeled stale-worker fence.
- Requeue, completion and allowed terminalization success/error shapes are
  exercised.
- Package-owned adapters make public pool and transaction constructors truly
  callable.
- SQL081 is guarded by PostgreSQL major, disposable database name and explicit
  fixture mode. Its filename, comments and Go test call it a fixture; it does
  not impersonate a migration or production implementation.
- Randomized disposable container/network names, cleanup handlers and observed
  zero residual resources are appropriate transport-test hygiene.

## Production remains BLOCKED

This acceptance provides no authorization to create migration 000055 objects
or wire a runtime. The following remain mandatory:

1. Review the exact production migration, owner functions, constraints,
   triggers, indexes, audit and downgrade/refusal behavior.
2. Use distinct dispatcher and promotion pools/LOGIN roles. Public constructors
   accept caller-provided pools and cannot enforce role isolation. Startup must
   assert current role and exact capability.
3. Test as non-superuser with NOLOGIN owners, exact SECURITY DEFINER flags,
   fixed safe search paths, PUBLIC revocation, allowlisted EXECUTE and direct
   relation DML/TRUNCATE denial. SQL081's superuser fixture proves none of this.
4. Prove the production payment writer and every absence transition call the
   identical advisory helper and conform to the complete global lock order.
5. Run real multi-session races for owner commit versus requeue/terminalize,
   claim SKIP LOCKED, lease expiry, ABA, epoch promotion and starvation.
6. Integrate the real immutable process/resolver ledger, canonical effects
   construction and all known/unknown commit crash positions.
7. Capture PostgreSQL, application, audit and statement logs under deliberately
   induced token-bearing errors. Table digest tests do not prove bind values are
   absent from logs; production parameter-log settings must be reviewed.
8. Prove audit completeness, terminal immutability, backup/restore consistency,
   refusal-to-down and retention behavior.
9. Exercise primary failover, replica lag, split brain, PITR and deployment
   epoch readiness.
10. Preserve SQL079 absence and zero runtime references until the reviewed
    production migration and wiring gates explicitly replace them; then perform
    shadow operation and reversible cutover.

Any change to the request-key domain/mapping, proof encoding, lock order, ABI,
state/NULL patterns, token persistence or constructor capability split requires
re-review.
