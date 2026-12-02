# M55 / M29 SQL080/081 final model review — limit/effects gap

## Verdict

**BLOCK.** The current artifacts are close to acceptance as a pg_temp model and
disposable pgx transport foundation, but SQL080 still accepts two invocation
proofs that the frozen Go/runtime contract rejects. Production remains blocked
independently.

Reviewed artifacts:

- SQL078: `B4BB4DED8C04082185A777AD588848A9B5E3B0478EB44EB1EB661692EBE7E8EE`
- SQL080: `34A708A110956A18DD52A0D9485DFE516B0C364CC5EA1557BC417DF440D1D345`
- SQL081: `DA4F144E22A806587F297E4244E15D288F1796EA6EB4B675AF08A76F89841BD3`
- Go integration:
  `A6C4C80C697832A169371654AC73BE76C92B7130BDF9B81753005B13497C22E9`
- public constructors/runtime:
  `24136BD1B81E36E1DE287573086733C0F2EF5DC2A1FC9EBD30CE8AEAAC38CDAF`

No existing implementation or migration file was modified by this review.

## Remaining H1 proof-validation gaps

### H1 — examined is not bounded by request limit

`assert_completion_bind` validates nonnegative counters, their partition and
the canonical proof digest, but never requires `examined <= request_limit`.
`model_ledger.request_limit` also has no bounded CHECK. A ledger with limit 10,
examined 11, otherwise valid partition counters and a correctly recomputed
proof digest can therefore be copied into journal COMPLETED. The Go validator
rejects the same proof.

**Gate:** constrain ledger request limit to the frozen range and enforce
`0 <= examined <= request_limit` in the authoritative proof validator. Add a
negative fixture whose examined value is exactly limit+1 and whose canonical
digest is otherwise correct; deferred completion/commit must fail with no
completed journal projection.

### H1 — all-zero effects digest is accepted by SQL but rejected by Go

SQL080 checks only that effects digest is 32 bytes. The runtime's `validProof`
rejects an all-zero effects digest. SQL can currently construct a canonical
proof digest over 32 zero bytes and accept the completed binding, creating a
different acceptance set across DB and runtime.

**Gate:** freeze one rule across both sides. Under the current Go contract,
SQL/model must reject the all-zero 32-byte effects digest and include a negative
fixture with a correctly recomputed canonical proof digest. Arbitrary nonzero
32-byte values remain opaque effects commitments; SQL does not reconstruct
candidate evidence.

## Verified items

- Request advisory-key construction is correct: SHA-256 domain bytes are
  exactly `W2CPAY_M29_V2_INVOCATION` without a terminal NUL, followed by
  `uuid_send` network-order bytes. Independent recomputation gives first eight
  bytes `ccf496f8f26cea98` and signed bigint
  `-3678148999691572584`, matching SQL080.
- Canonical proof construction matches SQL078: terminal-NUL proof domain,
  UUID/int4/int8 network order, exact field order, four-byte length prefixes and
  golden digest
  `94d73e38039906eb8f3464c6d9a2a04baee2434729511cb012f04f99d5948523`.
- Ledger inserts acquire the same request advisory transaction lock. Requeue,
  completion and terminalization validate/lock the live journal fence before
  acquiring that key and reading ledger, so stale callers do not gain a ledger
  existence oracle. Payment writers do not need the journal row, so the modeled
  journal-row then advisory-lock order has no demonstrated reverse cycle.
- SQL080 validates NULL/bounds, RESOLVING tie order, LOST_FENCE shape,
  token-digest persistence, epoch/generation/token fencing, requeue and expanded
  deferred completion projection.
- SQL081 now constrains token digest length. The integration test independently
  hashes the returned raw token, compares it to the stored digest in constant
  time, proves stored bytes differ from raw token, expires/reclaims the lease,
  and proves raw token, generation and digest rotation. Temporary Go copies are
  cleared and credentials destroyed on the successful path.
- SQL081 is visibly a guarded disposable fixture, not a migration. Its database
  name, server major and fixture-mode checks, file naming, comments and runner
  lifecycle do not represent it as production. Randomized disposable resources
  and cleanup handlers provide appropriate transport-test hygiene.
- Package-owned pgx adapters make the pool and transaction constructors
  callable. Repository and PromotionRepository remain distinct client types.

## Production gates that remain blocked

Even after the two H1 fixtures are fixed, the maximum result is **ACCEPT as
pg_temp model + disposable pgx transport foundation only**. Production still
requires:

1. reviewed production migration and owner functions;
2. distinct dispatcher and promotion pools/LOGIN roles, startup identity checks
   and non-superuser integration tests—the constructors do not enforce role
   separation by themselves;
3. exact SECURITY DEFINER owner, fixed search path, ACL/PUBLIC revocation and
   direct relation DML/TRUNCATE denial tests;
4. real process/resolver/journal integration using the same advisory helper and
   global lock order;
5. multi-session unknown-commit, absence-transition, ABA, SKIP LOCKED and
   starvation tests against production candidates;
6. PostgreSQL/application/server log capture proving raw bind tokens are never
   emitted on success or induced error, plus safe parameter-log settings;
7. ledger/effects immutability, audit completeness, upgrade/refusal-to-down and
   restore consistency tests;
8. primary failover, replica lag, split brain, backup/restore and PITR drills;
9. scheduler wiring, readiness/monitoring, shadow operation and reversible
   cutover.

Re-review may grant the limited model/transport acceptance only after exact new
hashes show both DB/runtime acceptance-set gaps and their negative tests closed.
