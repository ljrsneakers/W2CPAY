# M55 / M29 durable request journal red-team review (2026-08-02)

## Current verdict

**HOLD — no durable request-journal runtime, migration or journal security test
artifact was present at review time.  Do not wire M29 V2 to a scheduler.**

The accepted `paymentreconcilerv2pg` package requires a caller-owned RequestID,
but does not itself make that identity durable across process loss.  This
document freezes the minimum contract for the missing caller-side journal.  No
migration was created or modified during this review.

## Non-negotiable truth boundary

The journal is a recovery/control-plane record only.  It may say which logical
invocation should be attempted, who currently holds its lease, when it may be
retried, and which ledger proof was observed.  It is **not payment truth** and
must never authorize an Invoice transition, fulfillment, webhook, settlement,
refund or accounting entry.

Only the atomic M29 invocation ledger plus its validated canonical proof may
establish COMMITTED.  Journal `COMPLETE`, worker return values, lease ownership,
attempt counts and timestamps have no payment meaning.

## Required state and identity model

Each logical invocation has one immutable row containing at least:

- caller-generated nonzero `request_id` UUID, unique and never recycled;
- immutable `request_limit` and protocol/ABI version;
- immutable scheduler/idempotency identity preventing accidental creation of a
  second UUID for the same logical scheduled run;
- state such as `READY`, `CLAIMED`, `RESOLVE_REQUIRED`, `COMPLETE`,
  `QUARANTINED`;
- monotonic `lease_generation bigint`, unpredictable lease token digest,
  lease deadline, next-attempt time and bounded attempt/error metadata;
- for COMPLETE only, the exact validated ledger proof digest, effects digest,
  six counters and database committed timestamp.

Constraints must make illegal combinations unrepresentable.  In particular,
COMPLETE requires the full proof projection; all non-COMPLETE states must not
carry a completion proof.  `request_limit`, request ID and versions are
immutable after insert.

## H1 red-team gates

### 1. Journal must not become a second payment truth

No payment-domain table, outbox or external-delivery function may join to or
trust journal state as evidence of payment/reconciliation completion.  The only
legal completion path resolves the authoritative ledger, validates the full
proof in the runtime, then records a cache/projection of that proof in the
journal.  Any API exposing journal COMPLETE must label it invocation recovery
state, not payment status.

### 2. Lease ABA and stale-worker fencing

Every successful claim atomically increments a non-wrapping generation and
issues a cryptographically unpredictable token.  Heartbeat, release, retry,
quarantine and completion require exact `{request_id, generation, token}` and
affect exactly one row.  Worker ID is diagnostic only and cannot replace the
fence.  An expired worker can continue computing, but every later journal write
from it must fail after a new generation is issued.  Generation overflow fails
closed; generations/tokens are never reset or reused during ordinary repair.

### 3. UNKNOWN commit and ABSENT replay

A process/connection error never becomes ABSENT because of journal state.
`CLAIMED`, lease expiry, attempt timeout, missing result, worker death and
`RESOLVE_REQUIRED` all require the locked-primary resolver using the same UUID
and limit.

- COMMITTED: validate the full ledger proof, then fenced-complete the journal.
- UNKNOWN/timeout/cancellation: retain the same UUID in RESOLVE_REQUIRED and do
  not invoke owner work.
- Fenced ABSENT after an ambiguous owner commit: the current lease holder may
  invoke owner work again using the same UUID and limit.
- ABSENT after an explicitly acknowledged Commit: contract incident and
  quarantine; never replay.

The journal cannot manufacture or cache ABSENT.  Each replay authorization
comes from a fresh successful primary fence.

### 4. Journal/ledger disagreement

- Journal COMPLETE but ledger missing, ABSENT, mismatched or invalid: critical
  corruption; quarantine and fail readiness.  Never use the journal projection
  and never silently downgrade/replay.
- Ledger COMMITTED while journal is READY/CLAIMED/RESOLVE_REQUIRED: normal
  crash-recovery case.  Validate the proof and fenced-complete the journal;
  owner work is not rerun.
- Journal COMPLETE and ledger COMMITTED but proof projections differ: critical
  immutable-evidence incident, not last-write-wins repair.

### 5. Same UUID with a different limit/version

Both journal constraints/functions and the owner ledger must reject the
conflict.  It is quarantined as a protocol/security incident and never retried
with either value.  A generic upsert that overwrites limit or version is
forbidden.

### 6. Worker spoofing and capability boundary

Do not authorize by caller-supplied `worker_id`, hostname or session setting.
Possession of the current unpredictable claim token plus generation fences a
mutation; SQL EXECUTE privilege remains independently required.  Store only a
token digest if practical and compare safely in the owner function.  Logs must
not expose raw tokens.

Journal tables grant no direct INSERT/UPDATE/DELETE to LOGIN roles.  A dedicated
NOLOGIN owner exposes an exact allowlist of SECURITY DEFINER functions.  Revoke
PUBLIC and legacy/service roles not explicitly required.  Functions use a
fixed safe `search_path`, schema-qualified objects/operators, validate all
inputs, set bounded timeouts where applicable, and do not expose cross-tenant or
hidden proof data through errors.

### 7. Lease time and clock behavior

All eligibility and expiry decisions use PostgreSQL time from the authoritative
primary, never worker wall clocks.  Lease duration is bounded above and below.
Heartbeat/extensions require the current fence and cannot shorten, resurrect or
extend an already lost generation.  Clock jumps, long transactions and timeout
boundaries have explicit tests.  A lease timeout permits another worker to
resolve; it does not prove the owner command was absent.

### 8. SKIP LOCKED starvation and multiple workers

`FOR UPDATE SKIP LOCKED` is only contention control, not delivery evidence.
Claim ordering needs an index-backed `next_attempt_at` plus stable tie-breaker,
bounded batch size and aging/starvation telemetry.  A sweeper must detect rows
that remain eligible but unclaimed beyond a threshold.  Poison rows receive
bounded backoff and eventual quarantine so they cannot monopolize the head.

Concurrent claims must return each row to at most one live generation.  It is
acceptable for two workers separated by lease expiry to call the idempotent DB
owner with the same UUID; stale completion is rejected and the ledger remains
authoritative.

### 9. Restore, failover and split brain

Failover resolution must use the verified writable primary, not a lagging
replica.  Promotion gates must prove journal and ledger reached the same
recovery point.  Backup/restore verification checks both relations and their
cross-consistency before service resumes.

After point-in-time restore, old workers/old-primary sessions must be fenced by
deployment/cluster epoch rotation and connectivity revocation; restored lease
deadlines alone are insufficient.  Recovery invalidates outstanding claims in
an audited owner operation without reusing a generation/token.  A restored
journal COMPLETE without its ledger is corruption, not proof that the missing
ledger should be recreated.

## Mandatory acceptance tests

1. Crash before owner call, during call, after DB commit, after resolver and
   before journal completion; every restart uses the same UUID and limit.
2. Lease expires and is reclaimed while the old worker resumes; every stale
   heartbeat/complete/retry is rejected (ABA test across multiple generations).
3. UNKNOWN never invokes owner work until resolver returns fenced ABSENT;
   acknowledged Commit plus ABSENT quarantines without replay.
4. COMPLETE/no-ledger and mismatched-proof cases fail readiness; ledger present
   with incomplete journal heals from the ledger proof without owner replay.
5. Same UUID with different limit/version fails under sequential and concurrent
   calls without mutation.
6. Spoofed worker ID, token, generation, expired token and token from another
   request cannot mutate a row; raw token does not appear in logs/errors.
7. Database-clock boundary, heartbeat race, lease maximum/minimum and clock-jump
   simulations preserve fencing.
8. Many workers with locked/poison/old rows demonstrate no duplicate live claim
   and bounded starvation; include crash during claim Commit ambiguity.
9. Primary failover, replica lag, network partition, old-primary split brain,
   backup restore and PITR exercises preserve ledger authority.
10. Catalog/ACL tests prove exact owner, SECURITY DEFINER flags/proconfig,
    PUBLIC revocation, LOGIN table-DML denial, exact function grants and no
    dangerous transitive role membership.

## ACCEPT threshold

The journal may be accepted as an **unwired foundation** only when its runtime,
owner functions, constraints and the above unit/concurrency/catalog tests are
present and reviewed together.  Production acceptance additionally requires
real PostgreSQL 16 multi-worker evidence, restart/failover/restore drills,
monitoring and alerting, durable scheduler integration, shadow observation and
a reversible cutover.  Until then M29 V2 remains unwired.
