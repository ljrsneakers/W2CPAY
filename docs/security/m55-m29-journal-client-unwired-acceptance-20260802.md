# M55 / M29 journal client unwired acceptance (2026-08-02)

## Verdict

**ACCEPT — unwired client foundation only.** This does not authorize scheduler
wiring, database deployment, promotion use or production activation.

Reviewed artifacts:

- `internal/paymentreconcilerjournalpg/postgres.go` SHA-256
  `3769F070144465E179E9A8E65210480F04AEDF956CA3EEFFC9E5CA6511918265`
- `internal/paymentreconcilerjournalpg/postgres_test.go` SHA-256
  `3431A6909FF4A847E3E3CF9A3537143D9A5E097E374918FC89D6E6DF702FF691`

Container `go test`/`go vet` results reported by the implementation owner are
unit/static evidence; this review does not treat them as PostgreSQL integration
evidence.

## Closed source-level blockers

- Promotion epoch advancement is exposed by a separate
  `PromotionRepository`, not the dispatcher Repository.
- `math.MaxInt64` is rejected before increment and returned epochs must remain
  positive and exactly monotonic.
- Lease credentials are opaque, redact default/Go/JSON/text formatting, expose
  best-effort destruction, clear scanned raw buffers, and clear temporary bind
  buffers after query return. The documented Go copy/driver-buffer limitation
  is appropriate.
- Nil receiver, nil context and typed-nil database inputs fail before querying.
- A new `ENQUEUED` row must be `PENDING`; replay may expose an existing valid
  immutable state.
- Claim retains zero-through-batch semantics, rejects excess/duplicate rows and
  validates every returned field. It now rejects decreasing next-attempt time
  and the visible inverse of the RESOLVING-first tie rule.
- Microsecond lease precision, operation-specific statuses, LOST_FENCE nulls
  and successful mutation null/state patterns remain fail-closed.

## Remaining PostgreSQL integration and production blockers

1. Provision physically distinct dispatcher and promotion pools/credentials.
   Catalog tests must prove dispatcher cannot advance epoch and promotion cannot
   claim/mutate; separate Go types alone are not an authorization boundary.
2. Implement/review exact PostgreSQL 16 functions and execute real ABI tests for
   UUID, interval precision, column order/types/nullability and row cardinality.
3. Prove claims generate unpredictable 32-byte tokens inside PostgreSQL, retain
   only a digest, never expose the token outside the one claim result, and never
   include it in errors, logs, statement telemetry or audit payloads.
4. Prove primary database-clock lease expiry, heartbeat, generation overflow,
   stale token/epoch rejection and ABA behavior under real multi-worker races.
5. Test complete stable database ordering
   `(next_attempt_at,created_at,request_id)`, RESOLVING tie preference,
   `FOR UPDATE SKIP LOCKED`, poison-row handling and starvation alarms. The
   frozen result ABI cannot let this client verify the hidden `created_at` key.
6. Prove requeue/terminalize refuse an existing ledger and complete rereads and
   binds the exact immutable ledger proof atomically. Journal state remains a
   recovery projection, never payment truth.
7. Integrate the locked-primary resolver and run the full crash matrix:
   UNKNOWN never replays, fenced ABSENT reuses the same UUID/limit, acknowledged
   Commit plus ABSENT quarantines, and ledger-present/journal-incomplete heals
   without owner replay.
8. Test epoch promotion, replica lag, network partition, demoted-primary split
   brain, backup restore and PITR. Worker readiness must compare the separately
   controlled deployment epoch before claim or command execution.
9. Verify NOLOGIN ownership, SECURITY DEFINER flags, fixed safe search paths,
   exact EXECUTE allowlists, PUBLIC revocation, relation DML denial and absence
   of dangerous transitive role membership.
10. Wire explicit credential destruction into every worker success/error path
    and confirm real pgx errors and production logging/telemetry never serialize
    raw bind credentials.

Any change to the frozen SQL ABI, state/status/null patterns, lease fencing,
epoch model or capability split invalidates this acceptance and requires
re-review.
