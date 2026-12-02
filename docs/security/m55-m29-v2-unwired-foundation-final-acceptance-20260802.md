# M55 / M29 V2 unwired foundation final acceptance (2026-08-02)

## Verdict

**ACCEPT — unwired foundation only.  This is not production acceptance or
authorization to connect a scheduler.**

Reviewed artifacts:

- `internal/paymentreconcilerv2pg/postgres.go` SHA-256
  `22FCF2DF482241F888D87FE6FE82DB32107B2194B62647B5E558DCED21A9119A`
- `internal/paymentreconcilerv2pg/postgres_test.go` SHA-256
  `76E8EC1BBD24C13A7C495A4AA31CD7E8E08C6E23D8DB21D3F0DE02111A6CFB3A`
- `tests/sql/078_m55_m29_v2_proof_digest_golden.sql` SHA-256
  `B4BB4DED8C04082185A777AD588848A9B5E3B0478EB44EB1EB661692EBE7E8EE`

## Closed H1 findings

1. Request identity is caller-owned and required. Retries retain the same ID,
   and the database argument is now the explicitly supported `pgtype.UUID`
   representation rather than a custom named array.
2. Both an acknowledged and an ambiguous commit require resolver proof. An
   acknowledged nil Commit followed by ABSENT now fails with
   `ErrInvalidContract` and does not replay. Only ambiguous commit plus fenced
   ABSENT can replay the same ID within the attempt bound.
3. COMMITTED proof now binds the exact RequestID, limit, six pre-commit
   counters, ABI version, evidence version and nonzero effects digest. Go
   recomputes the frozen length-prefixed SHA-256 commitment and compares it in
   constant time.
4. Resolver execution uses a bounded context detached from caller cancellation.
   UNKNOWN and resolver errors do not replay.
5. SQL078 independently constructs the same network-order, length-prefixed
   176-byte encoding and expects the same digest as the Go golden vector:
   `94d73e38039906eb8f3464c6d9a2a04baee2434729511cb012f04f99d5948523`.

## Remaining integration and production blockers

The following are outside this accepted foundation and must remain unwired:

- Implement the real resolver with an independent primary connection and the
  reviewed locked visibility fence; replicas and plain absence cannot prove
  ABSENT.
- Implement and review the PostgreSQL owner function, atomic invocation ledger,
  resolver function, constraints, effects digest, migration and downgrade
  policy.
- Persist caller-generated `{request_id, limit, state}` before invocation so a
  restarted worker can resume resolution rather than create a new invocation.
- Run real PostgreSQL 16 integration tests for pgx UUID round trip, exact
  process/resolver ABI, commit ambiguity, fence semantics and SQL078. Unit
  mocks and a source-level golden do not establish database behavior.
- Provision and test dedicated roles, ownership, ACL revocation, relation DML
  denial, `SECURITY DEFINER` configuration, fixed `search_path`, catalog ABI
  assertions and startup readiness.
- Emit high-severity incident/health telemetry for invalid proof and the
  impossible acknowledged-commit-plus-ABSENT condition.
- Pass restart, primary failover, resolver timeout/cancellation, concurrent
  duplicate request and upgrade/rollback tests.
- Complete scheduler wiring, shadow observation, cutover and rollback evidence;
  do not remove the legacy path until production gates are signed off.

Any change to the proof field order, domain tag, integer encoding, versions,
SQL ABI or resolver fence invalidates this acceptance and requires re-review.
