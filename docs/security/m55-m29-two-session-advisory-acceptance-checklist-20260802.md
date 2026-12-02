# M55 / M29 two-session advisory race acceptance checklist

## Scope

This checklist governs the next disposable PostgreSQL 16 concurrency model.
Passing it may support **MODEL ONLY** acceptance. It cannot authorize a
production migration or runtime wiring. No existing implementation file is
modified by this checklist.

## 1. Test provenance and independent backends

- [ ] Use PostgreSQL 16 in a guarded disposable database with an explicit
  fixture-mode setting and unique container/database/network names.
- [ ] Writer, mutator and observer use independently acquired physical
  connections. Assert three distinct `pg_backend_pid()` values. Transaction or
  statement pooling is forbidden for this test.
- [ ] Writer and mutator each start and retain their own explicit transaction;
  log transaction isolation and require the contract's isolation level.
- [ ] Coordination uses transactional barriers, pipes or observer-visible lock
  state. Fixed sleeps are not evidence that a lock was reached.
- [ ] Script/test output says `TWO-SESSION MODEL ONLY — NOT PRODUCTION` and
  records exact fixture/runtime hashes and PostgreSQL version.
- [ ] A strong guard refuses any non-disposable database, non-PG16 server or
  absent fixture flag. Cleanup is trapped on pass, failure, timeout and signal;
  a post-run check proves zero fixture resources/objects remain.

**BLOCK:** two logical clients share one backend; the race is simulated with
sleep only; or a permanent/unidentified database can be targeted.

## 2. Frozen key identity

- [ ] Writer and mutator derive the key through the same reviewed helper, not
  duplicated expressions.
- [ ] Assert the frozen UUID maps to signed bigint
  `-3678148999691572584` (`ccf496f8f26cea98`).
- [ ] The helper hashes exact domain bytes
  `W2CPAY_M29_V2_INVOCATION` without NUL plus `uuid_send` bytes, taking signed
  network-order first 64 bits.
- [ ] Observer proves the writer's granted advisory xact lock and mutator's
  ungranted request refer to that same key/lock identity.

## 3. Commit-wins branch

Required deterministic sequence:

1. [ ] Writer begins, obtains the request advisory xact lock, inserts the exact
   valid immutable ledger row, and signals `WRITER_READY` without committing.
2. [ ] Mutator begins with a live journal fence, locks/validates the journal row,
   then attempts the same request advisory lock.
3. [ ] Observer proves mutator is blocked: `pg_blocking_pids(mutator_pid)` names
   writer, `pg_stat_activity` reports an advisory-lock wait, and `pg_locks`
   contains the mutator's matching **ungranted** lock. Merely observing a long
   call or sleep is insufficient.
4. [ ] While mutator waits, prove writer can finish its ledger insert/commit and
   is not waiting for the journal row.
5. [ ] Writer commits. Mutator acquires the lock and its ledger check uses a new
   READ COMMITTED snapshot that sees the committed row.
6. [ ] Requeue/terminalize returns the exact reviewed contradiction SQLSTATE
   `55000`, never LOST_FENCE or success.
7. [ ] The failed mutator transaction leaves journal state, generation, token
   digest, epoch, deadline, next-attempt and audit unchanged. Ledger remains
   present and immutable.

### Snapshot gate

Do not assume that a ledger query later inside the same outer SQL/function
statement receives a post-wait snapshot. The test must prove visibility on real
PostgreSQL 16. If it sees the pre-wait snapshot, redesign the ABI so advisory
wait and ledger read occur in separate SQL statements/transactions according
to the frozen resolver principle, while retaining one transaction for the
absence-dependent mutation. A passing mock or PL/pgSQL source inspection is not
evidence.

**BLOCK:** writer commit is invisible after mutator wakes, mutator changes the
journal, or the result is anything other than `55000` with atomic rollback.

## 4. Rollback-allows-absence branch

1. [ ] Start with an equivalent live fence and no committed ledger.
2. [ ] Writer obtains the same request advisory lock and may stage a ledger row,
   but then rolls back.
3. [ ] Mutator is independently observed waiting ungranted on the same key.
4. [ ] After rollback, mutator acquires the lock; a new snapshot proves ledger
   absence.
5. [ ] Requeue succeeds exactly once as `REQUEUED/PENDING`, clears lease owner,
   raw authority/digest and deadline, preserves consumed generation/epoch, and
   sets DB-computed next-attempt atomically.
6. [ ] In a separate fixture, allowed terminalization succeeds exactly once as
   `TERMINALIZED/TERMINAL` with its immutable audit reason and no payment event.
7. [ ] Commit of each success includes exact transition audit; rollback at any
   injected point leaves both journal and audit unchanged.

**BLOCK:** rollback is treated as UNKNOWN forever, absence is inferred before
the writer transaction ends, or success is partially committed.

## 5. Stale-fence non-interference

- [ ] Test wrong request generation, token, epoch, expired lease and illegal
  state separately.
- [ ] While writer holds the request advisory key, each stale call promptly
  returns exactly one NULL-only LOST_FENCE row.
- [ ] Observer proves the stale backend never creates an ungranted advisory lock
  and never reports an Advisory wait.
- [ ] Hold a conflicting relation lock on the ledger as an additional probe;
  stale calls must still return without waiting, supporting that ledger was not
  read before fence rejection.
- [ ] Stale calls reveal no ledger existence, current state, generation, epoch,
  deadline, token digest or blocker PID and create no audit/mutation.

**BLOCK:** stale callers queue on advisory/ledger, receive zero rows, see
different results based on ledger existence, or mutate diagnostics/audit.

## 6. Lock order and deadlock proof

The current model intentionally takes the live journal row before the request
advisory key so stale credentials do not consume the request lock or probe
ledger. This is safe only if the writer path is strictly:

`request advisory key -> payment/effect locks -> ledger insert`

and never needs the journal row.

- [ ] Inventory every production-candidate writer trigger, deferred assertion,
  FK and helper. Prove none reads/locks/updates the journal or its audit table.
- [ ] Inventory every journal mutator after obtaining the advisory key. Prove it
  does not acquire a lock held by a writer that is itself waiting for journal.
- [ ] Ledger insert trigger may reacquire the already-held same advisory xact
  lock, but must not introduce a journal edge.
- [ ] Run the commit/rollback races with low bounded `deadlock_timeout`, explicit
  statement/lock timeouts and repeated inverse scheduling. No `40P01` is
  accepted as normal behavior.
- [ ] Capture a `pg_locks`/blocking graph showing only mutator -> writer while
  waiting. There must be no writer -> mutator edge.
- [ ] Future production changes that add ledger-to-journal FK/trigger/read lock
  invalidate this proof. Either retain the no-reverse-edge invariant or adopt a
  globally reviewed advisory-first design with a non-oracular stale-fence
  mechanism.

**BLOCK:** writer ever waits for the mutator's journal lock, deferred work adds
a reverse edge, or tests hide/deadlock-retry `40P01` instead of fixing order.

## 7. SQLSTATE and state atomicity matrix

- [ ] Live fence + writer COMMIT: exact `55000`; no journal/audit mutation.
- [ ] Live fence + writer ROLLBACK: exact success status; exact one transition.
- [ ] Stale fence regardless of ledger: one-row LOST_FENCE; no exception and no
  trailing fields.
- [ ] Malformed/null/out-of-range input: reviewed argument SQLSTATE (for example
  `22023`), never LOST_FENCE.
- [ ] Illegal state with otherwise valid credential: reviewed contract error,
  not absence or lost authority unless the frozen ABI explicitly says so.
- [ ] Serialization/deadlock/timeout/connection loss remains error/UNKNOWN and
  cannot be translated into ledger absence or successful mutation.
- [ ] Inject error after journal update but before audit/deferred checks; whole
  transaction rolls back.
- [ ] Validate final relations from an independent post-commit observer
  connection, not the transaction that performed the mutation.

## 8. MODEL acceptance evidence

The two-session artifact is acceptable as a model only when it supplies:

- [ ] exact source hashes and reproducible runner command;
- [ ] backend PIDs, granted/ungranted advisory-lock observations and blocker
  graph for commit and rollback branches;
- [ ] post-commit/post-rollback journal, ledger and audit assertions;
- [ ] stale-fence no-wait/no-ledger-lock evidence;
- [ ] bounded runtime with cleanup proof and no residual DB/container/network;
- [ ] repeated runs sufficient to expose scheduling mistakes;
- [ ] explicit list of untested production concerns: roles/ACL, full owner lock
  graph, logging, failover/restore, runtime scheduler and cutover.

Passing this checklist can only yield **ACCEPT — two-session concurrency model
foundation**. Production remains BLOCKED until the exact migration, non-
superuser roles/pools, real payment writer/resolver and operational failure
drills pass their separate gates.
