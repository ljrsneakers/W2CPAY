# M55 unknown-commit request ledger protocol: red-team contract

Status: design review only. No migration, role, grant, runtime wiring or matcher
activation is authorized.

## Verdict on the integer-only ABI

The proposed `payments.process_paid_reconciliation_v2(integer)` ABI must be
withdrawn before wiring. After an ambiguous Commit, the caller has no stable
database identity with which to distinguish its committed invocation from an
older/newer scheduler call. A database-generated identifier returned by the
possibly lost response does not solve this problem.

The minimum command identity is caller-generated before Begin:

```sql
payments.process_paid_reconciliation_v2(
  request_id uuid,
  limit integer
) returns table (...six frozen bigint counters...)
```

The Go caller generates a cryptographically random reviewed UUID, retains it
for the complete logical invocation, and reuses it for every 40001/40P01 retry
and unknown-commit resolution. A new scheduled invocation gets a new UUID.
`request_id` is never accepted from an external merchant/API request.

The request fingerprint is database-recomputed with domain separation and
includes at least protocol/function version, request UUID, limit, authoritative
caller/capability identity and any future behavior-affecting input. Reusing a
request UUID with a different limit or fingerprint is a nonretryable
idempotency conflict, never a lookup of the old result under new semantics.

## Linearization model

One SERIALIZABLE owner-command transaction performs, in this order:

1. acquire the request advisory fence(s), before every business row lock;
2. find the immutable ledger row by exact UUID;
3. if present, verify its fingerprint, result columns/digest and committed
   bundle binding, then return the stored result without processing candidates;
4. if absent, insert the request identity in the same transaction, perform the
   complete M29/M34/M45 command, store the final six counters and canonical
   result digest, and commit all facts atomically.

There is no independently committed `IN_PROGRESS` ledger state. Before commit,
the new row and money/containment facts are invisible and roll back together.
After commit, both are visible. A ledger row must never claim completion without
the exact Finding/history/Outbox/Hold/audit bundle.

The ledger UUID primary/unique key is the identity and idempotency authority.
Advisory locks are only a wait/linearization aid; a hash collision must never
select, merge or return another request's ledger result.

## Advisory lock derivation and collision safety

PostgreSQL advisory locks do not natively accept a UUID. Truncating or hashing a
UUID to one 64-bit key permits unrelated requests to collide. That collision is
not a correctness failure when the exact ledger UUID is always rechecked, but
it is an avoidable denial-of-service surface.

If advisory fencing is retained, derive two independent signed 64-bit keys from
a domain-separated digest of the UUID. Sort the two `(namespace,key)` values
canonically and acquire both with `pg_advisory_xact_lock`; owner command and
resolver use the identical algorithm/order. Transaction-scoped locks are
mandatory. A single hash, a caller-supplied bigint, session advisory locks, or
different acquisition orders are blocked.

Even two locks are not cryptographic authorization. UUID validation, exact
ledger PK/fingerprint comparison and restricted internal generation remain
mandatory. The unique ledger insert is the final concurrency backstop.

Request advisory fences precede the M55 global Asset/Transaction and M45 lock
orders. No path may acquire a request fence after holding a business, Outbox or
Hold lock. The resolver acquires only request fences and then the ledger row, so
it cannot invert the business order.

## Ledger shape and immutability

The durable ledger must contain at least:

* request UUID and protocol/function version;
* canonical request fingerprint and limit;
* authoritative caller/capability identity snapshot;
* exactly six non-null `bigint` result columns;
* a domain-separated length-prefixed result digest;
* committed database timestamp and transaction/timeline evidence useful for
  operations;
* exact owner-command generation/Finding or bundle identity; and
* created/committed audit identity.

Checks enforce the frozen counter equations:

```text
escalated + appended = reconciled
reconciled + incidents + skipped = examined
0 <= every counter <= examined <= limit
```

Digest verification recomputes from typed canonical fields. A stored digest is
not trusted as a substitute for column, fingerprint, tenant or bundle checks.

Ledger identity, request, result, digest and bundle fields are immutable.
UPDATE/DELETE/TRUNCATE guards and deferred cross-domain assertions enforce this
even for owner-command bugs. No runtime role receives direct DML. PUBLIC, API,
worker, watcher, legacy reconciler, matcher, readonly and backup receive no
EXECUTE on writer commands; backup gets only the reviewed projection. The
SECURITY DEFINER owner, fixed configuration, same-session capability and exact
ACL are checked as in the V2 runtime contract.

No generic `mark committed(request_id,counters)` API exists. Only the owner
command can create the ledger result, from database-derived counters, in the
same transaction as the bundle.

## Resolver protocol

On a non-abort Commit error, Go returns outcome-unknown and does not call the
owner command again. Resolution uses a new connection to the authoritative
primary and a bounded read-only resolver transaction:

```sql
payments.resolve_paid_reconciliation_v2(request_id, request_fingerprint)
  -> COMMITTED + exact six counters | DEFINITIVELY_ABSENT | STILL_UNKNOWN
```

The resolver:

1. verifies the same login/capability and server/function contract;
2. acquires the same transaction advisory fence pair in the same order;
3. uses bounded lock/statement/transaction timeouts;
4. after acquiring both locks, reads exactly the UUID ledger row and verifies
   fingerprint, counters, digest and bundle binding;
5. returns COMMITTED only for exact immutable evidence;
6. returns DEFINITIVELY_ABSENT only after the fences were acquired and the
   authoritative primary proves no row; and
7. returns STILL_UNKNOWN on timeout, failover uncertainty, evidence mismatch or
   any inability to establish authoritative absence.

If COMMITTED, Go returns/reconciles the stored result. If DEFINITIVELY_ABSENT,
it may start a new SERIALIZABLE attempt with the **same** request UUID. If
STILL_UNKNOWN, it does not retry; it raises an operational incident for later
resolution.

Resolver deadlock SQLSTATE `40P01`, serialization error, cancellation or lock
timeout is not absence. It retries only the resolver with bounded jitter, never
the money command. Exhaustion remains STILL_UNKNOWN. Resolver result
cardinality is exactly one; duplicate/malformed rows fail closed.

## Primary, replica and failover rules

Resolution against a read replica is forbidden: replication lag can falsely
report absence. It runs only on the currently fenced writable primary after
recovery/replay and leadership establishment complete.

An asynchronous failover with possible acknowledged-transaction loss cannot
turn ledger absence into permission to replay. If the old primary timeline may
contain the commit or its Outbox could have escaped externally, resolution stays
STILL_UNKNOWN until timelines and external delivery evidence are reconciled.
Production acceptance therefore requires either reviewed RPO-zero synchronous
durability for this ledger/bundle or an explicit failover incident protocol
that never blindly re-executes an absent request.

The ledger and business bundle are in the same PostgreSQL transaction and WAL
durability domain. Splitting them across databases/clusters is blocked.

## Crash and concurrency matrix

| Point/interleaving | Required result |
|---|---|
| Crash before Begin/fence | No ledger; later same UUID may execute. |
| Crash after fence but before insert | Transaction abort releases fences; no ledger. |
| Crash after ledger insert but before business completion | Invisible row and all work roll back. |
| Serialization/deadlock abort | No committed ledger; fresh transaction reuses UUID. |
| Server commits, response arrives | Return committed counters once. |
| Server commits, response is lost | Resolver waits on fences, then returns exact COMMITTED row. |
| Server aborts/disconnects before commit | Resolver acquires fences and returns definitive absence. |
| Original backend is still finishing | Resolver blocks behind its fence; timeout is STILL_UNKNOWN. |
| Resolver crashes | Repeat resolver with same UUID; never execute owner command merely because resolver died. |
| Same UUID/same fingerprint concurrent calls | One execution; loser returns identical stored result. |
| Same UUID/different limit/fingerprint | Both owner command and resolver reject idempotency conflict. |
| Different UUIDs with one advisory-key collision | May wait, but exact ledger identities/results remain independent. |
| Failover during resolution | STILL_UNKNOWN until new primary/timeline is authoritative. |

Real two-session tests use barriers and backend termination, not sleeps alone.
At least one test loses the client connection around Commit and proves that
only one ledger/bundle/event generation exists.

## Retention, cleanup and Restore

Deleting a ledger row re-enables an old request UUID and is equivalent to
deleting idempotency evidence. Online deletion is forbidden.

Retention must exceed every client retry, unknown-outcome, backup/restore,
failover, Outbox delivery, dispute and audit horizon. If storage eventually
requires archival, an immutable compact tombstone retaining UUID, fingerprint,
result/bundle digest and terminal timestamp remains in the authoritative unique
key space. Archive/cleanup is a separately reviewed owner command with no
runtime direct DML.

Restore Manifest adds the ledger/tombstone after all referenced bundle domains.
Restore verification recomputes request/result digests, counter equations and
cross-domain binding; rejects duplicate UUID/fingerprint conflict, ledger
without bundle, bundle generation without required ledger, or committed event
with missing request evidence. Down migration is refused while any ledger,
tombstone or linked bundle exists.

## ABI and rollout acceptance gates

Before any runtime wiring:

1. replace the unwired Go/DB integer-only ABI with `(uuid,integer)` and update
   exact catalog/result checks;
2. generate one UUID per logical call and reuse it across safe retries;
3. implement primary-only resolver and distinct COMMITTED/ABSENT/UNKNOWN errors;
4. implement immutable ledger/deferred bundle assertions and exact ACL;
5. add crash, collision, timeout, failover and Restore tests;
6. update the drained atomic cutover plan and health contract; and
7. keep the M52 matcher SQLSTATE `55000` gate.

The protocol is **BLOCKED** if integer-only remains, advisory hash identity is
trusted, a resolver reads a replica, absence is returned without acquiring the
fences, same UUID/different limit is accepted, ledger rows can be forged or
deleted, ambiguous failover triggers replay, or result/bundle evidence is not
atomically bound.

It is acceptable as a disabled foundation only after the complete PostgreSQL
16 and Go crash/concurrency/Restore suite proves these gates. Production
activation is a separate review.
