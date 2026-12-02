# M55 M29 V2 durable caller request journal contract

Status: frozen absence-first design. Schema 54 contains none of these objects.
This journal is worker recovery/control state, **not payment truth** and not a
substitute for `payments.paid_reconciliation_invocations_v2`.

## Identity and enqueue

The client generates a cryptographically random UUID before enqueue and durably
keeps it through every retry. The future owner API is exactly
`infra.enqueue_paid_reconciliation_request_v2(uuid,integer)`. Its table is
`infra.paid_reconciliation_request_journal_v2`, with unique non-null
`request_id`, immutable positive bounded `request_limit`, state, lease fields,
attempt timestamps and terminal diagnostics. It stores no candidate, Merchant,
Store, payment status or secret.

Enqueue is create-or-get. The same request UUID and same limit returns the same
row in every state. The same UUID with another limit fails `22023`; it never
changes the original row. UUIDs are global, not tenant-scoped. Enqueue never
calls the reconciliation command and never asserts that money effects exist.

## Exact API ABI

Function names, input types, output column names/order/types and row cardinality
below are frozen. PostgreSQL `RETURNS TABLE` does not encode nullability, so the
null rules are part of this ABI. No default arguments or overloads are allowed.

| API | Exact result columns in order | Cardinality and status semantics |
|---|---|---|
| `infra.enqueue_paid_reconciliation_request_v2(uuid,integer)` | `request_id uuid, request_limit integer, journal_state text, enqueue_status text, created_at timestamptz` | Exactly one row, all non-null. `enqueue_status` is `ENQUEUED` for the inserting call or `REPLAY` for create-or-get. Replay returns the original immutable UUID/limit/state/time. Different limit raises `22023`, never a row. |
| `infra.claim_paid_reconciliation_requests_v2(integer,uuid,interval)` | `request_id uuid, request_limit integer, journal_state text, lease_owner uuid, lease_generation bigint, lease_token bytea, cluster_epoch bigint, lease_expires_at timestamptz, next_attempt_at timestamptz, attempt_count integer` | Zero through the bounded first argument rows. Zero rows is the sole legal `NO_WORK` representation and is not an error. Every returned field is non-null; token is exactly 32 bytes; state is `LEASED` or `RESOLVING`. The first argument is batch size, second audit owner UUID, third requested lease bounded server-side. |
| `infra.heartbeat_paid_reconciliation_request_v2(uuid,bigint,bytea,bigint,interval)` | Common mutation result below. | Exactly one row: `EXTENDED` or `LOST_FENCE`. |
| `infra.mark_paid_reconciliation_resolving_v2(uuid,bigint,bytea,bigint)` | Common mutation result below. | Exactly one row: `MARKED_RESOLVING`, `ALREADY_RESOLVING`, or `LOST_FENCE`. `ALREADY_RESOLVING` is allowed only for the identical still-live generation/token/epoch. |
| `infra.requeue_paid_reconciliation_request_v2(uuid,bigint,bytea,bigint)` | Common mutation result below. | Exactly one row: `REQUEUED` or `LOST_FENCE`. It additionally rereads invocation-ledger absence; presence raises `55000` rather than requeueing. |
| `infra.complete_paid_reconciliation_request_v2(uuid,bigint,bytea,bigint)` | Common mutation result below. | Exactly one row: `COMPLETED` or `LOST_FENCE`. `COMPLETED` is returned only after immutable ledger proof is reread and deferred binding is installed. |
| `infra.terminalize_paid_reconciliation_request_v2(uuid,bigint,bytea,bigint,text)` | Common mutation result below. | Exactly one row: `TERMINALIZED` or `LOST_FENCE`. Reason is bounded and allow-listed; ledger presence raises `55000`. |
| `infra.advance_paid_reconciliation_primary_epoch_v2(bigint,text)` | `previous_epoch bigint, cluster_epoch bigint, advanced_at timestamptz` | Exactly one all-non-null row. First argument must equal the locked current epoch; mismatch raises `40001`. New epoch is exactly previous plus one with overflow refusal. This separately controlled API is not a lease mutator. |

The five post-claim mutators share this exact ordered result ABI:

```sql
RETURNS TABLE(
  request_id uuid,
  mutation_status text,
  journal_state text,
  lease_generation bigint,
  cluster_epoch bigint,
  lease_expires_at timestamptz,
  next_attempt_at timestamptz
)
```

`request_id` and `mutation_status` are always non-null and request ID echoes the
input. `LOST_FENCE` has every later field null and means no mutation occurred;
it is never represented by zero rows. Successful heartbeat/mark results return
non-null state, generation, epoch and lease expiry; `next_attempt_at` is null.
Successful requeue returns `PENDING`, the consumed generation and epoch,
non-null DB-computed `next_attempt_at`, and null lease expiry. Successful
complete/terminalize returns its terminal journal state plus consumed
generation/epoch, with both timestamps null. All other state/input violations
raise a reviewed SQLSTATE and never masquerade as `LOST_FENCE`.

Only claim returns the raw lease token. Enqueue, every mutator, epoch advance,
journal reads, errors and logs must never return or echo it. API code must scan
the exact column count/order and reject unknown status strings or null patterns.

## States and meaning

Only these states exist:

* `PENDING`: durable work exists and no command has been authorized.
* `LEASED`: one generation owns preparation; the command must not yet run.
* `RESOLVING`: this UUID may have reached the command. The only safe next step
  is the locked M29 V2 resolver, even when the worker believes no command ran.
* `COMPLETED`: the immutable invocation ledger row exists and is exactly bound
  to this journal row. This is a cache/index of proof, not payment truth.
* `TERMINAL`: a non-retryable dispatch/configuration/request failure was proven
  while the invocation ledger was absent. It never means committed, rolled
  back, paid, unpaid, contained or safe to notify.

Allowed transitions are `PENDING -> LEASED -> RESOLVING`, `RESOLVING ->
COMPLETED`, `RESOLVING -> PENDING` only after locked resolver `ABSENT`, and
`PENDING|LEASED -> TERMINAL` only before command authorization. After command
authorization, `COMMITTED` completes, `ABSENT_AFTER_FENCE` requeues the same
UUID, and `UNKNOWN` remains `RESOLVING`. The sole exception is an explicit
reviewed maximum-attempt quarantine transition from `RESOLVING` to journal
`TERMINAL`; it is not a payment terminal state. `COMPLETED` and `TERMINAL` are
immutable terminal journal states.

No state, including `RESOLVING` or `COMPLETED`, may drive Invoice, Allocation,
Webhook, fulfillment or notification decisions. Consumers must use the payment
tables and immutable invocation proof.

## Claim, lease and fencing

`infra.claim_paid_reconciliation_requests_v2(integer,uuid,interval)` is a
SECURITY DEFINER owner command. It selects bounded eligible rows in
`(next_attempt_at,created_at,request_id)` order with `FOR UPDATE SKIP LOCKED`,
increments a never-decreasing `lease_generation`, assigns worker UUID and lease
deadline, and returns request UUID, limit, state, generation, cluster epoch and
a database-generated unpredictable 32-byte lease token. Worker UUID is audit
metadata only and grants no authority.

The raw lease token is returned once and is never stored or logged. PostgreSQL
generates it with `gen_random_bytes(32)` and stores only its SHA-256 digest;
APIs accept the opaque raw `bytea`, hash it internally and compare the digest.
Every reclaim generates a new token and increments generation, invalidating all
prior credentials even for the same worker UUID.

Fresh `PENDING` becomes `LEASED`. An expired `LEASED` is reclaimed as `LEASED`
because the protocol forbids command entry from that state. An expired
`RESOLVING` remains `RESOLVING` and is returned as resolve-only work. Claim does
not treat lock skipping as absence or completion.

Every post-claim state mutation supplies `(request_id,lease_generation,
lease_token,cluster_epoch)` and updates only while generation, token digest,
epoch and live deadline all match. Enqueue and initial claim are the only
mutators without a pre-existing lease credential. Zero affected rows is lost
authority, never success. Generation is incremented on every claim and cannot
wrap, reset or be caller-selected. Old workers cannot mark resolving, requeue,
terminalize or complete a newer generation. Heartbeat may only extend the
identical live fenced lease by a bounded interval. Possession or spoofing of
`lease_owner` alone is never authorization.

All eligibility, expiry, heartbeat and retry timestamps come from the primary
database clock (`clock_timestamp()` captured once per owner command). Caller
time is neither accepted nor compared. Lease duration and backoff are bounded
server-side.

Claim ordering is stable `(next_attempt_at, created_at, request_id)`, with
`RESOLVING` before other states only when `next_attempt_at` ties. Claim
transactions are short and may do no network or payment work while holding
`SKIP LOCKED` rows. A skipped row retains its old ordering key and therefore
returns to the front after the competing claim commits; retries move forward
only by bounded DB-computed backoff. Oldest-ready age is monitored and claiming
halts/alerts on a starvation SLA breach rather than silently favoring new work.

Before calling `payments.process_paid_reconciliation_v2(request_id,limit)`, the
worker must commit the fenced owner transition
`infra.mark_paid_reconciliation_resolving_v2(uuid,bigint,bytea,bigint)`. The payment
command is forbidden while the durable state is merely `LEASED`. This ordering
makes an expired `LEASED` safe to run and every expired `RESOLVING` mandatory to
resolve first.

## Resolution and crash matrix

Resolution uses the separately frozen two-statement READ COMMITTED advisory
fence protocol: first wait for the request's transaction advisory lock, then in
a new statement call `payments.resolve_paid_reconciliation_v2(request_id)`.

| Crash or outcome | Durable recovery |
|---|---|
| Before enqueue commit | No row; producer may enqueue same UUID. |
| After enqueue or while `LEASED`, before `RESOLVING` commit | Lease expiry and reclaim; command could not legally have run. |
| After `RESOLVING` commit, before command | Resolver returns `ABSENT`; fenced requeue is safe. |
| During command or after unknown COMMIT | Keep `RESOLVING`; resolve with the same UUID. |
| After invocation ledger/effects commit, before journal completion | Resolver returns `COMMITTED`; bind journal to existing proof. |
| After journal `COMPLETED` commit | Replay returns the same completed row and proof binding. |

Resolver `COMMITTED` invokes fenced completion using the returned request ID,
versions and both digests. Resolver `ABSENT` permits fenced requeue (or a
reviewed explicit maximum-attempt quarantine). Journal code records this result
as `ABSENT_AFTER_FENCE`: it proves only that the same-lock invocation ledger row
was absent after the original backend ended. The default transition is always
same-UUID `RESOLVING -> PENDING`; it never creates a new UUID and never becomes
a payment terminal fact. Maximum-attempt quarantine may use journal `TERMINAL`
with reason `MAX_ATTEMPT_QUARANTINE`, preserves the UUID and all diagnostics,
emits no payment event, and requires operator re-resolution before release.
Resolver timeout, cancellation,
connection failure or malformed proof is `UNKNOWN`: extend/back off
`RESOLVING`; never replay, terminalize or complete. A normal command response
also resolves before completion, so journal behavior is identical for known and
unknown COMMIT responses.

## Completion binding

The journal has nullable completion columns for invocation request ID, request
limit, six counters, ABI/evidence versions, `effects_digest`, `proof_digest`
and committed timestamp. A DEFERRABLE composite foreign key binds
`(completion_request_id,request_limit,completion_proof_digest)` to an exact
unique key over `(request_id,request_limit,proof_digest)` in the append-only
invocation ledger. A deferred owner
assertion requires, at commit:

* `state='COMPLETED'` iff the invocation reference and every proof field are
  present;
* referenced request ID equals journal request ID and both limits match;
* counters, versions, both 32-byte digests and committed timestamp equal the
  immutable ledger row exactly;
* the counter partition and client-verifiable proof digest are valid;
* non-COMPLETED rows have all completion fields null.

Completion rereads the ledger itself under owner rights; caller-supplied proof
is comparison material only. Missing/mismatched ledger proof fails and leaves
the row `RESOLVING`. A journal row cannot manufacture `COMPLETED`, and deleting
an invocation row is already prohibited. The invocation ledger remains the
authoritative commit fact.

## Immutability, retention, restore and rollback

Direct journal INSERT/UPDATE/DELETE/TRUNCATE is denied to runtime and PUBLIC.
Owner functions enforce the state graph and append immutable transition audit
rows. Request UUID/limit/created time and all terminal proof/diagnostic fields
are immutable. `COMPLETED` and `TERMINAL` reject UPDATE; all journal and journal
audit rows reject DELETE/TRUNCATE.

There is no routine TTL. Rows are retained at least as long as the invocation
ledger and payment evidence. Future archival requires a reviewed resolver and
restore design preserving global request uniqueness and proof binding; deleting
only journal rows is forbidden.

Backup/restore includes journal, transition audit and invocation ledger in one
consistent PostgreSQL snapshot. Restore validation rejects orphan completion,
proof mismatch, missing audit, duplicate UUID, regressed generation or a state
outside the graph. Workers remain disabled until these checks and unknown
`RESOLVING` recovery complete.

A down migration refuses while any journal row, journal audit row, invocation
row or V2 effect exists. Operational rollback first revokes claim/enqueue
execution, lets live leases expire, preserves resolver plus both evidence
tables, and never maps journal state into a V1 call.

## Capability boundary and activation tests

The future NOLOGIN role is exactly `w2cpay_m55_request_dispatcher`. It receives
schema USAGE and EXECUTE only on reviewed enqueue/claim/heartbeat/transition
owner APIs; it receives no relation DML and no payment command or resolver
EXECUTE. `w2cpay_m55_reconciler` retains command/resolver capability but receives
no direct journal DML. A separately provisioned worker LOGIN may be a member of
both capabilities. PUBLIC, legacy runtime, readonly and backup roles receive no
journal API EXECUTE.

## Primary epoch and failover fence

The primary database owns a durable singleton
`infra.paid_reconciliation_primary_epoch_v2` with a positive, monotonically
increasing `cluster_epoch`. A separately controlled promotion command advances
the epoch transactionally before workers are enabled on a promoted primary.
Claim reads and embeds the current epoch in both journal lease and returned
credential. Every post-claim mutator requires that same epoch and also verifies
it is still the singleton's current value.

Promotion invalidates all prior leases by advancing the epoch and clearing
their deadlines under owner control; reclaimed rows receive a new generation
and token. A restored or demoted primary whose epoch is stale cannot mutate
journal state even with an old token. Readiness compares the database epoch to
the deployment's promotion epoch obtained from the controlled failover plane;
mismatch disables claim, command and completion. Epoch advancement is never a
runtime worker privilege, never decrements on restore, and is audited. Backup
restore into a new primary requires an explicit new advancement before worker
enablement.

Required tests include concurrent idempotent enqueue and limit conflict;
multi-worker SKIP LOCKED; generation-steal fencing; lease expiry in LEASED and
RESOLVING; unpredictable token/non-persistence, token theft/replay and reclaim
rotation; stale primary epoch/failover/restore fencing; DB-clock skew and
oldest-ready starvation ordering; every crash row above;
COMMITTED/ABSENT_AFTER_FENCE/UNKNOWN resolver branches;
attempted completion without ledger and with tampered counters/digests;
deferred-FK/assertion negatives; terminal-state immutability; relation/API ACL;
backup/restore; refusal-to-down; and proof that journal states cannot emit or
modify payment effects. Until all pass, the journal remains absent and BLOCKED.
