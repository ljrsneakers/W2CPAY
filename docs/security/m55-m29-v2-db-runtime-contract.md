# M55 M29 V2 database and Go runtime contract

> Schema56 precedence (2026-08-03): ADR-011 supersedes this draft's
> post-paid-zero-Allocation requirement when the trigger is a real additional
> confirmed transfer. Finality contradiction without a new transfer remains
> reconciliation-only. All ACK, finding, lock and Outbox requirements remain;
> no runtime grant is approved.

Status: frozen **absence-first contract**. No role, function, migration or grant
is created. Schema 54 must continue to expose only the existing V1 ABI.

## Database ABI

The former integer-only proposal is rejected: after a lost COMMIT response,
`integer` identifies only a batch size, not an invocation. A retry can process a
different candidate set and a status read cannot prove whether the first batch
committed. Therefore an integer-only V2 cannot resolve an unknown commit and
must never be created.

The future command identity is exactly:

```sql
payments.process_paid_reconciliation_v2(uuid, integer)
RETURNS TABLE(
  examined bigint,
  reconciled bigint,
  escalated bigint,
  appended bigint,
  incidents bigint,
  skipped bigint
)
```

The arguments are caller-generated `request_id` then batch `limit`; there are
exactly six ordered `bigint` result columns. A request UUID is generated once
and retained across connection loss, process restart and every retry. Renaming,
reordering, changing inputs, adding defaults or overloads is an ABI break. The
six counters form a closed, non-overlapping disposition
partition for one invocation; there is no unnamed or uncounted outcome:

```text
escalated + appended = reconciled
reconciled + incidents + skipped = examined
0 <= each counter <= examined
```

`reconciled` counts every candidate whose reviewed reconciliation command
completed. Each reconciled candidate is classified exactly once as either
`escalated` or `appended`. Every examined candidate is classified exactly once
as `reconciled`, `incidents`, or `skipped`. If implementation needs another
terminal disposition, it must add an explicitly named counter through a new,
reviewed ABI version; V2 must not hide it in an inequality or discard it.

The function is VOLATILE, PARALLEL UNSAFE, SECURITY DEFINER, non-leakproof,
owned by the reviewed database state owner, with a fixed safe `search_path`, UTC
and ISO date settings, and row security enabled. It requires transaction
isolation exactly `serializable`; any other isolation raises SQLSTATE `25001`
before candidate or state access.

It is post-paid reconciliation only. It creates no funding Allocation and never
calls the M52 matcher. It invokes the reviewed centralized bundle described by
the M55 Owner Command/M29 replacement specifications, including M45 lock order,
ACK immutability and contained Outbox collision behavior.

## Invocation linearization and durable proof

The future schema contains an append-only owner table
`payments.paid_reconciliation_invocations_v2`, keyed uniquely by `request_id`.
It records the requested limit, the six final counters, non-null 32-byte
`effects_digest` and `proof_digest`, ABI/evidence format versions and database
`committed_at`. `effects_digest` is SHA-256 over a version-tagged,
length-prefixed canonical encoding of every examined candidate's immutable
identity, disposition and authoritative evidence/fingerprint digest, sorted by
the command's canonical candidate order. An empty batch still has a deterministic
effects digest. This is the database's opaque commitment to hidden effects; Go
is not expected to reconstruct it.

`proof_digest` is client-verifiable and is SHA-256 of this exact field sequence,
each field encoded as unsigned 32-bit big-endian byte length followed by value:

```text
"W2CPAY_M29_V2_PROOF\x00"
request_id       = UUID raw 16 bytes
request_limit    = signed int32 big-endian
examined         = signed int64 big-endian
reconciled       = signed int64 big-endian
escalated        = signed int64 big-endian
appended         = signed int64 big-endian
incidents        = signed int64 big-endian
skipped          = signed int64 big-endian
abi_version      = signed int32 big-endian
evidence_version = signed int32 big-endian
effects_digest   = raw 32 bytes
```

The literal domain bytes include the terminal NUL shown above. No text, JSON,
locale, timestamp or database representation is hashed. `committed_at` is
explicitly **excluded** from both proof construction and client verification;
it is informational database evidence, not an input to identity. PostgreSQL and
Go golden vectors must match byte-for-byte.

The frozen cross-runtime golden vector is:

```text
request_id       018f1234-5678-7abc-8def-0123456789ab
request_limit    100
counters         examined=7 reconciled=4 escalated=1 appended=3 incidents=2 skipped=1
abi_version      2
evidence_version 1
effects_digest   000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
proof_digest     94d73e38039906eb8f3464c6d9a2a04baee2434729511cb012f04f99d5948523
encoded_length   176 bytes
```

`tests/sql/078_m55_m29_v2_proof_digest_golden.sql` reconstructs this encoding
using PostgreSQL binary send functions and asserts the fixed digest in a
read-only transaction without creating an object. Go must carry the identical
constant as an independent compatibility test.

The command's first operation, before candidate or ledger reads, is
`pg_advisory_xact_lock(request_key(request_id))`. `request_key` is a reviewed,
IMMUTABLE mapping from the UUID bytes plus literal namespace
`W2CPAY_M29_V2_INVOCATION` to the signed first 64 bits of SHA-256, with explicit
network-byte-order conversion. It must not use PostgreSQL `hashtext`, locale,
UUID text formatting, Go's process hash, or implementation-dependent
endianness. A 64-bit collision only serializes unrelated requests; correctness
still comes from the full UUID unique key.

After taking the lock the command reads the ledger. An existing row with the
same UUID and limit returns its exact six counters without processing work. A
UUID bound to a different limit fails closed with SQLSTATE `22023`. Otherwise,
the command processes the batch, validates the closed counter partition, and
inserts the complete ledger row in the same SERIALIZABLE transaction as all
reconciliation effects. The ledger insert is the invocation linearization
record: effects and proof commit together or neither exists. No `STARTED`,
claim, or separately committed intermediate row is permitted.

UPDATE, DELETE and TRUNCATE are rejected by whole-row/statement guards and
revoked ACLs. The table owner is not a runtime LOGIN. Direct relation privileges
are granted to no runtime, PUBLIC, readonly or backup role; controlled backup
reads run under separate infrastructure ownership.

## Unknown-COMMIT resolver protocol

The owner-read resolver ABI is exactly
`payments.resolve_paid_reconciliation_v2(uuid)`, returning exactly one row with
`resolution_status text`, request UUID, bound limit, six counters, both format
versions, both digests and committed timestamp. `resolution_status` is exactly
`COMMITTED` or `ABSENT`.
Its ordered result ABI is:

```sql
RETURNS TABLE(resolution_status text, request_id uuid, request_limit integer,
  examined bigint, reconciled bigint, escalated bigint, appended bigint,
  incidents bigint, skipped bigint, abi_version integer,
  evidence_version integer, effects_digest bytea, proof_digest bytea,
  committed_at timestamptz)
```

`COMMITTED` requires every remaining field non-null, both digests exactly 32
bytes, and returned `request_id` equal the resolver input; `ABSENT` returns the
input request UUID for binding and requires every later field null. `UNKNOWN` is
a Go transport/control outcome and is never
returned as a database fact. The resolver is SECURITY DEFINER, read-only with
respect to durable relations, fixed-configured like the command, and executable
only by `w2cpay_m55_reconciler`. It exposes no candidate payload or tenant data.

Resolution is deliberately a two-statement transaction. A PostgreSQL statement
snapshot is created before a blocking function call; taking the lock and
reading the ledger in one statement can therefore falsely report absent after
the original backend commits.

```sql
BEGIN ISOLATION LEVEL READ COMMITTED READ ONLY;
SELECT payments.lock_paid_reconciliation_request_v2($1); -- statement 1
SELECT * FROM payments.resolve_paid_reconciliation_v2($1); -- statement 2
COMMIT;
```

The first owner-read helper takes the same transaction advisory lock and returns
no data. It may block until the original backend commits, rolls back, or dies.
READ COMMITTED is required so statement 2 receives a new snapshot after that
release. The resolver verifies that this backend already holds the exact
transaction advisory key and raises `55000` otherwise; it never acquires the
lock itself. Thus `COMMITTED` proves the durable row exists, while `ABSENT`
proves the original transaction ended without committing. Timeout, cancellation or
connection loss is UNKNOWN, never absence. Resolver transactions perform no
durable write and never run at REPEATABLE READ or SERIALIZABLE.

On ambiguous COMMIT the worker keeps the same request UUID and resolves.
`COMMITTED` returns the recorded result only after request binding, version,
digest length, counter bounds and partition validation, and after Go recomputes
`proof_digest` from the visible fields and constant-time compares it. A valid
proof digest binds the visible result to the opaque `effects_digest`; it does
not let Go reconstruct hidden candidate evidence. `ABSENT` permits replay of the command with the same
UUID; an indeterminate resolver is retried, never replaced by a fresh UUID. The
normal success path should also resolve and compare the durable row before
acknowledging completion, making the ledger proof—not the COMMIT socket
response—the application completion boundary.

## Dedicated capability

The future NOLOGIN capability role name is exactly
`w2cpay_m55_reconciler`. Only this role receives EXECUTE. The function also
checks `pg_has_role(session_user,'w2cpay_m55_reconciler','MEMBER')`; ownership or
superuser-mediated `SET ROLE` is not runtime proof in tests.

No EXECUTE on the command, lock helper or resolver is granted to PUBLIC or
existing roles including `w2cpay_reconciler`,
`w2cpay_api`, `w2cpay_worker`, `w2cpay_watcher`, `w2cpay_matcher`, readonly or
backup. The dedicated role receives schema USAGE and function EXECUTE only—no
relation DML, sequence privilege, function CREATE or membership in state/table
owner roles. A future LOGIN principal is separately provisioned and is not part
of the migration.

Schema 54 intentionally has neither the role nor the function. Creating only
one side is deployment failure, not partial readiness.

## V1 compatibility

The existing ABI remains byte-for-byte catalog compatible:

```sql
payments.process_paid_reconciliation_v1(integer)
RETURNS TABLE(examined bigint, escalated bigint, appended bigint, skipped bigint)
```

It remains owned by `w2cpay_state_owner`, SECURITY DEFINER, VOLATILE, PARALLEL
UNSAFE, and executable only by `w2cpay_reconciler`. Its READ COMMITTED contract
and result semantics do not change merely because V2 is introduced. V1 does not
route to V2 and the V2 role cannot execute V1 unless a separately reviewed
compatibility migration explicitly changes this frozen contract.

M52 `payments.process_finalized_tron_cumulative_matches_v2(integer)` remains a
different function, ungranted and hard-failing SQLSTATE `55000`. Similar version
suffixes must never be confused in Go wiring or deployment checks.

## Go contract

The runtime adapter uses a distinct interface and result type:

```go
type M29V2Reconciler interface {
    ProcessPaidReconciliationV2(ctx context.Context, requestID uuid.UUID, limit int32) (M29V2Result, error)
    ResolvePaidReconciliationV2(ctx context.Context, requestID uuid.UUID) (M29V2Resolution, error)
}

type M29V2Result struct {
    Examined   int64
    Reconciled int64
    Escalated  int64
    Appended   int64
    Incidents  int64
    Skipped    int64
}

type M29V2Proof struct {
    RequestID      uuid.UUID
    RequestLimit   int32
    Result         M29V2Result
    ABIVersion     int32
    EvidenceVersion int32
    EffectsDigest  [32]byte
    ProofDigest    [32]byte
    CommittedAt    time.Time
}

type M29V2Resolution struct {
    Status M29V2ResolutionStatus
    Proof  *M29V2Proof // non-nil exactly for COMMITTED
}

type M29V2ResolutionStatus string
const (
    M29V2Committed M29V2ResolutionStatus = "COMMITTED"
    M29V2Absent    M29V2ResolutionStatus = "ABSENT"
    M29V2Unknown   M29V2ResolutionStatus = "UNKNOWN" // client-only
)
```

The implementation starts a SERIALIZABLE transaction, applies a context
deadline, executes one parameterized `SELECT * FROM
payments.process_paid_reconciliation_v2($1,$2)`, scans exactly six non-null
int64 columns in order, validates nonnegative/invariant counters, and commits.
The Go
validator must not evaluate potentially overflowing sums. After proving every
counter is in `[0, Examined]`, it verifies the same equalities by subtraction:
`Escalated == Reconciled-Appended` only after `Appended <= Reconciled`, and
`Reconciled == Examined-Incidents-Skipped` only after proving
`Incidents <= Examined` and `Skipped <= Examined-Incidents`. Any failed bound or
difference equality rejects the result. It does not use float, dynamic SQL or
fall back to V1.

SQLSTATE `40001` and `40P01` retry the entire transaction with bounded jitter
and a fresh database assertion clock. `25001`, `42501`, `55000`, constraint,
evidence, payload and counter errors are non-success and are never translated
into reconciliation completion. Ambiguous commit outcome follows the
two-statement locked resolver protocol; an unlocked status/evidence read, blind
replay, or fresh request UUID is forbidden.

Connection configuration names the dedicated LOGIN only. Startup readiness
verifies server major version 16, exact regprocedure/result ABI, function owner,
security flags, `proconfig`, ACL and absence of relation DML. A mismatch keeps
the worker unhealthy and consumes no work.

## Required activation evidence

Fresh/upgrade catalog tests; role provisioning separation; PUBLIC/legacy-role
negative ACLs; LOGIN session_user proof; SERIALIZABLE-only behavior; six-column
Go scan; closed counter-partition positives, negatives and `MaxInt64` overflow
boundaries; M45 two-session order; ACK whole-row
immutability; post-paid zero Allocation; Outbox collision terminal containment;
crash/ambiguous commit before/after ledger insert; resolver-blocks-then-found,
resolver-blocks-then-absent and forbidden one-statement snapshot race;
request/limit conflict; digest tamper; advisory mapping golden vectors and
collision serialization; ledger UPDATE/DELETE/TRUNCATE/ACL negatives;
PostgreSQL/Go proof-digest golden vectors, field reorder/length/version/request
binding negatives, opaque-effects mutation and committed-at exclusion;
`40001`/`40P01` retries; V1 regression; M52 `55000` and
deployment rollback tests. Until all pass, V2 remains absent and BLOCKED.

## Restore, rollback and retention

The invocation ledger is payment evidence, included atomically in PostgreSQL
backup/restore and restore drills. Readiness stays unhealthy if ledger, guards,
functions, owner, ACL, digest/version constraints or advisory mapping golden
vectors differ after restore. Restoring reconciliation effects without their
invocation rows, or vice versa, is unsupported and must fail validation.

A down migration must refuse while any V2 invocation or V2-produced effect
exists; it may not drop or truncate the ledger, revert effects, or silently
expose integer-only V2. Disaster rollback disables runtime EXECUTE first and
preserves the ledger and resolver for proof.

V2 ledger rows have no routine TTL and are exempt from application data
retention. Archival or deletion requires a later reviewed ABI whose resolver
can prove across live and archived evidence; until then rows are retained for
the lifetime of payment records. Vacuum, partition maintenance and backups
must preserve logical contents and uniqueness.

The command is a platform-wide, tenant-independent batch: request UUID is
globally unique and is not scoped to Merchant or Store. Candidate ownership is
derived and authorized inside the owner command; no tenant identifier is
accepted or stored as an authorization input. The ledger contains only proof
metadata and digests, preventing the resolver from becoming a cross-tenant data
oracle.
