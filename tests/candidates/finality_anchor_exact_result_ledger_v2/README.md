# Finality Anchor exact-result ledger V2 PostgreSQL candidate

Status: **isolated, non-authorizing candidate**. This directory is not a
production migration, is not imported by a Witness server, and grants no
Store, Workflow, Floor, payment, release, or deployment authority. H1 remains
open.

The candidate exercises the database half of exact remote result replay. It
does not implement HTTP, mTLS, Ed25519 verification, threshold policy,
replication, failover, backups, cold rehydration, or a real Witness process.
`ReleaseSchemaMax` remains 54.

The runner also contains an executable, isolated Go -> PostgreSQL -> Go golden
case. It is an interoperability test, not a production Store implementation:

1. `golden_roundtrip` reuses `tests/finalityv5fixture` to create a real
   threshold-Ed25519 Trust, Checkpoint, Prepare, and finalized Checkpoint chain.
2. Go canonicalizes V2 evidence, requests, responses, six-field Queries, and
   signed receipts, then verifies historical and current-admission semantics
   before SQL sees the bytes.
3. `golden_roundtrip.sql` commits Prepare and Finalize, resolves both keys, and
   exports the exact persisted `bytea` fields through a test-owned scratch
   directory.
4. A fresh, network-isolated Go process byte-compares every returned and stored
   document, reparses it canonically, and reruns `Verify*ExactResultV2` plus
   `Verify*ExactResultAtAdmissionV2`.

The authentic golden chain uses `MaxInt64-1 -> MaxInt64` anchor epochs and
`MaxInt64` Trust sequence, authorization generation, trust-policy generation,
and minimum Trust floor. Witness state remains the valid SQL genesis sequence
`1 -> 2 -> 3`; the test does not manufacture an impossible state jump merely
to put a large integer in JSON.

## Committed representation

- `state_namespaces` supplies one stable lock row per state namespace.
- `state_versions` is append-only; current state is its greatest sequence while
  the namespace row is locked. There is no mutable head pointer.
- `idempotency_keys` has primary key `(principal_id, idempotency_key)` and
  permanently binds the exact request bytes, evidence bytes, operation,
  namespace, principal binding, original authorization generation, and a
  preallocated `result_id`.
- `atomic_results` stores the transition log, artifact bytes, original response
  bytes, signed receipt bytes, every digest, and the complete before/after
  state tuple in one immutable row. It also retains the exact historical Trust,
  before-Checkpoint, and (for Finalize) before-Prepare bytes needed to rerun the
  signed verifier under a later protected policy. `transition_log` and
  `artifact_records` are read-only projections of that same row.
- Deferred slot/result and result/state-version foreign-key cycles make an
  orphan reservation, orphan result, or non-genesis state without its result
  uncommittable. Function errors roll back the reservation together with all
  effects.
- `result_tombstones` is immutable. Once present, Resolve returns 410 and the
  `(principal_id, idempotency_key)` can never be reassigned. This candidate
  retains the original bytes; a future physical archive/purge protocol needs
  its own durability and cold-rehydration proof.
- `trust_policies` is locked with the result namespace and advances only by a
  strictly increasing generation and nondecreasing minimum Trust sequence.
  `current_result_verifications` binds an immutable protected-verifier proof to
  one result and the exact current policy generation/floor.

All result-bearing tables reject UPDATE and DELETE. Insert guards recompute
SHA-256 over every raw byte field and cross-check response, artifact, signed
receipt, idempotency slot, and state-version scalars with `IS DISTINCT FROM`.
Intentional genesis `result_id IS NULL` is guarded by an explicit two-branch
constraint; all other identity, result, raw, digest, and state fields are
`NOT NULL`.

## Linearization and lock order

Mutation and Resolve require `READ COMMITTED`. Each takes the same deterministic
transaction advisory lock derived from the length-delimited principal and
idempotency key before reading or reserving the slot. A hash collision only
causes extra serialization; it cannot alias identities. The common order is:

1. protected authorization row (`FOR SHARE`);
2. per-key advisory transaction barrier;
3. immutable idempotency slot;
4. state-namespace row (`FOR UPDATE` for mutation, `FOR SHARE` for replay);
5. current trust-policy row;
6. append exact result, current-policy verification, and next state version.

Every state version names its immediate previous sequence. Replay locks the
namespace and recursively walks those immutable parent links from current state
to prove that the recorded after-state is an ancestor; a mere numeric
`current_sequence >= result.after_sequence` is not accepted.

The Resolve function is `VOLATILE`; after it obtains the barrier its slot read
is ordered after any earlier mutation commit for that key. Its outcomes map
directly to the V2 HTTP contract:

| SQL reply | HTTP meaning |
|---|---|
| `200 / EXACT_REPLAY` | return the original stored response and receipt bytes |
| `404 / NOT_FOUND` | authoritative per-key barrier found no slot |
| `409 / CONFLICT` | key is bound to another operation/request/audience |
| `410 / GONE` | immutable tombstone exists |

Timeout, lock, isolation, integrity, authorization, and database failures are
errors, never 404 or success. A service must commit the transaction before
sending any 200 response. A CAS error is SQLSTATE `40001` and must roll back the
new slot; it corresponds to a state/checkpoint conflict, not recovered success.

## Authentication and signature boundary

Public functions do **not** accept `principal_id`, authorization generation, or
the protected principal binding as independent arguments. They derive the
principal from the current authorized database role and compare Request/Query
namespace and principal-binding claims against that mapping. A deployment must
ensure an mTLS-authenticated caller can select only its own mapped role; this
candidate does not provide that HTTP-to-database handoff.

SQL cannot establish canonical Go JSON, Ed25519 authenticity, threshold
diversity, trust validity, or artifact signature validity. `commit_prepare` and
`commit_finalize` therefore accept only inputs already canonicalized,
cryptographically verified, signed, and self-verified by a future protected
Witness boundary. The SQL layer still checks exact field sets, types, sizes,
ordinary and domain-separated digests, base64url artifact bytes, and every
available cross-state scalar. Test signatures are deliberately non-cryptographic
fixtures and prove no authenticity.

This candidate requires the pending-state extension of the signed receipt:

- `before_pending_state_sha256`
- `before_pending_transition_operation`
- `after_pending_state_sha256`
- `after_pending_transition_operation`

Prepare takes no independently reported pending-state scalar. It derives the
value from canonical PrepareEvidence and requires the same value in the signed
receipt after-state. Finalize binds the receipt's before pending-state tuple,
Finalize evidence, stored state, prior Prepare result, and transition
operation. These checks assume the frozen canonical ABI has already verified
the receipt signatures; SQL itself still supplies no cryptographic authority.

A normal resolver cannot turn raw-byte integrity into 200. Mutation atomically
records the protected mutation boundary's verification at the then-current
policy. When policy advances, replay fails closed until a distinct NOLOGIN
verifier role calls `load_verifier_inputs`, reruns the full historical verifier
outside SQL, and records an exact proof through `record_current_verification`.
That proof binds result/request/response/receipt digests and the locked policy
generation, minimum Trust sequence, and policy-floor digest. Protecting the
verifier role and preventing whole-database backup rollback of the policy table
still require an external protected ledger floor; this candidate does not prove
that boundary and H1 remains open.

Result Query V1 is the six-field form: schema, operation, state namespace,
principal-binding digest, idempotency key, and mutation-request digest. Resolve
and tombstone compare the query, current protected authorization, and stored
slot as three independent sources.

## Least privilege

The installer creates NOLOGIN owner, mutator, resolver, archiver, and verifier roles.
Runtime roles receive schema/type usage plus only their specific
`SECURITY DEFINER` entry points. They have no table, view, sequence, helper
function, or direct DML privilege. Helpers pin `search_path`; public execution
is revoked. PUBLIC and runtime `TEMPORARY` database privilege is revoked.
Test-only principal roles and mappings exist only in disposable databases.

## Tests

`contract.sql` covers Prepare/Finalize atomic commit, exact byte replay,
same-key body conflict, query conflict, cross-principal 404, stale CAS rollback
with no reservation, tombstone 410/non-reuse, state/result/transition counts,
immutable triggers, deferred all-or-nothing constraints, PostgreSQL 16 exact
JSON object-key counting (including non-object/NULL rejection), and an exact
enumeration of PUBLIC/runtime function grants. Finalize evidence and Checkpoint
epochs are parsed as integers in `2..math.MaxInt64`; negative, fractional,
one, and overflowing values fail before durable effects.

`golden_roundtrip.sql` plus `golden_roundtrip/main.go` cover real canonical and
cryptographic interoperability, exact response and signed-receipt bytes from
both commit and Resolve, all retained historical verifier inputs, the complete
pending tuple, the six-field request-derived Query, and authentic signed-bigint
upper-bound values. SQL still does not verify Ed25519 itself; the post-SQL Go
verification is the protected-boundary proof represented by this test.

`concurrency.sh` covers:

- 100 simultaneous identical requests: exactly one completion and 99
  byte-identical replays, with one slot/result/transition;
- a mutation deliberately blocked after acquiring the key barrier, while
  Resolve proves it waits and returns 200 rather than a false 404;
- a true unknown-commit boundary through a one-shot PostgreSQL wire proxy: the
  proxy forwards startup/authentication and the request, suppresses every
  request response including COMMIT `CommandComplete` and the final
  `ReadyForQuery`, then closes only after PostgreSQL reached its post-query idle
  state; a fresh connection proves the `synchronous_commit=on` transaction is
  durable and exact Resolve returns the original response and signed-receipt
  bytes with one transition and no re-sign/re-execution;
- two different keys racing the same checkpoint: exactly one CAS commits and
  the losing reservation is absent.

`unknown_commit_proxy.go` is a one-connection test instrument, not a general or
production PostgreSQL proxy. The test disables SSL and GSS encryption only on
the unpublished, Docker-internal test hop so the helper can frame backend
protocol messages and prove the `COMMIT` tag was suppressed. PostgreSQL and the
helper remain isolated on the internal network for the full run.

The runner creates one labeled PostgreSQL 16 fixture, an explicit labeled data
volume, and one short-lived labeled Go wire-proxy helper on the same internal
network. Neither container publishes a port. Separate contract and concurrency
databases are reset inside the one PostgreSQL fixture. Exact lifecycle cleanup
removes both containers, the network, and the volume and asserts zero run-owned
residue. On failure it captures only bounded container logs.

Run from PowerShell after the digest-pinned PostgreSQL and Go helper images are
already local:

```powershell
$env:W2CPAY_RUN_FINALITY_ANCHOR_EXACT_RESULT_LEDGER_V2_CANDIDATE = `
  'I_UNDERSTAND_THIS_CREATES_AND_DESTROYS_ONE_DISPOSABLE_EXACT_RESULT_PG16_FIXTURE'
pwsh -NoProfile -File tests/candidates/finality_anchor_exact_result_ledger_v2/run.ps1
```

`--pull=never` prevents an implicit network fetch for either image. Do not
replace the lifecycle runner with an ad-hoc long-running container.
