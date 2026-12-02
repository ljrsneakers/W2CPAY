# H1 remote witness exact-result replay V2 design

Date: 2026-08-09. Status: **DRAFT — ISOLATED ABI CANDIDATES ONLY — NO PRODUCTION AUTHORIZATION**.

This contract defines how to close the remote unknown-commit gap. The repository
now contains isolated Go and PostgreSQL ledger candidates, a pgx
`TransactionalStoreV2` candidate exercised against a disposable PostgreSQL
fixture, an isolated TLS-1.3 mTLS HTTP handler candidate, and a strict raw
TLS/HTTP client candidate that sends each mutation at most once and recovers
only through exact Resolve. It still has no production Witness deployment,
dynamically revocable certificate authority, locally authoritative
current-policy admission transaction, durable Workflow consumer, or production
Store. It therefore cannot yet prove the
production replication, failover, retention, restore, or authorization
properties below. H1 remains open.

## 1. Security objective

When a Prepare or Finalize request may have committed but its HTTP response was
lost, the client must recover the byte-identical signed result created by that
operation. It must never infer or reconstruct the result from `/latest`.

The repository now contains isolated, non-authorizing canonical request/response
(`internal/finalityanchorexactresultv2`) and signed-result-receipt
(`internal/finalityanchorsignedresultv2`) candidates. They have no network or Workflow
consumer and do not prove that a result was committed. The Witness must persist
these effects in one linearizable, synchronous commit:

1. the Witness state compare-and-swap;
2. the signed Prepare or Checkpoint artifact;
3. the original canonical mutation-response bytes and immutable idempotency
   result record.

No state transition may become observable without the matching artifact and
exact-result record.

## 2. Canonical wire contracts

### 2.1 Mutation request V2

Schema: `w2cpay.finality-anchor-mutation-request.v2`.

```json
{
  "schema": "w2cpay.finality-anchor-mutation-request.v2",
  "request_id": "operation.example.prepare",
  "idempotency_key": "idem.example.prepare",
  "operation": "prepare",
  "state_namespace": "floor.primary",
  "principal_binding_sha256": "<64 lowercase hex>",
  "expected_state_sequence": 41,
  "expected_checkpoint_sha256": "<64 lowercase hex>",
  "expected_pending_prepare_sha256": "<64 lowercase hex or all-zero>",
  "evidence_schema": "w2cpay.finality-anchor-prepare-evidence.v2",
  "evidence_sha256": "<64 lowercase hex>",
  "evidence": {}
}
```

`operation` is exactly `prepare` or `finalize`. Its evidence schema is an exact
whitelist, never a caller-selected generic schema. Prepare evidence binds the
current/next epoch and Floor, Handoff receipt digest, deterministic pending
State digest, and transition operation. Finalize evidence binds the exact
pending Prepare digest, the same authoritative pending State digest, next epoch,
and next Floor. A Prepare request requires an all-zero expected pending Prepare;
a Finalize request requires the nonzero digest of its exact retained Prepare.
Namespace, opaque principal binding, expected sequence, checkpoint, and pending
Prepare are all part of the canonical request and its domain-separated digest.
Unknown/duplicate fields,
noncanonical order, trailing bytes, alternate encodings, and noncanonical
timestamps fail closed.

Every counter that crosses the Go/PostgreSQL boundary, including state,
authorization, Trust, policy, and typed epoch counters, is restricted to
`1..math.MaxInt64`. A state already at `math.MaxInt64` is rejected before any
external signer or result factory is called.

The request digest is:

```text
SHA256(
  "W2CPAY_FINALITY_ANCHOR_MUTATION_REQUEST_V2"
  || 0x00 || operation || 0x00 || canonical_request_bytes
)
```

This digest is not the request's `evidence_sha256`.

### 2.2 Mutation response V2

Schema: `w2cpay.finality-anchor-mutation-response.v2`.

```json
{
  "schema": "w2cpay.finality-anchor-mutation-response.v2",
  "request_id": "operation.example.prepare",
  "idempotency_key": "idem.example.prepare",
  "operation": "prepare",
  "mutation_request_sha256": "<64 lowercase hex>",
  "status": "OK",
  "artifact_type": "w2cpay.finality-floor-anchor-prepare.v1",
  "artifact_sha256": "<64 lowercase hex>",
  "artifact_base64": "<strict unpadded base64url>",
  "witness_state_sequence": 42,
  "current_checkpoint_sha256": "<64 lowercase hex>",
  "pending_prepare_sha256": "<64 lowercase hex>"
}
```

For Prepare, the artifact is a canonical signed Prepare, the current checkpoint
remains the request's expected checkpoint, and pending Prepare equals the
artifact digest. For Finalize, the artifact is a canonical signed Checkpoint,
the current checkpoint equals its artifact digest, and pending Prepare is zero.

The Witness stores and replays the original canonical response bytes. Replay
must not regenerate signatures, timestamps, nonces, signature order, or JSON.

Response V2 is not itself authentic. Its ordinary SHA-256 only detects storage
corruption. A valid-looking or even threshold-signed orphan Prepare/Checkpoint
can otherwise be repackaged as another response. No Workflow may consume a raw
Response V2 without the signed result receipt below.

Threshold receipt verification proves signed semantics, not that the received
signature subset is the byte-identical subset originally stored. Removing a
non-required third signature from a threshold-two receipt can leave it valid
while changing its digest. Exact receipt bytes and their digest therefore
remain an immutable-ledger property, not something inferred from threshold
validity.

### 2.3 Signed result receipt V2

Schema: `w2cpay.finality-anchor-signed-result-receipt.v2`.

The receipt is threshold-signed by the exact pinned Anchor Trust snapshot and
binds at least:

- Witness set, trust-store digest and sequence;
- state namespace, opaque high-entropy principal binding, and original
  authorization generation;
- request ID, idempotency key, mutation operation, transition operation,
  complete mutation-request digest, evidence schema and evidence digest;
- artifact type and digest;
- before/after state sequence, current-checkpoint digest, pending-Prepare
  digest, deterministic pending-State digest, and pending transition operation;
- canonical completion time.

The signature preimage is:

```text
"W2CPAY_FINALITY_ANCHOR_SIGNED_RESULT_RECEIPT_V2"
|| 0x00
|| canonical_json(receipt with signatures exactly [])
```

Signatures are Ed25519, strictly ordered by key ID, meet the Trust threshold,
and use distinct operators and trust roots. Keys and the Trust snapshot are
verified at `completed_at`. Historical verification also requires the exact
protected Trust snapshot/pin and current anti-rollback/revocation policy; a
receipt's old authorization generation never substitutes for current endpoint
authorization.

The isolated verifier currently implements a deliberately coarse protected
`minimum_anchor_trust_sequence`: once protected Trust advances, older receipts
fail closed into manual recovery. This prevents retrospective old-key
acceptance but sacrifices automatic replay after benign rotation. A future
finer policy may retain old snapshots only when a protected compromise and
revocation ledger explicitly permits them. Verification and consumption must
also compare the same current policy revision under one lock or fence; a sealed
verified value is not durable authority across a later policy change.

The principal binding is a protected opaque audience value established at
onboarding. It must not be a direct hash of certificate material, an email, or
other low-entropy personal data.

## 3. Digest-domain separation

| Value | Meaning |
|---|---|
| `evidence_sha256` | SHA-256 of request evidence canonical bytes |
| `mutation_request_sha256` | domain-separated complete request digest |
| Prepare `artifact_sha256` | SHA-256 of canonical signed Prepare bytes |
| Finalize `artifact_sha256` | SHA-256 of canonical signed Checkpoint bytes |
| `mutation_response_sha256` | SHA-256 of stored canonical Response V2 bytes; corruption detection only |
| signed-result receipt SHA-256 | SHA-256 of the canonical threshold-signed receipt artifact |

A Finalize request's `evidence_sha256` identifies its input wrapper containing
the pending Floor. It must never be treated as the resulting Checkpoint digest.

## 4. Endpoints

```text
POST /v2/prepare
POST /v2/finalize
POST /v2/idempotency-results/resolve
```

Direct mutation, exact idempotent replay, and exact Resolve return HTTP 200
with the same stored canonical `RecordV2` bytes. The Record contains the exact
original Response V2, signed-result receipt, signed artifact, verifier input
chain, before/after State, and transition bytes. The handler may emit success
only from an Engine outcome that is known committed or has been revalidated by
an online exact Resolve under current policy. It independently binds the
Record's principal, idempotency key, operation, and complete request digest
before writing any success header. Exact result resolution accepts canonical schema
`w2cpay.finality-anchor-result-query.v1`:

```json
{
  "schema": "w2cpay.finality-anchor-result-query.v1",
  "state_namespace": "floor.primary",
  "principal_binding_sha256": "<64 lowercase hex>",
  "operation": "prepare",
  "idempotency_key": "idem.example.prepare",
  "mutation_request_sha256": "<64 lowercase hex>"
}
```

The query is derived from the exact canonical request. Public callers cannot
choose namespace or principal binding independently, and the server compares
both values with current authenticated authorization and the immutable slot.

Resolve results are:

- 200: original canonical mutation Response V2 bytes;
- 404: authoritative linearizable read proves no idempotency record exists;
- 409: the key is bound to another operation or request digest;
- 410: an immutable tombstone exists but automatic replay bytes are unavailable;
- 503: no authoritative linearizable read could be completed.

`/latest` is intentionally absent from the exact-result HTTP candidate. Any
future Latest endpoint is coordination state only: it never returns,
reconstructs, or substitutes a mutation artifact and cannot produce recovered
success.

## 5. Idempotency identity and immutable record

The primary unique key is `(principal_id, idempotency_key)`, not a key that also
contains operation. This ensures reusing one key for a different operation is a
conflict.

Locking a missing row is not serialization. The implementation must first
reserve the unique key with `INSERT ... ON CONFLICT` (or use a stable advisory
lock), then re-read the exact immutable row under the same transaction.
Resolve participates in the same per-key barrier so a linearizable 404 cannot
race an in-flight commit for that key.

An immutable record stores at least operation, mutation request digest and raw
bytes, artifact type/digest/bytes, canonical response bytes and digest, state
before/after versions, transition digest, completion time, and authorization
generation.

- same principal/key/operation/request digest returns the same response bytes
  without another state write;
- same principal/key with another operation or request digest returns 409;
- the key is never reassigned;
- replay never creates a new signature, nonce, timestamp, or artifact.

## 6. Atomic transaction invariants

For result `R`, artifact `A`, and transition `T`:

```text
SHA256(R.response_raw) = R.response_sha256
Response(R.response_raw).mutation_request_sha256 = R.request_sha256
Response(R.response_raw).artifact_sha256 = SHA256(A.raw)
Response(R.response_raw).artifact_type = A.type
T.operation = R.operation
T.request_sha256 = R.request_sha256
T.result_response_sha256 = R.response_sha256
SignedReceipt.request_sha256 = R.request_sha256
SignedReceipt.artifact_sha256 = SHA256(A.raw)
SignedReceipt.before_state = T.before_state
SignedReceipt.after_state = T.after_state
SignedReceipt.before_pending_state = T.before_pending_state
SignedReceipt.after_pending_state = T.after_pending_state
SignedReceipt.before_pending_operation = T.before_pending_operation
SignedReceipt.after_pending_operation = T.after_pending_operation
```

These states must be impossible:

- state changed without a COMPLETED result;
- COMPLETED result without its artifact;
- result and artifact without the transition log;
- response referencing a different artifact;
- committed result bytes being updated later.

The simplest implementation stores immutable bytes and state in one database or
consensus transaction with synchronous commit. With object storage, an immutable
blob is synchronously persisted first, then referenced by the transaction;
unreferenced orphan blobs are acceptable, missing referenced blobs are not.

### 6.1 Protected policy, clock, and admission

The idempotency-key barrier, current principal authorization, namespace,
principal binding, authorization generation, Trust pin/floor, and Witness state
must be loaded and held under one authoritative transaction. A caller-provided
policy snapshot or principal string is not an authentication capability.

For a new mutation, the transaction reads a protected clock immediately before
calling the external result factory and again after it returns. The factory gets
only an opaque signing context containing the first sample. The second sample
must be greater than or equal to the first, the signed receipt completion time
must lie inside that interval, and the interval must not exceed 30 seconds.
PostgreSQL implementations must use `clock_timestamp()` or an equivalent
non-transaction-frozen clock; `now()` and `transaction_timestamp()` are
forbidden at this boundary.

Interval membership alone is not admission proof. At the second sample, the
server re-verifies the result receipt threshold, current Trust/key windows, and
the complete Prepare or Finalized Checkpoint chain. Exact replay uses historical
verification plus the current Trust floor, authorization, state ancestry, and a
fresh protected time. A production Store must keep the policy lock through the
atomic Publish/commit.

## 7. CAS execution

Prepare and Finalize both:

1. lock `(principal_id, idempotency_key)`;
2. return the stored response for an exact completed request;
3. reject operation/request collisions;
4. lock authoritative Witness state;
5. verify checkpoint and operation-specific pending/state conditions;
6. verify all signed input evidence;
7. generate and self-verify the threshold-signed result artifact;
8. atomically write artifact, state CAS, transition log, and exact result;
9. synchronously commit before sending the response.

Concurrency is serialized by the idempotency unique key and Witness state lock.
A rolled-back transaction leaves no observable pending result row.

## 8. Client and coordinator behavior

The isolated `finalityanchorwitnessclientv2` candidate exposes an exact resolver
whose inputs come from an immutable canonical request snapshot:

```go
ResolveExact(
    context.Context,
    canonicalMutationRequest []byte,
) (finalityanchorexactledgerv2.RecordV2, error)
```

It derives the idempotency key and request digest itself and distinguishes not
found, conflict, gone, unavailable, and invalid-binding failures.

The candidate client algorithm is:

1. send the canonical mutation at most once and validate a direct canonical
   `RecordV2` response;
2. after any ambiguous send, timeout, truncated response, HTTP 5xx, or lost
   acknowledgement, derive the exact Query from the immutable canonical
   request and call `ResolveExact` with a new, bounded context;
3. exact 200 produces recovered success only after the returned Record is
   byte/canonical/binding verified;
4. 409/410 requires manual recovery;
5. 404 proves only that the key was absent at that Resolve linearization point.
   Recovery continues resolving and, if its budget expires, remains unknown:
   an already accepted mutation may still reach the per-key barrier later. A
   404 never authorizes replaying or re-signing the mutation;
6. an ambiguous resolver failure stops without retrying mutation.

The production coordinator additionally needs a durable local intent before
the first network write. Its first committed state is already
`RESOLVE_ONLY` and immutably contains the exact request, request digest,
principal, namespace, operation, idempotency key, and local effect identity.
Only the process that newly inserts that intent and receives a known commit may
hold an in-memory, single-use dispatch permit. A restart, lost local commit
acknowledgement, existing intent, or lost permit can only Resolve. A crash after
the intent commit but before the mutation write can therefore leave a permanent
404/unknown state; that deliberate availability loss is unavoidable without a
Witness-side accepted-intent protocol or an atomic absent fence. Local leases,
timestamps, or socket errors never recreate the dispatch permit.

Because state may change between independent reads, Latest cannot strengthen a
404 into success or justify a second mutation send. Only an online exact Resolve
through the same per-key serialization barrier can return the committed Record.

`OutcomePending` never advances Workflow. RecoveryRemote accepts only a
canonical Prepare for Prepare or canonical Checkpoint for Finalize and verifies
request/key/operation/type/digest/base64 bindings. Generic `RemoteArtifactV1`
is not sufficient for this boundary.

## 9. Ambiguous-result rules

Connection loss after send, response timeout/truncation, a post-write TLS alert,
or an indeterminate server failure is ambiguous. A TLS/SPKI/mTLS failure proven
to occur before the first mutation-write attempt is terminal. Canonical,
authorization, 409/410, signature, artifact-type, and digest failures are also
terminal security failures, but after any mutation dispatch they still never
authorize submitting that mutation again.

Pre-commit unavailability and commit-unknown remain distinct internal Store
outcomes, but the HTTP client must conservatively treat an unsuccessful
mutation exchange as ambiguous once sending has begun. It must not execute or
sign again; it opens a new authoritative connection and resolves the exact key.
A test that kills a client only after it has received COMMIT completion is
post-commit response-loss coverage, not commit-ack-loss coverage. Latest never
supplies an artifact, a retry capability, or a success result.

## 10. Retention, tombstones, and authorization

Exact results are recovery evidence, not cache entries. Full response/artifact
bytes remain available beyond the maximum of local Journal retention, supported
backup restore age, disaster-recovery window, and audit/legal retention.

If bytes are eventually removed, an immutable tombstone permanently retains
principal, key, operation, request, artifact and response digests plus completion
time. Tombstones return 410 and forever prohibit key reuse.

This property is not preserved merely by an in-database tombstone when an older
backup can be restored. Production restore must compare an externally protected,
monotonic ledger high-water/root/manifest before serving traffic. A restored
database below that floor fails closed; it must not silently forget retired
keys.

All endpoints use TLS 1.3 mTLS. Certificates map to a stable `principal_id`;
Prepare, Finalize, and Resolve have separate permissions. Replays recheck current
caller authorization, preserve original authorization audit identity, and never
re-sign historical artifacts after key rotation. `/latest` is outside this
exact-result protocol and has no recovery authority.

## 11. Required tests

- canonical/unknown/duplicate/trailing/size/base64/timestamp negatives;
- independent request/evidence/artifact/response digest substitution;
- Prepare/Checkpoint type swap rejection;
- Finalize input evidence digest distinct from output Checkpoint digest;
- same key/request returns byte-identical response with one transition;
- 100 concurrent identical requests produce one transition;
- same key with another body or operation conflicts;
- competing keys against one checkpoint allow only one CAS;
- kill/power-loss injection before and after artifact persistence, state CAS,
  result insert, synchronous commit, and response send;
- a real transport fault after the server sends COMMIT but before the caller is
  given the commit acknowledgement, followed only by exact Resolve;
- only all-absent or state+artifact+log+result-all-present recovery states;
- lost response followed by exact replay;
- authoritative 404, ambiguous resolver, and second-ambiguity behavior;
- `/latest`-looks-complete without exact result remains failure;
- leader failover, replica lag, network partition, principal rotation/revocation,
  tombstone, and cold-storage rehydrate tests.

## 12. Implementation order and current blocker

1. finish red-team review of Request V2, Response V2, Result Query V1, signed
   result receipt, and all digest/signature domains;
2. implement the Witness idempotency-result state machine and per-key
   reservation/Resolve barrier;
3. implement atomic CAS/artifact/log/result commit;
4. expose isolated V2 mutation and exact-resolve endpoints with strict direct
   mTLS and HTTP framing (candidate complete, non-authorizing);
5. add a strict mTLS client and mutation-at-most-once `ResolveExact` (candidate
   complete, non-authorizing);
6. add local signed-result verification under the same locked current-policy,
   rollback-floor, authoritative-clock, and consumer-commit transaction;
7. persist a resolve-only intent before the first mutation write and make
   Coordinator recovery resolve-only after that durable transition;
8. make RecoveryRemote operation-typed;
9. run transaction, concurrency, disconnection, failover, authorization, and
   retention tests;
10. only then consider Workflow or deployment activation.

The repository currently has isolated canonical/signed-receipt, pure-Go ledger,
PostgreSQL relational/ACL, and pgx `TransactionalStoreV2` candidates. The pgx
candidate uses one explicit READ COMMITTED transaction, a stable per-key
barrier, locked authorization/Trust/State reads, protected `clock_timestamp()`
samples, synchronous commit, and no callback retry. Its disposable integration
executes real Prepare and Finalize mutations, exact mutation replay, independent
resolver replay, and post-Finalize ancestor replay. The repository also has an executable
Go -> PostgreSQL -> Go vector that carries a real threshold-signed Prepare and
Finalize at the `MaxInt64-1 -> MaxInt64` epoch boundary through SQL
commit/resolve, verifies byte-exact responses and signed receipts, and reruns
the Go historical and current-admission verifiers after SQL. The SQL candidate
deliberately delegates Ed25519 verification to a protected verifier. The
isolated `finalityanchorwitnesshttpv2` candidate terminates TLS 1.3 mTLS,
enforces an immutable verified-leaf-SPKI registry, exact Host/SNI/ALPN and
HTTP/1.1 framing, returns only persisted canonical Record bytes, and has a
race-enabled atomic-coverage gate with real in-process TLS tests. Its registry
cannot be rotated or revoked transactionally with database policy, so changing
it requires drain and restart. The isolated
`finalityanchorwitnessclientv2` candidate uses a fresh pinned TLS 1.3 connection
per attempt, a handwritten strict HTTP/1.1 codec, exactly one mutation wire
attempt, detached bounded Resolve-only recovery, byte-exact Record binding, and
graceful in-flight draining. Its race-enabled atomic coverage gate is 84.1% and
its lifecycle runner reports zero owned Docker residue. It intentionally does
not perform local threshold-signed admission or persist a pre-dispatch
resolve-only intent. There is also no external restore floor, production
HA/failover proof, deployed client/Workflow authorization binding, or production
tombstone/retention proof. These candidates are useful evidence but not
production authorization; H1 stays open.
