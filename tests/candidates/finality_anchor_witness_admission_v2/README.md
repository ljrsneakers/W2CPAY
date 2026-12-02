# Finality anchor Witness local admission V2 candidate

Status: **isolated, non-authorizing candidate; H1 remains open**.

This candidate covers the sealed exact-Record accessor in
`internal/finalityanchorexactledgerv2`, the current-admission validity horizon
in `internal/finalityanchorsignedresultv2`, and the local transaction primitive
in `internal/finalityanchorwitnessadmissionv2`. It is absent from production
commands, migrations, Workflow, payment paths, and `ReleaseSchemaMax`.

## Exact verifier material and current validity

`RecordV2.VerificationInputsV2` is an opaque view over the canonical Record.
Every accessor revalidates the Record seal and full cross-binding, then returns
a fresh copy of the exact request, response, signed receipt, artifact, prior
Checkpoint, prior Prepare, and before/after State bytes. It does not expose a
second permissive JSON interpretation or mutable backing storage.

`VerifyPrepareExactResultAtAdmissionV2` and
`VerifyFinalizeExactResultAtAdmissionV2` seal `ClaimsV2.ValidThrough`. The value
is the end-exclusive earliest expiry of the participating Trust document, each
actually selected signed-result/Checkpoint/Prepare key, and every current or
next Checkpoint and Prepare document in the verified chain. Unselected Trust
keys do not shorten the window. Tests cover selected keys, each document role,
the exact boundary, and one microsecond around it. Historical verifier APIs
leave `ValidThrough` empty and cannot grant current admission.

## Durable resolve-only intent

There is no Record-only consumer path. `EngineV2.Admit` accepts an opaque local
intent locator and `RecordV2`; the locator contains no authority. Inside one
transaction, the Store must lock and load a previously durable
`RESOLVE_ONLY` intent containing the independent IntentID and EffectID, local
principal, namespace, operation, idempotency key, exact canonical request and
digest, a content-addressed Witness endpoint-policy digest, and its pinned
policy-root revision. The endpoint digest canonically commits at least the
HTTPS authority/SNI/HTTP1 policy, server SPKI and CA generation, mTLS principal
and SPKI-mapping generation, Witness namespace, and policy. Rotation creates a
new digest; mutable aliases must never be reused in place.

After Witness recovery and before `Admit`, a separate known-committed local
transaction must set once and retain the canonical observed Record raw+SHA on
the intent. That pin survives a later Admit rollback and cannot be replaced.
`Admit` compares its Record byte-for-byte with this locked durable pin before
loading policy. A caller-provided Record or SHA is never negative-consumption
proof by itself.

The Record cannot select a business effect. Its exact request bytes, digest,
key, principal, operation, namespace, and idempotency key must equal the locked
intent. The intent endpoint-policy digest and policy revision must exactly equal
the current locked policy root. Any change to principal binding,
authorization generation, Trust bytes/pin/sequence, revocation state,
trust/state floor, namespace, or endpoint policy must atomically advance that
monotonic revision. Intent creation reads the revision while the same root is
locked; admission holds it through commit so missing-row or phantom revocations
cannot race the check.

The Store contract requires durable uniqueness for IntentID, global EffectID,
and the immutable `(principal,idempotency key)->request/effect` mapping.
EffectID is a content-derived immutable business-effect key. It must not be
partitioned by the rotatable Witness principal or SPKI generation; rotation
cannot make an already-consumed effect eligible again. If a production schema
uses a tenant scope instead, that scope must be an immutable protected business
root loaded with the intent, never caller input or a Witness identity. The
intent row is locked before use. First consumption changes `RESOLVE_ONLY` to
`CONSUMED` and writes the exact Record identity, state transition, and consumer
outbox atomically. Consumed tombstones cannot be garbage-collected and
recreated. This first candidate fails a second exact admission closed instead
of claiming local replay; sequential/concurrent same-intent, different-intent,
and cross-principal-rotation duplicate-EffectID tests prove that no second
outbox is produced.

The candidate compares an opaque endpoint-policy digest but does not implement
the protected manifest bridge among intent creation, the current policy root,
and the configured Witness client. A production integration must canonicalize,
content-address, and transactionally pin that manifest across all three; until
then endpoint-policy wiring remains a production STOP.

## Atomic consume authorization point

After intent, current policy, and current state are locked, Engine reads a
non-transaction-frozen protected clock and performs full current admission
verification. It reads that clock again, rejects rollback, repeats the entire
`Verify*AtAdmissionV2`, and seals the second time as `VerifiedAtV2` together
with `ValidThrough`, the exact intent, Record, before/after state, and policy
revision.

`ConsumeVerified`'s single atomic DML/CAS is the authorization linearization
point. A PostgreSQL Store must obtain one `clock_timestamp()` value, require
`consume_at >= verified_at && consume_at < valid_through`, and persist that
exact value as `admitted_at` with the exact policy revision, consumed intent,
Record, state, effect tombstone, exact outbox payload, and the durable
`StoredConsumptionV2` outcome commitment in one SQL statement. The outcome
binds the exact intent hash, Record raw/SHA, policy revision, before/after State
raw/SHA, `VerifiedAt`, end-exclusive `ValidThrough`, `admitted_at`, and outbox
identity plus payload raw/SHA. Neither time is supplied by the caller. This
contract does not claim that physical COMMIT, visibility, or its later
acknowledgement occurs before `ValidThrough`; it claims only that the locked
atomic consumer decision was authorized at `consume_at`.

Typed Store errors remain distinct. Intent missing/consumed/conflict requires
manual handling; pre-commit unavailability may retry only this local admission
with the same durable intent and stored Record; invariants require manual
repair; commit ambiguity returns UnknownCommit. None grants a remote mutation
retry or clears the intent.

## Local consumption resolution

`ConsumptionResolverV2` is a local, read-only candidate for resolving an
unknown Admit. The caller must use a fresh service-owned bounded context and a
new authoritative-primary transaction; a canceled request context is rejected.
The Store acquires the same exact `KeyV2` stable barrier as `Admit`, then first
locks the existing intent row and global EffectID barrier. It never reads a
replica/cache, calls the Witness, verifies current policy, invokes `Admit`, or
loops.

`ROLLED_BACK_RESOLVE_ONLY` is returned only when the locked set-once Record pin
exactly matches the expectation and the Store proves under the same locks that
the journal, effect tombstone, transition association, and outbox are all
absent. It exposes that Store-pinned Record solely for a retry of local Admit.
Missing intent rows, illegal phase, wrapped/joined absence, partial rows, or any
field mismatch are `CONFLICT_MANUAL`; missing is never treated as rollback.

`EXACT_CONSUMED` is returned only for one complete durable outcome whose intent,
effect, policy revision, Record, before/after State, authorization times, and
outbox raw payload all match exactly. It exposes a defensive-copy sealed stored
outcome and no local-Admit Record. `UNAVAILABLE`, `UNKNOWN`, and
`CONFLICT_MANUAL` are non-stable results: they contain neither Record nor stored
outcome, must not be treated as negative proof, and permit no remote mutation.
Unavailable/unknown callers may start another fresh local Resolve; they must
never resend the Witness mutation.

## Non-production boundary and runner

There is no PostgreSQL implementation, replicated lock proof, production
policy-root/outcome schema, Workflow consumer, payment authority, network
client, or migration in this package. The resolver is only an isolated local
candidate and the memory adapter is only a deterministic transaction-order
model. Success therefore remains candidate evidence and cannot authorize
production state.

Run with the repository-owned lifecycle and locally available pinned image:

```powershell
pwsh -NoProfile -File tests/candidates/finality_anchor_witness_admission_v2/run.ps1
```

The runner creates one short-lived, non-root, read-only, network-free Go test
container with exact randomized ownership labels. It checks formatting and
isolation, runs race/count-one tests, enforces independent atomic coverage of
the admission package at 80%, and asserts zero owned Docker residue. It creates
no PostgreSQL fixture and never performs broad pruning.
