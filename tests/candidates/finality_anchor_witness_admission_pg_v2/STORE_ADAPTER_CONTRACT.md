# Witness admission PostgreSQL V2 Store contract

Status: frozen implementation boundary; not production authority.

The existing `_consume_verified_v2` primitive is only the final atomic write.
It is not sufficient to implement `finalityanchorwitnessadmissionv2.EngineV2`:
the current durable-intent table has no set-once observed-Record pin, and the
candidate has no protected policy/Trust/current-state loaders. A Go adapter
must not manufacture those values from the caller or from the Record.

## Required durable facts

Before the first local admission transaction, recovery must persist exactly
once on the durable intent:

- canonical observed Record raw and SHA-256;
- the immutable canonical durable-intent raw and SHA-256 already present;
- phase `RESOLVE_ONLY`.

The pin transition is only `NULL -> exact(raw,digest)`. Replacement, clearing,
deletion, TTL expiry, and GC are forbidden. A PostgreSQL missing-row read is not
negative proof; the setter must acquire the same intent/effect/request advisory
barriers and verify all three durable uniqueness paths before updating.

## Transaction and lock order

`WithLinearizableAdmissionTransaction` uses one explicit READ COMMITTED,
READ WRITE transaction, invokes its callback exactly once synchronously, never
retries it, and acquires locks in this order before exposing values:

1. authenticated runtime binding;
2. sorted domain-separated advisory locks for intent, global effect, and
   `(principal,idempotency)`;
3. policy root and revocation head;
4. effect authorization;
5. immutable endpoint manifest and Trust generation/raw;
6. all three durable-intent uniqueness paths and the set-once Record pin;
7. current local state/floor;
8. admission journal, effect tombstone, transition and outbox domains.

The protected `effect_consumer_authorities` row is locked with the effect. It
is the only source of the consumer outbox ID and canonical payload. Neither a
Go Config nor a Record/admission caller may provide or override those values.

Every provisioning, revocation, state writer, pin setter, restore writer and
fence terminal follows the same order. Missing or partial associations are a
store invariant, never permission to recreate authority.

## Fixed transaction methods

- `LoadResolveOnlyIntentForUpdate` independently parses canonical durable intent,
  request and pinned Record bytes, recomputes every digest, and exact-joins all
  protected scalars. It accepts only `RESOLVE_ONLY` with a non-null pin.
- `LoadProtectedPolicyForAdmission` loads current principal binding,
  authorization generation, namespace, policy revision/digest, Trust canonical
  raw/pin/sequence, revocation and minimum state/trust floors. No caller scalar
  is authority.
- `LoadCurrentStateForUpdate` loads one canonical local State and recomputes its
  digest/namespace under the same transaction.
- `ProtectedNow` executes `clock_timestamp()` on the primary, returns UTC
  microsecond precision, and is nondecreasing within the transaction.
- `ConsumeVerified` calls exactly one atomic DML statement. That statement
  samples `consume_at=clock_timestamp()` once; requires
  `consume_at >= verified_at AND consume_at < valid_through`; CAS-checks exact
  intent, root revision, effect and before-state; changes the intent to a
  permanent consumed tombstone; writes after-state, admission journal, global
  effect tombstone and consumer outbox; and returns the same admitted timestamp
  plus the canonical outcome digest.

The adapter obtains the distinct complete locked-consumption-intent seal only
through `VerifiedAdmissionV2.LockedConsumptionIntentSHA256V2()`. It must not
substitute the base durable-intent digest or re-hash caller-owned fields.

That DML is the authorization linearization point. It does not claim wall-clock
COMMIT occurred before `valid_through`.

Before writing admission facts, that same statement must invoke the exact-
ledger owner's `_publish_core_v2` canonical Record/request/State transition and
CAS primitive. Admission receives EXECUTE on that fixed primitive only; it has
no direct exact-ledger relation DML. Until `_consume_verified_v2` is wired to
this primitive and a real canonical fixture proves rollback of both halves,
the Go Store remains non-authorizing.

## Error and crash semantics

- callback/pre-COMMIT errors require a known rollback and map to typed conflict,
  invariant or unavailable outcomes;
- once COMMIT is attempted, any transport, timeout, cancellation, FATAL, EOF or
  mixed/joined ambiguity is `ErrCommitUnknownV2` with highest priority;
- commit unknown never authorizes remote mutation, another admission, outbox
  recreation or Workflow action;
- fresh resolution locks the existing intent row and complete-joins the four
  immutable consumption facts. Exact consumed returns the stored outcome;
  `RESOLVE_ONLY` proves the old consume rolled back and permits only another
  local admission under current policy; partial/mismatch is manual conflict.

## Required executable gates

The implementation is not complete until a dedicated managed runner proves:

- set-once pin concurrency and replacement rejection;
- real Engine-to-PG admission with canonical Record/Trust/State fixtures;
- same intent, same global effect across principals, and same request-key races;
- policy/revocation/state races in both linearization orders;
- one atomic journal/tombstone/state/outbox result and exact replay resolution;
- COMMIT-ack-loss server-committed and server-rolled-back branches;
- SQL owner NOLOGIN, fixed search paths, runtime least EXECUTE, no table/TEMP
  authority, and dynamic ACL drift fail-closed;
- race tests, atomic coverage at least 80%, bounded diagnostics, exact run-label
  cleanup and zero Docker residue.

Until all gates pass, no package may expose this candidate to Workflow,
payments, migrations, production commands, or deployment composition.
