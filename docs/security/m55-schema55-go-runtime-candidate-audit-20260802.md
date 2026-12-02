# M55 Schema 55 Go runtime candidate audit

Status: **BLOCKED / unwired audit**. At the time of this review the migration
directory ends at Schema 54. This document does not authorize Schema 55,
runtime grants, configuration, worker changes or process activation.

## Current wiring finding

`cmd/reconciler` still composes `paymentreconcilerpg.NewRepository` and the V1
DB-only scheduler using one `W2CPAY_DATABASE_URL`, whose production boundary
requires `w2cpay_reconciler_login`. Neither `paymentreconcilerv2pg` nor
`paymentreconcilerjournalpg` is referenced by `cmd` or `internal/platform`.
That zero-reference property is currently correct. Replacing the V1 repository
in place would be unsafe: V2 requires a durable request journal, two runtime
capabilities, locked resolution and token lifecycle management that the V1
scheduler does not implement.

## ABI compatibility matrix

| Boundary | Frozen database contract | Current Go boundary | Result |
|---|---|---|---|
| Command | `payments.process_paid_reconciliation_v2(uuid,integer)`, exactly six `bigint` counters | Exact SQL casts, explicit `pgtype.UUID`, exact one-row/six-column scan, SERIALIZABLE, bounded `40001`/`40P01` retry | Structurally compatible; requires live Schema 55 catalog gate |
| Command counters | Closed partition and values bounded by request limit | Validates bounds and subtraction identities without sums | Compatible |
| Invocation proof | ABI 2, evidence 1, raw 32-byte effects/proof digests, frozen length-prefixed digest | Recomputes terminal-NUL domain encoding in frozen order and compares in constant time | Compatible with frozen golden vector |
| Resolver | READ COMMITTED read-only transaction; statement 1 locks request; statement 2 resolves; exact 14-column row | An unwired locked resolver adapter now exists | Structurally compatible; requires live Schema 55 catalog/role gate |
| Normal command completion | Must resolve ledger even after a clean COMMIT | Repository always invokes injected resolver and accepts only bound proof | Compatible if the missing resolver is correct |
| Journal enqueue | Exact five columns, exactly one row | Exact scan, UUID/limit echo and `ENQUEUED => PENDING` validation | Compatible |
| Journal claim | Zero to bounded N rows, exact ten columns, raw token only here | Exact scan/cardinality/order checks; copies raw32 into opaque token and clears scan buffer | Compatible; full DB ordering remains an integration gate |
| Journal mutators | Four-part fence and exact seven-column result; `LOST_FENCE` null pattern | Exact arguments/status/null-pattern validation; temporary token argument is cleared | Compatible |
| Completion | DB rereads immutable ledger; caller supplies no proof | `Complete` accepts only the four-part fence | Compatible |
| Primary epoch | Separately controlled API and capability | Separate `PromotionRepository`/constructors | Structurally separated; startup/role preflight missing |
| V1 | Existing V1 ABI and process remain unchanged | Current process still uses V1 | Compatible and must remain so until cutover approval |
| M52 matcher | Must remain ungranted and raise `55000` | No V2 Go fallback or matcher call | Compatible |

## Required production pools and principals

The candidate process needs three independently configured pools. They must not
share a DSN, startup probe or capability membership:

1. **Dispatcher pool** — dedicated LOGIN, member only of
   `w2cpay_m55_request_dispatcher`; journal enqueue/claim/heartbeat/transitions
   only. No command, resolver, epoch, relation or sequence privilege.
2. **Reconciler pool** — dedicated LOGIN, member only of
   `w2cpay_m55_reconciler`; process, advisory-lock helper and resolver only. No
   journal mutation, epoch, relation or sequence privilege.
3. **Promoter pool** — separately operated LOGIN, member only of the frozen
   primary-epoch promotion capability. It must not be opened by the ordinary
   dispatcher loop. Promotion should be a distinct administrative process or
   one-shot command.

Every pool startup must fail closed unless all of the following are true:

- PostgreSQL major 16, exact expected database, primary not in recovery and
  `transaction_read_only=off`;
- exact `session_user=current_user`, LOGIN attributes, bounded connection
  limit/validity, safe role `search_path`, and exactly one expected capability
  membership with no admin or SET option;
- exact regprocedure input and ordered output ABI, owner, SECURITY DEFINER,
  volatility/parallel flags and fixed function `proconfig`;
- exact function/schema allowlist and negative relation, sequence, DDL,
  cross-capability, PUBLIC and legacy-role ACL checks;
- dispatcher/reconciler pools target the same primary and current cluster
  epoch; deployment promotion epoch equals the database epoch;
- pool reuse performs a reviewed session reset and revalidates identity,
  search path and application name. A DSN identity swap must fail startup.

The existing `paymentreconcilerv2pg` transaction boundary performs many of the
reconciler checks immediately before the command, but it is not a substitute
for startup readiness. `paymentreconcilerjournalpg.New` and `NewPromotion`
currently validate only constructor shape; they contain no production catalog,
identity, ACL or primary-epoch preflight.

## Missing unwired runtime components, in required order

1. **Catalog/startup preflight package.** Add an unwired package that accepts
   the three pools, verifies the complete catalog/role/primary matrix and
   returns typed capability handles only after all probes pass. Include live
   PostgreSQL 16 allow/deny and dirty-pool tests.
2. **Locked resolver activation.** The unwired adapter now independently
   acquires a reconciler connection and uses a READ COMMITTED, read-only
   transaction. It executes the lock helper and resolver as two separate
   statements, scans exactly 14 columns, enforces COMMITTED/ABSENT null
   patterns, validates request/limit/counters/versions/digests, and returns Go
   UNKNOWN for timeout or connection loss. Production activation still
   requires the Schema 55 migration and role gate.
3. **Dispatcher state-machine service.** Implement enqueue, bounded claim,
   LEASED preparation, committed `MarkResolving`, command/locked-resolution,
   Complete/Requeue/Terminalize and heartbeat as an unwired service. It must
   use the same request UUID through crashes and never derive payment truth or
   notifications from journal state.
4. **Token owner wrapper.** Each claimed token needs single-owner lifecycle
   semantics. The batch handler must `defer Destroy` immediately after claim,
   destroy on every success, lost fence, cancellation, panic boundary and
   partial-batch failure, and never log/serialize a Fence or Claim. Current
   token redaction and temporary-buffer clearing are necessary but manual
   `Destroy` is not yet enforced by a runtime owner.
5. **Three-secret configuration model.** Add purpose-specific URL/file inputs
   for dispatcher and reconciler; promotion credentials must be accepted only
   by a separate promotion component. Validate exact usernames/capabilities,
   same target primary where required, distinct credentials, TLS requirements,
   secret wiping and error redaction. Do not overload the current single V1
   `W2CPAY_DATABASE_URL`.
6. **Readiness and shutdown composition.** Only after the above tests pass,
   create a new process composition alongside V1. Readiness must include all
   required pools, journal backlog/lease health, locked resolver health and
   epoch agreement. Shutdown must stop claims, finish or abandon fenced work
   safely, destroy tokens, then close pools independently.

## Unknown-COMMIT non-negotiable tests

- writer COMMIT and ROLLBACK while resolver statement 1 blocks on the exact
  advisory key;
- proof found/absent using the fresh statement-2 snapshot;
- one-statement lock-plus-read negative race;
- clean COMMIT still resolves and verifies ledger proof;
- transport timeout/cancel/malformed proof remains UNKNOWN and journal stays
  RESOLVING;
- resolver uses a distinct backend from the command transaction and cannot
  run through dispatcher or promoter credentials;
- request/limit mismatch, duplicate row, wrong digest/version, null-pattern
  and cardinality failures are rejected without replay under a fresh UUID.

## M38/M54 V3 input compatibility gate

The Go V2 command intentionally receives only `(request_id, limit)` and returns
aggregate counters; it cannot validate funding candidate shape. Compatibility
with M38 discovery promotion and the M54 V3 provenance/aggregation/promotion/
activation topology is therefore a **database activation property**, not a Go
type assertion.

Before runtime work, Schema 55 SQL tests must prove that the V2 command's
candidate query and effects consume the frozen V3 evidence shape, preserve the
global lock order (promotion/aggregation before asset/transaction as reviewed),
reject incomplete or legacy-only V3 inputs, and do not bypass the still-disabled
M52 matcher. Fixtures must include M38-produced V3 evidence, legacy/V28 facts,
partial topology, restore round-trip and concurrent promotion/reconciliation
cases. The Go compatibility test should then pin only the stable external ABI:
UUID + integer input, six counters, proof versions/digests and no candidate
payload leakage.

## Activation decision

**Do not wire Schema 55 yet.** The exact Go codecs and model-level PostgreSQL
tests provide a strong foundation, but production activation is blocked by the
absent migration, unwired locked resolver, missing journal dispatcher service,
missing three-pool preflight/configuration, unenforced token-owner lifecycle and
unproven M38/M54 V3 candidate compatibility. V1 remains the only composed
reconciler process.
