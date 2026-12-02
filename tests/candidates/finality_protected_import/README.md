# Protected finality import candidate

This is an isolated Go-only first layer for the frozen contract in
`docs/security/h1-finality-protected-receipt-import-contract-20260809.md`
(SHA-256
`93d780f40b6e035ef9d90c479cf8a2813efdad1abec657ba2d3c882956222dce`).

It currently verifies only the strict `ImportPackageV1` envelope:

- exact canonical JSON and frozen member order;
- duplicate/unknown/trailing/depth/size rejection;
- strict unpadded base64url artifact encoding;
- artifact SHA-256 values;
- canonical time window and a nonzero 32-byte nonce;
- domain-separated package self-hash; and
- absence of payment or production-admission claims.

The second layer parses and cross-verifies the core Stage 1, trust-distribution,
previous/current StateV5, signed Prepare and anchor-checkpoint chain. It also
requires the protected runner's exact Handoff challenge and signed attestation,
replays `finalityhandoff.Verify`, and requires the derived canonical receipt to
equal the packaged receipt byte-for-byte. Its complete valid-chain fixture is
generated from real reviewer, Handoff and two-witness Ed25519 signatures. A canonical admission
manifest now binds the exact eight
stage-receipt file digests, and the anchored trust-distribution receipt commits
the manifest's domain-separated digest. Semantic parsing of the live, network,
second-routing, signed-control, runtime, egress and egress-network receipts and
their adjacent digest/nonce/policy/expiry bindings is implemented in
`VerifyAdmissionStagesV1`. Its orchestration mutation matrix covers every parser failure,
adjacent digest, nonce, source-set, runtime trust/build, policy and expiry edge
through parsed projections. It also rejects source-level discontinuities across
the A/B slot, endpoint, hostname, runtime-source, egress-source and observed
network-prefix chains. Runtime source nonces and the collector host,
deployment controller, release deployment/image, infrastructure control and
outbound-egress identities are rebound to the corresponding Stage 1 source,
while the public entry remains permanently wired to the real schema parsers.
The complete Stage 1 bundle/receipt, Live, Network, Second Routing, Signed
Control, Runtime, Egress and Egress Network chain now has a real
canonical/self-hashed byte fixture. Stage 1 uses two real independent Ed25519
reviewer signatures, and every document round-trips through its production
parser. The public `VerifyAdmissionStagesV1` entry accepts the canonical chain
and its adjacent bindings; this is not equivalent to replaying every upstream
signature verifier with its original evidence.
Network is bound to the real Live receipt,
including an exact ordered binding of Live public prefixes to the prefixes
analyzed by Network. Second Routing, Signed Control and Runtime
are bound to the same real Network receipt; Runtime is also bound to the real
Second Routing and Signed Control receipts. Import additionally rebinds the control receipt's
Legal, Cloud, Subscription and Backend claims to the corresponding Stage 1
source. `VerifyCanonicalCoreV1` now invokes the stage verifier before the
protected trust, handoff and anchor checks, and its resulting validity is capped by the earliest
stage validity deadline. The core signed fixture consumes the same real stage
chain. Coverage is not a production-completion signal.

## Critical V1 cryptographic limitation

`ImportPackageV1` carries only the derived Handoff receipt. It does not carry
the canonical Handoff challenge or signed attestation from which that receipt
was issued. `VerifyCanonicalCoreV1` therefore requires those exact bytes as
protected journal inputs, calls `finalityhandoff.Verify`, and compares the
derived canonical receipt byte-for-byte. A self-consistent forged receipt no
longer passes the Go protected boundary.

The package and frozen database artifact journal are still not self-contained:
they do not persist the challenge and attestation bytes needed to reproduce that
signature proof from the import record alone. Missing protected journal evidence
fails closed, but a V1 package cannot independently prove its Handoff signature.

An isolated `internal/finalityprotectedimportv2` candidate now implements three
reusable proof slices:

- Handoff: protected-journal challenge equality, full Ed25519 replay, exact
  derived-receipt equality, strict validity margin, and private sealed claims.
- Trust Distribution: exact canonical StateV5 pinning, real offline-root
  threshold-signature replay, strict bundle advance, exact derived-receipt
  equality, cumulative V5 root/bundle/build/manifest/signer revocation checks,
  and private sealed claims.
- Trust Rotation: exact canonical StateV5 and new-root pinning, real old/new
  dual-threshold replay, exact derived-receipt equality, strict validity, and
  cumulative revocation checks for roots, the current bundle, protected build,
  actual old signers, and every key in the newly activated root. A revoked old
  key that did not sign may be rotated out under the frozen V3 policy.

Two non-authorizing composition checkers are also present:

- Bundle Advance combines a `commit-bundle` Handoff proof with exactly one
  Trust Distribution proof.
- Root Rotation combines a `commit-rotation` Handoff proof with exactly one
  Trust Rotation proof.

Both bind the exact finalized StateV5, unconsumed challenge, component receipt,
floor/build/revocation identities, completion time, and shortest validity
deadline before returning a private sealed scalar delta. Bundle Advance and Root
Rotation are mutually exclusive StateV5 operations; combining both in one epoch
requires a future composite operation and StateV6, or two separate
Handoff/anchor epochs.

An unexported transition-plan layer consumes those sealed composition contexts,
re-hashes the exact canonical current StateV5, applies exactly one delta,
deterministically rejects/prunes/sorts the consumed-Handoff ledger, checks its
1,024-entry bound and sequence/epoch overflows, and computes the frozen next
anchor-floor digest. Pruning uses only the verified Handoff attestation's
`SignedAt`, sealed through every layer; caller `CompletedAt` is only a freshness
check. It exposes only sealed scalar planning claims and has no production
accessor for the predicted StateV5. The layer does not verify a signed Prepare
or finalized checkpoint, return an exportable canonical next StateV5, perform
CAS, or write Store/database/payment state. A private predicted body is
therefore not finalized authority and must not bypass the future Prepare to
pending-State to finalized-checkpoint sequence.

Raw canonical documents use immutable Go strings at the V2 boundary; the
underlying V1 Handoff, Trust, and Trust Rotation verifiers also snapshot bounded
byte inputs before parsing and hashing. The runner tests the V2 package
separately with its own race and 80-percent statement-coverage threshold so V1
coverage cannot hide an untested V2 path. The gated package includes the proof,
composition, and transition-plan slices. This is package-level coverage, not a
per-primitive claim.

Neither a primitive nor a composition establishes where its caller-selected
authority or time came from, and sealed claims remain readable after evidence
expires. Trust Rotation's build is a protected caller claim until Root Rotation
cross-binds it to the signed Handoff build. A future one-shot PackageV2 core
must source authority and completion time from protected inputs, cross-bind
every proof to the same package/current State/checkpoint/anchor, recheck expiry
and revocation under the admission fence, consume all proofs synchronously,
verify Prepare/finalized checkpoint artifacts, and perform exact CAS recovery.
This is not yet a full PackageV2 or database projection and grants no authority.

This is a frozen package-ABI limitation, not a test-coverage issue. V1 must not
be connected to a production import authority. An additive Package V2 must at
minimum carry the exact challenge and attestation bytes plus their digests,
match the challenge to the protected journal, and preserve the existing real
`finalityhandoff.Verify` replay before building a database projection. The same V2 design must identify the protected trust or
manifest inputs needed to replay every upstream stage verifier rather than
treating canonical receipt parsing as signature verification. Until that work,
`H1_STATUS=OPEN` is mandatory even when all candidate tests pass.
The additive, not-yet-frozen V2 proposal is documented in
`docs/security/h1-finality-protected-import-v2-design-20260809.md`.

The Go semantic verifier now also rejects a trust-distribution receipt when the
next cumulative StateV5 set contains its `ROOT`, `TRUST_BUNDLE`,
`VERIFIER_BUILD`, `OBSERVER_MANIFEST`, or any `ROOT_KEY` signer identity. The
frozen V1 database projection, however, exposes only the current bundle and
top-level build identities; it has no flat root, observer-manifest, or signer-key
members for PostgreSQL to check independently. Package V2 must include those
verified identities in its database projection and define containment mappings
for every revocation kind. The current activation adapter maps only
`VERIFIER_BUILD` and fails closed for newly introduced unmapped targets; that
is deliberate candidate behavior, not complete production containment.

`BuildDatabaseProjectionV1` now emits a flat canonical, domain-separated,
self-hashed projection for the future SQL transaction. It binds the raw import
nonce digest, exact package digest, database/build targets, previous/next
checkpoint and epoch, every immutable artifact digest and the verified validity
deadline. It rejects a verification projection from another package.

`database_candidate.sql` is the first isolated PostgreSQL transaction tranche.
It creates no production migration. It defines the checkpoint, append-only journal,
exact package/projection bytes, deterministic result, advisory-lock, row-lock,
same-ID readback, nonce/package uniqueness and single-epoch advance skeleton.
The contract test now proves the first commit, byte-identical readback,
same-ID/different-package, different-ID/same-package, repeated nonce, the exact
30-second rejection boundary and caller rollback with SQLSTATE and state-count
assertions. A real second PostgreSQL connection now holds the exact import-ID
advisory lock; the contract identifies its backend PID in `pg_locks`, proves the
contender receives `40001` without durable changes, and releases it without any
sleep-based lock proof. Different-ID serialization is also exercised with two
independent backend PIDs: the
contract proves the contender is listed in `pg_blocking_pids`, has
`wait_event_type=Lock`, changes no state while blocked, then commits exactly once
after the checkpoint holder rolls back. The artifact and external-receipt
projection proofs described below are now
implemented; production catalog wiring remains outside this candidate.
An unknown-commit test asynchronously imports from a separate backend, waits
until the commit is durably visible, disconnects without consuming the server
result, and reconnects under a new session. Recovery by exact `import_id` and
`package_sha256` returns every stored result field unchanged with
`result_authorized=false`, while all journal/artifact/projection counts prove
that no replacement operation was submitted.
An import-entry replay is idempotent only when `import_id`, exact canonical
package bytes and exact canonical projection bytes all match the committed
journal row. Reusing an ID with a changed projection is a zero-effect `23505`,
even when the package bytes and package digest are unchanged. Both import-entry
replay and the dedicated unknown-commit readback use one fail-closed
reconstruction routine. It re-canonicalizes the stored package and projection,
binds every journal field, recomputes the result digest and deterministic
external-receipt UUID, compares every external projection field, and requires
the exact 18-row artifact set with byte/base64url/digest/time agreement. A
missing or inconsistent result, external projection, or artifact is `55000`,
never an empty or success-shaped response; transactional corruption simulations
prove the original rows remain intact. Result digests now encode
`committed_at` in fixed UTC microsecond form rather than session-dependent
PostgreSQL text. Replay/readback recomputes that digest and verifies the linked
external receipt belongs to the same import and package; timezone changes and
tampered result digests are covered explicitly.
The database now stores the exact canonical package and flat projection as two
byte-preserving artifact rows with independently recomputed SHA-256 values. The
package journal identity is the Go-compatible domain-separated semantic
`package_sha256`, not SHA-256 of the full self-hashed document. SQL requires
that self-digest to be the final canonical member, removes it from the exact
input bytes, independently recomputes the frozen package domain hash and binds
it to the projection. SQL also strictly decodes the package nonce as canonical
32-byte unpadded base64url, recomputes its SHA-256, and binds package schema,
policy, import ID, operation, nonce, verifier/importer builds and database
target to the projection and immutable authority row. Missing JSON members are
rejected explicitly rather than being hidden by SQL `NULL` comparison rules.
An all-zero nonce is rejected even though its SHA-256 is nonzero; anchor and
handoff trust-store digests must also be lowercase, nonzero SHA-256 values.
The complete top-level package is reconstructed in the frozen Go struct order,
with exact scalar types and member count, and compared byte-for-byte; duplicate
or unknown members, reordered fields and whitespace cannot become an alternate
self-hashed package representation.
Package `created_at`, `not_before` and `expires_at` use the same exact UTC
microsecond parser as the projection and are re-evaluated against one database
timestamp while the checkpoint/fence locks are held. SQL repeats Go's
15-minute creation-age and 2-minute future-skew limits, the strict 30-second
expiry margin, and requires projection validity not to outlive its package.
Expired packages and longer-lived projections are zero-effect `23514` cases.
After artifact decoding and revocation containment, SQL takes a fresh database
clock reading and repeats the strict 30-second margin immediately before
checkpoint promotion. `committed_at` is nevertheless a transaction-internal
recorded timestamp, not PostgreSQL's physical commit timestamp: callers must
not treat a function return inside an uncommitted outer transaction as
authority. Settlement/outbound consumers retain their own fresh-clock validity
checks under the shared fence. A production promotion protocol must either use
the protected single-statement autocommit runner or a staged post-commit
promotion if it requires proof that validity remained live at physical commit.
The artifact row separately retains SHA-256 of the full
exact package bytes plus the semantic digest; mutating payload bytes while
retaining the old self-hash is a zero-effect `23514`. The projection row also
retains its domain-separated semantic digest. Before any
durable write, SQL reconstructs the projection in the frozen Go member order,
recomputes that domain-separated digest, and requires byte-for-byte equality.
Duplicate or unknown members, reordered members, insignificant whitespace and
a forged `projection_sha256` therefore fail closed with SQLSTATE `23514`.
Every scalar must also have its frozen JSON type; sequence and epoch fields are
canonical non-negative integers within PostgreSQL `bigint`, so fractional,
negative, quoted or overflowing values cannot be rounded or coerced.
`valid_until` is accepted only in the Go projection's exact UTC microsecond
form (`YYYY-MM-DDTHH:MM:SS.ffffffZ`) and must round-trip as a real calendar
instant; equivalent offsets and PostgreSQL's lenient date normalization are
rejected. SQL repeats the Go `import_id` and anchor witness-set identifier
profiles, rejects oversized identifiers before taking the trust fence, and
forbids all-zero placeholders for core package, authority, checkpoint, floor
and bundle evidence digests. The nested `revoked_targets_json` string is parsed
and rebuilt as a compact array with fixed `kind,value` object order; internal
whitespace, reordered/duplicate members and malformed shapes cannot create an
SQL-only representation that Go would never emit. Array ordering uses explicit
`C` byte collation to match Go rather than the database locale. A cumulative
set may stay unchanged while a revocation sequence advances, but adding any
target requires both the sequence and its receipt digest to advance; SQL cannot
invent a new revocation under an old receipt identity. The import entry point
rejects empty or oversized bytes before advisory/fence locks or JSON parsing:
the canonical package retains Go's 8 MiB ceiling and the derived flat
projection has a shared 256 KiB Go/SQL ceiling. The
negative contract also proves these failures leave checkpoint, fence, journal,
artifact and receipt state unchanged. Go and PostgreSQL additionally consume
the same checked-in `package_v1.golden.json` and
`database_projection_v1.golden.json`; either suite fails if field order, scalar
encoding, domain separation or either semantic digest drifts on only one side.
Journal,
artifact and result tables reject every UPDATE or DELETE with SQLSTATE `23514`;
tests prove idempotent readback creates no duplicates and caller rollback leaves
no artifact residue. All 16 embedded package artifacts are now separately
decoded with strict unpadded base64url round-trip, hashed from exact decoded
bytes, checked against both the package digest field and redundant flat
projection digest, then stored immutably. Each
committed import therefore creates exactly 18 artifact rows. The anchor
checkpoint now has an explicit `anchor_checkpoint_sha256` projection member in
addition to the verified next-checkpoint identity.
The verified database projection and checkpoint also bind the witness set,
floor digest, bundle floor/digest, rotation sequence/digest, revocation
sequence/digest and canonical cumulative revoked-target set. Projection build
reparses the package StateV5 and checkpoint instead of trusting caller-mutated
`VerifiedCoreV1` fields. SQL repeats monotonicity and cumulative-set containment
under the checkpoint row lock. A committed rotation/revocation advance is
followed by zero-effect `23514` negatives for witness replacement, bundle,
rotation and revocation rollback, same-sequence digest fork and cumulative
revocation omission. The checkpoint also pins the exact current StateV5
artifact digest. Each next package must name that digest as its previous state;
neither a current nor any historical checkpoint/StateV5 digest may be reused.
Indexed history checks include the bootstrap checkpoint and genesis floor state,
and consistent package/projection mutation tests prove rollback attempts leave
no durable side effect.

The isolated database now creates one immutable `PREVERIFIED` external receipt
projection per committed package. Its deterministic UUID is retained in the
immutable import result and returned unchanged by idempotent readback. The row
binds package, independence bundle, Stage 1, Egress Network, anchor checkpoint,
policy and validity. Tests prove rollback and lock losers create no projection,
serialized success creates exactly one, and UPDATE/DELETE is rejected. Linking
this candidate row is now exercised through the controlled activation-fence
adapter described below; production receipt-schema wiring remains pending.

The transaction now also locks an isolated, activation-fence-shaped shared
trust singleton before the import checkpoint and advances both generations in
the same commit. Before the adapter is installed, first import advances each
exactly once; idempotent readback,
same-ID lock loss and caller rollback advance neither; serialized success
advances both once. This proves the import-side lock order without claiming that
the existing activation-fence guard has authorized the importer. The controlled
cross-candidate adapter now proves that guard path separately below.
The reverse ordering test holds the shared fence from an independent backend,
sends an asynchronous import from another backend, proves the holder appears in
`pg_blocking_pids`, and proves the contender has acquired no relation lock on
the import checkpoint while fence-blocked. After release it advances both
generations exactly once. No sleep is used as lock evidence.

The candidate now has a least-privilege readback function and role contract.
The dedicated importer role receives only database CONNECT, candidate-schema
USAGE, and EXECUTE on the import and readback functions; it has no direct table
privilege. API, Worker, Watcher, Migrator and PUBLIC receive no protected schema
or function capability. Database provisioning revokes PUBLIC CONNECT and
TEMPORARY before the candidate fingerprint is captured. Every protected
`SECURITY DEFINER` routine and relation is owned by a dedicated
`NOLOGIN/NOSUPERUSER/NOBYPASSRLS` role rather than `postgres`; the role contract
enumerates the whole schema, ownership, routine configuration, membership
edges, database ACLs, relations, sequences and effective execution rights. A real `SET ROLE` call proves deterministic readback
works through `SECURITY DEFINER` and always returns `result_authorized=false`.

The runner now applies the exact historical Schema54 migrations in one
PostgreSQL container with one explicit test-owned data volume. It builds an
immutable Core template, runs concurrency and unknown-commit in independent
random database clones, runs the intentionally stateful projection/checkpoint/
authority/restore/role chain in its own clone, then builds a short-lived
activation template and runs integration, concurrency and revocation in three
more independent clones. Every clone carries the exact run ID in its database
name and COMMENT and is verified, quiesced and dropped in `finally`; no test
case needs another PostgreSQL container. The runner loads the existing
activation-fence candidate and installs a controlled adapter. Import locks the
real activation trust fence.
Advancement occurs only through an immutable import event whose nested trigger
satisfies the existing guard's `pg_trigger_depth=2` rule; direct fence UPDATE is
still rejected with `42501`. A committed import advances the real fence and
import checkpoint once while leaving the isolated fallback fence unchanged.
The runner first executes the existing activation-fence contract to create its
validated settlement fixture. An independent backend then calls the real
`settle_v1` idempotent readback and the real `outbound_admit_v1` sender gate in
one transaction. Both cross `FOR SHARE` on that real fence while an
asynchronous import runs. The settlement result is a replay and the outbound
result is explicitly unauthorized because the fixture effect is contained.
The test proves the importer is blocked by that backend before acquiring any
checkpoint relation lock and before writing durable state; after release it
commits once, advances the real fence once, and leaves the isolated fallback
unchanged. Rolling back the holder also leaves no new denial record. This proves
shared-fence ordering through the existing candidate settlement and sender-gate
functions; production wiring remains pending.
The controlled adapter maps a newly added, StateV5-valid `VERIFIER_BUILD`
revocation digest to every activation receipt carrying that exact build, then
calls the existing `invalidate_v1` protocol before import returns. Its
integration contract starts from an existing contained settlement effect,
imports the receipt's verifier-build revocation, proves the unified invalidation
examines and classifies that effect under the same exclusive fence, then proves
the import advances the fence once more and commits its checkpoint atomically.
Other new StateV5 revocation target kinds fail with `23514` until a reviewed
mapping exists; they cannot silently commit through this adapter.
Adapter installation is one transaction and audits pre-existing receipts while
holding the production lock order. A `BEFORE INSERT` admission trigger makes
receipt creation share-lock the activation fence and reject any build already
present in the cumulative revocation set. Thus insert-first ordering is later
contained by the revocation scan, while revocation-first ordering makes the
insert wait and then fail with `23514`; direct and two-backend concurrency
contracts exercise both outcomes.
A separate restore preflight takes the independently held witness-set, epoch
and checkpoint digest, locks the database checkpoint `FOR SHARE`, and returns
only `MATCH`. Database-behind-anchor, anchor-behind-database, same-epoch fork
and witness-set mismatch all fail without changing checkpoint, journal or
fence state. The routine remains unavailable to PUBLIC and every candidate
runtime/importer role.
The SQL boundary also owns an immutable authority singleton for the exact
verification policy, database target, importer build and verifier build pins.
Every import compares its flat projection with that row while holding the
checkpoint transaction. Wrong target/build/policy inputs and authority-row
mutation all return `23514` with zero checkpoint, journal or fence change; no
candidate runtime role receives direct access to the authority row.
Run its one-fixture contract with:

```powershell
pwsh -NoProfile -File tests/candidates/finality_protected_import/run_database.ps1
```

It composes the real stage chain into the isolated core protected verifier and
exercises PostgreSQL nonce consumption, checkpoint/fence advancement and an
external-receipt projection only inside disposable candidate schemas. It does
not activate a production importer or authorize settlement.

Run with:

```powershell
pwsh -NoProfile -File tests/candidates/finality_protected_import/run.ps1
```

The runner uses the repository Docker test lifecycle and pinned Go image. It
must remove every exact-run-labeled resource before returning.

Required status remains:

```text
H1_PRODUCTION_IMPORT_AUTHORITY=ABSENT
H1_STATUS=OPEN
SCHEMA_MAX=54
```
