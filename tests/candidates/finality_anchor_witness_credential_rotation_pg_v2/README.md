# Finality Anchor Witness Credential Rotation PG V2 candidate

This directory is an isolated, non-production proof for one protected client
credential rotation. It is not a migration and is not connected to Workflow or
payment authority.

The candidate preserves old credential generations and endpoint manifests as
immutable historical facts. A successful rotation executes atomically:

1. lock the current principal policy root;
2. lock and compare the old endpoint manifest and CA generation;
3. reject the operation while any fence for the principal is `ARMED`;
4. insert a new canonical endpoint manifest;
5. advance `current_policy_revision` exactly once and point the root at it;
6. verify that new root through an intent-owner `SECURITY DEFINER` helper;
7. lock the current client mapping, insert a never-reused credential generation,
   and switch the mapping through a guarded trigger;
8. synchronously commit before returning success.

The Go boundary rebuilds the endpoint manifest with
`finalityanchorwitnessintentv2`, parses every X.509 certificate, recomputes the
leaf `RawSubjectPublicKeyInfo` SHA-256, clones certificate bytes defensively,
and treats every post-COMMIT error as outcome unknown. Construction now also
requires a protected `CredentialProvisionerV2`. Before opening the database
transaction, the Store acquires a bounded lease for the exact locator,
principal, mapping generation and client SPKI, compares the signer's encoded
public key to the certificate leaf, and verifies a fresh private-key signature
challenge. The lease remains held through the synchronous rotation COMMIT and
is released with a detached bounded cleanup context. A missing, mismatched,
typed-nil, panicking, or non-signing provider cannot advance the mapping.

The rotator login has `EXECUTE` only on the single wrapper and has no direct
table DML, helper execution, role membership, or database `TEMP` privilege.
Cross-schema writes remain split between the existing no-login intent and
dispatch owners.

The companion `finalityanchorwitnesscredentialrotationapprovalv2` package now
binds the actor and complete canonical rotation document to two independent
Ed25519 approvals (`security` and `operations`). Approval roles cannot be
swapped, the keys must be distinct, and the sealed approved value is
non-serializable and redacted from logs. It intentionally cannot call the
rotation Store: the next adapter must persist this approval, its immutable
audit record, and the rotation outcome in the same protected transaction.
The non-authorizing `RotationFieldsV2` payload lives in the database-free
`finalityanchorwitnesscredentialrotationv2` package; the PG package retains a
type alias for source compatibility. This dependency direction allows the
future approved-only PG adapter to bind the sealed verifier without an import
cycle or a publicly constructible "approved" DTO. A repository-wide AST
contract keeps this payload package at exactly one seven-field exported struct,
zero functions or methods, one dependency, and three explicitly allowed
production consumers.
`ApprovedStoreV2` now provides that unique Go factory shape: it retains the
verifier and underlying HSM-backed Store privately, exposes only
`RotateApproved`, revalidates the sealed command, and binds the eight audit
fields to a dedicated 24-argument approved SQL ABI. The candidate SQL function
now recomputes the command-domain digest, compares every rotation scalar and
certificate DER, performs the rotation, and inserts an immutable outcome audit
in the same transaction. In addition, two separate LOGIN capabilities now
persist immutable SECURITY and OPERATIONS attestations. The rotator cannot
create either attestation and the approved entry locks and exact-joins both
rows before it may rotate. PostgreSQL does not itself verify Ed25519; each
approver service remains responsible for authenticating its signer and only
registering a locally verified command. The real approved-call E2E and ACL cutover are now
covered: the runtime cannot execute the legacy 16-argument entry. This still
does not make arbitrary possession of the rotator database login an approval;
PostgreSQL binds but does not cryptographically verify the supplied Ed25519
signatures. Production therefore needs two independently authorized durable
approval attestations that this transaction exact-joins and consumes.
The reusable Go `ApprovalRegistrarV2` now replaces direct SQL in the real E2E:
each role-bound registrar accepts only its independently sealed and verified
single-role attestation, revalidates its canonical view and role signature, and maps
ambiguous registration transport failures to commit-unknown so recovery can
only retry the same immutable attestation.
The real PostgreSQL evidence also sends an explicit registration transaction
through a one-shot wire proxy that observes a successful upstream `COMMIT` and
suppresses its acknowledgement. The first registrar call returns
`ErrCommitUnknownV2`; an exact direct retry succeeds and the protected table
still contains exactly one `SECURITY` attestation and no cross-role row.
The symmetric deferred-constraint case proves a COMMIT-time rollback whose
`ErrorResponse` and idle acknowledgement are both suppressed: no row is
present after the unknown result, and the same immutable attestation can then
be registered exactly once through the direct registrar.
An independent one-shot proxy repeats the durable-COMMIT acknowledgement-loss
proof through the `OPERATIONS` registrar, including an exact retry and a
negative assertion that no `SECURITY` row was synthesized for that command.
The operations role also has the symmetric deferred-COMMIT rollback evidence:
the suppressed rollback resolves `MISSING`, an exact retry creates one
`OPERATIONS` row, and no `SECURITY` row appears.
Registration and resolution now share a domain-separated transaction-level
advisory barrier over `(approval_role, command_sha256)`. The role-bound
`ResolveV2` therefore returns `EXACT` after the suppressed durable COMMIT and
`MISSING` after the suppressed deferred rollback only after the older
transaction has reached a terminal database outcome; it never treats an
unlocked missing-row observation as rollback proof.
Two real concurrent PostgreSQL branches additionally hold an uncommitted
registration and prove via `pg_blocking_pids` that the resolver is waiting on
that exact backend. Releasing the holder with COMMIT yields `EXACT`; releasing
it with ROLLBACK yields `MISSING`.
Both registrar paths explicitly set transaction-local
`synchronous_commit=on`, `statement_timeout=8s`, and `lock_timeout=4s` before
calling SQL. The protected register/resolve helpers re-check those settings, so
a role login cannot bypass the registrar with weakened session defaults.

Run:

```powershell
$env:W2CPAY_RUN_FINALITY_ANCHOR_WITNESS_CREDENTIAL_ROTATION_PG_V2_CANDIDATE = `
  'I_UNDERSTAND_THIS_CREATES_AND_DESTROYS_ONE_DISPOSABLE_WITNESS_CREDENTIAL_ROTATION_PG16_FIXTURE'
pwsh -NoProfile -File tests/candidates/finality_anchor_witness_credential_rotation_pg_v2/run.ps1
```

`W2CPAY_WITNESS_CREDENTIAL_ROTATION_PG_V2_MODULE_CACHE_SEED` is an explicit
local diagnostic option only. The default runner creates a fresh labeled module
cache, downloads and verifies modules, and does not depend on a host cache.

## Evidence currently covered

- PostgreSQL 16 DDL and PL/pgSQL execution;
- owner, fixed `search_path`, role membership, PUBLIC/runtime ACL contracts;
- canonical manifest and X.509 leaf SPKI validation;
- real private-key possession proof through the protected provisioner before
  any rotation SQL, with mismatch and provider failure negatives;
- real rotator-login success with synchronous commit;
- a real fenced-dispatcher transaction holding the exact `ARMED` endpoint
  blocks the rotator backend, with `pg_blocking_pids` proving the exact blocker;
- after the endpoint transaction releases, the still-`ARMED` fence rejects
  rotation with `P2103` and no policy or credential generation advances;
- atomic root revision, endpoint pointer, credential generation, and mapping;
- permanent retention of old manifest and credential generation;
- old-revision replay fails closed;
- direct runtime mapping DML returns SQLSTATE `42501`;
- every approved rotation dynamically revalidates rotator/owner role
  attributes, membership, cross-schema `USAGE`, and the exact function
  allowlist; real privilege-drift negatives leave policy revision and mapping
  generation unchanged;
- Go race test and atomic statement coverage at or above 80%;
- exact-run-label Docker cleanup with residue zero.
- dual independent approval verification with race testing and atomic statement
  coverage at or above 80%.
- both approval services dynamically reject role-attribute, membership,
  cross-schema, and extra-function privilege drift before persisting either
  attestation;
- both role-bound registrars exact-replay the same sealed attestation without
  increasing the durable cardinality beyond one SECURITY and one OPERATIONS
  row;
- real approved-only rotation, durable dual-role attestations, immutable audit,
  exact replay, cross-role `42501` negatives, and a `42501` negative proving
  the runtime cannot call the legacy unapproved entry.
- the Go package exports no unapproved Store constructor or `Rotate` method;
  only `NewApproved` plus `RotateApproved` can reach the rotation transaction.
- an isolated authenticated-writer core accepts only a live server-side
  `AdminRequestPrincipal` with platform `setting.write`, then seals the exact
  command digest, actor/session, STEP_UP proof and browser-binding hashes,
  idempotency hash, request digest, client IP, reason, request ID, and user
  agent for a trusted transactional adapter; it has race and atomic coverage
  gates and exposes no plain-fields Store entry.
- `finalityanchorwitnesscredentialrotationwriterpgv2` is now the sole
  production-shaped consumer of that sealed writer command. It locks and
  reloads both durable approval rows, independently re-verifies both Ed25519
  signatures, proves the new private key, then calls one Schema54 overlay that
  consumes STEP_UP, rechecks platform `setting.write`, rotates, and appends
  Audit evidence in one transaction. Its race gate and atomic coverage are
  >=80%.
- an AST call-graph contract now pins that adapter to one authorization view,
  one transaction begin/configuration, one approved-command load, one dual
  signature verification, one credential acquisition/proof, one rotation SQL
  call, and one commit in that exact order. The execution method may not add a
  `for`, `range`, or goroutine retry path.
- a separate lifecycle runner installs exact migrations 000001..000054 plus
  the isolated Witness candidates in PostgreSQL 16 and proves owner/runtime
  ACL and SQL call order with residue zero:
- `finalityanchorwitnesscredentialrotationhttpv2` now provides the isolated
  browser transport boundary. It accepts only `command_id`,
  `command_sha256`, and `reason`; hashes the STEP_UP proof, independent browser
  binding, idempotency carrier, and exact raw body before calling the sealed
  writer; rejects duplicate/unknown JSON fields, `null`, encoding/trailer
  ambiguity, non-exact path/query, and secret-bearing user agents; and returns
  only rotation outcome metadata. Its race tests are part of the Schema54
  runner.
- `RegisterAdminWitnessCredentialRoutes` freezes exactly one authenticated
  POST route and injects only the trusted-proxy-normalized client IP before the
  HTTP boundary. Other methods are not registered. This is a route adapter,
  not runtime activation: `cmd/api/main.go` intentionally does not construct
  or mount it until a production HSM provisioner, approval-key source, and
  dedicated writer pool are configured.
- a repository-wide route AST contract fixes the three POST arguments to the
  exact path, authentication middleware, and tenant-write adapter, rejects
  alternate HTTP method registration, and requires zero production calls to
  `RegisterAdminWitnessCredentialRoutes` until that trusted assembly exists.
- the writer core also fixes `ReleaseSchemaMax=54` and scans every non-test
  production `.go` and `.sql` file. Only the five isolated credential-rotation
  packages and the two exact, still-unmounted `cmd/api` policy/route files may
  mention the rotation route, candidate schemas, protected SQL ABI, or
  provisioner/lease execution capabilities. Copying those authorities into
  another internal package, command, migration, or payment path fails the
  contract; the whole `cmd/api` directory is deliberately not allowlisted.

```powershell
$env:W2CPAY_RUN_FINALITY_ANCHOR_WITNESS_CREDENTIAL_ROTATION_WRITER_SCHEMA54_CANDIDATE = `
  'I_UNDERSTAND_THIS_CREATES_AND_DESTROYS_ONE_DISPOSABLE_SCHEMA54_WRITER_FIXTURE'
pwsh -NoProfile -File tests/candidates/finality_anchor_witness_credential_rotation_pg_v2/writer_schema54_run.ps1
```

## Production STOPs

The writer core, PostgreSQL adapter, and HTTP adapter contracts enumerate the
complete exported function, method, type, alias, constant, variable, struct
field, and interface-method surface. Alternate constructors, raw Store/pool/tx
accessors, approval shortcuts, signer/provisioner/lease accessors, or a second
execution entry therefore require an explicit security-contract change instead
of silently bypassing the frozen authorization and one-shot call graph.

This candidate does **not** close H1. Production still requires:

- production runtime assembly of the validated HTTP/route boundary with a
  dedicated writer-role pool, immutable dual-approval public-key source, and
  HSM provisioner; real Schema54 STEP_UP success is covered below the HTTP
  layer, but HTTP-to-database replay and COMMIT-acknowledgement-loss evidence
  remains absent;
- production HSM implementation of the now-required provisioner contract,
  exclusive capability ownership, hardware-backed revocation, and operational
  audit evidence (the runner uses an in-memory test signer);
- protected server-CA rotation and all policy/resource writers using compatible
  root/resource lock order and ACTIVE-fence guards;
- HA/split-brain fencing, backup/restore high-water reconciliation, and
  fail-closed re-enable;
- production migrations, operational rollback/runbooks, observability, and
  Workflow/payment wiring.

Therefore the runner intentionally prints
`H1_CREDENTIAL_ROTATION_WRITER=ABSENT` and `H1_STATUS=OPEN`.
