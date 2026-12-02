# Finality-anchor Witness restore/re-enable V2

This directory freezes the production restore gate before an implementation is
allowed to mutate runtime bindings. It remains deliberately non-authorizing.
The next implementation boundary is frozen separately in
`CONTROLLER_VERIFIER_CONTRACT.md`: it removes direct raw-manifest authority and
requires a protected current-key verifier transaction.

The pure comparator package
`internal/finalityanchorwitnessrestorev2` now implements the canonical sealed
reconciliation manifest, strict JSON parsing, defensive copies, SHA-256 binding,
signed-bigint-compatible generations/timestamps, evidence-horizon checks, and
an Ed25519 controller-attestation envelope that binds the exact canonical
manifest, controller key ID, verification time, and validity horizon. The
public key still has to come from a protected external controller binding;
caller-supplied keys and syntax validation do not enable a runtime.
`ControllerVerifierV2` now freezes the in-process transaction callback boundary:
the selector is derived only from signed evidence, the Store supplies the
locked current key generation and database verification time, callback
cardinality/lifetime violations fail as commit-unknown, and only an exact
known-commit verified result is returned. The isolated package
`internal/finalityanchorwitnessrestorecontrollerpgv2` now implements the
transactional Go adapter shape and fixed SQL ABI, including detached rollback,
locked key/time loading, exact attestation/manifest persistence, and
commit-unknown classification. A repository-wide AST contract now freezes its
two constructors, three authority methods, exact callback/transaction call
shape, fixed SQL argument ABI, no-retry/no-goroutine rule, and zero production
consumers; this is an isolation proof for the candidate, not production wiring.
The pure restore core now has a separate repository-wide AST contract freezing
the verifier callback gate, read-only resolver order, production import set,
and the four explicitly allowed production consumer packages.
That contract now also fixes the complete exported declaration surface and
every exact public signature: manifest and attestation constructors/parsers,
sealed snapshot methods, verifier/resolver methods, status constants, public
comparator fields, and both Store interfaces. Adding an alternate verifier,
caller-selected controller key or clock, raw enable handle, callback, alias,
or mutable authority accessor fails the gate.
The PostgreSQL adapter has the matching exact surface freeze for its two
constructors, three authority methods, configuration, rotation request and
outcome fields, and all signatures. It exposes no pool, transaction, SQL,
private-key, direct-enable, or second rotation authority.
The controller-verifier SQL add-on now installs
the immutable public-key generation registry, verified-reconciliation audit
rows, and the matching SECURITY DEFINER load/record functions. It revokes the
legacy controller's raw-manifest entry after the baseline state-machine
contract. A real verifier-DSN integration now provisions a test-only Ed25519
public key, verifies a dynamically signed attestation in Go, records the exact
audit row through the fixed SQL ABI, and requires the executable evidence
marker. A protected external key provisioner/rotation writer is still absent,
so it remains deliberately unwired.

`candidate.sql` now provides an isolated PostgreSQL prototype with separate
NOLOGIN owner/controller ACLs, monotonic incarnation rows, disable/reconcile/
enable entry points, exact manifest digest persistence, evidence-expiry checks,
ARMED rejection, and protected helpers that atomically toggle the two candidate
dispatch bindings plus the mapped Workflow authority binding. `contract.sql` executes the state machine through a real
controller session and rejects same-incarnation reuse. Activation triggers now
also prevent either existing owner helper from setting a binding `active=true`
unless the current restore root is exact `ENABLED` and unexpired. Evidence that
expires after activation is dynamically enforced through `FORCE ROW LEVEL
SECURITY` on all three runtime-binding tables and the shared principal
`policy_roots` authority. Current intent creation, dispatch, Workflow effect
application, credential
rotation, admission, revocation, and policy writers all depend on one of those
protected rows. This is still a non-production prototype because an external
authenticated incarnation/Witness evidence controller and startup/HSM fencing
are absent.

## Safety boundary

PostgreSQL cannot reliably detect that it was started from an old physical or
logical backup. A physical restore commonly preserves the database system
identifier, and restored rows can still say that dispatcher bindings are
active. Therefore database-local timestamps, WAL positions stored only in the
backup, leases, or `active=true` are not restore authority.

The deployment controller must fail closed before opening application or HSM
access. It supplies an externally durable, monotonic deployment incarnation and
keeps every Witness mutation runtime disabled until reconciliation commits.

The controller entry points also re-check the controller and SECURITY DEFINER
owner role attributes, bidirectional role membership, and controller TEMP
privilege on every call. It also rejects direct candidate-table privileges,
unrelated candidate-schema access, and any restore helper beyond the three
public controller entry points. The executable SQL contract deliberately drifts
roles and object privileges and proves that the restore root and runtime
bindings remain unchanged.
The real SQL negative matrix covers role attributes, owner login capability,
direct restore-table access, unrelated intent-schema access, and execution of
an owner-only restore helper.
The verifier and controller-key rotator now apply the same per-call checks to
their own narrow function allowlists; role-attribute and direct-table drift are
exercised before any reconciliation or key mutation can occur. Their shared
SECURITY DEFINER owner is also revalidated as NOLOGIN and unprivileged on every
call, including bidirectional membership drift.
The PostgreSQL contract exercises both directions: an unexpected role granted
to a runtime login, and the protected owner granted into another role.
It also exercises verifier direct-table drift and key-rotator high-role plus
membership drift independently, rather than relying only on the shared helper's
static shape.

## State machine

The protected state is monotonic for one deployment incarnation:

`DISABLED -> RECONCILING -> RECONCILED -> ENABLED`

- `DISABLED` is the only legal state after restore, clone, rewind, promotion, or
  unknown startup provenance.
- `RECONCILING` carries no dispatch authority and is safe to repeat or abandon.
- `RECONCILED` seals the exact high-water evidence but still carries no runtime
  authority.
- `ENABLED` is reached only by a separate known-commit transaction after the
  deployment controller proves the old database and old application/HSM paths
  are fenced.
- No backward transition, TTL, automatic retry-to-enabled, or reuse of an old
  incarnation is permitted. A new restore creates a strictly newer external
  incarnation and starts at `DISABLED`.

## Required reconciliation manifest

The canonical manifest must bind at least:

- immutable deployment/tenant root and strictly monotonic external incarnation;
- database cluster identity and the restored backup identity;
- current Witness authorization generation and signed policy revision/digest;
- endpoint manifest, CA generation/bundle digest, client-SPKI mapping generation
  and credential locator generation (never private-key material);
- all unresolved `RESOLVE_ONLY` intents and all `ARMED`/`CONSUMED` fence
  tombstones by canonical digest;
- authoritative admission consumption/outbox high-water and exact conflicts;
- Witness-side idempotency results for every unresolved/armed key;
- reconciliation controller identity, evidence expiry, and a content digest.

The Witness high-water must come from an authenticated external source and be
checked against the Witness at reconciliation time. A value read only from the
restored database is a comparator, never authority.

## Mandatory transaction and lock order

Every reconciliation or enable transaction uses the same stable barrier order
as intent/fence/credential writers:

1. deployment/tenant restore root;
2. runtime role binding;
3. domain-separated sorted advisory barriers;
4. principal policy root;
5. effect authorization;
6. endpoint manifest and CA material;
7. client-SPKI mapping and credential generation;
8. durable intent and admission joins;
9. dispatch fence;
10. restore incarnation row last.

The final enable DML is the authorization linearization point. It must atomically
CAS the exact `RECONCILED` manifest/incarnation, verify no unresolved conflict,
and activate only the explicitly enumerated runtime bindings. Any commit error
after COMMIT is sent is `UNKNOWN`; startup remains disabled until a fresh
read-only resolver proves the exact enabled incarnation.

## Runtime enforcement

All mutation-capable entry points must dynamically verify the current exact
`ENABLED` incarnation in their protected transaction. This includes intent
creation, fenced dispatch, credential rotation, admission consumption, policy
and revocation writers. Installation-time ACL checks or application startup
checks alone are insufficient.

The database login by itself is not wire authority. Production assembly must
also withhold HSM/signer access and reject new Dispatcher construction until the
same incarnation is enabled. Shutdown/promotion must fence old application and
signer holders, not merely close the old database primary.

## Required executable evidence

An implementation is not acceptable until one lifecycle runner proves:

1. restored `active=true` rows cannot use any mutation entry while restore state
   is absent, stale, `DISABLED`, `RECONCILING`, or `RECONCILED`;
2. exact canonical reconciliation followed by known enable commit activates
   only the intended incarnation and bindings;
3. enable COMMIT acknowledgement loss resolves committed/rolled-back outcomes
   without replaying Witness mutation;
4. stale incarnation, stale Witness generation, wrong manifest/CA/SPKI,
   unresolved `ARMED`, partial admission join, and expired evidence all reject;
5. old-primary and restored-primary concurrent attempts cannot both obtain
   Witness/HSM authority;
6. backup restore starts disabled even when every restored runtime row says
   `active=true`;
7. runtime/owner ACL drift and direct table DML fail closed;
8. race tests, atomic coverage at least 80%, bounded diagnostics, and exact
   Docker lifecycle residue zero.

The promotion-bound candidate runner now exercises item 3 at the PostgreSQL
wire boundary. A one-shot proxy observes an upstream successful COMMIT and
suppresses its acknowledgement; a fresh read-only resolver must return
`EXACT_ENABLED`. A separate deferred-constraint fixture forces PostgreSQL to
roll back while processing COMMIT, and a second proxy suppresses that rollback
response; fresh resolution must return `NOT_COMMITTED`. Neither branch retries
the enable transaction. This is commit-unknown recovery evidence only: it does
not establish an external monotonic incarnation authority or fence an old
primary/application/HSM holder.

## Explicit STOP

`H1_RESTORE_REENABLE_PROTOCOL` remains `ABSENT`. Closing it requires the
external monotonic incarnation authority, authenticated Witness reconciliation,
startup/HSM fencing, protected PostgreSQL implementation, production assembly,
and the executable failure matrix above. This document alone grants no runtime
or Workflow authority.

A repository-wide startup composition AST enforces the missing assembly as a
hard gate: promotion-enable core may be consumed only by its PostgreSQL adapter
and startup gate, while the PostgreSQL adapter and startup gate currently have
no production consumer. Enabling a command therefore requires an explicit
reviewed contract change rather than an incidental import.
The restore core now also freezes `ReleaseSchemaMax=54` and scans every
non-test production `.go` and `.sql` file. Only the exact isolated restore
controller and promotion-enable PostgreSQL adapter packages may contain the
restore schema, PG adapter imports, fixed disable/reconcile/enable functions,
or the protected restore root and runtime-binding relation names. Test and
candidate SQL fixtures remain isolated under `tests`. Thus raw SQL copying into
another internal package, migration, command, payment, HSM, or startup path
cannot silently turn the candidate state machine into production restore
authority.

`run_physical_restore.ps1` exercises a stopped physical PGDATA copy between two
separate PostgreSQL fixtures. The restored fixture starts with `--network none`,
proves that the backup inherited the dangerous `ENABLED` and active rows,
advances to a newer controller-supplied incarnation and disables all mutation
runtimes locally, and joins the isolated test network only after that commit.
This proves startup ordering, not external incarnation authenticity, old-host
fencing, or HSM revocation.
The same runner now rejects a stale-incarnation disable without partially
changing inherited active state, then proves that all three owner-helper
reactivation paths remain blocked after the disabled snapshot is networked.
It also reloads the promotion receipt inherited from the backup and proves that
the old incarnation's otherwise valid receipt cannot enable the newer disabled
incarnation or change any runtime binding.
The read-only promotion resolver independently returns `CONFLICT` for that same
historical tuple, preventing a stale exact/not-committed result from becoming
application authority.
Before the known disable commit, the runner executes the exact valid
incarnation transition and rolls the transaction back. All inherited active
rows and the old enabled root must remain intact while the cluster is still
network-isolated, proving there is no partially disabled startup state.

## Candidate evidence (2026-08-11)

The shared lifecycle runner installed the intent, dispatch, fenced-dispatch,
credential-rotation, and restore SQL candidates into one disposable PostgreSQL
16 fixture. The restore SQL contract and state machine passed, the pure restore
package passed the race detector with 85.2% atomic statement coverage after the
controller-verifier engine was added, the
credential-rotation regression retained 84.5%, and exact run-label cleanup
reported `DOCKER_RESIDUE=0` (latest run ID
`a82368ee5a6841c6b6b0c863d5a53e60`). The controller PG adapter passed its
race/API contract, and the controller key registry, fixed SQL ABI, least-
privilege verifier ACL, and legacy raw-entry revocation passed a real
PostgreSQL 16 catalog contract. The same run completed a real signed
verifier-to-PostgreSQL reconciliation and persisted one exact audit row. This
run now also uses a separate least-privilege key-rotator login to advance the
current controller key monotonically from generation 1 to 2 while the restore
root is `DISABLED`; only the new key then verifies and records reconciliation.
The rotation path now runs exclusively through `KeyRotatorV2`, which enforces
an explicit read-write transaction, synchronous commit, defensive public-key
copies, and commit-unknown classification rather than calling SQL directly.
The latest run ID is `3bcaeda8233744618a4a09ddeb794630`, with exact Docker
residue zero. A subsequent negative-evidence run proved that the old key cannot
record after pointer advancement (zero audit rows), while an attempted key
rotation after reconciliation is rejected with `P2201`; run ID
`11fdb221ad3d4d66b410a96643b29a40`, residue zero. This is controlled candidate evidence;
The adapter-only rotation regression is run
`f5a821a50f224ad1adfe31448ba9048e`, also with residue zero. The exact selector
derivation used by both first-attempt and future commit-unknown resolution was
then added and verified in run `40184276e8ef4b2090719b48d1b652be`, residue zero.
the production STOP above remains open.
Commit-unknown recovery now has a separate read-only exact resolver. It derives
the same selector from the signed attestation, reloads the immutable historical
key and audit row from the current primary, and returns only `MISSING`, `EXACT`,
`CONFLICT`, or `UNAVAILABLE`. `EXACT` independently verifies the signature and
valid-through value. The resolver never signs, writes, retries verification, or
re-enables runtime; `MISSING` is not authority to manufacture replacement
evidence.

Disable commit-unknown recovery has a separate read-only
`resolve_disabled_runtime_v2` entry. It independently joins the exact
incarnation and backup/cluster identities with all three runtime bindings and
returns only `MISSING`, `EXACT_DISABLED`, or `CONFLICT`; it cannot disable,
reconcile, or enable.

The shared credential/restore runner now also sends the real disable
transaction through a one-shot PostgreSQL wire proxy. The proxy waits for an
upstream `CommandComplete(COMMIT)` and idle `ReadyForQuery`, suppresses the
entire commit acknowledgement, and closes the client connection. The caller
must report an error and must not replay the disable. A fresh direct connection
then opens a read-only transaction and resolves the exact incarnation and
backup/cluster identities as `EXACT_DISABLED`. This proves the committed branch
of disable commit-unknown recovery; it does not prove HA durability or permit
automatic re-enable after restore.
The same runner reserves a separate incarnation for a deferred constraint
fault that fires only while PostgreSQL processes `COMMIT`. A second one-shot
proxy proves the upstream returned `ErrorResponse` and idle `ReadyForQuery`
without a `CommandComplete(COMMIT)`, suppresses that rollback acknowledgement,
and closes the connection. Fresh read-only resolution must return `CONFLICT`
for the rolled-back incarnation; it must never manufacture `EXACT_DISABLED`.
