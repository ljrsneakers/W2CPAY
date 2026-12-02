# Database bootstrap

The database boundary uses two kinds of PostgreSQL roles:

- `w2cpay_table_owner` and `w2cpay_state_owner` are `NOLOGIN` owners.
- `w2cpay_api`, `w2cpay_auth`, `w2cpay_bootstrap`, `w2cpay_watcher`,
  `w2cpay_worker`, `w2cpay_rate_ingestor`, `w2cpay_matcher`,
  `w2cpay_finality_attestor`, `w2cpay_readonly`, and `w2cpay_backup` are
  `NOLOGIN` capability roles.
- `w2cpay_*_login` roles are the only roles used in runtime connection URLs.
  Each login inherits exactly one matching capability and cannot `SET ROLE`
  into either owner.

Schema56 process-death authorization has a separate, one-shot external control
database bootstrap at `db/provision-schema56-external-authorization.sql`.
Run it only against a fresh dedicated PostgreSQL database/cluster that does not
contain `public.schema_migrations`. It creates four fixed `NOLOGIN` roles, one
control table, and one `SECURITY DEFINER` consume function; it creates no LOGIN,
password, membership, target-database migration, writer, replay, or re-admission
authority. The issuer has blind column-scoped INSERT without either consumption
column, the consumer has SELECT plus only the exact consume function, and the
auditor is read-only. The bootstrap deliberately refuses an existing namespace
or managed role, so a successful installation is not silently repaired or
re-provisioned.

Credential issuance and rotation are a separate candidate operation at
`db/provision-schema56-external-authorization-logins.sql`. It requires three
distinct 32–128 character secrets and a direct superuser connection to that
same dedicated control database:

```powershell
$env:W2CPAY_SCHEMA56_AUTHORIZATION_ISSUER_PASSWORD='...'
$env:W2CPAY_SCHEMA56_AUTHORIZATION_CONSUMER_PASSWORD='...'
$env:W2CPAY_SCHEMA56_AUTHORIZATION_AUDITOR_PASSWORD='...'
psql -X -v ON_ERROR_STOP=1 $env:W2CPAY_SCHEMA56_EXTERNAL_ADMIN_DATABASE_URL `
  -f db/provision-schema56-external-authorization-logins.sql
```

The rotation uses a session advisory lock and commits a fail-closed phase F
before installing replacement credentials: capability ACLs and all managed
memberships are removed, the owner/capabilities remain `NOLOGIN`, all three
LOGINs become `NOLOGIN` with `PASSWORD NULL`, and pre-fence direct/proxy
sessions are terminated. Phase A then restores only the fixed ACLs and three
1:1 grants (`ADMIN FALSE`, `INHERIT TRUE`, `SET FALSE`) and activates three
distinct SCRAM credentials atomically. If phase A fails, phase F stays
committed and no old credential remains usable. The LOGINs retain no direct
ACL or ownership; the owner never becomes a LOGIN. The database identities do
not establish the four human/application principal hashes stored in each
authorization row; that evidence remains the issuer's external approval-plane
responsibility. HA, backup/restore ownership, secret-file deployment, runtime
environment mapping, production external-root wiring, and activation remain
separate reviewed operations.

A package-private Schema56 runtime-root candidate now accepts three explicit
Linux owner-only regular files: the external authorization database URL, the
consumer principal SHA-256, and the external authority SHA-256. Its URL parser
requires the fixed consumer LOGIN, an explicit host/port, `sslmode=verify-full`,
an owner-only CA file, `connect_timeout=5`, and
`target_session_attrs=read-write`; it rejects reuse of the target database
endpoint, database, username, or password. Construction binds the supplied
external root identity to the authority digest, opens one consumer-only
PostgreSQL connection, and live-attests PostgreSQL 16, TLS, primary/writable
state, the dedicated database/object set, exact membership options, and zero
direct consumer ownership/ACL before exposing the existing one-shot consume
store. The pool and delegated root share one close barrier, so shutdown waits
for in-flight operations and then closes idempotently. Disposable PG16 evidence
is `tests/candidates/schema56/run_external_authorization_runtime_root.ps1`.
The low-level constructor reads no environment variables. A separate
package-private candidate mapping accepts only the three exact `_FILE`
variables and fixed `/run/secrets/schema56_external_*` paths; direct secret/DSN
variables, unknown Schema56 external variables, duplicate assignments, custom
paths, and every ambient `PG*` variable fail closed before pgx parsing. This
remains candidate composition only. A separate package-private protocol-root
adapter now accepts only one independently supplied host-controller transport,
serializes change-lease and crash-owner sessions, enforces credential fencing
before HBA closure, validates every returned evidence/receipt, releases through
a detached bounded context while admission stays closed, and permanently
refuses reuse after ambiguous or invalid controller output. The adapter contains
no SQL, HTTP, command, environment, descriptor, or activation implementation.
A migration-side runtime composition candidate now combines that protocol root
with the consumer-only authorization root. It accepts one additional canonical
owner-only manifest containing the exact selector, reuses only the five fixed
remote-controller TLS file selectors and the three fixed authorization file
selectors, binds the selector database to the target DSN, and rejects ambient
`PG*`, unknown migration selectors, custom paths, UID/permission drift and
authority/TLS splicing. Shutdown closes the authorization root before draining
the controller client. It still constructs no control plane or migration
runner and registers no target.
A separate unregistered lease-held preflight candidate now starts the exact
provider stop transition during `Prepare`, completes stopped55 bootstrap before
returning its receipt, and parks the same external lease continuation across
both dirty and clean marker callbacks. Dirty resolution cannot release the
lease; only a freshly validated durable clean56 record may release it, and the
provider's final stopped receipt must exactly match the callback receipt after
the lease closes. Cancellation, duplicate prepare, early close, invalid marker
order, receipt drift, or bounded drain failure stays fail-stopped. The control
plane now rebinds the two protected external-session capabilities from each
current phase context and compares them with the original five-session roster,
so a revoked `Prepare` capability cannot be prolonged into dirty/clean audits.
A Linux current-process lazy composer now consumes the protected migration
runtime, creates C1/C2/K only inside `Prepare`, binds the resulting canonical
five-session digest to the manifest selector, constructs the exact provider and
lease-held preflight, and runs the cooperative control-session attestor scope
around the complete destructive stop transition. Later marker callbacks use
fresh phase capabilities, and shutdown closes the held preflight, control plane,
then migration runtime in reverse order. The attestor-scope contract permits
exactly this one candidate caller. A package-private current Runner candidate
is now the sole caller of the current lazy constructor: `Runner.Open` records
an irreversible SHA-256 comparison token for its exact original database URL,
and the candidate refuses unless the runtime DSN hashes to that same token and
passes the strict target URL parser. It then invokes only the reviewed
unregistered stopped-safe descriptor, requires a validated durable clean56
record, and closes the lazy composition before returning. The source contract
keeps this Runner candidate out of the compiled registry and ordinary migration
paths. A separate Linux-only `schema56-migrate-candidate`
binary is now its sole executable caller. The binary accepts no arguments and
runs only as a non-root UID. Two exact `_FILE` selectors point only to
`/run/secrets/schema56_target_database_url` and
`/run/secrets/schema56_migration_approval`; ambient `PG*`, unknown command
selectors, duplicates and custom paths fail before opening PostgreSQL. The
owner-only approval file is byte-canonical JSON and fixes target 56, release
ceiling 54, the exact target-URL SHA-256, the reviewed migration-up SHA-256 and
the literal unregistered/fail-stopped authorization statement. The migrations
directory is compiled as `/app/migrations`. Success emits one fixed status line
and every failure is redacted. This candidate binary is not part of the normal
`migrate` CLI, and no target descriptor is registered.
Two systemd examples under `deploy/systemd` now freeze the deployment boundary
without installing it: a non-installable socket unit owns the fixed
`/run/w2cpay/schema56-control-session-attestor.sock` descriptor, and a
non-installable one-shot service runs the candidate as the dedicated non-root
`w2cpay-schema56-migrator` principal. The service exposes only the eleven exact
protected-file selectors required by the command, migration manifest, external
authorization root and remote controller TLS client; it exposes no ambient
`PG*` or ordinary application database URL. Both files are examples only and
do not enable a unit, create secrets, raise `ReleaseSchemaMax`, or register
Schema 56.
A separate package-private authenticated HTTP client candidate now fixes an
explicit-port HTTPS origin and eleven exact controller paths: ten mutation
operations plus the read-only exact-operation resolve path. It requires mutual
TLS 1.3, HTTP/1.1 ALPN, a client certificate, CA/SNI verification, an exact
server-leaf SPKI digest, and the same external-authority digest on every
response. Requests and responses carry separately verified SHA-256 bindings,
canonical bounded JSON, fixed lengths and a closed connection; redirects,
compression, session resumption, concurrent calls, unknown headers/paths and
identity/digest splicing fail closed. Its close barrier drains the single active
request. A separate package-private HTTP transport now freezes the ten
mutation/session request and response shapes plus resolve, type-domains every
binary fact record, seals each record with SHA-256, binds every response to the exact
operation/request ID/request digest, and maps authenticated controller replies
onto the protocol-root change/crash sessions. Transport ambiguity is resolved
only by a detached bounded query for that exact operation, ID and digest;
`COMMITTED` must return the exact original canonical response, while
`NOT_COMMITTED`, exhausted `PENDING`, malformed or mismatched results fail
closed. A package-private controller HTTP handler now verifies the reciprocal
TLS 1.3/client-leaf-SPKI/authority binding, exact HTTP framing, route/operation
agreement and request digest before dispatch. Its journal contract requires
atomic request binding, at-most-once execution, byte-identical committed replay
and read-only resolve; end-to-end tests cover the real client/transport/server
path and concurrent exact replay. A standalone controller-journal provisioner at
`db/provision-schema56-controller-journal.sql` now creates three fixed `NOLOGIN`
roles, one operation table and three `SECURITY DEFINER` functions in a fresh
dedicated database. The package-private fixed-SQL journal adapter commits a
full-key/raw-request `PENDING` claim before external mutation, never retries an
ambiguous pending operation, and stores the exact validated response for durable
replay. The runtime capability has function execution only, the auditor can only
resolve, and neither can access the table directly. The opt-in PG16 runner at
`tests/candidates/schema56_controller_journal/run.ps1` covers concurrent refusal,
permanent ambiguity, binding conflicts, exact bytes and replay after a physical
PostgreSQL restart. The follow-on one-shot
`db/provision-schema56-controller-session-ledger.sql` adds two owner-only tables
and nine fixed functions without creating another role or LOGIN. Its
package-private adapter persists externally supplied change/crash evidence,
enforces change -> credential fence -> admission close ordering, maintains one
active session, assigns monotonic crash epochs, permanently supersedes older
tokens, and reconstructs validated active/history snapshots after restart.
Runtime and auditor identities retain zero table DML; the auditor can only use
the exact read-only inspection functions. The same PG16 runner covers phase
refusal, concurrent single-winner acquisition, physical-restart recovery and
crash takeover. This ledger does not acquire a host lease or mutate credentials,
HBA or admission by itself. A package-private controller executor now maps all
ten mutation operations across that ledger plus one explicitly supplied host
authority. It creates session credentials only from the system CSPRNG, validates
the active token, selector and prior evidence before every host call, serializes
local operations, persists each returned fact, and permanently poisons itself
after any ambiguous host result, panic or post-host persistence failure. It never
compensates by opening admission or restoring credentials. The host interface is
a contract, not a host implementation. A package-private controller runtime now

`db/provision-schema56-controller-host-coordinator.sql` adds a separate
owner-only `host_authority_v1` fencing table and eight fixed
`SECURITY DEFINER` functions to the same independently operated PG16 controller
database. It stores one external-authority selector binding, one active change
or crash token digest, closed-admission state and a monotonic crash epoch. Normal
change release requires both credential and HBA receipt digests; fail-stop
release keeps admission closed. `host_lock_change_v1` holds the authority row
from exact token validation through the bounded host effect and receipt commit,
so crash takeover cannot cross a check/effect window. The runtime LOGIN has
function execution only and no direct table access. A package-private fixed-SQL
store and PostgreSQL-backed coordinator compose this durable state with one
caller-supplied host actuator; a new owned-process constructor uses the same
attested one-connection database pool for journal, session and host authority.
PG16/race tests cover concurrent single-winner acquisition, ordered receipts,
stale-token refusal, explicit retry after a serialization conflict, monotonic
crash takeover, physical restart and an end-to-end strict-mTLS controller
operation. A follow-on package-private local host-agent protocol now separates
that non-root controller from a root service over the fixed
`/run/w2cpay/schema56-controller-host-agent.sock` Unix socket. Both sides bind
one canonical bounded request/response to the existing selector, lease and
receipt codecs plus the exact request SHA-256. The controller accepts only a
UID-0 `SO_PEERCRED` peer; the root service accepts only one explicit non-root
controller UID, serializes irreversible effects, and never creates, unlinks or
replaces the service-manager-owned socket. The current-process seam can select
this actuator without receiving a path or privileged secret. This
privilege/protocol boundary now also has a Linux HBA effect primitive: it opens
the original and containing directory with `O_NOFOLLOW`, requires one regular
0600/0640 inode with the pinned PostgreSQL UID, writes a CSPRNG-named same-dir
file, preserves UID/GID/mode, `fsync`s file and directory, rechecks the original
inode immediately before rename, then reopens and hashes the replacement. A
separate PG16 primitive calls `pg_reload_conf()` and accepts only the exact
fresh `pg_hba_file_rules` hash bound to cluster identity, database OID/name,
HBA path, policy hash and version. A root-only protected config loader now reads
one canonical manifest, strict administrator DSN, CA, closed-HBA policy and an
exact sorted role-password directory from fixed `/run/secrets` paths. Every
file is owner-only, regular, single-link and opened with `O_NOFOLLOW`; the
credential directory is 0700 and each role file is opened relative to its
verified directory descriptor. The CA is parsed only from those protected
bytes, and the selector must match both the credential-set and HBA-policy
digests. A real PG16 credential fencer uses a fresh privileged connection and
one serializable synchronous-commit transaction to set every exact target role
to `NOLOGIN` with a fresh SCRAM verifier and terminate all target-role client
sessions; a second connection proves the exact roles, verifiers and zero live
sessions before issuing its receipt. Both old and supplied replacement
passwords therefore remain unusable while admission is closed. The PostgreSQL
HBA fencer holds its privileged connection across atomic replacement and
reload, requires the fresh full `pg_hba_file_rules` digest, and requires a
separate cooperative attestor to prove the exact five control sessions before
and after the mutation. The in-process cooperative truth source is now
implemented: it makes the two externally owned sessions self-attest through
their protected capability closures and C1/C2/K through their own reserved
connections, then rebuilds and selector-checks the canonical five-session
digest. A separate canonical request/response channel now carries only a
random request ID and selector over the fixed
`/run/w2cpay/schema56-control-session-attestor.sock` Unix socket, binds the
reply to the request SHA-256, and returns only the selector-pinned digest. The
root client requires the manifest's explicit non-root UID via `SO_PEERCRED`;
the control-plane server proves its own effective UID and accepts only UID 0.
Neither side creates or removes the service-manager-owned socket. The current
root actuator constructor composes this client with the credential and HBA
fencers. The same authenticated local protocol now carries the exact selector-
and lease-bound five-session termination roster. It retains the pinned host-
administrator connection through the abort window, then requires a separate
selector/lease-bound, idempotent local close before durable normal or fail-stop
release; a request for another lease cannot close the retained connection. A
shared package-private Unix service lifecycle now consumes an
already-bound listener, admits at most eight connections, tracks and closes
active streams during bounded shutdown, waits for handlers, fail-stops a
handler panic, and calls `SetUnlinkOnClose(false)` so listener shutdown cannot
delete the service-manager-owned socket. Linux constructors bind that lifecycle
to both the root host-agent and control-session attestor with their reciprocal
UID checks. A narrow candidate root-host command now claims exactly systemd FD
3 only when `LISTEN_PID`, `LISTEN_FDS=1` and
`LISTEN_FDNAMES=schema56-host-agent` match; it requires the fixed root-owned
0660 socket inode, accepts no arguments, consumes the activation environment,
redacts every runtime error and drains on SIGINT/SIGTERM. Example-only systemd
socket/service files leave installation disabled and require the example
`w2cpay-schema56-controller` group to contain the controller account whose UID
equals the manifest's `controller_uid`. A package-private non-root counterpart
now claims exactly one `schema56-control-session-attestor` systemd FD at the
fixed socket, requires a current-UID-owned 0600 single-link stream inode, and
wraps service start/drain inside a method on the exact five-session control
plane. The scope cannot outlive that plane and contains operation panic/error.
It remains deliberately uncalled: no non-test path constructs the Schema56
control plane, no migration descriptor invokes the scope, and no attestor
service unit exists. Binary installation, deployed secrets, unit enablement and
real two-process restart acceptance therefore remain absent.

A package-private controller runtime now
composes the PostgreSQL journal, session adapter, executor and HTTP handler
behind a caller-supplied listener. It fixes mutual TLS 1.3, exact client-leaf
SPKI, server certificate/SNI, HTTP/1.1-only ALPN, bounded HTTP deadlines,
one-shot serving and graceful handler drain; it does not resolve an address,
open the database, read configuration or create a background goroutine. A
separate package-private lifecycle bridge adapts one identity-pinned external
root's synchronous change/crash callbacks to the controller's multi-request
sessions. It keeps the exact callback and process-local lease lifetime open,
serializes change versus crash ownership, refuses change release before both
credential and HBA stages, and permanently poisons after callback, mutation or
release ambiguity. The bridge delegates every host effect to the supplied root;
it is not a concrete host implementation. A follow-on package-private host-root
sequencing candidate pins one pointer-backed external coordinator identity,
validates its change/crash leases and every returned fact, requires credential
then HBA completion, releases only through a bounded detached
closed-admission operation, and fail-stops invalid, incomplete, panicking or
ambiguous outcomes. It contains no local lease, SQL, HTTP, command, HBA writer,
reload implementation, secret reader, descriptor or activation authority. A
strict package-private remote-coordinator adapter now binds the existing
identity-pinned HTTP transport to that host-root boundary. It strips the
transport-owned lease lifetime before handing evidence to the host root,
restores the remote lifetime only for authenticated mutations, permits one
local active lease, and maps both fail-stop and normal completion to the
protocol's remotely journaled one-way release that retains closed admission.
The independently operated remote endpoint still owns the actual distributed
lease, durable crash epoch, credential rotation, HBA mutation/reload, and
fail-stop enforcement; this adapter is not that backend. A
separate package-private composition candidate now constructs the exact chain
`coordinator -> host root -> root-host bridge -> executor -> strict-mTLS
runtime` under one derived process lifetime. Shutdown first refuses and drains
HTTP work, then proves the bridge owns no callback, and only then cancels that
lifetime; the caller continues to own the database, listener and coordinator.
An additional Linux-only package-private process-config loader accepts eight
explicit files for the canonical network manifest, controller database URL and
CA, server certificate/key, client CA/leaf-SPKI pin, and external-authority
digest. Every input must be an absolute clean `0600` regular file owned by the
expected UID with one hard link; it is opened with `O_NOFOLLOW` and rechecked on
the same descriptor. The manifest is byte-canonical JSON, wildcard listen
addresses are refused, TLS material is parsed immediately, and the fixed
controller runtime LOGIN DSN requires `verify-full`, an explicit CA,
`connect_timeout=5`, `target_session_attrs=read-write`, and TLS 1.3. A separate
package-private environment adapter maps exactly eight public selectors to
compiled `/run/secrets` paths, rejects ambient `PG*` variables and unknown
controller variables, and never accepts secret material or a DSN from the
environment. A controller database opener now owns one connection and refuses
unless the live peer is PG16 over TLS 1.3 on a writable primary, the fixed LOGIN
has no elevated attributes, inherits exactly the NOLOGIN runtime role without
ADMIN/SET, owns no object or direct ACL, can execute all twelve controller
functions, and cannot directly access any of the three controller tables. These
candidates remain package-private. A Linux current-process seam now derives the
non-root effective UID, loads only those eight fixed secret paths, proves and
owns the database, binds the manifest's exact literal TCP address, and composes
the host-root runtime. Construction failure closes resources in reverse order;
shutdown drains HTTP/bridge ownership before closing the listener and finally
the database. A second Linux-only remote-client config loader accepts five
additional owner-only files: a byte-canonical HTTPS endpoint/server-name
manifest, server CA, client certificate/key, and server leaf-SPKI pin. Its
environment mapper accepts only five compiled `/run/secrets` selectors and
coexists with the original eight without allowing any duplicate path. A new
owned remote-process seam constructs `client -> transport -> remote
coordinator -> controller process`; shutdown drains the inbound controller
before closing the outbound client, and construction failure closes in reverse
order. The no-argument Linux supervisor owns this complete client-side chain.
PG16/race evidence exercises the two-hop path from an external client through
the controller to a reciprocal-mTLS remote endpoint. Strict no-argument,
non-root candidate commands now expose both this controller chain and the
remote host-coordinator chain backed by the fixed local root host-agent socket.
Their example-only systemd units use fixed `/run/secrets` selectors and are not
installed or enabled. Neither command is a registered migration entry point.
The controller-journal PG16 runner now additionally builds and starts the real
`schema56-controller-candidate` binary as UID 65532 in its own read-only
container. A separate root-only fixture writes the exact thirteen `0600`
controller and remote-client files to a disposable Secret volume, changes
ownership only after fixing each mode, and then releases a readiness marker.
The candidate must live-attest the independently running PG16 TLS/ACL surface,
bind its exact container address, complete a reciprocal client-certificate
TLS 1.3/HTTP/1.1 handshake, and drain to exit status zero on `SIGTERM`. The
fixture contains no target migration descriptor or production Secret and is
destroyed by the exact-label test lifecycle. This proves the controller command
as an independent process. The same runner now also starts the real root
`schema56-host-agent-candidate` from an inherited FD 3 listener at the fixed
root-owned `0660` Unix socket and the real UID 65532
`schema56-host-coordinator-candidate` in a second read-only container. A
root-only test writer supplies the agent's exact protected manifest, CA, HBA
policy and credential directory. A UID 65532 probe requires the server peer to
be UID 0, while the root server accepts that exact client UID and returns a
bound refusal for a deliberately mismatched lease/selector request before any
credential or HBA effect can run. The coordinator independently attests the
PG16 controller surface, completes reciprocal TLS 1.3/HTTP/1.1 client-certificate
readiness, and both processes drain to exit status zero on `SIGTERM`. This proves
the coordinator/root-agent deployment boundary as independent processes; it
does not yet prove a simultaneously running controller and coordinator in the
final production topology. The runner additionally starts the real UID 65532
`schema56-migrate-candidate` with a byte-canonical approval, its exact two
compiled command `_FILE` selectors, the reviewed `/app/migrations` tree and a
TLS-verified PG16 target URL. The URL uses the one-connection least-privilege
controller runtime LOGIN, so the command can authenticate but cannot create
migration metadata. Because the remaining nine runtime/controller Secret
selectors are deliberately absent, the binary must emit only its fixed redacted
refusal, never emit `CLEAN56`, and leave `public.schema_migrations` absent. This
proves protected-input and zero-write failure wiring for the actual migrator
binary. A second isolated `w2cpay_fence` probe database begins with only a
`55/false` marker. The actual binary then loads all eleven compiled Secret
selectors: command approval/target URL, migration manifest, three external
authorization inputs, and five remote-controller mTLS inputs. Those files are
owner-only and internally consistent, but their authorization database endpoint
is deliberately unreachable. The command must therefore fail before claiming
the attestor socket or executing the Schema56 SQL, while the probe remains
exactly `55/false` with zero application schemas. This proves the complete
protected-input construction boundary. The same runner then creates a second,
independent PostgreSQL 16 cluster with its own data volume, TLS 1.3 certificate,
external-authorization schema and three rotated SCRAM LOGINs. A second set of
the eleven protected files points the actual migrator at that cluster through
the consumer-only LOGIN. PostgreSQL connection logging must prove that exact
consumer reached the independent database over TLS 1.3; the runtime's compiled
attestation query then proves the database, role graph, function and ACL shape.
The migration-runtime environment parser accepts the command's two exact,
compiled `_FILE` selectors as co-resident inputs; it still rejects duplicate,
wrong-path or unknown `W2CPAY_SCHEMA56_MIGRATION_*` selectors. This avoids the
former self-refusal where the command's own required selectors prevented its
runtime from being constructed.
The Docker command gate also recreates the migration service manager boundary
with an actual UID 65532 process, a fixed owner-only `0600`
`/run/w2cpay/schema56-control-session-attestor.sock`, inherited FD 3 and the
exact `schema56-control-session-attestor` descriptor name. The current claimant
must consume all three `LISTEN_*` variables and return the typed Unix listener.
The same lifecycle-managed runner now goes beyond the claimant-only probe. It
creates a separate labelled socket volume, starts a real UID 65532 server over
the inherited FD, acquires the production outer transaction lock and migration-
driver advisory lock against disposable PostgreSQL 16, constructs the exact
C1/C2/K control plane, and derives the selector digest from a fresh five-session
snapshot. A separate UID 0 process uses the production Linux host-agent channel
client, verifies the server's `SO_PEERCRED` UID, requests the canonical selector,
and accepts only a second fresh five-session digest. The server reciprocally
requires peer UID 0. The gate then proves that `public.schema_migrations`
remains exactly `55/false`, removes the test-only `w2cpay_owner`, and reports
zero run-owned Docker residue. This is a live root-side channel exchange, not
by itself execution of a root host-agent effect.
The runner now adds a second, mutation-enabled proof on the same disposable
PG16 target. A root-only fixture writer pins protected credential files and an
exact closed HBA policy to the selector, atomically pre-closes and reloads the
fixture HBA, and records the resulting parsed-rule digest. The actual UID 0
`schema56-host-agent-candidate` then accepts an actual UID 65532 controller
client over the production Unix channel. `FENCE_CREDENTIALS` changes two real
roles to `NOLOGIN` with new SCRAM secrets; `CLOSE_ADMISSION` atomically replaces
and reloads the exact already-closed policy while the root agent requires fresh
five-session attestations both before and after; and
`ATTEST_ROLE_PASSWORDS_NULL` opens a fresh administrator connection and proves
NULL passwords for the complete disposable role/ACL roster after the controller
has performed the test mutation. The roster uses the production-required role
names and fresh PostgreSQL OIDs, including both credential roles as direct ACL
grantees. The password-null wire request is now derived through
`schema56PostgresRoleACLFenceValidateReceipt` from a structurally complete,
test-built receipt and is consumed through `attestExactRolePasswordsNull`.
This proves validated-receipt handoff semantics and the privileged
effect/channel mechanics; it does not prove that the production PostgreSQL
role/ACL adapter issued the receipt or its upstream fence/classifier facts.
The controller probe now runs those three real effects through the production
protocol-root ordering state machine and proves exactly one normal release with
admission kept closed and zero fail-stop releases. Its lease transport is local
and deterministic for the first stage. A second generation-43 stage holds the
same live five-session scope open, rearms only the disposable roles, and sends
the same effect sequence through the actual controller and host-coordinator
mTLS processes. Both PostgreSQL journals persist the linked `ACQUIRE_CHANGE`
through `RELEASE_CHANGE` operations, both ledgers retain the non-null credential
and HBA receipts, and the coordinator returns to `IDLE_CLOSED`.
The gate proves clean `55/false`, removes all disposable roles, restores the
fixture's original HBA with the same production atomic-replace primitive, and
reports zero exact-run Docker residue.
The same managed command gate now creates one disposable process CA and one
client identity for the controller/coordinator pair instead of generating two
unrelated self-test CAs. Both actual commands load their own server leaf from
that shared chain. A separate UID 65532 verifier proves that the controller's
remote server pin is the coordinator server leaf SPKI, the coordinator's
client pin is the controller outbound client leaf SPKI, both trust the same CA,
and both bind the same external-authority digest. The PKI volume is labelled to
the test run and is removed with the rest of the fixture. The runner now also
starts an isolated coordinator PostgreSQL 16 cluster with its own exact
one-connection runtime LOGIN, then keeps fresh actual controller, coordinator
and root host-agent processes online together. Using the controller's protected
outbound identity and the production candidate HTTP client, it sends one exact
read-only resolve for an absent operation to the actual coordinator. The reply
must be `NOT_COMMITTED`, the coordinator journal must remain empty, and both
commands must drain cleanly on SIGTERM. A second UID 65532 probe uses the same
protected client path to acquire a real change lease and then sends the distinct
authenticated `FAIL_STOP_CHANGE` operation. That operation is only for an
incomplete change session: it cancels the exact root hold with admission kept
closed, commits the fail-stop request in the coordinator journal, persists the
session as `CHANGE_RELEASED`, returns the host coordinator to `IDLE_CLOSED`, and
requires both credential and HBA receipt columns to remain null. It cannot stand
in for the normal successful `RELEASE_CHANGE` path, which still requires the
complete credential/HBA/password-null receipt chain. This proves simultaneous
read-only wiring plus a minimal live mutating controller-to-coordinator
acquire/fail-stop lifecycle. The gate then composes a separate owner-only Secret
volume from the real target/authorization inputs and the controller-facing
shared-PKI inputs. A UID 65532 migration-runtime probe loads those exact fixed
paths, live-attests the independent authorization PostgreSQL over TLS 1.3,
constructs the production candidate runtime root, acquires a generation-42
change lease through the actual controller and coordinator, and deliberately
fails its incomplete callback. Both journals must contain the linked committed
acquire/fail-stop pair, both ledgers must contain two released receipt-free
sessions, and coordinator host authority must remain generation 42
`IDLE_CLOSED`. This proves migration-runtime-to-controller-to-coordinator
mutation and clean fail-stop. The separately held live five-session gate now
also proves the real credential/HBA/password-null/normal-release path through
both process journals using an exact request derived from a validated test-built
role/ACL receipt. It is not the full migration command and does not prove a
receipt issued by the production role/ACL adapter.
The deliberately minimal target has no Schema56 control-plane surface, so the
command still emits only its fixed refusal and remains exactly `55/false` with
zero application schemas. This advances the executable boundary through real
external-authorization construction without inventing a process-death request
or approval row whose exact facts do not yet exist. It does not prove a
successful clean56 command, a production-adapter-issued role/ACL receipt
entering the proven root host-agent/controller/coordinator normal-release
sequence, process-death authorization consumption, or
authorize a cutover.
The separate
`provision-schema56-controller-runtime-login.sql` script creates or
rotates exactly one fixed LOGIN. Its committed phase F revokes every managed
ACL and membership, forces `NOLOGIN`/`PASSWORD NULL`, and terminates old and
proxy sessions before phase A installs one SCRAM credential, restores only the
runtime membership with `ADMIN FALSE, INHERIT TRUE, SET FALSE`, and limits the
LOGIN to one connection. A failed phase A leaves the durable phase-F fence in
place.
The remote coordinator endpoint must still provide real cross-process/cross-node
exclusion, durable crash epochs and fail-stop recovery. The local root
candidate provides the credential and HBA primitives described above, and the
cooperative five-session channel now has a live cross-process proof. The full
root service now consumes that proof in a dedicated disposable
credential/HBA/password-null effects gate. That gate derives its request from a
fully validated test-built role/ACL receipt containing fresh live PostgreSQL
role OIDs; it does not claim production-adapter receipt issuance. It traverses
the production protocol-root normal release state machine through a local
deterministic lease session, then repeats the real effects through the actual controller/coordinator journaled
`RELEASE_CHANGE` path and audits the linked non-null receipts on both sides. A package-private Linux supervisor now
handles `SIGINT`/`SIGTERM`, parent cancellation, unexpected serve exit and a
detached bounded shutdown without allowing cancellation to skip cleanup. A
production deployment Secret manifests and orchestrator wiring remain absent.
No migration command or Schema56 descriptor is registered, and no production
cutover occurs.

All four stop-chain phases now have package-private production-source
PostgreSQL candidate adapters. The target-connection and cluster-admission
adapters derive the target identity and exact C1/C2/K executor/resolvers only
from the already-attested five-session control plane and receipt chain. The
cluster-backend-drain adapter additionally requires the live phase-scoped
outer+migration joint capability and the retained host-admin identity/digest
already bound by the validated credential/HBA receipt chain. It freshly
reattests that host admin on every read and permits exactly six retained client
backends: outer, migration, C1, C2, K, and host admin. It exposes only fixed
typed live/observe/signal operations, not the protected raw connections. The role/ACL aggregate
accepts the live phase capabilities, complete known-committed receipt chain,
and code-owned classifier receipt, then derives its fixed C2 mutation and C1/C2
truth adapters without caller SQL, graph digest, raw connection, executor, or
resolver injection. All four pin the reviewed SQL and redact driver errors.
Their destructive PG16/race gates are
`SCHEMA56_DATABASE_CONNECTION_FENCE_POSTGRES_ADAPTER_PG16_RACE_OK|1` and
`SCHEMA56_CLUSTER_ADMISSION_FENCE_POSTGRES_ADAPTER_PG16_RACE_OK|1`, and
`SCHEMA56_CLUSTER_BACKEND_DRAIN_POSTGRES_ADAPTER_PG16_RACE_OK|1`, and
`SCHEMA56_ROLE_ACL_FENCE_POSTGRES_ADAPTER_PG16_RACE_OK|1`. The role/ACL PG16
graph remains an isolated mechanics oracle; the aggregate's classifier binding
is separately unit-tested. A fixed package-private stop-chain stage source now
feeds all four candidate aggregates in receipt order without raw dependency
injection; its lifecycle-managed unit/race marker is
`SCHEMA56_POSTGRES_STOP_CHAIN_COMPOSER_UNIT_RACE_OK|1`. A second lifecycle-
managed disposable clean-v55 PG16/race gate now executes the code-owned
classifier and all four stages under one continuously pinned five-session
control plane plus a real, separately connected and freshly attested `postgres`
host-admin session, and emits
`SCHEMA56_POSTGRES_STOP_CHAIN_COMPOSER_PG16_RACE_OK|1`. That mechanics proof
uses a test-only pre-mutation selector oracle and a separate disposable
`SUPERUSER` `w2cpay_owner`, because PostgreSQL 16 does not permit the current
self-demotion mutation from an ordinary owner. It calls the candidate chain
directly with a test lease/fake root and test credential/HBA/password-null
effects; it does not prove the external credential/HBA executor, provider
serialization, runtime controller, or production root.
The fixed mutation executes `PASSWORD NULL`, but post-demotion truth uses the
public `pg_roles` view and deliberately does not claim password-null evidence;
the privileged host-agent now has a read-only candidate primitive that binds
exact `pg_authid` NULLs to the selector, role/ACL receipt digest, administrator
identity, and exact role OID/name set. Its unit and disposable PG16 tests reject
one non-null password. The peer-UID-authenticated host-agent protocol now exposes
that primitive as `ATTEST_ROLE_PASSWORDS_NULL`; its controller client accepts
only a validated role/ACL receipt, derives the exact observed OID/name roster,
and verifies a request-hash-bound attestation. The root service pins the
configured administrator and selector. The stop-chain now requires this proof
after the role/ACL receipt, and stopped-evidence v2 binds the canonical request,
attestation and `passwordNullSHA256`; the outer controller journal records the
corresponding `ATTEST_PASSWORD_NULL` operation before a successful release.
The candidate controller and host-coordinator commands instantiate the service
side of this path, but no migration command invokes the unregistered Schema56
runner. This does not register Schema56 or create a production cutover path.

Migration files use the `golang-migrate` format, but operators must use the W2C
wrapper so the approved release ceiling, direction fence, dirty-state checks
and rollback preflights cannot be bypassed:

```powershell
docker compose --env-file .env run --rm migrate up-to 54
```

Do not run the raw `migrate ... up` CLI against the canonical migration tree.
That tree can contain reviewed candidate migrations above the production
ceiling. Candidate execution requires a separately authorized, exact-target
runner and is not a production deployment command.

Before `pg_restore` into a fresh cluster, create and normalize the twelve
cluster-scoped `NOLOGIN` owner/capability roles:

```powershell
psql $env:W2CPAY_CLUSTER_ADMIN_DATABASE_URL -f db/bootstrap-cluster-roles.sql
```

The URL may target any existing database in that cluster and must have
cluster-role administration authority. This script creates no LOGIN, password,
database object grant, or ownership. Its fixed managed authorization set
contains 21 role names: two owners, ten capabilities, and the nine matching
general runtime LOGINs when they already exist. Every membership whose
granted-role or member endpoint touches that set is removed unless it is one
of the nine exact matching LOGIN mappings, the non-inheriting
`w2cpay_watcher` → `w2cpay_matcher` identity bridge, or a v25
`w2cpay_finality_attestor` grant to a purpose-specific
`w2cpay_finality_*_login`, with `ADMIN FALSE`, `INHERIT TRUE`, and
`SET FALSE`; unsafe database-specific role settings are also cleared. The
bootstrap creates no finality LOGIN. After restore and migration compatibility
checks, run
`db/provision-runtime-logins.sql` to create or normalize those nine exact
LOGIN-to-capability memberships.

Purpose-specific Finality Attestor identities have a separate, operator-invoked
path: `db/provision-finality-attestors.sql`, wrapped by
`deploy/postgres/provision-finality-attestors.sh`. It is intentionally absent
from the general provision/restore/Compose startup chain. It requires a clean
v25 database and 2–32 existing, ACTIVE Provider Groups whose group code,
configuration version, operator identity, and trust domain are independently
unique; it does not create those groups or start a process/container. See the
[Finality Attestor identity provisioning runbook](../docs/operations/finality-attestor-provisioning.md).
Its manifest is the authoritative expected `ACTIVE` identity set. Omitted
principals are terminally `REVOKED`; a later manifest cannot revive them, and
an existing `DISABLED`/`REVOKED` principal cannot be silently activated. Before
accepting secret bytes, the provisioner verifies only a direct-superuser
session and `max_prepared_transactions=0`. COPY keeps the manifest/passwords in
temporary, non-WAL tables and never writes them to an application table. Phase
F terminally revokes omitted principals, commits a cluster-wide database
`CONNECT`/touching-membership fence plus removal of the capability's runtime
schema/function grants, and then conservatively terminates the capability,
managed identities, and their complete recursive incoming-membership closure,
regardless of each edge's `INHERIT`/`SET ROLE` options. Phase Q
takes explicit role-catalog locks, commits the capability and every managed
identity as `NOLOGIN` without a password, and verifies the membership/session
barrier again. The exact capability, ownership, ACL, and cross-database verifier
runs only in Phase A after F/Q safe convergence. Phase F removes access from
every `datallowconn=true` database; Phase A restores capability `CONNECT` only
to the current W2C database, while every other connectable database including
`template1` must remain isolated. Only `datallowconn=false` is exempt. Ordinary
self-alter is contained by F/Q and does not itself block Phase A; unexpected
capability ACL, managed-LOGIN object ownership, or connection-boundary drift
can block reactivation but cannot block the connection fence. If Phase F
recorded pre-existing
connection-boundary drift,
that invocation deliberately stops before activation; review the committed
fence and rerun. Candidate capability memberships and rotated passwords become
persistent only if the final verifier succeeds in the same Phase-A transaction.
The pre-F trusted-control gate starts from the capability and managed identities,
recursively finds every session authority that can reach those seeds through
actual `INHERIT` or `SET ROLE` membership, and then follows every role that this
incoming closure can itself inherit or set. Any elevated attribute or database
owner reachable in that graph, or capability object ownership, is a
trusted-control-plane compromise: provisioning refuses it before persistent
mutation/activation and requires external isolation plus a second privileged
administrator to repair the graph, attributes, and ownership. Ordinary
`LOGIN`/`CONNECT` on a proxy does not by itself trigger this refusal; Phase F
still captures and terminates that proxy's session authorization. This path
deliberately does not use a PostgreSQL advisory lock:
serialize invocations in the deployment orchestrator, because concurrent
rotation of the same manifest is last-writer-wins. Pin the postmaster setting
in production configuration and monitor it after every restart.
Migration/provision reject a non-zero value, and the running repository checks
the 2PC setting, `session_user=current_user`, and capability membership before
every claim poll; drift returns a fatal contract error and stops the Runner.

When the local Compose PostgreSQL service is already running, the equivalent
repository helper is `make cluster-roles`.

The current migration chain is:

| Version | Purpose |
|---|---|
| `000001_bootstrap_roles` | base owner/runtime `NOLOGIN` roles; bootstrap, Auth and Rate Ingestor capabilities are added by later hardening migrations |
| `000002_core_schema` | `citext`/`pgcrypto`, application schemas, FIAT/CRYPTO pricing currencies kept separate from chain settlement assets, and core payment/infrastructure tables |
| `000003_invoice_security` | database-enforced Invoice aggregate guards and narrow state functions |
| `000004_runtime_grants` | least-privilege grants for API, Watcher, Worker, read-only, and backup capabilities |
| `000005_rbac_seed` | system RBAC matrix and the upgrade-compatible initial-Super-Admin function |
| `000006_bootstrap_principal` | dedicated bootstrap capability; removes the transitional API execute grant |
| `000007_bootstrap_invariant_hardening` | permanent initialization singleton independent of user/binding rows, plus bootstrap/role hardening |
| `000008_auth_session_functions` | database-enforced session creation, refresh rotation/reuse compromise, and session revocation functions |
| `000009_admin_login_functions` | credential-versioned administrator password lookup/failure accounting and login-success guards |
| `000010_admin_mfa_challenges` | encrypted TOTP secret constraints, MFA challenge lifecycle, one-time timestep fence, and challenge-bound session creation |
| `000011_admin_mfa_preauth_tokens` | hash-only pre-auth/binding carriers, atomic MFA completion, and a dedicated least-privilege Auth capability |
| `000012_admin_http_auth_boundary` | hash-only refresh scope resolution, replay-family compromise, and canonical browser-cookie expiries |
| `000013_admin_hash_logout_boundary` | hash-only current-session logout, idempotent terminal handling, and removal of runtime caller-scoped logout |
| `000014_initial_admin_totp_enrollment` | permanent initial-admin MFA marker plus bootstrap-only offline TOTP load/activate functions |
| `000015_admin_session_credential_version` | credential-version-bound administrator Sessions, refresh issuance guard, and API-only live access-session validation |
| `000016_admin_step_up_grants` | hash-only administrator Step-up challenges, atomic TOTP/grant completion, and owner-only one-time grant consumption |
| `000017_admin_tenant_read_boundary` | metadata-only API Key reads, removal of direct Tenant/Audit writes, and canonical API Key constraints |
| `000018_admin_tenant_create_boundary` | Step-up-bound, idempotent Admin Merchant/Store create-only functions; new resources are always DISABLED |
| `000019_admin_tenant_activation_boundary` | bigint Tenant versions, immutable command-response snapshots, complete disabled configuration replacement, and controlled activation |
| `000020_admin_api_key_lifecycle` | independent-KEK API Key create-once, immutable metadata replay, startup key-version coverage, and version-CAS revoke |
| `000021_merchant_api_authentication` | eligible-only HMAC credential lookup, PostgreSQL-authoritative API Nonce consumption, IP/timestamp/permission revalidation, and bounded Worker purge |
| `000022_payment_intents` | Tx-A/Tx-B idempotency fencing, trusted quote persistence, wallet/suffix allocation, immutable Invoice creation projection, history, and Outbox |
| `000023_payment_intent_quote_candidates` | currency-kind-neutral trusted rate observations and PostgreSQL-authoritative, one-use quote candidates consumed by PaymentIntent creation |
| `000024_trusted_rate_provider_ingestion` | registered Provider/Endpoint/Pair Config, generation-fenced polling leases, evidence provenance, fail-closed legacy revocation, and dedicated Rate Ingestor function ACL |
| `000025_tron_finality_pipeline` | fixed TRON Mainnet/USDT identity, provider-group-bound attestations, two-group quorum decisions, immutable evidence, and finality-gated transaction/allocation facts |
| `000026_tron_shadow_discovery` | owner-configured PostgreSQL scan cursor, generation/config/target-set-fenced windows, strict complete block manifests, idempotent Transfer fact ingestion, immutable discovery batches, and atomic finality-probe initialization |
| `000027_tron_dual_source_discovery` | owner-reviewed fixed A/B discovery cohort, paired lease, per-source append-only block/event witnesses, source-neutral union/dispute, historical source-drift evidence, and retained finality separation |
| `000028_finalized_payment_matcher` | dedicated DB-only Matcher capability, finalized single-event exact matching, immutable evidence digest, atomic Allocation/History/Outbox/Invoice transition, and fail-closed downgrade guard |

`000001` creates the initial cluster roles, `000006` adds the upgrade-safe
bootstrap capability, `000011` adds the dedicated Auth capability, and
`000024` adds/normalizes the dedicated Rate Ingestor capability, and
`000025` adds/normalizes the dedicated Finality Attestor capability, and
`000026` removes the remaining broad Watcher discovery reads/writes in favor
of four narrow shadow-discovery functions, and `000027` replaces those V1
entry points with paired V2 functions and append-only dual-source evidence.
`000028` adds the dedicated Matcher capability and the narrow exact-payment
transition contract;
`000002` installs `citext` and `pgcrypto`.
The supported general-runtime security-hardening path first migrates through
`000028`, then
runs `db/provision-runtime-logins.sql` as the bootstrap `postgres` account (or
another PostgreSQL superuser). The provisioner must revoke grantor-specific
role edges and repair even a managed role that was tampered into `SUPERUSER`.
It deliberately removes every membership touching the two owner roles, so a
migrator must not rely on owner-role membership for this step. Failure to hold
the required cluster authority aborts the transaction. Runtime URLs must never
use that account. Use a dedicated W2C database/cluster because PostgreSQL roles
are cluster-scoped.

Always migrate through `000028` before provisioning general runtime LOGIN principals or
starting the API. Migration `000005` contains only the upgrade-compatible
transitional grant; stopping at that version would leave the normal API
capability able to execute the bootstrap function. The current application
must not serve traffic while downgraded below `000028`. The general provisioner
does not create purpose-specific Finality Attestor LOGINs. The dedicated
provisioner can create or rotate them only when explicitly invoked against
already registered independent Provider Groups. A tested single-process
`cmd/finality-attestor`, strict configuration, and a default-disabled Compose
A/B profile now exist. The profile supplies two container slots, separately
named DSN Secret mounts, and separate outward-facing bridges; it does not
populate the secrets, create Provider Groups or LOGINs, install host destination
allowlists, or prove that the two upstream/operator/egress/secret domains are
independent. Readiness separates database claim-poll freshness from
Provider-observation freshness: an empty claim result never creates or restores
Provider health,
and a Provider failure remains unhealthy until a later failure-free
`INGESTED`/`REPLAYED` observation. With no due probe there is no independent
idle Provider health request, so a new or long-idle instance remains or becomes
not ready; this is a conservative availability limitation.

The dedicated Finality Attestor identity provisioner accepts only exact
clean-v25, clean-v26, clean-v27, or clean-v28. It still requires explicit operator execution and the
destructive SQL026 regression for the target version; it never proves that A/B
operators, credentials, egress, or upstream infrastructure are independent.

Migration `000007` makes the one-shot invariant independent of the user row:
hard-deleting the initial administrator and its role binding cannot reopen
bootstrap. Downgrading below `000007` removes that permanent singleton and is a
security-sensitive maintenance action. Together with
`db/provision-runtime-logins.sql`, it normalizes every managed owner,
capability, and LOGIN attribute, removes unexpected memberships, clears direct
LOGIN ACLs in the current database, and fails closed on ownership or
cross-database ACLs that cannot be safely repaired. The destructive
normalization fixture is `tests/sql/005_runtime_role_normalization.sql`.

Migration `000008` removes direct API writes to `auth_sessions`,
`auth_refresh_tokens`, and `auth_security_events` and introduces narrow
Session aggregate primitives. Later authentication migrations remove those
primitives from the generic API capability. Rotation is atomic; replaying a
used refresh token marks the session `COMPROMISED`, revokes the active token
family, and appends a security event. These database invariants are exercised
by `tests/sql/006_auth_session_security.sql`.
Downgrading below `000008` restores the earlier broad session-table write model
and is not a production-safe application rollback.

Migrations `000009` and `000010` add the credential-versioned administrator
password stage, TOTP challenge, replay fence, and challenge-bound Session
creation. Migration `000011` then removes these authentication entry points
from the generic API capability and grants an exact narrow-function allowlist
to `w2cpay_auth`. It stores only SHA-256 digests of the independently generated
pre-auth and client-binding carriers; both are required to load, record a
failure, or complete a challenge. Completion atomically consumes the TOTP
timestep and challenge and creates the Session. Existing pending
`ADMIN_LOGIN` challenges are invalidated on both upgrade and downgrade, so the
deployment must expect in-progress logins to restart. Downgrading below
`000011` collapses the dedicated Auth boundary back into the older API-owned
flow and is not production-safe.

Migration `000012` removes the caller-scoped refresh primitive from every
runtime role. The Auth caller submits only the presented SHA-256 token digest,
a newly generated token ID/digest, requested TTL, request IP, and user-agent
digest. PostgreSQL resolves and locks `session_id` and `family_id`, rotates the
token, and returns the user/session/family identities plus the actual refresh
expiry required for access-token and cookie issuance. The actual expiry is
clamped to the Session's absolute expiry and normalized to a UTC whole second.
The same whole-second rule is applied to both the stored and returned MFA
pre-auth expiry. Presenting a used, replaced, or revoked carrier atomically
marks its Session `COMPROMISED`, revokes every active family token, and records
a redacted security event. Upgrade and downgrade both invalidate pending
administrator-login continuations and every active Session, so stop API/Auth
traffic and expect all administrators to log in again. The v11/v12 exact
function allowlists and v12 lifecycle are exercised by
`tests/sql/009_admin_mfa_preauth_security.sql` and
`tests/sql/010_admin_http_auth_security.sql`.

Migration `000013` removes runtime execution of the caller-scoped logout
primitive. The Auth caller supplies only a presented refresh-token SHA-256
digest, request IP, and user-agent digest. PostgreSQL resolves and rechecks the
Session/Family scope under the Session-then-token lock order. A known ACTIVE,
USED, REVOKED, or EXPIRED carrier can revoke only its own Session; repeated
logout is idempotent, never becomes refresh replay compromise, and does not
amplify terminal-state events. Upgrade and downgrade again invalidate pending
administrator login continuations and active Sessions/tokens. The v13 boundary
and exact function ACL are exercised by
`tests/sql/011_admin_hash_logout_security.sql`.

Migration `000014` adds the immutable
`auth.initial_admin_mfa_enrollments` singleton and grants only
`w2cpay_bootstrap` the narrow functions that load the immutable initial
administrator target and atomically activate its first TOTP method. Activation
increments `credential_version`, fails pending login challenges, revokes active
Sessions/tokens, records security/audit evidence, and permanently closes this
enrollment path. An upgrade that discovers a previously active TOTP records an
import marker and invalidates the same login state instead of reopening
enrollment. A non-empty marker deliberately makes the `000014` down migration
fail closed. The table/function ACL, one-shot semantics, invalidation, and
concurrency boundaries are exercised by
`tests/sql/012_initial_admin_totp_enrollment_security.sql` and the corresponding
Go migration integration tests.

Migration `000015` stamps every newly created administrator Session with the
user's current `credential_version`, rejects refresh-token issuance for a stale
Session, and exposes
`auth.validate_admin_access_session(uuid, uuid)` only to `w2cpay_api`.
The validator checks the live Session, account, MFA method, lock and credential
version without granting the API principal direct access to authentication
tables or credential columns. The migration removes both table- and
column-level API `SELECT` on `auth_sessions`, `auth_refresh_tokens`, and
`auth_security_events`, and an UPDATE trigger makes the stamped Session
credential version immutable. `w2cpay_auth` deliberately cannot execute this
function: its pool remains limited to login, MFA completion, refresh, logout,
and Step-up credential operations. Existing active Sessions are revoked during the migration instead of
being silently assigned a current credential snapshot. The column/trigger
guards, direct-read denial, exact function ACL, immediate credential-version
invalidation and refresh denial are exercised by
`tests/sql/013_admin_session_credential_version_security.sql` (`SQL013`).

Migration `000016` adds an `ADMIN_STEP_UP` challenge lifecycle and a separate
`auth.admin_step_up_grants` table. Challenge, browser-binding, and proof
carriers are independent 256-bit values; only SHA-256 digests are persisted.
The challenge is bound to the live user and Session, request IP, action,
internal resource UUID, and the domain-separated digest of the final method,
route template, and raw request body. It expires within five minutes and
permits at most five TOTP attempts. Successful TOTP timestep consumption,
challenge completion, and creation of a grant that expires within two minutes
commit atomically. The runtime API/Auth roles cannot read the grant table or
execute the owner-only consumer. A high-risk business
`SECURITY DEFINER` function must consume the grant in the same transaction as
the business mutation, a fresh Merchant-scoped permission check, audit row,
and any required history/Outbox. `000018` applies this rule to Merchant/Store
create, and `000019` applies it to complete core-configuration replacement and
explicit activation; every later mutation must implement the same boundary.
The RBAC snapshot used to create the challenge is not a substitute
for authorization at consumption time. The migration also revokes API execution of the legacy manual
review resolver so an older reusable consumed challenge cannot authorize a
state change. ACLs, replay, attempt exhaustion, rollback, exact-once
consumption, stale credentials, and the disabled legacy entry point are
exercised by `tests/sql/014_admin_step_up_security.sql` (`SQL014`).

Migration `000017` closes the original broad Tenant runtime grants before any
mutation API is introduced. `w2cpay_api` loses relation- and column-level
INSERT/UPDATE/DELETE on Merchant, Store, allowed-origin, IP-rule and API-Key
tables; it also loses direct Audit INSERT and full-row API-Key SELECT. The only
remaining API-Key read capability is the metadata projection required by the
Admin Tenant reader. Secret ciphertext, nonce, hash and encryption-key version
remain unreadable to API and read-only principals. The migration preflights
existing rows, then enforces canonical 12-byte non-zero nonce, 32-byte non-zero
hash, lowercase 16-hex fingerprint, one-dimensional non-NULL arrays and
lifecycle consistency. Its down migration is intentionally security-monotonic:
it removes the new checks for schema compatibility but does not restore broad
DML, Secret reads or Audit INSERT. ACLs, runtime denials, constraints and the
unchanged Step-up registry are exercised by
`tests/sql/015_admin_tenant_read_boundary_security.sql` (`SQL015`).

Migration `000018` introduces a table-backed Step-up action registry for
`merchant.create` and `store.create`, plus owner-owned
`merchant.create_admin_merchant(...)` and `merchant.create_admin_store(...)`
functions. The API still has no direct Tenant or Audit DML. A first execution
atomically consumes the proof bound to the exact action/resource/method/route
and raw-body hash, revalidates the live Session, credential version and current
`merchant.write` or `store.write` scope, claims a SHA-256-only idempotency
receipt, creates the Merchant or Store as `DISABLED`, and appends Audit
evidence. A completed receipt with the same fingerprint returns the same
public resource; the same key with a different fingerprint conflicts. Enabled
pricing currencies of either `FIAT` or `CRYPTO` kind are accepted; pricing is
independent from the later settlement network/asset.

At schema v18 no API Key creation function is exposed. API Secret creation requires a
CSPRNG secret, external-KEK versioned AEAD storage, one-time response handling
that cannot leak through idempotency replay, and the dummy-HMAC/rotation/revoke
lifecycle; restoring direct API-Key table access would bypass those controls.
The exact function ACL, Step-up/RBAC/idempotency unique constraint and
replay/conflict paths, `DISABLED` creation, Audit evidence, FIAT/CRYPTO pricing
and continued direct-DML/Secret denials are exercised by
`tests/sql/016_admin_tenant_create_boundary_security.sql` (`SQL016`).

Migration `000019` adds bigint `version` to Merchant and Store, changes both
database status defaults to `DISABLED`, and introduces an immutable,
secret-free response snapshot for every completed administrator Tenant
command. Existing v18 create receipts are backfilled only when their exact
create grant, status/version and Audit evidence agree; otherwise the migration
fails closed. Create-v2 wrappers return that snapshot, so a later update or
activation cannot change an earlier create replay.

Four owner-owned functions implement Merchant/Store complete core
configuration replacement and explicit activation. Updates require the target
to remain `DISABLED`; activation permits only `DISABLED -> ACTIVE`. Merchant
activation is Platform-only. Store activation locks the parent before the
child and requires the parent Merchant to be `ACTIVE`. All four commands use
an exact target route scope, raw-body hash, hash-only idempotency key,
expected-version CAS, live Session/RBAC revalidation, one-time Step-up
consumption, Audit and snapshot completion in one transaction. Replays
revalidate live authorization plus the original consumed grant and return the
immutable snapshot. Enabled pricing currencies may be `FIAT` or `CRYPTO`;
these functions do not accept settlement network/asset, URLs, origins, IP
rules, Webhook, checkout or API-Key configuration.

Tenant `ACTIVE` is only an administrative lifecycle state. It is not evidence
that a Store can accept a payment; PaymentIntent admission must independently
and atomically validate credentials, pricing, wallet assignment/eligibility,
network/asset and risk policy. ACLs, malformed domains, state/version/pricing
rollback, exact Audit/snapshot evidence, immutable replay, sequential
expected-version conflict handling and the supported v19-to-v18-to-v19 loop
are exercised by
`tests/sql/017_admin_tenant_activation_boundary_security.sql` (`SQL017`).
The real two-connection same-version race belongs to the PostgreSQL/Redis HTTP
integration suite rather than this single-session psql script. That suite now
passes with two independently authenticated and stepped-up actors racing the
same Merchant `expected_version`: exactly one request succeeds and the other
returns `VERSION_CONFLICT`; it also exercises all four mutation routes,
immutable create/update replay, live-RBAC revocation and public-response
redaction.

Migration `000020` adds an issuance UUID, envelope version, lifecycle version,
and updated timestamp to API Keys, then exposes only two owner-owned commands:
create-once and version-CAS revoke. The API still cannot directly mutate the
table or read ciphertext, nonce, hash, envelope version, KEK version, or
issuance ID. Create requires active Merchant and Store parents; revoke remains
available regardless of parent status. Both commands consume an exact Step-up
grant, revalidate the live Session/RBAC scope, claim a hash-only idempotency
receipt, write Audit evidence, and capture a secret-free immutable metadata
snapshot in one transaction.

The API process generates the API Key/issuance UUIDv7 values, public key ID and
256-bit Secret, encrypts the complete Secret carrier with AES-256-GCM using an
independent external KEK keyring, and sends only the envelope to PostgreSQL.
Only a non-replayed `CREATED` result whose issuance/key/fingerprint/config
matches the current attempt may disclose the in-memory Secret. Replay never
decrypts or returns it. `merchant.required_api_key_kek_versions()` exposes
only the distinct persisted versions to the API startup preflight. `SQL018`
verifies catalog shape, ACLs, constraints, Step-up/RBAC, replay/conflict,
parent-state semantics, CAS revoke, Audit/snapshot redaction, and the supported
v20-to-v19-to-v20 cycle.

Migration `000021` connects those create-once credentials to the Merchant API
authentication boundary without restoring direct API Secret projection. The
API capability can call only
`merchant.load_api_hmac_credential(key_id, client_ip, request_timestamp)` and
`auth.consume_api_hmac_nonce(...)`; it has no relation- or column-level
`SELECT/INSERT/UPDATE/DELETE` on `auth.api_nonces`. Credential lookup uses the
database clock and returns the bound Secret envelope only when Merchant, Store,
and API Key are active, the Key is unexpired, the Store/API Key IP-policy
intersection permits the trusted client IP, and the timestamp is within the
closed five-minute window. Unknown or ineligible keys return no Secret material.

After a valid HMAC, nonce consumption locks Merchant, Store, then API Key with
`FOR SHARE`, revalidates the UUID/version/status/expiry/IP/timestamp binding,
and inserts the SHA-256 of the canonical raw `X-Nonce` header under
`UNIQUE (api_key_id, nonce_hash)`. Permission is evaluated only after a valid
request consumes its Nonce, so a signed forbidden request cannot be replayed
as an authorization oracle. PostgreSQL is the replay authority; Redis may only
cache a PostgreSQL-committed consumed/replayed fact and cannot admit a request.
The Worker now schedules bounded maintenance for both expired API Nonces and
expired, unconsumed PaymentIntent quote candidates. Every repository call opens
one explicit transaction, sets a transaction-local `statement_timeout` from
the run context deadline, acquires the rolling-compatible
`pg_try_advisory_xact_lock`, and then invokes both Worker-only functions in that
same transaction. Each `SECURITY DEFINER` function orders and claims rows with
`FOR UPDATE SKIP LOCKED`; deletion counts are validated and reported
separately. If either class deletes a full batch the runner continues, subject
to the configured batch limit. Failure or an out-of-contract count from the
second function rolls back deletion from the first. A replica that misses the
advisory lock performs no delete, records a peer observation, and retries after
short jitter without refreshing success time. Error/cancellation paths roll
back through an independent bounded cleanup context, so an already canceled
run context does not strand the transaction lock.

The real `w2cpay_worker_login` still cannot directly read or mutate
`auth.api_nonces` or `pricing.payment_intent_quote_candidates`; it has only the
schema usage and exact execute grants needed for
`auth.purge_expired_api_nonces(integer)` and
`pricing.purge_expired_payment_intent_quote_candidates_v1(integer)`.
SQLSTATE class `42`, including `42501`, and incompatible function/result
contracts make the scheduler fail fast instead of hiding a bad migration or
grant behind retries. `SQL019` verifies the Nonce boundary and `SQL021@v23`
verifies the quote-candidate function/ACL and retention rules. The Go
PostgreSQL integration test uses the real Worker LOGIN to exercise the combined
maintenance transaction, advisory-lock contention/takeover, and direct table
access denial.

Migration `000022` installs the first real Store-facing PaymentIntent creation
boundary. Tx-A claims `(store, route, Idempotency-Key hash)` before any quote or
token work and returns only a fenced owner/generation lease or an immutable
completed replay. Tx-B revalidates the authenticated API Key/Merchant/Store
versions, consumes the trusted quote, locks an eligible Store wallet with
`SKIP LOCKED`, reserves a unique exact amount suffix, and atomically creates the
PaymentIntent, Invoice, quote snapshot, status history, Outbox event, and
completed replay projection. The API role cannot replace those writes with
direct table DML. `SQL020@v22` covers FIAT, CRYPTO and identity pricing,
eligibility/capacity/daily-limit failures, conflict/replay, rollback, and
concurrent exact-amount uniqueness.

Migration `000023` separates privileged rate-ingestion evidence from Store API
traffic. FIAT and CRYPTO pricing currencies use the same pair policy and exact
`NUMERIC` path; independent source/trust domains, freshness, absolute bounds,
deviation, markup, and commit margin are checked before a short-lived candidate
is exposed. The candidate is bound to the tenant, versions, pricing input,
settlement method, pair configuration, and exact observation evidence. Tx-B
must lock and consume that database snapshot; caller-supplied rate, source JSON,
times, BPS, or calculated amount cannot substitute for it. API has neither raw
observation nor candidate-table privileges. `SQL021@v23` covers catalog/ACL
shape, multi-source aggregation, duplicate-source resistance, evidence/config
drift, one-use consumption, and forged-candidate rejection.

`pricing.lock_payment_intent_quote_dependencies_v1(uuid)` is a narrowly granted
table-owner helper. It takes deterministic `FOR SHARE` locks on the referenced
rate pair, chain asset, one or two currencies, and every distinct observation,
without granting the API or state owner broad UPDATE rights. Tx-B locks the
candidate first, invokes that helper, and refreshes `clock_timestamp()` at three
acceptance fences: after dependency-lock waits, immediately before the internal
mutation, and after the internal function returns. The last fence raises
SQLSTATE `40001`, rolling back any newly inserted Quote, Invoice, history, and
Outbox rows if the candidate or commit margin elapsed during wallet,
idempotency, or suffix-lock waits.

`pricing.purge_expired_payment_intent_quote_candidates_v1(integer)` is a
Worker-only `SECURITY DEFINER` maintenance boundary. It accepts a limit from 1
through 10000 and deletes only `ACTIVE` candidates whose `consume_before` is
past, ordered by deadline and ID, in bounded `FOR UPDATE SKIP LOCKED` batches.
Consumed candidates and their immutable Quote provenance are never purged by
this function. The API has no execute grant and no direct candidate-table
privilege.

Migration `000024` closes the previously unspecified privileged ingestion
boundary. It creates:

- `pricing.rate_providers`: stable platform Provider code, economic
  `trust_domain`, `MARKET_API/MANUAL_FIXED`, lifecycle and `config_version`;
- `pricing.rate_provider_endpoints`: V1 `HTTPS_JSON:443` with zero redirects or
  `INTERNAL_FIXED`, bounded timeouts/body, reserved nullable TLS SPKI pin,
  opaque `credential_secret_ref` and credential fingerprint. The current
  runtime does not enforce SPKI pins, so the V1 column must be `NULL` and a
  non-`NULL` pin fails closed. Endpoint defaults are 2000 ms connect, 3000 ms
  request, 65536 response bytes, and zero redirects; wider schema maxima remain
  safety ceilings rather than production defaults;
- `pricing.rate_provider_pair_configs`: exact Provider/selected Endpoint/Pair
  versions, Source name, poll/freshness/future-skew/validity and bounded
  failure/backoff policy;
- `pricing.rate_provider_runtime_states`: one row per Pair Config containing
  due time, source/circuit state, generation-fenced lease and bounded outcome
  diagnostics.

Provider/Endpoint/Pair Config updates require exact `config_version + 1`.
Their changes, plus Rate Pair status/version/safety-field changes, clear any
outstanding lease, mark runtime `STALE_CONFIG` and revoke dependent ACTIVE
observations; a stale process therefore cannot commit evidence after a
configuration change.
The v24 persistence model selects one Endpoint for each
`provider_id + rate_pair_id`. The Go Registry can model multiple ordered
Backends inside one economic Source, but ordered same-Source Endpoint
persistence/composition is not yet wired. The DB repository/scheduler currently
uses the one selected Endpoint returned by each claim. Do not create
duplicate Provider rows to simulate failover or inflate `min_source_count`.

`pricing.exchange_rate_observations` gains REGISTERED_PROVIDER provenance:
Provider, Endpoint and Pair Config UUID/version, the database SHA-256 of an
application v2 observation key, ingestion fingerprint SHA-256 and
`received_at`. The v2 key binds Pair Scope key/version, payment/pricing Pair,
Source and Provider event ID. Rate, observed/valid times, exact configuration
provenance and evidence digest belong to the content fingerprint. Every pre-v24 LEGACY
ACTIVE observation is automatically REVOKED on upgrade and cannot participate
in a new quote. Registered evidence is append-only; DELETE/TRUNCATE/direct
UPDATE are denied. The ingest function derives Source name, Trust Domain,
Source kind and dependency versions from registered rows. It uses the database
clock to validate lease ownership/generation, freshness, future skew, validity,
quote commit margin, `numeric(38,18)` precision and the V1 official TRON
Mainnet USDT six-decimal settlement pair. Evidence is a bounded object, hashed
server-side, and recursively rejects common credential/authorization keys.

`w2cpay_rate_ingestor` has schema usage plus exactly these three execute grants,
and no table DML:

```text
pricing.claim_due_rate_provider_pairs_v1(uuid, integer, integer)
pricing.complete_rate_provider_poll_v1(uuid, integer, uuid, bigint, varchar, varchar, integer, integer)
pricing.ingest_exchange_rate_observation_v1(uuid, integer, uuid, integer, uuid, integer, uuid, bigint, varchar, numeric, timestamptz, timestamptz, jsonb)
```

Claim uses `FOR UPDATE SKIP LOCKED`, accepts a `5..300` second lease and a
`1..100` limit, increments generation, and returns only registered public
configuration plus an opaque `credential_secret_ref`; no Secret material is
stored or returned. Ingest requires that exact live lease and config version.
Coinbase and Kraken use the Provider trade ID as the external event ID; Kraken's
cursor is validated but excluded from evidence. Manual Fixed uses Pair Scope
config version plus collector timestamp. An exact event-key/content replay returns `REPLAYED` only while the existing
observation remains ACTIVE; a REVOKED exact replay returns `INELIGIBLE` and
cannot revive evidence. The same event-key digest with a different ingestion
fingerprint returns `CONFLICT` without overwriting the prior observation.
Distinct event IDs at the same `observed_at` remain distinct. Migration v24
drops the former Pair/config/Source/`observed_at` unique constraint and uses
`provider_pair_config_id + external_observation_id_sha256` instead.
Complete resets state on success or applies bounded
backoff/circuit state on failure; opening the circuit revokes current ACTIVE
evidence. Outcome must be exactly `SUCCESS`, `TRANSIENT_FAILURE`, or
`PERMANENT_FAILURE`; NULL/unknown is `INVALID_ARGUMENT`. Failure count is
bounded, the exponential exponent is capped, and numeric intermediate
arithmetic prevents integer overflow before applying `max_backoff_seconds`.

`w2cpay_readonly` receives allow-listed configuration, runtime health and
non-sensitive provenance columns only. It cannot see the secret reference,
credential fingerprint, raw evidence or hashes. `w2cpay_backup` retains full
table SELECT for complete backups, so database archives must be encrypted and
access-controlled as Secret-bearing configuration evidence.

No Provider row, production observation or credential resolver is seeded by
the migration. `internal/rates` supplies provider-neutral
Decimal/Registry/failover/circuit/freshness/evidence primitives, while
`internal/rateproviders` implements offline-tested Coinbase Exchange, Kraken
Spot and Manual Fixed adapters. `cmd/rate-ingestor` now wires the DB
repository/scheduler, adapter runtime, narrow ingest/complete calls and local
readiness marker. Its current allowlist is `COINBASE_EXCHANGE`
(`coinbase.com`), `KRAKEN_SPOT` (`kraken.com`) and `MANUAL_FIXED`; all require
`auth_scheme=NONE`, null Secret reference and no credential fingerprint.
Credential-bearing, SPKI-pinned, unknown-Provider or mismatched trust-domain
configuration fails closed. Real external Provider integration, production
registration/approval and ordered same-Source Endpoint mapping remain
outstanding; until reviewed, non-identity quote creation must fail closed.

The hash-only refresh and logout functions remain internal database transport
boundaries rather than public database APIs. Gin handlers use them through the
wired CSRF, login, MFA verify, refresh, and logout HTTP endpoints. A sixth
browser endpoint, `GET /api/admin/v1/me`, runs behind strict Bearer validation,
the API-only live Session validator, and a fresh PostgreSQL role/grant snapshot
on every request. Two additional protected POST endpoints create and verify
Step-up challenges without putting carriers in URLs. Ordinary `/me` requires authentication but no additional
permission; resource handlers require an exact Platform or Merchant
permission. Account, Session, role, binding, merchant-status, and grant
revocation therefore take effect on the next request. The combined real
PostgreSQL/Redis HTTP E2E has passed for the base authentication flow; the
Step-up database, service, and HTTP security suites also pass. Six additional
Bearer-protected Merchant/Store/API Key metadata GET routes use the same live
Session/RBAC snapshot and apply Platform/Merchant scope in the resource SQL;
their two-Merchant PostgreSQL/HTTP IDOR tests pass. The browser flow is
same-origin only. Eight controlled Merchant/Store/API Key write routes require Step-up,
current write permission and hash-only idempotency. Create always yields a
`DISABLED` resource; exact configuration replacement is disabled-only and
activation is an explicit expected-version state edge.
Only the initial Super Admin's bootstrap-only, offline interactive TOTP
enrollment is available. General/subsequent-admin MFA enrollment, recovery
codes, offline reset, callback/origin/IP/branding/security configuration,
suspension/deletion, API Key grace/version-table rotation, and complete business
CRUD remain unavailable. Merchant HMAC authentication protects both
`POST /api/v1/auth/probe` and `POST /api/v1/payment-intents`. The probe remains
authentication-only; the PaymentIntent route creates or replays the first
`PENDING` Invoice through the v22/v23 Tx-A/Tx-B boundaries. Nonce consumption
commits in the authentication transaction; Tx-A and Tx-B independently
revalidate API Key/Merchant/Store identity, version, and status, so a later
revoke or disable fails closed. A business failure does not roll back the
Nonce. Migration `000025` adds only the fail-closed TRON finality protocol and
database evidence boundary. The Go repository/strict collector/runner library
and dedicated identity provisioner exist, but the latter is never invoked
automatically. A single-process binary/config/runtime composition is built and
tested, but Compose does not provide two independently credentialed and routed
instances. Migration `000026` established the runnable strict shadow scanner.
Migration `000027` and `internal/chainscanner` extend it with an owner-reviewed
fixed A/B Provider Group cohort, paired window lease, two complete per-source
block/event witnesses and a source-neutral union. Equal headers with unequal
complete counts or event sets become `DISPUTED`; solidified header, immutable
event fact or historical same-group witness drift records append-only conflict
evidence and advances nothing. Candidate transaction facts, dual evidence,
finality-probe initialization, and the common PostgreSQL cursor commit
atomically. The Watcher uses no Redis and cannot match an Invoice, change
payment state, or emit a Webhook.

Both observations currently come from one Watcher LOGIN/process. The dual
discovery layer therefore provides omission/forgery observability, not an
independent execution quorum and not finality. The system still does not
provide proven running independent Attestors, group-bound discovery collectors,
or payment reorg/post-paid-extra-transfer reconciliation. V28 now provides a
strict finalized, single-event, full-amount exact Matcher that can atomically
advance an eligible current Invoice to `PAID`; partial, overpaid, split,
late/cancelled/reissued-attempt handling and Webhook network delivery remain
unimplemented, so the gateway is not production ready. PaymentIntent
pricing remains currency-kind-neutral (`FIAT` or `CRYPTO`); only V1 settlement
is fixed to USDT-TRC20.

After migrations, export nine distinct random passwords of at least 24
characters and run:

```powershell
$env:W2CPAY_DB_API_PASSWORD='...'
$env:W2CPAY_DB_AUTH_PASSWORD='...'
$env:W2CPAY_DB_BOOTSTRAP_PASSWORD='...'
$env:W2CPAY_DB_WATCHER_PASSWORD='...'
$env:W2CPAY_DB_WORKER_PASSWORD='...'
$env:W2CPAY_DB_RATE_INGESTOR_PASSWORD='...'
$env:W2CPAY_DB_MATCHER_PASSWORD='...'
$env:W2CPAY_DB_READONLY_PASSWORD='...'
$env:W2CPAY_DB_BACKUP_PASSWORD='...'
psql $env:W2CPAY_MIGRATOR_DATABASE_URL -f db/provision-runtime-logins.sql
```

The script reads secrets from environment rather than command-line `-v`
arguments. Configure PostgreSQL with `password_encryption=scram-sha-256` before
provisioning. The provisioner resets all twelve owner/capability roles to
`NOLOGIN`, `NOINHERIT`, and no escalation attributes; resets the nine LOGIN
roles to their exact non-privileged attributes; removes direct LOGIN ACLs in
the current database; and reduces the managed authorization graph to exactly
nine LOGIN-to-capability membership edges (SQL `GRANT capability TO login`)
with `ADMIN FALSE, INHERIT TRUE, SET FALSE`, plus the one non-inheriting,
non-settable Watcher-to-Matcher identity bridge.
Unexpected object ownership or a residual/cross-database direct LOGIN ACL fails
closed for manual review. Production services use:

- API: `w2cpay_api_login`
- administrator authentication only: `w2cpay_auth_login`
- one-shot initial administrator creation and TOTP enrollment CLI:
  `w2cpay_bootstrap_login`
  (`CONNECTION LIMIT 1`)
- Watcher: `w2cpay_watcher_login`
- Worker: `w2cpay_worker_login`
- Rate Ingestor: `w2cpay_rate_ingestor_login`
- Matcher: `w2cpay_matcher_login`
- reporting/operations: `w2cpay_readonly_login`
- backup: `w2cpay_backup_login`

Finality Attestor LOGINs are purpose-specific rather than part of this fixed
nine-role list. After independent Provider Group onboarding, use the dedicated
[runbook](../docs/operations/finality-attestor-provisioning.md) to provision a
different `w2cpay_finality_*_login` for each group. Each identity inherits only
`w2cpay_finality_attestor`; each future process must receive only its own
DSN/password and dedicated egress. The repository has a runnable
`finality-attestor` binary and two explicit, default-disabled Compose service
slots. They are not production identities or independence evidence: each named
DSN Secret must be populated only after reviewed provisioning, and host-level
destination policy plus independent upstream/operator/secret controls remain
mandatory. In staging/production each database URL query may not override
connection identity or target fields such
as `user`, `host`, `port`, `dbname`, `password`, `role`, or `service`; the
loader also compares URL authority with pgx's effective connection target.

The API process opens three independent pools. `W2CPAY_DATABASE_URL` must use
`w2cpay_api_login` for normal API work, including
`validate_admin_access_session` and the current RBAC/role snapshot, while
`W2CPAY_AUTH_DATABASE_URL` must use `w2cpay_auth_login` only for the narrow
login, MFA completion, refresh, and logout functions. In staging and production
the loader rejects different
host/port/database targets or either wrong username. The Auth login has no
direct table/column DML, cannot create schema objects, and cannot execute
non-auth business functions. The third pool, `W2CPAY_DATABASE_READONLY_URL`, is
also required and must use `w2cpay_readonly_login` against the same
host/port/database; it serves only read-only admin observation endpoints and is
provisioned by `deploy/postgres/provision-runtime-logins.sh`.

The Rate Ingestor process uses a separate `W2CPAY_DATABASE_URL` with
`w2cpay_rate_ingestor_login`; staging/production configuration rejects any
other username. This principal has no Redis/Auth dependency and cannot be
substituted for API, Worker or state-owner access.

The Watcher process uses a separate `W2CPAY_DATABASE_URL` with
`w2cpay_watcher_login`; staging/production rejects any other username. v26
revoked its old direct `wallet` projection and `blockchain_transactions`
DML; v27 retains that denial for cohort, dual evidence and decision tables.
The process calls only:

```text
chain.list_tron_discovery_targets_v2(uuid, uuid, bigint)
chain.claim_tron_discovery_window_v2(varchar, uuid, integer, integer)
chain.commit_tron_discovery_window_v2(...)
chain.fail_tron_discovery_window_v2(uuid, uuid, bigint, varchar, varchar, integer)
```

The `SECURITY DEFINER` commit is restricted to candidate chain facts,
finality-probe initialization, immutable dual batches/block/event witnesses/
source-neutral decisions/conflict witnesses, and common cursor advancement.
Target enumeration is valid only for the exact unexpired cursor/owner/
generation lease. Claim returns the authoritative last-committed height/hash;
commit binds a submitted overlapping block hash or immediately adjacent first
parent hash to that baseline before normal comparison/replay, so rewind-zero
and V1-migrated cursors without prior V2 observations are still continuity
fenced. An identical normal rewind comparison returns a no-evidence `REPLAYED`
result under stable committed-scope/comparison unique identities.
It cannot write Invoice, Allocation, status history, Outbox, or Webhook facts.
The process has no Redis/Auth/configuration-key dependency. The A/B observations
share this runtime identity, so the table and Provider Group separation must
not be advertised as an independent collector quorum.

The current post-restore verification requires `public.schema_migrations` to be
exactly `28:clean`. It runs
`tests/sql/023_rate_ingestor_capability_boundary.sql` to audit the complete
`w2cpay_rate_ingestor` capability: its only direct ACLs must be CONNECT on the
current database, USAGE on `pricing`, and EXECUTE on the three narrow
functions. It must have no application relation/column/sequence/type,
large-object or default ACL, own no database object, and have no effective
EXECUTE on another non-extension application routine. Using the real Rate
Ingestor LOGIN, verification then executes claim inside a rolled-back
transaction and requires intentionally invalid ingest/complete calls to return
`INVALID_ARGUMENT`; using the real API LOGIN, it verifies claim execution is
denied. The read-only `SQL025`
(`tests/sql/025_tron_finality_capability_boundary.sql`) additionally verifies the
retained v25 finality schema/ownership, fixed Mainnet checkpoint, two-group
quorum, Attestor capability, direct-DML denials, and Watcher/Attestor function
split. The read-only `SQL032` audits the retained v27 discovery/finality
boundary plus the v28 Matcher role graph, exact wrapper ACLs, allocation
evidence bindings, immutable History/Outbox graph, official settlement asset,
current Invoice/Reservation/Wallet/Compliance relationships and persisted
match digest. It neither requires nor creates Finality Attestor or
discovery-collector LOGINs and does not prove that a real scanner, independent
Attestors, Matcher scheduler or Webhook delivery has run. Promotion reruns all
boundaries and re-isolates the target on any failure.

`tests/sql/029_tron_dual_source_discovery_security.sql` persists fixed fixtures
and must never run against a restore candidate. The restore tool does not mount
that file or the destructive Matcher fixture SQL031; it mounts SQL032
read-only.

The destructive identity-provisioning regression is
`tests/sql/026_finality_attestor_provisioning_security.sh`. It validates
manifest/group generation binding, LOGIN normalization, distinct passwords,
owner-password separation, least-privilege capability/membership, rotation,
committed Phase-F connection/membership fencing, self-alter lock containment,
Phase-Q capability/identity quiescence, `pg_shdepend` parameter ACLs,
cross-database effective `PUBLIC`/direct `CONNECT` for every
`datallowconn=true` database (including `template1`), the mandatory
`max_prepared_transactions=0` preflight, independence from the old advisory
key, capability/proxy `SET ROLE` session termination, managed-LOGIN
ownership-drift fail-closed recovery, and an
authoritative A/B-to-A/C cutover that terminally
revokes B, clears its password and memberships, and terminates its session
authorization. It also has exactly two graph-aware trusted-control fixtures:
outgoing B-to-NOLOGIN-CREATEROLE authority and incoming
NOLOGIN-CREATEROLE-to-B authority. Both must be rejected before Phase F while
A/B remain `ACTIVE`, `LOGIN`, and retain the injected membership; this does not
claim dynamic superuser, database-owner, or capability-object-owner fixture
coverage. On 2026-07-31 the fresh PostgreSQL 16.14 `_005` sequence passed
`bash -n`, SQL024, SQL025 pre, SQL026, and SQL025 post at schema
`25/dirty=false`, with zero residual Finality test sessions/control roles and
the test container, network, and anonymous volume removed. The complete
clean-v28 SQL026 regression also passed; post-provision SQL025 and SQL032 both
passed before the disposable container was removed. Run it
only through
`make test-finality-attestor-provisioning` with an explicitly configured
disposable PostgreSQL 16 clean-v25, clean-v26, clean-v27, or clean-v28 database; it is not part of normal migration,
restore, or production startup.

`w2cpay_bootstrap_login` can execute only the permanent one-shot initial
administrator function and the migration-14 initial-admin TOTP load/activate
functions. It has no direct user/MFA/RBAC table access, and the normal API login
cannot execute those functions. Once any initial Super Admin has existed,
disabling the account does not reopen bootstrap; once its TOTP marker exists,
revoking the method does not reopen enrollment. Recovery codes and an offline
reset procedure are not implemented, so loss of the authenticator requires a
separately designed and reviewed recovery operation.

On a disposable isolated test database, run the schema-compatible SQL
verification after provisioning. Never run these security fixtures against a
production database. Tests that contain a migration down/up cycle must run at
the exact schema version shown in the matrix below; later migrations may
intentionally depend on their objects.

```powershell
psql $env:W2CPAY_MIGRATOR_DATABASE_URL -f tests/sql/001_schema_smoke.sql
psql $env:W2CPAY_MIGRATOR_DATABASE_URL -f tests/sql/002_invoice_security_negative.sql
psql $env:W2CPAY_MIGRATOR_DATABASE_URL -f tests/sql/003_manual_review_security.sql
psql $env:W2CPAY_MIGRATOR_DATABASE_URL -f tests/sql/004_rbac_bootstrap_security.sql
psql $env:W2CPAY_MIGRATOR_DATABASE_URL -f tests/sql/006_auth_session_security.sql
psql $env:W2CPAY_MIGRATOR_DATABASE_URL -f tests/sql/007_admin_login_security.sql
psql $env:W2CPAY_MIGRATOR_DATABASE_URL -f tests/sql/008_admin_mfa_challenge_security.sql
psql $env:W2CPAY_MIGRATOR_DATABASE_URL -f tests/sql/009_admin_mfa_preauth_security.sql
psql $env:W2CPAY_MIGRATOR_DATABASE_URL -f tests/sql/010_admin_http_auth_security.sql
psql $env:W2CPAY_MIGRATOR_DATABASE_URL -f tests/sql/011_admin_hash_logout_security.sql
psql $env:W2CPAY_MIGRATOR_DATABASE_URL -f tests/sql/012_initial_admin_totp_enrollment_security.sql
psql $env:W2CPAY_MIGRATOR_DATABASE_URL -f tests/sql/013_admin_session_credential_version_security.sql
psql $env:W2CPAY_MIGRATOR_DATABASE_URL -f tests/sql/014_admin_step_up_security.sql
```

`SQL015` through `SQL022`, plus `SQL024` and `SQL027`, are version-bound
security/compatibility tests.
`SQL015` depends on the exact v17 registry/catalog shape; later suites test the
boundary introduced at their own version and may contain a down/up loop. They
must not be replayed sequentially against an already migrated v26 database.
Validate them in a fresh isolated PostgreSQL cluster by advancing the same
database through this matrix:

| Schema after migration | Run immediately at that schema |
| --- | --- |
| `000001` through `000017` | `tests/sql/015_admin_tenant_read_boundary_security.sql` |
| then `000018` | `tests/sql/016_admin_tenant_create_boundary_security.sql` |
| then `000019` | `tests/sql/017_admin_tenant_activation_boundary_security.sql` |
| then `000020` | `tests/sql/018_admin_api_key_lifecycle_security.sql` |
| then `000021` | `tests/sql/019_merchant_api_authentication_security.sql` |
| then `000022` | `tests/sql/020_payment_intents_security.sql` |
| then `000023` | `tests/sql/021_payment_intent_quote_candidates_security.sql` |
| then `000024` | `tests/sql/022_trusted_rate_provider_ingestion_security.sql` |
| then `000025` | `tests/sql/024_tron_finality_security.sql` |
| then `000026` | `tests/sql/028_tron_shadow_discovery_capability_boundary.sql` (read-only) |
| then `000026` in a dedicated disposable copy | `tests/sql/027_chain_discovery_security.sql` |
| then `000027` | `tests/sql/030_tron_dual_source_discovery_capability_boundary.sql` (read-only) |
| then `000027` in a dedicated disposable copy | `tests/sql/029_tron_dual_source_discovery_security.sql` |
| then `000028` | `tests/sql/032_matcher_capability_boundary.sql` (read-only) |
| then `000028` in a dedicated disposable copy | `tests/sql/031_finalized_payment_matcher_security.sql`, then `tests/sql/033_finalized_payment_matcher_concurrency.sh` |

Each command must use `psql -X -v ON_ERROR_STOP=1`. A failure at any matrix row
blocks advancing to the next migration. In particular, do not run `SQL020`
while `000023` is installed because the v23 authoritative quote boundary
depends on v22 functions.

`SQL027` is the historical v26 destructive suite. `SQL029` is intentionally
destructive for v27: it persists fixed cohort, Provider, wallet,
cursor, transaction, discovery-batch, and finality-probe fixtures and changes
session authorization. Use only an explicitly disposable PostgreSQL 16
clean-v27
database:

```bash
PGHOST=127.0.0.1 \
PGPORT=5432 \
PGUSER=postgres \
PGDATABASE=w2cpay_disposable_v27 \
W2CPAY_TEST_POSTGRES_PASSWORD='test-only-password' \
make test-tron-dual-source-discovery
```

Never point this target at production, a backup restore candidate, or a
database intended for later tests.

Against an isolated test database, also run the destructive role-normalization
fixture. It briefly creates unsafe memberships and direct LOGIN grants, invokes
the provisioner, and verifies that only the nine exact LOGIN-to-capability
membership edges plus the non-inheriting Matcher identity bridge remain:

```powershell
psql $env:W2CPAY_MIGRATOR_DATABASE_URL -f tests/sql/005_runtime_role_normalization.sql
```

The v28 compatibility down is allowed only before any V28 Allocation,
V28 `ALLOCATED` transaction, or V28 History/Outbox evidence exists. Stop the
Matcher first. Once exact-payment evidence exists, it refuses with SQLSTATE
`55000`; it never deletes payment evidence to force a downgrade. The standard
Go migration runner performs the same read-only evidence preflight before
`golang-migrate` can write its dirty marker, so an ordinary evidence-bearing
`migrate down 1` remains `28:clean`; the SQL check remains authoritative for a
race or a direct migration-file execution.

The v27 compatibility down is allowed only when the dual-source boundary has
never been configured or used. Stop every Watcher first. Any configured
cohort/cursor, paired lease, dual batch, block/event observation, source-neutral
decision, conflict witness, v27 transaction provenance, or initialized probe
makes the down migration fail closed. It never deletes evidence to make a
downgrade pass.

The v26 compatibility down is allowed only when shadow discovery was never
configured or used. Stop every Watcher first. Any cursor, discovery batch, or
transaction with v26 discovery provenance makes the down migration fail
closed; it never deletes chain evidence to force a downgrade.

The v25 compatibility down is allowed only for an entirely unused finality
boundary. First stop every purpose-specific Finality Attestor. The migration
takes exclusive locks and refuses to remove any Provider Group/Provider/
Endpoint/Policy/principal/probe/Attestation/Decision/evidence row or any
transaction/allocation that already carries a satisfied/confirmed finality
fact. It never deletes financial/security evidence to make a downgrade pass.

The v24 compatibility down is a separate historical special case: first stop every Rate Ingestor,
but preserve the cluster-scoped `w2cpay_rate_ingestor` capability and its one
safe matching LOGIN membership. The down removes only database-local v24
objects/ACL and refuses if any Provider, Endpoint, Pair Config, runtime state or
REGISTERED_PROVIDER observation exists; it never deletes trusted-rate
configuration/evidence. It restores only a LEGACY observation that this exact
upgrade revoked and whose marker/status have not changed; only after those
guards pass does it restore the pre-v24 `observed_at`-based unique constraint.

Before continuing with any older reviewed down migration, stop API/admin
traffic and run `db/deprovision-runtime-logins.sql`; otherwise PostgreSQL
correctly refuses to drop capability roles that still have members. A database
whose migration-14 enrollment marker is non-empty
cannot be rolled below `000014`: its down migration intentionally refuses
instead of erasing the permanent one-shot proof. The v23 and v22 down
migrations are compatibility tools for an isolated empty database, not a
production rollback mechanism: persisted rate evidence/candidates or payment
aggregates make them fail closed rather than delete financial evidence. Stop
API traffic before even an empty-database v23/v22 loop. A reviewed `000021` down
requires Merchant API/Admin traffic and every Worker replica to be quiesced.
It revokes and removes the
credential lookup, Nonce consume and Worker purge functions while preserving
Nonce rows, canonical constraints and the direct-DML denials; it never restores
API Secret table reads. A subsequent reviewed `000020` down
requires Admin/API quiescence. It disables/removes API Key create/revoke and
the startup KEK-version preflight, invalidates matching active grants/pending
challenges, and retains API Key rows, encrypted material, constraints,
receipts, snapshots, Audit and issuance evidence. It never restores direct
API Key DML or Secret projection. A subsequent `000019` down also requires
quiescence. It revokes and removes the four configuration/
activation functions, invalidates their active grants and pending challenges,
disables their action rows, and removes their narrow row-update privileges.
It intentionally retains Tenant versions, create-v2, immutable response
snapshots, receipts, Audit and consumed Step-up evidence. Historical
v21-to-v20-to-v21 and v20-to-v19-to-v20 loops remain tested lower-boundary
compatibility checks, not permission to
continue a deep downgrade. Dropping `000018` then disables
the two create actions, removes their executable functions, invalidates their
active grants/pending challenges, and retains existing resources plus Audit
and idempotency evidence; the `000017` direct-DML denials also remain in place.
Stop Admin/API traffic before this compatibility downgrade. Dropping `000017` keeps its
Tenant/Audit ACL reductions in place but removes the added API-Key constraints;
it must not be used to justify re-enabling direct writes. Dropping `000016` then
invalidates active Step-up grants and pending Step-up challenges and keeps the
legacy manual-review resolver unavailable to API. Dropping `000015` removes the
credential-version-bound access validator and is not safe while API traffic is
running.
The deprovisioner is transactional, so a failed role drop cannot leave
membership or database CONNECT partially revoked, and it tolerates a v10
schema where `w2cpay_auth` does not exist.
The current `db/provision-runtime-logins.sql` supports the general runtime role
graph across the v11–v28 boundary, including the dedicated Auth, Rate Ingestor
and Matcher roles, but deliberately does not provision purpose-specific
Finality Attestor LOGINs. Use the dedicated operator-run provisioner only after
independent Provider Groups exist; it still does not create or start an
Attestor container. The general provisioner is not a downgrade provisioner below `000011`: use the
provisioner from the exact older release only in an isolated, explicitly
reviewed rollback. Normal application rollback leaves the schema at the current
`000028` level. The separate Finality Attestor identity provisioner supports
only exact clean-v25/clean-v26/clean-v27/clean-v28 and still requires explicit audited
execution.

On Linux CI or the target server, also connect as the six
security-sensitive application LOGIN principals (not only through `SET ROLE`)
and assert their positive and negative least-privilege boundaries:

```bash
W2CPAY_DB_HOST=127.0.0.1 \
W2CPAY_DB_PORT=5432 \
W2CPAY_DB_NAME=w2cpay \
./tests/sql/003_runtime_login_negative.sh
```

The script reuses the API, Auth, bootstrap, Watcher, and Worker password
environment variables from provisioning and never prints them. It verifies that
the API cannot complete pre-auth, the Auth login cannot perform table DML but can
call its narrow lookup path, the bootstrap login can call only its narrow
initial-admin TOTP load path, and Watcher/Worker cannot bypass Invoice guards.
The schema/RBAC smoke tests separately verify the read-only and backup
capability boundaries.
