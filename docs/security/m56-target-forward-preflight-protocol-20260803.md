# M56 target-forward stopped-safe preflight protocol

Status: **UNREGISTERED PACKAGE-PRIVATE RUNNER CANDIDATE / DURABLE STOPPED55-DIRTY56-CLEAN56 RECEIPTS / VERIFIED 000056 SOURCE / NO COMPILED DESCRIPTOR, CLI ADMISSION, RE-ADMISSION, OR ACTIVATION / NOT_PRODUCTION_READY**  
Date: 2026-08-03; implementation truth refreshed 2026-09-01  
Intended target: Schema56 from exact clean Schema55  
Released production ceiling: Schema54

This document records the forward-preflight protocol already present in Go and
the unregistered Schema56 PostgreSQL scaffold: read-only inventory queries,
validated SQL builders, an exact five-session control-plane foundation, durable
target and exact-dedicated-cluster admission-fence primitives, bounded target
and exact-dedicated-cluster backend-drain state machines, phase-scoped outer/migration
session capabilities, and lower-bound SQL088 refusal evidence. The admission
fences and protected control-session boundary have opt-in PostgreSQL 16
evidence. Separate package-private cluster-admission, cluster-backend-drain,
and role/ACL mutation
unknown-commit state machines now have unit and disposable PostgreSQL 16
evidence. A package-private, one-shot runner candidate now composes the exact
external change lease, stopped55 bootstrap, both marker rechecks, verified
`000056` bytes, and monotonic stopped55/dirty56/clean56 persistence. dirty56 is
audited immediately after its marker and before SQL against stopped55 truth;
target catalog/business truth is audited only after SQL and before clean56.
This path remains deliberately absent from the compiled descriptor registry and
CLI. A transport-neutral package-private external-root adapter now defines the
single-controller/session/order/evidence boundary. A separate package-private
HTTP client now supplies strict mutual TLS 1.3, HTTP/1.1/SPKI/authority binding,
canonical bounded messages and a one-request close barrier. A separate
package-private HTTP transport now implements the exact operation/session wire
codec, domain-separated and SHA-256-sealed binary fact records, response
binding, change/crash session adapters, and detached bounded unknown-commit
resolution. A package-private controller HTTP handler now enforces reciprocal
mTLS/client-leaf-SPKI/authority identity, exact framing, route/operation/request
digest binding, server-owned bounded mutation execution and exact committed
replay through an atomic journal interface. A package-private fixed-SQL
PostgreSQL journal and standalone fresh-database provisioner now durably bind the
full operation key and raw request, commit `PENDING` before external mutation,
preserve ambiguous outcomes without automatic retry, and replay exact committed
response bytes after a physical PG16 restart. A second standalone provisioner
and package-private fixed-SQL session adapter now persist externally proven
change/crash evidence, enforce ordered phases and one active session, allocate
monotonic crash epochs, invalidate superseded tokens and reconstruct validated
state after restart. The ledger performs no host action and therefore is not the
lease authority. A package-private controller executor now connects all six
wire mutations to the ledger and an explicit host-authority contract. It uses
system CSPRNG session tokens, validates durable active state before host calls,
serializes local operations, and permanently poisons on ambiguous host results,
panic or post-host persistence failure without unsafe compensation. There is
now a package-private, one-shot controller runtime that composes those parts
behind a caller-supplied listener with pinned mutual TLS 1.3, HTTP/1.1-only
ALPN, bounded server deadlines and graceful handler drain. It neither binds an
address nor opens dependencies or reads configuration. A separate
package-private root-host lifecycle bridge now holds the exact synchronous
external-root callback across controller requests, binds the root identity,
serializes change/crash ownership, requires credential then HBA completion
before change release, and permanently poisons ambiguous callbacks or effects.
It delegates all effects to the supplied root. A separate package-private
host-root sequencing candidate now pins one pointer-backed external coordinator
identity, validates its callback-scoped change/crash leases and all returned
facts, enforces credential then HBA completion, uses only bounded detached
closed-admission release, and fail-stops invalid, incomplete, panicking, or
ambiguous acquisitions/effects. This candidate contains no local lease, SQL,
HTTP, command, HBA writer, reload implementation, secret reader, descriptor, or
activation authority. The authenticated HTTP transport is now also adapted directly to the host-root
coordinator boundary by a strict package-private remote-coordinator client. It
pins the external identity, translates the transport-owned lease lifetime
without exposing it to the host root, rejects overlapping local leases, and
converges fail-stop and release on the protocol's one-way remotely journaled
release while host admission remains closed. This closes the controller-side
remote host-agent client seam; it does not implement the independently
operated distributed lease or host mutation service. A further package-private
composition candidate now
constructs the exact chain `coordinator -> host root -> root-host bridge ->
executor -> strict-mTLS runtime` under one derived process lifetime. Its
shutdown drains HTTP before requiring a clean bridge shutdown and only then
cancels the lifetime; database, listener, and coordinator ownership remain with
the caller. A Linux-only package-private process-config loader now accepts eight
explicit protected files, requires absolute clean single-link `0600` inputs
owned by the expected UID, uses `O_NOFOLLOW` plus same-descriptor revalidation,
parses a byte-canonical network manifest, refuses wildcard listen addresses,
validates TLS/CA/SPKI/authority material, and fixes a `verify-full` controller
database DSN for the dedicated runtime LOGIN with TLS 1.3 only. A separate
package-private environment adapter maps exactly eight selectors to compiled
`/run/secrets` paths and refuses ambient `PG*`, unknown controller variables,
secret values and DSNs. A single-connection database opener now proves PG16,
TLS 1.3, writable-primary state, exact LOGIN attributes and membership, no
LOGIN ownership/direct ACL, twelve function EXECUTEs and zero direct table
access before returning the pool. A Linux current-process candidate now derives
the non-root effective UID, consumes only the fixed environment mapping, owns
that database pool, binds the manifest's exact literal TCP address, and
constructs the complete host-root runtime. Failed construction releases in
reverse order; shutdown drains HTTP and bridge ownership before closing the
listener and finally the database. It still registers no command.
A separate remote-client loader now consumes five additional protected files
for a canonical HTTPS endpoint/server-name manifest, server CA, client
certificate/key, and server leaf-SPKI pin. Its strict environment mapper allows
only five compiled `/run/secrets` selectors alongside the original eight and
the combined Linux seam refuses any path overlap. The owned remote process
constructs `client -> transport -> remote coordinator -> controller process`,
drains inbound work before closing the outbound client, and is exposed only
through an unregistered no-argument Linux signal-supervisor seam. Disposable
PG16/race evidence proves the complete two-hop mTLS change sequence through a
remote endpoint.
A package-private Linux supervisor now maps `SIGINT`/`SIGTERM`, parent
cancellation and unexpected serve exit to one detached 30-second shutdown; a
closed signal channel or failed drain remains an error after cleanup.
A separate operator-run SQL source now creates or rotates the one fixed
controller LOGIN with a committed fail-closed phase F, old/proxy-session
termination, SCRAM-only replacement, exact non-admin inherited/non-SET runtime
membership, and connection limit one. A phase-A failure leaves the LOGIN
disabled and all managed ACLs revoked.
The remote host-agent coordinator endpoint must still provide real
cross-process/cross-node exclusion, durable crash epochs, credential rotation,
host HBA mutation/reload observation, and fail-stop recovery. There is still no
production remote endpoint/backend, deployment Secret manifests, executable process
entry point/orchestrator composition,
registered production constructor, automatic
crash resume, re-admission, writer activation, or deployment authorization.

ADR-011 remains authoritative for Schema56 money semantics. This document is
authoritative only for the target-forward preflight boundary and supersedes the
older statements that no target-specific Go hook interface or PostgreSQL
scaffold exists. Both now exist; an approved executable target-56 PostgreSQL
preflight does not.

## 1. Current implementation truth

| Boundary | Current state | Evidence |
|---|---|---|
| Driver-locked target hook protocol | Implemented and unit tested with fake target hooks | `internal/platform/migration/forward_preflight.go`; `internal/platform/migration/forward_preflight_test.go` |
| Exact candidate admission | Descriptor registry contains only `{Target:55, RequiredBase:54, Mode:Repair, Factory:nil}` | `internal/platform/migration/forward_preflight.go:87-149,222-244` |
| Schema56 descriptor and factory | **Absent from production admission.** A package-private exact descriptor and refusing sentinel factory exist only for the one-shot runner composition; neither is returned by `compiledCandidateTargetDescriptors` or `compiledTargetForwardPreflights` | `schema56_postgres_admin_plane_runner_candidate.go`; `TestSchema56PostgresAdminPlaneUnregisteredDescriptorIsExactButNotAdmitted` |
| Unregistered Schema56 runner preflight | Present: consumes only an already-live external lease continuation, bootstraps stopped55, performs fresh before-dirty and before-clean audits, delegates committed-marker resolution, and requires final durable clean56. Its `Open` factory path refuses and no exported or CLI constructor exists. A disposable PG16 comparison-preflight test proves the real runner/source/marker callback order and temporary-hook removal; it is not external-admin-plane acceptance evidence | `schema56_postgres_admin_plane_runner_candidate.go`; `schema56_postgres_admin_plane_runner_phase_verifier.go`; `TestSchema56PostgresAdminPlaneRunnerCandidatePG16` |
| Schema56 read-only inventory and SQL builders | Present and unit tested: 19 capability roles, 5 fixed LOGINs, a 53-function minimum/defensive ABI with 4 seal-only entries, 70 protected relations, catalog/effective-ACL discovery, broad authorization-graph and migration-principal inventories, ordered relation locks, admission/ACL fences, and canonical row hashing. Admission normalization clears passwords plus both global and target-database role settings. The unregistered classifier candidate now extends the same graph with mandatory coverage and code-owned refusal rows for types/domains, languages, parameter ACLs, tablespaces, FDWs/servers/user mappings, large objects, extensions, publications, and subscriptions; it remains candidate evidence rather than a registered production policy/executor | `internal/platform/migration/schema56_postgres_preflight.go`; `schema56_postgres_admin_plane_authority_classifier.go`; `schema56_postgres_preflight_test.go` |
| C1/C2/K control plane | Present but unregistered: C1, C2, and K each own one pool and one pinned physical connection; all five sessions bind PID, `backend_start`, application name, `session_user`, `current_user`, database OID/name, and cluster system identifier. C1/C2 own the target; K is attached to a different database while proving target ownership. PG16 primary/writable/synchronous-commit and fixed-GUC attestation is repeated live; close is reverse, idempotent, and terminal | `internal/platform/migration/schema56_postgres_control_plane.go`; `schema56_postgres_control_plane_test.go`; `schema56_postgres_control_plane_integration_test.go` |
| Durable target connection fence | Present as an unregistered building block with the first production-source PostgreSQL candidate adapter. Its aggregate constructor accepts only the already-attested five-session control plane, refreshes that plane's identity snapshot, and derives target OID/name/owner plus exact C1/C2/K connections without caller SQL, target, owner, or executor injection. K executes only the one compiled `ALLOW_CONNECTIONS false` statement; every returned or lost execution result is resolved through independent pinned C1 and C2 READ COMMITTED observations using one compiled truth query. Target OID/name/owner/template/cluster identity and K/C1/C2 readiness are hash-bound into a v2 connection-fence-only receipt. Adapter SQL/driver errors are redacted. Disposable PG16/race tests prove the promoted adapter, idempotence, unknown-commit resolution, stale Repeatable Read refusal, marker preservation, and rejection of new connections. Only the fixed unregistered stop-chain stage source calls this aggregate; no registered caller exists | `internal/platform/migration/schema56_postgres_database_connection_fence.go`; `schema56_postgres_database_connection_fence_postgres_candidate.go`; `schema56_postgres_database_connection_fence_postgres_candidate_test.go`; `schema56_postgres_database_connection_fence_integration_test.go`; `SCHEMA56_DATABASE_CONNECTION_FENCE_POSTGRES_ADAPTER_PG16_RACE_OK|1` |
| Exact dedicated-cluster admission fence | Present as an unregistered package building block with the second production-source PostgreSQL candidate adapter. Its aggregate constructor accepts only the attested five-session control plane plus the known-committed target-fence receipt and derives C2/C1/K without caller SQL, roster, connections, executor, or resolver. It requires exactly target + `postgres` + `template0` + `template1`, one owner, fixed template identities, target/template0 already closed, and unchanged OIDs/system identity. C2 first captures and hash-binds the exact roster, then executes only the internally rebuilt three-statement `ALLOW_CONNECTIONS false` plan in one READ COMMITTED writable transaction with synchronous commit. The executor is terminal after any transaction attempt. Reported success or error always enters concurrent detached C1+K fresh truth; each adapter accepts only the compiled query and receipt-bound exact all-false plan. All SQL/driver errors are redacted. Its private receipt remains admission-only, not a drain, role/ACL fence, stopped55 receipt, forward-stop authority, or re-admission authority. A dedicated full-Schema55 four-database PG16/race gate proves the promoted adapter and rejects fresh connections to every database | `internal/platform/migration/schema56_postgres_cluster_admission_fence.go`; `schema56_postgres_cluster_admission_fence_postgres_candidate.go`; `schema56_postgres_cluster_admission_fence_postgres_candidate_test.go`; `schema56_postgres_cluster_admission_fence_integration_test.go`; `tests/candidates/schema56_postgres_cluster_admission_fence/run.ps1`; `SCHEMA56_CLUSTER_ADMISSION_FENCE_POSTGRES_ADAPTER_PG16_RACE_OK|1` |
| Exact dedicated-cluster backend drain | Present as an unregistered, non-authorizing package building block with the third production-source PostgreSQL candidate adapter. Its aggregate constructor accepts only a live phase-scoped outer+migration joint capability pair, the local five-session control plane, the known-committed cluster-admission receipt, and the retained host-admin identity/digest already bound by the validated credential/HBA receipt chain; it accepts no raw connection, SQL, roster, executor, candidate fingerprint, or signalling function. C1/C2/K execute only the fixed live-self query under their owned-session locks. The protected outer and migration sessions expose only typed live-self operations, while fixed Observe and Signal execute only on the migration-driver connection under the shared phase lease, outer held-attestation lease, advisory-lock generation, and driver single-flight gate. The root-side pinned attestor must freshly prove the retained host-admin session before each read and drain round. A side-effect-free Observe requires clean55, all four `datallowconn=false`, exactly six allowlisted client sessions (outer, migration, C1, C2, K, and host admin), a strict PG16 zero-worker/zero-replication profile, and zero global prepared transactions, replication slots, subscriptions, unsafe background workers, or unknown backend types. Every candidate binds PID, `backend_start`, application, role OID/name, and database OID/name; the adapter permits Signal only for a single-use fingerprint from its latest decoded observation. Signal rechecks that fingerprint and the complete gate before `pg_terminate_backend(pid, 5000)`. All errors are redacted. Unknown signal results clear the zero streak and enter bounded fresh resolution. Only two increasing, non-replayable exact-six zero rounds create a private drain-only receipt, which hash-binds the host-admin identity and attestation digest. The dedicated lifecycle-managed PG16/race gate pins one extra client in each database, injects a post-signal response loss, proves all four candidates terminated and all six allowlisted sessions survived, rejects fresh connections, preserves clean55, and leaves zero owned Docker residue. The full stop-chain PG16 gate additionally uses a real retained `postgres` host-admin session distinct from the five migration-authority sessions. This receipt is not a role/ACL fence, stopped55 receipt, forward-stop authority, lease receipt, or re-admission authority; only the fixed unregistered stop-chain stage source calls its aggregate | `internal/platform/migration/schema56_postgres_cluster_backend_drain.go`; `schema56_postgres_cluster_backend_drain_postgres_candidate.go`; `schema56_postgres_cluster_backend_drain_postgres_candidate_test.go`; `schema56_postgres_cluster_backend_drain_integration_test.go`; `tests/candidates/schema56_postgres_cluster_backend_drain/run.ps1`; `tests/candidates/schema56_postgres_admin_plane_stop_chain_composer/run-pg16.ps1`; `SCHEMA56_CLUSTER_BACKEND_DRAIN_POSTGRES_ADAPTER_PG16_RACE_OK|1`; `SCHEMA56_POSTGRES_STOP_CHAIN_COMPOSER_PG16_RACE_OK|1` |
| Durable role/ACL fence state machine | Present as an unregistered package building block with the fourth production-source PostgreSQL candidate adapter. Its aggregate constructor accepts only a live phase-scoped outer+migration capability pair, the attested five-session control plane, the known-committed connection/admission/drain receipt chain, and the code-owned classifier receipt. It verifies every chain hash and derives the mutation input, fixed C2 executor, shared K/outer/migration authority guard, and exact C1/C2 resolvers without caller SQL, role roster, graph digest, raw connection, executor, or resolver injection. Exact C2 readiness precedes one READ COMMITTED writable synchronous transaction, terminal after any transaction attempt; reported success, timeout, cancellation, and transport error all enter concurrent C1+C2 resolver budgets. Each resolver rebuilds the fixed truth plan, uses one new post-mutation REPEATABLE READ, READ ONLY transaction, binds one snapshot token across target/role/authorization facts, and brackets the catalog snapshot with the shared authority guard. Role truth uses public `pg_roles` for OID/name ABA detection and privileged attributes plus global/target/other-database setting counts. Password state is deliberately absent because `pg_roles` masks it and the self-demoted owner cannot read `pg_authid`. The privileged host-agent now has a read-only candidate primitive that requires an exact PG16 writable superuser/CREATEROLE identity and binds exact `pg_authid` NULLs to the selector, role/ACL receipt digest and canonical role OID/name set; unit and disposable PG16 evidence reject one non-null password. The peer-UID-authenticated host-agent protocol exposes it as `ATTEST_ROLE_PASSWORDS_NULL`: the controller client accepts only a validated role/ACL receipt, derives its exact observed OID/name roster, and verifies a request-hash-bound attestation, while the root service pins the configured administrator and selector. The fixed unregistered stop-chain now consumes and validates this attestation after the role/ACL receipt; its whole-chain PG16 gate uses a test-built attestation, while the separate controller/host-agent gate proves the real privileged read path. Errors are redacted. The destructive PG16/race gate proves a committed mutation whose executor reports an error is resolved by the promoted C1/C2 adapters, while preserving clean v55 and refusing new target connections; its expected graph remains an isolated mechanics oracle, while separate aggregate tests prove classifier-receipt binding. The receipt is role/ACL-fence-only evidence, not stopped55 or authorization; only the fixed unregistered stop-chain stage source calls its aggregate | `internal/platform/migration/schema56_postgres_role_acl_fence.go`; `schema56_postgres_role_acl_fence_postgres_candidate.go`; `schema56_postgres_external_admin_plane_protocol_controller_host_agent_candidate.go`; `schema56_postgres_external_admin_plane_protocol_controller_host_agent_password_null_postgres_candidate.go`; `schema56_postgres_role_acl_fence_postgres_candidate_test.go`; `schema56_postgres_role_acl_fence_integration_test.go`; `tests/candidates/schema56_postgres_role_acl_fence/run.ps1`; `tests/candidates/schema56_controller_journal/run.ps1`; `tests/candidates/schema56_postgres_admin_plane_stop_chain_composer/run-pg16.ps1`; `SCHEMA56_ROLE_ACL_FENCE_POSTGRES_ADAPTER_PG16_RACE_OK|1`; `SCHEMA56_CONTROLLER_HOST_AGENT_ROLE_PASSWORD_NULL_ATTESTATION_PG16_OK|1`; `SCHEMA56_POSTGRES_STOP_CHAIN_COMPOSER_PG16_RACE_OK|1` |
| Fixed externally leased stop chain and durable stopped55 bootstrap | Present only as an unregistered package-private candidate. The fixed order is target connection fence, four-database admission fence, exact backend drain, one complete Schema55 audit on pinned C1, role/ACL fence, and password-null evidence. The pre-role audit is captured after drain and before self-demotion, hash-binds selector, external lease and drain, and is embedded in both local and externally leased stopped receipts. Under the same lease continuation, the production-source pre-marker coordinator consumes that evidence without rereading revoked business/restore relations and atomically creates the owner-only WAL-backed crash ledger plus the first stopped55 record while the marker remains clean55. Its marker access remains SELECT-only: `ACCESS SHARE` is protected by closed admission, exact drain and the external lease. A managed PG16/race gate proves durable stopped55, fresh process-death HOLD, replay refusal, unchanged clean55, continued connection refusal and zero owned Docker residue. The external root, crash-owner and authorization callbacks in this gate are test doubles; this is not production controller/coordinator or registration evidence | `schema56_postgres_admin_plane_stop_chain.go`; `schema56_postgres_admin_plane_pre_role_schema55_audit.go`; `schema56_postgres_admin_plane_pre_marker_coordinator.go`; `schema56_postgres_admin_plane_pre_marker_bootstrap_postgres.go`; `schema56_postgres_admin_plane_process_death_postgres_source.go`; `tests/candidates/schema56_postgres_admin_plane_stop_chain_composer/run.ps1`; `tests/candidates/schema56_postgres_admin_plane_stop_chain_composer/run-pg16.ps1`; `SCHEMA56_POSTGRES_STOP_CHAIN_COMPOSER_UNIT_RACE_OK|1`; `SCHEMA56_POSTGRES_STOP_CHAIN_DURABLE_STOPPED55_SOURCE_HOLD_PG16_OK|1`; `SCHEMA56_POSTGRES_STOP_CHAIN_COMPOSER_PG16_RACE_OK|1` |
| Target-database-wide drain construction | Present as an unregistered state machine and reviewed SQL, not a production adapter: each round reattests outer-lock, migration-driver, C1, and C2 pinned sessions before and after signalling; exact tuple and `current_user` drift are refusal; all non-allowlisted target backends are signalled only behind the durable database fence and zero prepared-xact/replication/subscription/logical-apply hazards; two consecutive fresh zero rounds are required. The migration session now exposes a private typed signalling primitive only through a phase-scoped outer+driver joint capability gate, but no production file calls it. PG16 currently prepares/describes the SQL without executing termination | `internal/platform/migration/schema56_postgres_target_backend_drain.go`; `postgres_control_sessions.go`; `schema56_postgres_target_backend_drain_test.go`; `schema56_postgres_target_backend_drain_integration_test.go` |
| SQL088 lower-bound refusal evidence | Present: separate paid-projection and unallocated-authority predicates can expose the SQL088 second authoritative but unallocated transfer when the optional clean-55 integration fixture is supplied; this is not the complete business audit | `schema56BusinessRefusalSQL`; `schema56UnallocatedAuthorityRefusalSQL`; `TestSchema56BusinessRefusalCatchesPaidWithoutExactAuthority`; `TestSchema56ReadOnlyBuildersPostgresIntegration` |
| `Prepare` placement | Runs only for a `StoppedSafe` descriptor, after the wrapped PostgreSQL migration driver has acquired its lock, read `Version`, and validated the exact descriptor-derived base/target | `internal/platform/migration/migration.go:440-471`; `internal/platform/migration/forward_preflight.go:323-392` |
| Marker verification | `VerifyCommittedStop` runs immediately before both dirty and clean `SetVersion` calls for a `StoppedSafe` descriptor | `internal/platform/migration/migration.go:474-506` |
| In-memory stop receipt | Implemented as base/target plus three non-zero SHA-256 values | `internal/platform/migration/forward_preflight.go:47-57,466-482` |
| PostgreSQL migration lock | Bounded, synchronous `pg_try_advisory_lock` polling is implemented on one connection reserved from an exclusively owned `MaxOpenConns=1`, `MaxIdleConns=1` pool. Before constructing golang-migrate, the session and driver config are fixed to canonical schema `public`; `Run`, `Version`, `SetVersion`, and `Drop` are explicitly wrapped behind the same destructive-operation lifecycle gate | `internal/platform/migration/postgres_lock_driver.go` |
| Outer/migration control-session handshake | Implemented as an unregistered protected-target foundation: after their respective locks are held, the outer operation-lock and migration-driver sessions are bound by closed logical name, PID, `backend_start`, application name, `session_user`, `current_user`, database OID/name, canonical unsigned cluster system identifier, safe GUCs, and the exact live advisory-lock key in `pg_locks`. The pair must be distinct, same-cluster, same-role, and attached to the same target database. Every `Prepare`/`Verify` gets a separately revocable phase capability; `WithoutCancel` cannot extend it. Destructive signalling requires the same phase lease plus both fresh capabilities, and the outer lifecycle gate remains held through migration reattestation and statement return. Ordinary release and the exact v55 repair do not enter this path | `internal/platform/migration/postgres_control_sessions.go`; `internal/platform/migration/postgres_control_sessions_integration_test.go`; `TestTargetForwardPreflightLifecycleIsInsideDriverLock`; `TestSchema56ProtectedPhaseCapabilitiesExpireEvenWithWithoutCancel`; `TestSchema56ProtectedOuterJointLeaseLinearizesRevokeAfterDrain` |
| Library lock watchdog | Set to `time.Duration(1<<63-1)` so golang-migrate's unjoined timer cannot preempt the bounded driver/preflight lifecycle | `internal/platform/migration/postgres_lock_driver.go:23-29`; `internal/platform/migration/migration.go:130-133` |
| Open/Close cleanup | Partial builds, rebound hooks, the exclusive migration pool/connection, migration instance, hook set, and general SQL pool have explicit fail-closed cleanup paths. The bounded driver captures the dedicated pgx `net.Conn` before handing the session to golang-migrate. A protected drain or upstream call that outlives the state-lock deadline atomically closes future admission, sets an immediate socket deadline, physically closes that connection without waiting for `database/sql`, returns within a bounded post-cutoff interval, and completes upstream/pool cleanup when the abandoned call releases. Race tests cover context-ignoring callbacks and upstream calls; live PG16 proves an actual `pg_sleep(30)` backend is disconnected and the closed-world catalog remains clean afterward | `internal/platform/migration/postgres_lock_driver.go`; `internal/platform/migration/postgres_lock_driver_test.go`; `internal/platform/migration/postgres_control_sessions_test.go`; `tests/candidates/schema56_postgres_admin_plane_serialization/run.ps1`; `SCHEMA56_POSTGRES_MIGRATION_DRIVER_PHYSICAL_CUTOFF_PG16_OK|1` |
| Real target-56 PostgreSQL writer fence | **Composed only as an unregistered package-private candidate** | The same external lease now spans stopped55 bootstrap and runner marker/SQL work, with target verification and durable phase records. A separate package-private process-death observer requires the same external root to atomically consume a bounded one-shot operator request before it can reacquire the crash owner and classify stopped55/dirty56/clean56 from one read-only PostgreSQL snapshot; every result remains HOLD. A fixed-SQL external PostgreSQL candidate now consumes the four-party/two-approval request in a `SERIALIZABLE` transaction and commits the one-shot fact before the callback; PG16 proves restart replay refusal, callback-failure permanence, one concurrent winner and non-unique-row refusal. A standalone fresh-control-database provisioner creates four fixed `NOLOGIN` owner/issuer/consumer/auditor roles, exact constraints and a single `SECURITY DEFINER` consume function. The issuer cannot supply consumption columns, the consumer has no direct DML, and the auditor is read-only; the bootstrap refuses the application database and replay. A separate external credential candidate performs fail-closed two-phase rotation for three distinct SCRAM LOGINs: committed capability/membership fencing, recursive old-session termination, exact 1:1 PG16 membership restoration, and atomic activation. A package-private runtime-root candidate now reads only three explicit Linux owner-only secret files, strictly requires a separate `verify-full` consumer DSN, binds the external-root SHA-256, live-attests PG16/TLS/exact membership/zero direct ACL, and composes that root with the consumer-only PostgreSQL authorization store behind a one-connection close barrier. Its separate process-environment candidate maps only three exact `_FILE` names to fixed `/run/secrets/schema56_external_*` paths and rejects direct DSNs, unknown Schema56 variables, duplicates, custom paths and ambient `PG*` inputs before pgx parsing. A transport-neutral package-private protocol-root adapter now pins one external identity, admits only one change/crash session at a time, enforces acquire-change then credential-fence then HBA-fence then detached bounded release with admission closed, validates all evidence and receipts, contains transport/session panic, and poisons itself after ambiguous or invalid output. An incomplete change instead uses the distinct authenticated and journaled `FAIL_STOP_CHANGE` operation: it cancels the exact root hold, keeps admission closed, durably closes the session without credential/HBA receipts, and cannot substitute for successful release. It contains no controller endpoint, SQL, HTTP, command, environment, descriptor, or activation path. A separate package-private authenticated HTTP client now pins an explicit HTTPS origin, mutual TLS 1.3 client identity, server CA/SNI and leaf SPKI, HTTP/1.1 ALPN, eleven exact routes, external-authority identity, canonical bounded request/response bodies and both message digests. A package-private HTTP transport now binds those routes to exact request/response operation shapes and protocol-root sessions. Its fact-record types have distinct binary domains, fixed field order, exact EOF and an independent SHA-256 seal; every reply is bound to operation, request ID and request digest. On ambiguous mutation delivery, only an exact detached bounded resolve query may recover a `COMMITTED` canonical response; `NOT_COMMITTED`, exhausted `PENDING`, splicing or mismatch fails closed. A package-private controller handler now verifies the reciprocal TLS 1.3/client leaf SPKI/authority identity and exact HTTP framing before dispatch. Its journal contract requires atomic full-key/request binding, at-most-once mutation construction, byte-identical committed replay and read-only `COMMITTED`/`NOT_COMMITTED`/`PENDING` resolution; real mTLS end-to-end and concurrent replay tests exercise client, transport and handler together. Disposable PG16 evidence proves issuer/consumer/auditor isolation, three old-session terminations, three old-password refusals, three new-password acceptances, fixed Secret mapping, clean pgx environment, strict TLS, endpoint separation, root binding, and idempotent shutdown. Neither database LOGIN identity nor its membership establishes the four application-principal hashes in an authorization row. A separate standalone provisioner and package-private fixed-SQL PostgreSQL journal now provide durable controller operation claims and exact committed replay; PG16 verifies function-only runtime access, permanent `PENDING`, concurrency, binding and physical-restart replay. A follow-on two-table/nine-function provisioner and package-private session adapter persist externally proven ordered change/crash state, enforce one active session, allocate monotonic crash epochs, invalidate superseded tokens and reconstruct validated state after physical restart. The ledger performs no host action. A package-private ten-operation executor now validates durable state before invoking an explicit host contract, uses system CSPRNG session tokens, and permanently poisons after ambiguous host/persistence outcomes without compensation. A package-private one-shot runtime now composes the PostgreSQL journal/session adapter, executor and handler behind a caller-bound listener with strict mutual TLS 1.3, exact client-leaf SPKI, HTTP/1.1-only ALPN, bounded deadlines and graceful handler drain. It does not bind an address, open dependencies or read configuration. A separate package-private root-host lifecycle bridge keeps an identity-pinned external-root callback open across controller requests, serializes change/crash ownership, requires credential then HBA completion before normal change release, fail-stops incomplete sessions, and permanently poisons ambiguity; every host effect still delegates to the supplied root. A package-private host-root candidate now pins one pointer-backed coordinator identity, validates change/crash leases and every credential/HBA/crash fact, enforces fixed ordering, detached bounded closed-admission release, and fail-stop handling for invalid, incomplete, panicking or ambiguous outcomes. It deliberately provides no local lock, SQL, command, HBA writer/reloader, secret reader or activation authority. This is not a registered root, CLI entry, secret-mount manifest, production external coordinator backend, runtime LOGIN/TLS/process/orchestrator composition, or deployment path. Production blockers remain: real cross-node coordinator/lease/crash-epoch and host credential/HBA backends, operational approval of the external cluster plus HA/backup/restore and secret ownership, a real external controller deployment, reconstructed control-session bootstrap, SQL replay/clean-marker decision protocol, compiled descriptor/CLI admission, hard physical cutoff for a context-ignoring driver, re-admission authority, or activation path |
> **2026-09-01 cleanup status correction:** the preceding writer-fence row's
> final blocker list is historical only where it mentions a hard physical
> cutoff. The Open/Close row and the detailed lifecycle section below supersede
> that one item. All other listed registration, coordination, recovery,
> re-admission, operational-approval, and activation blockers remain open.

> **2026-09-01 process-death SQL decision correction:** the preceding
> writer-fence row's `SQL replay/clean-marker decision protocol` blocker is
> also historical. The production read source now classifies the crash chain,
> marker, target catalog, target authorization graph, and twelve-domain
> business fingerprint in the same `REPEATABLE READ, READ ONLY` transaction.
> `stopped55 + absent` remains HOLD pending a newly authorized full stop-chain
> retry; `dirty56 + absent` remains HOLD pending newly authorized Schema56 SQL
> replay; `dirty56 + exact` remains HOLD pending newly authorized clean-marker
> repair; `clean56 + exact` remains HOLD pending Schema57; every other
> combination is inconsistent HOLD. The frozen PG16 target is 1,128 catalog
> rows and 600 authorization rows. Two isolated PG16 clusters prove absent,
> exact, and transaction-local drift refusal, and the managed run leaves zero
> labelled residue. This component performs no SQL replay, marker mutation,
> role/HBA change, re-admission, registration, or activation. Remaining
> blockers include the concrete PostgreSQL SQL/marker driver, reconstructed
> production control sessions, re-admission authority, registration, and
> operational activation.

> **2026-09-01 SQL-action authorization foundation:** three actionable HOLD
> outcomes now map to three distinct package-private action codes. A new
> request binds a stable read-only recovery-condition digest, exact action,
> selector, stopped receipt, manifest, nonce, requester, and a maximum
> two-minute window. The stable digest includes every durable crash-chain,
> marker, target-catalog, target-authorization and business fact plus the
> external authority, but deliberately excludes the transient crash-owner ID
> and epoch so a fresh exclusive-owner read can compare it after approval.
> Callback evidence requires separate security and
> operations approvals plus four mutually distinct requester/approver/consumer
> identities and the same closed external authority. clean56 and inconsistent
> HOLDs cannot produce a request. A standalone external-control-database add-on
> reuses the existing four NOLOGIN roles but creates a separate one-shot table
> and consume function; issuer has only column-level insert, consumer has only
> select plus function execution, and auditor has only select. PG16 proves the
> object roster and role/ACL boundary with zero labelled residue. A fixed-SQL
> Go consumer now reads every issuer fact in one `SERIALIZABLE` transaction,
> reconstructs and validates the two approvals, calls only the one-shot
> `SECURITY DEFINER` consume function, durably commits, and only then invokes
> its callback. A consumer-role PG16 race gate proves one winner, replay
> refusal, callback-failure consumption, observation-splice refusal and zero
> labelled residue. A separate coordinator now waits for exactly one completed
> authorization callback, acquires a fresh exclusive crash owner, rereads and
> reclassifies the complete recovery snapshot, compares the stable condition
> and exact action, and calls a package-private executor only while that owner
> callback remains live. Duplicate authorization callbacks and target drift
> are refused before the executor. A package-private protocol executor now
> loads only the compiled migration-56 source, verifies its exact SHA-256 and
> single outer transaction envelope, strips that envelope, and routes the
> three authorized recovery actions through fixed marker/SQL driver methods.
> Every effect result is treated as an unknown commit and followed by a fresh
> state resolution before the next effect. It rejects concurrent re-entry,
> mutated approval evidence, source drift, unexpected fresh state, and any
> route outside the three actionable HOLDs. The driver is still an interface:
> there is not yet a concrete PostgreSQL SQL/marker implementation, so no
> action authorization currently reaches a database mutation.

| Remote host-agent coordinator client | **Implemented only as an unregistered package-private candidate** | The identity-pinned HTTP transport is adapted to the host-root coordinator interface with separate local/transport lease lifetimes, one active local lease, and idempotent closed-admission fail-stop/release. The independently operated distributed lease, durable epoch, credential/HBA mutation server and its deployment remain absent | `internal/platform/migration/schema56_postgres_external_admin_plane_remote_host_coordinator_candidate.go`; `TestSchema56PostgresExternalAdminPlaneRemoteHostCoordinatorComposesHTTPTransportAndHostRoot`; `SCHEMA56_REMOTE_HOST_COORDINATOR_MTLS_RACE_OK|1` |
| Durable local host-coordinator backend | **Implemented only as an unregistered package-private candidate** | A separate owner-only controller table and eight fixed `SECURITY DEFINER` functions persist exact selector binding, change/crash token digests, ordered credential/HBA receipts and monotonic crash epochs without advisory/session locks. A row-lock guard spans token validation, the bounded caller-supplied host effect and receipt commit; takeover cannot cross that window, while a stale serializable snapshot is safely refused and explicitly retried. The fixed-SQL Go store has no DDL or direct table access. A PostgreSQL-backed coordinator implements the host-root lease interfaces, and an owned-process constructor composes it from the already-attested one-connection controller pool plus an explicit host actuator. PG16/race proves single-winner acquisition, stale-token refusal, guarded takeover, restart persistence and strict-mTLS end-to-end sequencing. Concrete local credential/HBA primitives, the five-session truth source, authenticated Unix channel, current root actuator and bounded accept-loop lifecycles now exist. Only an example-disabled candidate root-host command/socket unit exists; controller-to-agent production activation and deployment are still absent, so this remains neither production host authority nor a Schema 56 migration authority | `db/provision-schema56-controller-host-coordinator.sql`; `schema56_postgres_external_admin_plane_protocol_controller_postgres_host_store_candidate.go`; `schema56_postgres_external_admin_plane_protocol_controller_postgres_host_coordinator_candidate.go`; `TestSchema56PostgresExternalAdminPlaneProtocolControllerPostgresHostCoordinatorGuardsEffectPG16`; `TestSchema56PostgresExternalAdminPlaneProtocolControllerOwnedProcessPostgresHostCoordinatorPG16`; `SCHEMA56_CONTROLLER_HOST_COORDINATOR_PG16_RESTART_RACE_OK|1` |
| Local Linux host-agent privilege boundary | **Both socket-activation endpoints remain candidate-only and example-disabled; Docker exercises both FD3 claimants, the live five-session channel, and the root host-agent effects chain** | Reciprocal Linux `SO_PEERCRED` pins UID 65532 and UID 0 on the two canonical Unix channels. The managed PG16 gate acquires real outer/migration locks, constructs exact C1/C2/K, derives and reattests the selector, pre-closes the HBA, and runs the actual UID 0 host-agent plus UID 65532 client. Real wire operations fence two credential roles, atomically replace/reload the exact closed HBA, and attest NULL passwords for the complete required-name roster with fresh PostgreSQL OIDs. The exact request is derived from a structurally validated test-built role/ACL receipt and consumed through `attestExactRolePasswordsNull`; this proves receipt handoff semantics but not production-adapter issuance or its upstream evidence. Local protocol-root and generation-43 actual controller/coordinator normal releases both pass. The gate preserves clean55, removes disposable roles, restores HBA, and reports zero exact-run residue. Static tests keep this scope unregistered; `.example` units remain disabled and `ReleaseSchemaMax` remains 54 | `cmd/schema56-host-agent-candidate/main_linux.go`; `schema56_postgres_external_admin_plane_protocol_controller_control_session_attestor_socket_activation_linux_candidate.go`; `schema56_postgres_external_admin_plane_protocol_controller_control_session_attestor_scope_linux_candidate.go`; `schema56_postgres_external_admin_plane_command_fixture_linux_test.go`; `tests/candidates/schema56_controller_journal/run.ps1`; `TestSchema56ControllerLiveHostAgentEffectsProbe`; `SCHEMA56_MIGRATION_COMMAND_CONTROL_SESSION_FD3_CLAIMED_UID65532_OK|1`; `SCHEMA56_ROOT_HOST_AGENT_LIVE_PASSWORD_NULL_ATTESTATION_PG16_OK|1`; `SCHEMA56_VALIDATED_TEST_BUILT_ROLE_ACL_RECEIPT_EXACT_HANDOFF_OK|1`; `SCHEMA56_PROTOCOL_ROOT_LIVE_EFFECTS_NORMAL_RELEASE_OK|1`; `SCHEMA56_ACTUAL_CONTROLLER_COORDINATOR_LIVE_EFFECTS_NORMAL_RELEASE_OK|1`; `SCHEMA56_ROOT_HOST_AGENT_LIVE_EFFECTS_TEST_HBA_RESTORED_OK|1` |
| Owned remote controller process | **Implemented only as an unregistered package-private candidate; shared PKI plus simultaneous fail-stop, normal-release mutation, real external-authorization consumption, authorized crash-owner acquisition, and all three PostgreSQL HOLD observations are executable-gated** | The managed Docker command gate proves shared controller/coordinator PKI, actual UID 65532 controller/coordinator/root-host-agent processes, read-only resolve, authenticated `FAIL_STOP_CHANGE`, and migration-runtime generation-42 acquire/fail-stop. Both journals persist linked committed fail-stop operations and the coordinator remains `IDLE_CLOSED`. A live generation-43 five-session scope then sends real credential/HBA/password-null effects through the actual controller and coordinator; both journals persist linked normal `RELEASE_CHANGE`, both ledgers retain non-null credential/HBA receipts, and the coordinator returns to `IDLE_CLOSED`. The password-null request crosses the process chain as an exact request derived from a fully validated test-built receipt containing live role OIDs. A separate isolated fixture gives the real issuer LOGIN only the selector and identity digests, inserts one constructor-derived four-party/two-approval authorization, and hands the request to a distinct UID 65532 process that owns the actual migration runtime. That runtime's consumer-only PostgreSQL pool durably consumes the row before exactly one callback; replay is refused before callback and the final database audit requires the consumed pair. Inside that authorized callback the same runtime root acquires and releases the exact crash owner through the real controller/coordinator chain. Both journals contain linked committed `ACQUIRE_CRASH`/`RELEASE_CRASH` operations, both ledgers end in `CRASH_RELEASED`, and the coordinator host returns to `IDLE_CLOSED` with the first monotonic crash epoch. Three additional independent issuer rows, bound to one shared stopped receipt but distinct request/facts/nonce values, are consumed inside the already-live UID 65532 five-session service. Between two host-agent requests, while the same one-shot attestor scope remains claimed, the service stages a disposable test-built durable stopped55→dirty56→clean56 chain on pinned C1 and invokes the production `schema56PostgresAdminPlaneProcessDeathPostgresSource` after each commit. The production recovery candidate returns only `HOLD_STOPPED55`, `HOLD_DIRTY56`, and `HOLD_CLEAN56`; every authorization replay is refused. The disposable marker is restored to clean55 and the temporary crash schema is removed before the actual normal release proceeds. Across the earlier standalone crash and these three source observations, four authorization rows are durably consumed, both journals/ledgers persist four linked crash acquire/release lifecycles, and the coordinator returns to `IDLE_CLOSED` at crash epoch four. Neither consumer receives issuer credentials, no sixth target session is opened, and the source itself does not alter the marker. This proves real issuer-row to runtime-root consumption, crash-owner ownership, real five-session PostgreSQL process-death snapshots, and all three HOLD classifications. It does not prove production operator identity/policy issuance, production stop-chain issuance of the staged records, SQL replay/clean-marker decision, or automatic resume. Production-adapter role/ACL receipt issuance and the full migration-command handoff remain unproven. HBA restoration, clean55, clean command drain, and zero exact-labelled residue are required | `internal/platform/migration/schema56_postgres_external_admin_plane_protocol_controller_remote_process_candidate.go`; `internal/platform/migration/schema56_postgres_external_admin_plane_process_death_runtime_probe_linux_test.go`; `internal/platform/migration/schema56_postgres_external_admin_plane_command_fixture_linux_test.go`; `tests/candidates/schema56_controller_journal/command_fixture/main.go`; `TestSchema56ControllerCommandAcquireFailStopProbe`; `TestSchema56MigrationRuntimeAcquireFailStopProbe`; `TestSchema56MigrationRuntimeIssueProcessDeathAuthorizationProbe`; `TestSchema56MigrationRuntimeConsumeProcessDeathAuthorizationProbe`; `TestSchema56MigrationRuntimeIssueProcessDeathSourceAuthorizationProbe`; `TestSchema56ControllerLiveHostAgentEffectsProbe`; `SCHEMA56_CONTROLLER_COORDINATOR_SHARED_PKI_BINDINGS_OK|1`; `SCHEMA56_CONTROLLER_COORDINATOR_CHANGE_FAIL_STOP_PERSISTED_CLOSED_OK|1`; `SCHEMA56_MIGRATION_RUNTIME_COORDINATOR_FAIL_STOP_PERSISTED_CLOSED_OK|1`; `SCHEMA56_MIGRATION_RUNTIME_PROCESS_DEATH_AUTHORIZATION_ISSUED_PG16_OK|1`; `SCHEMA56_MIGRATION_RUNTIME_PROCESS_DEATH_AUTHORIZATION_CONSUMED_ONCE_PG16_OK|1`; `SCHEMA56_MIGRATION_RUNTIME_PROCESS_DEATH_AUTHORIZATION_DURABLY_CONSUMED_PG16_OK|1`; `SCHEMA56_MIGRATION_RUNTIME_AUTHORIZED_CRASH_OWNER_ACQUIRE_RELEASE_PG16_OK|1`; `SCHEMA56_MIGRATION_RUNTIME_AUTHORIZED_CRASH_OWNER_PERSISTED_CLOSED_OK|1`; `SCHEMA56_MIGRATION_RUNTIME_PROCESS_DEATH_SOURCE_AUTHORIZATION_ISSUED_PG16_OK|1`; `SCHEMA56_MIGRATION_RUNTIME_PROCESS_DEATH_POSTGRES_SOURCE_STOPPED55_HOLD_PG16_OK|1`; `SCHEMA56_MIGRATION_RUNTIME_PROCESS_DEATH_POSTGRES_SOURCE_DIRTY56_HOLD_PG16_OK|1`; `SCHEMA56_MIGRATION_RUNTIME_PROCESS_DEATH_POSTGRES_SOURCE_CLEAN56_HOLD_PG16_OK|1`; `SCHEMA56_MIGRATION_RUNTIME_PROCESS_DEATH_SOURCE_CRASH_OWNER_PERSISTED_CLOSED_OK|1`; `SCHEMA56_VALIDATED_TEST_BUILT_ROLE_ACL_RECEIPT_EXACT_HANDOFF_OK|1`; `SCHEMA56_ACTUAL_CONTROLLER_COORDINATOR_LIVE_EFFECTS_NORMAL_RELEASE_OK|1`; `SCHEMA56_ACTUAL_CONTROLLER_COORDINATOR_NORMAL_RELEASE_PERSISTED_CLOSED_OK|1`; `SCHEMA56_CONTROLLER_REMOTE_PROCESS_CONFIG_RACE_OK|1` |
| CLI candidate admission | Exact descriptor lookup; `candidate-up-to 56` is rejected because target 56 has no compiled descriptor | `cmd/migrate/main.go:161-181` |
| Ordinary release ceiling | Schema54 | `internal/platform/migration/migration.go:27-30`; `ReleaseSchemaMax = 54` |
| Canonical migration | Present as immutable candidate source, not production authority | `migrations/000056_finality_authority_foundation.up.sql`; compiled SHA-256 `5e65da330d68f4374e72d3e99fde19c7717861f30df6297f34b78aaef79b1de3` |

Current controller counts supersede the historical counts embedded in the long
writer-fence row above: the authenticated HTTP surface and fixed executor now
have eleven mutation operations, and the session-ledger provisioner has ten
functions. The added operation is `TERMINATE_CRASH_CONTROL_SESSIONS`; the added
function records its durable one-way state and exact roster digest. Neither
change registers Schema56 or raises the release ceiling.

The practical result is fail-closed: the production command can migrate only
through released Schema54, and the exceptional candidate path recognizes only
the exact Schema55 repair descriptor. Schema55 is accepted only from clean
Schema54, or as an already-clean-55 no-op. Schema56 has no descriptor and no
factory, so CLI and public Runner admission both reject it. The legacy scaffold
still refuses; the new executor is package-private, requires a composed external
provider and live non-transferable lease, and cannot be selected by arguments,
environment, migration files, or ordinary Runner APIs.

There is deliberately no `CandidateSchemaMax` range and no rule of the form
“all targets at or below N may skip the hook.” `RepairCandidateSchemaVersion`
is the identity of one exceptional repair target, not a ceiling. Changing a
numeric maximum cannot authorize another target. Every future target must be
added as one exact `StoppedSafe` descriptor with its exact adjacent base and a
non-nil compiled PostgreSQL factory in the same reviewed change.

## 2. Implemented Go lifecycle

The target hook is internal. It cannot be selected by a CLI argument,
environment variable, migration filename, or injected SQL string. Candidate
admission begins with an exact compiled descriptor lookup. A `StoppedSafe`
target is available only when that same descriptor contains a non-nil factory
and the factory builds a non-nil preflight instance.

```mermaid
sequenceDiagram
    participant R as "W2C migration Runner"
    participant G as "forwardGuardDriver"
    participant P as "compiled target preflight"
    participant D as "PostgreSQL migrate driver"

    R->>R: Resolve exact compiled descriptor and Mode
    R->>G: Lock with descriptor-derived policy
    G->>D: Lock
    G->>D: Version
    G->>G: Validate clean forward target
    G->>P: Prepare while driver lock is held
    P-->>G: Stop receipt
    G->>G: Validate non-zero receipt fields
    G->>P: VerifyCommittedStop(before dirty)
    G->>D: SetVersion(target, dirty=true)
    Note over D: Future target migration body would run here
    G->>P: VerifyCommittedStop(before clean)
    G->>D: SetVersion(target, dirty=false)
    G->>D: Unlock
```

The implemented invariants are:

1. CLI, Runner admission, policy creation, `Prepare`, and marker verification
   are selected by the exact descriptor and its `Mode`, never by a numeric
   candidate range.
2. The sole `Repair` descriptor is exactly target 55, required base 54, and a
   nil factory. No other target may use `Repair`; target 55 may not be relabeled
   `StoppedSafe` to alter its contract.
3. Every future candidate must use `StoppedSafe`, must be adjacent to its exact
   `RequiredBase`, and must provide a non-nil compiled factory. A hypothetical
   target 56 would therefore require `{Target:56, RequiredBase:55,
   Mode:StoppedSafe, Factory:non-nil}`. That descriptor does not exist.
4. The legacy non-context `UpToCandidate` API admits only the exact repair
   descriptor. Protected `StoppedSafe` targets require
   `UpToCandidateContext`, so prepare and both marker checks share caller
   cancellation.
5. `Prepare` executes after the wrapped driver lock and under the same caller
   cancellation boundary. Each prepare or verification call receives a
   30-second context timeout.
6. A `Prepare` refusal causes `Lock` to release the underlying driver lock. No
   `SetVersion` call has occurred, so the migration marker stays clean at its
   original version.
7. `Prepare` must return a receipt whose `Current` and `Target` match the
   request and whose `StopStateSHA256`, `CatalogSHA256`, and `BusinessSHA256`
   are all non-zero. Invalid evidence is rejected before the dirty marker.
8. The receipt is only an in-memory comparison token. Database roles,
   memberships, ACLs, sessions, catalog objects, and business rows remain
   authoritative. A real `VerifyCommittedStop` must reread PostgreSQL; it may
   not merely echo or hash the receipt.
9. The stopped state is verified twice: immediately before the dirty target
   marker and immediately before the clean target marker. Duplicate dirty
   markers, a clean marker without exactly one dirty marker, and changed stop
   state are rejected.
10. A failure before the dirty marker leaves clean Schema55. A failure before
   the clean marker deliberately leaves the target dirty; it must never report
   a clean candidate after loss of the stopped-safe invariant.
11. `Unlock` clears only the in-memory hook and receipt. It deliberately does
   not restore database capabilities revoked by `Prepare`. A crash or migration
   failure after a successful prepare must therefore remain stopped-safe.

The lifecycle ordering is covered by
`TestTargetForwardPreflightLifecycleIsInsideDriverLock` and refusal, invalid
receipt, changed-before-dirty, changed-before-clean, exact-base, and unlock
tests in `internal/platform/migration/forward_preflight_test.go`. These are
protocol tests with fakes; they are not PostgreSQL quiescence evidence.

### 2.1 Descriptor validation is the admission boundary

`candidateTargetDescriptor` binds `Target`, `RequiredBase`, `Mode`, and
`Factory`. Validation requires a non-zero key equal to `Target`, an adjacent
base without unsigned overflow, and a target above the ordinary release
ceiling. It then enforces one of two closed modes:

- `Repair`: only target 55, only required base 54, and only a nil factory;
- `StoppedSafe`: a target distinct from and later than the repair target, with
  a non-nil factory.

`IsCompiledCandidateTarget` performs this exact validation for CLI admission.
`UpToCandidateContext` repeats exact descriptor lookup for Runner admission,
copies the descriptor's required base into the forward policy, and sets
`targetPreflightRequired` from `Mode == StoppedSafe`. The guard then dispatches
`Prepare` and both `VerifyCommittedStop` calls from that policy bit. An absent,
malformed, wrong-key, non-adjacent, unknown-mode, or nil-factory descriptor
fails closed.

The current compiled descriptor map has one entry—repair 54 to 55—and building
preflights from it produces zero stopped-safe hook instances. This is not an
“empty maximum range”; it is an exact allowlist with no Schema56 member.

### 2.2 Bounded same-session PostgreSQL migration lock

`boundedPostgresLockDriver` opens and exclusively owns a dedicated `*sql.DB`
pool separate from the Runner's general-purpose database pool. The owned pool
is fixed to `MaxOpenConns=1` and `MaxIdleConns=1`, with no idle-time or lifetime
rotation. It reserves the sole `*sql.Conn` and constructs the upstream
golang-migrate PostgreSQL driver on that exact connection. Before
`postgres.WithConnection`, it forces the session `search_path` to exactly
`public`, passes `SchemaName: "public"`, and derives the upstream-compatible
advisory-lock ID from the canonical database/public/migration-table tuple. A DSN
that supplies an attacker-controlled schema therefore cannot redirect the
cached marker table or lock ID. Advisory-lock probes, unlock, version reads,
marker writes, and migration SQL share this PostgreSQL session. The wrapper
implements `Lock`/`Unlock` and explicitly wraps `Run`, `Version`, `SetVersion`,
and `Drop` behind the same protected-operation single-flight gate:

1. `Lock` synchronously polls `pg_catalog.pg_try_advisory_lock($1)` on the
   reserved migration session every 100 milliseconds for at most 30 seconds.
2. When `Lock` returns, no background acquisition goroutine remains. A clean
   timeout after completed negative probes is retryable. An ambiguous probe
   error triggers fail-stop destruction of the exclusively owned session.
3. `Unlock` calls `pg_catalog.pg_advisory_unlock($1)` on the same session. An
   error or a `false` result closes the session and marks the wrapper closed;
   subsequent lock attempts fail.
4. Generic driver `Open(databaseURL)` is rejected. Reopening through the
   upstream URL factory could lose the explicitly reserved same-session lock
   contract, so it fails with `ErrMigrationDriverFactoryUnsupported`.
5. A protected lock generation captures, sets, proves, and later restores the
   application name, exact `public` search path, read-committed defaults/current
   isolation, synchronous commit, read-write mode, zero session/transaction idle
   timeouts, and zero parallel workers. Restore ambiguity destroys the owned
   session instead of returning it to ordinary migration work.

Normal fail-stop destruction still closes the upstream driver's dedicated
`*sql.Conn` and then its exclusively owned one-connection pool. In addition,
construction captures the underlying pgx `net.Conn` before golang-migrate can
use it. If protected work does not drain, or an upstream call keeps the state
mutex beyond the driver deadline, the wrapper first atomically closes all future
admission, sets an immediate network deadline, and closes that exact socket
without acquiring the `database/sql` connection lock. A short bounded
post-cutoff interval allows the interrupted call to release; if it still does
not, `Close` returns fail-closed and one idempotent finalizer completes upstream
and pool cleanup when the call eventually releases. The abandoned call itself
returns `ErrMigrationDriverClosed` even if its wrapped implementation later
reports success. Unit race coverage exercises both a context-ignoring protected
callback and an upstream call that retains the state mutex. Live PostgreSQL 16
coverage executes `pg_sleep(30)`, forces the cutoff, observes the exact backend
PID disappear, deletes its exact temporary migration table, and then passes the
closed-world authority classifier. This closes the former hard-cleanup P1; it
does not register Schema56 or provide re-admission authority.

golang-migrate's own finite `LockTimeout` can return without joining its
`Driver.Lock` goroutine. That would permit a late lock acquisition or an
in-progress target `Prepare` to outlive Runner policy cleanup. The Runner
therefore sets the library timer to `time.Duration(1<<63-1)`, the MaxInt64
fail-stop barrier. This value is not the operational wait budget: the bounded
driver owns the 30-second advisory-lock deadline, and the target hook owns its
30-second prepare/verify deadlines. The library timer is intentionally unable
to win the race.

These semantics are tested in
`internal/platform/migration/postgres_lock_driver_test.go`, including polling,
bounded synchronous timeout, retry after a clean timeout, ordered upstream-then-
owned-pool close, idempotent close, and the MaxInt64 watchdog invariant. The
real-PostgreSQL
`TestBoundedPostgresLockDriverAmbiguousUnlockDiscardsOwnedSession` has also
passed: the first driver retained the server lock while its unlock result was
forced to `false`; fail-stop close discarded that physical session; a second
independent one-connection driver then acquired the same advisory-lock ID.
This PASS proves ambiguous-unlock session discard only. It does not implement
or validate the Schema56 business-writer drain.

For a `StoppedSafe` target only, the outer operation-lock transaction assigns
transaction-local reviewed GUCs and reads its exact live identity after
acquiring the outer advisory lock. Only after the bounded migration driver
acquires its advisory lock does its private provider configure the equivalent
session-scoped contract, capture the values for restoration, and bind the
second identity. Both live attestations verify application name, PID,
`backend_start`, `session_user`, `current_user`, database OID/name, cluster
identifier, safe GUCs, and the exact advisory-lock key through
`pg_catalog.pg_locks`. The pair must have distinct PIDs, one cluster and role,
and the same target database.

The base capabilities expose no raw connection. Immediately before each
`Prepare` or `VerifyCommittedStop`, the guard derives a new shared phase lease
for the pair. Callback cleanup cancels the phase context and permanently revokes
that lease; copying its context with `context.WithoutCancel`, saving the returned
set, or saving an individual derived capability cannot extend authority. The
typed destructive call additionally requires an internal joint token, both
fresh capabilities, and exact typed drain input. The outer lifecycle gate is
held continuously from its `pg_locks` attestation through migration reattestation
and destructive statement return, so outer rollback/revoke cannot cross an
attest-then-act gap. Migration `Run`/marker operations and the drain cannot
overlap on the pinned driver session. Identity work retains a separate
five-second budget. The provider refuses before `Lock`, after `Unlock`, on a
lost advisory lock, during closing, or across a lock generation. Release targets
and the exact Schema55 repair skip this path.

The opt-in PostgreSQL 16 tests verify both live identities, canonical marker
schema despite a hostile DSN search path, disabled idle timeout, lost-lock
refusal, and unchanged `public.schema_migrations`. These tests prove the isolated
control-session boundary only; they do not wire or execute a production drain.

### 2.3 Open and Close resource ownership

Runner construction and driver rebinding close partially acquired resources in
reverse ownership order:

- failure while opening, pinging, reserving from, or constructing the bounded
  upstream driver closes every acquired `*sql.Conn` handle and the exclusively
  owned one-connection pool;
- failure while building compiled preflights closes a non-nil failed factory
  result, every previously built hook, the migration driver and its exclusive
  pool, and the separate general SQL pool;
- failure while rebinding hooks through `Open` closes a non-nil failed rebound
  hook and all earlier rebound hooks; failure then closes the newly opened
  underlying driver;
- failure to construct the golang-migrate instance closes the forward driver,
  all compiled hooks, the bounded migration connection and exclusive pool, and
  the separate general SQL pool;
- `forwardGuardDriver.Close` is idempotent and closes all target hooks plus the
  wrapped driver; the wrapped bounded driver first returns the connection
  through upstream close and then closes its owned pool. `Runner.Close` joins
  migrate source/database close errors with general SQL-pool close.

Cleanup errors are joined with the primary failure rather than discarded.
Target hooks are closed in deterministic reverse target order. The Open/Close
tests in `internal/platform/migration/forward_preflight_test.go` verify rebound
cleanup and idempotence. A future Schema56 factory must obey this ownership
contract, but no such factory exists.

### 2.4 Unregistered Schema56 PostgreSQL scaffold

`internal/platform/migration/schema56_postgres_preflight.go` now contains a
concrete hook type, read-only inventory queries, and mutation SQL builders. It
is intentionally absent from `compiledCandidateTargetDescriptors` and
`compiledTargetForwardPreflights`. Its compiled approved manifest returns four
zero digests. `Prepare` validates inputs and static inventories, checks that
empty manifest before the database nil check, and returns
`ErrSchema56PostgresPreflightNotApproved`; `VerifyCommittedStop` does the same.
There is no reachable PostgreSQL executor and neither method can manufacture a
receipt.

The scaffold currently constructs and unit-tests these lower-level pieces:

- exact inventories of 19 writer capabilities, 5 fixed LOGINs, 53
  minimum/defensive function identities (4 are retired or stub seal-only
  surfaces), and 70 protected relations in a global lock order;
- catalog-derived recursive LOGIN/membership/binding discovery, broad
  `w2cpay_*_login` classification output, function and relation catalog
  inventory, effective function/table privileges, column/sequence/default ACLs,
  database admission, owner sessions, and live non-system writer discovery;
- a single ordered authorization-graph inventory over arbitrary user-created
  roles, PostgreSQL 16 membership options, role/database settings, database and
  schema ACLs/owners, relations, columns, sequences, functions, default ACLs,
  and RLS bindings, plus a separate inventory of the migration principal's
  observed superuser/ownership/backend-termination prerequisites;
- an exact dedicated-cluster admission-fence state machine that binds the
  already-committed target fence, reads rather than accepts the four-database
  roster, closes only `postgres`, `template0`, and `template1` from C2 in one
  synchronous transaction, and resolves every execution result through
  independent C1+K all-false observations;
- builders for owner/capability/LOGIN `NOLOGIN`, credential destruction,
  database `CONNECT` revocation, exact function `EXECUTE` revocation, protected
  relation DML revocation, ordered business locks, and deterministic
  length-delimited row hashing;
- the complete target-database-wide drain construction: a cluster-control
  statement that sets target `ALLOW_CONNECTIONS false`, exact PID plus
  `backend_start` allowlisting for reserved target control sessions,
  termination of every other target-database backend, and refusal queries for
  prepared transactions, database replication slots, subscriptions, and
  logical-apply backends;
- an exact dedicated-cluster backend-drain state machine that consumes the
  known-committed four-database admission receipt, derives rather than accepts
  the roster and C1/C2/K, and binds outer, migration, C1, C2, K, and the
  credential/HBA-receipt-bound retained host admin. Its fixed
  Observe and exact-candidate Signal SQL cover the clean55 marker, global
  prepared/replication/subscription hazards, a strict PG16 worker profile,
  every backend type, complete candidate fingerprints, direct per-signal
  exact-six reattestation, unknown-result resolution, and two strictly
  ordered fresh-zero rounds. Its private receipt is drain-only evidence and
  deliberately grants no stopped, lease, role/ACL, forward, or re-admission
  authority; and
- two business refusal predicates. The first detects inconsistent PAID
  projection/allocation totals. The second is a separate anti-join for positive,
  successful, confirmed, finality-satisfied V2/V3 authority with no Allocation,
  including the SQL088 second transfer. These predicates are a reviewed lower
  bound only, not a complete SQL088 or Schema55 business audit.

Builder tests prove string construction, static completeness, ordering,
identifier validation, and fail-closed absence from the registry. The optional
clean-55 PostgreSQL inventory smoke executes only read-only queries and may
assert the unallocated-authority row count supplied by its fixture. Separate
destructive disposable-PG16 tests execute the target connection fence, exact
four-database cluster-admission fence, exact-six cluster backend drain, and
isolated role/ACL state machine. The commit-capable fences include a
post-commit synthetic transport error and durable post-state resolution. They
deliberately leave their databases and roles fenced. The cluster-drain test
pins and removes one extra client from each of the exact four databases,
resolves a lost signal response, keeps all six allowlisted sessions alive, proves
every fresh connection attempt fails, and preserves the clean-v55 marker. None
persists a stopped55 receipt, exercises process-crash recovery, runs `000056`,
verifies target 56, or activates writers.
No builder or test in this scaffold is production acceptance evidence.

## 3. Receipt contract and unresolved phase semantics

The current Go receipt contains:

```text
Current
Target
StopStateSHA256
CatalogSHA256
BusinessSHA256
```

A future target-56 implementation must freeze a canonical, versioned encoding
for each hash:

- `StopStateSHA256`: the resolved LOGIN roster, role attributes, membership
  edges and options, direct/effective writer privileges, owner separation,
  connection admission state, and zero relevant backends;
- `CatalogSHA256`: the exact approved base function bodies, triggers,
  constraints, indexes, owners, security-definer settings, ACLs, restore
  domains, and migration metadata;
- `BusinessSHA256`: the bounded canonical audit of chain evidence,
  allocations, invoice aggregates/status history, outbox, fulfillment holds,
  recovery/activation state, and the SQL088 paid-but-unallocated-authority
  condition.

The implementation must define phase-specific verification. Before the dirty
marker, the base Schema55 catalog and business digests must still equal the
prepared receipt. Before the clean marker, the capability stop digest must
still match, while catalog verification must use the reviewed Schema56 target
manifest rather than incorrectly demanding that the pre-migration Schema55
catalog remain byte-identical after legitimate DDL. Any permitted business
transformation must likewise have an explicit target digest contract.

The current generic receipt is not persisted, signed, or usable as a restart
token, and the Schema56 scaffold never produces one. Its four compiled contract
digests are deliberately zero. Durable operator evidence, resume identity,
canonical serialization, unknown-commit facts, exact control-session identity,
the migration source hash, and the relationship between a persisted receipt and
the in-memory comparison token are all still unimplemented.

The approved design needs a three-state manifest/receipt, not one timeless
digest comparison: stopped clean Schema55, dirty Schema56 after the exact
source-hashed migration begins, and verified clean Schema56. Each transition
must bind the applicable catalog and business contract plus the durable fence
and exact control-session set. Clean Schema56 remains stopped; it is not an
implicit writer-activation state.

## 4. Exact writer capability fence

The future preflight must fence exactly these 19 current writer capability
groups. Capability names are not LOGIN identities; the capability roles must
remain `NOLOGIN`, and every effective or bound LOGIN must be derived at runtime.

| # | Capability | Authoritative LOGIN source | Writer category |
|---:|---|---|---|
| 1 | `w2cpay_api` | fixed `w2cpay_api_login` | Invoice creation/cancellation and fulfillment ACK |
| 2 | `w2cpay_worker` | fixed `w2cpay_worker_login` | Invoice expiry, hold timeout, webhook/fulfillment dispatch |
| 3 | `w2cpay_watcher` | fixed `w2cpay_watcher_login` | Legacy V2 discovery lease/commit/failure |
| 4 | `w2cpay_finality_attestor` | `chain.chain_finality_attestor_principals.login_role_name` | Finality probes and attestations |
| 5 | `w2cpay_discovery_collector` | `chain.chain_discovery_collector_bindings_v3.login_role_name` | Independent V3 observations |
| 6 | `w2cpay_discovery_aggregator` | `chain.chain_discovery_aggregator_bindings_v3.login_role_name` | V3 aggregation |
| 7 | `w2cpay_discovery_promoter` | `chain.chain_discovery_promoter_bindings_v1.login_role_name` | V3 promotion |
| 8 | `w2cpay_discovery_recovery_requester` | V2 recovery principals with requester duty | Recovery request mutation |
| 9 | `w2cpay_discovery_recovery_security` | V2 recovery principals with security-reviewer duty | Recovery decision mutation |
| 10 | `w2cpay_discovery_recovery_operations` | V2 recovery principals with operations-approver duty | Recovery decision mutation |
| 11 | `w2cpay_discovery_recovery_executor` | V2 recovery principals with executor duty | Promotion abandonment and aggregation invalidation |
| 12 | `w2cpay_activation_requester` | `chain.chain_activation_principals_v1.login_role_name` | Activation request mutation |
| 13 | `w2cpay_activation_security_reviewer` | activation principals with security-reviewer duty | Activation decision mutation |
| 14 | `w2cpay_activation_operations_approver` | activation principals with operations-approver duty | Activation decision mutation |
| 15 | `w2cpay_activation_revoker` | `chain.chain_activation_revoker_bindings_v1.login_role_name` | Activation revocation |
| 16 | `w2cpay_activation_impact_assessor` | activation-impact principals with assessor duty | Revocation-impact assessment creation |
| 17 | `w2cpay_activation_impact_approver` | activation-impact principals with approver duty | Paid-delivery containment and manual-review hold mutation |
| 18 | `w2cpay_matcher` | fixed `w2cpay_matcher_login` | Finality decision processing and exact payment matching |
| 19 | `w2cpay_reconciler` | fixed `w2cpay_reconciler_login` | Paid-payment reconciliation and containment |

The V2 recovery duties are stored in
`chain.chain_discovery_recovery_principals_v2`; activation-impact duties are
stored in `chain.chain_activation_impact_principals_v1`. Disabled, revoked, or
apparently unused binding rows must still be included in the admission drain:
status flags are business authorization, not proof that the database LOGIN has
lost privileges.

### 4.1 LOGIN derivation

The drain roster is the union of:

1. the five fixed identities `w2cpay_api_login`, `w2cpay_worker_login`,
   `w2cpay_watcher_login`, `w2cpay_matcher_login`, and
   `w2cpay_reconciler_login`;
2. every `rolcanlogin=true` role that is a direct or transitive member of any
   of the 19 capabilities, derived from the PostgreSQL catalogs rather than a
   static deployment list;
3. every `login_role_name` in the eight authoritative principal/binding
   sources for finality, collector, aggregator, promoter, recovery V2,
   activation, activation revocation, and activation impact;
4. every orphaned deployment identity matching an approved dynamic naming
   domain, including the finality pattern
   `^w2cpay_finality_[a-z0-9_]{1,48}_login$`, until the implementation proves it
   has neither a binding nor any effective writer privilege.

Production examples such as `w2cpay_discovery_a_login`,
`w2cpay_discovery_b_login`, `w2cpay_discovery_aggregator_login`, and
`w2cpay_discovery_promoter_login` are useful assertions but are not the source
of truth. Binding tables and catalog membership are authoritative.

`w2cpay_matcher` has an intentional identity-only membership in
`w2cpay_watcher` with `INHERIT FALSE` and `SET FALSE`. The manifest must retain
that exact exception without misclassifying it as inherited Watcher DML.

### 4.2 Owners and migration principal

- `w2cpay_table_owner` owns most chain/discovery/activation/fulfillment tables
  and security-definer functions.
- `w2cpay_state_owner` owns the narrow cancel/expiry, finality-matcher, payment
  matcher, and reconciliation state functions.
- Both owner roles must be `NOLOGIN`, non-escalating, excluded from runtime
  membership, and absent from active sessions. An owner inherently retains
  function authority, so revoking runtime `EXECUTE` is not a substitute for
  owner isolation.
- `w2cpay_owner` is the migration LOGIN. The preflight must prove that the
  current migration/preflight sessions are the only allowed owner sessions;
  it must reject any sibling owner backend.

Several later capability migrations create a role with `NOLOGIN` but do not
perform the full `NOINHERIT`, `RESET ALL`, ownership, membership, and ACL drift
normalization used by M25, M28, M29, M48, and M49. In particular, M37, M38,
M41, M42, M43, and M45 cannot be trusted from migration text alone. The real
preflight must inspect live catalogs and either normalize to an approved exact
state or refuse; the receipt must bind the resulting role graph.

`ALTER ROLE role RESET ALL` clears only role-global defaults. PostgreSQL stores
`ALTER ROLE role IN DATABASE database ...` defaults separately, so the current
lower-bound builder also emits an exact target-database `RESET ALL` for the
migration owner, both object owners, all 19 capabilities, and every classified
writer LOGIN. Its isolated verifier counts global, target-database, and every
other-database setting separately. Because the current mutator does not
enumerate other databases, any remaining other-database row yields unresolved
with no receipt; a production classifier must either refuse before mutation or
hash-bind and clear every exact database-scoped row.

## 5. Exact externally callable writer registry

The following function identities are the minimum current writer revoke set.
The future implementation must resolve each identity as `regprocedure`, verify
its exact owner/body/security settings, and revoke from the named capability,
`PUBLIC`, unexpected runtime capabilities, and direct LOGIN grantees. Revoking
from the expected capability alone is not an ACL-drift proof.

### 5.1 API, expiry, cancellation, and fulfillment

```text
payments.cancel_unfunded_invoice(uuid,bigint,uuid,text)
fulfillment.acknowledge_v1(uuid,uuid,uuid,bigint,bigint,bigint,bytea,bytea,varchar,varchar,varchar,bigint,varchar,varchar,inet)

payments.expire_unfunded_invoice(uuid,bigint,text)
fulfillment.process_hold_timeouts_v1(integer)

webhook.materialize_outbox_events_v1(integer)
webhook.claim_deliveries_v1(uuid,integer,integer)
webhook.renew_delivery_lease_v1(uuid,uuid,bigint,integer)
webhook.complete_delivery_v1(uuid,varchar,uuid,integer,uuid,bigint,integer,bytea,text,inet,inet)
webhook.fail_delivery_v1(uuid,varchar,uuid,integer,uuid,bigint,boolean,varchar,integer,bytea,text,inet,inet)
```

The first two functions are API writers. Invoice expiry, hold timeout, and the
five dispatcher functions are Worker writers. `w2cpay_api` also retains
intent/invoice/reservation/idempotency and other administrative direct DML from
the early runtime grants. Therefore stopping only the two named API functions
is insufficient: the API LOGIN must be `NOLOGIN` and drained, and all direct
DML on the target snapshot relations must be revoked or proven inaccessible in
the committed stop state.

The old manual-review no-valid-payment function is not a current API writer;
M16 revoked its runtime execution. It must remain non-executable by runtime
roles as a defensive assertion.

The owner-only trigger functions
`fulfillment.create_paid_hold_v1()`,
`fulfillment.bind_paid_delivery_v1()`, and
`fulfillment.sync_invoice_manual_review_v1()` can write fulfillment state when
an upstream Matcher, Reconciler, API, or Worker transaction fires their
triggers. They are not separate runtime `EXECUTE` grants. Their exact owner,
trigger bindings, bodies, and target relations belong in the catalog manifest
and relation-lock set.

### 5.2 Legacy Watcher V2 discovery

```text
chain.list_tron_discovery_targets_v2(uuid,uuid,bigint)
chain.claim_tron_discovery_window_v2(varchar,uuid,integer,integer)
chain.commit_tron_discovery_window_v2(uuid,uuid,bigint,uuid,uuid,integer,uuid,integer,uuid,integer,uuid,integer,uuid,integer,uuid,integer,varchar,bigint,bigint,bigint,varchar,bigint,varchar,jsonb,jsonb,bigint,varchar,bigint,varchar,jsonb,jsonb)
chain.fail_tron_discovery_window_v2(uuid,uuid,bigint,varchar,varchar,integer)
```

`list` is read-only, while `claim`, `commit`, and `fail` mutate discovery
state. M27 grants all four to `w2cpay_watcher` at
`migrations/000027_tron_dual_source_discovery.up.sql:5593-5609`. No migration
from M28 through M55 revokes that V2 grant. M37 grants isolated V3 collectors
and aggregation but does not close the V2 entrypoints.

This is a high-priority boundary defect: a retained
`w2cpay_watcher_login -> w2cpay_watcher` membership can still invoke the old
single-Watcher dual-source write path and bypass the V3 collector/aggregator
separation. The target preflight must revoke all four V2 functions, including
the read endpoint so the legacy surface is sealed, and prove zero effective
runtime `EXECUTE`. A later reviewed migration may tombstone or drop them, but
this document does not create that migration.

M25 originally granted `chain.evaluate_chain_finality_v1(uuid,bigint)` to the
Watcher. M28 revoked that grant. It is not a current Watcher writer and must not
be mistakenly restored.

### 5.3 Finality attestation

```text
chain.claim_chain_finality_probes_v1(uuid,integer,integer)
chain.ingest_chain_finality_attestation_v1(uuid,integer,uuid,bigint,varchar,varchar,varchar,bigint,varchar,bigint,varchar,bigint,varchar,timestamptz,varchar,integer,boolean,bytea,varchar,bytea,bytea,bytea,numeric,bytea,bytea,timestamptz)
chain.complete_chain_finality_probe_v1(uuid,integer,uuid,bigint,varchar,varchar,integer)
```

All three are granted only to `w2cpay_finality_attestor` by M25. The preflight
must include every bound attestor LOGIN, not only a currently running service
instance.

### 5.4 Independent V3 discovery and promotion

Collector writer functions:

```text
chain.claim_tron_discovery_window_v3(varchar,uuid,integer,integer)
chain.submit_tron_discovery_observation_v3(uuid,uuid,bigint,jsonb,jsonb,timestamptz)
chain.fail_tron_discovery_window_v3(uuid,uuid,bigint,varchar,bytea)
```

The same M37 collector grant includes the read-only
`chain.assert_tron_discovery_collector_runtime_v3(varchar)` and
`chain.list_tron_discovery_targets_v3(uuid,uuid,bigint)`. A simple fail-closed
implementation may revoke the complete externally granted collector set.

Aggregator and promoter writers:

```text
chain.claim_tron_discovery_aggregation_v3(uuid,integer)
chain.commit_tron_discovery_aggregation_v3(uuid,uuid,bigint)
chain.claim_tron_discovery_promotion_v1(uuid,integer)
chain.commit_tron_discovery_promotion_v1(uuid,uuid,bigint)
```

### 5.5 Blocked-promotion recovery V2

```text
chain.request_blocked_promotion_recovery_v2(uuid,uuid,uuid,uuid,text,bytea,bytea,integer)
chain.decide_blocked_promotion_recovery_v2(uuid,varchar,text,bytea,bytea)
chain.execute_blocked_promotion_recovery_v2(uuid,bytea,bytea)
```

These are granted respectively to requester, both independent decision roles,
and executor. The status function is read-only. M49 revoked the V1
requester/approver functions and replaced their bodies with fail-closed
SQLSTATE `55000`; the target preflight must assert that the V1 functions remain
unexecutable rather than treating them as active writers.

### 5.6 Activation, revocation, and retroactive impact

```text
chain.request_production_activation_v1(uuid,uuid,uuid,uuid,bytea,bytea,bigint,bigint,bytea,bytea,varchar,varchar,inet,inet,bytea,bytea,bytea,bytea,bytea,integer)
chain.decide_production_activation_v1(uuid,varchar,text,bytea)
chain.revoke_production_activation_v1(uuid,text,bytea,bytea)
chain.create_revoked_activation_impact_assessment_v1(uuid,bigint,bigint,text,bytea,bytea)
chain.approve_revoked_activation_impact_v1(uuid,text,text,bytea,bytea)
```

The decision function is shared by the security-reviewer and
operations-approver capabilities. Impact approval is a money-path writer: it
can disable paid delivery/outbox processing and place a fulfillment hold into
manual review.

`w2cpay_activation_verifier` has only read/verify/health/status functions and
is not one of the 19 writer groups. Its sessions can still block future DDL, so
deployment orchestration must stop it when the affected relations are changed,
and the catalog preflight must prove it has acquired no writer ACL.

### 5.7 Finality matching and reconciliation

```text
chain.process_pending_finality_for_matcher_v1(integer)
payments.process_finalized_tron_exact_matches_v1(integer)
payments.process_paid_reconciliation_v1(integer)
```

The first two functions are the only current Matcher writer entrypoints; the
third is the only current Reconciler writer entrypoint. Their internal
security-definer kernels belong to `w2cpay_state_owner` and are not granted to
runtime roles.

`chain.evaluate_chain_finality_v1(uuid,bigint)` remains an owner-internal
finality writer used behind the Matcher boundary. It has no current Watcher
grant, but its exact owner/body/ACL and all relations it mutates must be covered
by the preflight manifest and locks. The same rule applies to owner-only
assertion and trigger functions reached transitively from the external writer
registry: owner isolation and upstream drain fence them; inventing a runtime
grant for them is prohibited.

`payments.process_finalized_tron_cumulative_matches_v2(integer)` remains the
M52 SQLSTATE `55000` stub, is revoked from `PUBLIC`, and has no runtime grant.
The preflight must prove those facts. It must never grant or invoke the stub as
part of quiescence.

### 5.8 Payment-intent and webhook administration writers

The current Go lower-bound inventory also includes these API/Worker surfaces;
they were missing from the earlier prose registry:

```text
pricing.prepare_payment_intent_quote_candidate_v1(uuid,uuid,bigint,bigint,varchar,numeric,varchar,varchar)
payments.claim_payment_intent_v1(uuid,uuid,uuid,bigint,bigint,bigint,varchar,bytea,character,uuid,integer)
payments.mark_payment_intent_retryable_v1(uuid,bytea,character,uuid,bigint,varchar)
payments.create_payment_intent_v1(uuid,uuid,uuid,bigint,bigint,bigint,varchar,bytea,character,uuid,bigint,uuid,varchar,uuid,varchar,uuid,varchar,varchar,numeric,varchar,varchar,varchar,varchar,text,integer,jsonb,inet,uuid,integer,numeric,varchar,jsonb,timestamptz,timestamptz,timestamptz,integer,integer,integer,varchar,numeric,bytea,bytea,bytea,integer)
pricing.purge_expired_payment_intent_quote_candidates_v1(integer)
webhook.create_endpoint_v2(uuid,varchar,uuid,uuid,text,varchar,text,boolean,text,uuid,bytea,bytea,integer,uuid,uuid,varchar,bytea,bytea,bytea,bytea,inet,varchar)
webhook.activate_endpoint_v2(varchar,uuid,uuid,bigint,uuid,bytea,bytea,bigint,timestamptz,timestamptz,uuid,uuid,text,varchar,bytea,bytea,bytea,bytea,inet,varchar)
webhook.rotate_endpoint_secret_v2(varchar,uuid,uuid,bigint,integer,uuid,integer,bytea,bytea,integer,uuid,uuid,text,varchar,bytea,bytea,bytea,bytea,inet,varchar)
webhook.disable_endpoint_v2(varchar,uuid,uuid,bigint,uuid,uuid,text,varchar,bytea,bytea,bytea,bytea,inet,varchar)
webhook.admin_request_endpoint_verification_v2(uuid,varchar,uuid,uuid,bigint,bytea,bytea,bytea,bytea,integer,integer,uuid,uuid,text,varchar,bytea,bytea,bytea,bytea,inet,varchar)
webhook.claim_endpoint_verification_v2(uuid,integer)
webhook.complete_endpoint_verification_v2(uuid,uuid,bigint,uuid,bigint,bytea,bytea,bytea,inet,inet)
webhook.fail_endpoint_verification_v2(uuid,uuid,bigint,uuid,bigint,varchar)
```

Together with sections 5.1 through 5.7 and the four seal-only surfaces, these
form the scaffold's 53-function minimum/defensive ABI. It is still only a
reviewed lower bound. Live discovery must find functions and relation authority
outside the static set, and a hash-bound classifier must either place each
result in an approved fence class or refuse it.

## 6. Required NOLOGIN, drain, revoke, and assertion order

The PostgreSQL implementation must retain the migration-driver lock throughout
this sequence. The migration advisory lock alone is not a writer fence; none of
the runtime processes acquires it.

### 6.1 Operational prerequisite

Before `Prepare`, deployment orchestration must stop and restart-fence API,
Worker, legacy Watcher, Matcher, Reconciler, all finality attestors, both V3
collectors, aggregator, promoter, and every activation/recovery/impact one-shot
client. Stopping containers is necessary but not authoritative; PostgreSQL
role, ACL, and backend state is the authoritative fence.

### 6.2 Database sequence inside `Prepare`

The earlier ordering in this document acquired business relation locks on C1
and then attempted role/ACL DDL on C2. That is unsafe: ACL DDL can wait behind a
relation lock or an already queued conflicting lock, while C1 waits for C2,
creating a self-inflicted stall. The required order is durable target and exact
cluster admission fencing, cluster-wide drain, durable authorization fencing,
and only then business locks and audits while the same control leases remain
held.

1. Retain both the outer migration-operation advisory lock and the migration
   driver's PostgreSQL advisory lock. Before any durable mutation, reserve C1
   (preflight/audit), C2 (role/ACL control), and K (cluster control connected to
   a different database such as `postgres`). Read and freeze the exact identity
   of the outer-lock session, migration-driver session, C1, C2, and K: reviewed
   logical name, PID, `backend_start`, application name, database OID/name, and
   cluster system identifier. Reject a duplicate, replaced, cross-cluster, or
   missing identity. The target allowlist is the exact target-attached subset;
   K is bound separately as the cross-database control session.
2. From read-only catalogs, verify writable PostgreSQL 16 primary, the exact
   target database, one clean Schema55 marker, no prepared transaction, and the
   expected owner/control identities. Resolve the full writer and authorization
   inventory needed to build the fence. Every live authority or dynamic LOGIN
   must receive a reviewed hash-bound classification; missing or unknown rows
   are refusal, not omission. Do not acquire business relation locks yet.
3. On K, durably execute `ALTER DATABASE <target> ALLOW_CONNECTIONS false`.
   Treat timeout, cancellation, connection loss, or commit error as an unknown
   commit, not as rollback. Resolve it from independently obtained durable
   PostgreSQL truth by rereading the target row in `pg_database`; continue only
   after exact database identity and `datallowconn=false` are proven. If the
   outcome cannot be resolved, fail stopped and never issue
   `ALLOW_CONNECTIONS true` as cleanup.
4. For the reviewed dedicated-cluster topology only, C2 must read an exact
   four-row roster containing target, `postgres`, `template0`, and `template1`,
   all with one frozen owner and the expected template/OID identities. C2 may
   then set only the other three databases to `ALLOW_CONNECTIONS false` in one
   synchronous transaction. Resolve every execution result from simultaneous
   fresh C1 and K observations and continue only when both prove the identical
   exact roster with all four `datallowconn=false`. Any extra or missing
   database, identity drift, ambiguous commit, or other topology is refusal.
   This is the only conditional SQL boundary evidenced by the current standalone
   cluster-admission primitive; it is not yet wired into `Prepare`.
5. Perform an exact-six-session, **cluster-wide** drain, not merely a
   writer-LOGIN or target-database drain. Across the frozen four-database roster,
   terminate every client backend except outer-lock, migration-driver, C1, C2,
   K, and the receipt-bound retained host-admin session by exact PID plus
   `backend_start`. Poll with bounded fresh statements
   until two consecutive rounds prove zero non-allowlisted backends, reattesting
   all six identities on every round and refusing replacement. The host-admin
   identity and digest must come from the validated credential/HBA receipt
   chain, and its root-side pinned attestor must be refreshed on every read.
   Require zero
   global prepared transactions, replication slots, subscriptions, logical
   apply, and every unclassified extension/background catalog writer before and
   after the drain. Caller cancellation after any may-commit fence must switch
   to bounded fail-stop resolution; it must not abandon an admitted backend
   race. The standalone cluster-drain component now proves this isolated state
   machine and destructive PG16 behavior, but does not satisfy the continuous
   production lease, hard-cutoff, crash ownership, role/HBA fence, or durable
   stopped55 composition required by this step.
6. Only behind that continuous cluster admission-and-drain boundary may C2
   commit the durable role/ACL fence. It must make the migration owner,
   `w2cpay_table_owner`, `w2cpay_state_owner`, all 19 capabilities, and every
   classified writer LOGIN `NOLOGIN`; destroy reusable credentials and reset
   both global and every classified database-scoped role setting; revoke every
   effective `CONNECT` path covered by `PUBLIC`, owner, capability, and LOGIN
   grants; and revoke the approved/live-discovered function `EXECUTE` and
   relation DML authority. Resolve an unknown C2 commit from independently
   pinned sessions using one new post-mutation REPEATABLE READ, READ ONLY
   snapshot per resolver. Prove an unchanged snapshot token across role,
   membership, database, function, table, column, sequence, and default-ACL
   truth, bracket it with cluster-wide authority-session observations, and
   re-attest every allowed control connection through its protected capability.
   Continue only when the reviewed stopped ACL scope is known committed. Never
   compensate by granting authority.
7. Only now begin the C1 business transaction and acquire all protected
   relations in the published global chain-to-payment-to-fulfillment order.
   Revalidate zero non-control backends and the complete admission/authorization
   fence, then run the full Schema55 source/catalog/owner/authorization graph
   audit and complete business audit, including all SQL088 authority and
   projection cases. Derive the canonical stopped-55 receipt and durable audit
   record while this snapshot and the exact control identities are bound.
   Commit and release C1's relation locks before migration-session DDL; holding
   them across the migration would merely move the self-block to the migration
   driver. Durable `datallowconn=false`, ACL fencing, and the exact zero-backend
   boundary preserve the stopped state after release.
8. Establish the **stopped55** state by resolving the receipt/audit commit and
   rereading it plus live PostgreSQL truth from fresh statements. Then perform
   the before-dirty verification. Any mismatch leaves clean Schema55 stopped.
9. Verify the exact approved `000056` source hash against the stopped55
   manifest/receipt, then set the marker to dirty Schema56 and execute only
   those verified bytes. The migration, descriptor, source hash, and target
   contract must be one reviewed unit; none exists today.
10. In the **dirty56** state, keep all admission fences in force and run the
   reviewed target-56 catalog, authorization, and business-transform
   verification from fresh statements. Only a complete match may set the marker
   to clean Schema56. **clean56 is still stopped-safe and does not activate any
   writer.** Re-admission is a separate, explicit, reviewed operation.

Every commit-capable step needs an idempotent durable-truth resolver. A failure
before the first durable fence may leave clean V55 unchanged; a failure at or
after any fence must leave the database stopped and preserve enough durable
evidence for explicit resume. `Unlock`, `Close`, context cleanup, crash recovery,
or a failed migration must never automatically re-enable connections, LOGIN,
credentials, memberships, function execution, or relation DML.

### 6.3 The two marker rechecks

Immediately before `SetVersion(56, true)`, `VerifyCommittedStop` must reread and
validate the committed LOGIN, membership, backend, ACL, base-catalog, and
business state against the stopped55 receipt. Any mismatch leaves clean V55 in
the durable stopped state.

Immediately before `SetVersion(56, false)`, it must again prove zero writer
admission and exact stopped ACLs, then verify the reviewed target catalog and
post-migration business contract. Any mismatch leaves Schema56 dirty. Neither
`Unlock` nor a deferred cleanup may re-enable a writer, and successful clean56
verification still does not authorize activation.

## 7. Existing quiesce components and their limits

The existing components are patterns, not a target-56 implementation:

- `migrate quiesce-admin-auth` sets only `w2cpay_api_login` and
  `w2cpay_auth_login` to `NOLOGIN`, terminates their sessions, and polls to zero.
- `migrate quiesce-chain-watcher` does the same only for
  `w2cpay_watcher_login`.
- `deploy/scripts/update.sh` stops API, Worker, Rate Ingestor, legacy Watcher,
  Matcher, and Reconciler before running those commands. It does not `NOLOGIN`
  Worker, Matcher, or Reconciler and does not discover finality, V3 discovery,
  activation, recovery, or impact LOGINs.
- `db/provision-finality-attestors.sql` contains useful connection, membership,
  backend, and ACL fencing phases, but its later admission phase re-enables the
  roles. The complete script must not be called as Schema56 quiescence.
- `deploy/postgres/prepare-restore-isolation.sh` and
  `deploy/postgres/isolate-database.sh` demonstrate database-wide
  `REVOKE CONNECT`, backend termination, and zero-session assertions. They are
  intentionally broader than a live target preflight and are appropriate only
  as implementation references or for disposable candidate isolation.

The new Schema56 scaffold can construct broader discovery, target and exact
dedicated-cluster admission fences, ACL revocation, target-wide drain SQL, and
an exact-four-database/exact-six-session cluster drain. The fixed stop chain
has package-private production-source PostgreSQL candidate adapters for its
connection, admission, drain, pre-role complete-Schema55 audit and role/ACL
phases.
The first two derive their exact sessions only from a freshly reattested
five-session control plane and receipt chain. The third additionally requires a
live phase-scoped outer+migration joint capability plus the retained host-admin
identity/digest from the validated credential/HBA receipt chain, and executes fixed
live/observe/signal operations without exposing the protected raw connections.
The pre-role audit consumes the drain receipt and captures the complete Schema55
truth on pinned C1 before privilege removal. The role/ACL phase consumes that
audit plus the complete receipt chain and code-owned classifier receipt and
derives its fixed C2 mutation and C1/C2 truth adapters internally.
They pin the reviewed SQL and redact driver errors. Their destructive PG16/race gates are
`SCHEMA56_DATABASE_CONNECTION_FENCE_POSTGRES_ADAPTER_PG16_RACE_OK|1` and
`SCHEMA56_CLUSTER_ADMISSION_FENCE_POSTGRES_ADAPTER_PG16_RACE_OK|1`, and
`SCHEMA56_CLUSTER_BACKEND_DRAIN_POSTGRES_ADAPTER_PG16_RACE_OK|1`, and
`SCHEMA56_ROLE_ACL_FENCE_POSTGRES_ADAPTER_PG16_RACE_OK|1`. The fixed unregistered
stop-chain stage source now feeds those stages in receipt order and has
a lifecycle-managed unit/race gate,
`SCHEMA56_POSTGRES_STOP_CHAIN_COMPOSER_UNIT_RACE_OK|1`. It accepts only the
control plane at construction and derives each later dependency from the live
phase context and prior receipts. No current command or hook instantiates that
provider path. A lifecycle-managed disposable clean-v55 PG16/race test now
executes the code-owned classifier plus all four stages under one continuously
held outer, migration-driver, phase, five-session control-plane lease, and
freshly attested retained host-admin session,
persists the exact stopped55 record under that same lease, and emits
`SCHEMA56_POSTGRES_STOP_CHAIN_DURABLE_STOPPED55_SOURCE_HOLD_PG16_OK|1` plus
`SCHEMA56_POSTGRES_STOP_CHAIN_COMPOSER_PG16_RACE_OK|1`. It derives the
selector writer set from a test-only pre-mutation catalog oracle and gives a
separate disposable `w2cpay_owner` the `SUPERUSER` prerequisite required for
the current self-demotion mechanics. Its sixth retained session is a real,
separate `postgres` host-admin connection. It calls `chain.run` directly with a
test lease/fake root and test credential/HBA/password-null effects, so it is not
external-root, credential/HBA, provider-
serialization, runtime-controller, or production-cutover evidence. PostgreSQL
state verification required by either marker-phase recheck also remains absent.

## 8. Remaining PostgreSQL production-registration blockers

Before an exact target-56 descriptor/factory pair may be compiled, all of the
following blocking work remains. The isolated capability implementation has no
known P0 after the phase/joint-lease review, but that does not reduce these
missing production gates, the authority-observation temporal-window P1, or the
hard-cleanup P1:

1. **Production registration boundary.** The package-private one-shot runner
   executor now composes the reviewed C1/C2/K control plane, external lease,
   durable stopped55/dirty56/clean56 records, marker rechecks, and verified SQL.
   It intentionally has no usable `Open` factory and no compiled descriptor.
   A package-private protocol-root adapter now fixes the client-side
   single-root, session, ordering, evidence, release, panic-containment and
   permanent-poison rules. A separate authenticated client now fixes strict
   mutual TLS 1.3, HTTP/1.1 ALPN, server SPKI, external-authority and canonical
   message-digest bindings for eleven exact routes, including the distinct
   journaled incomplete-session `FAIL_STOP_CHANGE` and selector-bound
   `TERMINATE_CONTROL_SESSIONS` paths. Candidate processes,
   durable controller/coordinator state, shared PKI and migration-runtime
   acquire/fail-stop, the live five-session root-side channel, and a separate
   disposable real root host-agent credential/HBA/password-null effects chain
   are now executable-gated. That effects chain first uses the production
   protocol root for one local normal closed-admission release, then repeats
   through the actual controller/coordinator journals and proves linked receipt-
   bearing `RELEASE_CHANGE` on both sides. The request is now derived through
   the exact-root API from a structurally validated test-built role/ACL receipt
   containing the fresh live PostgreSQL role OIDs. Production still needs the
   role/ACL adapter's real receipt and upstream fence/classifier evidence to
   enter that proven path, plus production operator-policy authorization
   issuance and full crash-owner consumption/observation, deployment construction, and an atomic
   descriptor/CLI registration change. Required base 55 belongs to that
   descriptor, not a numeric ceiling.
2. **Hard cleanup and crash/resume ownership.** C1/C2/K have pinned owned
   lifecycles, all five identity tuples are defined, and the externally owned
   outer/migration capabilities now provide phase revocation, fixed GUCs,
   advisory-lock liveness, parallel-worker refusal, a joint destructive gate,
   and driver single-flight. The retained host-admin now has an unregistered
   emergency primitive that accepts only the selector-bound five-session
   roster, matches PID, `backend_start`, application, role, database and cluster
   before `pg_terminate_backend(pid, 5000)`, resolves lost signal results from
   fresh disappearance truth, and has a real PG16 proof that all five controls
   disappear while the host admin survives. The exact roster is now exposed
   through the authenticated controller operation, SQL journal, session ledger,
   HTTP/executor/runtime/coordinator layers, and the lease-held provider abort
   path. Abort invokes it once through a detached five-second context before
   lease cancellation and latches any failure fail-closed. The host agent retains
   the pinned admin only through this abort window, then closes it through a
   separate authenticated local operation before durable normal or fail-stop
   release. The package-private process-death takeover now requires a distinct
   four-party request whose v2 facts bind the canonical original five-session
   roster. Inside the one crash-owner callback it invokes the crash-specific
   exact-roster terminator before the fresh PostgreSQL read; the observation-
   only entry point rejects that destructive request. Runtime-root, protocol-
   root, host-root, the local PostgreSQL coordinator lease, and the root host-
   agent PostgreSQL primitive have separate crash-evidence methods, so the old
   change lease cannot be replayed as takeover authority. The authenticated
   remote HTTP/controller operation now uses the distinct
   `TERMINATE_CRASH_CONTROL_SESSIONS` route. Its request carries crash-owner
   evidence plus a separately domain-bound canonical five-session roster; both
   controller and coordinator journals whitelist it, while their session
   ledgers persist the one-way `CRASH_CONTROLS_TERMINATED` state and exact roster
   digest before crash release. Runtime LOGIN grants and startup function-roster
   attestation include only the fixed recording function. A proof that the
   independently owned root-admin connection survives an actual migration-
   process loss is still absent. Fresh five-session reconstruction and its live
   catalog/business audit also remain required; a five-second logical join alone
   is insufficient. Package compilation, wire/HTTP/executor/root-host routing,
   journal and ledger source contracts pass. The complete managed PG16 gate
   installs the new SQL and passes its early controller checks, but is currently
   blocked later by the pre-existing change fail-stop probe leaving
   `FAIL_STOP_CHANGE` pending in both journals; this is not crash-termination
   acceptance evidence.
3. **Remaining unknown-commit resolution.** K's target
   `datallowconn=false` resolver and the exact four-database C2 cluster-admission
   resolver now have PG16 evidence. The target-connection phase has a
   package-private production-source PostgreSQL candidate adapter derived only
   from the attested five-session control plane. The cluster-admission phase now
   has the same boundary and additionally consumes only the first phase's
   known-committed receipt. The cluster-backend-drain phase now has a
   production-source candidate adapter that additionally requires the live
   phase-scoped outer+migration joint capability and the second phase's
   known-committed receipt. The role/ACL phase now has a production-source
   candidate adapter that consumes that receipt chain plus the code-owned
   classifier receipt and internally derives its executor/resolvers. A fixed
   production-source candidate stage composer now feeds the connection,
   admission, drain, pre-role complete-Schema55 audit and role/ACL phases into
   `schema56PostgresAdminPlaneStopChain`. Its disposable PG16/race proof uses
   the production provider serialization, same-lease pre-marker coordinator,
   durable PostgreSQL stopped55 store and production process-death PostgreSQL
   source. The selector input remains a test-only pre-mutation oracle, the owner
   is a test-only superuser, and the external root/credential/HBA/crash-owner/
   authorization operations are test doubles. It is not instantiated by a
   production command or actual runtime controller/coordinator. A production
   external-administrator role-mutation boundary now has a disposable real
   root-process mechanics proof, including the independent password-null
   attestation. A validated test-built receipt now crosses the exact-root and
   actual controller/coordinator process chain, but the production stop-chain's
   adapter-issued receipt still does not. The current full stop-chain retains a
   real `postgres` host-admin connection created before admission closure,
   binds its identity/digest through credential/HBA evidence, reattests it on
   every read, includes it in the exact-six drain allowlist, and consumes the
   password-null attestation after role mutation. This closes the former
   late-sixth-session sequencing blocker without reopening admission. Normal remote
   release is independently proven in its separate gate, while the full
   stop-chain still lacks one actual root/controller/coordinator process
   composition. Candidate stopped55 receipt persistence and both committed marker
   transitions now converge through fresh durable truth, and runner execution
   is source-hash bound. Process-death re-entry still needs an explicit operator
   resume protocol; a transport error cannot classify commit outcome.
4. **Production cancellation/emergency drain.** The admission-fence, target-
   drain, and standalone cluster-drain state machines detach bounded safety
   work from caller cancellation. The cluster drain reattests all six pinned
   handles around every exact-candidate signal and has destructive PG16
   response-loss evidence. The unregistered runner candidate now holds the
   external change lease across phase/outer/driver/control work; a driver that
   ignores context still lacks an end-to-end force-close-and-join guarantee.
   The host-admin termination primitive is wired through that abort path before
   lease cancellation and its failure is terminal. No automatic fail-stop
   handoff/resume reconstructs the five identities or survives process death.
   PostgreSQL 16 also exposes
   `pg_terminate_backend(pid, timeout)`, not an atomic
   `(pid, backend_start)` signal primitive, so a narrow PID-reuse interval
   remains after the fresh fingerprint match. Implement that composition,
   physical cutoff, bounded emergency completion, and crash evidence; do not
   treat the standalone receipt as closing this kernel-level boundary.
5. **Hash-bound classifier.** Replace caller-supplied grantee slices with a
   reviewed classifier over live LOGIN/function/relation discoveries. Bind the
   exact input rows, decisions, unknown/refusal rows, query versions, and output
   fence set to approved hashes. Execute and consume that classifier only while
   the exact cluster-admission fence, cluster-wide drain, phase capability,
   outer/migration locks, and all five control leases remain continuously held.
   The new standalone all-database receipt is not wired to those leases; without
   that composition, two endpoint `pg_stat_activity` observations still cannot
   exclude a client that connects, mutates cluster catalogs, and disconnects
   between them.
6. **Complete authorization graph.** Turn the current broad read-only graph
   builder into a frozen, hash-bound classifier and verifier for roles and
   attributes, direct/transitive memberships and membership options, database
   admission, schemas, functions, tables, columns, sequences, default ACLs,
   ownership, RLS, `PUBLIC`, dynamic bindings, orphan identities, and every live
   writer outside the 53-function/70-relation lower bounds. Add explicit
   zero/allowlist treatment for PostgreSQL object classes outside the current
   graph, including types/domains, languages, parameter ACLs, tablespaces,
   FDWs/servers, large objects, extensions, publications, and subscriptions.
   The unregistered candidate now emits detailed rows plus nine mandatory
   coverage assertions and code-owned refusal rows for this list; PG16 proves a
   retained standalone domain still fails closed. Production still needs the
   reviewed pinned executor and policy manifest composed under the external
   lease. A query that merely returns rows—or a digest freely supplied by a
   caller—is not a stop assertion.
7. **Migration-principal permissions.** Prove the exact non-interactive
   principal can reserve C1/C2/K, inspect all required catalogs, alter the target
   database and roles, revoke every object privilege, terminate backends, take
   relation locks, write markers/audits, and execute the reviewed migration,
   without superuser assumptions or an untracked escalation path.
8. **Complete Schema55 and SQL088 audit.** Implement the full
   source/catalog/owner/ACL and business refusal contract. The two current SQL
   predicates prove only lower bounds; the accepted audit must cover every
   SQL088 allocation, unallocated V2/V3 authority, competing authority,
   projection/history/outbox/hold, and immutable-window case from one drained
   snapshot.
9. **Process-death resume protocol.** Canonical durable stopped55, dirty56, and
   clean56 records bind the exact source hash, pre/post catalog and business
   evidence, authorization/drain evidence, control identities, and fresh commit
   resolution. The unregistered process-death candidate now first requires the
   same external root to atomically consume an exact operator request bound to
   selector, stopped-receipt digest, manifest, request ID, nonce and a maximum
   five-minute validity window. Callback-scoped evidence binds a non-zero
   authorization ID, requester, security approver, operations approver,
   consumer, two duty-specific approval receipts, consumption time, expiry,
   admission closure and the same external-authority digest later presented by
   the crash owner. All four hashed principal identities must be distinct; each
   approval independently binds the exact request facts, duty and validity
   window, and the operator-set digest is derived from those identities and
   approvals rather than accepted as an opaque assertion. Request replay,
   expiration, identity reuse, approval swapping/splicing, tampering, ambiguous callbacks and a
   spliced authorization/crash-owner root fail closed. Under that callback the
   candidate reacquires the
   callback-scoped exclusive owner from the same external root, rejects stale
   epochs, spliced roots, non-unique stopped-receipt chains, chain drift and
   marker drift, and reads the exact chain plus marker in one `REPEATABLE READ,
   READ ONLY` PostgreSQL transaction. Each valid result is explicitly one of
   `stopped55 HOLD`, `dirty56 HOLD`, or `clean56 HOLD`; even clean56 grants no
   writer, migration, marker, credential, or re-admission capability. A PG16
   test covers all three states on one chain. The same read-only snapshot now
   also classifies target SQL as absent, exact, or inconsistent and derives
   only a sealed HOLD recommendation: full stopped55 retry, Schema56 SQL
   replay, or clean-marker repair each requires a new authorization; exact
   clean56 waits for Schema57; all mismatches stay inconsistent HOLD. A
   separate lifecycle-managed two-cluster PG16 gate proves absent/exact/drift
   classification and zero residue. The managed controller gate now
   also proves a real issuer-LOGIN insert followed by durable single-use
   consumption through the UID 65532 migration runtime's consumer-only pool;
   replay is refused before callback. The authorized callback now acquires and
   releases the real controller/coordinator crash owner and leaves both durable
   ledgers released with host admission closed. The managed controller gate now
   also reconstructs a live five-session service and executes the production
   PostgreSQL process-death source against stopped55, dirty56 and clean56,
   returning only HOLD and restoring the disposable clean55 fixture. What remains is separately reviewed production identity/approval
   policy and issuance, credential membership, operational
   approval of the external cluster plus HA/backup/restore ownership,
   production secret-mount/orchestrator integration and a real external
   controller (the current package-private environment mapping only fixes names
   and paths, the runtime root still binds a caller-supplied candidate root to
   the consumer PostgreSQL store, and the protocol-root adapter defines only
   the client-side transport/session contract; the new authenticated HTTP
    client plus HTTP transport now fix the channel, operation/session codec,
    fact encoding and bounded unknown-commit resolution; the controller handler
    and fixed-SQL PostgreSQL journal now provide strict dispatch, durable
    operation claims, permanent ambiguous `PENDING`, and exact committed replay;
    the fixed-SQL session ledger now persists externally proven ordered session
    state, monotonic crash takeover and one-way exact crash-control termination.
    A fixed eleven-operation executor validates that state before calling an
    explicit host contract and poisons after any ambiguous post-host boundary.
    A one-shot runtime now places these
    components behind a caller-bound strict-mTLS listener and gracefully drains
    handlers. A root-host lifecycle bridge holds the exact external-root
    callback across the controller session, enforces credential/HBA ordering
    and poisons ambiguity. A host-root sequencing candidate now pins one
    external coordinator identity, validates pointer-backed change/crash leases,
    orders credential/HBA effects, uses only bounded closed-admission release,
    and fail-stops ambiguity. A strict remote-coordinator adapter now binds the
    identity-pinned HTTP transport to that host-root contract, preserves the
    separate local and transport lease lifetimes, admits one local lease, and
    makes fail-stop/release one idempotent remote closed-admission release. A
    composition candidate now constructs
    `coordinator -> host root -> root-host bridge -> executor -> strict-mTLS
    runtime` under one derived process lifetime and shuts it down HTTP-first,
    bridge-second, lifetime-last; the remote adapter still provides no
    distributed coordinator or host mutator backend. A separate Linux
    process-config candidate now
    validates eight explicit owner-only files, canonical network/TLS identity,
    and the strict controller database DSN. Its environment adapter maps only
    the eight compiled `/run/secrets` paths, and its database opener proves the
    PG16/TLS1.3/writable-primary/LOGIN/membership/function/table-ACL surface
    before returning a single-connection pool. A separate two-phase SQL source
    now provisions and rotates the fixed SCRAM LOGIN while durably fencing ACLs
    and old sessions. A Linux owned-process candidate now binds the exact
    manifest address, composes the host-root runtime, and owns ordered shutdown
    of HTTP, listener, and database resources. A further remote-process seam
    loads five fixed owner-only outbound mTLS inputs, owns the remote client,
    transport and coordinator, then drains inbound work before outbound close;
    PG16/race proves the two-hop request path. It still provides no deployment
    Secret manifests, executable command/orchestrator composition or automatic
    crash recovery),
   reconstruction of fresh pinned
   control sessions after actual process loss, live catalog/business auditing
   for that reconstructed session set, and explicit dirty56 replay-versus-clean
     resolution. The external root's production listener binding/process,
     remote host-agent server plus distributed lease/credential/HBA implementation,
     five-session process-death source/marker observation composition, and operator identity/policy integration
     remain unassigned;
    the in-package authority is only a protocol adapter, authenticated client
    channel, HTTP transport, handler, PostgreSQL operation journal, PostgreSQL
     session ledger, host-contract executor, root-host lifecycle bridge,
     backend-dependent host-root sequencing candidate, remote mTLS coordinator
     adapter, owned remote-client config/process seam, strict listener/runtime
     candidate, host-root runtime composition candidate, protected process-config
     loader, fixed environment mapping, live PG16/TLS/ACL database attestor,
     two-phase controller LOGIN rotation SQL, owned listener/process lifecycle,
     bounded Linux signal supervisor, and test fakes. No state implies automatic SQL replay or
     re-admission.
10. **Complete acceptance evidence.** Connection-plane, target/cluster
    admission-fence, isolated role/ACL, and exact-four-database/exact-six-session cluster-drain
    PG16 tests now cover physical identity, close, unknown commit/signal,
    stale isolation, exact candidate termination, all-database connection
    refusal, privileged-role/settings erasure, fixed `PASSWORD NULL` mutation,
    six-session survival, and fresh-zero agreement. A separate emergency PG16
    proof terminates the selector-bound local five while retaining the sixth
    host-admin connection. Its authenticated controller/journal/runtime path and
    provider abort-before-cancel wiring now exist; a complete post-wiring PG16
    process gate and full remote process-death reconstruction/termination proof remain absent.
    Public post-demotion truth
    does not prove password-null; the independent root-side attestation primitive
    and a disposable actual root-process proof now exist. That proof derives the
    exact request from a fully validated test-built role/ACL receipt with fresh
    PostgreSQL OIDs, completes both local protocol-root and actual
    controller/coordinator normal closed-admission releases, and restores the
    fixture HBA after verification. It does not prove production-adapter receipt
    issuance;
    production-composition concurrency and crash tests must cover
    reconnects, queued locks, DDL ordering, role/membership/direct-grant drift,
    prepared transactions, physical/logical replication hazards, extension
    background workers, PID reuse, cancellation, destructive emergency drain,
    process death, before-dirty and before-clean changes, backup/restore, and
    SQL088 negative upgrades. Fresh bounded polls and overlap barriers are
    required; sleeps are not acceptance barriers.
11. **Atomic review and registration.** Only after the preceding gates pass may
    one review atomically add the exact source-hashed `000056`, complete
    manifests, executor, receipt protocol, descriptor
    `{Target:56, RequiredBase:55, Mode:StoppedSafe,
    Factory:<reviewed non-nil PostgreSQL factory>}`, and explicit CLI admission.
    There is no candidate ceiling to raise, and registration still does not
    raise `ReleaseSchemaMax` or activate production writers.

## 9. Explicit non-authority

The implemented scaffolds and this protocol record intentionally confer no
production migration or writer authority:

- `000056` exists only as hash-bound candidate SQL and conveys no execution authority;
- no production descriptor, CLI admission, or deployment DDL invocation;
- no compiled target-56 descriptor or PostgreSQL factory;
- no CLI admission change;
- no release-ceiling change;
- no role, ACL, LOGIN, Compose, startup, restore, or runtime grant change;
- no production deployment or payment-writer cutover.

Until the real PostgreSQL preflight, candidate DDL, restore evidence, and full
acceptance matrix are implemented and independently reviewed, the only accurate
status is **NOT_PRODUCTION_READY**.
