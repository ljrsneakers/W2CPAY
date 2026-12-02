# Finality Attestor identity provisioning

This runbook provisions or rotates the PostgreSQL identities used by the
independent TRON finality collectors introduced by schema v25. It does not
configure a chain provider, endpoint, container, or network route.

V37 scope: the manifest and database identity gate in this runbook are
implemented for finality collectors only. Independent discovery collectors and
the secretless discovery aggregator do not yet exist. The legacy combined
Watcher is forbidden in production, so successful provisioning here does not
make the default deployment capable of discovering or receiving an on-chain
payment.

## Preconditions

- The target is a dedicated W2C PostgreSQL 16 cluster at exact clean schema
  v25 or v26.
- PostgreSQL is started with `max_prepared_transactions=0`. V1 rejects any
  non-zero value before accepting Attestor password data; two-phase
  transactions can survive session termination and are outside this
  provisioner's safe recovery contract. Pin this postmaster setting in
  configuration management and alert on `SHOW max_prepared_transactions`
  after every restart. Migration/provision reject a non-zero value, and the
  running Attestor rechecks it before every claim poll together with
  `session_user=current_user` and capability membership; drift is a fatal
  contract error. Configuration pinning and alerts remain required because a
  stopped process cannot repair the server setting.
  The repository Compose service already applies a command-line
  `-c max_prepared_transactions=0` override and makes
  `SHOW max_prepared_transactions = 0` part of PostgreSQL health. External or
  managed PostgreSQL must provide an equivalent configuration and health gate.
- The command connects directly as the cluster owner/superuser; `SET ROLE` and
  a merely `CREATEROLE` identity are rejected.
- Starting from `w2cpay_finality_attestor` and every managed identity, no role
  in the actual membership-authority graph is a superuser or database owner, or
  has `CREATEDB`, `CREATEROLE`, `REPLICATION`, or `BYPASSRLS`. The gate first
  walks incoming `INHERIT`/`SET ROLE` paths to find every session authority that
  can reach a seed, then walks every role that this closure can itself inherit
  or set. The capability also owns no database-local or cluster object.
  Ordinary `LOGIN`/`CONNECT` on a proxy is not by itself a refusal condition;
  Phase F nevertheless captures and terminates its session authorization. A
  reachable elevated/database-owner role or capability object ownership is a
  trusted-control-plane compromise, not an automatically repairable collector
  condition. The SQL detects it after the private manifest has entered
  temporary storage but before any persistent identity mutation or activation.
- Every other database in the cluster with `pg_database.datallowconn=true` has
  revoked `CONNECT` from `PUBLIC` and from
  `w2cpay_finality_attestor`. This includes `template1` when it is connectable
  and the normal `postgres` maintenance database; only
  `datallowconn=false` is exempt. Use a dedicated W2C cluster. The exact
  cross-database verifier runs after committed phase-F and phase-Q safe
  convergence and blocks phase-A reactivation if this boundary is not exact.
- At least two existing `TRON/mainnet` Provider Groups are `ACTIVE`.
- Every selected group has a different `provider_group_id`, `operator_key`, and
  `trust_domain`, and the manifest pins its current `config_version`.
- All Finality Attestor processes using the selected identities are expected to
  reconnect after rotation. Existing sessions are forcibly terminated.

String uniqueness is not proof of operational independence. DNS CNAMEs,
shared upstream infrastructure, one legal operator behind multiple names, or
two credentials mounted into the same process can still create one economic
failure domain. Provider onboarding must independently verify ownership and
infrastructure, and each LOGIN password/DSN must be mounted into a different
Attestor container with separately restricted egress.

## Manifest

The manifest is non-secret. It has four pipe-delimited fields per line:

```text
w2cpay_finality_operator_a_login|OPERATOR_A|3|file:/run/secrets/finality_a_password
w2cpay_finality_operator_b_login|OPERATOR_B|7|env:FINALITY_B_PASSWORD
```

Rules:

- There must be 2–32 entries.
- The manifest is the complete authoritative set of identities expected to
  remain `ACTIVE`, not an additive list. Never omit an existing identity unless
  it is being permanently retired in the same reviewed cutover.
- LOGIN names must match
  `^w2cpay_finality_[a-z0-9_]{1,48}_login$` and fit PostgreSQL `name`.
- Group codes and configuration versions must exactly match active registry
  rows.
- Passwords must be distinct, URL-safe, and 32–128 characters.
- No Attestor password may equal the PostgreSQL owner password. The shell
  wrapper rejects owner-password reuse before invoking psql.
- A password is referenced with `file:/absolute/path` or `env:VARIABLE`; it is
  never written directly into the manifest.

Run the dedicated entrypoint in the PostgreSQL administration environment:

```sh
W2CPAY_FINALITY_ATTESTOR_MANIFEST_FILE=/run/secrets/finality_attestors.manifest \
W2CPAY_POSTGRES_PASSWORD_FILE=/run/secrets/postgres_password \
sh /opt/w2cpay/provision-finality-attestors.sh
```

The script deliberately is not part of `provision-runtime-logins.sh`.

## Authoritative lifecycle, failure, and rotation semantics

Provisioning has one preflight step followed by three persistent phases with
different safety boundaries:

1. Before accepting password data, verify only that the session is a direct
   superuser and V1 has `max_prepared_transactions=0`; then place the private
   manifest document and passwords only in temporary, non-WAL tables. Parse and
   validate the complete manifest and Provider Group generations under an
   authoritative principal-table lock and locked principal rows. Build the
   graph-aware incoming/outgoing `INHERIT`/`SET ROLE` authority closure and
   reject the trusted-control-plane compromise conditions listed above before
   changing persistent state.
2. Phase F records any pre-existing database-connection drift, marks omitted
   principals terminal `REVOKED`, captures the complete recursive incoming
   membership session-authority closure regardless of edge `INHERIT`/`SET ROLE`
   options, revokes `PUBLIC`, capability, and managed-identity
   database privileges from every `datallowconn=true` database, and removes
   every membership edge touching the capability or an identity. It also
   revokes the capability's `chain` schema and three runtime-function grants so
   an already-effective `SET ROLE` backend cannot begin another runtime call
   after the Phase-F commit; a call already executing is cut off by the
   following session termination. It verifies and commits this cluster-wide
   connection/authority fence before touching role attributes. Existing
   sessions in the captured closure are then
   terminated and checked on a fresh snapshot. Because Phase F avoids the role
   catalogs changed by `ALTER ROLE CURRENT_USER`, an ordinary collector cannot
   hold a self-alter lock to block its own connection fence.
3. Phase Q takes explicit role-catalog locks, normalizes the
   `w2cpay_finality_attestor` capability and every managed identity to
   `NOLOGIN` with `PASSWORD NULL` and exact safe attributes/settings, confirms
   all touching memberships remain absent, and commits. A fresh session and
   prepared-transaction barrier must still pass before activation.
4. Phase A reacquires the authoritative principal lock, revalidates Provider
   Group generations, and evaluates the exact capability properties,
   ownership, direct/default ACL, function boundary, current-database scope,
   and effective cross-database `CONNECT` isolation. Repairable managed-LOGIN
   direct ACL drift is removed before one inherited capability grant is
   installed per desired identity. Unexpected extra capability ACL or managed-
   identity ownership is not silently accepted: Phase A fails after F/Q and
   requires reviewed manual correction. Capability object ownership is instead
   rejected by the pre-F trusted-control check and does not imply that a fence
   was committed. Candidate SCRAM passwords and LOGIN state are changed in the
   same transaction, but cannot become persistent unless the final exact
   verifier succeeds and the authoritative manifest activation commits.

If Phase F observed any connection-boundary drift, it commits the repaired
fence but Phase A deliberately fails that invocation. Review the recorded
condition and rerun the same authoritative manifest from the already fenced
state; do not treat automatic repair as approval to reactivate immediately.

The provisioner deliberately does not depend on PostgreSQL advisory locks,
which are callable by `PUBLIC` by default. Production automation must instead
serialize invocations outside the database. Two concurrent rotations of the
same authoritative manifest may both pass and have last-writer-wins password
semantics; do not run them concurrently.

If Phase A fails after F/Q commit, requested identities remain fenced,
`NOLOGIN`, passwordless, and detached from all role memberships. Correct the
cause and rerun the reviewed authoritative manifest. A pre-F manifest or
trusted-control-plane check failure does not claim to have quiesced existing
identities. An omitted identity that reached Phase F remains `REVOKED` and
cannot be resurrected by adding it to a later manifest. A LOGIN already bound
to another group is never silently rebound. Existing `DISABLED` or `REVOKED`
principals are never silently reactivated; this provisioner only rotates an
identity that is already `ACTIVE`. V1 provides no generic resume operation, so
recovery requires a separately reviewed new identity/cutover.

## Trusted-control-plane incident procedure

Do not repeatedly rerun provisioning when any role reachable in the graph-aware
incoming/outgoing `INHERIT`/`SET ROLE` authority closure has an elevated role
attribute or owns a database, or when the capability owns an object. The
provisioner detects and refuses this state, but cannot safely remove
owner-implicit privileges or authority capable of recreating the fence.

1. Stop both Attestor instances and isolate their database and provider network
   paths outside PostgreSQL.
2. Use a second, separately authenticated privileged administrator to terminate
   every session for the capability, managed identities, and their complete
   recursive incoming-membership closure, conservatively including edges
   without `INHERIT` or `SET ROLE` authority.
3. Review and remove unexpected membership paths; remove `SUPERUSER`,
   `CREATEDB`, `CREATEROLE`, `REPLICATION`, and `BYPASSRLS` from every role
   reachable in the authority graph; transfer every affected database and
   capability-owned object to an approved owner; restore the dedicated-cluster
   database ACL baseline.
4. Record and review the incident, then rerun the authoritative provisioner.
   Do not manually set an Invoice or finality decision to a paid state during
   this recovery.

Each successful LOGIN has exactly this membership:

```sql
GRANT w2cpay_finality_attestor TO <login>
    WITH ADMIN FALSE, INHERIT TRUE, SET FALSE;
```

It has no direct database/object ACL. `CONNECT` to the W2C database is inherited
from `w2cpay_finality_attestor`, while `PUBLIC CONNECT` is revoked. Because a
LOGIN inherits `PUBLIC` privileges cluster-wide, every other database with
`datallowconn=true` must deny effective `CONNECT` through both `PUBLIC` and the
capability. A template flag is not an exemption: connectable `template1` is
checked, and only `datallowconn=false` is ignored. A second application database
in the same cluster is therefore not supported unless its complete effective
`CONNECT` graph is explicitly isolated; a dedicated cluster remains the
required operating model.

## Secret logging boundary

The entrypoint sends the generated JSON through psql's `PSTDIN` COPY data
channel. Passwords therefore do not appear in command arguments, SQL statement
text, `pg_stat_activity.query`, or a psql variable, and the received document is
kept only in temporary, non-WAL tables. Before COPY, the direct-superuser and
2PC checks run, then the session disables statement, duration, sampled-duration,
parameter, and error-statement logging and uses terse psql errors. The
graph-aware trusted-control-plane check follows incoming and outgoing actual
`INHERIT`/`SET ROLE` authority to detect reachable elevated attributes or
database ownership, plus capability object ownership. It runs after temporary
manifest parsing but before persistent mutation. Phase A later performs the complete capability/ACL,
managed-LOGIN ownership, cross-database, and concurrent-drift verification only
after Phase F and Phase Q have committed safe convergence. No password or LOGIN
reactivation can commit unless that verifier succeeds.

This does not make a hostile database superuser, host administrator, packet
capture, core dump, or independently enforced audit extension trustworthy.
Protect the local PostgreSQL connection, host, container runtime, and audit
configuration. Do not enable shell tracing around this command.

The destructive PostgreSQL 16 regression covers exact capability posture
(including `pg_shdepend` parameter ACLs), effective `PUBLIC`/direct `CONNECT`
for every `datallowconn=true` database including `template1`, owner-password
separation, password rotation, committed Phase-F connection/membership fencing
and Phase-Q capability/identity quiescence, the mandatory
`max_prepared_transactions=0` preflight, and an
authoritative A/B→A/C cutover. It also verifies that B becomes terminally
`REVOKED/NOLOGIN` with `PASSWORD NULL` and zero memberships, holding the old
advisory key has no effect on provisioning, capability/proxy `SET ROLE`
sessions are terminated, and managed-LOGIN ownership drift leaves F/Q fail closed
before a reviewed recovery. It includes exactly two graph-aware trusted-control
fixtures: outgoing B-to-NOLOGIN-CREATEROLE authority and incoming
NOLOGIN-CREATEROLE-to-B authority. Each must fail before Phase F while A/B
remain `ACTIVE`, `LOGIN`, and retain the injected membership. This does not
claim dynamic superuser, database-owner, or capability-object-owner fixture
coverage.

On 2026-07-31 the fresh `_005` regression environment used
`postgres:16.14-alpine3.23`, SCRAM, `max_prepared_transactions=0`, and schema
`25/dirty=false`. `bash -n`, SQL024, SQL025 pre, SQL026, and SQL025 post all
exited zero with PASS. The final checks found no Finality test sessions or
temporary CREATEROLE control roles; the test container, network, and anonymous
volume were then removed. After adding the cross-phase schema-version fence,
the complete SQL026 harness was repeated against separate clean-v25 and
clean-v26 PostgreSQL 16.14 disposable databases; both passed. It was then
repeated on clean-v27 and passed; post-provision SQL025 and SQL030 also passed
before the disposable v27 container was removed. The same complete harness
also passed on clean-v28, followed by SQL025 and SQL032. SQL025 and SQL028
passed on the provisioned v26 database:

```sh
sh tests/sql/026_finality_attestor_provisioning_security.sh
```

Run it only on a disposable clean-v25, clean-v26, clean-v27, or clean-v28
database. The historical
`_005` evidence records a v25 run and the later schema-fence evidence covers
all four versions; execute the same destructive regression on the exact target
schema before a production provisioning or rotation.
