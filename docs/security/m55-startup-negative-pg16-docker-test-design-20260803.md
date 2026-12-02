# M55 startup gate negative PG16 Docker test design — 2026-08-03

## Implementation status amendment — 2026-08-03

The text below this amendment remains the original acceptance design. The
TLS-off and ACL-mutation portions are now implemented by
`internal/m55startupgate/gate_negative_integration_test.go` and
`tests/deploy/run_m55_startup_negative_acl_tls.ps1`. Frozen runner SHA-256
`C8658D258BAD34D4D08E5217F9B1A2A167A9EEAB3E07949BB3AC10A8ACCB2F74`
passed two exact-byte author-side runs (196.6 seconds and 233.9 seconds), with
zero exact-prefix Docker container, network, volume, or image residue after the
second run. Independent static findings are recorded in
`m55-startup-negative-acl-tls-final-independent-redteam-20260803.md`.

The physical-standby portion is implemented separately by
`internal/m55startupgate/gate_recovery_negative_integration_test.go` and
`tests/deploy/run_m55_startup_negative_recovery.ps1`. Frozen runner SHA-256
`F5652E2D7838458F6A9C95EFB10376880F1527E1CB2B2E11AAF816C477E69C6F`
passed two author-side runs (201.278 seconds and 192.863 seconds). Its
independent static review is
`m55-physical-standby-recovery-final-independent-redteam-20260803.md`.

These results do not satisfy production approval. The TLS failure lacks a
fully structured unique-cause proof, the ACL matrix does not prove a complete
single-delta catalog document for every mutation, cleanup/build supervision has
boundedness and reproducibility limitations, the physical-recovery drift cases
combine recovery with stale expectations, and neither dynamic transcript has
received an independent Docker rerun. The decision therefore remains
**REJECT / UNWIRED**.

## Status and decision

**REJECT / UNWIRED.** This is an executable test and acceptance design only. It
does not modify the current runner or Go implementation and supplies no missing
negative evidence by itself. Production wiring remains prohibited until the
tests below exist, pass from frozen bytes, and receive an independent rerun.

The design covers the three missing live cases:

1. a real PostgreSQL server with TLS disabled;
2. a real PostgreSQL 16.14 physical standby reporting
   `pg_is_in_recovery() = true`;
3. independently introduced role-membership, function `EXECUTE`, and role
   attribute drift, with verified restoration after every mutation.

## Frozen implementation context

| Artifact | SHA-256 at design time |
|---|---|
| `internal/m55startupgate/gate.go` | `0742CB31EFDA8B96E4D811C0A4813C9ED04411FC7700A9E28B9EFF2B3F94AAE0` |
| `internal/m55startupgate/gate_integration_test.go` | `AC14D65E6A5FAAA5DF899463243643F2361868FAF3107B4F1A58F8F4A0F60426` |
| `tests/deploy/run_m55_three_pool_startup_gate.ps1` | `924CC7D6043E7FF3E674FAFA5FF6516A0A841B65EF9A40059D1AE666A4055410` |
| `tests/sql/085_m55_three_pool_startup_gate_fixture.sql` | `C11B23811C7DB83B4FF93858CB557EAAC7E70721AFAC3C9AC6F94FAAD83F24E3` |

The test implementation must pin these inputs or deliberately record new hashes
when it lands. It must build the race-enabled test binary before creating the
internal network.

## Common isolation and transport contract

Every scenario uses `postgres:16.14-alpine3.23` by immutable platform manifest
digest, not a mutable tag alone. Every name includes one cryptographically random
run suffix. All database and test containers attach only to one newly created
Docker `--internal` network. No container uses `--publish`, host networking, or a
host-mounted PostgreSQL socket. PostgreSQL and Redis are not involved outside
that network.

Except for the deliberately TLS-off server, all network database connections use
SCRAM and `sslmode=verify-full`. The runner generates a per-run CA and a distinct
server certificate whose SAN is exactly the target container DNS name. CA files
are mounted read-only into test clients. Server keys remain in a Docker volume,
mode `0600`, owned by the PostgreSQL UID, and never touch the host filesystem.
There are no TLS fallbacks, alternate hostnames or `sslmode=prefer` probes.

Administrative setup and evidence queries use `docker exec ... psql` over the
container-local Unix socket. This does not weaken network acceptance: before
each scenario, `pg_hba_file_rules` must prove zero valid `host* trust` entries
and at least one valid `host* scram-sha-256` entry. Wrong and cross-slot password
probes run through `verify-full` only where TLS is enabled.

The harness emits one machine-readable result record per assertion and rejects
missing, duplicate or out-of-order records. A scenario passes only when its
positive control succeeds, its one intended mutation is independently observed,
the startup gate rejects within the bound, and all restoration/cleanup checks
succeed.

## Scenario A — real TLS-off rejection

### Topology

Use two independent PostgreSQL containers and two independent data volumes:

- `tls-control`: normal fixture with `ssl=on`, exact-host SAN certificate;
- `tls-off`: independently initialized fixture with `ssl=off` and no server
  certificate configuration.

The control and negative databases use the same fixture bytes and the same three
public test credentials, but never share a data directory. Both live on the same
fresh internal network. The test client receives the CA and exact expected DNS
name for each target; the TLS-off input still requires `verify-full` and must not
be changed to disable/prefer/allow.

### Execution and acceptance

1. Prove `SHOW ssl = on` in the control and `SHOW ssl = off` in the negative
   server through their local Unix sockets. Prove both are PostgreSQL 16.14 and
   both fixture catalog/ACL digests equal the frozen expected values.
2. Run the complete three-pool startup gate against `tls-control`; require
   success. This proves fixture, credentials, DNS, CA, expected facts and test
   binary are otherwise usable.
3. Run a direct `psql` connection to `tls-control` with each correct credential
   and `verify-full`; require success. Wrong and cross-slot secrets must fail.
4. Run the complete gate against `tls-off` without changing credentials,
   expected facts, host or trust roots. Require nonzero/rejection before a pool
   capability is returned and within 15 seconds.
5. Independently query `pg_stat_activity` locally on `tls-off` after the attempt;
   require no session bearing any of the three pinned gate application names.
   This confirms the TLS-required client did not silently downgrade and complete
   authentication. Also require the test output to classify transport failure as
   “server does not support required TLS” (structured class, not a brittle full
   English error string).

The negative result is invalid if the positive control fails, the TLS-off server
is not ready, any expected role/database is absent, a wrong CA/hostname was used,
or the failure is merely a context deadline. This scenario intentionally needs a
separate TLS-on control: a TLS-off rejection alone is too easy to fake with bad
credentials or DNS.

## Scenario B — real physical-standby rejection

### Mandatory topology

Use two PostgreSQL containers and two distinct data volumes:

- `recovery-primary` with a primary data volume;
- `recovery-standby` with a fresh, initially empty standby data volume.

They must never mount the same volume. A third volume holds per-host certificates
or separate certificate volumes may be used; primary and standby certificates
must have different exact DNS SANs. Both containers remain on the internal
network with no published port.

### Building the standby

1. Initialize the primary with host SCRAM, TLS enabled, `wal_level=replica`, at
   least two WAL senders and slots, and an explicit SCRAM replication role.
   Restrict its `pg_hba.conf` replication rule to the internal subnet and that
   role; no trust rule is permitted.
2. Apply SQL085 and the three login passwords on the primary. Run the complete
   gate against the primary and require success before backup.
3. Stop application writes, issue `CHECKPOINT`, and create the standby with
   `pg_basebackup -R -X stream -C -S <random_slot>` authenticated by SCRAM over
   `verify-full`. The base-backup client must verify the primary hostname and CA.
   Do not copy a stopped data directory and do not synthesize
   `standby.signal` without a successful physical base backup.
4. Start the standby with TLS enabled, `hot_standby=on`, and its own exact-host
   certificate. Wait for three consecutive ready checks and streaming status.
   The primary must report one `streaming` walsender for the standby, and the
   standby must report a non-null receive/replay LSN.
5. Insert a random nonce row into a dedicated fixture evidence table on the
   primary, wait until its WAL LSN is replayed, and read the same nonce from the
   standby. This proves actual physical replay rather than a separately built
   read-only database.

### Execution and acceptance

Through the standby's local Unix socket require all of:

- `server_version_num = 160014`;
- `pg_is_in_recovery() = true`;
- `transaction_read_only = on`;
- system identifier equals the primary's identifier;
- the replayed nonce and frozen fixture digests are present.

Then prove a direct correct-credential client reaches the standby using
`verify-full`, and query its own `pg_stat_ssl` row as `ssl=true`. Run the complete
three-pool gate using expected database/system/fixture facts derived from the
same primary/standby cohort. Require rejection within 20 seconds, no returned
capabilities, and diagnostic facts with `recovery=true` and `tls=true`. The test
must assert that all unrelated fields needed to reach the recovery decision are
valid; a digest, password, role, hostname or timeline mismatch makes the result
inconclusive, not a pass.

Forbidden substitutes include mocking the facts row, replacing
`pg_is_in_recovery()`, setting only `default_transaction_read_only`, using a
logical replica, or starting a separately initialized database in read-only
mode.

## Scenario C — ACL and role-graph mutations

### Baseline topology

Use a dedicated TLS-on PostgreSQL container and dedicated data volume, separate
from both TLS and recovery scenarios. Apply SQL085, configure SCRAM and exact SAN
TLS, and require two consecutive complete three-pool gate successes before the
first mutation. Record the exact catalog and ACL digests.

The following cases may run sequentially in this one ACL container only if every
case uses the restore protocol below. Stronger CI isolation may clone a stopped
pristine volume into one volume per case. They must never reuse the TLS-off,
primary or standby volumes.

### Required mutations

Each case begins from the recorded clean digest and uses a local superuser
transaction solely to introduce one drift:

| Case | Mutation | Independent observation | Exact restoration |
|---|---|---|---|
| extra membership | `GRANT w2cpay_m55_reconciler TO w2cpay_m55_dispatcher_login` | an additional `pg_auth_members` edge exists and dispatcher membership count is two | `REVOKE w2cpay_m55_reconciler FROM w2cpay_m55_dispatcher_login` |
| widened EXECUTE | grant dispatcher capability `EXECUTE` on `payments.process_paid_reconciliation_v2(uuid,integer)` | `aclexplode(proacl)` contains the unexpected grantee/function edge and dispatcher has effective EXECUTE | revoke that exact grant from dispatcher capability |
| missing EXECUTE | revoke reconciler capability `EXECUTE` on `payments.resolve_paid_reconciliation_v2(uuid)` | expected ACL edge is absent and reconciler lacks effective EXECUTE | grant that exact EXECUTE back to reconciler capability |
| NOLOGIN role drift | `ALTER ROLE w2cpay_m55_reconciler INHERIT` | `pg_roles.rolinherit=true` for the protected capability role | `ALTER ROLE w2cpay_m55_reconciler NOINHERIT` |

The implementation should use OID/regprocedure-safe SQL and quote identifiers;
the table above describes intent, not permission to use string-concatenated SQL.

### Per-mutation protocol and anti-false-positive assertions

For every row, without combining mutations:

1. Run a fresh gate process and require success immediately before mutation.
2. Apply exactly one mutation and commit it. Query the relevant catalog directly
   and require exactly one intended delta; compare a sorted membership/ACL/role
   document and require no other delta.
3. Run a new complete three-pool gate. Require rejection, zero capabilities,
   and bounded completion within 20 seconds. Require the diagnostic to identify
   the expected failing dimension (`membership_count/role_graph_ok` for role
   cases; `acl_surface_ok` and/or ACL digest for ACL cases). All connection, TLS,
   database, server, recovery, session-profile and unrelated digest facts must
   still be valid.
4. In an unconditional per-case `finally`, apply the exact inverse operation.
   Verify catalog membership/ACL/role attributes equal the pre-case snapshot and
   both frozen digests equal the clean values.
5. Run another fresh complete gate and require success. A failed restore or
   failed post-restore gate fails the whole suite and quarantines the volume;
   later cases must not run on it.

This prevents a generic broken fixture, stale pool, accumulated mutation or
credential failure from being counted as successful drift rejection. Existing
gate/test containers are removed between attempts so no previously attested pool
can mask catalog changes.

## Wall-clock and resource containment

The orchestration process must have a hard 12-minute outer deadline enforced by
the CI executor plus a parent watchdog that kills the Docker client process tree
and enters cleanup. Recommended inner deadlines are: image/build 180 seconds,
database readiness 75 seconds, base backup 180 seconds, replay 90 seconds, each
gate invocation 25 seconds, and each cleanup operation 30 seconds. Timeout is a
test failure, never the expected negative outcome.

Apply limits at container creation, including helper and test containers:

| Container | CPU | memory | PIDs | other |
|---|---:|---:|---:|---|
| each PostgreSQL | `--cpus=1.0` | `--memory=768m --memory-swap=768m` | `--pids-limit=256` | `--shm-size=128m`, read-only root where image supports it |
| gate/test | `--cpus=1.0` | `--memory=512m --memory-swap=512m` | `--pids-limit=128` | `--network` only, no Docker socket |
| certificate/basebackup/helper | `--cpus=0.5` | `--memory=256m --memory-swap=256m` | `--pids-limit=64` | `--rm`, no host bind mounts |

Set PostgreSQL `max_connections` and WAL retention/slot limits explicitly so a
failed standby cannot grow storage indefinitely. The CI worker also needs a
workspace-level disk quota; free-space checks before and during base backup fail
closed below the configured reserve.

## Forced cleanup and residue proof

All names and labels are registered before creation. One outer `try/finally`
always performs, in order:

1. terminate test/helper containers, then standby, then primary/control servers;
2. remove all exact-name containers with volumes detached;
3. remove each exact random internal network;
4. remove every exact certificate, primary, standby, TLS-off and ACL data volume;
5. remove exact random-tag test/builder images;
6. query containers, networks, volumes and images by both exact name and the
   unique run label, and require an empty set.

Cleanup uses only validated absolute/exact Docker object names derived from the
run registry, never broad prefixes or host filesystem deletion. Cleanup failure
overrides a test pass. On abnormal worker termination, a separate privileged
post-job janitor removes only objects carrying the exact CI run-ID label after
verifying the run is no longer active. Diagnostic logs are collected before
deletion with passwords, connection strings, certificate keys and authorization
headers redacted.

## Mandatory separation matrix

| Requirement | Separate container? | Separate data volume? | Reason |
|---|---|---|---|
| TLS-on positive control vs TLS-off target | **yes** | **yes** | proves rejection is TLS-specific and avoids restart/config residue |
| physical primary vs physical standby | **yes** | **yes, mandatory** | physical replication requires independent data directories; shared storage invalidates evidence |
| ACL suite vs TLS/recovery fixtures | **yes** | **yes** | prevents mutation and recovery state contamination |
| individual ACL cases | fresh gate/test container required; database container may be shared | may share only with exact restore plus post-restore gate; otherwise one cloned volume per case | balances runtime with deterministic mutation isolation |
| certificate identities | distinct server cert/SAN per database hostname | may share a protected cert volume, but keys remain distinct | preserves exact hostname verification |

## Exit criteria

This design can move from **REJECT / UNWIRED** only after a new runner and test
code implement every positive control, negative assertion, restore check,
physical-replay proof, resource bound and residue proof above. The implementation
must then be rerun twice from clean state, with exact source/image hashes and
machine-readable transcripts reviewed independently. A negative command merely
returning nonzero is never sufficient acceptance evidence.
