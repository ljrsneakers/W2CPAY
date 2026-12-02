# M55 physical-standby startup rejection runner (2026-08-03)

## Status and scope

This is a disposable, PUBLIC TEST ONLY candidate. It is **not production
approval**, is not wired into any process, and does not change Schema54,
migrations, grants, or deployment configuration. The M55 candidate remains
**REJECT / unwired**.

Files in this atomic change:

- `internal/m55startupgate/gate_recovery_negative_integration_test.go`
- `tests/deploy/run_m55_startup_negative_recovery.ps1`

The existing primary runner, ACL/TLS negative runner, migrations, and production
wiring are deliberately untouched.

## Required topology and physical proof

The PowerShell runner creates an internal Docker network, two different PGDATA
volumes, and a certificate volume. The primary and standby use different server
certificates whose DNS SAN is the exact random container hostname. There are no
published ports.

The primary is PostgreSQL 16.14 with TLS, SCRAM, `wal_level=replica`, bounded WAL
senders/slots, and `max_connections=40`. After the SQL085 disposable fixture and
the complete primary allow-path gate pass, the runner adds one random replication
role and an exact first-position `hostssl replication` HBA rule restricted to the
run's internal IPv4 subnet. A following `hostnossl ... reject` rule prevents a
plaintext replication fallback. `pg_hba_file_rules` must show the exact rule,
zero host trust, and zero parse errors.

The standby volume is initially empty. It is populated only by:

```text
pg_basebackup -R -X stream -C -S <random-slot>
```

The base backup uses SCRAM, `sslmode=verify-full`, the run CA, an exact primary
hostname, a bounded client timeout, and a 180-second process deadline. The
standby then starts with its own exact-host certificate and the independent
standby volume.

Acceptance of the fixture requires all of the following before the Go negative
test can run:

1. primary and standby report exactly PostgreSQL `160014` and `ssl=on`;
2. readiness succeeds three consecutive times over verify-full TCP, preventing
   the Docker entrypoint's temporary Unix-only init server from being mistaken
   for the final server;
3. the primary reports exactly one streaming sender for the random role and
   application name;
4. the standby reports non-null receive and replay LSNs;
5. a random post-backup nonce committed on the primary is visible on the standby
   only after its replay LSN reaches the primary's frozen flush LSN;
6. system identifier, timeline, database OID, and fixture identity are equal to
   the primary cohort, while `pg_is_in_recovery()` is true;
7. each of the three application logins succeeds through verify-full/SCRAM on
   the standby, while a wrong and a cross-slot password fail.

Mocked facts, a logical replica, a separately initialized read-only database,
or a manually created `standby.signal` are not accepted substitutes.

## Go rejection matrix

The Go test first opens each slot directly with the gate-owned config builder and
executes the real 31-column attestation statement. For dispatcher, reconciler,
and promoter it requires every production predicate except the intentionally
inverted recovery predicate to match: exact login/capability, TLS, session
profile, database/OID, PostgreSQL system identifier/timeline, application UUID,
epoch/version, catalog and ACL digests, catalog/ACL predicates, and a nonzero
backend PID. `recovery=true` must be the only reason that exact facts fail the
production predicate.

It then requires the complete `Open` call to return no capabilities and
`ErrCapabilityRejected` before its 20-second context limit. Eight additional
attempts use one stale or wrong expectation each:

- database OID;
- PostgreSQL system identifier;
- timeline;
- application cluster UUID;
- deployment epoch;
- catalog version;
- catalog digest;
- ACL digest.

Each wrong expectation is first shown not to match the captured standby facts,
then the complete gate must again fail closed without returning capabilities.

## Bounds and cleanup

The real runner is a child of an independent PowerShell supervisor with a hard
15-minute wall clock. Docker build steps are bounded to 300 seconds; every other
Docker call has a shorter step deadline; `pg_basebackup` has both an inner
180-second deadline and a 210-second Docker-step limit; the Go binary uses
`-test.timeout=240s`.

Every runtime container has CPU, memory, equal memory/swap, and PID limits.
PostgreSQL containers additionally have a 128 MiB shared-memory cap and
`max_connections=40`. BuildKit is bounded by the process deadline but is not
claimed to inherit runtime-container cgroup limits.

Every container, network, volume, and locally built image carries the exact
unguessable label `w2cpay.m55.recovery-run=<12 hex>`. Both child and parent
cleanup enumerate that exact label as well as exact names. Cleanup removal and
zero-residue verification are bounded and retried five times to accommodate
Docker's asynchronous image/network bookkeeping. No broad prune or unrelated
resource deletion is used.

## Evidence obtained and remaining work

Static evidence obtained:

- PowerShell parser: pass;
- `go test -race ./internal/m55startupgate`: pass;
- `go vet ./internal/m55startupgate`: pass;
- three incomplete live development runs left zero labelled recovery resources after
  parent cleanup.

Those runs found and corrected three harness defects before any recovery
claim was accepted:

1. local `pg_isready` could observe the Docker entrypoint's temporary init
   server; the runner now also requires three exact verify-full TCP probes;
2. a credential probe included `SET` command tags in strict stdout comparison;
   timeouts now use `PGOPTIONS` and stdout contains only the fact row.
3. child cleanup could observe transient labelled image state before the parent
   retry; cleanup now enumerates labelled containers, networks, volumes, and
   images and performs five bounded zero-residue retries. The third run was
   stopped before `pg_basebackup` to avoid overlap with another Docker-heavy
   negative suite.

After those fixes, two exclusive full runs used the same implementation bytes:

- Go recovery test SHA-256:
  `36DDCA87E4283F5BE79108C8562ED5501763CE066EFF9CE8DEEE8DF99A690D7A`;
- PowerShell runner SHA-256:
  `F5652E2D7838458F6A9C95EFB10376880F1527E1CB2B2E11AAF816C477E69C6F`.

Frozen-byte run evidence:

| Run | Wall clock | Primary gate | verify-full base backup | Streaming + random replay | recovery/drift Go matrix | Labelled residue |
| --- | ---: | --- | --- | --- | --- | ---: |
| 1 | 201.278 s | PASS | PASS | PASS | PASS | 0 |
| 2 | 192.863 s | PASS | PASS | PASS | PASS | 0 |

Both runs used PostgreSQL 16.14, distinct primary/standby data volumes and SANs,
an exact SCRAM replication rule, an actual `pg_basebackup -R -X stream`, a
streaming WAL receiver, a random post-backup nonce observed only after replay,
and the race-instrumented Go test binary. Each run ended with zero containers,
networks, volumes, or images carrying its recovery label.

This closes the implementation author's two-run live recovery test item only.
Independent review of the frozen runner and evidence is still required. It does
not approve Schema55, production wiring, restore/promotion policy, Schema54
digests, or any other release blocker; the candidate remains **REJECT / unwired**.
