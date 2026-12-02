# M55 final runner cleanup independent delta

Date: 2026-08-03  
Scope: read-only review plus real normal and injected-failure executions. No
candidate runner, Dockerfile, SQL, Go code or design document was modified.  
Decision: **test-evidence cleanup PASS; no production acceptance and no baseline
freeze**.

## A. Three-pool startup TLS runner

### Exact bytes

| Artifact | SHA-256 |
|---|---|
| `tests/deploy/run_m55_three_pool_startup_gate.ps1` | `924CC7D6043E7FF3E674FAFA5FF6516A0A841B65EF9A40059D1AE666A4055410` |
| `tests/deploy/Dockerfile.m55-startup-gate-test` | `7B24D3DC5EE950A4F4CBF747017E692AD46ED1DC4D13109EDAE36CAC1F8FC598` |
| startup capability design | `5DC3A9BB9D3B4D47A6A41332A5F1FDC3ED0581AA42734F166E6BD506CED44575` |

The referenced Dockerfile is the dedicated test Dockerfile, not the repository
root Dockerfile.

### Static findings

All four usable credentials and the fixed wrong credential are visibly labelled
`PUBLIC_TEST_ONLY`, fixed and documented as disposable fixture values. They are
passed individually with Docker `-e`; the runner creates no host DSN, env file,
password file or TLS file. TLS keys/certificates live only in a fresh named
Docker volume.

The runner builds a race-enabled test binary before creating the runtime
network. The final image contains that prebuilt binary as its entrypoint. The
runtime test container is attached to a unique `docker network create
--internal` network, receives `GOPROXY=off`, and the runner contains no
`--publish`/`-p` option. Therefore runtime success cannot depend on package
downloads or an exposed PostgreSQL port.

PostgreSQL is initialized with explicit host SCRAM-SHA-256 and
`password_encryption=scram-sha-256`. Before the Go test, the runner queries
`pg_hba_file_rules`, requires zero valid host trust rules and at least one host
SCRAM rule. Credential probes use `sslmode=verify-full`, the generated CA and
the exact random PostgreSQL-container hostname. Every slot rejects the fixed
wrong credential and one other slot's credential; the main integration test
then successfully opens all three correct slots. The Go integration test also
rejects all five wrong connection-slot permutations and six independently
mutated expected facts.

The credential probes plus gate configuration establish CA/hostname validation;
the 31-column attestation separately requires the current backend's
`pg_stat_ssl.ssl=true`. Neither piece should be cited alone as the entire TLS
proof.

### Real execution

One normal execution completed with exit code zero. Evidence included:

* `host trust=0`;
* `host scram=5`;
* SQL085 fixture compile/catalog PASS;
* all five wrong slot permutations PASS;
* timeline, catalog digest, ACL digest, cluster identity, database OID and epoch
  mismatch tests PASS;
* overall race-built integration binary PASS.

Normal-run suffix `0e0f8846675a` had zero matching containers, networks,
volumes, images and host temp files after return.

An additional run set the runner's explicit failure injection immediately after
PostgreSQL startup. It failed with the intended nonzero exception. Failure-run
suffix `d8859c9657b8` also had zero matching containers, networks, volumes, images
and host temp files. This validates ordinary PowerShell exception unwinding;
like all `finally` cleanup, it cannot guarantee cleanup after host crash or
force-kill, but no confidential credential is present to persist on the host.

### A decision

No P0 was found in the requested runner cleanup delta. The public-fixture,
internal-network, no-port, host-SCRAM, verify-full and failure-cleanup claims are
supported for these exact bytes. This is disposable integration-test evidence,
not approval to reuse public credentials, fixture SQL or container settings in
production.

## B. Schema54 legacy runner and SQL086 cleanup

Current hashes after the two narrowly scoped edits are:

| Artifact | SHA-256 |
|---|---|
| `tests/deploy/run_m55_schema54_legacy_manifest.ps1` | `C16D401BCD5F8D25CB22477AB471BD268967CF6A8217C539D6C74596A9E00E93` |
| `tests/sql/086_m55_schema54_legacy_manifest.sql` | `247F68365A60D9CD6F5AEF659D5F25099E3C01125F94588309B5BB1405238229` |

The legacy runner now creates its random Docker network with `--internal`. It
still publishes no port and uses no host temporary credential file. SQL086's
comment now states that the explicit closure includes the M45 containment
trigger reached through `infra.outbox_events`; this fixes the prior stale
000029/000034-only description. Neither edit changes manifest data.

One real run of these current bytes completed successfully and reproduced:

`M29_M34_EXPLICIT_V1 = 6dfd55f0105d624f300ab061c24df8151cbebcd8109f3ebe32e5bc7f11c2826d`.

It also passed positive repeatability, pgcrypto detach/restore, M45 guard
metadata/outbox-trigger mutation/restore and prior M29/M34 mutation checks.
Suffix `495cf52359cd` left zero matching Docker resources. The migration directory
contains no `000055*` file.

The runner's final banner now accurately says its internal unpublished network
uses test-only `POSTGRES_HOST_AUTH_METHOD=trust`, is not TLS/SCRAM evidence and
must never be used in production. This separation is correct: the legacy runner
attests a disposable Schema54 catalog, while the three-pool runner owns real
SCRAM/verify-full evidence.

## Remaining global blockers

These cleanup deltas do not resolve or waive:

1. the missing exhaustive 31-function/23-relation/trigger/auth per-member
   mutation matrix;
2. absence of independently approved external manifest constants and their
   promotion comparison gate;
3. absence of migration `000055` and an independently reviewed production
   overlay;
4. startup production wiring and operational rollout evidence;
5. crash/daemon-restart janitor behavior for non-secret Docker fixture resources.

The two runner cleanup deltas are acceptable for continued test evidence. They
must not be interpreted as production acceptance or as authorization to freeze
the Schema54 legacy baseline.
