# M55 physical-standby/recovery final independent red-team review — 2026-08-03

## Decision

**REJECT / UNWIRED. No production approval.**

The frozen candidate provides strong static evidence for a real physical-standby
negative test. It does not substitute a synthetic read-only database: the runner
creates a standby from `pg_basebackup`, proves an exact TLS/SCRAM replication
path, waits for streaming, and observes a random post-backup row only after WAL
replay. The Go test then proves, for all three application slots, that the
production facts predicate differs only at `recovery=true` before requiring the
complete gate to return no capabilities.

Scoped findings: **P0 = 0, P1 = 3**. P0=0 means no money-path or physicality
defect was found in this disposable-test scope. It does not approve Schema 55,
Schema54 evidence, restore/promotion policy, production composition, or release.

## Scope, frozen bytes and method

This was a source-only, read-only review of the final bytes below. No Docker
container was started and no implementation, runner, status document, migration
or deployment file was modified. The only new artifact is this report.

| Artifact | SHA-256 | Lines | Review result |
|---|---|---:|---|
| `internal/m55startupgate/gate_recovery_negative_integration_test.go` | `36DDCA87E4283F5BE79108C8562ED5501763CE066EFF9CE8DEEE8DF99A690D7A` | 208 | reviewed |
| `tests/deploy/run_m55_startup_negative_recovery.ps1` | `F5652E2D7838458F6A9C95EFB10376880F1527E1CB2B2E11AAF816C477E69C6F` | 508 | PowerShell parser pass, 3847 tokens |
| `docs/security/m55-physical-standby-recovery-negative-runner-20260803.md` | `F246C3D5F9771E9A05BEFA86E499A50566A5B58909C90F354AE91BDDD8D3D977` | 157 | author status/evidence record reviewed |
| `internal/m55startupgate/gate.go` | `1A7A9F31CD68B72E4E52B3AEEE563AAE1F4EABF70CAF553B148D371380F422F3` | 369 | gate dependency context |
| `internal/m55startupgate/types.go` | `37DD18D25CAA809EC5838ABFC78E6FB855100FAF91CFA79F369CEBDC28CA3FBA` | 357 | gate dependency context |
| `internal/m55startupgate/gate_integration_test.go` | `8A977DC5A4EE54F3BD519FE135618327EC0FDDCADE97E11B903921437A37D21E` | 337 | primary-control dependency |
| `tests/sql/085_m55_three_pool_startup_gate_fixture.sql` | `C11B23811C7DB83B4FF93858CB557EAAC7E70721AFAC3C9AC6F94FAAD83F24E3` | 388 | fixture dependency |
| `tests/deploy/Dockerfile.m55-startup-gate-test` | `7B24D3DC5EE950A4F4CBF747017E692AD46ED1DC4D13109EDAE36CAC1F8FC598` | 12 | test-image dependency |

A repository search found no recovery runner/test opt-in or
`internal/m55startupgate` production reference outside the gate package, tests
and documentation, and no `000055`/Schema 55 migration. This supports the current
**UNWIRED** classification only.

## Static evidence that is materially sound

### Real physical topology and base backup

- The runner gives the primary and standby different random container names and
  different named PGDATA volumes (`run_m55_startup_negative_recovery.ps1:13-23`).
  A fresh random standby volume is populated by exactly one bounded
  `pg_basebackup -D ... -R -X stream -C -S <random-slot>` command; the runner does
  not copy a stopped directory or synthesize `standby.signal` (`:417-432`).
- Both databases remain on a new Docker `--internal` network with no published
  port or Docker socket mount (`:303-312,350-362,434-442`). The primary is bounded
  to PG16.14, TLS, SCRAM, `wal_level=replica`, four senders/slots and 40
  connections. The standby starts from the independent backup volume with
  `hot_standby=on`, TLS and 40 connections.
- A complete three-pool primary gate passes before the backup path is accepted
  (`:367-395`). This is a substantive control for the fixture, application
  credentials, canonical catalog/ACL expectations and test binary.

### verify-full/SCRAM replication and HBA boundary

- A single per-run CA issues different primary and standby certificates, each
  with the exact random Docker DNS hostname as SAN (`:325-348`). Server private
  keys and the replication passfile are mode `0600` inside a Docker volume and do
  not touch the host filesystem.
- The runner validates the Docker network as an IPv4 CIDR, prepends an exact
  first-line `hostssl replication <random-role> <run-subnet> scram-sha-256`
  rule, and follows it with an IPv4 `hostnossl replication ... reject` rule
  (`:314-323,400-415`). `pg_hba_file_rules` must prove the exact role/subnet/rule,
  the plaintext rejection, zero valid host trust and zero parse errors.
- The base-backup connection uses the exact primary hostname,
  `sslmode=verify-full`, the run CA, a mode-0600 passfile, a five-second connect
  timeout and the random replication application name (`:417-430`). Its success
  through the exact HBA rule is real SCRAM/TLS evidence, not merely a catalog
  assertion.
- Primary and standby must each pass three consecutive verify-full TCP readiness
  probes reporting exactly `160014|true`; this avoids mistaking the entrypoint's
  temporary Unix-socket initialization server for the final server (`:191-226`).
  Correct application credentials succeed over verify-full, while fixed-wrong
  and cross-slot credentials fail (`:241-265,385-390,487-491`).

### Streaming and random WAL replay

- The primary must expose exactly one sender for the random replication role and
  application in `state='streaming'`; the standby must expose non-null receive
  and replay LSNs (`:447-455`).
- Only after base backup completes, the runner inserts a nonce containing two
  independently generated random suffixes on the primary, freezes the primary's
  flush LSN, and requires the standby replay LSN to reach that target while the
  exact nonce row exists (`:457-470`). This is strong proof of post-backup
  physical WAL replay rather than a separately initialized read-only fixture.
- The final local facts bind standby and primary system identifier, timeline and
  database OID, while also requiring PG16.14, TLS on,
  `pg_is_in_recovery()=true`, transaction read-only, non-null receive LSN and
  replay at or beyond the frozen target (`:472-485`).

### Recovery as the only 31-column gate-fact mismatch

- The Go test directly opens dispatcher, reconciler and promoter sessions with
  the gate-owned verify-full configuration. For each exact slot it executes the
  real facts query and requires `attest` to fail with `ErrCapabilityRejected`,
  not cancellation/deadline (`gate_recovery_negative_integration_test.go:28-67,97-127`).
- `recoveryFactsMatchExpected` mirrors every production fact predicate while
  changing only `!recovery` to `recovery`: login/current role, database/OID,
  server major, transaction/default read-only state, full session profile,
  physical identity/timeline, TLS, application identity/epoch/version,
  observed time, membership/role/function/ACL predicates, both digests and
  backend PID (`:150-208`). A bad password, SAN/CA, profile, role, digest or
  unrelated identity cannot make this diagnostic pass.
- The complete three-pool `Open` attempt must return nil capabilities and the
  common fail-closed class before 20 seconds (`:67,129-148`). Thus the exact
  correct-expectation case is a well-controlled recovery rejection, even though
  outward errors remain deliberately redacted.

### Eight stale-expectation cases: correct but limited interpretation

The eight cases mutate database OID, system identifier, timeline, cluster UUID,
deployment epoch, catalog version, catalog digest and ACL digest. Each mutation
is shown not to match the already captured exact standby facts, then a fresh
`Open` must again return no capabilities and reject before its context limit
(`:69-94`).

These are **recovery + one stale expectation** compound fail-closed tests. They
prove stale restore/identity inputs cannot turn a recovery node into a capability.
Because `recovery=true` is present in all eight attempts, they do not isolate the
wrong expectation as the sole causal rejection and must not be cited as eight
independent single-variable production predicate tests.

### Bounded cleanup and deletion scope

- Every native Docker step runs in a separate process with a specified timeout;
  non-allowed exit codes fail. Captured stdout/stderr is drained asynchronously,
  avoiding pipe deadlock (`run_m55_startup_negative_recovery.ps1:28-80`).
- Runtime helpers/probes, gate, base-backup and both PostgreSQL containers have
  explicit CPU, memory, equal swap and PID limits. PostgreSQL also has 128 MiB
  shared memory and 40 connections (`:210-220,249-259,267-301,341-362,423-442`).
- Cleanup first targets objects carrying the exact random run label, then the
  exact suffix-derived names. Residue queries are bounded, check Docker exit
  status, retry five times and reject any remaining labelled object
  (`:82-149,151-176,505-508`). No broad Docker prune or host filesystem removal
  is used. This is an appropriately narrow deletion boundary.

The supervised-child environment markers are orchestration controls, not a
security boundary. Valid evidence assumes the parent entrypoint is invoked with
those internal markers initially unset.

## Secret and logging boundary

All database and replication passwords are explicitly fixed/generated
`PUBLIC_TEST_ONLY` fixture values. They are visible in ephemeral container
environment metadata and must never be replaced with production credentials.
The replication passfile and CA/server keys stay in the per-run Docker volume.

The shared certificate volume also contains the CA private key and replication
passfile while root-running helper/gate containers only need the CA certificate.
On failure the runner emits unredacted tails of primary/standby PostgreSQL logs
(`run_m55_startup_negative_recovery.ps1:496-503`); a SQL error could echo a
statement containing the public fixture password. This is acceptable only under
the stated public-disposable-secret contract. A production-like harness should
split trust, server-key and replication-credential volumes and redact failure
logs before persistence.

## Findings

### P1-1 — Fifteen minutes bounds the child workload, not the complete parent cleanup path

The parent waits 900 seconds for the child and kills its process tree on timeout,
but then performs cleanup outside that 900-second interval
(`run_m55_startup_negative_recovery.ps1:151-176`). Individual cleanup commands
are bounded, which prevents one Docker CLI call from hanging forever, but their
finite cumulative worst case plus five remove/query retries can extend well past
15 minutes. There is no second executor watchdog around the parent itself.

Both the generic step timeout and parent timeout discard the boolean result of
their 15/30-second post-`Kill(true)` waits (`:54-57,165-168`). A process tree that
did not terminate can therefore race exact cleanup or complete a daemon request
after a residue observation. The runner is substantially better bounded than the
other M55 harnesses, but “hard 15-minute total wall clock” is not proven by these
bytes.

### P1-2 — Replication storage and BuildKit resource growth are not fully bounded

The primary caps sender/slot **counts** and sets `wal_keep_size=64MB`, but does not
set `max_slot_wal_keep_size`; the physical slot's retained WAL therefore has no
explicit PostgreSQL byte ceiling while the standby/base backup is unavailable.
Named PGDATA volumes have no runner-enforced storage quota or free-space guard.
The outer child timeout limits normal exposure, but does not turn these into a
tested disk bound.

Build steps have 300-second process limits but no CPU/memory/PID cgroup limits,
and BuildKit cache is neither named with the run suffix nor covered by labelled
image residue queries. The status document correctly avoids claiming BuildKit
inherits runtime cgroups, but host disk/cache containment remains external.

### P1-3 — Exact-source two-run claims lack independent and immutable execution provenance

The runner references mutable `postgres:16.14-alpine3.23` and
`golang:1.26.5-bookworm` tags (including the Dockerfile base), without manifest
digests, fixed platform, resolved image IDs or SBOM/provenance records. Runtime
queries prove PostgreSQL reports 16.14, but do not bind the complete image bytes.

The implementation-author status document reports two runs of the exact Go and
PowerShell source hashes reviewed here:

| Run | Author-reported wall clock | Author-reported result | Author-reported labelled residue |
|---|---:|---|---:|
| 1 | 201.278 s | primary gate, verify-full base backup, streaming/replay and recovery/drift matrix PASS | 0 |
| 2 | 192.863 s | primary gate, verify-full base backup, streaming/replay and recovery/drift matrix PASS | 0 |

This reviewer did **not** run Docker. No machine-readable redacted transcripts,
run suffixes, resolved image manifests/IDs or transcript hashes accompany the
status table. The two runs are therefore useful implementation-author evidence,
not an independent reproduction or release attestation.

## Minimum repair and evidence order

1. Require both post-kill waits to confirm termination. Put an independent outer
   executor deadline around child execution **and parent cleanup**, while keeping
   the current strict per-step exit-code/deadline checks.
2. Set an explicit `max_slot_wal_keep_size`, add a host/job disk reserve or
   volume quota check, and place BuildKit under tested job CPU/memory/PID/disk
   limits. State clearly whether build cache is expected residue or remove an
   exact per-job builder/cache without broad prune.
3. Pin all base/runtime images by platform manifest digest and record platform,
   resolved image IDs and test-binary hash. Retain machine-readable, redacted,
   ordered transcripts binding source hashes, image identities, run suffixes,
   assertions, timings and final residue queries.
4. Rerun the frozen package independently from a clean host. Treat the eight
   stale-expectation rows only as compound recovery fail-closed evidence; use a
   non-recovery primary/control if independent single-drift causality is needed.
5. Keep the package unwired until Schema54 approval, independent finality,
   restore/promotion/DR policy, compatibility and production-composition reviews
   all pass separately.

The current physical-standby runner closes the implementation author's live
recovery-fixture item far more convincingly than a mocked/read-only substitute.
It does not authorize production wiring or change the overall **REJECT / UNWIRED**
decision.
