# M55 startup live lifecycle independent red-team review — 2026-08-03

## Verdict

**REJECT / UNWIRED.** This review does not approve production wiring. The live
PostgreSQL 16.14/TLS fixture passed, and no P0 implementation defect was
demonstrated, but three P1 verification/containment gaps remain. This report is
independent evidence only and makes no implementation change.

## Frozen bytes reviewed

| Artifact | SHA-256 |
|---|---|
| `internal/m55startupgate/gate.go` | `A1689DD8D875C6D6D485BFC7D092982D54B9A0EA40AA5F36A7B84BB504AF179B` |
| `internal/m55startupgate/types.go` | `6DF84D7E71C99FFD44A7B2F7AFCBCB0E621A727DD2006185AE547AC6BA0F0132` |
| `internal/m55startupgate/facts_abi.go` | `54ED7D2863B325BD745E6150EB41071874117B9645B9365A3BF2E6E5C89B28A4` |
| `internal/m55startupgate/gate_integration_test.go` | `C164A2042656106A9A6A9A7DD5C5B6A291C0753CDE527CA48C4A19140F3E2EED` |
| `internal/m55startupgate/gate_test.go` | `6D83EAE8C38A31ADDBA906F6D0CE479122EC421E86171968208C1A3FF286A086` |
| `tests/deploy/run_m55_three_pool_startup_gate.ps1` | `924CC7D6043E7FF3E674FAFA5FF6516A0A841B65EF9A40059D1AE666A4055410` |
| `tests/deploy/Dockerfile.m55-startup-gate-test` | `7B24D3DC5EE950A4F4CBF747017E692AD46ED1DC4D13109EDAE36CAC1F8FC598` |
| `docs/security/m55-three-pool-startup-capability-gate-design-20260802.md` | `DB15130363E640D5B5920B405106E8E1C2A3013DC67EDDC156BC537FC2270B7C` |

## Findings

### P0

None found in this tranche.

### P1-1 — the same-PID cleanup test never creates or checks a temporary object

The test name and surrounding lifecycle claim imply complete dirty-session
cleanup, but its pollution list contains GUC changes, a prepared statement,
`LISTEN`, and an advisory lock only. It does not execute `CREATE TEMP...`, and
the post-release query checks only prepared/listening/advisory counts. Therefore
the test can pass if temporary relations or temporary-schema state survive the
same backend PID. `DISCARD ALL` should remove them, but that behavior is not
proven by this test. Add a uniquely named temporary table (and preferably a temp
sequence/function where in scope), prove it exists before release, reacquire the
same PID, then prove both relation lookup and temp-schema residue are absent.

### P1-2 — absence of PostgreSQL CancelRequest is not regression-tested

Production bytes currently install exactly
`pgconn.DeadlineContextWatcherHandler` with the underlying socket and zero
delay. Repository search found no use of `CancelRequestContextWatcherHandler`.
The live `pg_sleep(10)` case expires at 150 ms, returns in less than three
seconds, retires that PID and fully attests its replacement. This is good runtime
evidence, but it does not distinguish deadline/socket cancellation from a future
CancelRequest-based implementation that produces the same observable result.
The unit test protects the pgconn config field shape, not the concrete handler
type/configuration. Add a focused test invoking `BuildContextWatcherHandler` and
asserting concrete `*pgconn.DeadlineContextWatcherHandler`, `DeadlineDelay == 0`,
and the exact connection; also retain a source-policy check banning the
CancelRequest handler from this package.

### P1-3 — disposable runner has cleanup but no execution resource ceilings

The runner has a 60-attempt database readiness bound and the Go integration has
a 90-second parent context plus 12-second lifecycle contexts. Its `finally`
block removes exact random-name containers, network, certificate/data volumes,
and images, then verifies absence. However Docker build, certificate generation,
fixture execution, credential probes and the test container itself have no
runner-level wall-clock watchdog, CPU, memory or PID caps. A wedged Docker
operation can hold the runner indefinitely, while a hostile/regressed test can
consume unbounded Docker Desktop resources. Add an outer bounded job/process
timeout and explicit test/database container memory, CPU and PID limits; retain
the existing exact-name cleanup proof.

### P2-1 — lifecycle coverage exercises only the dispatcher pool

All dirty/replacement cases directly select `pools[dispatcherKind-1]`. The three
pools share construction hooks, and startup separately attests all identities,
so this is not evidence of a current defect. Still, a future slot-specific
configuration regression would escape lifecycle coverage. Table-drive the
critical cases across dispatcher, reconciler and promoter, or add a structural
test proving identical lifecycle hooks/configuration for all slots.

### P2-2 — PID inequality is useful but not a complete socket identity proof

The retirement tests infer replacement from a changed PostgreSQL backend PID.
That is strong within one short-lived cluster and passed here, but PID reuse is
theoretically possible. Capturing an additional backend-start/session identity,
or querying the old PID from an independent admin connection until absent,
would make retirement proof deterministic.

## Positive evidence and rerun

Command executed from the repository root with only the documented destructive
fixture opt-in:

```powershell
$env:W2CPAY_RUN_M55_STARTUP_GATE_CONTAINER_TEST='I_UNDERSTAND_THIS_DESTROYS_THE_DISPOSABLE_CONTAINER'
Remove-Item Env:W2CPAY_M55_GATE_TEST_INJECT_FAILURE_AFTER_START -ErrorAction SilentlyContinue
.\tests\deploy\run_m55_three_pool_startup_gate.ps1
```

Result: exit `0`, approximately `101.7s`. The binary was compiled with
`go test -race -c`; PostgreSQL was `16.14-alpine3.23`; the runner reported host
`trust=0`, host `scram=5`. The CA was mounted read-only into the test container,
the server certificate SAN exactly matched the random PostgreSQL hostname, and
all clients used `sslmode=verify-full`. Full startup attestation includes live
TLS/session/server/database/capability facts. The following live cases passed:

- dirty release, full reset, same-PID reuse and re-attestation;
- open transaction release, different-PID replacement and re-attestation;
- context deadline during `pg_sleep`, bounded error, different-PID replacement
  and re-attestation;
- direct underlying socket close, different-PID replacement and re-attestation.

After completion, exact-prefix checks found no remaining M55 fixture container,
network or volume; the runner's exact random-tag residue check also passed.

The implementation's `AfterRelease` performs `DeallocateAll`, `DISCARD ALL`,
then restores pinned GUCs; any error returns false and retires the connection.
An open transaction is rejected by pgxpool before reusable release. Both normal
acquisition and replacement pass the same full `attest` path.

## Appendix — external-approved Schema54 design P0 recheck

Frozen appendix bytes:

| Artifact | SHA-256 |
|---|---|
| `docs/security/schema54-external-approved-manifest-gate-design.md` | `C94AE8FC53CCB098CCA65359187221BFDABB17E8E44FF9B1C2626D3CE32F3651` |
| `tests/approved/schema54-legacy-manifest-v1.json.example` | `AE408C9A7B5EE62F0C6CBC014AD5C4D5066F5802380B3AEC1B7B051844D33754` |

### Prior P0: candidate/approved-data bypass of actual object counts — CLOSED AT DESIGN LEVEL

The revision explicitly makes approved counts expectations only. Actual counts
must come from a separately versioned read-only catalog query, with explicit
catalog joins, sorted identity membership, missing/extra member failure, an
independent query-source hash and an evidence hash binding SQL086, migrations,
PostgreSQL identity, counts, identities and all four digest records. It expressly
forbids sourcing actual values from approval JSON, SQL086 JSON, environment or
candidate metadata, separates query/validator changes from approval PRs, and
requires add/drop/swap/binding-mutation negative tests. The example now carries
the query-source, member-identity and evidence hashes. This closes the stated
bypass in the design; implementation remains absent/unwired and therefore is
not approved by this conclusion.

### Prior P0: repository rollback restores revoked approval — CLOSED AT DESIGN LEVEL

The revision moves revocation authority outside the repository to a
KMS-root-signed, hash-chained, monotonically sequenced transparency checkpoint
with WORM retention and inclusion/consistency proofs. A deployment trust state
that checkout/rollback cannot modify holds the monotonic floor; stale, split,
unknown, expired, absent and offline-without-valid-cache states fail closed, and
acceptance atomically advances the floor. It also defines cross-signed root/key
rotation and treats deletion of trust state as a fail-closed incident. Thus an
old source commit cannot by itself restore a revoked approval. Again, this is a
design closure only; there is no implemented verifier/trust-state wiring here.

### Appendix P2 — example checkpoint fields must remain non-authoritative

The example embeds `revocation_checkpoint` metadata. The design makes the
external signed checkpoint plus non-rollback local floor authoritative, but an
implementer could mistakenly trust these repository fields. The schema and
validator contract should explicitly label them as a receipt/reference only and
require equality to freshly verified external evidence; repository values alone
must never satisfy revocation validation.

## Required disposition

Keep the tranche **REJECT / UNWIRED** until P1-1 through P1-3 are corrected and
rerun on frozen bytes. The external-approved appendix closes its two earlier P0s
only as architecture text; implementation, mutation tests and production wiring
still require a separate review.
