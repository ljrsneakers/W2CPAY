# M55 startup negative ACL/TLS-off final independent red-team review — 2026-08-03

## Decision

**REJECT / UNWIRED. No production approval.**

The reviewed bytes are a meaningful fail-closed test candidate: they use a real
TLS-off PostgreSQL instance, a separate TLS-on control, a third ACL-mutation
instance, exact-host certificates, host SCRAM, bounded gate processes, nil
capability assertions, exact-run labels and unconditional restoration/cleanup.
However, the evidence still does not prove that every rejection had exactly one
cause, the supervisor does not bound or validate every cleanup Docker command,
and the final negative runner has only one reported run from these exact bytes.

Scoped findings: **P0 = 0, P1 = 6**. P0=0 is not an acceptance decision: these
files are disposable test infrastructure for an explicitly unwired Schema 55
candidate, not a production startup gate.

## Scope, frozen bytes and method

This review was read-only with respect to all implementation and runner files.
No Docker container was started. The only new artifact is this report.

| Artifact | SHA-256 | Lines | Static result |
|---|---|---:|---|
| `internal/m55startupgate/gate_negative_integration_test.go` | `9FB7867E32747E4E09044032EEDC18906EFEA9684A0889640324E82E57CE076F` | 52 | reviewed |
| `tests/deploy/run_m55_startup_negative_acl_tls.ps1` | `C8658D258BAD34D4D08E5217F9B1A2A167A9EEAB3E07949BB3AC10A8ACCB2F74` | 73 | PowerShell parser pass, 2345 tokens |
| `tests/deploy/run_m55_three_pool_startup_gate.ps1` | `A39822F08FC8F2BE9CC6A7E9A0511C555334798F9EFB900CABB069D0DA048399` | 165 | PowerShell parser pass, 1293 tokens |
| `internal/m55startupgate/gate.go` | `1A7A9F31CD68B72E4E52B3AEEE563AAE1F4EABF70CAF553B148D371380F422F3` | 369 | dependency context |
| `internal/m55startupgate/types.go` | `37DD18D25CAA809EC5838ABFC78E6FB855100FAF91CFA79F369CEBDC28CA3FBA` | 357 | dependency context |
| `internal/m55startupgate/gate_integration_test.go` | `8A977DC5A4EE54F3BD519FE135618327EC0FDDCADE97E11B903921437A37D21E` | 337 | dependency context |
| `tests/sql/085_m55_three_pool_startup_gate_fixture.sql` | `C11B23811C7DB83B4FF93858CB557EAAC7E70721AFAC3C9AC6F94FAAD83F24E3` | 388 | dependency context |
| `tests/deploy/Dockerfile.m55-startup-gate-test` | `7B24D3DC5EE950A4F4CBF747017E692AD46ED1DC4D13109EDAE36CAC1F8FC598` | 12 | dependency context |

Static production-reference search found no import/reference to
`internal/m55startupgate` outside that package, tests and documentation. No
`000055`/Schema 55 migration exists. This supports the **UNWIRED** classification;
it does not approve future wiring.

## What the frozen bytes do establish statically

### Parent supervision, naming and deletion boundary

- The negative runner creates a 12-hex GUID-derived run ID in the parent, passes
  it to a child process, waits at most 600 seconds, and calls process-tree
  `Kill(true)` on timeout (`run_m55_startup_negative_acl_tls.ps1:5-16`). The
  positive runner uses the same pattern with a 720-second child bound
  (`run_m55_three_pool_startup_gate.ps1:19-67`).
- Containers, networks, volumes and named images carry the exact random run
  label. Cleanup filters on label equality or uses exact suffix-derived names;
  neither script uses a broad prefix, host filesystem deletion, Docker prune,
  or an unrelated workspace path.
- The negative child also removes every labelled container before the network,
  volumes and images (`run_m55_startup_negative_acl_tls.ps1:70-73`). This covers
  daemon-side containers left behind after a killed Docker client in the normal
  responsive-daemon case.

The internal child-marker environment variables are orchestration controls, not
a security boundary. Evidence is valid only when the documented parent entrypoint
is invoked with those markers initially unset.

### Three independent PostgreSQL fixtures and TLS identity

- `tlsPg`, `offPg` and `aclPg` have three distinct container names and three
  distinct data volumes (`run_m55_startup_negative_acl_tls.ps1:17-20,47,52-55`).
  ACL mutation state therefore cannot contaminate either TLS control.
- The TLS-on control and ACL server have separate certificate volumes and
  certificates with a SAN equal to the corresponding random container DNS name
  (`:48-53`). The TLS-off server is launched with `ssl=off` and no server
  certificate mount (`:54`).
- `Assert-Policy` checks exact PostgreSQL `16.14`, exact `SHOW ssl`, zero HBA
  parse errors, zero `host* trust`, and at least one `host* scram-sha-256` rule
  for all three servers (`:40,55-57`). Correct, fixed-wrong and cross-slot
  credentials are probed for every login; TLS-on probes use `verify-full`, while
  the deliberately TLS-off control probes use `disable` (`:27-28,57`).
- Before invoking the negative gate, the TLS-off server is proven reachable by
  a correct login with TLS disabled, and its exact application fixture identity
  is checked as cluster UUID/epoch/catalog version (`:41,59`). The gate itself
  is not downgraded: it always builds a TLS configuration with no fallback, and
  the negative server is invoked with the required CA input (`gate.go:147-169`;
  runner `:30,60`). A distinct TLS-on full-gate positive control passes first
  (`:58`).
- The negative Go test requires `caps == nil` and
  `errors.Is(err, ErrCapabilityRejected)` (`gate_negative_integration_test.go:20-29`).
  Consequently, a returned capability or ordinary context timeout does not count
  as the expected result. The runner also checks zero retained gate application
  sessions on the TLS-off server (`run_m55_startup_negative_acl_tls.ps1:61`).

### ACL mutation and restoration mechanics

- The ACL suite has its own TLS-on PG/data/certificate identity. Every case uses
  a fresh named test container and runs a complete positive gate immediately
  before mutation and after restoration (`run_m55_startup_negative_acl_tls.ps1:31,69`).
- Four separate mutations cover an extra membership, widened effective EXECUTE,
  missing expected EXECUTE and protected NOLOGIN-role `INHERIT` drift (`:63-68`).
  The fixed SQL is function-signature-specific and is not constructed from
  untrusted input.
- A direct four-field observation must equal the exact expected tuple for each
  mutation. A sorted JSONB snapshot of affected role, membership and function
  rows must change. The inverse command runs in `finally`, after which both the
  four-field observation and the normalized snapshot must be case-sensitively
  byte-identical to the pre-case values (`:33-39,62-69`). A restored full gate
  must then pass.
- The Go negative test rejects a returned capability, requires the common
  fail-closed error class, and confirms the expected broad diagnostic dimension:
  role graph, function allowlist, or ACL digest (`gate_negative_integration_test.go:20-50`).

### Secrets and logging

All passwords are fixed strings named `PUBLIC_TEST_ONLY`; the positive runner
also prints an explicit non-production warning. They remain observable in
ephemeral container environment metadata, so they are suitable only for these
disposable fixtures. No host credential file is created and neither runner
prints a private production secret, connection URI or certificate private key.
Per-run CA private keys remain in labelled Docker volumes that are scheduled for
exact-run deletion.

## Findings

### P1-1 — TLS-off rejection has a strong control but no complete, TLS-specific cause record

The harness proves `SHOW ssl=off`, correct non-TLS authentication, exact fixture
identity, independent TLS-on success, HBA policy and no retained gate session.
That substantially reduces false-positive risk. It does **not** independently
recompute and compare the TLS-off server's canonical catalog and ACL digests
before the gate attempt. The Go assertion accepts only the broad
`ErrCapabilityRejected` class and deliberately skips diagnostics for `tls_off`
(`gate_negative_integration_test.go:27-32`); it cannot distinguish server TLS
refusal from a CA/SAN, catalog, ACL, profile or other capability rejection.

Therefore the current run proves “a required-TLS gate rejected this independently
reachable TLS-off fixture,” but not the stronger claim “the structured rejection
reason was uniquely TLS unavailable and every unrelated gate fact matched.”

### P1-2 — ACL evidence proves targeted tuples and exact restoration, not exactly-one full delta

`Full-CatalogSnapshot` contains sorted role rows, M55-related membership rows and
all `infra`/`payments` function rows. During mutation the only assertion on that
document is `fullMutated != fullBefore`; there is no structural diff requiring
one and only one expected leaf/edge to change (`run_m55_startup_negative_acl_tls.ps1:34-39,69`).
The four-field snapshot is exact for the intended dimensions, but is not a full
canonical ACL document. The Go diagnostic checks only the expected failing broad
field and does not assert every unrelated database/TLS/profile/digest field.

The case-sensitive byte-identical post-restore comparison and post-restore gate
are good evidence that these reported runs returned to baseline. They do not
upgrade the mutation-time observation into an exactly-one-delta proof.

### P1-3 — The advertised hard wall clock stops the child, not a wedged supervisor cleanup

Both parents bound the child and attempt process-tree termination. Their parent
`finally` blocks then call Docker CLI cleanup and residue queries synchronously,
without per-command deadlines. If the Docker CLI/daemon wedges during parent
cleanup, the top-level script can exceed 600/720 seconds indefinitely. In the
positive runner, the boolean result of the 30-second post-`Kill(true)` wait is
also discarded (`run_m55_three_pool_startup_gate.ps1:37-40`), leaving a possible
cleanup race with a child tree that did not terminate.

Thus the child work is bounded, but these bytes do not provide an end-to-end hard
runner deadline under Docker-daemon failure.

### P1-4 — Cleanup and residue commands do not make Docker CLI failure distinguishable from empty output

Removal and residue queries generally do not check each native Docker command's
exit status (`run_m55_startup_negative_acl_tls.ps1:3-4,11,70-72` and
`run_m55_three_pool_startup_gate.ps1:43-64,142-164`). Depending on PowerShell
native-command preference/version, `$ErrorActionPreference='Stop'` alone need
not convert a nonzero native exit into a terminating error. A failed
`docker ... ls -q` can therefore yield no IDs and be interpreted as residue zero.

The targeting boundary itself is narrow and appropriate; the missing element is
proof that every cleanup/query command successfully executed before accepting
the empty set.

### P1-5 — Runtime containers are bounded, but build/reproducibility containment remains incomplete

The negative runner applies CPU, memory, swap, PID and shared-memory limits to
all runtime containers, and explicitly caps PostgreSQL connections. It uses one
common limit set rather than differentiated PG/test/helper limits. Its builds
have CPU, memory and shared-memory flags but no PID or swap bound. The positive
runner applies differentiated limits to runtime containers but no build cgroup
limits; its design document correctly disclaims BuildKit cgroup containment.

Both runners identify PostgreSQL by the mutable tag
`postgres:16.14-alpine3.23`, not an immutable manifest digest. The negative
runner compensates partially by checking `SHOW server_version = 16.14`; that
does not bind the Alpine/base-image bytes. These are test-host resource and
reproducibility gaps, not a demonstrated production money-path defect.

### P1-6 — Exact-final dynamic repeat and durable transcript criteria are not met

The main task reported one run of the exact negative runner hash reviewed here:

- `C8658...2F74`: exit 0 in 196.6 seconds;
- all three PG instances reported HBA `error=0, trust=0, scram=5`;
- TLS/SCRAM controls, TLS-off fixture identity, broad
  `ErrCapabilityRejected`, zero retained application sessions, all four direct
  ACL observations, normalized-change/restoration checks, post-restore gates and
  exact-label residue-zero checks reportedly passed.

An earlier `C4DA...` runner and other near-final/isolated byte sets also reportedly
passed, but they are not a second run of `C8658...2F74` and cannot count as one.
There is no committed machine-readable transcript or independent dynamic rerun
for the final bytes. This reviewer did not run Docker and treats all dynamic
facts above as **reported by the main task, not independently reproduced**.

For context, the main task also reported that the current positive runner
`A398...8399` passed in 45.9 seconds, and an after-start injected-failure run of
the same bytes failed as intended in 72.7 seconds with zero reported prefix/run
residue. Those facts are likewise not independently rerun here.

The design-time exit criterion requires two clean exact-byte runs and independent
review of durable transcripts. That criterion remains unmet. The main design
document also still says the ACL/TLS-off matrix is unimplemented, so documentation
and implementation state are currently inconsistent.

## Minimum repair and evidence order

1. On the TLS-off server, compute the same canonical catalog/ACL evidence used by
   the gate and assert every non-TLS prerequisite. Preserve outward error
   redaction, but expose a test-safe structured internal rejection reason that
   distinguishes required-TLS refusal from CA/SAN/auth/catalog/profile failures.
2. Produce a deterministic structural diff for each ACL case and require the
   exact one expected edge/attribute change. In the Go diagnostic, assert the
   intended failing dimension **and** every unrelated fact/digest remains valid.
3. Run cleanup Docker commands through a bounded wrapper that checks exit code
   and output, require post-kill process-tree termination in both runners, and
   place an outer executor deadline around parent cleanup itself.
4. Pin runtime images by platform manifest digest; record resolved image IDs and
   platform. Add the missing build/helper resource bounds or explicitly place
   the entire Docker worker under a tested CI/job resource quota.
5. Update stale design status, freeze all source/image hashes, retain
   machine-readable redacted transcripts, run the exact final negative bytes
   twice from clean state, then perform one independent dynamic rerun.

Even after those items pass, production must remain blocked until the independent
Schema54 approval/finality/DR/compatibility gates are satisfied and a separately
reviewed production composition actually wires the capability gate. This report
does not evaluate or approve the physical-standby runner.
