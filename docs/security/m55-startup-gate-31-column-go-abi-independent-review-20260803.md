# M55 startup gate 31-column Go ABI independent review

Date: 2026-08-03  
Scope: frozen Go delta, read-only. No Go source, test or module file was changed.  
Verdict: **no P0 found in the reviewed Go ABI delta; this does not approve the
runner or freeze the wider M55 baseline**.

## Exact bytes reviewed

| Artifact | SHA-256 |
|---|---|
| `internal/m55startupgate/gate.go` | `A1689DD8D875C6D6D485BFC7D092982D54B9A0EA40AA5F36A7B84BB504AF179B` |
| `internal/m55startupgate/types.go` | `6DF84D7E71C99FFD44A7B2F7AFCBCB0E621A727DD2006185AE547AC6BA0F0132` |
| `internal/m55startupgate/facts_abi.go` | `54ED7D2863B325BD745E6150EB41071874117B9645B9365A3BF2E6E5C89B28A4` |
| `internal/m55startupgate/gate_test.go` | `6D83EAE8C38A31ADDBA906F6D0CE479122EC421E86171968208C1A3FF286A086` |
| `internal/m55startupgate/facts_abi_test.go` | `9F4B7C65C5A9F16E9C4949CEEDA16CBE576B7442795633BEC10DB281A30F8D10` |
| `internal/m55startupgate/gate_integration_test.go` | `C2CD812759ADB1C92AD38140AA52D5492321F853474B315254C670C4C51589F2` |
| probe contract amendment | `F501FD36DA9140AF30429C930310A7FD3B45DA03E23555632849568A27BC8CA4` |

## ABI ordering and scan boundary

`readFactsRows` calls `FieldDescriptions`, validates exact cardinality, column
name and PostgreSQL OID for every ordinal, and only then calls the first
`Next()`. Therefore a structurally wrong result cannot be consumed or scanned
before ABI rejection. The ordinal field is also checked against the array
position, preventing a silently malformed manifest table.

The scan destinations are a separately written 31-element slice, not generated
from `factsABI`. Before `Scan`, every destination's concrete pointer type is
compared with the ABI table's independent `goDest` declaration. The SQL SELECT
list in `gate.go`, the ABI table, the destination slice and the test value vector
are four separately maintained representations. This is not a single generated
schema merely comparing itself with itself.

The unit-test `goldenFieldDescriptions` is derived from `factsABI`, so by itself
it proves validator behavior rather than independently proving the SQL contract.
That limitation is offset for current bytes by the separately written SELECT
list and the opted-in real PostgreSQL integration test. Future changes touching
SQL, ABI and destinations together still require human review; unit tests
cannot establish that a deliberately coordinated semantic change is correct.

## NULL, cardinality, stream and digest handling

The native non-null destinations cause pgx to reject SQL NULL. The scripted
scanner test injects NULL independently at every one of the 31 positions and
also rejects short and long rows. `readFactsRows` accepts exactly one row:
zero rows, a second row, or a non-nil terminal `Rows.Err()` returns a zero
`facts` value and failure.

Both temporary digest slices are cleared on scan/UUID/digest-length failure and
after successful copy into fixed `[32]byte` fields. If cardinality or terminal
stream validation fails after scanning, `scanFactsRow` has already cleared the
driver-provided slices and `readFactsRows` returns a new zero value rather than
the populated facts. No fail-open path was found.

There is no explicit test that retains aliases to the two temporary byte slices
and asserts they were zeroed. The implementation is direct and correct, but
adding such a test would make this memory-hygiene promise regression-resistant.
This is P2 test hardening, not a P0.

## Three slots, permutations and expected mismatches

The unit matrix checks every ordered wrong-slot identity pair: each of the three
expected slots is tested against both other login/application identities. The
real integration test enumerates all six permutations, deliberately skips the
one correct `dispatcher/reconciler/promoter` ordering, and requires the other
five to fail as invalid configuration before capability use.

The integration expected-value matrix mutates epoch, timeline, both digests,
cluster identity and database OID independently and requires capability
rejection. Unit validation additionally covers login/database/system/timeline,
role/catalog/ACL predicates, read-only/recovery and application drift. Cohort
tests require three distinct backend PIDs and reject cross-round evidence drift.
These tests are meaningful rather than vacuous; no all-permutation skip or
same-slot-only gap was found.

## TLS evidence boundary

The SQL fact `tls_in_use` is derived from the current backend's own
`pg_stat_ssl` row and `validFacts` requires it to be true. This proves the
attested PostgreSQL backend is using SSL. It does not, by itself, prove CA
validation, hostname verification, TLS version, cipher strength or channel
binding.

Those client-side properties instead come from `buildConfig`: cloned configured
roots, exact server name, minimum TLS 1.2, no insecure-skip-verify, and no
fallback configs. The reviewed probe-contract document accurately calls the SQL
value “actual TLS state”; it should not be cited alone as complete TLS evidence.
End-to-end real-run evidence must combine client configuration inspection,
certificate failure cases and the backend `pg_stat_ssl` fact. No overclaim was
found in these reviewed bytes, but runner claims remain separately reviewable.

## Tool evidence

The host had no `go` binary on PATH. Using the repository-mounted
`golang:1.26.5-bookworm` toolchain:

* `go test -race ./internal/m55startupgate` — PASS;
* `go vet ./internal/m55startupgate` — PASS.

The environment-gated PostgreSQL integration test is skipped by the ordinary
package command unless its explicit environment fixture is supplied. Therefore
the race result proves the unit/concurrency suite, not a fresh real TLS database
run. Real TLS evidence remains owned by the separately reviewed startup runner.

## Findings and decision

* **P0: none found** in the exact 31-column Go ABI bytes above.
* **P1: none found** in the requested ABI ordering, mapping, NULL/cardinality,
  stream, slot/permutation or expected-mismatch boundaries.
* **P2:** add explicit alias-based assertions that catalog/ACL scan buffers are
  cleared on success and on failures occurring after either digest is scanned.
* **Boundary:** unit race/vet success must not be presented as a real TLS runner
  execution, and `pg_stat_ssl.ssl=true` must not be presented as the whole
  certificate/hostname/version proof.

The Go ABI delta is acceptable for continued M55 evidence work. It does not
close previously recorded runner secret-lifecycle, per-member manifest mutation,
external frozen-constant or production wiring blockers.
