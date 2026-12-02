# External approval deny-foundation and M55 parser-seed final delta review

Date: 2026-08-03  
Verdict: **REJECT / UNWIRED**

This is an independent frozen-byte review. It makes no implementation change.
The Schema54 package is now a deliberately non-activatable validation scaffold;
the M55 parser seed is still an architecture boundary rather than production
wiring.

## Frozen bytes

| Artifact | SHA-256 |
|---|---|
| `internal/schema54approval/validator.go` | `7198CB97E713C8EBE8C240167BCB0A0CAD3A6E3F66DE6A0AA63A805C0A985B88` |
| `internal/schema54approval/validator_test.go` | `0AE0955B0897A70AE995DE1A116AC2C7D802B9BE7948899AD60A950AE1FCB9CF` |
| `internal/m55startupgate/types.go` | `37DD18D25CAA809EC5838ABFC78E6FB855100FAF91CFA79F369CEBDC28CA3FBA` |
| `internal/m55startupgate/gate.go` | `1A7A9F31CD68B72E4E52B3AEEE563AAE1F4EABF70CAF553B148D371380F422F3` |
| `internal/m55startupgate/config_static_test.go` | `4B8D998C4D56719F4EE3186A6B95EC5736EE3B74E0DE20350AAE53E3983D7C29` |
| `internal/m55startupgate/gate_test.go` | `745A0CED6625707BC8CA5816F358F3E5C946DA89ADA90CAF0F7A137C9E92C5E7` |
| `internal/m55startupgate/gate_integration_test.go` | `8A977DC5A4EE54F3BD519FE135618327EC0FDDCADE97E11B903921437A37D21E` |
| `internal/m55startupgate/facts_abi.go` | `54ED7D2863B325BD745E6150EB41071874117B9645B9365A3BF2E6E5C89B28A4` |

## A. Schema54 approval validator delta

### Result: prior five P0 activation bypasses are contained by unconditional denial

For input that survives all structural/signature/checkpoint predicates,
`Validate` now unconditionally returns `ErrExternalTrustUnavailable`. There is
no `nil` success return anywhere in the function. Thus caller-supplied evidence,
an opaque signed payload, caller-supplied public key, fabricated checkpoint
flags, and a mock `TrustSource` cannot activate an approval in these frozen
bytes. They remain deliberately incomplete API shapes, but are no longer an
exploitable acceptance path because acceptance is impossible.

This is containment, not implementation. It does not prove a KMS signature,
WORM checkpoint, transparency-log proof, key-ID mapping, independently executed
catalog evidence, or durable monotonic-floor advancement. Any future change that
replaces the final denial with `return nil` reopens all trust-boundary questions
and requires a fresh design and red-team review.

The delta also materially improves dormant structural logic:

- counts are fixed exactly at `31/23/17/1/3` for approved and actual records;
- both member lists must be canonical sorted unique sets;
- `MemberSHA` is recomputed from length-prefixed members;
- evidence hashing uses 64-bit length-prefixed components rather than delimiter
  concatenation;
- the six exact digest components are required, sorted, and no extras accepted;
- lowercase 32-byte hex validation remains strict;
- typed-nil pointer trust is rejected before method invocation;
- `safeCurrent` converts TrustSource panic into external-trust unavailability;
- a would-otherwise-pass test sets all three flags true and still requires
  `ErrExternalTrustUnavailable`.

### A findings

#### P0

None in the current non-activatable bytes. “None” must not be interpreted as an
approval foundation ready for use; it means there is no success path to bypass.

#### P1-A1 — dangerous activation-shaped parameters remain exposed

`Validate` still accepts raw `Approval`, `Evidence`, payload, public key and
`TrustSource`, evaluates caller-supplied checkpoint booleans, and verifies the
opaque signature before ultimately denying. This is safe only while the final
unconditional denial is immutable. A seemingly small future edit can turn the
dormant shapes back into the previously identified P0s. Rename/export-isolate
the routine as an explicit deny scaffold or enforce an architectural/static test
that no production package imports it and that no `nil` return exists. The real
activation API should use opaque capabilities from external key/trust/evidence
adapters, not extend this caller-supplied signature.

#### P2-A1 — panic recovery is deliberately broad and loses diagnostics

`safeCurrent` catches every panic and maps it to unavailability. This is correct
fail-closed behavior, but hides programmer defects and runtime panics. The
external adapter should run behind a process/telemetry boundary so a recovered
panic is audited with a correlation ID while secrets and checkpoint bytes remain
redacted.

#### P2-A2 — Unicode/identifier grammar remains dormant and unspecified

Length prefixes eliminate serialization ambiguity, and canonical byte ordering
is deterministic, but member identities, approval IDs and key IDs still lack an
explicit ASCII/versioned grammar and Unicode normalization rule. It cannot cause
acceptance today. It must be resolved before any activatable canonical schema is
signed or compared across implementations.

## B. M55 parser-seed architecture delta

### Positive result: no effective connection redirect or real-DSN residue found

`ParserSeedDSN` is the exact credential-free sentinel
`postgres://w2cpay_template@127.0.0.1:1/w2cpay_template?sslmode=disable`. It has
no password and no deployment endpoint. `NewConfigTemplate` accepts only a
config whose private `ConnString()` equals those exact bytes, immediately makes
an owned copy, and overwrites every exported pgconn, pgx connection and pool
field described by the pinned pgx v5.7.6 field-shape goldens.

The reset includes host/port/database/user/password, TLS, timeout, dial and
lookup functions, frontend/context handlers, runtime parameters, Kerberos,
fallbacks, SSL negotiation, validation/notice/error hooks, tracer, caches, query
mode, all pool callbacks and all pool sizing/lifetime fields. `buildConfig` then
installs owned resolver/dialer, exact TLS roots/name/minimum version, secret,
runtime profile, deadline-only watcher and gate callbacks. `validEffectiveConfig`
checks those effective values before pool construction.

The only unexported pgx fields proven by reflection are connection-string and
parse-provenance markers. External callers cannot write them. The retained
connection string is the harmless sentinel, not a real DSN, and the provenance
markers are needed by pgx pool construction. Field-count/type goldens force an
upstream pgx surface change into review. A parsed real credential-bearing DSN is
explicitly rejected even if its public fields are later mutated.

Tests also prove that changing the caller config after template creation does
not alias the owned copy, replacing `net.DefaultResolver` is ignored, and a broad
set of malicious `PG*` variables introduced after template construction cannot
redirect any of the three effective slot configs. No current path from those
variables to a live M55 pool was found.

### B findings

#### P0

None found in the frozen parser-seed/config-construction path.

#### P1-B1 — the caller's initial `ParseConfig` remains ambient and file-reading

The gate intentionally does not call ParseConfig; a caller must first execute
`pgxpool.ParseConfig(ParserSeedDSN)`. pgx parsing can consult defaults and service,
password or TLS-related environment/files for parameters absent from the seed.
`PGSERVICE`, `PGSERVICEFILE`, `PGPASSFILE`, `PGSSLROOTCERT`, `PGSSLCERT`,
`PGSSLKEY`, `PGSSLPASSWORD`, `PGOPTIONS`, and related variables can therefore
cause pre-gate file reads, parse errors or delay/denial under the caller process's
filesystem privileges. The exact seed fields override endpoint identity, and
`NewConfigTemplate` erases parsed exported residue, so this is not a demonstrated
connection redirect. It is nevertheless a real ambient-input and local-file
access boundary.

Current malicious-environment testing sets variables only after
`inputsFixture()` has already parsed and owned the seed, so it does not exercise
this boundary. Production architecture should expose a single package-owned
seed constructor using a deliberately empty environment/service callback, or
perform seed parsing in a sanitized bootstrap with explicit tests proving
malicious service/pass/TLS files are neither opened nor retained. Until then,
document seed creation as privileged bootstrap input, not a pure constructor.

#### P1-B2 — AST prohibition is useful but bypassable as a policy control

The static test scans non-test Go files only in this package directory and bans
direct selector-call forms for selected pgx parsers/connectors and selected
`os` environment functions. It does not detect a selector first assigned to a
function variable and called indirectly, dot imports, wrapper calls in another
package, `os.ExpandEnv`, syscall/environment alternatives, reflection, generated
non-Go helpers, or newly introduced parsing APIs not named by the list.

This does not create a current runtime bypass, but the test must not be described
as a complete AST security boundary. Enforce dependency-level architecture from
the module/package graph, forbid ambient APIs with a maintained analyzer, and
keep code review plus effective-config runtime validation as independent layers.

#### P2-B1 — pre-parse malicious environment lacks explicit negative tests

Add tests that set every supported `PG*` variable before parsing the exact seed,
including valid attacker-controlled service/pass/TLS files, then assert either
a deliberate bootstrap rejection or complete normalization with no file-derived
callback, secret, TLS, fallback, runtime parameter or unexported real DSN. File
open auditing should prove the intended policy, not merely final field equality.

#### P2-B2 — the sentinel embeds loopback syntax despite never being connected

The sentinel uses `127.0.0.1:1`. Effective configs replace it before pool
creation and validation rejects residue, so no current loopback connection path
was found. Still, keep a regression assertion that neither the template nor a
failed build can ever be passed to `pgxpool.NewWithConfig`, and that errors clear
all consumed secrets before returning.

## Verification rerun

Executed read-only through `golang:1.26.5-bookworm`:

```text
go test -race ./internal/schema54approval ./internal/m55startupgate
go vet ./internal/schema54approval ./internal/m55startupgate
go test ./internal/schema54approval ./internal/m55startupgate -count=50
```

Result: exit `0`; both packages passed race tests, vet, and fifty repeated test
runs. The package tests do not run the opt-in live PostgreSQL integration without
its explicit environment and fixture, so this rerun is static/unit evidence only.

## Disposition

Keep both tranches **REJECT / UNWIRED**. Schema54 is safe specifically because it
cannot accept anything; do not count its flags or test doubles as external trust.
M55 effective config ownership currently prevents ambient redirect after
template construction, but sanitize or internalize the initial parser-seed step
and strengthen the architecture analyzer before claiming a closed ambient-input
boundary.
