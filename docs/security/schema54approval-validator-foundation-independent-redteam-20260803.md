# Schema54 approval validator foundation — independent red-team review

Date: 2026-08-03  
Verdict: **REJECT / UNWIRED / MUST NOT ACTIVATE**

This review covers only the current foundation. It is not an approval to wire it
into CI, release, rollback or production. In particular, boolean fields named
`SignatureVerified`, `LogProofVerified` and `FloorPersisted` are caller-supplied
claims; they are not evidence of KMS verification, WORM retention, transparency
log consistency or durable monotonic state.

## Frozen bytes

| Artifact | SHA-256 |
|---|---|
| `internal/schema54approval/validator.go` | `92860CAE6D452E596BDB9CC912039836995F92F8E8275050776C34BA987EF1FB` |
| `internal/schema54approval/validator_test.go` | `BE9EF6456CD4F68FD146818BE39E2C1422F4C7E8D83FF9C2318EDFF30AFF7696` |
| `tests/deploy/run_m55_schema54_legacy_manifest.ps1` | `E96663B9B7427A5AD1CDD556EBCA859FB05124C5E0D594E7445175FFE16C7A04` |

## Findings

### P0-1 — a valid signature authenticates opaque caller bytes, not `Approval`

`Validate` hashes and verifies the separately supplied `payload`, but never
parses that payload or derives the `Approval` structure from it. None of
`Status`, `EvidenceSHA`, `Counts`, `Members`, `MinimumCheckpoint`, `ApprovalID`
or `SigningKeyID` is cryptographically bound to the signed bytes. A caller can
reuse any valid signed byte string, set `PayloadSHA` to that string's hash, and
present unrelated approval fields. The Ed25519 verification still succeeds.

Activation requires one strict canonical schema: parse once with duplicate-key,
unknown-field, size, UTF-8 and normalization rejection; derive the values used
by validation from those exact canonical bytes; verify the detached signature
over a domain-separated payload containing every security field. There must be
no second mutable `Approval` representation supplied beside the signed payload.

### P0-2 — the signing public key is caller supplied and is not bound to key ID

`publicKey` is an ordinary `Validate` argument. The checkpoint merely says that
the string `SigningKeyID` is active; it does not map that ID to the supplied key.
An untrusted caller can generate a key pair, sign its own opaque payload, mark
the chosen key ID active through a permissive `TrustSource`, and pass validation.
The verifier must resolve an immutable key ID to key bytes inside the external
trust adapter after validating the checkpoint. Callers must never supply raw
verification keys to the activation API.

### P0-3 — `TrustSource` can manufacture external trust with three booleans

The interface returns a plain `Checkpoint`. `Validate` does not verify
`Checkpoint.Signature` or `Canonical` at all. It accepts
`SignatureVerified=true`, `LogProofVerified=true`, `FloorPersisted=true`, maps
chosen by the caller, and a caller-chosen `LocalMonotonicFloor`. There is no
capability boundary preventing an in-repository `staticTrust` or production
caller from returning a fabricated passing object; no root key, checkpoint
canonicalization, previous hash, inclusion/consistency proof, WORM receipt, or
atomic compare-and-advance operation is exercised.

The external adapter must own root/key material and durable floor storage and
return an opaque verified capability, not booleans. Verification and atomic
floor advancement must occur inside that adapter. A repository implementation,
test double or environment flag must be structurally unable to create the
production capability. The current `staticTrust` is acceptable only for unit
rejection plumbing and must never be described as external-trust PASS evidence.

### P0-4 — supplied “actual evidence” remains self-asserted

`Evidence` is passed directly to `Validate`. Its query, SQL086, migration,
member and digest hashes are all supplied values. `recomputeEvidence` merely
hashes those values again; it neither executes the independently pinned catalog
query nor hashes repository inputs nor obtains database/image identity. Further,
`MemberSHA` is treated as an arbitrary 64-character value and is never computed
from `Members`. This is a self-consistent envelope, not proof that actual
database objects were independently observed.

Activation must accept an opaque evidence capability produced by a separately
reviewed executor that opens pinned files/database/image state itself. The
validator must independently bind query-source bytes, SQL086 bytes, migration
collection, exact PostgreSQL image/platform identity, sorted member document,
counts and four named digest records. A caller-supplied struct cannot cross this
trust boundary.

### P0-5 — no positive test exists; checkpoint tests can pass for the wrong reason

The fixture checkpoint leaves all three verification booleans at their zero
value (`false`). Consequently there is no test in which the current validator
returns `nil`. The `old` and `revoked` checkpoint tests also carry these false
flags, so either test would continue to pass even if sequence or revocation
checking were deleted. This masks the absence of a working trust path and makes
the suite unsuitable as activation evidence.

Add exactly one explicitly test-only valid-path unit fixture with all unrelated
conditions independently valid, then mutate one checkpoint dimension at a time
and prove only that dimension changed. That test still must be labelled a mock;
it cannot prove external KMS/WORM trust. Production acceptance needs integration
tests against the real external adapter and durable floor store.

### P1-1 — line-oriented evidence hashing has delimiter injection collisions

Members and digest keys allow arbitrary strings, including newline, colon,
equals, control and Unicode characters. Serialization writes
`member:%s\n` and `digest:%s=%s\n` without length prefixes or escaping. For
example, one member `"a\nmember:b"` serializes identically to two members `"a"`
and `"b"` in that section. Similar boundary injection is possible in digest
keys. Sorting does not remove this ambiguity.

Use canonical typed encoding with domain tags and length-prefixed byte strings,
or strict RFC 8785 canonical JSON. Restrict labels and member identities to a
versioned ASCII grammar, reject control characters and non-normalized Unicode,
and include collection lengths.

### P1-2 — digest labels/cardinality and numeric domains are not enforced

An empty digest map is accepted. The validator does not require exactly
`M29_V1`, `M52_STUB`, `M29_M34_EXPLICIT_V1`, and `AUTH_CLOSURE_V1`, does not
reject unknown labels, and does not express which label requires catalog and/or
ACL components. Counts may be zero or negative as long as approved and actual
match. Approval/member/signing IDs may be empty or arbitrary Unicode. This makes
the ABI much weaker than the design contract.

Enforce exact versioned label sets, field shapes, positive bounded counts, exact
expected schema/file counts, and ASCII/length grammars for every identifier.
Reject missing, extra, duplicate-after-normalization and differently cased
labels. Current lowercase 32-byte hex validation itself is correct.

### P1-3 — typed-nil or panicking `TrustSource` can panic validation

The `trust == nil` check does not catch an interface holding a typed nil pointer.
Calling its method may panic. Any TrustSource implementation can also panic, and
there is no recovery boundary. This is at least a release-gate availability
failure. Prefer a concrete, constructed external verifier capability rather than
an arbitrary interface; reject typed nil during construction and isolate adapter
panics/errors at the process boundary. Nil maps and malformed Ed25519 signature
lengths otherwise fail safely in the reviewed standard-library paths.

### P2-1 — approved member order is silently normalized while actual order is strict

Actual members must be strictly sorted and unique, while `sameMembers` sorts
copies of both sides. Thus an unsorted approved list is accepted if it represents
the same set. This creates two representations for signed/approved semantics and
weakens byte-for-byte reproducibility. Require both approved and actual arrays to
already be canonical, sorted and unique before comparison.

### P2-2 — time and checkpoint semantic validation is incomplete

The code checks issuance/freshness inequalities but not zero timestamps,
maximum validity interval, excessive future/old skew, sequence zero, checkpoint
canonical hash, previous-checkpoint linkage, log identity, approval inclusion,
or atomic advancement outcome. These are inseparable from the P0 TrustSource
redesign and must not be delegated to unverified flags.

## Schema54 runner RLS restoration review

The E96663 runner records each target table's original `relrowsecurity`, enables
RLS, proves the M29/M34 digest changes, restores the exact recorded ENABLE or
DISABLE state, reruns SQL086, and compares all four baseline records. The two
tables are handled separately. SQL086 also includes both `relrowsecurity` and
`relforcerowsecurity`, so an unanticipated FORCE state affects the manifest.
The normal path therefore provides reasonable mutation/restoration evidence.

The outer `finally` restoration is best-effort and does not check each Docker
command's exit code, but the disposable container and volume are subsequently
destroyed. It must not be presented as durable database restoration. A normal
PASS already requires checked restoration and baseline equality; on exceptional
paths the only trustworthy safety property is successful exact-resource
destruction. This runner also explicitly uses test-only host trust and supplies
no TLS/SCRAM or external-approved trust evidence.

## Commands rerun

The host had no Go executable, so checks ran in the pinned project Go container:

```text
docker run --rm -v <repository>:/src:ro -w /src golang:1.26.5-bookworm \
  sh -ec 'go test -race ./internal/schema54approval && \
          go vet ./internal/schema54approval && \
          go test ./internal/schema54approval -run Test -count=100'
```

Result: exit `0`; race test, vet, and 100-count test loop passed. These results
show deterministic execution of the present tests only. They do not mitigate
the missing valid path or false-positive checkpoint fixtures described above.

Static checks confirmed:

- checkpoint `Signature` and `Canonical` bytes are never read by validation;
- there is no production TrustSource implementation in the reviewed package;
- there is no canonical payload parser or approval-field binding;
- there is no exact digest-label/cardinality enforcement;
- lowercase 64-hex checks and constant-time equality are present;
- the example status is rejected and nil interface trust fails closed.

## Required disposition

Keep this package **unreachable from activation paths**. Do not expose a config,
environment flag, CI input or repository-local adapter that can turn a
caller-created `Checkpoint` into approval. Resolve P0-1 through P0-5 with
capability-separated external trust and evidence execution, canonical signed
schema binding, pinned key resolution and real positive/negative integration
evidence. Only then should a new frozen-byte red-team review consider wiring.
