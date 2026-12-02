# H1 finality candidate re-audit — 2026-08-09

Status: **OPEN — production activation is not authorized**

Scope: the current repository snapshot, including the offline admission
verifier, live-evidence candidates, trust-floor state machines, authenticated
handoff, external anchor workflow, and recovery candidate command. No live
provider account, production host, production PKI, protected runner, or
production endpoint was inspected.

## Executive ruling

The original H1 statement that finality trusts only one provider is no longer
an accurate description of the candidate implementation. The repository now
contains fail-closed candidate components for two-source control separation,
fresh per-source evidence, independent reviewer signatures, live DNS/TLS and
network evidence, monotonic trust state, authenticated handoff, an external
anchor protocol, and crash recovery.

Those components do **not** close H1 in production. They are deliberately absent
from the deployed payment path. A passing candidate test proves the mechanics
of the isolated chain, but does not prove that two independently administered
real providers exist, that production trust roots are protected, or that a
PAID/outbox transition is atomically fenced by the current unrevoked receipt.

## Findings closed since the previous review

The following previously reported candidate defects are closed in the current
source and negative-test matrix:

1. Each source carries its own evidence issue time, not-before time, expiry and
   32-byte nonce. The verifier checks age, clock skew, bundle containment,
   remaining validity, bundle/source nonce separation, and A/B nonce separation.
2. DNS evidence must be recent relative to verifier time and may not post-date
   bundle issuance beyond the allowed clock skew.
3. Reviewer signature input binds the complete signature-envelope metadata,
   including `signed_at`; changing envelope metadata requires a new signature.
4. Raw URL-safe Base64 decoding is strict and is followed by canonical
   round-trip comparison.
5. A/B control comparison includes release deployment identity. Shared software
   implementation or release-image hashes are not incorrectly treated as proof
   of shared real-world administration.
6. IPv6 validation uses a frozen IANA allocated-space allowlist plus special-use
   exclusions; deprecated, reserved, documentation and unassigned examples are
   covered by negative tests.
7. The frozen `ReceiptV1` contract and Go struct agree. The receipt has no broad
   success/status field and explicitly proves offline verification only.

## Remaining production blockers

### P0 — no production payment-path admission

Static reference inspection found no use of the candidate admission, recovery
command, or floor operator from deployment manifests, API payment code, invoice
code, payment code, or migrations. This is the correct fail-closed state for a
candidate, but it means finality admission is not protecting a real PAID,
allocation, outbox, webhook, or merchant-fulfilment transition.

Closure requires a separately reviewed database admission design that binds the
exact selected transaction/finality evidence set to the current unrevoked
external receipt in the same serialization boundary as settlement and outbound
effects. Merely calling the verifier before a later database update is not
sufficient.

### P0 — real independence is not established

Repository tests can demonstrate distinct identities and cryptographic keys;
they cannot establish separate legal control, billing accounts, credentials,
backend deployments, networks, egress paths and operators in production. The
integration test creates test PKI and local fixtures. It is not evidence of two
independently administered production sources or witnesses.

Closure requires deployment evidence from two real sources, reviewed ownership
and control evidence, independent failure/compromise exercises, and a live
attestation ceremony using production endpoints.

### P0 — production trust authority is absent

Candidate CLIs accept expected trust-store and verifier-build hashes as inputs.
The library binds those values into receipts but does not establish where the
values came from. A caller supplying both an artifact and its matching digest is
not an independent trust decision.

Closure requires a protected runner or equivalent authority that independently
obtains and pins the executable, policy, trust store, clock-health facts, server
identity and client identity. Ownership, file mode, protected path, update
authorization, dual control, rotation and emergency revocation must be defined
and tested outside the application administrator's control plane.

### P1 — external anchor deployment and operations are unproven

The mTLS client, signed Prepare/Checkpoint protocol, floor operator, artifact
store and recovery workflow are candidate implementations. No production
anchor service, independently controlled witness quorum, certificate issuance,
key custody, monitoring, backup/restore or disaster-recovery evidence was
inspected.

Closure requires an independently deployed anchor, protected durable state,
key-rotation and revocation drills, ambiguous-result recovery drills, restore
tests, alerting and an operator runbook with bounded recovery objectives.

### P1 — durable production replay and rollback fencing is unproven

The offline verifier is intentionally stateless. Candidate state machines and
artifact journals exercise replay and crash recovery locally, but production
cross-host nonce consumption, receipt import, monotonic trust-floor enforcement
and rollback resistance are not activated in the money path.

Closure requires durable, transactional replay consumption and monotonic floor
checks at the authoritative admission boundary, including failover, restore and
concurrent-writer tests.

The isolated database half is implemented under
`tests/candidates/finality_activation_fence`. Its managed PostgreSQL 16 suite
passed on 2026-08-09 with run ID
`eb0e572e3783413aa0810751c01b2f47`: static protocol checks, explicit lock-edge
proofs, settlement/invalidation and sender/invalidation ordering, exact
multi-settlement impact horizon, expiry handling, unknown-commit recovery,
unchanged production-catalog fingerprint, and zero Docker residue all passed.
This result does not supply the absent protected import authority or production
wiring.

### P1 — activation and revocation races still require end-to-end proof

Even with a valid receipt, production must prove that trust revocation cannot
race settlement or an already queued webhook/fulfilment effect. The proof must
cover the final database assertion and the outbound-effect claim, not only the
verifier or anchor state.

Closure requires a common serialization/fencing design plus concurrency tests
for activation, revocation, settlement, outbox claiming and worker restart.

## Evidence checked

- Per-source evidence timing and nonce validation is implemented in
  `internal/finalityadmission/validation.go`.
- Strict canonical Base64, reviewer-envelope validation and receipt construction
  are implemented in `internal/finalityadmission/verifier.go`.
- The frozen receipt ABI in
  `docs/security/h1-finality-external-verifier-candidate-contract-20260804.md`
  matches `internal/finalityadmission/types.go`.
- Reserved/unassigned IPv6 fail-closed handling is implemented in
  `internal/finalityadmission/network.go` and exercised by verifier tests.
- Static searches over `deploy`, `docker-compose.yml`, `cmd/api`,
  `internal/payment`, `internal/invoice`, and `migrations` returned zero
  production references to the candidate admission/recovery/floor components.

## Next implementation order

1. Freeze the protected receipt-import protocol connecting the external
   verifier/anchor chain to the already passing isolated database fence. It must
   authenticate origin, bind exact canonical bytes and floor checkpoint, consume
   replay state atomically, and recover unknown commit without reminting trust.
2. Define the independent trust authority, key custody, rotation, revocation and
   protected-runner threat model.
3. Deploy two independently administered source paths and the external anchor in
   a non-production environment; collect signed operational evidence.
4. Implement an isolated database admission candidate with no runtime grants and
   adversarial concurrency tests.
5. Exercise replay, rollback, ambiguous network result, process crash, host loss,
   database restore, anchor restore and emergency revocation.
6. Perform an independent security review of the complete candidate chain.
7. Only after explicit approval, add a staged production migration and runtime
   wiring. Keep fulfilment fail-closed until live evidence proves the complete
   chain.

## Decision

The candidate code may continue to be developed and tested in isolation.
Production wiring, schema activation, runtime grants and any claim that H1 is
closed remain prohibited. The immediate next engineering deliverable is the
protected external-receipt import contract and isolated import candidate, not
deployment of the existing candidate command.

The protected import protocol was frozen on 2026-08-09 in
`docs/security/h1-finality-protected-receipt-import-contract-20260809.md`
(SHA-256
`93d780f40b6e035ef9d90c479cf8a2813efdad1abec657ba2d3c882956222dce`).
The remaining item in step 1 is its isolated executable/database candidate and
test suite.
