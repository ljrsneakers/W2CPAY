# H1 collector runtime binding candidate contract

Status: **frozen isolated Stage 2c candidate contract only**.

Date: 2026-08-08

`H1_STATUS` remains `OPEN`. Production remains Schema54 and
`ReleaseSchemaMax` remains 54. This contract authorizes no migration, database
receipt import, payment transition, finality vote, outbound effect, Compose
activation, secret export, host enrollment or automatic settlement.

Normative predecessors are the canonical Stage 1 bundle, Stage 2b1 network
receipt, Stage 2b1b second-observer receipt and Stage 2b2a signed-control
receipt. Stage 2c binds those reviewed identities to two concrete collector
runtime sessions. It does not replace or weaken any predecessor.

## 1. Scope

For source A and B, Stage 2c requires one fresh signed runtime attestation
covering the exact collector process, deployment, image, outbound egress and
PostgreSQL physical session used to collect finality evidence.

The verifier is offline and one-shot. It verifies canonical evidence and
signatures; it does not itself enter a host namespace, read `/proc`, query a
container runtime, contact PostgreSQL or issue a TRON request. Live collection
and protected signing are separate trust roots and remain production work.

## 2. Runtime attestation authority

Trust-store schema:
`w2cpay.finality-runtime-attestor-trust-store.v1`.

Each active Ed25519 key binds:

- key ID, attestor ID and attestor trust-root ID;
- allowed exact source slots;
- allowed deployment-controller IDs;
- allowed release-image SHA-256 values;
- key not-before, expiry and revocation sequence;
- algorithm `Ed25519` and canonical RawURL public key.

The canonical trust store has an exact SHA-256 pin and monotonic sequence.
Runner-supplied pins are candidates only until a protected rollback-resistant
release root provides them.

## 3. Exact signed runtime evidence

Evidence schema: `w2cpay.finality-collector-runtime-evidence.v1`.

Every statement binds:

- Policy V1, evidence ID, slot and unique 32-byte challenge nonce;
- Stage 1 bundle, Stage 2b1, Stage 2b1b and Stage 2b2a receipt digests;
- exact provider group, manifest, endpoint and collector-binding ID;
- collector host ID, deployment-controller ID, release-deployment ID,
  release-image SHA-256 and infrastructure-control ID;
- process executable SHA-256, verifier/collector build SHA-256, process start
  time, boot/session ID and runtime namespace ID;
- exact outbound egress ID, observed public egress host prefix, origin ASN and
  network-owner ID;
- PostgreSQL TLS server SPKI SHA-256, cluster system identifier, timeline ID,
  database OID/name, session user, current user, application name, backend PID,
  backend start time, server address/port and transaction-read-only state;
- exact recent finality-attestation ID, transaction ID, provider observation
  digest and observation time;
- attestor/root/key IDs, issue/not-before/expiry/observation times and detached
  Ed25519 signature.

The signature preimage is:

`W2CPAY_FINALITY_COLLECTOR_RUNTIME_EVIDENCE_V1 || 0x00 || SHA256(canonical_unsigned_statement)`.

Every field except the signature is signed. Canonical JSON uses exact struct
order, no whitespace, no unknown/duplicate members, no `null`, bounded size
and depth, strict timestamp and RawURL-base64 profiles.

## 4. Exact predecessor binding

The verifier requires:

- all four predecessor receipts to be canonical, self-hash valid and current;
- every predecessor to bind the same Stage 1 bundle digest and nonce;
- A/B slot and endpoint identity to agree across every receipt;
- runtime collector fields to equal Stage 1 `collector_control` and
  `collector_binding_id` exactly;
- egress ID to equal Stage 1 `network.outbound_egress_id`;
- egress prefix, ASN and owner to be signed by the runtime attestor and remain
  distinct from the endpoint prefixes in the routing receipts; a separate
  live egress observer is still required before production admission;
- deployment/release claims to agree with the Stage 2b2a backend/control
  evidence where that predecessor exposes the same dimension;
- database session user to equal Stage 1 `database_principal`;
- runtime evidence to bind a recent finality attestation for the exact slot,
  provider endpoint and collector session.

Any absent, empty, contradictory, expired or reordered predecessor fails
before a Stage 2c receipt exists.

## 5. Time and session rules

- evidence issue, observation and finality observation are at most five
  minutes old and no more than two minutes in the future;
- evidence lifetime is at most ten minutes and retains more than 30 seconds;
- process start and backend start are not in the future;
- backend start is not before process start unless an explicitly reviewed
  external database deployment profile permits it;
- the finality observation occurs after backend start and process start;
- eight-byte-or-longer boot/session and namespace identifiers are canonical
  bounded control identifiers;
- A and B use distinct challenge nonces, evidence IDs, backend PIDs/session
  tuples and finality-attestation IDs.

Durable cross-process nonce replay prevention remains absent until Stage 3.

## 6. A/B disjointness

A and B fail as the same runtime control domain when any are equal:

- collector host ID;
- deployment-controller ID;
- release-deployment ID;
- infrastructure-control ID;
- runtime namespace ID;
- outbound egress ID or public egress host prefix;
- PostgreSQL cluster system identifier;
- database OID plus session-user tuple;
- TLS server SPKI plus server-address tuple;
- backend PID plus backend-start tuple;
- finality-attestation ID.

The same audited release-image SHA-256 or collector build may be used on both
independent deployments and is recorded as correlated software supply chain,
not a runtime-control collision.

## 7. Canonical Stage 2c receipt

Schema: `w2cpay.finality-collector-runtime-receipt.v1`.

It binds all predecessor digests, trust-store and verifier-build digests,
per-slot runtime evidence/signature digests, host/release/egress/database
session/finality-attestation identities, correlation markers, observation
window and a domain-separated receipt digest.

It contains no `status`, `production_admitted`, `payment_authorized`,
`settlement_authorized`, `finality_vote` or generic independence Boolean.
Receipt lifetime is at most two minutes and retains more than 30 seconds.

## 8. Stable failure classes

| Exit | Class |
|---|---|
| 60 | `RUNTIME_PREDECESSOR_INVALID` |
| 61 | `RUNTIME_TRUST_STORE_INVALID` |
| 62 | `RUNTIME_EVIDENCE_CANONICAL_INVALID` |
| 63 | `RUNTIME_EVIDENCE_SIGNATURE_INVALID` |
| 64 | `RUNTIME_EVIDENCE_TIME_NONCE_INVALID` |
| 65 | `RUNTIME_CLAIM_MISMATCH` |
| 66 | `RUNTIME_CONTROL_COLLISION` |
| 67 | `RUNTIME_INTERNAL_UNAVAILABLE` |

Failure keeps stdout empty and emits one bounded non-secret JSON line to
stderr.

## 9. Tests and isolation

Tests cover positive A/B binding; every predecessor drift; missing/reordered
slot; unknown/expired/unauthorized key; signature and all claim mutations;
nonce/evidence/finality ID replay; time boundaries; every runtime collision;
same release image allowed; PostgreSQL PID/start reuse; cluster/timeline/user,
TLS and egress mismatch; receipt tamper; cancellation; panic; CLI short write;
race, static production isolation and zero Docker residue.

Static checks enforce Schema54, no migration 56+, no database/payment/outbox
dependency and no production Compose wiring.

## 10. Remaining blockers

Passing Stage 2c still does not provide a protected live collector, independent
live egress observer, TPM/TEE or
cloud workload-attestation integration, rollback-resistant trust root,
durable replay journal, authenticated receipt import, atomic database fence,
continuous re-attestation, emergency revocation or outbound admission.

Therefore Stage 2c cannot close H1 or authorize automatic settlement.
