# H1 finality signed control evidence candidate contract

Status: **frozen isolated Stage 2b2a candidate contract only**.

Date: 2026-08-08

`H1_STATUS` remains `OPEN`. Production remains Schema54 and
`ReleaseSchemaMax` remains 54. This contract authorizes no migration, database
receipt import, finality vote, payment transition, outbound effect, provider
activation, credential storage, or deployment change.

Normative predecessors:

- `h1-finality-activation-fence-acceptance-contract-20260804.md`;
- `h1-finality-external-verifier-candidate-contract-20260804.md`;
- `h1-finality-live-dns-tls-candidate-contract-20260808.md`;
- `h1-finality-network-provenance-candidate-contract-20260808.md`.

## 1. Narrow Stage 2b2a scope

Stage 2b2a verifies cryptographic provenance for four control dimensions of
each exact source admitted by Stage 1:

1. `LEGAL_ENTITY`;
2. `CLOUD_ACCOUNT`;
3. `SUBSCRIPTION_CONTROL`;
4. `BACKEND_DEPLOYMENT`.

For source A and B, the one-shot candidate requires exactly one evidence
statement for every dimension: eight statements total. It verifies an exact
pinned issuer trust store, canonical statement encoding, Ed25519 signature,
issuer/key authorization, freshness, unique challenge nonce, exact Stage 1
claim equality, exact Stage 2b1 receipt binding, and A/B disjointness.

It does not verify collector host/release/session identity, query a cloud or
SaaS control plane, hold provider credentials, call a billing API, execute a
backend challenge, prove beneficial ownership, authenticate a database
session, or import a receipt into PostgreSQL. Those remain later work.

## 2. Evidence issuer trust model

The issuer trust store schema is
`w2cpay.finality-control-issuer-trust-store.v1`. It contains a policy version,
store ID, issue/not-before/expiry times, and active Ed25519 keys.

Every key binds:

- `key_id`;
- `issuer_id`;
- `issuer_trust_root_id`;
- exact allowed dimensions;
- optional exact allowed source slots (`A`, `B`, or both);
- canonical RawURL-base64 Ed25519 public key;
- not-before/expiry and `ACTIVE` state.

The verifier takes the expected trust-store SHA-256 and verifier-build SHA-256
from runner inputs. Both are candidates only: CLI flags are not protected
production pins. Key substitution, unknown key, wrong issuer, unauthorized
dimension/slot, inactive state, expired key, duplicate key ID, duplicate
issuer/key statement, or trust-store byte drift fails closed.

An issuer signature proves only that an allowlisted issuer made the statement.
It does not prove the issuer's investigation was correct or current. Production
requires protected roots and reviewed issuer operating procedures.

## 3. Canonical evidence statement

The exact statement schema is
`w2cpay.finality-control-evidence.v1`. Each statement contains:

- Policy V1, evidence ID and dimension;
- source slot, Provider Group ID, manifest ID/version and endpoint ID;
- Stage 1 bundle SHA-256 and Stage 2b1 receipt SHA-256;
- issuer ID, issuer trust-root ID, key ID and algorithm `Ed25519`;
- issue, not-before, expiry and observation times;
- a unique 32-byte canonical RawURL-base64 challenge nonce;
- one dimension-specific claims object;
- issuer source-evidence SHA-256;
- detached-signature metadata and signature.

The canonical profile is UTF-8 without BOM, exact struct-member order,
`encoding/json` scalar encoding, no whitespace, no unknown or duplicate
members, bounded depth and byte size. `null`, omitted required arrays/objects,
noncanonical timestamps, noncanonical base64 and trailing bytes fail.

The signature preimage is:

`W2CPAY_FINALITY_CONTROL_EVIDENCE_SIGNATURE_V1 || 0x00 || SHA256(canonical_unsigned_statement)`

The unsigned statement includes every field above except `signature` itself.
Changing issuer metadata, time, nonce, dimension, source binding, claims or
source-evidence digest therefore requires a new signature.

## 4. Exact dimension claims

All identifiers use the Stage 1 lowercase bounded control-identifier profile.

`LEGAL_ENTITY` binds exactly:

- `entity_id`;
- `jurisdiction`;
- `controlling_entity_id`;
- `evidence_issuer_id`.

The statement issuer ID must equal `evidence_issuer_id`.

`CLOUD_ACCOUNT` binds exactly:

- `provider_name`;
- `account_or_tenant_control_id`;
- `controlling_admin_id`.

`SUBSCRIPTION_CONTROL` binds exactly:

- `api_subscription_id`;
- `credential_administrator_id`;
- `billing_control_id`.

`BACKEND_DEPLOYMENT` binds exactly:

- `implementation_id`;
- `deployment_id`;
- `cluster_or_control_plane_id`.

Exactly one claims object is populated for the statement dimension. Cross-type
claims, empty fields, ignored extra fields, or any mismatch with the exact
Stage 1 source fail before a receipt exists.

## 5. Time, challenge and replay boundary

Policy V1 requires:

- evidence issued and observed no more than 15 minutes before verifier time;
- not-before no later than verifier time plus two-minute clock skew;
- expiry strictly more than 30 seconds after verifier time;
- total statement lifetime no more than one hour;
- observation within the statement validity interval;
- Stage 2b1 receipt valid at verifier time;
- eight distinct nonzero challenge nonces and eight distinct evidence IDs.

The verifier rejects duplicates within one invocation. The receipt binds every
nonce and evidence digest. Durable replay prevention remains absent until a
protected append-only journal or Stage 3 atomic import exists.

## 6. Disjointness rules

After exact claim matching, source A and B fail as one control domain when any
of these are equal:

- legal entity ID or controlling legal entity ID;
- cloud account/tenant ID or controlling administrator ID;
- API subscription ID, credential administrator ID, or billing-control ID;
- backend deployment ID or cluster/control-plane ID.

Backend implementation equality alone (for example both use `java-tron`) is
recorded but is not a collision. The Stage 1 contract's other collision rules
remain mandatory and are not weakened.

Same issuer or issuer trust root across A/B is recorded as correlated evidence
provenance, not proof that the controlled subjects are equal. A single issuer
remains a common-mode trust risk and a production review item.

## 7. Stage 2b2a receipt

The exact schema is
`w2cpay.finality-signed-control-receipt.v1`. It binds:

- Policy V1, Stage 1 bundle digest, Stage 2b1 receipt digest and Stage 1 nonce;
- trust-store digest, verifier-build digest and issuer-correlation marker;
- for A/B and each dimension: evidence ID, issuer/root/key IDs, challenge
  nonce, signed claims, source-evidence digest, statement digest, signature
  digest, observation time and validity interval;
- source digest, receipt observation/validity interval and a domain-separated
  receipt digest.

Receipt lifetime is at most five minutes and retains strictly more than 30
seconds. It contains no `status`, `production_admitted`,
`control_independence_proven`, `payment_authorized`, or settlement Boolean.
Its self-hash proves integrity only, not process origin.

## 8. Stable failure classes

| Exit | Class |
|---|---|
| 40 | `STAGE2B1_RECEIPT_INVALID` |
| 41 | `ISSUER_TRUST_STORE_INVALID` |
| 42 | `CONTROL_EVIDENCE_CANONICAL_INVALID` |
| 43 | `CONTROL_EVIDENCE_SIGNATURE_INVALID` |
| 44 | `CONTROL_EVIDENCE_TIME_NONCE_INVALID` |
| 45 | `CONTROL_EVIDENCE_CLAIM_MISMATCH` |
| 46 | `CONTROL_EVIDENCE_COLLISION` |
| 47 | `CONTROL_EVIDENCE_INTERNAL_UNAVAILABLE` |

Failure keeps stdout empty and emits one bounded, non-secret JSON line to
stderr. Statement bodies, subject identifiers, signatures, public keys,
paths, environment, issuer internals and parser/crypto errors are not emitted.

## 9. Tests and isolation

Tests cover positive eight-statement verification; Stage 1/2b1 drift; missing,
extra, duplicate or reordered dimensions; noncanonical JSON/base64; wrong,
unknown, expired or unauthorized key; issuer/root/slot/dimension mismatch;
signature mutation; time boundaries; duplicate nonce/evidence ID; every claim
mismatch; every A/B collision; implementation equality allowed; issuer
correlation marker; canonical receipt/tamper; cancellation, panic, bounded CLI
errors and short output.

The managed Docker runner uses exact run labels, external network disabled,
finally cleanup and zero residue. Static checks enforce Schema54, no migration
56+, no production import, no Compose service and no payment/database/outbox
dependency.

## 10. Remaining blockers

Even a passing Stage 2b2a leaves absent:

- vendor/account live challenge adapters and protected ephemeral credentials;
- independent verification of issuer truth and beneficial ownership;
- second independent routing/RPKI observer;
- collector host/controller/release/image, egress and database-session proof;
- protected runner/root/clock/build/trust-store pins;
- receipt origin authentication and durable replay prevention;
- recent backend/finality attestation matching;
- Stage 3 atomic database import, revocation fence and outbound admission.

Therefore H1 remains open and automatic settlement remains closed.
