# H1 Stage 2d1 live collector-egress observer candidate contract

Date: 2026-08-08. Status: frozen candidate, not production admission.

## 1. Scope and non-authority

Stage 2d1 independently observes the public source address used by each Stage
2c collector runtime. It consumes one canonical Stage 2c runtime receipt and
four observer-signed statements: two independent observers for slot A and two
for slot B.

It does not authorize payment, finality, webhook, settlement, database import,
outbound effects, migration, Compose activation, credential enrollment or
automatic recovery. `ReleaseSchemaMax` remains 54 and H1 remains open.

## 2. Observation protocol

Before a statement exists, the collector obtains an observer-generated random
32-byte challenge over HTTPS. The challenge is single use and expires within
two minutes. The collector then opens a new TLS connection to the observer and
presents the challenge plus the Stage 2c receipt/source digests and slot.

The observer records the TCP peer address from the accepted socket. It must not
use `Forwarded`, `X-Forwarded-For`, request parameters or DNS as the observed
address. If a reverse proxy is unavoidable, the observer must bind a protected
proxy identity and authenticated transport metadata; generic forwarding
headers remain forbidden.

Each signed statement binds exactly:

- schema and policy version;
- evidence ID, source slot and observer-issued challenge nonce;
- Stage 2c receipt digest and the exact Stage 2c source digest;
- observer ID, operator/control ID, trust-root ID and key ID;
- observer request ID and TLS listener identity digest;
- canonical public peer host prefix (`/32` or `/128`);
- connection accepted time, issued/not-before/expiry times;
- Ed25519 algorithm and signature.

Signature preimage is
`W2CPAY_FINALITY_LIVE_EGRESS_OBSERVATION_V1 || 0x00 || SHA256(canonical
statement without signature)`.

## 3. Trust and independence

The verifier consumes a canonical, SHA-256-pinned observer trust store. Keys
are Ed25519, time bounded, explicitly active and restricted to observer ID,
operator/control ID and allowed source slots.

For each slot, the two observations must use different observer IDs,
operator/control IDs, trust-root IDs, key IDs, listener identity digests,
request IDs and challenge nonces. Across slots, evidence IDs, request IDs and
challenge nonces are globally unique. An observer trust root cannot equal a
Stage 2c runtime-attestor trust root.

Merely using two hostnames, two keys under one operator, two regions in one
account or two listeners behind one control plane is not independent.

## 4. Matching and time rules

All four observations must:

- be canonical and signature valid;
- bind the same current Stage 2c receipt;
- bind their slot's exact Stage 2c source digest;
- report a peer host prefix exactly equal to that source's
  `observed_egress_host_prefix`;
- be accepted no earlier than the source evidence `valid_from` and no later
  than two minutes after the Stage 2c receipt `observed_at`;
- be no older than two minutes at verification;
- expire after the derived receipt by more than 30 seconds;
- remain inside the observer key and trust-store validity windows.

Any disagreement, missing observation, duplicate challenge, stale statement,
private/reserved address, source/slot swap or digest mismatch fails closed.

Stage 2d1 observes the address only. Independent current BGP/RPKI/RDAP
validation of the egress ASN and network owner is a separate Stage 2d2 blocker.

## 5. Canonical receipt

Schema: `w2cpay.finality-live-egress-receipt.v1`.

The receipt binds the Stage 2c receipt digest, Stage 2c trust/build digests,
observer trust-store and verifier-build digests, four evidence/signature
digests, peer prefixes, observer/control identities, challenge/request IDs,
observation window and a domain-separated self digest.

It contains no `status`, `verified`, `production_admitted`,
`payment_authorized`, `settlement_authorized`, `finality_vote` or generic
independence Boolean. Lifetime is at most two minutes and retains more than 30
seconds.

## 6. Stable failure classes

| Exit | Class |
|---:|---|
| 70 | `EGRESS_STAGE2C_INVALID` |
| 71 | `EGRESS_TRUST_STORE_INVALID` |
| 72 | `EGRESS_EVIDENCE_CANONICAL_INVALID` |
| 73 | `EGRESS_EVIDENCE_SIGNATURE_INVALID` |
| 74 | `EGRESS_EVIDENCE_TIME_NONCE_INVALID` |
| 75 | `EGRESS_ADDRESS_MISMATCH` |
| 76 | `EGRESS_OBSERVER_COLLISION` |
| 77 | `EGRESS_INTERNAL_UNAVAILABLE` |

Errors expose only class and stable reason code. They never echo statements,
signatures, keys, challenges, paths or transport metadata.

## 7. Required candidate tests

Tests cover canonical round trip; valid A/B with two observers per slot; every
stable exit; signature, padding and trust-pin tamper; observer/control/root/key,
listener/request/challenge reuse; slot/source swap; peer-address disagreement;
private, reserved, IPv4-mapped and non-canonical addresses; stale and future
times; Stage 2c/source digest drift; cancellation; panic; short write; race;
static production isolation; and zero Docker residue.

## 8. Remaining blockers

Stage 2d1 does not provide independent egress ASN/owner provenance, protected
production trust-root distribution, durable challenge replay storage,
authenticated receipt import, atomic database fencing, continuous
re-attestation, emergency revocation or payment admission.
