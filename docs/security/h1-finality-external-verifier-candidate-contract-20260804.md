# H1 finality external verifier candidate contract

Status: **frozen offline Stage 1 candidate contract only**.

Date: 2026-08-04

Normative parent contract:

```text
docs/security/h1-finality-activation-fence-acceptance-contract-20260804.md
SHA-256: 3a3e05284265926a1b3b1cacf0bcde30e608a88eb7652a1c89d78278a14f1650
```

This document freezes the minimum behavior of the implemented Stage 1
candidate. It deliberately does not describe unimplemented network, live-gate,
durable replay, database, or production-release capabilities as present.

Only offline `verify-bundle` is authorized. `verify-live` and
`compose-admission` remain absent future stages. A successful Stage 1 result is
not a production admission fact and cannot authorize `PAID`, `payment.paid`, a
merchant effect, a database mutation, or a service rollout.

`H1_STATUS` remains `OPEN`. Production remains Schema54 and
`ReleaseSchemaMax` remains 54.

## 1. Actual three-stage status

| Stage | Purpose | Current status |
|---|---|---|
| `verify-bundle` | Offline strict parsing, fixed-policy signature verification, submitted DNS-observation consistency, and submitted-control disjointness | Candidate Stage 1 only |
| `verify-live` | Observe the real A/B sessions, endpoints, DNS, credentials, deployments, and recent attestations | `ABSENT`, not implemented or authorized |
| `compose-admission` | Bind Stage 1 and Stage 2 receipts into a database-admissible receipt | `ABSENT`, not implemented or authorized |

Stage 1 checks signed claims and their internal consistency. It does not prove
that the claims match current DNS, a remote issuer, a cloud account, a real
backend, or a deployed collector.

## 2. Exported Go API

The Stage 1 package boundary is:

```go
NewVerifier(
    canonicalTrustStoreJSON []byte,
    Config{
        PinnedTrustStoreSHA256: ...,
        VerifierBuildSHA256:    ...,
    },
)

Verifier.Verify(
    ctx,
    now,
    canonicalBundleJSON,
    canonicalSignatureAJSON,
    canonicalSignatureBJSON,
) (ReceiptV1, error)

CanonicalReceiptV1(receipt ReceiptV1) ([]byte, error)
```

The package also exports `ParseCanonicalTrustStoreV1`,
`ParseCanonicalBundleV1`, and `ParseCanonicalSignatureEnvelopeV1`. The last is
applied independently to Reviewer A and Reviewer B. These parsers and
`CanonicalReceiptV1` define the byte ABI. They are not a general-purpose JSON
canonicalization package.

`NewVerifier` must reject an empty/zero pin, an empty/zero build digest, a
noncanonical trust store, or a trust-store digest mismatch.

`Verify` is fail closed: cancellation or any parse, policy, time, signature,
structured-DNS, or disjointness failure returns an error and no usable receipt.
It performs no network, filesystem, database, queue, or remote-control action.

`CanonicalReceiptV1` accepts only a valid `ReceiptV1` and returns its exact
schema-specific canonical bytes. It cannot upgrade a failed or incomplete
verification into success.

## 3. Pure-offline capability boundary

The library receives only caller-provided time and byte slices. It must not:

- resolve DNS or open TCP, UDP, HTTP, HTTPS, RPC, provider, metadata, or proxy
  connections;
- fetch issuer evidence, certificates, manifests, account records, cloud data,
  billing data, node data, or deployment data;
- read or write PostgreSQL, Redis, a queue, an object store, a remote nonce
  service, or a trust checkpoint;
- write a nonce journal, receipt registry, activation row, finality row,
  invoice, allocation, outbox, webhook, audit row, or payment state;
- access wallet keys, provider credentials, database credentials, KMS signing
  keys, the Docker socket, or deployment-control credentials;
- infer live truth from a submitted digest, hostname, IP, ASN, account ID, or
  Boolean.

The library does not log. The candidate CLI accepts exactly `--bundle`,
`--signature-a`, `--signature-b`, `--trust-store`,
`--trust-store-sha256`, and `--verifier-build-sha256`; applies a bounded
10-second one-shot context; reads the four JSON documents only from absolute,
clean, regular, non-symlink files whose identity/size/mtime remain stable; and
writes one canonical receipt line only to standard output. It has no output-file
or persistent-state option. That wrapper does not expand the library's
authority and must not add a network or production write credential.

## 4. Fixed Policy V1

Stage 1 accepts exactly `verification_policy_version = 1`.

| Property | Policy V1 |
|---|---|
| Trust-store schema | `w2cpay.finality-reviewer-key-allowlist.v1` |
| Bundle schema | `w2cpay.finality-independence-bundle.v1` |
| Signature-envelope schema | `w2cpay.finality-review-signature.v1` |
| Receipt schema | `w2cpay.finality-signature-verification-receipt.v1` |
| Signature algorithm | Ed25519 only |
| Digest algorithm | SHA-256 only |
| Sources | exactly two, slots `A` and `B` |
| Reviewer duties | exactly one `SECURITY` and one `OPERATIONS` |
| Binary encoding | strict, unpadded canonical base64url with zero unused pad bits |
| Nonce syntax | exactly 32 nonzero bytes |
| Maximum DNS-observation age | 15 minutes at verification time |
| Maximum per-source evidence age/lifetime | 24 hours |
| Maximum timestamp clock skew | 2 minutes |
| Minimum remaining validity | strictly greater than 30 seconds |

The package fixes these values. Bundle fields, signature fields, caller flags,
or environment variables cannot select another algorithm, schema, source
count, duty set, or policy version while claiming Policy V1.

Changing a Policy V1 constant requires a new frozen contract or policy version.

## 5. Schema-specific strict canonical JSON ABI

The canonical ABI is the package's typed, schema-specific JSON representation;
it is **not** RFC 8785/JCS and must not be described as full JCS compliance.

For each of the three input schemas, the exported strict parser must:

1. enforce the package limits: bundle and trust store at most 1 MiB, each
   detached signature envelope at most 16 KiB, receipt at most 128 KiB, and
   JSON nesting depth at most 32;
2. reject invalid UTF-8, BOM, trailing bytes, malformed JSON, duplicate object
   member names at any depth, unknown members, missing required members, `null`
   where forbidden, invalid numbers, and schema-invalid array cardinality;
3. decode into the exact typed V1 structure with no generic-map semantic path;
4. re-marshal that typed value with Go `encoding/json`, exact Go struct-member
   order, its scalar escaping, no whitespace, and the frozen V1 field types;
5. compare the re-marshaled bytes with the original input bytes and reject any
   difference.

Consequently alternate whitespace, member order, escaping, timestamp spelling,
padding, omitted-versus-empty representation, or equivalent but differently
encoded JSON is not accepted. Canonicality is defined only for the three V1
schemas and `ReceiptV1`.

The trust-store pin is SHA-256 over the exact canonical trust-store bytes. The
bundle digest and the two signature-envelope digests are SHA-256 over their
respective exact accepted canonical bytes.

## 6. Trust-store input ABI

The canonical trust store contains:

- exactly `schema`, `verification_policy_version`, `sequence`, `issued_at`,
  `not_before`, `expires_at`, and `keys` at its top level;
- exactly the allowlisted Ed25519 reviewer keys;
- for every key: key ID, reviewer ID, reviewer duty, reviewer trust-root ID,
  Ed25519 public key, validity interval, and state.

Only an `ACTIVE` key valid at both signature and verification time is eligible.
Unknown, duplicate, disabled, revoked, expired, future, malformed, or
non-Ed25519 keys fail closed.

`sequence` is validated and covered by the canonical trust-store digest, but
Stage 1 has no durable monotonic floor or rollback-resistant checkpoint. It
cannot detect an older, otherwise valid trust store when the caller also
supplies that older store's matching expected digest.

`Config.PinnedTrustStoreSHA256` must equal the SHA-256 of the canonical bytes
passed to `NewVerifier`. `Config.VerifierBuildSHA256` must be a nonzero SHA-256
value and is bound into the receipt.

These Config values are candidate inputs, not independently established
production trust. A CLI may accept expected trust-store and verifier-build
SHA-256 parameters for candidate testing, but the current repository has no
production runner that pins either value to a protected release fact. A caller
supplying both bytes and their matching expected digest does not self-create a
production approval.

## 7. Independence-bundle input ABI

The canonical bundle binds at least:

- exact schema, Policy V1, bundle ID, issue/not-before/expiry times, and nonce;
- exact Schema41 activation request ID/fingerprint, activation-attestation ID,
  activation evidence digest, Security approval digest, Operations approval
  digest, validity interval, and required independent group count `2`;
- exactly two ordered source records, `A` then `B`;
- each source's Provider Group/configuration version, provider
  manifest/version/digest, provider, endpoint/origin, collector binding,
  database principal, and credential fingerprint;
- each source's separate evidence issue/not-before/expiry window and 32-byte
  evidence nonce;
- submitted legal-entity and controlling-entity identifiers;
- structured DNS observations from the policy-required distinct observer IDs,
  each containing exactly the frozen fields `resolver_id`,
  `resolver_operator_id`, `observed_at`, `query_name`, `cname_chain`, and
  `public_ip_prefixes`; origin ASN and network owner remain in the source's
  network-control object;
- submitted cloud account/tenant and controlling administrator;
- submitted region and egress identity;
- submitted backend implementation, deployment/cluster, and control plane;
- submitted API subscription, credential administrator, and billing
  controller;
- submitted collector host, deployment controller, release-deployment identity,
  release-image digest, infrastructure-control identity, and
  deployment-control digest;
- immutable evidence digests/issuer identifiers supplied for the above claims.

Stage 1 validates field syntax, cardinality, time, internal cross-references,
and signatures over these claims. It does not fetch the referenced evidence or
validate an issuer over the network.

## 8. Structured DNS-observation checks

Policy V1 requires multiple distinctly identified DNS observations per source.
Stage 1 validates only the submitted, signed observation objects.

Within each source, every required observation must be complete and consistent
with the same normalized endpoint identity. Missing observers, duplicated
observer IDs, partial chains, inconsistent terminal names, inconsistent
address/prefix sets, CNAME loops, over-depth chains, malformed names, invalid
addresses, and private/reserved/loopback/link-local/multicast/unspecified or
metadata addresses fail closed.

For IPv6, Policy V1 freezes the `ALLOCATED` prefix rows in the IANA IPv6 Global
Unicast Address Space registry snapshot last updated 2025-10-10, then applies
the special-use denylist. Merely belonging to `2000::/3`, or Go reporting
`IsGlobalUnicast`, is insufficient because unlisted portions remain IANA
reserved. Expanding the allowlist requires an explicit policy/contract review;
runtime bundle input cannot change it.

Policy V1 accepts only normalized lowercase ASCII LDH DNS names. Unicode,
punycode/A-label (`xn--`) and reserved double-hyphen IDNA forms are unsupported
and fail closed rather than being normalized implicitly. An observation must
be no more than 15 minutes old at `now`, must not be more than the fixed
2-minute clock skew later than the bundle issue time, and both resolver records
must carry the exact same observation time and result set.

Across A and B, any submitted equality or overlap in CNAME nodes, terminal DNS
identity, address/prefix, origin ASN, or network owner fails disjointness.

Passing these checks proves only consistency and disjointness of two signed
offline observation sets. It does not prove that any hostname currently
resolves as submitted, that observer identities are independently operated, or
that DNS has not changed. Real resolver queries, TLS peer checks, DNS rebinding
checks, and live endpoint verification are absent Stage 2 work.

## 9. Full submitted-control disjointness

Source A and Source B must be distinct across every Policy V1 dimension:

- Provider Group, manifest, provider, endpoint, collector binding, database
  principal, and credential fingerprint;
- legal entity and controlling legal entity;
- structured DNS/CNAME, address/prefix, ASN, and network owner;
- cloud account/tenant and cloud controlling administrator;
- region and egress identity;
- backend deployment/cluster/control plane;
- API subscription, credential administrator, and billing controller;
- collector host, deployment controller, release-deployment identity,
  infrastructure-control identity, and deployment-control digest.

Equality, set/prefix overlap, or a bundle-declared common controller fails
closed. Distinct strings that refer to the same undisclosed real entity can
still pass Stage 1; discovering that condition requires external evidence and
live verification that this candidate does not perform.

`backend.implementation_id` and `collector_control.release_image_sha256` are
bound claims but are deliberately not disjointness identities: two independent
deployments may run the same reviewed node implementation and identical
collector image. Independence is instead required on backend deployment and
cluster/control-plane IDs plus the collector host, release-deployment,
deployment-controller, infrastructure-controller, and deployment-control
identities. Reusing the software/image digest alone neither proves nor defeats
independence.

## 10. Two detached signature-envelope ABIs

`Verify` receives two separate canonical `SignatureEnvelopeV1` byte slices,
not a signature-set container. Each envelope binds:

- reviewer ID, duty, trust-root ID, and allowlisted key ID;
- Policy V1 and exact bundle SHA-256;
- signature time;
- the 64-byte Ed25519 signature encoded using the V1 byte-string rule.

For each envelope, the verifier first encodes this exact metadata object in the
schema-specific Go struct order, excluding only `signature`:

```text
schema
verification_policy_version
bundle_sha256
reviewer_id
reviewer_duty
reviewer_trust_root_id
key_id
algorithm
signed_at
```

That envelope's signature covers:

```text
ASCII("W2CPAY_FINALITY_INDEPENDENCE_BUNDLE_V1")
|| 0x00
|| SHA256(canonical_bundle_bytes)
|| 0x00
|| SHA256(canonical_signature_metadata_bytes)
```

Thus reviewer identity, duty, trust root, key, algorithm, bundle reference, and
`signed_at` cannot be rewritten while retaining a valid signature. The
signature bytes themselves are excluded from the metadata preimage to avoid a
circular encoding.

The two envelopes must bind the same bundle and use different signature bytes,
keys, reviewers, duties, and trust roots, with exactly one `SECURITY` and one
`OPERATIONS` reviewer. Same-key, same-reviewer, same-duty, same-trust-root,
duplicate-signature, wrong-bundle, invalid-signature, or non-allowlisted-key
input fails closed.

Stage 1 proves only that the allowlisted key holders signed the exact offline
bundle. A future protected runner/key-governance process must establish that
the trust store and reviewer duties are production-authoritative.

## 11. Time and nonce boundary

`Verifier.Verify` uses only the caller-supplied `now`. It checks that bundle,
activation, signatures, reviewer keys, and submitted observations are valid at
that value and retain strictly more than the Policy V1 30-second margin.
Invalid ordering, future issue/signature/observation time beyond the permitted
Policy V1 skew, expired input, or the exact 30-second boundary fails closed.
No reviewer signature may materially predate the latest submitted DNS
observation; the same fixed 2-minute clock-skew allowance applies.

Every source evidence record has its own signed issue/not-before/expiry window
and nonce. It must be issued no more than 24 hours before `now`, have a total
lifetime no greater than 24 hours, cover the bundle's not-before/expiry window,
and remain beyond the strict 30-second margin. Its issue time cannot be later
than the bundle issue time except for the fixed clock skew. Source nonces must
be distinct from each other and the bundle nonce.

The one-shot CLI passes `time.Now().UTC()` and exposes no time override. The
candidate does not independently attest that host clock. A production runner
with protected time/clock-health policy is absent.

Stage 1 validates only bundle/source nonce syntax and within-bundle separation,
and binds the exact nonces through the bundle/source-set digests. It has no
persistent nonce journal or shared replay store.
It therefore does not detect reuse across independent `Verify` calls, process
restarts, hosts, or rolled-back state. Cross-call replay prevention and
unknown-commit/idempotent admission require a future durable, atomic Stage 3
receipt-import protocol.

No test or documentation may claim that Stage 1 provides durable nonce replay
protection.

## 12. ReceiptV1 output ABI

On success, `ReceiptV1` contains exactly these logical fields in its frozen Go
struct/canonical order:

- `schema`, `verification_policy_version`, `bundle_sha256`, and `bundle_id`;
- `activation_request_id`, `activation_request_fingerprint_sha256`, and
  `activation_attestation_id`;
- `activation_evidence_sha256`, `security_approval_evidence_sha256`, and
  `operations_approval_evidence_sha256`;
- `source_set_sha256` over the complete ordered source/control/DNS claim set;
- `reviewers`, exactly two entries containing `reviewer_duty`, `reviewer_id`,
  `reviewer_trust_root_id`, `key_id`, `signature_sha256`, and
  `signature_envelope_sha256`;
- `trust_store_sha256` and caller-supplied candidate
  `verifier_build_sha256`;
- `issued_at`, `verified_at`, `valid_from`, `valid_until`, and exact `nonce`;
- domain-separated `receipt_sha256`.

The receipt digest is derived over the exact bytes returned by the
schema-specific `CanonicalReceiptV1` representation with the digest field
omitted, using domain:

```text
W2CPAY_FINALITY_SIGNATURE_VERIFICATION_RECEIPT_V1
```

The receipt has no general success/status Boolean. In particular it must not
contain `live_binding_verified`, `production_admitted`, `database_imported`,
`payment_authorized`, or an equivalent assertion. Returning a nonzero canonical
`ReceiptV1` with nil error means only offline bundle verification.

Any error returns the zero/unusable receipt. Callers must never serialize or
persist a success-shaped receipt after an error.

`receipt_sha256` is an integrity checksum, not a verifier signature or MAC.
Anyone holding the public schema can recompute it. A receipt becomes
production-authentic only through a future protected runner and authenticated,
atomic import channel (or an independently designed receipt signature); Stage
1 provides neither and downstream code must not authorize on the self-hash.
The receipt also carries only source and bundle digests, not the expanded
source claims. A future gate must retain the exact canonical bundle, recompute
both digests, and verify the receipt/bundle pair; consuming the receipt alone is
forbidden.

## 13. Error and logging boundary

The package returns errors and performs no fallback. Invalid, unknown,
ambiguous, stale, unavailable, or internally inconsistent input is never
converted into success.

The stable failure/CLI-exit ABI is:

| Exit | Class |
|---|---|
| 10 | `INPUT_OR_CANONICALIZATION_INVALID` |
| 11 | `SIGNATURE_OR_KEY_INVALID` |
| 12 | `TIME_OR_NONCE_INVALID` |
| 13 | `DNS_NETWORK_OR_EVIDENCE_UNVERIFIABLE` |
| 14 | `INDEPENDENCE_NOT_PROVEN` |
| 15 | `TRUSTED_POLICY_OR_BUILD_INVALID` |
| 16 | `INTERNAL_OR_DEPENDENCY_UNAVAILABLE` |

The library emits no logs. On failure the CLI keeps standard output empty and
emits exactly one bounded line shaped as:

```json
{"class":"<STABLE_CLASS>","stage":"VERIFY_BUNDLE","status":"FAILED"}
```

It does not emit internal parser/crypto errors, reasons, raw bundles, trust
stores, signatures, public keys, legal/account identifiers, credentials, DSNs,
tokens, environment dumps, or a claim that H1/live/production admission
succeeded. On success it emits exactly one canonical ReceiptV1 plus one LF and
no other standard-output text.

Standard output is not a transactional persistence channel. A writer failure
can leave a partial line even though the CLI returns exit 16. Consumers must
require exit code 0, one complete LF-terminated canonical receipt, and all
future authenticated-import checks. A protected production importer with
atomic persistence is absent.

## 14. Stage 1 test matrix

Every negative test requires an error and zero usable receipt. The candidate
must cover at least:

1. one valid canonical trust store, canonical bundle, exact two-source
   disjoint claim set, structured multi-observer DNS set, and two valid
   Ed25519 signatures produces one ReceiptV1;
2. all three strict parsers reject duplicate members at every relevant depth,
   unknown members, over-depth JSON, invalid UTF-8/BOM/trailing bytes, missing
   required fields, wrong cardinality, and every re-marshal byte mismatch;
3. accepted canonical bytes round-trip byte-identically, and
   `CanonicalReceiptV1` is stable and independently digestible;
4. trust-store pin mismatch, zero pin, zero build digest, malformed key,
   duplicate key, unknown key, disabled/revoked/expired/future key, wrong
   algorithm, and policy/schema mismatch fail;
5. missing signature, invalid signature, wrong bundle digest, tampered signed
   envelope metadata/time, noncanonical base64url, same key, same
   reviewer, same duty, same trust root, duplicate signature, wrong duty set,
   and signature-time failure fail;
6. one source, duplicated slot/group/manifest/principal/deployment, more than
   two sources, quorum other than two, missing activation identity, approval
   digest collision, and activation-time failure fail;
7. missing/duplicate DNS observer, observer inconsistency, partial chain,
   terminal mismatch, CNAME loop/depth failure, malformed/private/reserved/
   metadata address, A/B CNAME equality, address/prefix overlap, ASN equality,
   and network-owner equality fail;
8. equality or submitted common control in every remaining legal, cloud,
   egress, backend, subscription, credential, billing, collector, release,
   infrastructure, and deployment dimension fails separately;
9. bundle, per-source evidence, activation, key, signature, and observation
   time boundaries test both sides of the fixed skew, 15-minute DNS age,
   bundle/observation order,
   signature/observation order, and strict 30-second margin;
10. malformed, repeated, or bundle-equal source nonces fail, and successful
    canonical receipt bytes bind the exact bundle/source nonces;
11. a dedicated limitation test demonstrates that two separate calls with the
    same otherwise-valid nonce are not claimed to be durably replay-protected;
12. an offline-boundary test proves verification completes with network denied
    and without filesystem/database/Redis/queue/provider access by the library;
13. Config-provided trust-store/build SHA values are bound into the receipt but
    are explicitly reported as candidate expected pins, not protected
    production measurements;
14. receipt output and diagnostics contain no live-gate, production-admission,
    payment, or durable-replay success claim.

Network fetching, live DNS resolution, TLS-peer validation, remote issuer
validation, durable nonce replay, rollback checkpoint, live deployment, and
database admission tests are not Stage 1 positive tests. They remain required
future negative/acceptance work and must not be mocked into a Stage 1 closure
claim.

## 15. Explicit ABSENT blockers

All of the following remain `ABSENT` after Stage 1 passes:

1. live DNS queries and proof that submitted CNAME/IP/ASN observations are
   currently true;
2. TLS peer, DNS rebinding, endpoint-route, and actual egress verification;
3. remote issuer/evidence retrieval and proof of legal, cloud, billing,
   credential-administrator, backend, or deployment truth;
4. a persistent cross-process/host nonce and receipt replay journal;
5. a monotonic, rollback-resistant trust/key/revocation checkpoint;
6. a protected production runner that independently pins verifier executable,
   policy, trust-store, and clock-health facts;
7. verifier-origin authentication for the receipt plus an atomic protected
   import channel;
8. `verify-live` and a live-binding receipt;
9. `compose-admission` and a database-admissible receipt;
10. an append-only database import, shared trust fence, expiry/revocation
   integration, and outbound-effect admission integration;
11. live A/B session, manifest, credential, endpoint, deployment, egress, and
     recent-attestation evidence;
12. periodic production re-attestation and emergency revocation operations;
13. independent discovery A/B, an authorized V3 funding writer, and the
     separate Schema54 paid-payload compatibility repair.

CLI parameters for trust-store SHA-256 or verifier-build SHA-256 are candidate
expected values only. Until a protected runner obtains them from an independent
release trust root and prevents caller substitution/rollback, they do not close
items 5 or 6.

## 16. Repository and release invariants

Stage 1 work must preserve all of these facts:

- no production migration numbered 56 or later;
- no existing migration modification;
- `ReleaseSchemaMax = 54`;
- no production database object, ACL, owner, role, membership, or setting
  modification;
- no runtime/provisioner grant, Compose production-profile activation, live
  service deployment, or historical backfill;
- no invoice, allocation, transaction, outbox, webhook, merchant effect, or
  wallet state change.

The one-shot CLI itself emits only a ReceiptV1 or the failure JSON in section
13. No production or release runner is implemented. Any future isolated test
runner and every handoff must additionally report equivalent status markers:

```text
FINALITY_EXTERNAL_VERIFY_BUNDLE_CANDIDATE_OK|1
H1_EXTERNAL_ADMISSION_UNSATISFIED|signature_verifier=OFFLINE_CANDIDATE_ONLY|live_deployment_gate=ABSENT|compose_admission=ABSENT|durable_replay=ABSENT|production_runner_pins=ABSENT
H1_STATUS=OPEN
SCHEMA_MAX=54
```

The first marker, if emitted by a future isolated test runner, proves only the
offline Stage 1 test contract.

## 17. Non-claims

A passing Stage 1 candidate does not establish real-world or live operational
independence. It does not prove that submitted DNS, issuer, legal, account,
provider, backend, credential, billing, egress, or deployment claims are true.
It does not prevent nonce replay across calls, prove rollback resistance, pin a
production build/trust store, import a database receipt, activate a finality
service, authenticate receipt origin, provide atomic stdout persistence, repair
another release blocker, authorize a payment, or make merchant fulfillment
safe.

H1 remains open until the absent capabilities in section 15 are separately
implemented, reviewed, tested against production-bound evidence, and integrated
with the database trust fence and outbound-effect admission path.
