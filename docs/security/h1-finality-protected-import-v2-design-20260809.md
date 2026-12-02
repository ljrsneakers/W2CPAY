# H1 protected import V2 design proposal

Status: **DRAFT — NO PRODUCTION AUTHORIZATION**

This document is additive. It does not modify, reinterpret, or supersede the
frozen Package V1 contract or its fixed SHA-256. Three isolated Go-only proof
primitives now exist in `internal/finalityprotectedimportv2`: Handoff, Trust
Distribution, and Trust Rotation. Two additional composition checkers combine
Handoff with exactly one trust operation: Bundle Advance combines Handoff plus
Trust Distribution, while Root Rotation combines Handoff plus Trust Rotation.
An internal transition-plan layer can now deterministically apply either sealed
composition to an exact canonical current StateV5 and calculate the next anchor
floor. It returns only sealed scalar planning claims; the current and predicted
StateV5 bodies remain private same-package bindings. This is not a canonical
PackageV2, an anchor transition, an exportable or durable next StateV5, or a
database projection. No V2 package, projection, database entry point, role
grant, migration, Store write, or production authority exists yet.

The Handoff primitive requires the protected journal's exact challenge, replays
`finalityhandoff.Verify`, byte-compares the derived receipt, and enforces the
strict 30-second validity margin. The Trust Distribution primitive pins and
parses the exact canonical protected StateV5, replays the offline-root threshold
signatures with `finalitytrust.Verify`, requires a strict bundle advance,
byte-compares the derived receipt, and rejects every matching cumulative V5
`ROOT`, `TRUST_BUNDLE`, `VERIFIER_BUILD`, `OBSERVER_MANIFEST`, and signer
`ROOT_KEY` target. Trust Rotation replays the real old/new dual-threshold
verification, pins the exact StateV5 and expected new root, byte-compares the
derived receipt, and rejects revoked roots, current bundle, protected build,
actual old signers, and every key in the newly activated root. An unused old
key may be revoked so a valid threshold can rotate it out, matching the frozen
V3 policy.

The two composition checkers require an exact finalized StateV5, an unconsumed
Handoff challenge, matching operation/floor/receipt/build identities, current
revocation pointers, a non-regressing completion clock, and a strict validity
margin after all component proofs finish. They return privately sealed scalar
deltas only. Bundle Advance and Root Rotation are a mutually exclusive tagged
operation union for StateV5; one operation cannot consume both trust proofs in
the same anchor epoch. A combined bundle-plus-root transition requires two
separate epochs or a future StateV6/composite-operation contract.

The transition-plan layer consumes a sealed composition context rather than
naked claims, re-hashes the exact current StateV5, rejects a pending Prepare,
applies exactly one tagged delta, and advances the anchor epoch with overflow
checks. Its consumed-Handoff ledger first rejects duplicate challenges, then
deterministically removes entries whose expiry is at or before the verified
Handoff attestation's signed time, appends the new challenge, sorts by digest,
and enforces the 1,024-entry bound. That authenticated signed time is sealed
through Handoff, composition, and plan; caller completion time is used only for
freshness and validity margins. It computes the frozen next anchor-floor digest
but performs no Prepare, checkpoint, CAS, persistence, or authorization. No
production accessor returns its private predicted StateV5, which must never be
treated as finalized: only the future Prepare to pending-State to
finalized-checkpoint protocol may create durable state.

Exact canonical documents use immutable Go strings at these V2 boundaries to
prevent mutable-slice check/use drift. The underlying Handoff, Trust, and Trust
Rotation verifiers also snapshot bounded byte inputs before parsing and
hashing. All primitives, compositions, and the transition plan share a
separately gated V2 package with race detection and at least 80-percent
statement coverage. This implements and tests only those proof, composition,
and non-authorizing planning slices; it does not satisfy the upstream
stage-proof, complete revocation, PackageV2, authoritative anchor/state
transition, or database requirements below.

The proof and composition APIs accept authority snapshots and verification or
completion times from their caller. A caller that supplies its own keys can
therefore obtain evidence valid relative to its own authority. Trust Rotation's
protected verifier-build value is not signed by its rotation envelope and gains
meaning only when the Root Rotation composition cross-binds it to the real
Handoff proof. A seal prevents claim mutation; it does not prove protected
authority provenance and is never standalone authorization. A future one-shot
core must construct authority from protected configuration, bind every proof to
the same package, floor, checkpoint, and anchor, sample a private completion
clock, consume the proofs synchronously, verify the signed Prepare and finalized
checkpoint, and perform exact CAS recovery before any durable or payment effect.

## 1. Why V2 is required

Package V1 carries derived, self-hashed receipts but omits evidence required to
replay several real verifiers. In particular, it carries a Handoff receipt but
not the canonical challenge or signed attestation. The current Go protected
runner now requires those exact documents as out-of-band protected journal
inputs, replays the Ed25519 signature, and byte-compares the derived receipt.
However, the package and frozen database artifact journal do not retain that
proof, so a V1 import record is not independently reproducible or self-contained.

The same distinction applies to the stage chain. A canonical parser proves byte
shape, field constraints, self-hash, and adjacent digest bindings. It does not
prove that an upstream trust key signed the source statement, nor that an online
observer actually received a response from the claimed system.

V2 must therefore bind exact source evidence and replay the real cryptographic
verifiers. It must not add a `signature_verified` boolean or another derived
receipt and treat that value as authority.

## 2. Versioning rules

- Schema: `w2cpay.finality-protected-import-package.v2`.
- Package digest domain: `W2CPAY_FINALITY_PROTECTED_IMPORT_PACKAGE_V2`.
- Projection schema and digest domain must also be new V2 values.
- The `package_sha256` member is completely omitted from its digest preimage;
  hashing a document with `"package_sha256":""` is forbidden.
- V1 cannot be upgraded automatically. Missing signatures and challenges cannot
  be reconstructed safely.
- V1 records remain historical read-only data and never become
  activation-eligible through a V2 entry point.
- Unknown fields, duplicate fields, alternate order, padded base64url, trailing
  bytes, and non-canonical timestamps remain fail-closed.

## 3. Protected authority configuration

Package bytes may name authority digests for audit binding, but must never
select the authority used to verify them. The protected runner supplies:

- exact Stage 1 reviewer trust store and digest;
- exact Control issuer trust store and digest;
- exact Runtime attestor trust store and digest;
- exact Egress observer trust store and digest;
- exact trust-distribution offline root and digest;
- exact Handoff and Anchor trust stores and digests;
- exact current authorized observer manifest bytes, digest, and minimum sequence;
- individual verifier build pins for every stage;
- importer build and normalized database-target pins;
- IANA bootstrap and Routinator instance/build/TAL/SPKI pins;
- CA bundle or verifier-execution trust identity where applicable;
- current canonical checkpoint and expected Handoff challenge journal entry;
- authoritative admission clock and the strict validity margin.

Every package authority field must equal this protected configuration. A package
cannot choose a different trust file, key, verifier build, observer manifest, or
database target merely by supplying a syntactically valid digest.

## 4. Proposed canonical artifact order

The exact ABI remains draft until the online-observer proof model in section 8
is selected. The following order is the minimum cryptographic evidence core.
Every artifact is strict unpadded base64url followed immediately by the ordinary
SHA-256 of its decoded canonical bytes.

1. envelope identity and time fields;
2. Stage 1 independence bundle;
3. Stage 1 SECURITY signature envelope;
4. Stage 1 OPERATIONS signature envelope;
5. Stage 1 derived receipt;
6. Live binding receipt;
7. Control source A Legal, Cloud, Subscription, and Backend statements;
8. Control source B Legal, Cloud, Subscription, and Backend statements;
9. Signed Control derived receipt;
10. Network provenance derived receipt;
11. Second-routing derived receipt;
12. Runtime source A signed statement;
13. Runtime source B signed statement;
14. Runtime derived receipt;
15. Egress source A observer statements 1 and 2;
16. Egress source B observer statements 1 and 2;
17. Egress derived receipt;
18. Egress-network observer manifest;
19. Egress-network derived receipt;
20. admission manifest V2;
21. Handoff challenge;
22. Handoff signed attestation;
23. Handoff derived receipt;
24. signed trust-distribution bundle;
25. trust-distribution derived receipt;
26. previous and next canonical floor states;
27. Anchor Prepare and finalized checkpoint;
28. protected authority digests;
29. package self-digest.

Within Egress, observers are assigned to slots 1 and 2 by canonical byte order
of `(observer_trust_root_id, observer_control_id, observer_id, key_id)`. Input
order must not create a second valid representation.

If section 8 chooses signed online-observer attestations, their canonical
evidence manifest and two independent attestations must be inserted before the
admission manifest. If it chooses full transcript replay, every frozen
DNS/TLS/HTTP/RPKI/RDAP artifact must be inserted in a specified order instead.

## 5. Mandatory verification pipeline

The protected runner performs these steps in order:

1. Parse the exact V2 package and recompute every raw artifact digest and the V2
   package self-digest.
2. Replay Stage 1 Ed25519 verification from the exact bundle, two signature
   envelopes, protected reviewer trust store, and protected Stage 1 build pin.
   The derived receipt must equal the packaged receipt byte-for-byte.
3. Replay all eight Control statement signatures and compare the derived receipt
   byte-for-byte.
4. Replay both Runtime statements and all four Egress observer statements with
   their protected trust stores and compare their derived receipts byte-for-byte.
5. Verify the exact authorized Egress-network observer manifest and its sequence
   against protected configuration. Parse `observer_manifest.not_before` and
   `observer_manifest.expires_at`; require `not_before <= authoritative_now` and
   `expires_at > authoritative_now + 30 seconds`. Both boundaries participate
   in the global validity intersection.
6. Verify the signed trust-distribution bundle with the protected offline root
   and the exact SHA-pinned canonical current State; require
   `sequence > minimum_bundle_sequence`, require the signed predecessor to equal
   the State's current bundle, reject all matching cumulative V5 revocations,
   and compare the derived receipt byte-for-byte.
7. Call `finalityhandoff.Verify` with the exact protected trust, challenge,
   signed attestation, composed receipt, operation, build, and admission time.
   Canonicalize its result and require exact equality with the packaged Handoff
   receipt.
8. Require the challenge digest to equal the protected Handoff journal entry and
   require next State to consume that same challenge and attestation expiry.
9. Derive the complete current revocation dependency set and reject any
   intersection with the cumulative protected state.
10. Verify previous State, Prepare, finalized checkpoint, threshold witness
    signatures, exact epoch transition, and historical digest fences.
11. Build a sealed `VerifiedCoreV2` and then a canonical DatabaseProjectionV2.
    Neither type may be constructible as an authorization proof by external Go
    callers.

At no point may the runner use a packaged derived receipt where the real verifier
can be replayed from available source evidence.

## 6. Time model

V2 derives both boundaries:

```text
valid_from  = max(all not-before, valid-from, issued/signed activation times)
valid_until = min(all evidence, receipt, trust store, selected key, manifest,
                  challenge, attestation, package, and anchor expiries)
```

For verifiers that perform online observation, `authoritative_now` in the final
admission check is the protected clock sampled after all provider calls finish,
not the operation-start timestamp. The verifier must fail closed if that clock
moves backwards. It must then recheck every manifest and predecessor window,
and emit `observed_at = valid_from = completed_now`.

Every RIPEstat, RouteViews, RouteViews peer, RPKI observation/synchronization,
and RDAP timestamp has an implicit freshness deadline of
`observation_time + 5 minutes`. Each such deadline participates independently
in `valid_until`. V1 fails closed on an observation later than `completed_now`;
any future-skew policy in V2 requires an explicit signed clock model and cannot
be inferred from an unsigned provider timestamp.

The protected runner and database authority each require:

```text
valid_from <= authoritative_now
valid_until > authoritative_now + 30 seconds
```

For the exact Egress-network observer manifest carried by the package and pinned
by protected configuration, this mapping is mandatory:

```text
valid_from  = max(valid_from,  egress_network_observer_manifest.not_before)
valid_until = min(valid_until, egress_network_observer_manifest.expires_at)
```

Receipt reconstruction may use its recorded observation time for deterministic
historical calculations, but current admission must separately prove that every
used authority and dependency remains active and unrevoked now.

Primitive `Claims()` methods are audit projections: they validate their private
mutation seal but intentionally do not consult wall-clock time. They may remain
readable after expiry and must never be stored or consumed later as an authority
capability. The future one-shot core must recheck all proof deadlines with its
protected completion clock, reject clock rollback, and bind the exact current
State/revocation pointer again under the admission fence.

Database function time is not physical commit time. Production must either use
a protected single-statement autocommit runner or a staged row followed by an
independent autocommit promotion that rechecks time and the shared fence.

## 7. Revocation projection and State V6

V2 must project a canonical, sorted, unique `used_revocation_targets` set. It
must include every used:

- verifier/importer/observer implementation build;
- trust store and trust root;
- signing key with a stage-qualified identity;
- trust bundle and stage receipt;
- admission manifest and Egress-network observer manifest;
- Handoff signer and Anchor witness signer.

The existing StateV5 vocabulary is ambiguous for stage-qualified trust stores
and keys. V2 must not silently reinterpret `ROOT_KEY` or change
`AnchorFloorSHA256V5`. A future StateV6 requires a new schema, canonical ABI,
anchor-floor projection domain, migration ceremony, and golden vectors.

A stage-qualified signing-key target should be the domain-separated digest of:

```text
stage || 0x00 || trust_store_sha256 || 0x00 || key_id || 0x00 ||
public_key_sha256 || 0x00 || trust_root_id
```

The database must persist normalized dependencies, for example:

```text
external_receipt_revocation_dependencies(
  external_receipt_id,
  target_kind,
  target_value,
  evidence_role
)
```

Import admission, direct receipt insertion, adapter installation audit, and
revocation containment must all compare the full cumulative set. Existing
targets cannot be skipped merely because they were not added by the current
import.

## 8. Online observer proof decision

DNS/TLS, RIPEstat, RouteViews, Routinator, RDAP, and ordinary HTTPS bodies do not
become source-authentic merely because their raw bytes or SHA-256 values are in
a package. Before V2 can be frozen, one of these models must be selected:

### Model A — independent signed execution attestations

Two operationally disjoint protected verifier groups each sign a canonical
evidence manifest binding all raw responses, connection identities, verifier
builds, policy pins, observation times, and final stage receipts. V2 locally
verifies both signatures and their disjointness. This is the compact recommended
candidate, but it explicitly trusts the attested verifier executions.

### Model B — full observer/transcript replay

Freeze source-specific signed observer envelopes or verifiable TLS transcripts
for every online source, include them in V2, and replay every observer signature
locally. Raw unsigned HTTP bodies alone are insufficient.

Until one model has an implemented ABI, real trust keys, independent deployment
controls, revocation semantics, and adversarial tests, H1 remains OPEN.

## 9. Database V2 boundary

V2 requires separate functions and tables or versioned columns:

- `canonical_package_v2` and `canonical_projection_v2`;
- `import_external_receipt_v2`;
- an exact V2 artifact manifest and exact artifact-count check;
- flat protected authority pins for every verified stage;
- `valid_from`, `valid_until`, and complete used-revocation-target projection;
- full deterministic readback reconstruction and corruption checks;
- the existing lock order, replay controls, history fences, and shared
  activation-fence protocol.

The production importer role, if ever approved, receives no V1 EXECUTE grant.
V1 package or projection bytes supplied to the V2 entry point must fail before
any durable write.

## 10. Required tests before freeze

- shared Go/SQL V2 package and projection golden vectors;
- valid full-signature fixture for Stage 1, Control, Runtime, Egress,
  trust-distribution, Handoff, and Anchor;
- missing, reordered, duplicated, or replaced source evidence;
- self-consistent synthetic receipt with no valid signature;
- Handoff challenge/attestation/composed-receipt cross-binding mutations;
- packaged receipt differing from the real verifier result;
- wrong protected trust/build/database pins;
- expired or revoked store, key, root, manifest, build, and receipt;
- every exact `now + 30s` and future `valid_from` boundary;
- Egress-network observer manifest `not_before > authoritative_now`;
- Egress-network observer manifest `expires_at <= authoritative_now + 30s`,
  including the exact 30-second boundary;
- online verification that starts valid but expires during provider calls;
- protected completion-clock rollback and future provider timestamps;
- each provider timestamp whose five-minute freshness deadline is exactly
  `completed_now + 30s` or one microsecond later;
- complete existing-target and new-target containment races;
- package/projection corruption, unknown commit, replay, rollback, and readback;
- V1-to-V2 automatic-upgrade and cross-entry-point rejection;
- one PostgreSQL container with isolated per-scenario databases and exact
  lifecycle cleanup.

## 11. Activation gate

V2 design or candidate tests do not authorize production. Activation still
requires a reviewed migration, dedicated non-superuser ownership, exact ACLs,
real key custody, trust bootstrap ceremony, independent observer deployments,
backup/restore and revocation drills, staged deployment, rollback evidence, and
explicit approval. `ReleaseSchemaMax` remains 54 until that separate process is
complete.
