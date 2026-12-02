# H1 Finality activation fence acceptance contract

Status: **frozen design contract; isolated Schema54 experiment only**.

Date: 2026-08-04

This contract specifies both the database fence and the external admission
evidence still required to close security finding H1. The isolated SQL
candidate produced under this contract may prove only the database subprotocol;
it must report the external admission portion as unsatisfied until an
independent signature verifier and live deployment gate are executable. It
does not authorize a production migration, a runtime grant, a service rollout,
or a release-ceiling change. `ReleaseSchemaMax` remains 54.

## 1. Current-state ruling

The original single-provider path is no longer the current Schema54 structural
design. A V28 exact-payment attempt requires a `SATISFIED` decision backed by
at least two distinct provider groups and binds both votes to the same
canonical TRON transfer fingerprint. Schema36 additionally counts distinct
operator, trust-root, infrastructure-control, and collector-deployment
digests. The deferred allocation constraint executes that assertion again in
the same transaction that writes the confirmed allocation and changes the
invoice to `PAID`.

This is a structural statement, not a claim that clean Schema54 currently
completes a payment. Schema35's paid payload and the older Schema28 deferred
payload reconstruction are inconsistent; the isolated Schema55 repair is not
inside the production ceiling. Positive tests in this contract create only a
candidate effect and do not prove that the production V28 path is reachable.

Those controls are necessary but not sufficient:

1. Schema36 digests are owner-provisioned opaque claims. Finality evidence is
   not required to use the exact provider pair covered by a current Schema41
   production activation attestation and its independent Security and
   Operations approvals.
2. Production activation currently gates discovery collectors, aggregation,
   and promotion, but not finality collection, the finality decision, or the
   V28 settlement assertion.
3. Provider-manifest, activation, finality-principal, and collector-binding
   revocation do not share a serialization fence with the final `PAID`
   assertion.
4. A finality principal that becomes `REVOKED` is prevented from collecting
   new evidence, but its old evidence is not excluded from the current
   Schema36 quorum assertion when its collector binding remains active.
5. An upgrade from a pre-Schema36 database can retain historical satisfied
   decisions and paid invoices for which the stronger activation provenance
   cannot be reconstructed. Such provenance must never be invented.
6. The current manifests and Schema41 approvals contain hashes and database
   identities, not cryptographic proof that two hostnames terminate at
   independent real-world backends. Different strings can still resolve
   through one CNAME chain, IP set, ASN, SaaS account, node backend, credential
   administrator, or controlling legal entity.

## 2. Safety property

An automatic `payment.paid` effect may be committed only when one database
transaction proves all of the following under one shared trust fence:

- the transfer is the canonical TRON Mainnet USDT-TRC20 event already required
  by Schema25 and Schema28;
- the finality decision is `SATISFIED` and its selected evidence agrees on the
  complete canonical event identity, including `txid`, event index, block
  number, block hash, block timestamp, token contract, sender, recipient,
  atomic amount, and successful receipt execution;
- the immutable decision-evidence set contains exactly the number of
  independent groups required by policy and no duplicate vote; additional
  matching attestations are not votes, while any additional contradictory
  attestation makes automatic settlement fail closed;
- every selected group resolves to its exact immutable provider manifest,
  finality principal, and collector binding;
- all selected principals and bindings are active, and all selected manifests
  are unrevoked;
- the selected group/manifest set is exactly the set approved by one current,
  unrevoked production activation fact;
- that activation fact contains independent Security and Operations approvals
  by different users with different evidence digests;
- no relevant revocation or trust-identity transition can commit between the
  final validation point and the payment transaction commit.
- the activation carries externally verified, signed independence evidence
  satisfying section 3, and that receipt is still current at decision,
  settlement, and outbound-effect admission.

Failure to prove any item is not a payment success and must never be treated as
success. It keeps automatic settlement closed and routes the fact to bounded
operator investigation.

## 3. External independence admission

Database uniqueness constraints cannot establish real-world independence. A
production activation must therefore bind one canonical external evidence
bundle containing, for each source:

- controlling legal-entity identifier and evidence issuer;
- complete normalized DNS name and CNAME chain;
- all resolved public IP prefixes observed from independently operated
  resolvers;
- origin ASN and network owner;
- cloud/provider account or tenant control identifier;
- region and outbound egress identity;
- node/backend implementation and deployment identity;
- API subscription, credential administrator, and billing-control identity;
- collector host, deployment controller, and release identity;
- evidence issue time, not-before time, expiry, and nonce;
- the exact provider group, manifest, endpoint, and collector binding being
  admitted;
- the exact Schema41 request ID/fingerprint, activation-attestation ID, and
  activation evidence digests being admitted.

The canonical bundle is accepted only when all mandatory control dimensions
are disjoint. Two different hostnames, API keys, products, regions, or reseller
plans that terminate at the same CNAME/IP origin, ASN-controlled service,
cloud tenant, SaaS backend, node cluster, credential administrator, or legal
controller count as one vote.

Two independent reviewers outside the PostgreSQL table-owner/superuser trust
domain must sign the canonical bundle. The verifier must:

- use pinned, versioned, allowlisted reviewer public keys;
- validate both signatures and reject the same key, reviewer, duty, reviewer
  trust root, or signature twice;
- validate bundle freshness, nonce, canonical encoding, and every required
  disjointness rule;
- emit a domain-separated verification receipt containing the bundle digest,
  both key IDs, signature digests, verifier build digest, policy version, and
  validity interval;
- run under a deployment identity that cannot provision provider manifests,
  alter database owners, or approve production activation;
- fail closed on DNS ambiguity, private/reserved/metadata addresses, CNAME
  loops, partial resolution, unverifiable account data, or stale evidence.

PostgreSQL stores and binds the immutable receipt; it does not claim to have
performed network or legal-entity verification. Directly inserting different
random hashes is never equivalent to a verified receipt. A production release
gate must execute the verifier and then prove that the live A/B session users,
endpoints, manifests, credentials, and recent attestations match the receipt.

The isolated SQL candidate may model a preverified receipt and test its binding
and revocation behavior. It must expose a hard-disabled minting entry point and
must not report H1 fully closed merely because the model passes.

## 4. V1 activation cardinality

Schema41 models one activation as exactly two provider group/manifest pairs.
Therefore this candidate supports only a finality policy whose
`required_independent_groups` is exactly two.

- policy value `2`: the selected evidence set must equal the activated pair,
  independent of pair ordering;
- policy value greater than `2`: fail closed with SQLSTATE `55000` until an
  activation-set model covering every selected group is designed and approved;
- policy value less than `2`: remains invalid under the existing Schema25
  constraint.

The implementation must not silently validate two members of a larger quorum.

## 5. Immutable provenance binding

The candidate binding for a satisfied finality decision must contain at least:

- finality decision ID and blockchain transaction ID;
- production activation attestation ID and request ID;
- activation validity interval and the candidate trust-fence generation
  observed;
- policy version and required independent group count;
- both provider group IDs and group configuration versions;
- both provider manifest IDs and manifest versions;
- both finality principal login identities;
- both finality collector deployment-control digests;
- both selected attestation IDs;
- canonical event fingerprint;
- a domain-separated canonical binding digest;
- external verification receipt ID, bundle digest, policy version, reviewer
  key IDs, signature digests, and receipt validity interval;
- database time, trust-fence generation, and creation time.

The binding is append-only. `UPDATE`, `DELETE`, `TRUNCATE`, cascading deletion,
or rebinding one decision to another activation is rejected. Callers cannot
supply group, manifest, principal, evidence, policy, or event-fingerprint
snapshots; they are derived from locked authoritative rows.

## 6. Shared trust fence

The isolated design uses one durable singleton trust-fence row. It is separate
from business counters and from advisory locks used by other candidate work.

Every candidate trust-state table has a defensive trigger that acquires the
exclusive fence for a covered invalidation even when an owner script performs
direct DML. Future production activation must revoke direct DML from every
non-owner provisioner/runtime and route all owner tooling through the reviewed
entry points. Disabling triggers, changing owners, or superuser bypass remains
outside the runtime threat boundary and must be detected by release catalog
attestation.

Money-path order:

1. lock the trust-fence singleton `FOR SHARE`;
2. capture its generation;
3. lock the transaction, finality decision, selected evidence, attestations,
   provider groups, manifests, principals, collector bindings, activation
   request/attestation/approvals, allocation, invoice, and outbound effect in
   the candidate's documented deterministic order;
4. revalidate the complete activation-bound quorum;
5. compare the unchanged trust generation;
6. create the candidate settlement effect;
7. retain the shared fence until commit.

Trust invalidation order:

1. lock the same singleton `FOR UPDATE` before changing trust state;
2. apply one of the covered terminal or monotonic transitions;
3. increment the generation exactly once in the same transaction;
4. create an immutable invalidation receipt;
5. atomically classify every linked candidate outbound effect as held or
   potentially escaped, and make the outbound admission predicate observe the
   revocation immediately;
6. retain the exclusive fence until commit.

Covered invalidations are:

- provider-manifest revocation;
- production-activation revocation;
- finality-principal `ACTIVE -> DISABLED|REVOKED`;
- finality collector-binding `ACTIVE -> DISABLED|REVOKED`;
- provider group/provider/endpoint deactivation or configuration-version
  change when it can invalidate selected evidence.

All causes produce one unified append-only trust-invalidation receipt. Its ABI
contains the cause kind and immutable cause identity, generation before and
after invalidation, database time, the exact settlement/effect upper-bound
sequence observed under the exclusive fence, examined/held/in-flight-uncertain/
published/acknowledged counts, a canonical complete effect-set digest, and a
domain-separated receipt digest. Provider-manifest, principal, binding,
activation, group, provider, and endpoint invalidation therefore enter one
containment protocol rather than pretending they are all native Schema45
activation revocations.

The positive concurrency guarantee is a serialization guarantee, not a wall
clock guess:

- if settlement owns the shared fence first, it may commit before the
  invalidation; before the invalidation transaction returns, it must record an
  impact/tombstone for the committed decision/effect and either make every
  unpublished effect non-deliverable or classify an already published,
  acknowledged, or in-flight effect as escaped external risk;
- if invalidation owns the exclusive fence first, settlement waits, observes
  the new generation/state, and fails closed without a paid effect;
- no successful history may show an invalidation commit before a later paid
  commit that used the invalidated trust fact.

Every outbound claim/materialize/send admission participates in the same
shared fence and revalidates the activation/source receipt after locking the
effect. This prevents a paid row created just before revocation from becoming
deliverable just after revocation. If a sender owns the shared fence first,
revocation waits and must classify the result as escaped; if revocation owns
the exclusive fence first, the sender waits and then rejects or holds the
effect.

The invalidator must include every settlement/effect whose sequence is at or
below its locked upper bound. Multiple matcher transactions that already hold
the shared fence either all commit before the invalidator obtains the exclusive
fence and are included, or have no effect yet and observe the new generation
after it. A count or digest mismatch aborts invalidation.

No test may use `sleep` as the proof of lock acquisition. Session PID and
`pg_locks`/barrier evidence must prove the intended blocking edge.

## 7. Revocation and containment semantics

Revocation is append-only and terminal. A current revocation always excludes
the affected source from a new finality decision or a new settlement.

For a settlement that serialized before revocation, the unified invalidation
receipt must expose the exact bounded impact ABI in section 6. Schema45 may be
one later investigation consumer for activation causes, but it is not the
universal first fence for every cause. The candidate must not:

- delete or rewrite a transaction, decision, allocation, invoice history, or
  paid event;
- automatically refund, cancel a merchant order, or reverse fulfillment;
- resurrect a dead/held paid outbox;
- describe an already delivered or acknowledged merchant effect as safely
  recalled.

Unpublished effects must be held in the revocation transaction. Delivered,
acknowledged, or provably in-flight effects must be recorded as escaped and
require high-severity manual investigation. A later two-person assessment may
refine the response, but it is not allowed to create the first delivery fence
after revocation has already returned.

## 8. Expiry semantics

Natural expiry is not a row mutation and is not serialized by a row lock. The
candidate therefore uses explicit database-clock rules:

- the selected chain attestation must be valid when the finality decision is
  made;
- the provider manifest, production activation, and external verification
  receipt must remain valid at final settlement and at each outbound admission;
- final settlement and outbound admission compare `valid_until` with
  `clock_timestamp()` only after all trust and effect locks are held;
- each comparison requires at least a fixed 30-second validity margin;
- the candidate statements have a smaller bounded timeout, so a transaction
  cannot validly start just before expiry and commit after the admitted margin;
- a decision created while evidence was valid but settled after manifest,
  activation, or external-receipt expiry fails closed without a paid effect;
- an already created unpublished effect whose admission evidence expires is
  held; a previously published/acknowledged effect remains immutable and is
  reported as external risk rather than rewritten.

The candidate does not use inclusive `BETWEEN` at the expiry boundary. Exactly
`valid_until = clock_timestamp() + margin` is rejected.

## 9. Upgrade and historical evidence

Before production activation, a read-only bounded preflight must classify all
existing satisfied decisions, confirmed allocations, paid invoices, and paid
outbox effects as one of:

- `PROVABLE`: one unique historical activation and exact evidence pair can be
  demonstrated from immutable existing facts;
- `AMBIGUOUS`: more than one activation can explain the evidence;
- `UNPROVABLE`: no activation can explain the evidence;
- `REVOKED_OR_STALE`: the only explaining activation or source is invalid;
- `ESCAPED_EFFECT`: a related paid effect may already have reached a merchant.

Only `PROVABLE` may receive an automatically derived binding in a future
production migration, and even that operation needs a separately reviewed,
deterministic backfill contract. All other classes block activation and enter
manual containment. The isolated candidate must not backfill production rows.

## 10. Capability boundary

The executable candidate must satisfy all of these restrictions:

- every new object is confined to one candidate schema;
- no production table, function, trigger, ACL, owner, role membership, or
  database setting changes;
- `PUBLIC` and all production runtime roles have no candidate schema usage or
  function execution;
- a deliberately named activation/production entry point raises SQLSTATE
  `55000` and performs no mutation;
- external verification-receipt minting is hard-disabled inside the SQL-only
  candidate;
- no production migration numbered 56 or later is created;
- `ReleaseSchemaMax` remains 54;
- the production catalog fingerprint is identical before and after candidate
  execution when candidate-schema objects are excluded.

## 11. Required static and executable tests

The contract must cover at least:

1. positive exact two-source activation-bound quorum and settlement;
2. one group, duplicate group, duplicate manifest, duplicate principal, and
   duplicate deployment-control rejection;
3. two distinct opaque manifests without a production activation rejection;
4. activation pair/evidence pair mismatch and extra evidence rejection;
5. missing, same-user, or same-evidence Security/Operations approval rejection;
6. activation expired at validation and activation revoked before validation;
7. provider manifest revoked before validation;
8. principal disabled/revoked before validation;
9. collector binding disabled/revoked before validation;
10. policy quorum greater than two fails closed;
11. binding replay is idempotent only for byte-identical derived provenance;
12. immutable binding/invalidation/effect row, truncate, and cascade rejection;
13. settlement-first/invalidation-second serialization with an impact horizon;
14. invalidation-first/settlement-second blocking and zero paid effects;
15. reverse-order deadlock smoke and bounded retry classification;
16. unprovable/ambiguous historical rows never receive fabricated provenance;
17. public/runtime ACL denial and the hard-disabled activation entry point;
18. exact pre/post production-catalog fingerprint equality;
19. exactly one labeled PostgreSQL 16 fixture and exact-label zero-residue
    cleanup.
20. two distinct hostnames/API keys/group IDs/random hashes resolving through
    one CNAME/IP/ASN/backend fixture are one vote and fail admission;
21. a repeated legal entity, cloud tenant, billing controller, credential
    administrator, or backend identity fails admission;
22. malformed, stale, wrong-key, same-reviewer, duplicate-signature, and
    non-canonical external evidence fails before a verification receipt exists;
23. a receipt whose live DSN session user, endpoint, manifest, credential, or
    recent attestation no longer matches fails the live release/admission gate;
24. matcher-first/revocation-second holds every unpublished effect or records
    an immutable escaped classification before revocation returns;
25. sender-first/revocation-second and revocation-first/sender-second exercise
    the same fence and never leave a post-revocation deliverable effect.
26. manifest, activation, and external-receipt expiry before decision, between
    decision and settlement, at the exact 30-second boundary, after settlement
    but before outbound admission, and after publication follow section 8;
27. every invalidation cause uses the unified receipt ABI and exact upper-bound
    effect-set digest; concurrent multiple matcher commits cannot be omitted;
28. direct candidate trust-state DML still acquires the exclusive fence, while
    all production runtime/provisioner roles lack direct DML;
29. unknown-commit fault injection after settlement and invalidation commit but
    before the caller receives a result recovers to exactly one effect/receipt,
    complete containment counts, and no resurrectable outbound effect.

Every negative test asserts the SQLSTATE and verifies zero unintended effects.
Every concurrent test records exact row counts and the final trust generation.

## 12. Docker test lifecycle

The managed runner must apply exactly migrations `000001..000054` to one
disposable PostgreSQL 16 fixture. Every test-created container, network,
volume, and image uses the repository's mandatory ownership labels. Cleanup is
performed in `finally`, targets only the exact run label, verifies ownership,
and fails if any labeled residue remains. Broad prune or name-pattern cleanup
is forbidden.

## 13. Non-claims

A passing SQL-only candidate proves the database protocol and its concurrency
behavior inside one disposable PostgreSQL instance. It does not by itself
prove that submitted hashes correspond to truly separate companies, ASNs,
cloud accounts, egress networks, node backends, credentials, or administrative
teams. H1 remains open until section 3's independent signature verifier and
live deployment gate pass against production-bound evidence. Periodic
re-attestation is required after activation.

It also does not activate the future V3 cumulative matcher, deploy a finality
service, alter webhook behavior, repair historical production data, or certify
that an already delivered merchant fulfillment can be reversed.
