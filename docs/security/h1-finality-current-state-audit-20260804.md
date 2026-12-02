# H1 finality current-state audit

Date: 2026-08-04

Scope: repository Schema54, Go runtime composition, and deployment manifests.
This was a read-only audit. No live provider, container, database credential, or
production endpoint was inspected.

## Executive ruling

The attachment's original description of a single provider supplying both the
solidified head and receipt is stale for the current repository. A clean
Schema54 V28 settlement requires a finality decision with at least two provider
groups. Schema36 adds distinct operator, trust-root, infrastructure-control,
and collector-deployment declarations, and the confirmed-allocation deferred
trigger repeats that assertion in the transaction that writes `PAID`.

H1 is nevertheless not closed. The database proves distinct registered claims,
not independent real-world upstreams. Schema41 production activation is wired
to V3 discovery but not to finality attestations/decisions or V28 settlement.
Revocation and final settlement also lack a common serialization and outbound
effect fence.

## Controls already present

| Control | Evidence | Ruling |
|---|---|---|
| Minimum provider-group quorum | `migrations/000025_tron_finality_pipeline.up.sql:557-590,2938-3063` | Policy requires 2..5 groups; missing evidence remains pending. |
| Canonical event agreement | `migrations/000025_tron_finality_pipeline.up.sql:1290-1454,2859-3045` | Votes bind txid, event, block, contract, addresses, amount, and successful receipt. |
| Multi-dimensional declared independence | `migrations/000036_tron_independent_provider_manifest.up.sql:5-41,119-147` | Counts distinct group, operator, trust root, infrastructure, and deployment-control digests. |
| Revalidation at settlement commit | `migrations/000025_tron_finality_pipeline.up.sql:3120-3132,3299-3325`; `migrations/000028_finalized_payment_matcher.up.sql:1632-1718`; Schema36 lines 167-176 | A confirmed allocation triggers the patched finality assertion before the transaction containing `PAID` can commit. |
| Real external finality RPC | `internal/finalityattestor/collector.go:103-143`; `internal/blockchain/tron` | Collector uses the claimed endpoint and observes a solidified transfer through the strict RPC adapter. |
| Least-privilege A/B slots | `docker-compose.yml:379-498`; `internal/platform/process/finality_attestor.go` | Separate services, DSN-secret slots, session identities, and egress networks exist; the profile is default-disabled. |
| Conflict fail-close | `migrations/000028_finalized_payment_matcher.up.sql:402-545,1323-1337,1573-1616` | Visible pre-settlement contradictions prevent allocation. |
| Post-paid contradiction workflow | `migrations/000029_paid_payment_reconciliation.up.sql:3275-3374,3899-3905` | Late finality/discovery contradictions can enter reconciliation and manual review. |

## Remaining H1 blockers

### P0 — real-world independence is not cryptographically admitted

Schema36 accepts unique 32-byte declarations. Different hashes, hostnames, API
keys, subscriptions, or product names can still point to one CNAME/IP/ASN,
cloud tenant, SaaS backend, node cluster, credential administrator, billing
controller, or legal entity. The finality startup verifier compares manifest
strings; it does not validate those real-world relationships.

Schema41 records richer legal entity, ASN, cloud account, egress, node-backend,
and two-duty approval evidence, but its runtime assertion joins V3 discovery
collector bindings only. Schema43 patches discovery list/submit/aggregation and
promotion only. No finality attestation, finality decision, or V28 settlement
row has an exact production-activation provenance binding.

Required closure: an external, independently signed admission receipt plus an
exact database binding of the selected finality evidence set to that current,
unrevoked receipt. Two strings resolving to one real backend must count as one
vote.

### P1 — revocation/settlement/outbound race

The settlement path locks group/provider/endpoint rows, but the Schema36
manifest quorum is a normal current-state query. It does not share a conflict
lock with provider-manifest revocation, activation revocation, finality
principal revocation, or collector-binding disablement.

A revocation can therefore overlap the final settlement assertion. A valid
linearization may put settlement first, but the revocation transaction does not
atomically hold every unpublished paid effect or classify already escaped
effects before returning. A later manual Schema45 assessment is not an adequate
first outbound fence.

Required closure: one shared/exclusive trust-generation fence used by decision,
settlement, outbound claim/send, and every relevant invalidation path. A
settlement-first result is allowed only when invalidation atomically records
impact and holds or classifies the related outbound effect.

### P1 — principal revocation is not part of historical quorum eligibility

`assert_finality_runtime_identity_v1` prevents an inactive principal from
collecting new evidence. `assert_finality_manifest_quorum_v1`, however, joins
the binding and manifest but does not require the evidence's attestor principal
to remain active. Revoking only the compromised login/principal can leave old
evidence eligible for a later settlement.

Required closure: the settlement assertion derives and locks each exact
principal and requires the applicable trust state, or uses an incident-scoped
revocation model that conservatively contains affected historical evidence.

### P1 — upgrade provenance cannot be assumed

Schema36 creates empty manifest/binding relations and patches future deferred
assertions; it does not prove or quarantine every pre-existing satisfied
decision, confirmed allocation, paid invoice, and paid effect. A future
activation must classify historical rows as provable, ambiguous, unprovable,
revoked/stale, or escaped. It must not create synthetic activation provenance.

## Runtime/release observations outside the narrow H1 contract

These are separate fail-closed release blockers discovered while tracing H1:

1. The production V3 discovery promoter creates
   `discovery_contract_version = 3` transactions, while the current matcher
   finality and exact-match functions select version 2. Schema54 deliberately
   contains no authorized V3 funding mutator.
2. Schema35 adds `funding_outcome` to the paid outbox payload, while the legacy
   V28 deferred assertion still reconstructs the older payload. The isolated
   Schema55 outbox-binding repair exists, but the production ceiling remains
   Schema54.
3. The finality-attestor Compose profile is default-disabled and example
   manifests intentionally fail. Static source review cannot establish that
   two real production processes, session users, endpoints, or recent
   attestations are running.

These facts mean the current repository fails closed rather than providing a
confirmed end-to-end production payment path. They must be handled by separate
approved release work; they do not justify weakening finality controls.

## Decision

The next artifact is an isolated, capability-disabled Schema54 candidate for
the database activation binding, trust-generation fence, revocation
containment, historical classification, and outbound admission predicate. It
must follow
`docs/security/h1-finality-activation-fence-acceptance-contract-20260804.md`.

No production migration, runtime grant, service activation, historical
backfill, or `ReleaseSchemaMax` change is authorized by this audit or by a
passing SQL-only candidate.
