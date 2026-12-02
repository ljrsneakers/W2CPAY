# Authoritative consumption and Workflow production-activation review

Status: **architecture topology approved; production activation unapproved**  
Date: 2026-08-20

This contract records the boundary between the completed Admission -> exact
consumption fence -> sealed Workflow candidate and a future production
activation. The approved topology may be represented by an unactivated sealed
candidate composition package. It changes no migration, role, grant, command,
release ceiling, or H1 status.

## 1. Machine-checked review state

```text
ARCHITECTURE_DECISION_STATUS=APPROVED
SCHEMA56_AUTHORITY_FOUNDATION_DECISION=APPROVED
SCHEMA57_OPERATIONAL_CUTOVER_DECISION=APPROVED
RUNTIME_TOPOLOGY_DECISION=THREE_ISOLATED_POOLS
LIFECYCLE_TOPOLOGY_DECISION=DEDICATED_COORDINATOR
BUSINESS_EFFECT_BINDING_DECISION=V28_EXACT_PAID_GENERATION
BUSINESS_EFFECT_WRITER_DECISION=WORKFLOW_OWNER_SOLE_WRITER
BUSINESS_EFFECT_CUTOVER_DECISION=SCHEMA57_DISABLE_V28_BEFORE_ACTIVATE
BUSINESS_EFFECT_PAYLOAD_ABI_DECISION=FREEZE_F_FUNDING_FACT_V1
BUSINESS_EFFECT_SQL_FACADE_ABI_DECISION=APPLY_OR_RESOLVE_V28_EXACT_PAID_V1
BUSINESS_EFFECT_PROTECTED_INVOICE_LOCATOR_ABI=V28_EXACT_PAID_PROTECTED_INVOICE_LOCATOR_V1
BUSINESS_EFFECT_PROTECTED_INVOICE_LOCATOR_CARRIER=UNASSIGNED
BUSINESS_EFFECT_PROTECTED_EFFECT_ENVELOPE_ABI=V28_EXACT_PAID_PROTECTED_EFFECT_ENVELOPE_V1
BUSINESS_EFFECT_PROTECTED_EFFECT_ENVELOPE_CARRIER_REQUIREMENTS=V28_EXACT_PAID_PROTECTED_EFFECT_ENVELOPE_DURABLE_CARRIER_REQUIREMENTS_V1
BUSINESS_EFFECT_PROTECTED_EFFECT_ENVELOPE_PHYSICAL_CARRIER_CANDIDATE=EFFECT_CONSUMER_AUTHORITIES_PAYLOAD_A
BUSINESS_EFFECT_PROTECTED_EFFECT_ENVELOPE_PROPAGATION_PG=CANDIDATE_ONLY_ROLLBACK_PROOF
BUSINESS_EFFECT_PROTECTED_EFFECT_ENVELOPE_OWNER_ONLY_PROVISIONER_REQUIREMENTS=V28_EXACT_PAID_OWNER_ONLY_PROVISIONER_REQUIREMENTS_V1
BUSINESS_EFFECT_OWNER_DERIVED_ENVELOPE_SOURCE_REQUIREMENTS=V28_EXACT_PAID_OWNER_DERIVED_ENVELOPE_SOURCE_REQUIREMENTS_V1
BUSINESS_EFFECT_OWNER_DERIVED_ENVELOPE_MECHANICS_SOURCE_CANDIDATE=A1_EFFECT_AUTHORIZATIONS_COLUMNS
BUSINESS_EFFECT_OWNER_DERIVED_ENVELOPE_MECHANICS_CONFORMANCE_CANDIDATE=A1_ERROR_ONLY_COMPARATOR_V1
BUSINESS_EFFECT_OWNER_DERIVED_ENVELOPE_MECHANICS_FRESH_REPLAY_PARITY_CANDIDATE=A1_ERROR_ONLY_PARITY_V1
BUSINESS_EFFECT_OWNER_DERIVED_ENVELOPE_SOURCE_CANDIDATE=A1_TEST_ONLY_OWNER_TRANSACTION_STATE_MACHINE_V1
BUSINESS_EFFECT_PROTECTED_EFFECT_ENVELOPE_PROVISIONER_CANDIDATE=A1_TEST_ONLY_OWNER_TRANSACTION_STATE_MACHINE_V1
BUSINESS_EFFECT_OWNER_SOURCE_CARRIER_PG_RAW_ABI_CANDIDATE=A2_TEST_ONLY_LITERAL_QUERY_SCAN_V1
BUSINESS_EFFECT_ADMISSION_FENCE_PG_RAW_ABI_CANDIDATE=A3_TEST_ONLY_EXACT_POSITIVE_JOIN_SCAN_V1
BUSINESS_EFFECT_CHAIN_ASSET_PG_RAW_ABI_CANDIDATE=A4_TEST_ONLY_EXACT_ROW_FOR_SHARE_V1
BUSINESS_EFFECT_TRANSACTION_POLICY_PG_RAW_ABI_CANDIDATE=A5_TEST_ONLY_TWO_QUERY_ORDERED_LOCKS_V1
BUSINESS_EFFECT_FINALITY_DECISION_PG_RAW_ABI_CANDIDATE=A6_TEST_ONLY_EXACT_ROW_FOR_UPDATE_V1
BUSINESS_EFFECT_PROVIDER_TOPOLOGY_PG_RAW_ABI_CANDIDATE=A7_TEST_ONLY_THREE_QUERY_UUID_ORDERED_FOR_SHARE_V1
BUSINESS_EFFECT_PROVENANCE_AGGREGATION_PROMOTION_PG_RAW_ABI_CANDIDATE=A8_TEST_ONLY_THREE_QUERY_DERIVED_KEYS_FOR_SHARE_V1
BUSINESS_EFFECT_OBSERVATIONS_GROUPS_MANIFESTS_PG_RAW_ABI_CANDIDATE=A9_TEST_ONLY_FOUR_QUERY_SEMANTIC_OBSERVATIONS_SORTED_GROUPS_MANIFESTS_MIXED_V1
BUSINESS_EFFECT_ACTIVATION_ATTESTATION_REQUEST_PG_RAW_ABI_CANDIDATE=A10_TEST_ONLY_TWO_QUERY_DERIVED_KEYS_FOR_UPDATE_V1
BUSINESS_EFFECT_WALLET_COMPLIANCE_STORE_MERCHANT_PG_RAW_ABI_CANDIDATE=A11_TEST_ONLY_FOUR_QUERY_PRE_READ_KEYS_MIXED_LOCKS_V1
BUSINESS_EFFECT_PAYMENT_INTENT_INVOICE_PG_RAW_ABI_CANDIDATE=A12_TEST_ONLY_TWO_QUERY_PRE_READ_KEYS_FOR_UPDATE_V1
BUSINESS_EFFECT_RESERVATION_SUFFIX_POLICY_PG_RAW_ABI_CANDIDATE=A13_TEST_ONLY_TWO_QUERY_LOCKED_RESERVATION_DERIVED_POLICY_V1
BUSINESS_EFFECT_EXISTING_ALLOCATIONS_PG_RAW_ABI_CANDIDATE=A14_TEST_ONLY_COMPLETE_INVOICE_SET_FOR_UPDATE_V1
BUSINESS_EFFECT_EFFECT_SUFFIX_PG_RAW_ABI_CANDIDATE=A15_TEST_ONLY_M45_FOUR_FAMILY_ORDERED_FOR_UPDATE_V1
BUSINESS_EFFECT_STORE_WALLET_PG_RAW_ABI_CANDIDATE=A16_TEST_ONLY_UNAPPROVED_WALLET_COMPLIANCE_MAPPING_STORE_MERCHANT_SHARE_PROBE_V1
BUSINESS_EFFECT_STORE_WALLET_GLOBAL_PLACEMENT=A18_TEST_ONLY_AFTER_WALLET_COMPLIANCE_BEFORE_STORE_MERCHANT_V1
BUSINESS_EFFECT_STORE_WALLET_WRITER_AUDIT=A17_TEST_ONLY_SCHEMA54_CLOSED_WORLD_ACL_OBJECT_AND_INSERT_FK_BLOCK_V1
BUSINESS_EFFECT_STORE_WALLET_EXTERNAL_ADMIN_BOUNDARY=TABLE_OWNER_MIGRATION_ADMIN_SUPERUSER_SESSION_REPLICATION_CONTROL
BUSINESS_EFFECT_RETAINED_PREFIX_INTEGRATION=A18_TEST_ONLY_A11_A16_A12_A15_SINGLE_SERIALIZABLE_PREFIX_V1
BUSINESS_EFFECT_OWNER_DERIVED_ENVELOPE_SOURCE=UNASSIGNED
BUSINESS_EFFECT_PROTECTED_EFFECT_ENVELOPE_CARRIER=UNASSIGNED
BUSINESS_EFFECT_PROTECTED_EFFECT_ENVELOPE_PROVISIONER=UNASSIGNED
BUSINESS_EFFECT_RECEIPT_ABI=V28_EXACT_PAID_RECEIPT_V1
BUSINESS_EFFECT_RECEIPT_ROW_CODECS=V28_EXACT_PAID_CONSTITUENTS_V1
BUSINESS_EFFECT_SEALED_AUTHORITY_MAPPER_CANDIDATE=SUPERSEDED_BY_STORED_ENVELOPE_INVOICE_MAPPER_V1
BUSINESS_EFFECT_SEALED_EFFECT_INVOICE_MAPPER_CANDIDATE=V28_EXACT_PAID_STORED_ENVELOPE_INVOICE_MAPPER_V1
BUSINESS_EFFECT_REPLAY_CONFORMANCE_CANDIDATE=V28_EXACT_PAID_PERMANENT_RECEIPT_REPLAY_V1
BUSINESS_EFFECT_LOCKED_FACTS_TRACE_CANDIDATE=V28_EXACT_PAID_FRESH_LOCKED_FACTS_CONFORMANCE_V1
BUSINESS_EFFECT_REPLAY_LOCKED_FACTS_TRACE_CANDIDATE=V28_EXACT_PAID_REPLAY_LOCKED_FACTS_CONFORMANCE_V1
BUSINESS_EFFECT_LOCKED_FACTS_PG_ROW_ABI_LOADER_REQUIREMENTS=V28_EXACT_PAID_LOCKED_FACTS_PG_ROW_ABI_AND_LOADER_REQUIREMENTS_V1
BUSINESS_EFFECT_LOCKED_FACTS_SQL_ROW_ABI=UNASSIGNED
BUSINESS_EFFECT_EXACT_PAID_NONACTIVATION_SURFACE_GUARD=GENERIC_ASSEMBLY_WORKFLOW_PLUS_RECEIPT_V1
BUSINESS_EFFECT_SQL_SOURCE_REQUIREMENTS=V28_EXACT_PAID_SQL_SOURCE_AND_ATOMIC_CUTOVER_V1
BUSINESS_EFFECT_SQL_SOURCE=UNASSIGNED
MIGRATION_SOURCE_APPROVAL=UNASSIGNED
RUNTIME_ROLE_IDENTITIES=UNASSIGNED
COORDINATOR_EXECUTABLE=UNASSIGNED
BUSINESS_EFFECT_DELIVERY=UNASSIGNED
RELEASE_SCHEMA_MAX=54
H1_AUTHORITATIVE_CONSUMPTION_JOIN=ABSENT
H1_PRODUCTION_WORKFLOW_AUTHORITY=ABSENT
H1_STATUS=OPEN
```

The approved decision values approve the architecture topology, the
first local business binding only: Schema56 is
the authority-object foundation, Schema57 is the separate operational
cutover, the runtime uses three isolated pools, and one dedicated coordinator
owns their lifecycle. The first binding is the V28 exact-paid Invoice
generation, written only by the Workflow owner after cutover, with the frozen
Freeze-F funding-fact payload and the sole future
`apply_or_resolve_v28_exact_paid_v1(text,text)` facade. They are review labels,
not configuration or runtime authority.

Every `UNASSIGNED` value is still a refusal state. In particular, this decision
does not approve migration bytes, role names or credentials, an executable,
deployment wiring, or external business-effect delivery. No decision value may be consumed by
production code, a migration registry, an environment variable, a command, or
deployment automation.

The receipt byte ABI and its V28 exact-paid constituent row codecs are frozen,
while its SQL source remains `UNASSIGNED`. Their detailed fail-closed boundary is recorded in
`h1-finality-authority-v28-exact-paid-payload-writer-abi-contract-20260821.md`.
The A2 raw query/scan label covers only a rollback-proven test-only
creation-source/carrier slice. The A3 label adds only the exact positive
Admission-four-table and already-CONSUMED Fence observation under native row
locks and a rollback-only SERIALIZABLE PG16 proof. A4 adds only the complete
Schema54 `chain.chain_assets` physical row under `FOR SHARE`, validated after
applying migrations 000001 through 000054 in a separate managed PG16 fixture.
None of these labels assigns BusinessRoot, missing/duplicate semantics, the
remaining money/Invoice family row ABIs, a loader, relation authority, runtime
role or production source.

## 2. Numbering and dependency conflict

Production migration `000055` already exists. Schema56 and Schema57 are not
free general-purpose slots:

- Schema56 is reserved for the separately reviewed confirmed-cumulative
  maintenance/capability migration. It creates no production runtime EXECUTE
  capability and remains blocked from normal startup.
- Schema57 is reserved for the separately approved money-writer activation
  cutover. Capability creation and production grants must not occur in the
  same migration.

The authoritative consumption and Workflow chain is intended to precede the
business effect that it authorizes. Consequently, silently placing it in a
post-57 migration would install authority after the cutover it is meant to
guard. Silently adding it to Schema56 or Schema57 would instead expand two
already reserved review units.

The architecture review considered two complete dependency graphs:

1. re-review Schema56 to include the authority objects without runtime grants,
   then activate their exact capabilities in a separately reviewed cutover;
   or
2. allocate later migration numbers and delay/renumber the money activation so
   that the authority capability still exists before its first business use.

The approved topology is option 1: broaden and re-review Schema56 as an
authority foundation with zero runtime grants, then broaden and re-review
Schema57 as an operational cutover that may grant the already-installed exact
capabilities. This does not approve either migration's bytes or registration.
"Operational cutover" does not mean that PostgreSQL grants, a Go deployment,
process readiness, and traffic admission are one database transaction. The
cutover must fail closed across all of them and must not activate the money
writer unless the exact coordinator image and three runtime authorities are
already healthy.

## 3. Unique Go authority path

The only reviewed call graph is:

```text
NewAssemblerV2
  -> NewWorkflowCoordinatorV2
  -> CompleteAndApply(ctx, IntentHandleV2, ExpectedConsumptionV2)
```

`CompleteAndApply` must remain the only production-facing business operation.
Its caller may not provide or receive an `EffectHandleV2`,
`StoredConsumptionV2`, `ConsumedFenceV2`, Workflow payload, outbox identity,
receipt, transaction, pool, SQL statement, or callback authority. Admission is
resolved once, the exact fence is terminalized once, and Workflow is applied
or resolved once. UNKNOWN is resolved only by a new caller-initiated invocation
with a fresh bounded context; there is no internal retry loop or goroutine.

The existing PostgreSQL adapters remain the only candidate implementations:

- Admission: `New` plus `ResolveConsumption`;
- fenced dispatch/consumption: full `New`, plus the narrow
  `NewConsumptionResolverV2` used by the sealed composition candidate;
- Workflow authority: `New` plus `ApplyOrResolve`.

A future production lifecycle owner must import the sealed assembly once. The
nonactivated PostgreSQL composition candidate is the only internal package
allowed to assemble the three adapters. No
command, worker, API process, payment handler, webhook handler, queue consumer,
or alternate internal package may assemble or call the three adapters
independently. The dedicated-coordinator topology is approved, but its
executable and deployment remain `UNASSIGNED`; `cmd/api` is not a default.

The approved lifecycle topology is a dedicated coordinator process with
no public HTTP route and no raw SQL, HSM, payment-writer, or migration-driver
authority. It would own the three isolated pools, call only
`CompleteAndApply`, reject new work before draining, and keep HA/restore leases
through shutdown. No executable, service, queue consumer, factory, or
configuration for that process is approved or present. The candidate factory
does not own pool lifecycle and is not an executable or deployment service.

## 4. Candidate ACL lower bound, not a production grant

The candidate evidence uses three isolated login/pool authorities. A merged
login is not an implicit default because each runtime dynamically rejects
unexpected schema, relation, function, role-membership, database, and default
ACL capability.

Any future production ACL review must preserve all of the following:

- owner roles are `NOLOGIN`, have no high attributes or role membership, and
  receive only the exact cross-owner reads/helpers needed by their fixed
  `SECURITY DEFINER` functions;
- runtime roles receive no relation, column, sequence, ownership, `CREATE`,
  `TEMPORARY`, role-membership, default-ACL, raw helper, legacy dispatch, or
  owner capability;
- each runtime receives `USAGE` only on its exact schema and `EXECUTE` only on
  the reviewed fixed-search-path entry functions;
- Admission's candidate surface is the three admission functions plus the
  three rollback-only/fresh consumption-resolution functions;
- the fenced dispatcher candidate surface is exactly the three Arm/dispatch
  functions, with the legacy raw dispatch entry revoked;
- the distinct fence-consumption candidate surface is exactly the three
  authoritative consumption functions and has no Arm/dispatch capability;
- Workflow's candidate surface is only `apply_or_resolve_v2(text,text)`;
- PUBLIC has no schema, function, table, column, or sequence authority;
- runtime bindings are inactive until every compatible writer/revoker and
  dynamic ACL assertion is installed.

These statements define the minimum shape that a production ACL proposal must
meet. The three-isolated-pool topology is approved, but it does not select
production role names or credentials and grants no capability.
`RUNTIME_ROLE_IDENTITIES` remains `UNASSIGNED`. The topology may not be
implemented by reusing candidate passwords, merging credentials, or accepting
caller-provided pools through a second assembly path.

## 5. Approved exact-paid business binding

The first business binding is limited to the positive, in-window V28
exact-paid generation. It does not authorize every Invoice transition or every
Schema56 cumulative-funding outcome.

The future reviewed Workflow-owner function must be the sole writer for one
complete generation. Under the existing global money lock order it must reload
the locked Invoice, Intent, Reservation, Wallet, Allocation, transaction,
discovery, finality, compliance, history, outbox and hold facts. The caller may
not supply the Invoice, amount, status, outcome, generation, event, timestamp,
outbox identity or fulfillment decision.

For an exact eligible payment the same PostgreSQL transaction must:

1. insert or reload the one immutable confirmed Allocation;
2. perform the consecutive `DETECTED -> CONFIRMING -> PAID` Invoice
   generations with exact version and status-history facts;
3. emit the unique corresponding Invoice outbox generations, including
   exactly one `payment.paid` event;
4. create or reload the PAID fulfillment hold;
5. write the immutable Workflow receipt and acknowledge the exact protected
   consumer-outbox authority.

The transaction either commits all of these facts once or none of them. A
Workflow receipt written after an independently committed Invoice transition,
or a business write performed after an independently committed Workflow
receipt, is a second truth and is rejected.

Schema57 must disable and revoke the old V28 Matcher entry before activating
this Workflow-owned path. Readiness and traffic admission may occur only after
the old entry is unusable and the exact new entry, coordinator image and three
isolated authorities are healthy. There is no interval with two Invoice money
writers.

This decision deliberately excludes partial, overpaid, late, post-paid,
cancelled, reconciliation and manual-review generations. It does not select
migration bytes, SQL source, production role identities, an executable, an
external delivery worker or deployment configuration. The current
`finality_journal_projections` candidate remains an isolated mechanics oracle;
it is not the approved Invoice writer.

## 6. Business delivery and lifecycle decisions still required

Before production activation, one review unit must also freeze:

1. the sole lifecycle process, its three pool/credential owners, startup and
   shutdown order, and its HA/restore lease binding;
2. the reviewed SQL source implementing the approved canonical
   Invoice/Allocation/History/Outbox/Hold codecs and exact-paid
   payload/receipt/facade ABI without a caller-selected business fact;
3. the external outbox delivery protocol for payment/webhook/queue effects,
   including ACK-loss resolution without replaying the business effect;
4. authoritative-current-primary fencing, old-primary/HSM fencing, restore
   disable/re-enable, and administrator GRANT serialization;
5. the exact install/activate/rollback sequence and fresh-migration, ACL
   negative, split-brain, restore, and exact-one-entry acceptance evidence.

Until these are approved, `BUSINESS_EFFECT_DELIVERY` and
`COORDINATOR_EXECUTABLE` remain `UNASSIGNED`, both H1 items remain `ABSENT`, and
candidate receipts are not production payment, webhook, fulfillment, or queue
authority.

## 7. Explicit refusals

This review rejects:

- creating or registering `000056` or `000057` for this chain without the
  combined dependency review;
- editing any released migration or raising `ReleaseSchemaMax` above 54;
- copying candidate SQL into `migrations`, `cmd`, or another production
  package;
- creating LOGIN roles or embedding passwords in a migration;
- granting a runtime table access, broad schema access, broad function
  execution, TEMP, CREATE, owner membership, or a second apply/resolve path;
- importing the assembly or PostgreSQL adapters from a production executable
  or any package other than the sealed nonactivated composition candidate
  before the lifecycle owner is approved;
- authorizing from a caller-owned Record, StoredConsumption, dispatch
  observation, effect handle, payload, outbox identity, receipt, or cache;
- treating candidate runner success as closure of HA, one-shot HSM, credential
  rotation, restore/re-enable, authoritative consumption, Workflow authority,
  or overall H1.
- treating the isolated `finality_journal_projections` table or its
  `workflow-before` / `workflow-after` test digests as an Invoice, payment
  event, fulfillment fact or approved production payload;
- activating a Workflow writer while the old V28 Matcher can still mutate
  Invoice money, history, outbox or fulfillment facts;
- expanding the approved exact-paid binding to partial, overpaid, late,
  post-paid, cancelled, reconciliation or manual-review outcomes without a
  separate reviewed contract.
