# V28 exact-paid payload and writer ABI review

Status: **payload, receipt, protected Invoice locator and effect-envelope, constituent row ABIs, pure grouped plan, stored-envelope Invoice mapper, exact replay conformance, fresh and replay locked-facts traces, carrier/provisioner/owner-derived-source/row-loader/source requirements, nonactivation guard, physical-carrier candidate A, mechanics-source candidate A1, A1 payload conformance, A1 fresh/replay parity, A1 test-only owner-source/provisioner state machine, partial A2 owner-source/carrier raw query/scan ABI, partial A3 positive Admission/ConsumedFence raw query/scan ABI, partial A4 chain-asset raw query/scan ABI, partial A5 transaction/finality-policy raw query/scan ABI, partial A6 finality-decision raw query/scan ABI, partial A7 provider-topology raw query/scan ABI, partial A8 provenance/aggregation/promotion raw query/scan ABI, partial A9 observations/groups/manifests raw query/scan ABI, partial A10 activation attestation/request raw query/scan ABI, partial A11 wallet/compliance/Store/Merchant raw query/scan ABI, partial A12 PaymentIntent/Invoice raw query/scan ABI, partial A13 Reservation/suffix-policy raw query/scan ABI, partial A14 existing-Allocation-set raw query/scan ABI, partial A15 M45 effect-suffix raw query/scan ABI, A17 Schema54 StoreWallet closed-world writer/INSERT-phantom gate, and A18 test-only StoreWallet global placement/retained-prefix integration approved; BusinessRoot, final semantic reread and production implementations unassigned**  
Date: 2026-08-21

This contract narrows the approved V28 exact-paid business binding to one
canonical semantic payload and one future owner-only SQL facade. It does not
install the facade, select migration bytes, grant a runtime role, or activate a
business writer.

## 1. Machine-checked review state

```text
EXACT_PAID_PAYLOAD_ABI_DECISION=FREEZE_F_FUNDING_FACT_V1
EXACT_PAID_SQL_FACADE_ABI_DECISION=APPLY_OR_RESOLVE_V28_EXACT_PAID_V1
EXACT_PAID_TIME_DECISION=ONE_POST_LOCK_OWNER_CLOCK
EXACT_PAID_LOCATOR_DECISION=SEALED_EFFECT_TO_LOCKED_INVOICE
EXACT_PAID_PROTECTED_INVOICE_LOCATOR_ABI=V28_EXACT_PAID_PROTECTED_INVOICE_LOCATOR_V1
EXACT_PAID_PROTECTED_INVOICE_LOCATOR_SHA256=77aeb5f2a90a8fbbc998288edd25a0f2da8e2806f860d2ba286781fdef860888
EXACT_PAID_PROTECTED_INVOICE_LOCATOR_CARRIER=UNASSIGNED
EXACT_PAID_PROTECTED_EFFECT_ENVELOPE_ABI=V28_EXACT_PAID_PROTECTED_EFFECT_ENVELOPE_V1
EXACT_PAID_PROTECTED_EFFECT_ENVELOPE_SHA256=564b9b3458291246464fc571cde162b9a1b31a5faf55d618161a5b792b1f828a
EXACT_PAID_PROTECTED_EFFECT_ENVELOPE_CARRIER_REQUIREMENTS=V28_EXACT_PAID_PROTECTED_EFFECT_ENVELOPE_DURABLE_CARRIER_REQUIREMENTS_V1
EXACT_PAID_PROTECTED_EFFECT_ENVELOPE_CARRIER_REQUIREMENTS_SHA256=f922c3b14c5efa42ece77c2ef899739447142ce5ea7193712ca0b4dbe00a01f2
EXACT_PAID_PROTECTED_EFFECT_ENVELOPE_PHYSICAL_CARRIER_CANDIDATE=EFFECT_CONSUMER_AUTHORITIES_PAYLOAD_A
EXACT_PAID_PROTECTED_EFFECT_ENVELOPE_PHYSICAL_CARRIER_CANDIDATE_SHA256=add4b1953ab277833404d10fb7df81cca708f11c8e4446b629a35d696fe98a40
EXACT_PAID_PROTECTED_EFFECT_ENVELOPE_ROUTE=EXACT_PAID_FACADE_ONLY_GENERIC_V2_REFUSES_ENVELOPE
EXACT_PAID_PROTECTED_EFFECT_ENVELOPE_PROPAGATION_VECTOR_SHA256=98a14361c2deac6cb4733867e8039c192b180e5413218e5021a6ce1e80375848
EXACT_PAID_PROTECTED_EFFECT_ENVELOPE_PROPAGATION_PG=CANDIDATE_ONLY_ROLLBACK_PROOF
EXACT_PAID_PROTECTED_EFFECT_ENVELOPE_OWNER_ONLY_PROVISIONER_REQUIREMENTS=V28_EXACT_PAID_OWNER_ONLY_PROVISIONER_REQUIREMENTS_V1
EXACT_PAID_PROTECTED_EFFECT_ENVELOPE_OWNER_ONLY_PROVISIONER_REQUIREMENTS_SHA256=5409b834ac147ba9dac5fff103eff788b7281825c46884163560701c82ff332b
EXACT_PAID_OWNER_DERIVED_ENVELOPE_SOURCE_REQUIREMENTS=V28_EXACT_PAID_OWNER_DERIVED_ENVELOPE_SOURCE_REQUIREMENTS_V1
EXACT_PAID_OWNER_DERIVED_ENVELOPE_SOURCE_REQUIREMENTS_SHA256=da322dc4d132f3a186f0dcd2c4e99412012f7123f9c0c7493f2ca2a59903910d
EXACT_PAID_OWNER_DERIVED_ENVELOPE_MECHANICS_SOURCE_CANDIDATE=A1_EFFECT_AUTHORIZATIONS_COLUMNS
EXACT_PAID_OWNER_DERIVED_ENVELOPE_MECHANICS_SOURCE_CANDIDATE_SHA256=52c8d978fa051c8c76e95bbb992862284637171ca1bdb95a041dd5c2a2aff797
EXACT_PAID_OWNER_DERIVED_ENVELOPE_MECHANICS_CONFORMANCE_CANDIDATE=A1_ERROR_ONLY_COMPARATOR_V1
EXACT_PAID_OWNER_DERIVED_ENVELOPE_MECHANICS_FRESH_REPLAY_PARITY_CANDIDATE=A1_ERROR_ONLY_PARITY_V1
EXACT_PAID_OWNER_DERIVED_ENVELOPE_SOURCE_CANDIDATE=A1_TEST_ONLY_OWNER_TRANSACTION_STATE_MACHINE_V1
EXACT_PAID_PROTECTED_EFFECT_ENVELOPE_PROVISIONER_CANDIDATE=A1_TEST_ONLY_OWNER_TRANSACTION_STATE_MACHINE_V1
EXACT_PAID_OWNER_SOURCE_CARRIER_PG_RAW_ABI_CANDIDATE=A2_TEST_ONLY_LITERAL_QUERY_SCAN_V1
EXACT_PAID_OWNER_SOURCE_PG_RAW_QUERY_SHA256=a564d93954b454d0b1c120bb2fa9fb49a6084694275f7437310936144ac87533
EXACT_PAID_CARRIER_PG_RAW_QUERY_SHA256=83a356efb86c14020f511e446bf7ad2b313e22caed9699519f6d7b9f630b5e7c
EXACT_PAID_ADMISSION_FENCE_PG_RAW_ABI_CANDIDATE=A3_TEST_ONLY_EXACT_POSITIVE_JOIN_SCAN_V1
EXACT_PAID_ADMISSION_FENCE_PG_RAW_QUERY_SHA256=e36df1d4f0c90129b8f5d55ba43e2eb55ff36ccb11ebb3d29384b3a13b79dcfb
EXACT_PAID_CHAIN_ASSET_PG_RAW_ABI_CANDIDATE=A4_TEST_ONLY_EXACT_ROW_FOR_SHARE_V1
EXACT_PAID_CHAIN_ASSET_PG_RAW_QUERY_SHA256=fa7bee407b2d55f13ebdfb231a75526e8af00abdbe53ecead5ca74168f9d078c
EXACT_PAID_TRANSACTION_POLICY_PG_RAW_ABI_CANDIDATE=A5_TEST_ONLY_TWO_QUERY_ORDERED_LOCKS_V1
EXACT_PAID_TRANSACTION_PG_RAW_QUERY_SHA256=676a0416bb742ea31147478b157871b04021ac3886ad9fdd33c55a96005747a8
EXACT_PAID_FINALITY_POLICY_PG_RAW_QUERY_SHA256=2a23e03dc5a44e3263f55a84bd81f60ffec12f76a119316dbb5085e2e0914029
EXACT_PAID_FINALITY_DECISION_PG_RAW_ABI_CANDIDATE=A6_TEST_ONLY_EXACT_ROW_FOR_UPDATE_V1
EXACT_PAID_FINALITY_DECISION_PG_RAW_QUERY_SHA256=3551905b55a3f6bfb6faaa75c9c563ff776ba50d00d6091f949115838282b14e
EXACT_PAID_PROVIDER_TOPOLOGY_PG_RAW_ABI_CANDIDATE=A7_TEST_ONLY_THREE_QUERY_UUID_ORDERED_FOR_SHARE_V1
EXACT_PAID_PROVIDER_GROUP_PG_RAW_QUERY_SHA256=02c068055f98b3f0c3f69cfeedc8bc1e421e12250bf40e04ff0e557850dde036
EXACT_PAID_PROVIDER_PG_RAW_QUERY_SHA256=9262db3a4c0a776e62b5ac6e372d076c16cbaaa7a3f46485382b25fc5c92d3c0
EXACT_PAID_PROVIDER_ENDPOINT_PG_RAW_QUERY_SHA256=21d64756b2b5dfcefc58a440e8cd21d8267d628a2d5c61fccb5f2798eaa3f70e
EXACT_PAID_PROVENANCE_AGGREGATION_PROMOTION_PG_RAW_ABI_CANDIDATE=A8_TEST_ONLY_THREE_QUERY_DERIVED_KEYS_FOR_SHARE_V1
EXACT_PAID_PROVENANCE_PG_RAW_QUERY_SHA256=1e06e9cb31c1068ccd6f005b9d6a6b43128b9c0495ac41bccdac5c421cd155b0
EXACT_PAID_AGGREGATION_PG_RAW_QUERY_SHA256=77092a4174fbf6a17b701bccf35f576a01be2ba1aa125dc6e52bf87ad432e0c3
EXACT_PAID_PROMOTION_PG_RAW_QUERY_SHA256=1b02d725fb9e14a13198dfbd60b374f18c5271427fc7ae77743c0b6dcab0a383
EXACT_PAID_OBSERVATIONS_GROUPS_MANIFESTS_PG_RAW_ABI_CANDIDATE=A9_TEST_ONLY_FOUR_QUERY_SEMANTIC_OBSERVATIONS_SORTED_GROUPS_MANIFESTS_MIXED_V1
EXACT_PAID_OBSERVATION_A_PG_RAW_QUERY_SHA256=dfe798c9750e88ff9dd48f6aee27153b4b5b2feb81a5642f9211fe2c9ba9be0a
EXACT_PAID_OBSERVATION_B_PG_RAW_QUERY_SHA256=9dc3d7546f9a41194070a64fca4141baa023e710c8017375e6b4a41572c05f30
EXACT_PAID_OBSERVATION_GROUPS_PG_RAW_QUERY_SHA256=72842472d75e0de83f3fc63bff82135804c6240e9eaabb5478492c11f979675a
EXACT_PAID_PROVIDER_MANIFESTS_PG_RAW_QUERY_SHA256=b9b0e7657002eb5add6b400f0b91941d5919b314770971cd02a7cfc1f8f80e5f
EXACT_PAID_ACTIVATION_ATTESTATION_REQUEST_PG_RAW_ABI_CANDIDATE=A10_TEST_ONLY_TWO_QUERY_DERIVED_KEYS_FOR_UPDATE_V1
EXACT_PAID_ACTIVATION_ATTESTATION_PG_RAW_QUERY_SHA256=ec3a0773c4494ba88149f52c2b84d4cf00df1017d4d60461dd02d594693f5a2a
EXACT_PAID_ACTIVATION_REQUEST_PG_RAW_QUERY_SHA256=afdc8dbe8c78b3a1549dca0572e43ffe06432ba3655fb3799d91dae97b694b1c
EXACT_PAID_WALLET_COMPLIANCE_STORE_MERCHANT_PG_RAW_ABI_CANDIDATE=A11_TEST_ONLY_FOUR_QUERY_PRE_READ_KEYS_MIXED_LOCKS_V1
EXACT_PAID_WALLET_PG_RAW_QUERY_SHA256=9f4859b6214a8da6ff90fbdf4fb8d7d1222a13bce649cdaf6ad15e37b2ab30e4
EXACT_PAID_WALLET_COMPLIANCE_PG_RAW_QUERY_SHA256=08df44b6f3e876264cadd981aac121cd63e210220bfbbe50c76fe3bdc725dc39
EXACT_PAID_STORE_PG_RAW_QUERY_SHA256=e20d2b373caade003d85b390312bd48f4d040033194fe5003d98cbadda4e0f73
EXACT_PAID_MERCHANT_PG_RAW_QUERY_SHA256=47460d4242490740b3693ac8f61d98e077fede358d2fa3b3ff21742acd0e8686
EXACT_PAID_PAYMENT_INTENT_INVOICE_PG_RAW_ABI_CANDIDATE=A12_TEST_ONLY_TWO_QUERY_PRE_READ_KEYS_FOR_UPDATE_V1
EXACT_PAID_PAYMENT_INTENT_PG_RAW_QUERY_SHA256=61289496617feb78908ab91171eb5428467a6393dc16a2402d98d0ddd493a647
EXACT_PAID_INVOICE_PG_RAW_QUERY_SHA256=6208ae7fbe47ec17f89905998b0c95cb2eb00651c07b34bc26225dc111d5dd0b
EXACT_PAID_RESERVATION_SUFFIX_POLICY_PG_RAW_ABI_CANDIDATE=A13_TEST_ONLY_TWO_QUERY_LOCKED_RESERVATION_DERIVED_POLICY_V1
EXACT_PAID_RESERVATION_PG_RAW_QUERY_SHA256=6c1bf8c07d88f4d6ab51280cc638d04168a779443ef2d29974d1a73fefcd9296
EXACT_PAID_SUFFIX_POLICY_PG_RAW_QUERY_SHA256=f85bdfa36e08025fb23585bb1241a63f259dea9c3110598efcea526e15dc18c1
EXACT_PAID_EXISTING_ALLOCATIONS_PG_RAW_ABI_CANDIDATE=A14_TEST_ONLY_COMPLETE_INVOICE_SET_FOR_UPDATE_V1
EXACT_PAID_EXISTING_ALLOCATIONS_PG_RAW_QUERY_SHA256=e9516224c107a3e20ae7286f713b58dee832cfbef4cf85590f3b5767588ef86d
EXACT_PAID_EFFECT_SUFFIX_PG_RAW_ABI_CANDIDATE=A15_TEST_ONLY_M45_FOUR_FAMILY_ORDERED_FOR_UPDATE_V1
EXACT_PAID_ACTIVE_DELIVERY_ATTEMPTS_PG_RAW_QUERY_SHA256=92ca4a2c29e1a46a0cc62588c8d16a04832df37b7bec1fa06def7fb101a54bc5
EXACT_PAID_DELIVERIES_PG_RAW_QUERY_SHA256=37ebe3581919ceda43cddf4bbbcc926558e58db8d9ab1114334dc936d4287cfd
EXACT_PAID_UNPUBLISHED_OUTBOX_PG_RAW_QUERY_SHA256=0b3af5383aba6de37a7b53f23813785abc9d517c996618df29a57ff5bb017dcd
EXACT_PAID_FULFILLMENT_HOLD_PG_RAW_QUERY_SHA256=e0ebee2cb61c7d88915ac3dabe41846267f6b125f78a1e41897426c8d10cbd85
EXACT_PAID_STORE_WALLET_PG_RAW_ABI_CANDIDATE=A16_TEST_ONLY_UNAPPROVED_WALLET_COMPLIANCE_MAPPING_STORE_MERCHANT_SHARE_PROBE_V1
EXACT_PAID_STORE_WALLET_PG_RAW_QUERY_SHA256=7c3039023cbb569b23acbd8a7f71ead1e74c2a9a498411c009e280cd695130f5
EXACT_PAID_STORE_WALLET_GLOBAL_PLACEMENT=A18_TEST_ONLY_AFTER_WALLET_COMPLIANCE_BEFORE_STORE_MERCHANT_V1
EXACT_PAID_STORE_WALLET_WRITER_AUDIT=A17_TEST_ONLY_SCHEMA54_CLOSED_WORLD_ACL_OBJECT_AND_INSERT_FK_BLOCK_V1
EXACT_PAID_STORE_WALLET_EXTERNAL_ADMIN_BOUNDARY=TABLE_OWNER_MIGRATION_ADMIN_SUPERUSER_SESSION_REPLICATION_CONTROL
EXACT_PAID_RETAINED_PREFIX_INTEGRATION=A18_TEST_ONLY_A11_A16_A12_A15_SINGLE_SERIALIZABLE_PREFIX_V1
EXACT_PAID_OWNER_DERIVED_ENVELOPE_SOURCE=UNASSIGNED
EXACT_PAID_PROTECTED_EFFECT_ENVELOPE_CARRIER=UNASSIGNED
EXACT_PAID_PROTECTED_EFFECT_ENVELOPE_PROVISIONER=UNASSIGNED
EXACT_PAID_RECEIPT_ABI=V28_EXACT_PAID_RECEIPT_V1
EXACT_PAID_RECEIPT_ROW_CODECS=COMPLETE_INVOICE_ALLOCATION_HISTORY_OUTBOX_AND_HOLD
EXACT_PAID_INVOICE_PROJECTION_CODEC=V28_EXACT_PAID_INVOICE_AUTHORITY_SNAPSHOT_V1
EXACT_PAID_ALLOCATION_PROJECTION_CODEC=FREEZE_C_LEGACY_V1_STRICT_V28
EXACT_PAID_HISTORY_PROJECTION_CODEC=V28_EXACT_PAID_HISTORY_SET_V1
EXACT_PAID_OUTBOX_PROJECTION_CODEC=V28_EXACT_PAID_OUTBOX_SET_V1
EXACT_PAID_HOLD_PROJECTION_CODEC=V28_EXACT_PAID_HOLD_PENDING_CREATION_V1
EXACT_PAID_GENERATION_PLAN_CANDIDATE=V28_EXACT_PAID_CONSTITUENT_PLAN_V1
EXACT_PAID_SEALED_AUTHORITY_MAPPER_CANDIDATE=SUPERSEDED_BY_STORED_ENVELOPE_INVOICE_MAPPER_V1
EXACT_PAID_SEALED_EFFECT_INVOICE_MAPPER_CANDIDATE=V28_EXACT_PAID_STORED_ENVELOPE_INVOICE_MAPPER_V1
EXACT_PAID_REPLAY_CONFORMANCE_CANDIDATE=V28_EXACT_PAID_PERMANENT_RECEIPT_REPLAY_V1
EXACT_PAID_LOCKED_FACTS_TRACE_CANDIDATE=V28_EXACT_PAID_FRESH_LOCKED_FACTS_CONFORMANCE_V1
EXACT_PAID_REPLAY_LOCKED_FACTS_TRACE_CANDIDATE=V28_EXACT_PAID_REPLAY_LOCKED_FACTS_CONFORMANCE_V1
EXACT_PAID_LOCKED_FACTS_PG_ROW_ABI_LOADER_REQUIREMENTS=V28_EXACT_PAID_LOCKED_FACTS_PG_ROW_ABI_AND_LOADER_REQUIREMENTS_V1
EXACT_PAID_LOCKED_FACTS_PG_ROW_ABI_LOADER_REQUIREMENTS_SHA256=1a7139eb08ba294e4f35e044d054c110d55e8826a60f807fcb4ba170d314704d
EXACT_PAID_LOCKED_FACTS_SQL_ROW_ABI=UNASSIGNED
EXACT_PAID_EXPORTED_SURFACE=GENERIC_ASSEMBLY_WORKFLOW_PLUS_RECEIPT_V1
EXACT_PAID_EXPORTED_SURFACE_SHA256=ffe0d062a1ea19011c6f8d7d130f665cd20b863b099ffc09389dfcb4f108f11f
EXACT_PAID_RAW_ACTIVATION_GUARD=WHOLE_REPOSITORY_NONTEST_V1
EXACT_PAID_SQL_SOURCE_REQUIREMENTS=V28_EXACT_PAID_SQL_SOURCE_AND_ATOMIC_CUTOVER_V1
EXACT_PAID_SQL_SOURCE=UNASSIGNED
MIGRATION_SOURCE_APPROVAL=UNASSIGNED
RUNTIME_ROLE_IDENTITIES=UNASSIGNED
COORDINATOR_EXECUTABLE=UNASSIGNED
RELEASE_SCHEMA_MAX=54
H1_AUTHORITATIVE_CONSUMPTION_JOIN=ABSENT
H1_PRODUCTION_WORKFLOW_AUTHORITY=ABSENT
H1_STATUS=OPEN
```

Candidate A1 fixes only the candidate physical location and closed-world catalog
shape of the six generic Workflow mechanics comparators. They are immutable
columns 11 through 16 of the existing protected
`w2cpay_finality_anchor_witness_intent_pg_v2.effect_authorizations` relation;
there is no companion relation or second digest truth. The candidate relation
owner remains the only table authority, existing runtime functions do not
return these fields, and test fixture values are not a derivation source.
`EXACT_PAID_OWNER_DERIVED_ENVELOPE_SOURCE` therefore remains `UNASSIGNED`:
candidate A1 does not implement the owner derivation, provisioner, loader,
facade, migration, runtime grant, restore or cutover.

The test-only package-private A1 conformance oracle accepts only four already-constructed
comparators: a seal-valid `EffectHandleV2`, a seal-valid `DurableIntentV2`, a
canonical `EffectPayloadV2`, and a private semantic observation of the A1 row.
It checks all 13 payload fields, code-owned schema and operation constants, the
durable and mutation digests, active identity and the six mechanics values. It
returns only an error. It neither constructs a payload nor proves where the
business root or A1 row came from, and it has no PostgreSQL, envelope, locator,
carrier, transaction or write authority. Consequently the owner-derived source
approval remains the same unconditional refusal. No production package imports
the isolated Intent candidate to perform this comparison.

The same test-only boundary also compares independently valid fresh and replay
comparator sets. Both sets must pass the single-path oracle, then expose
byte-identical canonical `EffectPayloadV2` values and identical active A1
mechanics observations. This rejects a split-brain pair in which each path is
locally canonical but selects a different operation, target, version pair or
state transition. It remains error-only and does not select either path as an
authority source, read PostgreSQL or construct a payload or envelope.

The test-only package-private owner-source/provisioner state machine accepts
only a business-root/effect lookup claim. Its private Store owns one pinned
current-primary SERIALIZABLE owner transaction. That transaction must bind the
protected business root first, then creation and Admission authority, then the
money/Invoice predecessor before any payload, locator, envelope or outbox
identity is derived. The state machine constructs the existing canonical
payload, locator and envelope, permits one exact carrier insert or a locked
parse/rebuild/exact replay, and returns only `KNOWN_NEW`, `EXISTING_EXACT`,
`CONFLICT`, `UNAVAILABLE` or `UNKNOWN`.

An ambiguous COMMIT returns `UNKNOWN` with no internal retry; a fresh
invocation may converge on the immutable permanent row as `EXISTING_EXACT`.
The candidate has no production consumer or PG row ABI and does not approve a
carrier, source, provisioner, migration, role, grant, command or business
write. In particular, the A1 fields remain generic Workflow mechanics and do
not become Invoice version or payment authority.

The partial test-only A2 review freezes two literal PostgreSQL queries and
their private Go scan destinations: the joined creation-source observation is
31 ordered non-NULL cells, and the carrier observation is the existing five
ordered cells. Both use only the effect lookup, explicit projections and
`FOR UPDATE`; `SELECT *`, row/JSON text, dynamic SQL and caller query plans are
forbidden. A managed PG16 proof runs on the current primary in one SERIALIZABLE
transaction, round-trips canonical source and envelope bytes, and rolls the
entire fixture back.

A2 is deliberately partial. It does not define the business-root query,
Admission observation, any of the fourteen money/Invoice family queries,
fresh/replay selection or a callable loader. Therefore
`EXACT_PAID_LOCKED_FACTS_SQL_ROW_ABI`, source, carrier, provisioner and SQL
source all remain `UNASSIGNED`; no missing/duplicate family classification is
inferred from this scan proof.

The partial test-only A3 review adds one exact positive observation without
changing those refusal states. Its literal query projects all 37 physical
cells from the four immutable Admission relations and all 27 physical cells
from the unique terminal dispatch-fence row. The Admission rows are locked
`FOR SHARE`; the Fence row is locked `FOR UPDATE`, must already be
`CONSUMED`, and its intent, effect, durable intent, principal, mutation,
record and outcome cells are compared with the Admission cells. All raw bytea
values and PostgreSQL timestamps retain their native Go scan types. The
current-primary PG16 proof runs in one SERIALIZABLE transaction and rolls the
read transaction back.

A3 does not query or assign BusinessRoot, construct `StoredConsumptionV2` or
`ConsumedFenceV2`, choose fresh versus replay, classify an absent/partial/
duplicate/spliced family, or expose a callable loader. The fourteen money and
Invoice families are still absent from this raw ABI. No migration, role,
grant, command, runtime path or production consumer is added.

The partial test-only A4 review freezes the next physical relation in the
code-owned lock order: `chain.chain_assets`. Its literal query projects the
complete 14-column Schema54 row in catalog order, accepts one native UUID,
requires the primary-key row and locks it `FOR SHARE`. UUID, bytea, smallint,
integer and timestamptz values retain native pgx/Go scan types. A dedicated
managed PG16 proof applies the exact historical migrations 000001 through
000054, verifies column order/type/non-NULL catalog metadata, round-trips every
cell in a current-primary SERIALIZABLE transaction and rolls back both fixture
rows.

A4 does not make `chain.chain_assets` a caller-selectable authority set. It
does not query BusinessRoot or any transaction, finality decision, provider,
provenance, observation, activation, commerce, Invoice, reservation,
allocation, attempt, delivery, outbox or Hold relation. It does not classify
absence or conflict, choose fresh/replay, construct a domain decision, or add
a callable loader or production consumer. The full locked-facts SQL row ABI
therefore remains `UNASSIGNED`.

The partial test-only A5 review freezes the next mixed-lock family without
letting a PostgreSQL join plan choose its order. The first literal query
projects all 35 physical Schema54 `chain.blockchain_transactions` columns in
catalog order, accepts one UUID and locks the exact row `FOR UPDATE`. Only
after that scan, the second literal query uses the transaction's native
`chain_asset_id`, projects all 12 physical `chain.chain_finality_policies`
columns and locks that exact row `FOR SHARE`. UUID, numeric, bytea, JSONB,
nullable integer and timestamptz cells retain native pgx/Go scan types.

The dedicated managed PG16 proof applies migrations 000001 through 000054,
checks physical column order/type/nullability, scans all 47 cells in one
current-primary SERIALIZABLE transaction over a committed test-only baseline,
proves both row locks block a second session's update, rejects missing rows,
rolls the tested transaction back, explicitly deletes the baseline and proves
zero fixture rows. A5 does not
join or classify these observations, evaluate finality, select fresh/replay,
assign BusinessRoot, or create a loader, migration, role, grant, command,
runtime path or production consumer. The finality-decision and all subsequent
families remain unassigned, as does the complete locked-facts SQL row ABI.

The partial test-only A6 review freezes only the next
`chain.chain_finality_decisions` row. Its literal query projects all 12
physical Schema54 columns in catalog order, accepts the single frozen
`finality:<id>` UUID scope, requires the primary-key row and locks it
`FOR UPDATE`. The scanned transaction UUID is compared with the already-known
transaction identity; nullable fingerprint, reason and decision/revocation
times retain native bytea, `pgtype.Text` and `pgtype.Timestamptz` forms.

The managed PG16 proof uses a committed test-only PENDING row so a second
session can prove the real update conflict. In one current-primary
SERIALIZABLE tested transaction it validates catalog order/type/nullability,
round-trips all 12 cells, rejects a missing row and acquires the decision lock.
It then rolls that transaction back, explicitly deletes the baseline and
proves zero fixture rows. A6 does not evaluate `PENDING` or `SATISFIED`, rebuild
quorum, query decision evidence, attestations or policy snapshots, choose a
fresh/replay path, assign BusinessRoot, or add a loader or production consumer.

The partial test-only A7 review freezes the next three code-ordered
provider-configuration observations without giving PostgreSQL one join plan
authority over their lock order. Its sole parameter is the already-locked A6
decision UUID. Immutable selected evidence derives the group UUID set; the same
evidence joined only to immutable attestations derives provider and endpoint
UUID sets. Those subqueries are scope only and do not freeze the evidence or
attestation row ABI.

The first literal query projects every 16-column
`chain.chain_provider_groups` row, the second every 14-column
`chain.chain_providers` row and the third every 22-column
`chain.chain_provider_endpoints` row. Each set is UUID ordered and locks only
its outer configuration relation `FOR SHARE`. The PG16 proof establishes the
A6 decision lock first, scans two complete selected topologies, validates all
52 cells per identity topology and proves each of the three real share locks
blocks a second-session config update. It rolls back the tested transaction,
removes the immutable snapshot/evidence/manifest fixture rows only inside one
locally trigger-suppressed disposable-superuser teardown, deletes the remaining committed baseline in
reverse dependency order and proves zero fixture rows. The baseline is a
constraint-valid SATISFIED decision solely because Schema54 forbids committed
selected evidence on a PENDING decision; the A7 queries do not filter or
interpret that status.

A7 accepts no caller identity array or clock and does not interpret ACTIVE,
configuration versions, quorum, trust independence, freshness, finality status,
fresh/replay or payment authority. It assigns no BusinessRoot, loader,
migration, role, grant, command, runtime path or production consumer.

The partial test-only A8 review assigns a new candidate number to the already
frozen next semantic family; the number and raw SQL were not historical
approvals. Three separate literal queries preserve the code-owned order:
all eight physical `chain.chain_discovery_transaction_provenance_v1` columns
by the already-locked transaction UUID, all thirteen physical
`chain.chain_discovery_aggregations_v3` columns by the scanned provenance
`aggregation_id`, then all nineteen physical
`chain.chain_discovery_promotions_v1` columns by the scanned aggregation ID.
Each query has a stable primary-key order and locks only its own relation
`FOR SHARE`.

The A8 queries contain no join, CTE, status predicate, clock or caller-supplied
downstream ID. They return raw observations and do not decide COMMITTED,
PROMOTED, EXACT attribution, activation/recovery validity, finality, payment
eligibility or fresh/replay. The managed PG16 proof applies migrations 000001
through 000054 and commits SQL069's legal capability-driven fixture: two
collectors, one aggregator and one promoter create the observations,
aggregation, promotion, transaction and EXACT provenance through released
functions under verified production Activation. No trigger is disabled and no
fact row is owner-forged.

One current-primary SERIALIZABLE test transaction first locks the full A5
transaction row, scans all 40 A8 cells, verifies catalog order/type/nullability,
refuses missing rows and proves each real share lock blocks a second session's
`FOR UPDATE`. It rolls back without changing the fixture or creating an
Allocation. This isolated proof does not yet establish the full A6/A7-to-A8
anti-splice chain in one owner transaction and does not assign the complete
loader or any production authority.

The partial test-only A9 review proposes four literal queries for the already
ordered observations/groups/manifests family. Observation A and B are scanned
separately from the A8 aggregation semantic slots and locked `FOR SHARE`. The
two group UUIDs and two manifest UUIDs come only from those scanned rows; code
sorts and verifies each complete set before the groups are locked `FOR SHARE`
and the manifests are locked `FOR UPDATE`. Missing, duplicate, unsorted or
spliced sets fail closed.

The A9 queries contain no join, CTE, business predicate, clock, digest check,
revocation read or activation read. Its managed PG16 proof applies Schema54,
commits SQL069's legal capability-generated EXACT graph and, in one
current-primary SERIALIZABLE transaction, retains A5 and A8 locks before A9.
It proves real observation/group update conflicts and manifest revocation-FK
conflicts, then rolls back unchanged. This proves A8-to-A9 only: the integrated
A6/A7-to-A8 anti-splice gap, complete loader and production authority remain
unassigned. Activation attestation and request locking belongs to the next
family and must not reacquire manifests.

The partial test-only A10 review proposes the two literal queries for the
already ordered activation-attestation-and-request family. Only after retained
A8 provenance and promotion agree on one non-null attestation UUID does the
first query scan all 14 physical attestation columns and lock it `FOR UPDATE`.
The second query accepts only that row's scanned `request_id`, scans all 27
physical request columns and locks it `FOR UPDATE`. A9 manifests remain held
and are never reacquired.

Neither A10 query contains a join, CTE, status/expiry predicate, clock,
revocation check, approval read, digest comparison or business classification.
The managed PG16 proof commits SQL069's legal capability-generated activation
and EXACT provenance. A single current-primary SERIALIZABLE transaction keeps
the A5/A8/A9 candidate suffix before A10, proves both row conflicts, proves the
manifest locks block an FK-backed activation-request insert and proves the
attestation lock blocks an FK-backed activation-revocation insert. All probes
roll back and the fixture remains unchanged.

This is still only a local A8-to-A9-to-A10 suffix. It does not retain the full
A4 asset, A5 policy, A6 decision or A7 topology prefix and therefore does not
prove the complete M55 lock sequence, loader or production authority.

The partial test-only A11 review proposes four literal queries for the already
ordered Wallet, latest compliance, Store and Merchant family. Candidate IDs are
read before blocking work; Wallet is locked `FOR UPDATE`, the compliance query
is keyed by that locked Wallet and orders by `checked_at DESC, id DESC LIMIT 1`
before `FOR SHARE`, then Store and Merchant are locked `FOR SHARE`. The returned
latest compliance ID must equal the protected pre-read candidate.

All 30/13/18/10 physical columns are scanned. No query decides status, health,
compliance, validity or eligibility. The managed PG16 proof commits SQL071's
legal full-funding graph, retains the local A5/A8/A9/A10 suffix, verifies the
latest-row tie-break and real lock conflicts, then rolls back unchanged. The
Wallet FK conflict observed for a concurrent compliance insert is not a full
phantom/SSI and retry proof; that remains a loader/integration obligation.

A11 adds no `wallet.store_wallets` lock and does not close the full
A4/A5-policy/A6/A7 prefix, steps 9-12, last-lock semantic reread/projector,
loader or production authority gaps.

The partial test-only A12 review proposes two literal queries for the frozen
PaymentIntent-then-Invoice family. Their UUIDs come only from the protected
candidate pre-read corresponding to `InvoiceBefore.PaymentIntentID` and
`InvoiceBefore.ID`. The complete 17-column PaymentIntent row is locked
`FOR UPDATE`, followed by the complete 47-column Invoice row `FOR UPDATE`.

Neither query filters on current Invoice, version, status, Merchant, Store,
Wallet, asset, amount or time window. Only after both locks are held does the
candidate compare their bidirectional current-Invoice relation and tenant,
Wallet and asset identities with retained A11 facts. The managed PG16 proof
retains the local A5/A8/A9/A10/A11 suffix, proves both row conflicts, rejects
missing and spliced rows and rolls SQL071 back unchanged.

A12 does not place `wallet.store_wallets`, close the full A4/A5-policy/A6/A7
prefix, implement steps 10-12, final semantic reread/projector, whole-transaction
serialization/deadlock retry, loader or production authority.

The partial test-only A13 review proposes two literal queries for the frozen
Reservation-then-suffix-policy family. The protected pre-read Reservation UUID
locates the complete 16-column row and locks it `FOR UPDATE`. Only its scanned
`store_id`, `chain_asset_id` and `suffix_config_version` may locate the complete
12-column policy row, which is locked `FOR SHARE` by that exact unique tuple.

Neither query filters on policy status, release state, Wallet, Invoice, amount
or time. Those facts are retained for the final reread. The managed PG16 proof
retains the local A5/A8/A9/A10/A11/A12 suffix, rejects missing and spliced rows,
proves Reservation and policy-update conflicts, and rolls SQL071 back unchanged.

A13 does not close the full A4/A5-policy/A6/A7 prefix, implement steps 11-12,
final semantic reread/projector, whole-transaction retry, loader or production
authority. `wallet.store_wallets` remains separately unplaced at A13; A18 later
assigns its test-only retained-prefix position.

The partial test-only A14 review proposes one literal query for the frozen
existing-Allocation-set family. The retained locked Invoice UUID selects every
24-column Schema54 Allocation row without status, contract-version, sequence,
transaction, amount or evidence filtering, orders legacy NULL sequences first
and locks the complete result `FOR UPDATE`. The caller exhausts `rows` and
checks `rows.Err()` before calculating the amount total.

SQL071 supplies only the legitimate fresh-path empty set. The managed PG16
proof observes an `SIReadLock` and rolls back unchanged, but does not claim a
positive-row fixture or a concurrent `40001` proof. Step 12, final semantic
reread/projector, whole-transaction retry, loader and production authority
remain open.

The partial test-only A15 review proposes four literal queries for the frozen
M45 mutable suffix: active delivery attempts, all `payment.paid` deliveries,
unpublished paid Outbox rows, then the fulfillment Hold. All four families are
UUID-ID ordered and locked `FOR UPDATE`. The immutable `webhook.events` row is
only the Invoice scope bridge; delivery status and Hold state are deliberately
not filtered so escaped `DELIVERED` and `ACKNOWLEDGED` evidence cannot vanish.

SQL071 supplies only the legitimate four-family empty set. The managed PG16
proof retains A14, exhausts each result in order and rolls back unchanged. It
does not claim a positive mutable suffix, real `40001` convergence or complete
three-generation Outbox collision coverage. The mandatory final semantic
reread/projector, whole-transaction retry, loader and production authority
remain open.

The test-only A16 probe inventories the complete four-column Schema54
`wallet.store_wallets` row and locates it only by the protected Store UUID and
locked Wallet UUID. The query intentionally has no status predicate and takes
`FOR SHARE`; Go rejects missing, inactive and spliced bindings only after the
row lock is held. Competing status updates and deletes must block.

A16 proposes, but does not approve, the local sequence Wallet, latest
compliance, exact StoreWallet, Store, Merchant. Its two-session PG16 case
reproduces migration 22's Merchant/Store `FOR SHARE` followed by Wallet `FOR
UPDATE ... SKIP LOCKED`: admission skips the matcher-locked Wallet while the
matcher acquires the compatible Store/Merchant share locks without `40P01`.
This is one writer-shape proof, not the required complete writer audit,
phantom-insert closure, A11-A15 integration, final semantic reread/projector or
whole-transaction retry proof. Global placement and production authority stay
unassigned.

The test-only A17 gate closes the Schema54 repository/catalog writer inventory,
not the external administrative boundary. `w2cpay_table_owner` is the NOLOGIN
relation owner and the only W2CPAY role with table or column write reachability;
state owner, readonly and backup are SELECT-only, while API, watcher and worker
have no direct access. Recursive owner membership, relation/column/default ACLs,
functions, procedures, views, materialized views, triggers, rules and policies
are enumerated. The sole catalog reader is the state-owner SECURITY DEFINER
`payments.create_payment_intent_unverified_v1(...)` primitive, executable among
W2CPAY roles only by state owner and still guarded by API `session_user`.

A17 also proves the missing-pair phantom shape. After Wallet `FOR UPDATE` and
latest-compliance locking, an exact StoreWallet miss has an observable
predicate lock and zero authority; a concurrent ordinary INSERT of that pair
times out on the Wallet foreign-key check. The same INSERT succeeds only after
the matcher releases the Wallet and is then removed without Allocation, paid
Outbox or Hold residue. A16's UPDATE/DELETE and migration22 `SKIP LOCKED` cases
run on the same fixture. PostgreSQL superuser, migration admin, table owner and
session-replication controls remain an explicit external admin-plane boundary.
Therefore the external administrative boundary and the final projector remain
unassigned at A17.

The test-only A18 gate assigns the StoreWallet candidate position after the
locked Wallet and latest compliance row, and before Store and Merchant. The A11
helper is split at that boundary, reads the exact Store/Wallet pair once with
the unchanged A16 query, validates ACTIVE only after locking, and carries the
complete four-column row through the existing A12, A13, A14 and A15 nested
prefix. No later family may reacquire the mapping.

One current-primary SERIALIZABLE SQL071 proof reaches the complete empty effect
suffix while retaining the exact mapping. Missing and disabled disposable
mappings fail before Store is locked, spliced facts fail closed, and mapping
UPDATE/DELETE remain blocked while the full prefix is held. The same runner
retains A16 migration22 compatibility and A17 writer/INSERT evidence. A18 adds
no final semantic reread/projector, owner clock, whole-transaction retry,
loader, migration, role, command or production consumer.

The reviewed candidate decisions freeze an ABI boundary, not production authority.
The Invoice authority-snapshot pair, Allocation row, three-row History set,
three-generation immutable logical Outbox set and the Hold creation snapshot
are assigned. The SQL body, migration review, role identities and executable
remain refusal states. Production code must not consume this document as
configuration.

## 2. Canonical payment.paid semantic payload

New V28 exact-paid writes must use the M35/M55 funding-fact JSON shape. The
payload has exactly these 18 keys and values derived from rows locked by the
owner transaction:

```text
match_contract_version=1
payment_id
invoice_no
order_id
status=PAID
funding_outcome=EXACT
invoice_version
network
asset
token_contract
address
expected_amount_atomic
received_amount_atomic
txid
event_index
block_number
block_timestamp
paid_at
```

No caller may provide a JSON value, amount, status, outcome, Invoice version,
transaction identity, block fact or timestamp. Unknown, missing, duplicated or
additional semantic fields are a conflict. The pre-M35 payload without
`funding_outcome` is historical read/restore evidence only and is never a new
write shape.

The canonical semantic digest reuses
`EncodeLegacyV28PaidFundingFactV1`; there is no second encoder. Its typed
preimage has exactly 19 fields in this order:

1. `W2CPAY_LEGACY_V28_PAYMENT_PAID_PAYLOAD_FUNDING_FACT_V1\x00`;
2. signed int16 contract version `1`;
3. payment ID;
4. Invoice number;
5. order ID;
6. `PAID`;
7. `EXACT`;
8. signed int64 Invoice version;
9. network;
10. asset;
11. token contract;
12. destination address;
13. expected amount atomic;
14. received amount atomic;
15. raw 32-byte transaction ID;
16. signed int32 event index;
17. signed int64 block number;
18. signed int64 block timestamp in UTC microseconds;
19. signed int64 paid timestamp in UTC microseconds.

Each field uses the existing length-prefixed typed codec. The frozen golden
preimage is 382 bytes with SHA-256
`8d7dc3f697286569f003f5c6d344d6c22eaec065c986f226c3fac18a50f72fc2`.
JSON equality and this semantic digest must both be derived from the same
locked row set and must agree before commit.

The generic `EffectPayloadV2` and the isolated
`finality_journal_projections` payload remain mechanics comparators. Their
`advance-finality-journal`, `workflow-before` and `workflow-after` values are
not payment payloads and cannot authorize an Invoice mutation.

## 3. Sealed locator and time ownership

The future facade accepts only the already sealed business root and effect ID.
It must reload the durable intent/effect payload under lock and derive the
exact intent ID, Invoice UUID and expected pre-transition Invoice version.
These values are locators, not caller assertions. A missing, duplicate,
malformed, mismatched or differently bound locator is a manual conflict.

The operation kind is code-owned `apply-v28-exact-paid-v1`. It selects only the
positive V28 exact-paid path. A caller cannot select an Invoice, an operation
kind, a transition, a status or a version.

The package-private protected Invoice locator candidate freezes only three
semantic fields, in this exact order:

```text
intent_id
invoice_id
expected_pre_transition_invoice_version
```

Its domain is
`W2CPAY_V28_EXACT_PAID_PROTECTED_INVOICE_LOCATOR_V1\x00`. Each field is
encoded with the existing unsigned 32-bit big-endian length prefix; Invoice ID
is the raw 16-byte UUID and version is signed int64 represented by its exact
8-byte big-endian bit pattern. The frozen fixture is 120 bytes with SHA-256
`77aeb5f2a90a8fbbc998288edd25a0f2da8e2806f860d2ba286781fdef860888`.
The intent is canonical lower-case identifier text, Invoice UUID is nonzero
RFC variant/version shaped, and expected version is positive with room for the
three V28 generation increments. Unknown, trailing, NULL-sentinel, malformed,
zero or overflowed values refuse.

This canonical codec does not by itself seal the locator. The durable carrier,
column/relation ownership and exact protected-effect digest coverage remain
`UNASSIGNED`; the package-private carrier approval accessor therefore always
returns an error. Until that carrier is reviewed, caller-provided locator bytes
cannot enter a production source or select an Invoice. In particular,
`EffectPayloadV2.TargetAggregateID` and `ExpectedAggregateVersion` remain
generic journal mechanics and are forbidden substitutes.

The package-private protected-effect envelope candidate prevents the generic
Workflow payload and the Invoice locator from becoming two independently
selectable truths. Its exact field order is:

```text
canonical EffectPayloadV2 raw
canonical V28 protected Invoice locator raw
```

The domain is
`W2CPAY_V28_EXACT_PAID_PROTECTED_EFFECT_ENVELOPE_V1\x00`. Domain and both
constituents use the same unsigned 32-bit big-endian length prefix. The
canonical fixture is 978 bytes with SHA-256
`564b9b3458291246464fc571cde162b9a1b31a5faf55d618161a5b792b1f828a`.
Construction reparses both inner canonical values, derives their hashes, and
requires the effect intent to equal the locator intent. Generic effect bytes
alone, locator bytes alone, cross-intent pairs, trailing bytes and unknown or
malformed inner fields refuse.

This envelope is still only a pure carrier candidate. No production relation or
column is approved to store it, and no provisioner or cutover may replace the
current `EffectPayloadV2` wire shape merely because the envelope has a stable
digest. A future reviewed carrier must bind the complete outer-envelope digest
into the StoredConsumption outcome and ConsumedFence chain. The pure conformance
mapper may parse only envelope bytes already present in `StoredConsumptionV2`;
its anchor has no Payload, Envelope, Locator, raw or digest field. Until the
carrier review, no production provisioner may create that stored envelope, and
`EXACT_PAID_PROTECTED_EFFECT_ENVELOPE_CARRIER` remains `UNASSIGNED`.

The package-private durable-carrier requirements inventory now freezes the
minimum closed-world review boundary without selecting a carrier. The complete
outer envelope must be the sole immutable protected-consumer payload; its
SHA-256 must equal `StoredConsumptionV2.OutboxPayloadSHA256`, the Stored outcome
must cover those exact bytes and digest, and `ConsumedFenceV2` must cover that
exact outcome. Business root, effect, intent, Record, outcome and fence remain
one chain; fresh and replay paths must read the same exact-one immutable bytes.

The candidate-A review selects the existing candidate relation
`w2cpay_finality_anchor_witness_admission_pg_v2.effect_consumer_authorities`
and its `payload_raw`/`payload_sha256` pair as the only physical shape worth
carrying forward. `effect_id` remains the primary key, `intent_id` and
`outbox_id` remain separately unique, the admission owner is the sole relation
owner, and the immutable trigger rejects update/delete. Admission copies those
exact bytes into `consumer_outbox`; the StoredConsumption outcome covers them
and the ConsumedFence covers that outcome without a shadow digest.

This is a candidate selection, not production carrier approval. The
provisioner remains `UNASSIGNED`, and a fixture/admin insert does not validate
the envelope's locked Invoice locator. A malformed but self-hashed payload is
therefore still possible before the future owner-only provisioner exists.
The existing generic Workflow route must continue to accept only its canonical
13-key JSON payload. Binary exact-paid envelopes may route only to the future
exact-paid facade; generic dual parsing, unwrapping or fallback is forbidden.

The candidate-only PG16 propagation proof freezes one 970-byte cross-language
envelope vector and its SHA-256. An admin test seed inserts those bytes, then
the existing Admission path copies them byte-for-byte into `consumer_outbox`,
the exact StoredConsumption loader returns the same bytes and digest, and the
ConsumedFence binds the resulting StoredConsumption outcome. Sending that
binary envelope to the generic Workflow facade refuses before projection,
receipt or ACK mutation. The entire proof transaction rolls back and leaves
the original ARMED fixture unchanged.

This proof deliberately demonstrates that a malformed but self-hashed payload
can satisfy the physical table constraint. Canonical payment authority still
requires the unassigned owner-only provisioner and locked-Invoice derivation;
the test seed is not a provisioner and the propagation proof does not approve
the carrier, row ABI, loader or SQL source.

The owner-only provisioner requirements inventory now freezes the next review
boundary without creating a callable provisioner. A future implementation must
use one pinned current-primary SERIALIZABLE owner transaction, acquire the
existing creation and admission-consumption authority locks before the frozen
global money lock order, derive the locator only from the sealed intent and the
same freshly locked Invoice predecessor, and create the canonical envelope by
the existing code-owned constructors. It permits only one exact insert or an
exact locked replay comparison. Commit acknowledgement loss remains UNKNOWN
until a fresh invocation resolves the permanent row, and provisioning writes
no Invoice, Allocation, History, Outbox, Hold, receipt or ACK facts.

The requirements approval accessor remains a hard refusal. It defines no SQL
row ABI, transaction adapter, role, migration, command or production route;
the production carrier and provisioner therefore remain `UNASSIGNED`.

The inventory also requires any future production approval to identify one physical
relation, column, unique key, owner, closed-world ACL, provisioner, lock order,
rollback/commit-resolution protocol, restore/PITR/failover behavior and cutover
as one review unit. Its approval accessor always returns `UNASSIGNED`. It does
not approve an integration-test seed, a production provisioner, the generic
Workflow payload, or any caller-provided bytes or digest.

After acquiring the authority locks and the complete existing global money
lock order, the owner takes one `clock_timestamp()` value. That one value is
used for the Allocation transition time, all three Invoice generation
timestamps, `paid_at`, the three status/outbox facts and the fulfillment hold
creation facts. Function-entry time, caller time, transaction-start time and
multiple owner clock reads are not authority.

## 4. Sole SQL facade

The only reviewed future entry signature is:

```sql
apply_or_resolve_v28_exact_paid_v1(
  claimed_business_root text,
  claimed_effect_id text
)
RETURNS TABLE(
  status text,
  receipt_raw bytea,
  commit_required boolean
)
```

It must be a fixed-search-path `SECURITY DEFINER` function owned by the future
Workflow owner. It may return an exact applied/replayed receipt or a typed
conflict/unknown outcome; it may not return locked business rows or accept raw
payload, SQL, IDs, versions, timestamps, callbacks or transaction handles.
Transport ambiguity after a commit-capable call is `UNKNOWN` and can be
resolved only by a fresh invocation with a new bounded context.

The facade is the sole writer of the complete exact-paid generation. In one
transaction it must lock and revalidate authority first, then follow the
existing global money lock order and write:

1. the immutable V28 Allocation and allocated transaction state;
2. Invoice `DETECTED` plus its history and outbox generation;
3. Invoice `CONFIRMING` plus its history and outbox generation;
4. Invoice `PAID/EXACT` plus its history and the one `payment.paid` generation;
5. the PAID fulfillment hold;
6. the immutable Workflow receipt;
7. the protected consumer-outbox acknowledgement;
8. all deferred constraints before the one commit.

The old V28 writer must already be unusable before this facade receives a
runtime grant. There is no dual-writer interval and no second transaction that
joins a receipt to an already committed payment mutation.

## 5. Canonical exact-paid receipt

The receipt is independent of the generic journal `EffectReceiptV2`. Its
schema is
`w2cpay.finality-anchor-witness-v28-exact-paid-receipt.v1`. Canonical bytes are
the whitespace-free UTF-8 JSON emitted by the ordered Go struct
`ExactPaidReceiptFieldsV1`; unknown fields, alternate key order, trailing bytes
or noncanonical values are rejected.

The exact 46-field order is:

```text
schema
business_root_id
effect_id
intent_id
durable_intent_sha256
mutation_request_sha256
protected_effect_payload_sha256
record_sha256
stored_consumption_outcome_sha256
consumed_fence_sha256
operation_kind
invoice_id
invoice_no
invoice_before_sha256
invoice_paid_sha256
previous_invoice_version
detected_invoice_version
confirming_invoice_version
paid_invoice_version
allocation_id
allocation_sha256
blockchain_transaction_id
match_evidence_sha256
detected_history_id
detected_history_sha256
confirming_history_id
confirming_history_sha256
paid_history_id
paid_history_sha256
detected_outbox_id
detected_outbox_event_id
detected_outbox_sha256
confirming_outbox_id
confirming_outbox_event_id
confirming_outbox_sha256
paid_outbox_id
paid_outbox_event_id
paid_outbox_sha256
paid_payload_sha256
fulfillment_hold_id
fulfillment_ack_id
fulfillment_hold_sha256
fulfillment_hold_deadline
protected_consumer_outbox_id
protected_consumer_outbox_payload_sha256
paid_at
```

The four Invoice versions are strictly consecutive. `paid_at` is the single
post-lock owner clock and `fulfillment_hold_deadline` is exactly 24 hours later.
Invoice, Allocation, transaction, History, Outbox and Hold UUIDs are valid and
pairwise distinct where they share the UUID identity domain. The three public
Outbox event IDs are distinct. All hashes are lowercase nonzero 32-byte
SHA-256 encodings.

The receipt does not contain a digest of the final ACK row. That would be
self-referential because the ACK row stores the final receipt SHA-256. Instead,
the receipt binds the protected consumer-outbox ID, its canonical payload
digest and the one owner time. The immutable ACK row must point back to the
effect and final receipt digest with that same time. Exact replay validates
both directions and never inserts a second ACK.

The frozen receipt fixture is 3230 bytes with SHA-256
`ce3f93aca7fff1dcec420542d4a451db754351130f856d2dfc781768176e882e`.
`NewExactPaidReceiptV1` and `ParseCanonicalExactPaidReceiptV1` are the sole
candidate encoder/parser.

The Invoice before and PAID digests are produced only as a pair by
`EncodeV28ExactPaidInvoicePairV1`. The domains are respectively
`W2CPAY_V28_EXACT_PAID_INVOICE_BEFORE_V1\x00` and
`W2CPAY_V28_EXACT_PAID_INVOICE_PAID_V1\x00`. Both use the following exact
42-field order:

```text
domain | invoice-id | invoice-no | payment-intent-id | attempt-no |
supersedes-invoice-id | reissue-reason | merchant-id | store-id | wallet-id |
chain-asset-id | network | asset | token-contract | asset-decimals |
base-payment-amount | expected-payment-amount | received-payment-amount |
confirmed-payment-amount | base-amount-atomic | expected-amount-atomic |
received-amount-atomic | confirmed-amount-atomic | payment-address |
payment-address-canonical | exchange-rate-quote-id | exchange-rate |
rate-source | quote-valid-until-at-creation | status | funding-outcome |
review-required | invoice-version | created-at | detected-at | paid-at |
expires-at | expired-at | cancelled-at | matching-until | reuse-after |
updated-at
```

The predecessor is exact `PENDING` or `EXPIRED`, funding `NONE`, not under
review, with zero received/confirmed totals and no detected/paid timestamp.
Actual nullable `expired_at` and `cancelled_at` facts are encoded and preserved;
their NULL shape is never inferred from the predecessor status.
The PAID snapshot preserves every identity, pricing, asset, destination,
quote, creation/window and predecessor-expiry fact; it is exact `PAID/EXACT`,
has received and confirmed totals equal to expected, advances the Invoice
version by exactly three, and binds `detected_at = paid_at = updated_at` to the
single post-lock owner time. The two snapshots intentionally exclude checkout
secrets, client IP and arbitrary merchant metadata because they are not
payment-authority facts. This does not weaken the future SQL requirement to
lock, reread and CAS the complete physical Invoice row.

The frozen Invoice fixture has before length 651 and SHA-256
`60352de5174450ba6c8945191313b07b092136740ae77f13f0d8f481a5c600e8`;
its PAID projection has length 675 and SHA-256
`716489efd44be46740fd7610b6ef5389d7a9f92a14e178abab6389dbe84b392a`.

The Allocation digest is the exact Freeze-C 27-field legacy row preimage,
narrowed by `EncodeLegacyV28ExactPaidAllocationV1` to `TRON`, contract `1`,
`EXACT_AMOUNT`, and `confirmed_at = created_at =` the one post-lock owner
clock. It is a receipt constituent only: it does not add the still-unfrozen
journal-aware discovery binding and cannot independently authorize a writer.
The specialized fixture is 379 bytes with SHA-256
`7e64ed011b5d123b9a8bb045f2a5d2a9d654fe45375780e426167e4d9df20516`.

The three History digests are produced only as one set by
`EncodeV28ExactPaidHistorySetV1`. The caller supplies the common locked source
facts, three pre-generated row IDs and the one owner time. The codec derives
the exact `PENDING|EXPIRED -> DETECTED -> CONFIRMING -> PAID` transitions,
versions `previous+1..+3`, `CHAIN_EVENT`, `SYSTEM`, NULL actor/reason values,
the three V28 reason codes, and one shared `delayed_detection` value. Delayed
detection is true exactly when the predecessor is `EXPIRED` or the transaction
`first_seen_at` is after the Invoice `expires_at`; those source timestamps are
independently bound by their Invoice and transaction projections.

Each History row uses the domain
`W2CPAY_V28_EXACT_PAID_HISTORY_ROW_V1\x00` and this exact 26-field order:

```text
domain | stage | history-id | invoice-id | from-status | to-status |
invoice-version | cause-type | cause-id | actor-type | actor-user-id-null |
reason-code | reason-null | snapshot-contract-version | allocation-id |
blockchain-transaction-id | finality-decision-id | discovery-batch-id |
wallet-compliance-check-id | amount-atomic | txid | event-index |
block-number | block-timestamp | delayed-detection | created-at
```

`stage` repeats the code-owned `to-status` to separate the three row preimages.
The snapshot contract version is exactly `1`; `txid` is raw 32 bytes; actor and
reason NULLs are explicit tags; all three `created-at` fields equal the single
post-lock owner time. JSONB text, key order, defaults, UUID timestamp bits and
three independently assembled row inputs are outside the ABI. The frozen
fixtures are:

- DETECTED: 415 bytes, SHA-256
  `5cc44264881470b6058e0fed7e21895e8e3f041bdfaed5b3441a205d5d68db0a`;
- CONFIRMING: 422 bytes, SHA-256
  `bf168ba692c5e67825401f526cac8d24c0eba7383f4be6560547e27acbcf0450`;
- PAID: 406 bytes, SHA-256
  `881373716ccb5e8d51fc8ee19044911f5ecf7864ea470d45e57c5e69d7e3c5b4`.

Actor-user and reason NULL use the shared canonical `0xffffffff` NULL field,
not an empty value or one-byte boolean tag.

The three immutable logical Outbox digests are produced only as one set by
`EncodeV28ExactPaidOutboxSetV1`. Callers provide three pre-generated Outbox
UUIDs, three distinct canonical `evt_` identities and common locked facts.
The codec derives `INVOICE`, the Invoice ID, versions `previous+1..+3`, event
types `payment.detected|payment.confirming|payment.paid`, payload status,
funding `EXACT`, and the PAID owner time. It uses this exact 11-field row order:

```text
domain | stage | outbox-id | event-id | INVOICE | invoice-id |
invoice-version | event-type | payload-contract-version |
typed-payload-sha256 | created-at
```

The row domain is `W2CPAY_V28_EXACT_PAID_OUTBOX_ROW_V1\x00`; payload contract
version is exactly `1`; all three `created-at` fields equal the single owner
time. DETECTED and CONFIRMING payloads use respectively
`W2CPAY_V28_EXACT_PAID_DETECTED_PAYLOAD_V1\x00` and
`W2CPAY_V28_EXACT_PAID_CONFIRMING_PAYLOAD_V1\x00`, followed by the same Freeze-F
19-field semantic order. Their `paid_at` field is canonical NULL. PAID directly
calls `EncodeLegacyV28PaidFundingFactV1`; there is no second PAID encoder.

The frozen exact-paid Outbox fixture payloads are DETECTED 361 bytes / SHA-256
`a6ad11cfed0678addeefa19e3814a1870c39c2cef6b1e90843743e46fdb11b2b`,
CONFIRMING 365 bytes / SHA-256
`67028fb652d547cb8bd04b7ea4ddaedd33d727bdd26121011dd18476f9518e82`,
and PAID 378 bytes / SHA-256
`5bf1b06f42be0c87ad20c886eaaede393c93c667619efcd5285909660db28231`.
The PAID value differs from the general Freeze-F fixture only because the
locked facts differ; its encoder and byte domain are exactly Freeze F. The
logical row fixtures are:

- DETECTED: 229 bytes, SHA-256
  `c6430aed714a7d43443389a5b1dfbfc1b33ef6bae11a65e52e77bd15496903c2`;
- CONFIRMING: 233 bytes, SHA-256
  `89c913ca27f1148ce91128e941c9789c07865e171a840b66e6aa12620330914a`;
- PAID: 221 bytes, SHA-256
  `c34cb02e78330128d15218e1b3977d0cb59d2acc845a4ef1734d7c20877aee3f`.

Mutable dispatch facts (`state`, attempt count, `available_at`, lock, error and
published facts) are deliberately outside the logical digest so an exact
receipt remains replayable after legitimate delivery. The future owner must
still create all three rows explicitly as `PENDING`, attempt count zero,
`available_at=created_at=owner time`, and NULL lock/error/published facts in the
same transaction; defaults and multiple clock reads are forbidden.

The Hold digest is produced only by `EncodeV28ExactPaidHoldCreationV1`. Its
domain is `W2CPAY_V28_EXACT_PAID_HOLD_PENDING_CREATION_V1\x00`; the caller
provides only the pre-generated Hold UUID, canonical `fack_` identity, locked
Invoice/Merchant/Store identities, paid Invoice version and the one owner
time. The exact 23-field creation-snapshot order is:

```text
domain | hold-id | ack-id | invoice-id | merchant-id | store-id |
webhook-event-id-null | webhook-delivery-id-null | event-id-null |
delivery-id-null | paid-invoice-version | HOLD_PENDING | ack-deadline |
acknowledged-at-null | manual-review-at-null |
acknowledged-by-api-key-id-null | processing-result-null |
merchant-order-status-null | idempotency-key-hash-null |
request-fingerprint-null | hold-version-1 | created-at | updated-at
```

All eleven nullable fields use the canonical NULL tag. The codec derives
`ack-deadline=owner-time+24h`, Hold version `1`, and
`created-at=updated-at=owner-time`. Caller-supplied lifecycle state, deadline,
version, Webhook/ACK facts, timestamps or digest are not part of the API. The
frozen fixture is 324 bytes with SHA-256
`2047eb9ccb2b41fdeb88f65fce14f35be1e7464596c4117c32408ebbcb668fc2`.

This is an immutable creation commitment, not a digest of the current mutable
Hold row. Webhook binding, acknowledgement and manual-review processing may
legitimately change the current Hold. Later containment must compare those
transitions using the independently reviewed whole-row before/after
projection; it must never recompute this creation digest from a post-creation
row. The paid Outbox identity is deliberately outside the 23-field Hold row
ABI because `fulfillment.holds` has no such column. The outer receipt and one
transaction's deferred assertions jointly bind the paid Outbox, Invoice
version and Hold.

The legacy M34 PAID trigger generates its own Hold UUID, ACK identity and
statement timestamp, so it is incompatible with the pre-generated identities
and single owner clock. This codec does not bypass or modify that trigger. A
future reviewed SQL source must replace that writer path before the new facade
can receive authority.

All receipt constituent row codecs are now assigned. A caller, SQL text,
fixture baseline or raw `row::text` digest still cannot supply any constituent.
`EXACT_PAID_SQL_SOURCE` remains unassigned, so the facade has no implementation
and cannot be registered or granted.

The package-private `buildV28ExactPaidGenerationPlanV1` is the only reviewed
pure composition candidate. It accepts simulated locked authority anchors and
the typed inputs of the five frozen codecs. It cross-checks Invoice,
PaymentIntent, Reservation, Allocation, transaction, discovery, finality,
compliance, History, Outbox and Hold identities; exact amount/event facts;
versions; and the one owner time before deriving every constituent digest and
the final canonical receipt. The code-owned write order is exactly:

```text
allocation-and-transaction-state
invoice-detected-history-outbox
invoice-confirming-history-outbox
invoice-paid-history-outbox
fulfillment-hold
workflow-receipt
protected-consumer-outbox-ack
force-deferred-constraints
```

The grouped plan has no exported constructor, SQL, database handle, pgx
dependency, callback or transaction capability. It neither discovers nor
locks authoritative rows and therefore is not `EXACT_PAID_SQL_SOURCE`. A
passing pure plan cannot bypass the legacy M28 writer or M34 Hold trigger and
cannot authorize a migration, runtime grant or executable.

The package-private stored-envelope Invoice mapper removes the fixture-only
ability to supply a Workflow payload or receipt authority hashes. Its anchor
contains only the sealed Workflow effect handle, one complete
`StoredConsumptionV2`, and the exact `ConsumedFenceV2`. The mapper reloads the
immutable consumer-outbox raw bytes from StoredConsumption, parses the exact
protected-effect envelope, and derives both the inner EffectPayload digest and
outer envelope digest. The outer digest must equal
`StoredConsumption.OutboxPayloadSHA256`; the exact raw bytes are already part
of the recomputed Stored outcome, and that outcome must equal
`ConsumedFence.StoredConsumptionOutcomeSHA256`. ConsumedFence deliberately has
no second outbox digest.

The envelope locator intent must equal the effect, StoredConsumption and fence
intent. Its Invoice UUID and expected predecessor version must equal the fresh
locked Invoice projection. Business root, effect, durable-intent, mutation,
Record/outcome/fence and protected consumer-outbox facts must also agree.
PaymentIntent, Reservation, payment and order identities remain derived from
the grouped money facts, not a second authority DTO. A zero, malformed,
generic-effect-only, locator-only, cross-root/effect/intent/Invoice/version,
cross-Record/outcome/fence or money-fact splice fails closed.

The inner `EffectPayloadV2` remains only a protected payload comparator.
Its generic journal target, operation and state projection do not become
payment payload or Invoice mutation authority. The mapper owns no database
read, SQL row ABI, transaction, lock, callback or writer and therefore does
not approve the future source.

The package-private exact replay conformance validator accepts only the sealed
handle/StoredConsumption/ConsumedFence anchor plus exact-cardinality permanent
receipt, current PAID generation and immutable consumer-outbox ACK comparators.
It re-encodes the PAID Invoice, Allocation, three History rows, three logical
Outbox rows and Hold creation projection, then requires every identity and
digest to equal the permanent receipt. The ACK must point back to the protected
consumer-outbox ID, effect ID and receipt SHA-256 at the same paid owner time.
It returns the original receipt bytes with `commit_required=false` and an empty
write order. Missing, duplicate, partial or differently bound facts refuse.

There is no current InvoiceBefore row after the generation reaches PAID. Replay
therefore retains `invoice_before_sha256` only as the permanent historical
commitment already stored in the receipt; it never reconstructs that digest
from the PAID row. Mutable Outbox dispatch state is outside both the logical
digest and the replay input, so legitimate delivery does not invalidate the
receipt. This validator defines no PostgreSQL row ABI, loader, lock, transaction
or source.

The package-private fresh locked-facts conformance trace freezes only the
semantic family order around that plan. It starts with the scalar candidate
pre-read and sealed consumption/fence authority, then follows the 12 M55 money
lock families through the target Allocation and effect-suffix absence scans.
Every step binds a code-owned lock mode plus canonical sorted scope and observed
primary-key identities. Missing, repeated, swapped, unsorted, duplicated or
wrong-mode steps fail closed; referenced sets must be exact; any target
Allocation or target generation/effect residue rejects the fresh path. The
oracle then invokes the existing grouped plan and must reproduce the same
receipt bytes and write order.

This trace intentionally contains no raw cells, SELECT columns, NULL wire
encoding, OID, payload, decision, digest, generated identity or owner clock.
Non-target historical History/Outbox rows are outside its target-generation
scope. `EXACT_PAID_LOCKED_FACTS_SQL_ROW_ABI` remains unassigned: a passing trace
does not prove PostgreSQL locks, SERIALIZABLE phantom protection, a loader,
transaction coordinator or SQL source.

The package-private PostgreSQL row-ABI/loader requirements inventory freezes
the next review boundary without defining it. A future loader must first have
an independently approved durable envelope carrier, use one pinned current
primary session and one SERIALIZABLE owner transaction, load sealed authority
first, and follow the existing 14-family order. Every query column order, type,
NULL/array/time/UUID rule and cardinality must be code-owned. The executor may
return only typed raw observations, never decisions, digests, classifications
or a caller-selected fresh/replay path.

Fresh loading must prove exact target-generation absence; replay loading must
prove the exact receipt-bound permanent set. The loader may not reconstruct an
Invoice-before row from current PAID state, include mutable delivery state,
generate identities/times, write, commit, retry or expose a transaction. Its
approval accessor remains an unconditional `UNASSIGNED` error, and this review
selects no query, column, scan type, carrier, adapter or SQL source.

The test-only nonactivation surface guard freezes the complete exported Go
surface of the assembly package. The only exact-paid export is the already
reviewed receipt codec; locator, envelope, carrier, raw-row, loader,
transaction and source types remain private. The sole non-test importer is the
three-pool candidate assembly, and it may reference only the generic assembly
and Workflow constructors, coordinator type and invariant error.

The same guard scans non-test Go and SQL under `cmd`, `internal` and
`migrations`. Outside the exact existing pure-codec/candidate files and the
released M28 reason-code sites, any exact-paid wrapper, alias, interface, raw
facade SQL or production import is rejected. This is an activation refusal,
not approval of a carrier, PostgreSQL row ABI, loader, source or executable.

The package-private replay locked-facts trace reuses that same 14-family order,
lock modes and base scopes only after the permanent replay validator has
completed the sealed-authority, receipt, generation and ACK checks. Unlike the
fresh path, its final two families must contain exactly the receipt-bound
Allocation and the immutable generation set: three History rows, three logical
Outbox rows, one Hold creation projection, one permanent Workflow receipt and
one protected consumer-outbox ACK. Missing, extra, duplicate, unsorted or
cross-generation identities refuse. The validator returns the same permanent
receipt bytes with `commit_required=false` and no write order.

This replay trace excludes delivery attempts, locks, errors, publication state
and other mutable Outbox delivery facts. Its canonical keys are semantic
conformance evidence only; they are not PostgreSQL relation names, row cells,
OIDs, NULL encodings or proof that any lock was acquired.

The package-private owner-derived envelope source requirements close the
13-key `EffectPayloadV2` inventory without manufacturing a producer. Schema,
business root, effect, intent, durable-intent digest, mutation-request digest
and operation kind have code-owned comparator sources rooted in the same owner
transaction's protected rows. `operation_id`, target aggregate, expected/next
aggregate versions and expected/next state digests remain explicitly
`UNASSIGNED`. Public Go constructors and parsers remain comparators only; they
do not grant provisioning authority. In particular, fixture journal values and
the generic `next=expected+1` transition cannot be promoted into the V28
Invoice path, whose business generation spans three Invoice transitions.

The separately reviewed
`h1-finality-authority-v28-exact-paid-sql-source-cutover-requirements-20260821.md`
freezes the future source and atomic Schema57 cutover requirements. Its
package-private inventory digest is a negative gate only: approval remains an
unconditional refusal, and no SQL body, migration, grant or production
consumer exists.

## 6. Explicit refusals

This review rejects:

- treating `EffectPayloadV2`, a caller JSON object or a caller digest as the
  payment payload;
- writing the historical pre-M35 payload shape;
- accepting Invoice, Allocation, transaction, amount, version, status,
  outcome, timestamp, outbox or hold facts from the caller;
- taking the business timestamp before all authority and money locks or taking
  different timestamps for the three generations;
- implementing only the Invoice mutation, only the Workflow receipt, or any
  split transaction between them;
- hashing an ACK row containing `receipt_sha256` back into the receipt preimage;
- treating a table row's PostgreSQL text rendering or a fixture-learned digest
  as a canonical receipt input;
- adding a second SQL entry, a general transition selector or a caller-selected
  operation kind;
- creating or registering `000056` or `000057`, changing released migrations,
  raising `ReleaseSchemaMax`, adding a command, role, grant, DSN or deployment;
- claiming this ABI review closes authoritative consumption, Workflow, HA,
  HSM, restore/re-enable or overall H1.
