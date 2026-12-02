package finalityanchorwitnessconsumptionassemblyv2

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestProductionActivationTopologyIsApprovedButRemainsNonActivatingV2(t *testing.T) {
	root := assemblyRepositoryRootV2(t)
	documentPath := filepath.Join(
		root,
		"docs",
		"security",
		"h1-authoritative-consumption-workflow-production-activation-contract-20260820.md",
	)
	document, err := os.ReadFile(documentPath)
	if err != nil {
		t.Fatal(err)
	}
	contract := string(document)
	for _, required := range []string{
		"Status: **architecture topology approved; production activation unapproved**",
		"ARCHITECTURE_DECISION_STATUS=APPROVED",
		"SCHEMA56_AUTHORITY_FOUNDATION_DECISION=APPROVED",
		"SCHEMA57_OPERATIONAL_CUTOVER_DECISION=APPROVED",
		"RUNTIME_TOPOLOGY_DECISION=THREE_ISOLATED_POOLS",
		"LIFECYCLE_TOPOLOGY_DECISION=DEDICATED_COORDINATOR",
		"BUSINESS_EFFECT_BINDING_DECISION=V28_EXACT_PAID_GENERATION",
		"BUSINESS_EFFECT_WRITER_DECISION=WORKFLOW_OWNER_SOLE_WRITER",
		"BUSINESS_EFFECT_CUTOVER_DECISION=SCHEMA57_DISABLE_V28_BEFORE_ACTIVATE",
		"BUSINESS_EFFECT_PAYLOAD_ABI_DECISION=FREEZE_F_FUNDING_FACT_V1",
		"BUSINESS_EFFECT_SQL_FACADE_ABI_DECISION=APPLY_OR_RESOLVE_V28_EXACT_PAID_V1",
		"BUSINESS_EFFECT_PROTECTED_INVOICE_LOCATOR_ABI=V28_EXACT_PAID_PROTECTED_INVOICE_LOCATOR_V1",
		"BUSINESS_EFFECT_PROTECTED_INVOICE_LOCATOR_CARRIER=UNASSIGNED",
		"BUSINESS_EFFECT_PROTECTED_EFFECT_ENVELOPE_ABI=V28_EXACT_PAID_PROTECTED_EFFECT_ENVELOPE_V1",
		"BUSINESS_EFFECT_PROTECTED_EFFECT_ENVELOPE_CARRIER_REQUIREMENTS=V28_EXACT_PAID_PROTECTED_EFFECT_ENVELOPE_DURABLE_CARRIER_REQUIREMENTS_V1",
		"BUSINESS_EFFECT_PROTECTED_EFFECT_ENVELOPE_PHYSICAL_CARRIER_CANDIDATE=EFFECT_CONSUMER_AUTHORITIES_PAYLOAD_A",
		"BUSINESS_EFFECT_PROTECTED_EFFECT_ENVELOPE_PROPAGATION_PG=CANDIDATE_ONLY_ROLLBACK_PROOF",
		"BUSINESS_EFFECT_PROTECTED_EFFECT_ENVELOPE_OWNER_ONLY_PROVISIONER_REQUIREMENTS=V28_EXACT_PAID_OWNER_ONLY_PROVISIONER_REQUIREMENTS_V1",
		"BUSINESS_EFFECT_OWNER_DERIVED_ENVELOPE_SOURCE_REQUIREMENTS=V28_EXACT_PAID_OWNER_DERIVED_ENVELOPE_SOURCE_REQUIREMENTS_V1",
		"BUSINESS_EFFECT_OWNER_DERIVED_ENVELOPE_MECHANICS_SOURCE_CANDIDATE=A1_EFFECT_AUTHORIZATIONS_COLUMNS",
		"BUSINESS_EFFECT_OWNER_DERIVED_ENVELOPE_MECHANICS_CONFORMANCE_CANDIDATE=A1_ERROR_ONLY_COMPARATOR_V1",
		"BUSINESS_EFFECT_OWNER_DERIVED_ENVELOPE_MECHANICS_FRESH_REPLAY_PARITY_CANDIDATE=A1_ERROR_ONLY_PARITY_V1",
		"BUSINESS_EFFECT_OWNER_DERIVED_ENVELOPE_SOURCE_CANDIDATE=A1_TEST_ONLY_OWNER_TRANSACTION_STATE_MACHINE_V1",
		"BUSINESS_EFFECT_PROTECTED_EFFECT_ENVELOPE_PROVISIONER_CANDIDATE=A1_TEST_ONLY_OWNER_TRANSACTION_STATE_MACHINE_V1",
		"BUSINESS_EFFECT_OWNER_SOURCE_CARRIER_PG_RAW_ABI_CANDIDATE=A2_TEST_ONLY_LITERAL_QUERY_SCAN_V1",
		"BUSINESS_EFFECT_ADMISSION_FENCE_PG_RAW_ABI_CANDIDATE=A3_TEST_ONLY_EXACT_POSITIVE_JOIN_SCAN_V1",
		"BUSINESS_EFFECT_CHAIN_ASSET_PG_RAW_ABI_CANDIDATE=A4_TEST_ONLY_EXACT_ROW_FOR_SHARE_V1",
		"BUSINESS_EFFECT_TRANSACTION_POLICY_PG_RAW_ABI_CANDIDATE=A5_TEST_ONLY_TWO_QUERY_ORDERED_LOCKS_V1",
		"BUSINESS_EFFECT_FINALITY_DECISION_PG_RAW_ABI_CANDIDATE=A6_TEST_ONLY_EXACT_ROW_FOR_UPDATE_V1",
		"BUSINESS_EFFECT_PROVIDER_TOPOLOGY_PG_RAW_ABI_CANDIDATE=A7_TEST_ONLY_THREE_QUERY_UUID_ORDERED_FOR_SHARE_V1",
		"BUSINESS_EFFECT_PROVENANCE_AGGREGATION_PROMOTION_PG_RAW_ABI_CANDIDATE=A8_TEST_ONLY_THREE_QUERY_DERIVED_KEYS_FOR_SHARE_V1",
		"BUSINESS_EFFECT_OBSERVATIONS_GROUPS_MANIFESTS_PG_RAW_ABI_CANDIDATE=A9_TEST_ONLY_FOUR_QUERY_SEMANTIC_OBSERVATIONS_SORTED_GROUPS_MANIFESTS_MIXED_V1",
		"BUSINESS_EFFECT_ACTIVATION_ATTESTATION_REQUEST_PG_RAW_ABI_CANDIDATE=A10_TEST_ONLY_TWO_QUERY_DERIVED_KEYS_FOR_UPDATE_V1",
		"BUSINESS_EFFECT_WALLET_COMPLIANCE_STORE_MERCHANT_PG_RAW_ABI_CANDIDATE=A11_TEST_ONLY_FOUR_QUERY_PRE_READ_KEYS_MIXED_LOCKS_V1",
		"BUSINESS_EFFECT_PAYMENT_INTENT_INVOICE_PG_RAW_ABI_CANDIDATE=A12_TEST_ONLY_TWO_QUERY_PRE_READ_KEYS_FOR_UPDATE_V1",
		"BUSINESS_EFFECT_RESERVATION_SUFFIX_POLICY_PG_RAW_ABI_CANDIDATE=A13_TEST_ONLY_TWO_QUERY_LOCKED_RESERVATION_DERIVED_POLICY_V1",
		"BUSINESS_EFFECT_EXISTING_ALLOCATIONS_PG_RAW_ABI_CANDIDATE=A14_TEST_ONLY_COMPLETE_INVOICE_SET_FOR_UPDATE_V1",
		"BUSINESS_EFFECT_EFFECT_SUFFIX_PG_RAW_ABI_CANDIDATE=A15_TEST_ONLY_M45_FOUR_FAMILY_ORDERED_FOR_UPDATE_V1",
		"BUSINESS_EFFECT_STORE_WALLET_PG_RAW_ABI_CANDIDATE=A16_TEST_ONLY_UNAPPROVED_WALLET_COMPLIANCE_MAPPING_STORE_MERCHANT_SHARE_PROBE_V1",
		"BUSINESS_EFFECT_STORE_WALLET_GLOBAL_PLACEMENT=A18_TEST_ONLY_AFTER_WALLET_COMPLIANCE_BEFORE_STORE_MERCHANT_V1",
		"BUSINESS_EFFECT_STORE_WALLET_WRITER_AUDIT=A17_TEST_ONLY_SCHEMA54_CLOSED_WORLD_ACL_OBJECT_AND_INSERT_FK_BLOCK_V1",
		"BUSINESS_EFFECT_STORE_WALLET_EXTERNAL_ADMIN_BOUNDARY=TABLE_OWNER_MIGRATION_ADMIN_SUPERUSER_SESSION_REPLICATION_CONTROL",
		"BUSINESS_EFFECT_RETAINED_PREFIX_INTEGRATION=A18_TEST_ONLY_A11_A16_A12_A15_SINGLE_SERIALIZABLE_PREFIX_V1",
		"BUSINESS_EFFECT_OWNER_DERIVED_ENVELOPE_SOURCE=UNASSIGNED",
		"BUSINESS_EFFECT_PROTECTED_EFFECT_ENVELOPE_CARRIER=UNASSIGNED",
		"BUSINESS_EFFECT_PROTECTED_EFFECT_ENVELOPE_PROVISIONER=UNASSIGNED",
		"BUSINESS_EFFECT_RECEIPT_ABI=V28_EXACT_PAID_RECEIPT_V1",
		"BUSINESS_EFFECT_RECEIPT_ROW_CODECS=V28_EXACT_PAID_CONSTITUENTS_V1",
		"BUSINESS_EFFECT_SEALED_AUTHORITY_MAPPER_CANDIDATE=SUPERSEDED_BY_STORED_ENVELOPE_INVOICE_MAPPER_V1",
		"BUSINESS_EFFECT_SEALED_EFFECT_INVOICE_MAPPER_CANDIDATE=V28_EXACT_PAID_STORED_ENVELOPE_INVOICE_MAPPER_V1",
		"BUSINESS_EFFECT_REPLAY_CONFORMANCE_CANDIDATE=V28_EXACT_PAID_PERMANENT_RECEIPT_REPLAY_V1",
		"BUSINESS_EFFECT_LOCKED_FACTS_TRACE_CANDIDATE=V28_EXACT_PAID_FRESH_LOCKED_FACTS_CONFORMANCE_V1",
		"BUSINESS_EFFECT_REPLAY_LOCKED_FACTS_TRACE_CANDIDATE=V28_EXACT_PAID_REPLAY_LOCKED_FACTS_CONFORMANCE_V1",
		"BUSINESS_EFFECT_LOCKED_FACTS_PG_ROW_ABI_LOADER_REQUIREMENTS=V28_EXACT_PAID_LOCKED_FACTS_PG_ROW_ABI_AND_LOADER_REQUIREMENTS_V1",
		"BUSINESS_EFFECT_LOCKED_FACTS_SQL_ROW_ABI=UNASSIGNED",
		"BUSINESS_EFFECT_EXACT_PAID_NONACTIVATION_SURFACE_GUARD=GENERIC_ASSEMBLY_WORKFLOW_PLUS_RECEIPT_V1",
		"BUSINESS_EFFECT_SQL_SOURCE_REQUIREMENTS=V28_EXACT_PAID_SQL_SOURCE_AND_ATOMIC_CUTOVER_V1",
		"BUSINESS_EFFECT_SQL_SOURCE=UNASSIGNED",
		"MIGRATION_SOURCE_APPROVAL=UNASSIGNED",
		"RUNTIME_ROLE_IDENTITIES=UNASSIGNED",
		"COORDINATOR_EXECUTABLE=UNASSIGNED",
		"BUSINESS_EFFECT_DELIVERY=UNASSIGNED",
		"RELEASE_SCHEMA_MAX=54",
		"H1_AUTHORITATIVE_CONSUMPTION_JOIN=ABSENT",
		"H1_PRODUCTION_WORKFLOW_AUTHORITY=ABSENT",
		"H1_STATUS=OPEN",
		"NewAssemblerV2",
		"NewWorkflowCoordinatorV2",
		"CompleteAndApply(ctx, IntentHandleV2, ExpectedConsumptionV2)",
		"DETECTED -> CONFIRMING -> PAID",
		"exactly one `payment.paid` event",
		"no interval with two Invoice money",
		"`finality_journal_projections` candidate remains an isolated mechanics oracle",
		"partial, overpaid, late, post-paid,",
		"cancelled, reconciliation and manual-review generations",
		"h1-finality-authority-v28-exact-paid-payload-writer-abi-contract-20260821.md",
	} {
		if !strings.Contains(contract, required) {
			t.Fatalf("production activation review lost %q", required)
		}
	}

	migrationSource, err := os.ReadFile(filepath.Join(root, "internal", "platform", "migration", "migration.go"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(migrationSource), "ReleaseSchemaMax uint = 54") {
		t.Fatal("production activation review changed the release ceiling")
	}
	assertApprovedAuthorityMigrationSetV1(t, root)

	assertAssemblyHasNoProductionConsumerV2(
		t,
		filepath.Join(root, "internal", "finalityanchorwitnessconsumptionassemblyv2"),
	)
}

func TestExactPaidSQLSourceCutoverRequirementsAreFrozenButUnapprovedV2(t *testing.T) {
	root := assemblyRepositoryRootV2(t)
	documentPath := filepath.Join(
		root,
		"docs",
		"security",
		"h1-finality-authority-v28-exact-paid-sql-source-cutover-requirements-20260821.md",
	)
	document, err := os.ReadFile(documentPath)
	if err != nil {
		t.Fatal(err)
	}
	contract := string(document)
	for _, required := range []string{
		"Status: **requirements approved; SQL source and production cutover unassigned**",
		"EXACT_PAID_SQL_SOURCE_REQUIREMENTS=V28_EXACT_PAID_SQL_SOURCE_AND_ATOMIC_CUTOVER_V1",
		"EXACT_PAID_SQL_SOURCE_REQUIREMENTS_SHA256=6227e418d8477cf816e4e1a3c7c6c1d8a008efa938c27201e84b2b57f2c9cb52",
		"EXACT_PAID_SQL_SOURCE=UNASSIGNED",
		"EXACT_PAID_M28_CUTOVER_REQUIREMENT=OLD_WRITER_UNUSABLE_BEFORE_NEW_RUNTIME_GRANT",
		"EXACT_PAID_M34_CUTOVER_REQUIREMENT=LEGACY_HOLD_MUTATOR_REPLACED_BEFORE_NEW_RUNTIME_GRANT",
		"EXACT_PAID_CUTOVER_ATOMICITY=ONE_DRAINED_SCHEMA57_TRANSACTION",
		"payments.process_finalized_tron_exact_matches_v1(integer)",
		"trg_invoice_create_fulfillment_hold",
		"fulfillment.create_paid_hold_v1()",
		"direct, inherited, membership and `SET ROLE` path",
		"runtime `EXECUTE` remains zero",
		"only then grant the exact facade",
		"ON CONFLICT",
		"RELEASE_SCHEMA_MAX=54",
		"H1_STATUS=OPEN",
	} {
		if !strings.Contains(contract, required) {
			t.Fatalf("exact-paid SQL source cutover contract lost %q", required)
		}
	}

	sourcePath := filepath.Join(root, "internal", "finalityanchorwitnessconsumptionassemblyv2", "exact_paid_sql_source_requirements.go")
	source, err := os.ReadFile(sourcePath)
	if err != nil {
		t.Fatal(err)
	}
	sourceText := string(source)
	for _, required := range []string{
		"exactPaidSQLSourceRequirementInventoryV1",
		"exactPaidSQLSourceRefusalInventoryV1",
		"exactPaidSQLSourceRequirementsSHA256V1",
		"exactPaidSQLSourceApprovalV1",
		"return errExactPaidSQLSourceUnassignedV1",
	} {
		if !strings.Contains(sourceText, required) {
			t.Fatalf("exact-paid SQL source code-owned gate lost %q", required)
		}
	}
	for _, forbidden := range []string{
		"func ExactPaidSQLSource", "database/sql", "pgx", ".Exec(", ".Query(",
		"\"SELECT ", "\"INSERT ", "\"UPDATE ", "\"DELETE ", "\"CREATE ", "\"ALTER ", "\"DROP ",
	} {
		if strings.Contains(sourceText, forbidden) {
			t.Fatalf("SQL source requirements gate acquired implementation authority: %q", forbidden)
		}
	}
}

func TestExactPaidPayloadAndWriterABIIsFrozenButUnimplementedV2(t *testing.T) {
	root := assemblyRepositoryRootV2(t)
	documentPath := filepath.Join(
		root,
		"docs",
		"security",
		"h1-finality-authority-v28-exact-paid-payload-writer-abi-contract-20260821.md",
	)
	document, err := os.ReadFile(documentPath)
	if err != nil {
		t.Fatal(err)
	}
	contract := string(document)
	for _, required := range []string{
		"Status: **payload, receipt, protected Invoice locator and effect-envelope, constituent row ABIs, pure grouped plan, stored-envelope Invoice mapper, exact replay conformance, fresh and replay locked-facts traces, carrier/provisioner/owner-derived-source/row-loader/source requirements, nonactivation guard, physical-carrier candidate A, mechanics-source candidate A1, A1 payload conformance, A1 fresh/replay parity, A1 test-only owner-source/provisioner state machine, partial A2 owner-source/carrier raw query/scan ABI, partial A3 positive Admission/ConsumedFence raw query/scan ABI, partial A4 chain-asset raw query/scan ABI, partial A5 transaction/finality-policy raw query/scan ABI, partial A6 finality-decision raw query/scan ABI, partial A7 provider-topology raw query/scan ABI, partial A8 provenance/aggregation/promotion raw query/scan ABI, partial A9 observations/groups/manifests raw query/scan ABI, partial A10 activation attestation/request raw query/scan ABI, partial A11 wallet/compliance/Store/Merchant raw query/scan ABI, partial A12 PaymentIntent/Invoice raw query/scan ABI, partial A13 Reservation/suffix-policy raw query/scan ABI, partial A14 existing-Allocation-set raw query/scan ABI, partial A15 M45 effect-suffix raw query/scan ABI, A17 Schema54 StoreWallet closed-world writer/INSERT-phantom gate, and A18 test-only StoreWallet global placement/retained-prefix integration approved; BusinessRoot, final semantic reread and production implementations unassigned**",
		"EXACT_PAID_PAYLOAD_ABI_DECISION=FREEZE_F_FUNDING_FACT_V1",
		"EXACT_PAID_SQL_FACADE_ABI_DECISION=APPLY_OR_RESOLVE_V28_EXACT_PAID_V1",
		"EXACT_PAID_TIME_DECISION=ONE_POST_LOCK_OWNER_CLOCK",
		"EXACT_PAID_LOCATOR_DECISION=SEALED_EFFECT_TO_LOCKED_INVOICE",
		"EXACT_PAID_PROTECTED_INVOICE_LOCATOR_ABI=V28_EXACT_PAID_PROTECTED_INVOICE_LOCATOR_V1",
		"EXACT_PAID_PROTECTED_INVOICE_LOCATOR_SHA256=77aeb5f2a90a8fbbc998288edd25a0f2da8e2806f860d2ba286781fdef860888",
		"EXACT_PAID_PROTECTED_INVOICE_LOCATOR_CARRIER=UNASSIGNED",
		"EXACT_PAID_PROTECTED_EFFECT_ENVELOPE_ABI=V28_EXACT_PAID_PROTECTED_EFFECT_ENVELOPE_V1",
		"EXACT_PAID_PROTECTED_EFFECT_ENVELOPE_SHA256=564b9b3458291246464fc571cde162b9a1b31a5faf55d618161a5b792b1f828a",
		"EXACT_PAID_PROTECTED_EFFECT_ENVELOPE_CARRIER_REQUIREMENTS=V28_EXACT_PAID_PROTECTED_EFFECT_ENVELOPE_DURABLE_CARRIER_REQUIREMENTS_V1",
		"EXACT_PAID_PROTECTED_EFFECT_ENVELOPE_CARRIER_REQUIREMENTS_SHA256=f922c3b14c5efa42ece77c2ef899739447142ce5ea7193712ca0b4dbe00a01f2",
		"EXACT_PAID_PROTECTED_EFFECT_ENVELOPE_PHYSICAL_CARRIER_CANDIDATE=EFFECT_CONSUMER_AUTHORITIES_PAYLOAD_A",
		"EXACT_PAID_PROTECTED_EFFECT_ENVELOPE_PHYSICAL_CARRIER_CANDIDATE_SHA256=add4b1953ab277833404d10fb7df81cca708f11c8e4446b629a35d696fe98a40",
		"EXACT_PAID_PROTECTED_EFFECT_ENVELOPE_ROUTE=EXACT_PAID_FACADE_ONLY_GENERIC_V2_REFUSES_ENVELOPE",
		"EXACT_PAID_PROTECTED_EFFECT_ENVELOPE_PROPAGATION_VECTOR_SHA256=98a14361c2deac6cb4733867e8039c192b180e5413218e5021a6ce1e80375848",
		"EXACT_PAID_PROTECTED_EFFECT_ENVELOPE_PROPAGATION_PG=CANDIDATE_ONLY_ROLLBACK_PROOF",
		"EXACT_PAID_PROTECTED_EFFECT_ENVELOPE_OWNER_ONLY_PROVISIONER_REQUIREMENTS=V28_EXACT_PAID_OWNER_ONLY_PROVISIONER_REQUIREMENTS_V1",
		"EXACT_PAID_PROTECTED_EFFECT_ENVELOPE_OWNER_ONLY_PROVISIONER_REQUIREMENTS_SHA256=5409b834ac147ba9dac5fff103eff788b7281825c46884163560701c82ff332b",
		"EXACT_PAID_OWNER_DERIVED_ENVELOPE_SOURCE_REQUIREMENTS=V28_EXACT_PAID_OWNER_DERIVED_ENVELOPE_SOURCE_REQUIREMENTS_V1",
		"EXACT_PAID_OWNER_DERIVED_ENVELOPE_SOURCE_REQUIREMENTS_SHA256=da322dc4d132f3a186f0dcd2c4e99412012f7123f9c0c7493f2ca2a59903910d",
		"EXACT_PAID_OWNER_DERIVED_ENVELOPE_MECHANICS_SOURCE_CANDIDATE=A1_EFFECT_AUTHORIZATIONS_COLUMNS",
		"EXACT_PAID_OWNER_DERIVED_ENVELOPE_MECHANICS_SOURCE_CANDIDATE_SHA256=52c8d978fa051c8c76e95bbb992862284637171ca1bdb95a041dd5c2a2aff797",
		"EXACT_PAID_OWNER_DERIVED_ENVELOPE_MECHANICS_CONFORMANCE_CANDIDATE=A1_ERROR_ONLY_COMPARATOR_V1",
		"EXACT_PAID_OWNER_DERIVED_ENVELOPE_MECHANICS_FRESH_REPLAY_PARITY_CANDIDATE=A1_ERROR_ONLY_PARITY_V1",
		"EXACT_PAID_OWNER_DERIVED_ENVELOPE_SOURCE_CANDIDATE=A1_TEST_ONLY_OWNER_TRANSACTION_STATE_MACHINE_V1",
		"EXACT_PAID_PROTECTED_EFFECT_ENVELOPE_PROVISIONER_CANDIDATE=A1_TEST_ONLY_OWNER_TRANSACTION_STATE_MACHINE_V1",
		"EXACT_PAID_OWNER_SOURCE_CARRIER_PG_RAW_ABI_CANDIDATE=A2_TEST_ONLY_LITERAL_QUERY_SCAN_V1",
		"EXACT_PAID_OWNER_SOURCE_PG_RAW_QUERY_SHA256=a564d93954b454d0b1c120bb2fa9fb49a6084694275f7437310936144ac87533",
		"EXACT_PAID_CARRIER_PG_RAW_QUERY_SHA256=83a356efb86c14020f511e446bf7ad2b313e22caed9699519f6d7b9f630b5e7c",
		"EXACT_PAID_ADMISSION_FENCE_PG_RAW_ABI_CANDIDATE=A3_TEST_ONLY_EXACT_POSITIVE_JOIN_SCAN_V1",
		"EXACT_PAID_ADMISSION_FENCE_PG_RAW_QUERY_SHA256=e36df1d4f0c90129b8f5d55ba43e2eb55ff36ccb11ebb3d29384b3a13b79dcfb",
		"EXACT_PAID_CHAIN_ASSET_PG_RAW_ABI_CANDIDATE=A4_TEST_ONLY_EXACT_ROW_FOR_SHARE_V1",
		"EXACT_PAID_CHAIN_ASSET_PG_RAW_QUERY_SHA256=fa7bee407b2d55f13ebdfb231a75526e8af00abdbe53ecead5ca74168f9d078c",
		"EXACT_PAID_TRANSACTION_POLICY_PG_RAW_ABI_CANDIDATE=A5_TEST_ONLY_TWO_QUERY_ORDERED_LOCKS_V1",
		"EXACT_PAID_TRANSACTION_PG_RAW_QUERY_SHA256=676a0416bb742ea31147478b157871b04021ac3886ad9fdd33c55a96005747a8",
		"EXACT_PAID_FINALITY_POLICY_PG_RAW_QUERY_SHA256=2a23e03dc5a44e3263f55a84bd81f60ffec12f76a119316dbb5085e2e0914029",
		"EXACT_PAID_FINALITY_DECISION_PG_RAW_ABI_CANDIDATE=A6_TEST_ONLY_EXACT_ROW_FOR_UPDATE_V1",
		"EXACT_PAID_FINALITY_DECISION_PG_RAW_QUERY_SHA256=3551905b55a3f6bfb6faaa75c9c563ff776ba50d00d6091f949115838282b14e",
		"EXACT_PAID_PROVIDER_TOPOLOGY_PG_RAW_ABI_CANDIDATE=A7_TEST_ONLY_THREE_QUERY_UUID_ORDERED_FOR_SHARE_V1",
		"EXACT_PAID_PROVIDER_GROUP_PG_RAW_QUERY_SHA256=02c068055f98b3f0c3f69cfeedc8bc1e421e12250bf40e04ff0e557850dde036",
		"EXACT_PAID_PROVIDER_PG_RAW_QUERY_SHA256=9262db3a4c0a776e62b5ac6e372d076c16cbaaa7a3f46485382b25fc5c92d3c0",
		"EXACT_PAID_PROVIDER_ENDPOINT_PG_RAW_QUERY_SHA256=21d64756b2b5dfcefc58a440e8cd21d8267d628a2d5c61fccb5f2798eaa3f70e",
		"EXACT_PAID_PROVENANCE_AGGREGATION_PROMOTION_PG_RAW_ABI_CANDIDATE=A8_TEST_ONLY_THREE_QUERY_DERIVED_KEYS_FOR_SHARE_V1",
		"EXACT_PAID_PROVENANCE_PG_RAW_QUERY_SHA256=1e06e9cb31c1068ccd6f005b9d6a6b43128b9c0495ac41bccdac5c421cd155b0",
		"EXACT_PAID_AGGREGATION_PG_RAW_QUERY_SHA256=77092a4174fbf6a17b701bccf35f576a01be2ba1aa125dc6e52bf87ad432e0c3",
		"EXACT_PAID_PROMOTION_PG_RAW_QUERY_SHA256=1b02d725fb9e14a13198dfbd60b374f18c5271427fc7ae77743c0b6dcab0a383",
		"EXACT_PAID_OBSERVATIONS_GROUPS_MANIFESTS_PG_RAW_ABI_CANDIDATE=A9_TEST_ONLY_FOUR_QUERY_SEMANTIC_OBSERVATIONS_SORTED_GROUPS_MANIFESTS_MIXED_V1",
		"EXACT_PAID_OBSERVATION_A_PG_RAW_QUERY_SHA256=dfe798c9750e88ff9dd48f6aee27153b4b5b2feb81a5642f9211fe2c9ba9be0a",
		"EXACT_PAID_OBSERVATION_B_PG_RAW_QUERY_SHA256=9dc3d7546f9a41194070a64fca4141baa023e710c8017375e6b4a41572c05f30",
		"EXACT_PAID_OBSERVATION_GROUPS_PG_RAW_QUERY_SHA256=72842472d75e0de83f3fc63bff82135804c6240e9eaabb5478492c11f979675a",
		"EXACT_PAID_PROVIDER_MANIFESTS_PG_RAW_QUERY_SHA256=b9b0e7657002eb5add6b400f0b91941d5919b314770971cd02a7cfc1f8f80e5f",
		"EXACT_PAID_ACTIVATION_ATTESTATION_REQUEST_PG_RAW_ABI_CANDIDATE=A10_TEST_ONLY_TWO_QUERY_DERIVED_KEYS_FOR_UPDATE_V1",
		"EXACT_PAID_ACTIVATION_ATTESTATION_PG_RAW_QUERY_SHA256=ec3a0773c4494ba88149f52c2b84d4cf00df1017d4d60461dd02d594693f5a2a",
		"EXACT_PAID_ACTIVATION_REQUEST_PG_RAW_QUERY_SHA256=afdc8dbe8c78b3a1549dca0572e43ffe06432ba3655fb3799d91dae97b694b1c",
		"EXACT_PAID_WALLET_COMPLIANCE_STORE_MERCHANT_PG_RAW_ABI_CANDIDATE=A11_TEST_ONLY_FOUR_QUERY_PRE_READ_KEYS_MIXED_LOCKS_V1",
		"EXACT_PAID_WALLET_PG_RAW_QUERY_SHA256=9f4859b6214a8da6ff90fbdf4fb8d7d1222a13bce649cdaf6ad15e37b2ab30e4",
		"EXACT_PAID_WALLET_COMPLIANCE_PG_RAW_QUERY_SHA256=08df44b6f3e876264cadd981aac121cd63e210220bfbbe50c76fe3bdc725dc39",
		"EXACT_PAID_STORE_PG_RAW_QUERY_SHA256=e20d2b373caade003d85b390312bd48f4d040033194fe5003d98cbadda4e0f73",
		"EXACT_PAID_MERCHANT_PG_RAW_QUERY_SHA256=47460d4242490740b3693ac8f61d98e077fede358d2fa3b3ff21742acd0e8686",
		"EXACT_PAID_PAYMENT_INTENT_INVOICE_PG_RAW_ABI_CANDIDATE=A12_TEST_ONLY_TWO_QUERY_PRE_READ_KEYS_FOR_UPDATE_V1",
		"EXACT_PAID_PAYMENT_INTENT_PG_RAW_QUERY_SHA256=61289496617feb78908ab91171eb5428467a6393dc16a2402d98d0ddd493a647",
		"EXACT_PAID_INVOICE_PG_RAW_QUERY_SHA256=6208ae7fbe47ec17f89905998b0c95cb2eb00651c07b34bc26225dc111d5dd0b",
		"EXACT_PAID_RESERVATION_SUFFIX_POLICY_PG_RAW_ABI_CANDIDATE=A13_TEST_ONLY_TWO_QUERY_LOCKED_RESERVATION_DERIVED_POLICY_V1",
		"EXACT_PAID_RESERVATION_PG_RAW_QUERY_SHA256=6c1bf8c07d88f4d6ab51280cc638d04168a779443ef2d29974d1a73fefcd9296",
		"EXACT_PAID_SUFFIX_POLICY_PG_RAW_QUERY_SHA256=f85bdfa36e08025fb23585bb1241a63f259dea9c3110598efcea526e15dc18c1",
		"EXACT_PAID_EXISTING_ALLOCATIONS_PG_RAW_ABI_CANDIDATE=A14_TEST_ONLY_COMPLETE_INVOICE_SET_FOR_UPDATE_V1",
		"EXACT_PAID_EXISTING_ALLOCATIONS_PG_RAW_QUERY_SHA256=e9516224c107a3e20ae7286f713b58dee832cfbef4cf85590f3b5767588ef86d",
		"EXACT_PAID_EFFECT_SUFFIX_PG_RAW_ABI_CANDIDATE=A15_TEST_ONLY_M45_FOUR_FAMILY_ORDERED_FOR_UPDATE_V1",
		"EXACT_PAID_ACTIVE_DELIVERY_ATTEMPTS_PG_RAW_QUERY_SHA256=92ca4a2c29e1a46a0cc62588c8d16a04832df37b7bec1fa06def7fb101a54bc5",
		"EXACT_PAID_DELIVERIES_PG_RAW_QUERY_SHA256=37ebe3581919ceda43cddf4bbbcc926558e58db8d9ab1114334dc936d4287cfd",
		"EXACT_PAID_UNPUBLISHED_OUTBOX_PG_RAW_QUERY_SHA256=0b3af5383aba6de37a7b53f23813785abc9d517c996618df29a57ff5bb017dcd",
		"EXACT_PAID_FULFILLMENT_HOLD_PG_RAW_QUERY_SHA256=e0ebee2cb61c7d88915ac3dabe41846267f6b125f78a1e41897426c8d10cbd85",
		"EXACT_PAID_STORE_WALLET_PG_RAW_ABI_CANDIDATE=A16_TEST_ONLY_UNAPPROVED_WALLET_COMPLIANCE_MAPPING_STORE_MERCHANT_SHARE_PROBE_V1",
		"EXACT_PAID_STORE_WALLET_PG_RAW_QUERY_SHA256=7c3039023cbb569b23acbd8a7f71ead1e74c2a9a498411c009e280cd695130f5",
		"EXACT_PAID_STORE_WALLET_GLOBAL_PLACEMENT=A18_TEST_ONLY_AFTER_WALLET_COMPLIANCE_BEFORE_STORE_MERCHANT_V1",
		"EXACT_PAID_STORE_WALLET_WRITER_AUDIT=A17_TEST_ONLY_SCHEMA54_CLOSED_WORLD_ACL_OBJECT_AND_INSERT_FK_BLOCK_V1",
		"EXACT_PAID_STORE_WALLET_EXTERNAL_ADMIN_BOUNDARY=TABLE_OWNER_MIGRATION_ADMIN_SUPERUSER_SESSION_REPLICATION_CONTROL",
		"EXACT_PAID_RETAINED_PREFIX_INTEGRATION=A18_TEST_ONLY_A11_A16_A12_A15_SINGLE_SERIALIZABLE_PREFIX_V1",
		"EXACT_PAID_OWNER_DERIVED_ENVELOPE_SOURCE=UNASSIGNED",
		"EXACT_PAID_PROTECTED_EFFECT_ENVELOPE_CARRIER=UNASSIGNED",
		"EXACT_PAID_PROTECTED_EFFECT_ENVELOPE_PROVISIONER=UNASSIGNED",
		"EXACT_PAID_RECEIPT_ABI=V28_EXACT_PAID_RECEIPT_V1",
		"EXACT_PAID_RECEIPT_ROW_CODECS=COMPLETE_INVOICE_ALLOCATION_HISTORY_OUTBOX_AND_HOLD",
		"EXACT_PAID_INVOICE_PROJECTION_CODEC=V28_EXACT_PAID_INVOICE_AUTHORITY_SNAPSHOT_V1",
		"EXACT_PAID_ALLOCATION_PROJECTION_CODEC=FREEZE_C_LEGACY_V1_STRICT_V28",
		"EXACT_PAID_HISTORY_PROJECTION_CODEC=V28_EXACT_PAID_HISTORY_SET_V1",
		"EXACT_PAID_OUTBOX_PROJECTION_CODEC=V28_EXACT_PAID_OUTBOX_SET_V1",
		"EXACT_PAID_HOLD_PROJECTION_CODEC=V28_EXACT_PAID_HOLD_PENDING_CREATION_V1",
		"EXACT_PAID_GENERATION_PLAN_CANDIDATE=V28_EXACT_PAID_CONSTITUENT_PLAN_V1",
		"EXACT_PAID_SEALED_AUTHORITY_MAPPER_CANDIDATE=SUPERSEDED_BY_STORED_ENVELOPE_INVOICE_MAPPER_V1",
		"EXACT_PAID_SEALED_EFFECT_INVOICE_MAPPER_CANDIDATE=V28_EXACT_PAID_STORED_ENVELOPE_INVOICE_MAPPER_V1",
		"EXACT_PAID_REPLAY_CONFORMANCE_CANDIDATE=V28_EXACT_PAID_PERMANENT_RECEIPT_REPLAY_V1",
		"EXACT_PAID_LOCKED_FACTS_TRACE_CANDIDATE=V28_EXACT_PAID_FRESH_LOCKED_FACTS_CONFORMANCE_V1",
		"EXACT_PAID_REPLAY_LOCKED_FACTS_TRACE_CANDIDATE=V28_EXACT_PAID_REPLAY_LOCKED_FACTS_CONFORMANCE_V1",
		"EXACT_PAID_LOCKED_FACTS_PG_ROW_ABI_LOADER_REQUIREMENTS=V28_EXACT_PAID_LOCKED_FACTS_PG_ROW_ABI_AND_LOADER_REQUIREMENTS_V1",
		"EXACT_PAID_LOCKED_FACTS_PG_ROW_ABI_LOADER_REQUIREMENTS_SHA256=1a7139eb08ba294e4f35e044d054c110d55e8826a60f807fcb4ba170d314704d",
		"EXACT_PAID_LOCKED_FACTS_SQL_ROW_ABI=UNASSIGNED",
		"EXACT_PAID_EXPORTED_SURFACE=GENERIC_ASSEMBLY_WORKFLOW_PLUS_RECEIPT_V1",
		"EXACT_PAID_EXPORTED_SURFACE_SHA256=ffe0d062a1ea19011c6f8d7d130f665cd20b863b099ffc09389dfcb4f108f11f",
		"EXACT_PAID_RAW_ACTIVATION_GUARD=WHOLE_REPOSITORY_NONTEST_V1",
		"EXACT_PAID_SQL_SOURCE=UNASSIGNED",
		"EncodeLegacyV28PaidFundingFactV1",
		"W2CPAY_LEGACY_V28_PAYMENT_PAID_PAYLOAD_FUNDING_FACT_V1\\x00",
		"8d7dc3f697286569f003f5c6d344d6c22eaec065c986f226c3fac18a50f72fc2",
		"apply_or_resolve_v28_exact_paid_v1(",
		"claimed_business_root text",
		"claimed_effect_id text",
		"one `clock_timestamp()` value",
		"W2CPAY_V28_EXACT_PAID_PROTECTED_INVOICE_LOCATOR_V1\\x00",
		"W2CPAY_V28_EXACT_PAID_PROTECTED_EFFECT_ENVELOPE_V1\\x00",
		"EffectPayloadV2.TargetAggregateID",
		"w2cpay.finality-anchor-witness-v28-exact-paid-receipt.v1",
		"ExactPaidReceiptFieldsV1",
		"protected_consumer_outbox_payload_sha256",
		"ce3f93aca7fff1dcec420542d4a451db754351130f856d2dfc781768176e882e",
		"EncodeLegacyV28ExactPaidAllocationV1",
		"7e64ed011b5d123b9a8bb045f2a5d2a9d654fe45375780e426167e4d9df20516",
		"EncodeV28ExactPaidInvoicePairV1",
		"W2CPAY_V28_EXACT_PAID_INVOICE_BEFORE_V1\\x00",
		"W2CPAY_V28_EXACT_PAID_INVOICE_PAID_V1\\x00",
		"60352de5174450ba6c8945191313b07b092136740ae77f13f0d8f481a5c600e8",
		"716489efd44be46740fd7610b6ef5389d7a9f92a14e178abab6389dbe84b392a",
		"EncodeV28ExactPaidHistorySetV1",
		"W2CPAY_V28_EXACT_PAID_HISTORY_ROW_V1\\x00",
		"5cc44264881470b6058e0fed7e21895e8e3f041bdfaed5b3441a205d5d68db0a",
		"bf168ba692c5e67825401f526cac8d24c0eba7383f4be6560547e27acbcf0450",
		"881373716ccb5e8d51fc8ee19044911f5ecf7864ea470d45e57c5e69d7e3c5b4",
		"EncodeV28ExactPaidOutboxSetV1",
		"W2CPAY_V28_EXACT_PAID_OUTBOX_ROW_V1\\x00",
		"a6ad11cfed0678addeefa19e3814a1870c39c2cef6b1e90843743e46fdb11b2b",
		"67028fb652d547cb8bd04b7ea4ddaedd33d727bdd26121011dd18476f9518e82",
		"5bf1b06f42be0c87ad20c886eaaede393c93c667619efcd5285909660db28231",
		"c6430aed714a7d43443389a5b1dfbfc1b33ef6bae11a65e52e77bd15496903c2",
		"89c913ca27f1148ce91128e941c9789c07865e171a840b66e6aa12620330914a",
		"c34cb02e78330128d15218e1b3977d0cb59d2acc845a4ef1734d7c20877aee3f",
		"EncodeV28ExactPaidHoldCreationV1",
		"W2CPAY_V28_EXACT_PAID_HOLD_PENDING_CREATION_V1\\x00",
		"2047eb9ccb2b41fdeb88f65fce14f35be1e7464596c4117c32408ebbcb668fc2",
		"does not contain a digest of the final ACK row",
		"DETECTED` plus its history and outbox generation",
		"CONFIRMING` plus its history and outbox generation",
		"PAID/EXACT` plus its history and the one `payment.paid` generation",
		"the facade has no implementation",
		"RELEASE_SCHEMA_MAX=54",
		"H1_STATUS=OPEN",
	} {
		if !strings.Contains(contract, required) {
			t.Fatalf("exact-paid payload/writer ABI lost %q", required)
		}
	}

	generationPlan, err := os.ReadFile(filepath.Join(root, "internal", "finalityanchorwitnessconsumptionassemblyv2", "exact_paid_generation_plan.go"))
	if err != nil {
		t.Fatal(err)
	}
	planSource := string(generationPlan)
	for _, required := range []string{
		"func buildV28ExactPaidGenerationPlanV1",
		"schema56projection.EncodeV28ExactPaidInvoicePairV1",
		"schema56projection.EncodeLegacyV28ExactPaidAllocationV1",
		"schema56projection.EncodeV28ExactPaidHistorySetV1",
		"schema56projection.EncodeV28ExactPaidOutboxSetV1",
		"schema56projection.EncodeV28ExactPaidHoldCreationV1",
		"NewExactPaidReceiptV1",
		"protected-consumer-outbox-ack",
		"force-deferred-constraints",
	} {
		if !strings.Contains(planSource, required) {
			t.Fatalf("exact-paid pure generation plan drifted: %q", required)
		}
	}
	for _, forbidden := range []string{
		"func BuildV28ExactPaidGenerationPlanV1", "database/sql", "pgx", ".Exec(", ".Query(",
		"\"SELECT ", "\"INSERT ", "\"UPDATE ", "\"DELETE ", "\"CREATE ", "\"ALTER ", "\"DROP ",
	} {
		if strings.Contains(planSource, forbidden) {
			t.Fatalf("pure generation plan acquired database or exported authority: %q", forbidden)
		}
	}

	effectLocator, err := os.ReadFile(filepath.Join(root, "internal", "finalityanchorwitnessconsumptionassemblyv2", "exact_paid_effect_locator.go"))
	if err != nil {
		t.Fatal(err)
	}
	effectLocatorSource := string(effectLocator)
	for _, required := range []string{
		"exactPaidProtectedInvoiceLocatorDomainV1 = \"W2CPAY_V28_EXACT_PAID_PROTECTED_INVOICE_LOCATOR_V1\\x00\"",
		"type exactPaidProtectedInvoiceLocatorFieldsV1 struct",
		"func newExactPaidProtectedInvoiceLocatorV1",
		"func parseCanonicalExactPaidProtectedInvoiceLocatorV1",
		"func exactPaidProtectedInvoiceLocatorCarrierApprovalV1",
		"return errExactPaidProtectedInvoiceLocatorCarrierV1",
		"generic-workflow-target-and-version-fields-never-substitute-for-this-locator",
	} {
		if !strings.Contains(effectLocatorSource, required) {
			t.Fatalf("exact-paid protected Invoice locator drifted: %q", required)
		}
	}
	for _, forbidden := range []string{
		"func NewExactPaidProtectedInvoiceLocator", "func ParseCanonicalExactPaidProtectedInvoiceLocator",
		"type ExactPaidProtectedInvoiceLocator", "database/sql", "pgx", ".Exec(", ".Query(", ".Begin(", ".Commit(", ".Rollback(",
		"\"SELECT ", "\"INSERT ", "\"UPDATE ", "\"DELETE ", "\"CREATE ", "\"ALTER ", "\"DROP ",
	} {
		if strings.Contains(effectLocatorSource, forbidden) {
			t.Fatalf("protected Invoice locator acquired carrier or SQL authority: %q", forbidden)
		}
	}

	effectEnvelope, err := os.ReadFile(filepath.Join(root, "internal", "finalityanchorwitnessconsumptionassemblyv2", "exact_paid_effect_envelope.go"))
	if err != nil {
		t.Fatal(err)
	}
	effectEnvelopeSource := string(effectEnvelope)
	for _, required := range []string{
		"exactPaidProtectedEffectEnvelopeDomainV1 = \"W2CPAY_V28_EXACT_PAID_PROTECTED_EFFECT_ENVELOPE_V1\\x00\"",
		"type exactPaidProtectedEffectEnvelopeV1 struct",
		"func newExactPaidProtectedEffectEnvelopeV1",
		"func parseCanonicalExactPaidProtectedEffectEnvelopeV1",
		"effectFields.IntentID != locatorFields.IntentID",
		"workflow.ParseCanonicalEffectPayloadV2(effectRaw)",
		"parseCanonicalExactPaidProtectedInvoiceLocatorV1(locatorRaw)",
		"enter a production source",
	} {
		if !strings.Contains(effectEnvelopeSource, required) {
			t.Fatalf("exact-paid protected effect envelope drifted: %q", required)
		}
	}
	for _, forbidden := range []string{
		"func NewExactPaidProtectedEffectEnvelope", "func ParseCanonicalExactPaidProtectedEffectEnvelope",
		"type ExactPaidProtectedEffectEnvelope", "database/sql", "pgx", ".Exec(", ".Query(", ".Begin(", ".Commit(", ".Rollback(",
		"\"SELECT ", "\"INSERT ", "\"UPDATE ", "\"DELETE ", "\"CREATE ", "\"ALTER ", "\"DROP ",
	} {
		if strings.Contains(effectEnvelopeSource, forbidden) {
			t.Fatalf("protected effect envelope acquired carrier or SQL authority: %q", forbidden)
		}
	}

	carrierRequirements, err := os.ReadFile(filepath.Join(root, "internal", "finalityanchorwitnessconsumptionassemblyv2", "exact_paid_effect_envelope_carrier_requirements.go"))
	if err != nil {
		t.Fatal(err)
	}
	carrierRequirementsSource := string(carrierRequirements)
	for _, required := range []string{
		"exactPaidProtectedEffectEnvelopeCarrierRequirementsDomainV1",
		"exactPaidProtectedEffectEnvelopeCarrierRequirementInventoryV1",
		"exactPaidProtectedEffectEnvelopeCarrierRefusalInventoryV1",
		"exactPaidProtectedEffectEnvelopeCarrierRequirementsSHA256V1",
		"exactPaidProtectedEffectEnvelopeCarrierApprovalV1",
		"return errExactPaidProtectedEffectEnvelopeCarrierUnassignedV1",
		"fresh-and-replay-paths-read-the-same-immutable-carrier-bytes",
		"stored-consumption-outcome-covers-the-exact-outbox-raw-and-sha256",
		"consumed-fence-covers-the-exact-stored-consumption-outcome-sha256",
	} {
		if !strings.Contains(carrierRequirementsSource, required) {
			t.Fatalf("exact-paid durable carrier requirements drifted: %q", required)
		}
	}
	for _, forbidden := range []string{
		"func ExactPaid", "type ExactPaid", "database/sql", "pgx", ".Exec(", ".Query(", ".Begin(", ".Commit(", ".Rollback(",
		"time.Now(", "uuid.New", "NewUUID", "func(context.Context", "\"SELECT ", "\"INSERT ", "\"UPDATE ", "\"DELETE ", "\"CREATE ", "\"ALTER ", "\"DROP ",
	} {
		if strings.Contains(carrierRequirementsSource, forbidden) {
			t.Fatalf("durable carrier requirements acquired SQL, clock, callback or exported authority: %q", forbidden)
		}
	}

	sealedAuthority, err := os.ReadFile(filepath.Join(root, "internal", "finalityanchorwitnessconsumptionassemblyv2", "exact_paid_sealed_authority.go"))
	if err != nil {
		t.Fatal(err)
	}
	sealedAuthoritySource := string(sealedAuthority)
	for _, required := range []string{
		"func validateV28ExactPaidFreshSealedEffectInvoiceTraceV1",
		"func mapV28ExactPaidSealedEffectInvoiceV1",
		"anchor.Handle.FieldsV2()",
		"anchor.Stored.FieldsV2()",
		"anchor.Stored.OutboxPayloadCopyV2()",
		"anchor.Stored.RecordV2()",
		"anchor.Consumed.FieldsV2()",
		"anchor.Consumed.SHA256V2()",
		"parseCanonicalExactPaidProtectedEffectEnvelopeV1(outboxRaw)",
		"envelope.effectPayloadV1()",
		"envelope.locatorV1()",
		"stored.OutboxPayloadSHA256 != envelopeSHA",
		"locatorFields.InvoiceID != business.InvoiceBefore.ID",
		"locatorFields.ExpectedInvoiceVersion != business.InvoiceBefore.InvoiceVersion",
		"validateV28ExactPaidFreshLockedFactsTraceV1(trace, fields)",
		"sameExactPaidGenerationFactsV1(fields)",
	} {
		if !strings.Contains(sealedAuthoritySource, required) {
			t.Fatalf("exact-paid sealed authority mapper drifted: %q", required)
		}
	}
	for _, forbidden := range []string{
		"func MapV28", "type ExactPaidSealed", "database/sql", "pgx", ".Exec(", ".Query(", ".Begin(", ".Commit(", ".Rollback(",
		"\"SELECT ", "\"INSERT ", "\"UPDATE ", "\"DELETE ", "\"CREATE ", "\"ALTER ", "\"DROP ",
	} {
		if strings.Contains(sealedAuthoritySource, forbidden) {
			t.Fatalf("sealed authority mapper acquired SQL or exported authority: %q", forbidden)
		}
	}

	replayConformance, err := os.ReadFile(filepath.Join(root, "internal", "finalityanchorwitnessconsumptionassemblyv2", "exact_paid_replay_conformance.go"))
	if err != nil {
		t.Fatal(err)
	}
	replayConformanceSource := string(replayConformance)
	for _, required := range []string{
		"func validateV28ExactPaidReplayV1",
		"type exactPaidReplayObservationV1 struct",
		"type exactPaidReplayAcknowledgementV1 struct",
		"type exactPaidReplayResultV1 struct",
		"len(observed.Receipts) != 1",
		"mapV28ExactPaidSealedEffectInvoiceV1(business, anchor)",
		"expected.InvoiceBeforeSHA256 = receiptFields.InvoiceBeforeSHA256",
		"ack.OutboxID != receiptFields.ProtectedConsumerOutboxID",
		"ack.EffectID != receiptFields.EffectID",
		"ack.ReceiptSHA256",
		"value.commitRequired",
		"len(value.writeOrder) != 0",
	} {
		if !strings.Contains(replayConformanceSource, required) {
			t.Fatalf("exact-paid replay conformance drifted: %q", required)
		}
	}
	for _, forbidden := range []string{
		"func ValidateV28", "type ExactPaidReplay", "database/sql", "pgx", ".Exec(", ".Query(", ".Begin(", ".Commit(", ".Rollback(",
		"time.Now(", "uuid.New", "NewUUID", "func(context.Context", "\"SELECT ", "\"INSERT ", "\"UPDATE ", "\"DELETE ", "\"CREATE ", "\"ALTER ", "\"DROP ",
	} {
		if strings.Contains(replayConformanceSource, forbidden) {
			t.Fatalf("exact-paid replay acquired SQL, clock, callback or exported authority: %q", forbidden)
		}
	}

	lockedTrace, err := os.ReadFile(filepath.Join(root, "internal", "finalityanchorwitnessconsumptionassemblyv2", "exact_paid_locked_facts_trace.go"))
	if err != nil {
		t.Fatal(err)
	}
	lockedTraceSource := string(lockedTrace)
	for _, required := range []string{
		"func validateV28ExactPaidFreshLockedFactsTraceV1",
		"exactPaidLockedStepCandidateV1",
		"exactPaidLockedStepAuthorityV1",
		"exactPaidLockedStepEffectsV1",
		"buildV28ExactPaidGenerationPlanV1(fields)",
	} {
		if !strings.Contains(lockedTraceSource, required) {
			t.Fatalf("exact-paid locked-facts trace drifted: %q", required)
		}
	}
	for _, forbidden := range []string{
		"func ValidateV28", "type ExactPaidLocked", "database/sql", "pgx", ".Exec(", ".Query(", ".Begin(", ".Commit(", ".Rollback(",
		"\"SELECT ", "\"INSERT ", "\"UPDATE ", "\"DELETE ", "\"CREATE ", "\"ALTER ", "\"DROP ", "FOR UPDATE", "FOR SHARE",
	} {
		if strings.Contains(lockedTraceSource, forbidden) {
			t.Fatalf("locked-facts trace acquired SQL or exported authority: %q", forbidden)
		}
	}

	replayLockedTrace, err := os.ReadFile(filepath.Join(root, "internal", "finalityanchorwitnessconsumptionassemblyv2", "exact_paid_replay_locked_facts_trace.go"))
	if err != nil {
		t.Fatal(err)
	}
	replayLockedTraceSource := string(replayLockedTrace)
	for _, required := range []string{
		"func validateV28ExactPaidReplayLockedFactsTraceV1",
		"validateV28ExactPaidReplayMaterialV1(anchor, observed)",
		"exactPaidLockedFactOrderV1",
		"allocation:",
		"history:",
		"outbox:",
		"hold:",
		"receipt-effect:",
		"ack-outbox:",
	} {
		if !strings.Contains(replayLockedTraceSource, required) {
			t.Fatalf("exact-paid replay locked-facts trace drifted: %q", required)
		}
	}
	for _, forbidden := range []string{
		"func ValidateV28", "type ExactPaidReplayLocked", "database/sql", "pgx", ".Exec(", ".Query(", ".Begin(", ".Commit(", ".Rollback(",
		"time.Now(", "uuid.New", "NewUUID", "func(context.Context", "\"SELECT ", "\"INSERT ", "\"UPDATE ", "\"DELETE ", "\"CREATE ", "\"ALTER ", "\"DROP ",
	} {
		if strings.Contains(replayLockedTraceSource, forbidden) {
			t.Fatalf("replay locked-facts trace acquired SQL, clock, callback or exported authority: %q", forbidden)
		}
	}

	rowABILoaderRequirements, err := os.ReadFile(filepath.Join(root, "internal", "finalityanchorwitnessconsumptionassemblyv2", "exact_paid_pg_row_abi_loader_requirements.go"))
	if err != nil {
		t.Fatal(err)
	}
	rowABILoaderRequirementsSource := string(rowABILoaderRequirements)
	for _, required := range []string{
		"exactPaidLockedFactsPGRowABILoaderRequirementsDomainV1",
		"exactPaidLockedFactsPGRowABILoaderRequirementInventoryV1",
		"exactPaidLockedFactsPGRowABILoaderRefusalInventoryV1",
		"exactPaidLockedFactsPGRowABILoaderRequirementsSHA256V1",
		"exactPaidLockedFactsPGRowABILoaderApprovalV1",
		"return errExactPaidLockedFactsPGRowABILoaderUnassignedV1",
		"one-pinned-current-primary-session-and-one-serializable-owner-transaction-cover-all-observations",
		"executor-returns-only-typed-raw-observations-never-decisions-digests-classifications-or-path-selection",
		"replay-path-generates-no-identity-clock-receipt-ack-or-business-write-plan",
	} {
		if !strings.Contains(rowABILoaderRequirementsSource, required) {
			t.Fatalf("exact-paid PostgreSQL row-ABI/loader requirements drifted: %q", required)
		}
	}
	for _, forbidden := range []string{
		"func ExactPaid", "type ExactPaid", "database/sql", "pgx", ".Exec(", ".Query(", ".Begin(", ".Commit(", ".Rollback(",
		"time.Now(", "uuid.New", "NewUUID", "func(context.Context", "\"SELECT ", "\"INSERT ", "\"UPDATE ", "\"DELETE ", "\"CREATE ", "\"ALTER ", "\"DROP ",
	} {
		if strings.Contains(rowABILoaderRequirementsSource, forbidden) {
			t.Fatalf("row-ABI/loader requirements acquired SQL, pgx, clock, callback or exported authority: %q", forbidden)
		}
	}

	legacyCodec, err := os.ReadFile(filepath.Join(root, "internal", "schema56projection", "legacy_payload.go"))
	if err != nil {
		t.Fatal(err)
	}

	holdCodec, err := os.ReadFile(filepath.Join(root, "internal", "schema56projection", "exact_paid_hold.go"))
	if err != nil {
		t.Fatal(err)
	}
	for _, required := range []string{
		"func EncodeV28ExactPaidHoldCreationV1",
		"exactPaidHoldCreationDomainV1 = \"W2CPAY_V28_EXACT_PAID_HOLD_PENDING_CREATION_V1\\x00\"",
		"fields.OwnerTime.Add(24 * time.Hour)",
		"writeField(&preimage, []byte(\"HOLD_PENDING\"))",
		"writeInt64Field(&preimage, 1)",
		"writeInt64Field(&preimage, fields.OwnerTime.UnixMicro())",
	} {
		if !strings.Contains(string(holdCodec), required) {
			t.Fatalf("exact-paid Hold creation codec drifted: %q", required)
		}
	}

	allocationCodec, err := os.ReadFile(filepath.Join(root, "internal", "schema56projection", "exact_paid_allocation.go"))
	if err != nil {
		t.Fatal(err)
	}
	for _, required := range []string{
		"func EncodeLegacyV28ExactPaidAllocationV1",
		"value.Network != \"TRON\"",
		"value.MatchContractVersion != 1",
		"value.MatchMethod != \"EXACT_AMOUNT\"",
		"!value.ConfirmedAt.Equal(value.CreatedAt)",
		"preimage := encodeAllocationRow(normalized)",
	} {
		if !strings.Contains(string(allocationCodec), required) {
			t.Fatalf("exact-paid Allocation codec drifted: %q", required)
		}
	}

	outboxCodec, err := os.ReadFile(filepath.Join(root, "internal", "schema56projection", "exact_paid_outbox.go"))
	if err != nil {
		t.Fatal(err)
	}
	for _, required := range []string{
		"func EncodeV28ExactPaidOutboxSetV1",
		"exactPaidOutboxRowDomainV1               = \"W2CPAY_V28_EXACT_PAID_OUTBOX_ROW_V1\\x00\"",
		"exactPaidDetectedOutboxPayloadDomainV1   = \"W2CPAY_V28_EXACT_PAID_DETECTED_PAYLOAD_V1\\x00\"",
		"exactPaidConfirmingOutboxPayloadDomainV1 = \"W2CPAY_V28_EXACT_PAID_CONFIRMING_PAYLOAD_V1\\x00\"",
		"EncodeLegacyV28PaidFundingFactV1",
		"EventType:      \"payment.detected\"",
		"EventType:      \"payment.confirming\"",
		"EventType:      \"payment.paid\"",
		"writeInt16Field(&preimage, 1)",
		"writeInt64Field(&preimage, fields.OwnerTime.UnixMicro())",
	} {
		if !strings.Contains(string(outboxCodec), required) {
			t.Fatalf("exact-paid Outbox codec drifted: %q", required)
		}
	}

	historyCodec, err := os.ReadFile(filepath.Join(root, "internal", "schema56projection", "exact_paid_history.go"))
	if err != nil {
		t.Fatal(err)
	}
	for _, required := range []string{
		"func EncodeV28ExactPaidHistorySetV1",
		"exactPaidHistoryRowDomainV1 = \"W2CPAY_V28_EXACT_PAID_HISTORY_ROW_V1\\x00\"",
		"fields.PredecessorStatus == \"EXPIRED\" || fields.TransactionFirstSeenAt.After(fields.InvoiceExpiresAt)",
		"ReasonCode:     \"V28_FINALIZED_EXACT_DETECTED\"",
		"ReasonCode:     \"V28_FINALIZED_EXACT_CONFIRMING\"",
		"ReasonCode:     \"V28_FINALIZED_EXACT_PAID\"",
		"writeNull(&preimage)",
		"writeInt64Field(&preimage, fields.OwnerTime.UnixMicro())",
	} {
		if !strings.Contains(string(historyCodec), required) {
			t.Fatalf("exact-paid History codec drifted: %q", required)
		}
	}

	invoiceCodec, err := os.ReadFile(filepath.Join(root, "internal", "schema56projection", "exact_paid_invoice.go"))
	if err != nil {
		t.Fatal(err)
	}
	for _, required := range []string{
		"func EncodeV28ExactPaidInvoicePairV1",
		"exactPaidInvoiceBeforeDomainV1 = \"W2CPAY_V28_EXACT_PAID_INVOICE_BEFORE_V1\\x00\"",
		"exactPaidInvoicePaidDomainV1   = \"W2CPAY_V28_EXACT_PAID_INVOICE_PAID_V1\\x00\"",
		"paid.InvoiceVersion != before.InvoiceVersion+3",
		"!paid.DetectedAt.Value.Equal(paid.PaidAt.Value)",
		"!paid.PaidAt.Value.Equal(paid.UpdatedAt)",
		"sameExactPaidInvoiceIdentity(before, paid)",
	} {
		if !strings.Contains(string(invoiceCodec), required) {
			t.Fatalf("exact-paid Invoice codec drifted: %q", required)
		}
	}
	codec := string(legacyCodec)
	for _, required := range []string{
		"legacyV28PaidFundingDomainV1  = \"W2CPAY_LEGACY_V28_PAYMENT_PAID_PAYLOAD_FUNDING_FACT_V1\\x00\"",
		"func EncodeLegacyV28PaidFundingFactV1",
		"writeField(&preimage, []byte(\"PAID\"))",
		"writeField(&preimage, []byte(\"EXACT\"))",
		"writeInt64Field(&preimage, value.PaidAt.UnixMicro())",
	} {
		if !strings.Contains(codec, required) {
			t.Fatalf("exact-paid code-owned codec drifted: %q", required)
		}
	}

	for _, rootName := range []string{"cmd", "migrations"} {
		productionRoot := filepath.Join(root, rootName)
		err = filepath.WalkDir(productionRoot, func(path string, entry os.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if entry.IsDir() || strings.HasSuffix(path, "_test.go") ||
				(!strings.HasSuffix(path, ".go") && !strings.HasSuffix(path, ".sql")) {
				return nil
			}
			relative, relativeErr := filepath.Rel(root, path)
			if relativeErr != nil {
				return relativeErr
			}
			if approvedExactPaidProductionPathV1(relative) {
				return nil
			}
			raw, readErr := os.ReadFile(path)
			if readErr != nil {
				return readErr
			}
			for _, forbidden := range []string{
				"apply_or_resolve_v28_exact_paid_v1",
				"W2CPAY_LEGACY_V28_PAYMENT_PAID_PAYLOAD_FUNDING_FACT_V1",
				"W2CPAY_V28_EXACT_PAID_HISTORY_ROW_V1",
				"W2CPAY_V28_EXACT_PAID_OUTBOX_ROW_V1",
				"W2CPAY_V28_EXACT_PAID_HOLD_PENDING_CREATION_V1",
				"buildV28ExactPaidGenerationPlanV1",
			} {
				if strings.Contains(string(raw), forbidden) {
					t.Fatalf("unimplemented exact-paid ABI escaped into production: marker=%s path=%s", forbidden, path)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}

func TestApprovedProductionActivationTopologyHasNoExecutableProductionAuthorityV2(t *testing.T) {
	root := assemblyRepositoryRootV2(t)
	for _, path := range []string{filepath.Join(root, "cmd", "finality-authority-coordinator")} {
		if _, err := os.Stat(path); err == nil || !os.IsNotExist(err) {
			t.Fatalf("architecture-only topology acquired executable authority: %s err=%v", path, err)
		}
	}

	for _, rootName := range []string{"cmd", "migrations"} {
		productionRoot := filepath.Join(root, rootName)
		err := filepath.WalkDir(productionRoot, func(path string, entry os.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if entry.IsDir() || strings.HasSuffix(path, "_test.go") ||
				(!strings.HasSuffix(path, ".go") && !strings.HasSuffix(path, ".sql")) {
				return nil
			}
			relative, relativeErr := filepath.Rel(root, path)
			if relativeErr != nil {
				return relativeErr
			}
			if approvedExactPaidProductionPathV1(relative) {
				return nil
			}
			raw, readErr := os.ReadFile(path)
			if readErr != nil {
				return readErr
			}
			for _, forbidden := range []string{
				"finalityanchorwitnessconsumptionassemblyv2",
				"finalityanchorwitnessadmissionpgv2",
				"finalityanchorwitnessdispatchfencepgv2",
				"finalityanchorwitnessworkflowauthoritypgv2",
				"w2cpay_finality_anchor_witness_admission_pg_v2",
				"w2cpay_finality_anchor_witness_dispatch_fence_pg_v2",
				"w2cpay_finality_anchor_witness_workflow_authority_pg_v2",
			} {
				if strings.Contains(string(raw), forbidden) {
					t.Fatalf("architecture-only topology escaped into production: marker=%s path=%s", forbidden, path)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}

func assemblyRepositoryRootV2(t *testing.T) string {
	t.Helper()
	_, current, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("production activation contract source unavailable")
	}
	return filepath.Clean(filepath.Join(filepath.Dir(current), "..", ".."))
}
