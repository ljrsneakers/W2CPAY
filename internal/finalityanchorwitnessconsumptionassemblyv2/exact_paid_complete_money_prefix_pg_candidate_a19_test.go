package finalityanchorwitnessconsumptionassemblyv2

import (
	"context"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

const exactPaidCompleteMoneyPrefixCandidateA19V1 = "A19_TEST_ONLY_A4_A15_COMPLETE_MONEY_PREFIX_V1"

type exactPaidCandidateKeysA19V1 struct {
	A13                   exactPaidCandidateKeysA13V1
	ChainAssetID          string
	ToAddressCanonicalHex string
	AmountAtomic          string
}

func exactPaidPreReadCandidateKeysA19V1(t *testing.T, ctx context.Context, connection *pgx.Conn) exactPaidCandidateKeysA19V1 {
	t.Helper()
	value := exactPaidCandidateKeysA19V1{A13: exactPaidPreReadCandidateKeysA13V1(t, ctx, connection)}
	if err := connection.QueryRow(ctx, `SELECT chain_asset_id::text FROM payments.invoices WHERE id=$1`, value.A13.A12.A11.InvoiceID).Scan(&value.ChainAssetID); err != nil {
		t.Fatalf("candidate A19 ChainAsset scalar pre-read failed: %v", err)
	}
	if err := connection.QueryRow(ctx, `SELECT encode(to_address_canonical,'hex'),amount_atomic::text FROM chain.blockchain_transactions WHERE id=$1`, value.A13.A12.A11.TransactionID).Scan(
		&value.ToAddressCanonicalHex, &value.AmountAtomic,
	); err != nil {
		t.Fatalf("candidate A19 legacy advisory scalar pre-read failed: %v", err)
	}
	if err := acquireExactPaidLegacyDiscoverySessionFencesCandidateA29V1(
		ctx, connection, value.ChainAssetID, value.ToAddressCanonicalHex, value.AmountAtomic,
	); err != nil {
		t.Fatalf("candidate A19 legacy compatibility session fence failed: %v", err)
	}
	if err := connection.QueryRow(ctx, `SELECT chain_asset_id::text,encode(to_address_canonical,'hex'),amount_atomic::text FROM chain.blockchain_transactions WHERE id=$1`, value.A13.A12.A11.TransactionID).Scan(
		&value.ChainAssetID, &value.ToAddressCanonicalHex, &value.AmountAtomic,
	); err != nil {
		t.Fatalf("candidate A19 post-fence locator refresh failed: %v", err)
	}
	return value
}

type exactPaidCompleteMoneyPrefixA19V1 struct {
	Asset             exactPaidChainAssetRawCandidateA4V1
	Transaction       exactPaidTransactionRawCandidateA5V1
	FinalityPolicy    exactPaidFinalityPolicyRawCandidateA5V1
	FinalityDecision  exactPaidFinalityDecisionRawCandidateA6V1
	ProviderGroups    []exactPaidProviderGroupRawCandidateA7V1
	Providers         []exactPaidProviderRawCandidateA7V1
	ProviderEndpoints []exactPaidProviderEndpointRawCandidateA7V1
	LegacyDiscovery   exactPaidLegacyDiscoveryRawCandidateA29ResultV1
	ObservationGroups []exactPaidProviderGroupRawCandidateA7V1
	ProviderManifests []exactPaidProviderManifestRawCandidateA9V1
	A15               exactPaidA15RetainedPrefixV1
}

var errExactPaidA19PrefixBindingV1 = errors.New("exact-paid A19 complete money prefix is incomplete or spliced")

func exactPaidValidateA19TopologyV1(
	asset exactPaidChainAssetRawCandidateA4V1,
	transaction exactPaidTransactionRawCandidateA5V1,
	policy exactPaidFinalityPolicyRawCandidateA5V1,
	decision exactPaidFinalityDecisionRawCandidateA6V1,
	groups []exactPaidProviderGroupRawCandidateA7V1,
	providers []exactPaidProviderRawCandidateA7V1,
	endpoints []exactPaidProviderEndpointRawCandidateA7V1,
) error {
	if !asset.ID.Valid || !transaction.ID.Valid || !transaction.ChainAssetID.Valid ||
		transaction.ChainAssetID.Bytes != asset.ID.Bytes || !policy.ChainAssetID.Valid ||
		policy.ChainAssetID.Bytes != asset.ID.Bytes || !transaction.FinalityDecisionID.Valid ||
		!decision.ID.Valid || transaction.FinalityDecisionID.Bytes != decision.ID.Bytes ||
		!decision.BlockchainTransactionID.Valid || decision.BlockchainTransactionID.Bytes != transaction.ID.Bytes ||
		decision.PolicyVersion != policy.PolicyVersion ||
		decision.RequiredIndependentGroups != policy.RequiredIndependentGroups ||
		len(groups) != 2 || len(providers) != 2 || len(endpoints) != 2 {
		return errExactPaidA19PrefixBindingV1
	}
	groupIDs := map[string]bool{}
	for _, group := range groups {
		if !group.ID.Valid || groupIDs[exactPaidUUIDTextCandidateA8V1(group.ID)] {
			return errExactPaidA19PrefixBindingV1
		}
		groupIDs[exactPaidUUIDTextCandidateA8V1(group.ID)] = true
	}
	providerIDs := map[string]bool{}
	for _, provider := range providers {
		if !provider.ID.Valid || !provider.ProviderGroupID.Valid ||
			!groupIDs[exactPaidUUIDTextCandidateA8V1(provider.ProviderGroupID)] ||
			providerIDs[exactPaidUUIDTextCandidateA8V1(provider.ID)] {
			return errExactPaidA19PrefixBindingV1
		}
		providerIDs[exactPaidUUIDTextCandidateA8V1(provider.ID)] = true
	}
	for _, endpoint := range endpoints {
		if !endpoint.ID.Valid || !endpoint.ProviderID.Valid ||
			!providerIDs[exactPaidUUIDTextCandidateA8V1(endpoint.ProviderID)] {
			return errExactPaidA19PrefixBindingV1
		}
	}
	return nil
}

func exactPaidValidateA19ObservationSetsV1(
	asset exactPaidChainAssetRawCandidateA4V1,
	a10 exactPaidA10RetainedPrefixV1,
	providerGroups []exactPaidProviderGroupRawCandidateA7V1,
	observationGroups []exactPaidProviderGroupRawCandidateA7V1,
	manifests []exactPaidProviderManifestRawCandidateA9V1,
) error {
	if len(providerGroups) != 2 || len(observationGroups) != 2 || len(manifests) != 2 ||
		!a10.ObservationA.ChainAssetID.Valid || a10.ObservationA.ChainAssetID.Bytes != asset.ID.Bytes ||
		!a10.ObservationB.ChainAssetID.Valid || a10.ObservationB.ChainAssetID.Bytes != asset.ID.Bytes {
		return errExactPaidA19PrefixBindingV1
	}
	wantGroups := map[string]bool{
		exactPaidUUIDTextCandidateA8V1(a10.ObservationA.ProviderGroupID): true,
		exactPaidUUIDTextCandidateA8V1(a10.ObservationB.ProviderGroupID): true,
	}
	wantManifests := map[string]string{
		exactPaidUUIDTextCandidateA8V1(a10.ObservationA.ProviderManifestID): exactPaidUUIDTextCandidateA8V1(a10.ObservationA.ProviderGroupID),
		exactPaidUUIDTextCandidateA8V1(a10.ObservationB.ProviderManifestID): exactPaidUUIDTextCandidateA8V1(a10.ObservationB.ProviderGroupID),
	}
	for index, group := range observationGroups {
		id := exactPaidUUIDTextCandidateA8V1(group.ID)
		if !group.ID.Valid || !wantGroups[id] ||
			!providerGroups[index].ID.Valid || providerGroups[index].ID.Bytes != group.ID.Bytes ||
			providerGroups[index].ConfigVersion != group.ConfigVersion {
			return errExactPaidA19PrefixBindingV1
		}
	}
	for _, manifest := range manifests {
		id := exactPaidUUIDTextCandidateA8V1(manifest.ID)
		if !manifest.ID.Valid || !manifest.ProviderGroupID.Valid ||
			wantManifests[id] != exactPaidUUIDTextCandidateA8V1(manifest.ProviderGroupID) {
			return errExactPaidA19PrefixBindingV1
		}
	}
	return nil
}

func exactPaidAcquireCompleteMoneyPrefixA19V1(t *testing.T, ctx context.Context, transaction pgx.Tx, keys exactPaidCandidateKeysA19V1) exactPaidCompleteMoneyPrefixA19V1 {
	t.Helper()
	asset, err := scanExactPaidChainAssetRawCandidateA4V1(transaction.QueryRow(ctx, exactPaidChainAssetRawQueryCandidateA4V1, keys.ChainAssetID))
	if err != nil || exactPaidUUIDTextCandidateA8V1(asset.ID) != keys.ChainAssetID {
		t.Fatalf("candidate A19 lost its first ChainAsset lock: value=%+v err=%v", asset, err)
	}
	transactionValue, err := scanExactPaidTransactionRawCandidateA5V1(transaction.QueryRow(ctx, exactPaidTransactionRawQueryCandidateA5V1, keys.A13.A12.A11.TransactionID))
	if err != nil {
		t.Fatal(err)
	}
	transactionAmountAtomic, err := exactPaidNumericTextProjectionCandidateA23V1(transactionValue.AmountAtomic)
	if err != nil {
		t.Fatal(err)
	}
	if exactPaidUUIDTextCandidateA8V1(transactionValue.ChainAssetID) != keys.ChainAssetID ||
		strings.ToLower(hex.EncodeToString(transactionValue.ToAddressCanonical)) != keys.ToAddressCanonicalHex ||
		transactionAmountAtomic != keys.AmountAtomic {
		t.Fatal("candidate A19 legacy advisory tuple changed before row lock")
	}
	policy, err := scanExactPaidFinalityPolicyRawCandidateA5V1(transaction.QueryRow(ctx, exactPaidFinalityPolicyRawQueryCandidateA5V1, asset.ID))
	if err != nil {
		t.Fatal(err)
	}
	decision, err := scanExactPaidFinalityDecisionRawCandidateA6V1(transaction.QueryRow(ctx, exactPaidFinalityDecisionRawQueryCandidateA6V1, transactionValue.FinalityDecisionID))
	if err != nil {
		t.Fatal(err)
	}
	decisionID := exactPaidUUIDTextCandidateA8V1(decision.ID)
	groups, err := exactPaidQueryA7GroupsV1(ctx, transaction, decisionID)
	if err != nil {
		t.Fatal(err)
	}
	providers, err := exactPaidQueryA7ProvidersV1(ctx, transaction, decisionID)
	if err != nil {
		t.Fatal(err)
	}
	endpoints, err := exactPaidQueryA7EndpointsV1(ctx, transaction, decisionID)
	if err != nil {
		t.Fatal(err)
	}
	if err = exactPaidValidateA19TopologyV1(asset, transactionValue, policy, decision, groups, providers, endpoints); err != nil {
		t.Fatal(err)
	}
	legacyDiscovery, err := scanExactPaidLegacyDiscoveryRawCandidateA29V1(transaction.QueryRow(
		ctx, exactPaidLegacyDiscoveryRawQueryCandidateA29V1,
		transactionValue.ID, transactionValue.TxID, transactionValue.EventIndex,
		transactionValue.DiscoveryEventFingerprintSHA256, transactionValue.ChainAssetID,
	))
	if err != nil || validateExactPaidLegacyDiscoveryRawCandidateA29V1(
		asset, transactionValue, groups, providers, endpoints, legacyDiscovery,
	) != nil {
		t.Fatalf("candidate A19 legacy V28 discovery authority is incomplete or spliced: value=%+v err=%v", legacyDiscovery, err)
	}

	provenance, err := scanExactPaidProvenanceRawCandidateA8V1(transaction.QueryRow(ctx, exactPaidProvenanceRawQueryCandidateA8V1, transactionValue.ID))
	if err != nil {
		t.Fatal(err)
	}
	aggregation, err := scanExactPaidAggregationRawCandidateA8V1(transaction.QueryRow(ctx, exactPaidAggregationRawQueryCandidateA8V1, provenance.AggregationID))
	if err != nil {
		t.Fatal(err)
	}
	promotion, err := scanExactPaidPromotionRawCandidateA8V1(transaction.QueryRow(ctx, exactPaidPromotionRawQueryCandidateA8V1, aggregation.ID))
	if err != nil || !provenance.BlockchainTransactionID.Valid || provenance.BlockchainTransactionID.Bytes != transactionValue.ID.Bytes ||
		!aggregation.ChainAssetID.Valid || aggregation.ChainAssetID.Bytes != asset.ID.Bytes ||
		provenance.AggregationID.Bytes != aggregation.ID.Bytes || promotion.AggregationID.Bytes != aggregation.ID.Bytes {
		t.Fatalf("candidate A19 retained A8 chain is incomplete or spliced: err=%v", err)
	}
	observationA, err := scanExactPaidObservationRawCandidateA9V1(transaction.QueryRow(ctx, exactPaidObservationARawQueryCandidateA9V1, aggregation.SourceAObservationID))
	if err != nil {
		t.Fatal(err)
	}
	observationB, err := scanExactPaidObservationRawCandidateA9V1(transaction.QueryRow(ctx, exactPaidObservationBRawQueryCandidateA9V1, aggregation.SourceBObservationID))
	if err != nil {
		t.Fatal(err)
	}
	groupIDs := []string{exactPaidUUIDTextCandidateA8V1(observationA.ProviderGroupID), exactPaidUUIDTextCandidateA8V1(observationB.ProviderGroupID)}
	manifestIDs := []string{exactPaidUUIDTextCandidateA8V1(observationA.ProviderManifestID), exactPaidUUIDTextCandidateA8V1(observationB.ProviderManifestID)}
	sort.Strings(groupIDs)
	sort.Strings(manifestIDs)
	observationGroups, err := exactPaidQueryA9ProviderGroupsV1(ctx, transaction, groupIDs[0], groupIDs[1])
	if err != nil {
		t.Fatal(err)
	}
	manifests, err := exactPaidQueryA9ProviderManifestsV1(ctx, transaction, manifestIDs[0], manifestIDs[1])
	if err != nil {
		t.Fatal(err)
	}
	a10 := exactPaidA10RetainedPrefixV1{
		Provenance: provenance, Aggregation: aggregation, Promotion: promotion,
		ObservationA: observationA, ObservationB: observationB,
		GroupIDs: groupIDs, ManifestIDs: manifestIDs,
	}
	if err = exactPaidValidateA19ObservationSetsV1(asset, a10, groups, observationGroups, manifests); err != nil {
		t.Fatal(err)
	}
	attestation, err := scanExactPaidActivationAttestationRawCandidateA10V1(transaction.QueryRow(ctx, exactPaidActivationAttestationRawQueryCandidateA10V1, provenance.ActivationAttestationID))
	if err != nil {
		t.Fatal(err)
	}
	request, err := scanExactPaidActivationRequestRawCandidateA10V1(transaction.QueryRow(ctx, exactPaidActivationRequestRawQueryCandidateA10V1, attestation.RequestID))
	if err != nil {
		t.Fatal(err)
	}
	if err = exactPaidValidateA10BindingsV1(a10, attestation, request); err != nil {
		t.Fatal(err)
	}

	a11Keys := keys.A13.A12.A11
	wallet, err := scanExactPaidWalletRawCandidateA11V1(transaction.QueryRow(ctx, exactPaidWalletRawQueryCandidateA11V1, a11Keys.WalletID))
	if err != nil {
		t.Fatal(err)
	}
	compliance, err := scanExactPaidWalletComplianceRawCandidateA11V1(transaction.QueryRow(ctx, exactPaidWalletComplianceRawQueryCandidateA11V1, wallet.ID))
	if err != nil {
		t.Fatal(err)
	}
	if err = exactPaidValidateA11WalletComplianceBindingsV1(a11Keys, wallet, compliance); err != nil {
		t.Fatal(err)
	}
	storeWallet, err := scanExactPaidStoreWalletRawCandidateA16V1(transaction.QueryRow(ctx, exactPaidStoreWalletRawQueryCandidateA16V1, a11Keys.StoreID, a11Keys.WalletID))
	if err != nil {
		t.Fatal(err)
	}
	if err = exactPaidValidateA16StoreWalletBindingV1(a11Keys, storeWallet); err != nil {
		t.Fatal(err)
	}
	storeMerchant := exactPaidAcquireA11StoreMerchantSuffixV1(t, ctx, transaction, a11Keys, wallet)
	a11 := exactPaidA11RetainedPrefixV1{
		A10: a10, Attestation: attestation, Request: request, Wallet: wallet,
		Compliance: compliance, StoreWallet: storeWallet,
		Store: storeMerchant.Store, Merchant: storeMerchant.Merchant,
	}

	a12Keys := keys.A13.A12
	intent, err := scanExactPaidPaymentIntentRawCandidateA12V1(transaction.QueryRow(ctx, exactPaidPaymentIntentRawQueryCandidateA12V1, a12Keys.PaymentIntentID))
	if err != nil {
		t.Fatal(err)
	}
	invoice, err := scanExactPaidInvoiceRawCandidateA12V1(transaction.QueryRow(ctx, exactPaidInvoiceRawQueryCandidateA12V1, a11Keys.InvoiceID))
	if err != nil {
		t.Fatal(err)
	}
	if err = exactPaidValidateA12BindingsV1(a12Keys, a11, intent, invoice); err != nil || invoice.ChainAssetID.Bytes != asset.ID.Bytes {
		t.Fatalf("candidate A19 retained A12 chain is incomplete or spliced: %v", err)
	}
	a12 := exactPaidA12RetainedPrefixV1{A11: a11, Intent: intent, Invoice: invoice}
	reservation, err := scanExactPaidReservationRawCandidateA13V1(transaction.QueryRow(ctx, exactPaidReservationRawQueryCandidateA13V1, keys.A13.ReservationID))
	if err != nil {
		t.Fatal(err)
	}
	suffixPolicy, err := scanExactPaidSuffixPolicyRawCandidateA13V1(transaction.QueryRow(ctx, exactPaidSuffixPolicyRawQueryCandidateA13V1, reservation.StoreID, reservation.ChainAssetID, reservation.SuffixConfigVersion))
	if err != nil {
		t.Fatal(err)
	}
	if err = exactPaidValidateA13BindingsV1(keys.A13, a12, reservation, suffixPolicy); err != nil {
		t.Fatal(err)
	}
	a13 := exactPaidA13RetainedPrefixV1{A12: a12, Reservation: reservation, Policy: suffixPolicy}
	allocationRows, err := transaction.Query(ctx, exactPaidExistingAllocationsRawQueryCandidateA14V1, invoice.ID)
	if err != nil {
		t.Fatal(err)
	}
	allocations, err := scanExactPaidAllocationSetRawCandidateA14V1(allocationRows)
	if err != nil {
		t.Fatal(err)
	}
	total, err := sumExactPaidAllocationSetAfterLockCandidateA14V1(allocations)
	if err != nil {
		t.Fatal(err)
	}
	a14 := exactPaidA14RetainedPrefixV1{A13: a13, Allocations: allocations, Total: total}

	attemptRows, err := transaction.Query(ctx, exactPaidActiveDeliveryAttemptsRawQueryCandidateA15V1, invoice.ID)
	if err != nil {
		t.Fatal(err)
	}
	attempts, err := scanExactPaidA15SetV1(attemptRows, scanExactPaidDeliveryAttemptRawCandidateA15V1)
	if err != nil {
		t.Fatal(err)
	}
	deliveryRows, err := transaction.Query(ctx, exactPaidDeliveriesRawQueryCandidateA15V1, invoice.ID)
	if err != nil {
		t.Fatal(err)
	}
	deliveries, err := scanExactPaidA15SetV1(deliveryRows, scanExactPaidDeliveryRawCandidateA15V1)
	if err != nil {
		t.Fatal(err)
	}
	outboxRows, err := transaction.Query(ctx, exactPaidUnpublishedOutboxRawQueryCandidateA15V1, invoice.ID)
	if err != nil {
		t.Fatal(err)
	}
	outbox, err := scanExactPaidA15SetV1(outboxRows, scanExactPaidOutboxRawCandidateA15V1)
	if err != nil {
		t.Fatal(err)
	}
	holdRows, err := transaction.Query(ctx, exactPaidFulfillmentHoldRawQueryCandidateA15V1, invoice.ID)
	if err != nil {
		t.Fatal(err)
	}
	holds, err := scanExactPaidA15SetV1(holdRows, scanExactPaidFulfillmentHoldRawCandidateA15V1)
	if err != nil {
		t.Fatal(err)
	}
	a15 := exactPaidA15RetainedPrefixV1{A14: a14, Attempts: attempts, Deliveries: deliveries, Outbox: outbox, Holds: holds}
	return exactPaidCompleteMoneyPrefixA19V1{
		Asset: asset, Transaction: transactionValue, FinalityPolicy: policy,
		FinalityDecision: decision, ProviderGroups: groups, Providers: providers,
		ProviderEndpoints: endpoints, LegacyDiscovery: legacyDiscovery, ObservationGroups: observationGroups,
		ProviderManifests: manifests, A15: a15,
	}
}

func TestExactPaidCompleteMoneyPrefixCandidateA19SourceOrderV1(t *testing.T) {
	if exactPaidCompleteMoneyPrefixCandidateA19V1 != "A19_TEST_ONLY_A4_A15_COMPLETE_MONEY_PREFIX_V1" {
		t.Fatal("candidate A19 identity drifted")
	}
	root := assemblyRepositoryRootV2(t)
	path := filepath.Join(root, "internal", "finalityanchorwitnessconsumptionassemblyv2", "exact_paid_complete_money_prefix_pg_candidate_a19_test.go")
	source := exactPaidFunctionSourceCandidateA18V1(t, path, "exactPaidAcquireCompleteMoneyPrefixA19V1")
	exactPaidAssertOrderedAnchorsCandidateA18V1(t, source,
		"exactPaidChainAssetRawQueryCandidateA4V1",
		"exactPaidTransactionRawQueryCandidateA5V1",
		"exactPaidFinalityPolicyRawQueryCandidateA5V1",
		"exactPaidFinalityDecisionRawQueryCandidateA6V1",
		"exactPaidQueryA7GroupsV1",
		"exactPaidQueryA7ProvidersV1",
		"exactPaidQueryA7EndpointsV1",
		"exactPaidLegacyDiscoveryRawQueryCandidateA29V1",
		"exactPaidProvenanceRawQueryCandidateA8V1",
		"exactPaidAggregationRawQueryCandidateA8V1",
		"exactPaidPromotionRawQueryCandidateA8V1",
		"exactPaidObservationARawQueryCandidateA9V1",
		"exactPaidObservationBRawQueryCandidateA9V1",
		"exactPaidQueryA9ProviderGroupsV1",
		"exactPaidQueryA9ProviderManifestsV1",
		"exactPaidActivationAttestationRawQueryCandidateA10V1",
		"exactPaidActivationRequestRawQueryCandidateA10V1",
		"exactPaidWalletRawQueryCandidateA11V1",
		"exactPaidWalletComplianceRawQueryCandidateA11V1",
		"exactPaidStoreWalletRawQueryCandidateA16V1",
		"exactPaidAcquireA11StoreMerchantSuffixV1",
		"exactPaidPaymentIntentRawQueryCandidateA12V1",
		"exactPaidInvoiceRawQueryCandidateA12V1",
		"exactPaidReservationRawQueryCandidateA13V1",
		"exactPaidSuffixPolicyRawQueryCandidateA13V1",
		"exactPaidExistingAllocationsRawQueryCandidateA14V1",
		"exactPaidActiveDeliveryAttemptsRawQueryCandidateA15V1",
		"exactPaidDeliveriesRawQueryCandidateA15V1",
		"exactPaidUnpublishedOutboxRawQueryCandidateA15V1",
		"exactPaidFulfillmentHoldRawQueryCandidateA15V1",
	)
	for _, forbidden := range []string{"clock_timestamp", "statement_timestamp", "buildV28ExactPaidGenerationPlanV1", ".Commit("} {
		if strings.Contains(source, forbidden) {
			t.Fatalf("candidate A19 complete money prefix contains forbidden mechanism %q", forbidden)
		}
	}
}

func TestExactPaidCompleteMoneyPrefixCandidateA19PG16V1(t *testing.T) {
	dsn := os.Getenv("W2CPAY_EXACT_PAID_COMPLETE_MONEY_PREFIX_A19_ADMIN_DSN")
	if dsn == "" {
		t.Skip("managed Schema54 PG16 complete-money-prefix A19 candidate DSN is not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	connection, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close(context.Background())
	keys := exactPaidPreReadCandidateKeysA19V1(t, ctx, connection)
	transaction, err := connection.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.Serializable})
	if err != nil {
		t.Fatal(err)
	}
	closed := false
	defer func() {
		if !closed {
			_ = transaction.Rollback(context.Background())
		}
	}()
	var recovery bool
	var isolation string
	if err = transaction.QueryRow(ctx, `SELECT pg_is_in_recovery(),current_setting('transaction_isolation')`).Scan(&recovery, &isolation); err != nil {
		t.Fatal(err)
	}
	if recovery || isolation != "serializable" {
		t.Fatalf("candidate A19 is not current-primary SERIALIZABLE: recovery=%v isolation=%s", recovery, isolation)
	}
	prefix := exactPaidAcquireCompleteMoneyPrefixA19V1(t, ctx, transaction, keys)
	if len(prefix.ProviderGroups) != 2 || len(prefix.Providers) != 2 || len(prefix.ProviderEndpoints) != 2 ||
		len(prefix.ObservationGroups) != 2 || len(prefix.ProviderManifests) != 2 ||
		len(prefix.A15.A14.Allocations) != 0 || prefix.A15.A14.Total.Sign() != 0 ||
		len(prefix.A15.Attempts) != 0 || len(prefix.A15.Deliveries) != 0 ||
		len(prefix.A15.Outbox) != 0 || len(prefix.A15.Holds) != 0 {
		t.Fatal("candidate A19 did not retain the complete exact SQL071 money graph")
	}
	exactPaidAssertA14PredicateLockV1(t, ctx, transaction)
	if err = transaction.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	closed = true
	var allocations, attempts, deliveries, paidOutbox, holds int
	if err = connection.QueryRow(ctx, `SELECT
  (SELECT count(*) FROM payments.payment_allocations WHERE invoice_id=$1),
  (SELECT count(*) FROM webhook.delivery_attempts),
  (SELECT count(*) FROM webhook.deliveries),
  (SELECT count(*) FROM infra.outbox_events WHERE aggregate_id=$1 AND event_type='payment.paid'),
  (SELECT count(*) FROM fulfillment.holds WHERE invoice_id=$1)`, keys.A13.A12.A11.InvoiceID).Scan(&allocations, &attempts, &deliveries, &paidOutbox, &holds); err != nil {
		t.Fatal(err)
	}
	if allocations != 0 || attempts != 0 || deliveries != 0 || paidOutbox != 0 || holds != 0 {
		t.Fatalf("candidate A19 changed SQL071: allocations=%d attempts=%d deliveries=%d paid_outbox=%d holds=%d", allocations, attempts, deliveries, paidOutbox, holds)
	}
	t.Log("FINALITY_AUTHORITY_EXACT_PAID_COMPLETE_MONEY_PREFIX_A19_PG16_OK|1")
}

func TestExactPaidCompleteMoneyPrefixCandidateA19RemainsTestOnlyV1(t *testing.T) {
	if !errors.Is(exactPaidLockedFactsPGRowABILoaderApprovalV1(), errExactPaidLockedFactsPGRowABILoaderUnassignedV1) ||
		!errors.Is(exactPaidOwnerDerivedEnvelopeSourceApprovalV1(), errExactPaidOwnerDerivedEnvelopeSourceUnassignedV1) ||
		!errors.Is(exactPaidProtectedEffectEnvelopeCarrierApprovalV1(), errExactPaidProtectedEffectEnvelopeCarrierUnassignedV1) ||
		!errors.Is(exactPaidOwnerOnlyProvisionerApprovalV1(), errExactPaidOwnerOnlyProvisionerUnassignedV1) ||
		!errors.Is(exactPaidSQLSourceApprovalV1(), errExactPaidSQLSourceUnassignedV1) {
		t.Fatal("test-only A19 complete money prefix changed a production approval")
	}
	root := assemblyRepositoryRootV2(t)
	for _, subtree := range []string{"cmd", "internal", "migrations"} {
		err := filepath.WalkDir(filepath.Join(root, subtree), func(path string, entry os.DirEntry, walkErr error) error {
			if walkErr != nil || entry.IsDir() || strings.HasSuffix(path, "_test.go") ||
				(!strings.HasSuffix(path, ".go") && !strings.HasSuffix(path, ".sql")) {
				return walkErr
			}
			raw, readErr := os.ReadFile(path)
			if readErr != nil {
				return readErr
			}
			for _, forbidden := range []string{
				"exactPaidCompleteMoneyPrefixCandidateA19V1",
				"W2CPAY_EXACT_PAID_COMPLETE_MONEY_PREFIX_A19_ADMIN_DSN",
			} {
				if strings.Contains(string(raw), forbidden) {
					t.Fatalf("test-only A19 acquired a production consumer: %s contains %s", path, forbidden)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}
