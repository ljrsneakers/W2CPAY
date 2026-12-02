package finalityanchorwitnessconsumptionassemblyv2

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

const exactPaidRetainedPrefixIntegrationCandidateA18V1 = "A18_TEST_ONLY_A11_A16_A12_A15_SINGLE_SERIALIZABLE_PREFIX_V1"

func exactPaidFunctionSourceCandidateA18V1(t *testing.T, path, name string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	marker := "func " + name + "("
	start := strings.Index(string(raw), marker)
	if start < 0 {
		t.Fatalf("candidate A18 helper %s is absent from %s", name, path)
	}
	remainder := string(raw)[start:]
	if end := strings.Index(remainder[len(marker):], "\nfunc "); end >= 0 {
		return remainder[:len(marker)+end]
	}
	return remainder
}

func exactPaidAssertOrderedAnchorsCandidateA18V1(t *testing.T, source string, anchors ...string) {
	t.Helper()
	previous := -1
	for _, anchor := range anchors {
		position := strings.Index(source, anchor)
		if position < 0 {
			t.Fatalf("candidate A18 source lost %q", anchor)
		}
		if position <= previous {
			t.Fatalf("candidate A18 source moved %q out of the frozen order", anchor)
		}
		previous = position
	}
}

func TestExactPaidRetainedPrefixIntegrationCandidateA18SourceOrderV1(t *testing.T) {
	if exactPaidRetainedPrefixIntegrationCandidateA18V1 != "A18_TEST_ONLY_A11_A16_A12_A15_SINGLE_SERIALIZABLE_PREFIX_V1" {
		t.Fatal("candidate A18 identity drifted")
	}
	root := assemblyRepositoryRootV2(t)
	a11Path := filepath.Join(root, "internal", "finalityanchorwitnessconsumptionassemblyv2", "exact_paid_wallet_compliance_store_merchant_pg_raw_abi_candidate_a11_test.go")
	head := exactPaidFunctionSourceCandidateA18V1(t, a11Path, "exactPaidAcquireA11WalletCompliancePrefixV1")
	exactPaidAssertOrderedAnchorsCandidateA18V1(t, head,
		"exactPaidWalletRawQueryCandidateA11V1",
		"exactPaidWalletComplianceRawQueryCandidateA11V1",
		"exactPaidValidateA11WalletComplianceBindingsV1",
	)
	tail := exactPaidFunctionSourceCandidateA18V1(t, a11Path, "exactPaidAcquireA11StoreMerchantSuffixV1")
	exactPaidAssertOrderedAnchorsCandidateA18V1(t, tail,
		"exactPaidStoreRawQueryCandidateA11V1",
		"exactPaidMerchantRawQueryCandidateA11V1",
		"exactPaidValidateA11StoreMerchantBindingsV1",
	)
	integrated := exactPaidFunctionSourceCandidateA18V1(t, a11Path, "exactPaidAcquireA11RetainedPrefixV1")
	exactPaidAssertOrderedAnchorsCandidateA18V1(t, integrated,
		"exactPaidAcquireA11WalletCompliancePrefixV1",
		"exactPaidStoreWalletRawQueryCandidateA16V1",
		"exactPaidValidateA16StoreWalletBindingV1",
		"exactPaidAcquireA11StoreMerchantSuffixV1",
	)
	if strings.Count(integrated, "exactPaidStoreWalletRawQueryCandidateA16V1") != 1 {
		t.Fatal("candidate A18 must acquire the StoreWallet mapping exactly once")
	}
	if got := exactPaidRawQueryDigestCandidateA11V1("WALLET", exactPaidWalletRawQueryCandidateA11V1); got != "9f4859b6214a8da6ff90fbdf4fb8d7d1222a13bce649cdaf6ad15e37b2ab30e4" {
		t.Fatalf("candidate A18 changed the frozen A11 Wallet query: %s", got)
	}
	if got := exactPaidRawQueryDigestCandidateA16V1(exactPaidStoreWalletRawQueryCandidateA16V1); got != "7c3039023cbb569b23acbd8a7f71ead1e74c2a9a498411c009e280cd695130f5" {
		t.Fatalf("candidate A18 changed the frozen A16 StoreWallet query: %s", got)
	}

	chain := []struct {
		file   string
		helper string
		prior  string
	}{
		{"exact_paid_payment_intent_invoice_pg_raw_abi_candidate_a12_test.go", "exactPaidAcquireA12RetainedPrefixV1", "exactPaidAcquireA11RetainedPrefixV1"},
		{"exact_paid_reservation_suffix_policy_pg_raw_abi_candidate_a13_test.go", "exactPaidAcquireA13RetainedPrefixV1", "exactPaidAcquireA12RetainedPrefixV1"},
		{"exact_paid_existing_allocations_pg_raw_abi_candidate_a14_test.go", "exactPaidAcquireA14RetainedPrefixV1", "exactPaidAcquireA13RetainedPrefixV1"},
		{"exact_paid_effect_suffix_pg_raw_abi_candidate_a15_test.go", "exactPaidAcquireA15RetainedPrefixV1", "exactPaidAcquireA14RetainedPrefixV1"},
	}
	for _, link := range chain {
		source := exactPaidFunctionSourceCandidateA18V1(t, filepath.Join(root, "internal", "finalityanchorwitnessconsumptionassemblyv2", link.file), link.helper)
		if strings.Count(source, link.prior) != 1 {
			t.Fatalf("candidate A18 retained-prefix link %s -> %s is not exact", link.helper, link.prior)
		}
		if strings.Contains(source, "exactPaidStoreWalletRawQueryCandidateA16V1") {
			t.Fatalf("candidate A18 reacquires StoreWallet in %s", link.helper)
		}
	}
}

func exactPaidAssertA18StoreForUpdateAvailableV1(t *testing.T, ctx context.Context, dsn, storeID string) {
	t.Helper()
	connection, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close(context.Background())
	transaction, err := connection.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer transaction.Rollback(context.Background())
	if _, err = transaction.Exec(ctx, `SET LOCAL lock_timeout = '500ms'`); err != nil {
		t.Fatal(err)
	}
	if err = transaction.QueryRow(ctx, `SELECT id FROM merchant.stores WHERE id=$1 FOR UPDATE`, storeID).Scan(new(pgtype.UUID)); err != nil {
		t.Fatalf("candidate A18 locked Store before accepting StoreWallet: %v", err)
	}
}

func exactPaidAssertA18MappingNegativesBeforeStoreV1(t *testing.T, ctx context.Context, dsn string, connection *pgx.Conn, base exactPaidCandidateKeysA11V1) {
	t.Helper()
	const disposableStoreID = "f8180000-0000-7000-8000-000000000001"
	if _, err := connection.Exec(ctx, `INSERT INTO merchant.stores(
  id,merchant_id,store_no,name,domain,status,default_pricing_currency_id,
  matching_mode,invoice_ttl_seconds,late_payment_window_seconds,markup_bps,checkout_settings)
SELECT $1,merchant_id,'A18-DISPOSABLE','A18-DISPOSABLE','a18.invalid','ACTIVE',
  default_pricing_currency_id,matching_mode,invoice_ttl_seconds,
  late_payment_window_seconds,markup_bps,checkout_settings
FROM merchant.stores WHERE id=$2`, disposableStoreID, base.StoreID); err != nil {
		t.Fatal(err)
	}
	defer func() {
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, _ = connection.Exec(cleanupCtx, `DELETE FROM wallet.store_wallets WHERE store_id=$1 AND wallet_id=$2`, disposableStoreID, base.WalletID)
		_, _ = connection.Exec(cleanupCtx, `DELETE FROM merchant.stores WHERE id=$1`, disposableStoreID)
	}()
	keys := base
	keys.StoreID = disposableStoreID

	missing, err := connection.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.Serializable})
	if err != nil {
		t.Fatal(err)
	}
	missingClosed := false
	defer func() {
		if !missingClosed {
			_ = missing.Rollback(context.Background())
		}
	}()
	prefix := exactPaidAcquireA11WalletCompliancePrefixV1(t, ctx, missing, keys)
	_, err = scanExactPaidStoreWalletRawCandidateA16V1(missing.QueryRow(ctx, exactPaidStoreWalletRawQueryCandidateA16V1, keys.StoreID, keys.WalletID))
	if !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("candidate A18 missing StoreWallet did not fail before Store: %v", err)
	}
	if exactPaidUUIDTextCandidateA8V1(prefix.Wallet.ID) != keys.WalletID {
		t.Fatal("candidate A18 missing mapping lost the retained Wallet fact")
	}
	exactPaidAssertA18StoreForUpdateAvailableV1(t, ctx, dsn, keys.StoreID)
	if err = missing.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	missingClosed = true

	if _, err = connection.Exec(ctx, `INSERT INTO wallet.store_wallets(store_id,wallet_id,status) VALUES($1,$2,'DISABLED')`, keys.StoreID, keys.WalletID); err != nil {
		t.Fatal(err)
	}
	disabled, err := connection.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.Serializable})
	if err != nil {
		t.Fatal(err)
	}
	disabledClosed := false
	defer func() {
		if !disabledClosed {
			_ = disabled.Rollback(context.Background())
		}
	}()
	prefix = exactPaidAcquireA11WalletCompliancePrefixV1(t, ctx, disabled, keys)
	mapping, err := scanExactPaidStoreWalletRawCandidateA16V1(disabled.QueryRow(ctx, exactPaidStoreWalletRawQueryCandidateA16V1, keys.StoreID, keys.WalletID))
	if err != nil {
		t.Fatal(err)
	}
	if !errors.Is(exactPaidValidateA16StoreWalletBindingV1(keys, mapping), errExactPaidA16StoreWalletBindingV1) {
		t.Fatal("candidate A18 accepted a DISABLED StoreWallet before Store")
	}
	exactPaidAssertA18StoreForUpdateAvailableV1(t, ctx, dsn, keys.StoreID)
	if err = disabled.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	disabledClosed = true

	spliced := mapping
	spliced.StoreID = pgtype.UUID{}
	if !errors.Is(exactPaidValidateA16StoreWalletBindingV1(keys, spliced), errExactPaidA16StoreWalletBindingV1) {
		t.Fatal("candidate A18 accepted a spliced StoreWallet")
	}
}

func TestExactPaidRetainedPrefixIntegrationCandidateA18PG16V1(t *testing.T) {
	dsn := os.Getenv("W2CPAY_EXACT_PAID_RETAINED_PREFIX_INTEGRATION_A18_ADMIN_DSN")
	if dsn == "" {
		t.Skip("managed Schema54 PG16 retained-prefix A18 candidate DSN is not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	connection, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close(context.Background())
	keys := exactPaidPreReadCandidateKeysA13V1(t, ctx, connection)
	exactPaidAssertA18MappingNegativesBeforeStoreV1(t, ctx, dsn, connection, keys.A12.A11)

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
		t.Fatalf("candidate A18 is not current-primary SERIALIZABLE: recovery=%v isolation=%s", recovery, isolation)
	}

	prefix := exactPaidAcquireA15RetainedPrefixV1(t, ctx, transaction, keys)
	a11 := prefix.A14.A13.A12.A11
	if err = exactPaidValidateA16StoreWalletBindingV1(keys.A12.A11, a11.StoreWallet); err != nil {
		t.Fatal(err)
	}
	if a11.StoreWallet.StoreID.Bytes != a11.Store.ID.Bytes ||
		a11.StoreWallet.WalletID.Bytes != a11.Wallet.ID.Bytes ||
		len(prefix.A14.Allocations) != 0 || prefix.A14.Total.Sign() != 0 ||
		len(prefix.Attempts) != 0 || len(prefix.Deliveries) != 0 || len(prefix.Outbox) != 0 || len(prefix.Holds) != 0 {
		t.Fatal("candidate A18 did not retain the exact mapping through the complete empty SQL071 suffix")
	}
	exactPaidAssertA16MappingMutationBlockedV1(t, ctx, dsn, keys.A12.A11.StoreID, keys.A12.A11.WalletID, "UPDATE")
	exactPaidAssertA16MappingMutationBlockedV1(t, ctx, dsn, keys.A12.A11.StoreID, keys.A12.A11.WalletID, "DELETE")

	if err = transaction.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	closed = true
	var mappings, allocations, attempts, deliveries, paidOutbox, holds int
	if err = connection.QueryRow(ctx, `SELECT
  (SELECT count(*) FROM wallet.store_wallets WHERE store_id=$1 AND wallet_id=$2 AND status='ACTIVE'),
  (SELECT count(*) FROM payments.payment_allocations WHERE invoice_id=$3),
  (SELECT count(*) FROM webhook.delivery_attempts),
  (SELECT count(*) FROM webhook.deliveries),
  (SELECT count(*) FROM infra.outbox_events WHERE aggregate_id=$3 AND event_type='payment.paid'),
  (SELECT count(*) FROM fulfillment.holds WHERE invoice_id=$3)`, keys.A12.A11.StoreID, keys.A12.A11.WalletID, keys.A12.A11.InvoiceID).Scan(&mappings, &allocations, &attempts, &deliveries, &paidOutbox, &holds); err != nil {
		t.Fatal(err)
	}
	if mappings != 1 || allocations != 0 || attempts != 0 || deliveries != 0 || paidOutbox != 0 || holds != 0 {
		t.Fatalf("candidate A18 changed SQL071: mappings=%d allocations=%d attempts=%d deliveries=%d paid_outbox=%d holds=%d", mappings, allocations, attempts, deliveries, paidOutbox, holds)
	}
	t.Log("FINALITY_AUTHORITY_EXACT_PAID_RETAINED_PREFIX_INTEGRATION_A18_PG16_OK|1")
}

func TestExactPaidRetainedPrefixIntegrationCandidateA18RemainsTestOnlyV1(t *testing.T) {
	if !errors.Is(exactPaidLockedFactsPGRowABILoaderApprovalV1(), errExactPaidLockedFactsPGRowABILoaderUnassignedV1) ||
		!errors.Is(exactPaidOwnerDerivedEnvelopeSourceApprovalV1(), errExactPaidOwnerDerivedEnvelopeSourceUnassignedV1) ||
		!errors.Is(exactPaidProtectedEffectEnvelopeCarrierApprovalV1(), errExactPaidProtectedEffectEnvelopeCarrierUnassignedV1) ||
		!errors.Is(exactPaidOwnerOnlyProvisionerApprovalV1(), errExactPaidOwnerOnlyProvisionerUnassignedV1) ||
		!errors.Is(exactPaidSQLSourceApprovalV1(), errExactPaidSQLSourceUnassignedV1) {
		t.Fatal("test-only A18 retained-prefix integration changed a production approval")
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
				"exactPaidRetainedPrefixIntegrationCandidateA18V1",
				"W2CPAY_EXACT_PAID_RETAINED_PREFIX_INTEGRATION_A18_ADMIN_DSN",
			} {
				if strings.Contains(string(raw), forbidden) {
					t.Fatalf("test-only A18 acquired a production consumer: %s contains %s", path, forbidden)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}
