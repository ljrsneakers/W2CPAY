package finalityanchorwitnesscoordinatorpgv1

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestSchema57IntentReservationContinuesFrozenOwnerLockOrderV1(t *testing.T) {
	_, source, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot resolve coordinator package")
	}
	root := filepath.Clean(filepath.Join(filepath.Dir(source), "..", ".."))
	raw, err := os.ReadFile(filepath.Join(
		root, "internal", "finalityauthoritysql", "schema57_v28_exact_paid_intent_reservation_v1.sql",
	))
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	for _, required := range []string{
		"_lock_v28_exact_paid_intent_reservation_v1(",
		"._lock_v28_exact_paid_commerce_v1(",
		"FROM payments.payment_intents AS intent_state",
		"FOR UPDATE OF intent_state",
		"FROM payments.invoices AS invoice_state",
		"FOR UPDATE OF invoice_state",
		"FROM payments.invoice_amount_reservations AS reservation_state",
		"FOR UPDATE OF reservation_state",
		"FROM payments.store_amount_suffix_policies AS suffix_policy",
		"FOR SHARE OF suffix_policy",
		"intent_row.pricing_currency_id <> authority.pricing_currency_id",
		"invoice_row.asset <> authority.wallet_asset",
		"reservation_row.expected_amount_atomic <>",
		"invoice_row.expected_amount_atomic",
		"REVOKE ALL ON FUNCTION",
		"FROM PUBLIC;",
		"SECURITY DEFINER",
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("Schema57 intent-reservation source lost %q", required)
		}
	}
	for _, forbidden := range []string{
		"fiat_currency", "fiat_amount", "GRANT EXECUTE", "GRANT USAGE",
		"INSERT INTO", "UPDATE payments.", "DELETE FROM", "clock_timestamp",
		"statement_timestamp", "ON CONFLICT",
	} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("Schema57 intent-reservation source acquired forbidden surface %q", forbidden)
		}
	}
	position := -1
	for _, marker := range []string{
		"._lock_v28_exact_paid_commerce_v1(",
		"FROM payments.payment_intents AS intent_state",
		"FROM payments.invoices AS invoice_state",
		"FROM payments.invoice_amount_reservations AS reservation_state",
		"FROM payments.store_amount_suffix_policies AS suffix_policy",
	} {
		next := strings.Index(text, marker)
		if next <= position {
			t.Fatalf("Schema57 intent-reservation lock order drifted at %q", marker)
		}
		position = next
	}
}
