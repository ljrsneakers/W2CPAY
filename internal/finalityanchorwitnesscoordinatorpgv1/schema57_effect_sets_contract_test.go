package finalityanchorwitnesscoordinatorpgv1

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestSchema57EffectSetsContinueFrozenOwnerLockOrderV1(t *testing.T) {
	_, source, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot resolve coordinator package")
	}
	root := filepath.Clean(filepath.Join(filepath.Dir(source), "..", ".."))
	raw, err := os.ReadFile(filepath.Join(
		root, "internal", "finalityauthoritysql", "schema57_v28_exact_paid_effect_sets_v1.sql",
	))
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	for _, required := range []string{
		"_lock_v28_exact_paid_effect_sets_v1(",
		"._lock_v28_exact_paid_intent_reservation_v1(",
		"FROM payments.payment_allocations AS allocation_state",
		"FOR UPDATE OF allocation_state",
		"FROM payments.invoice_status_history AS history_state",
		"FOR UPDATE OF history_state",
		"FROM webhook.delivery_attempts AS attempt_state",
		"FOR UPDATE OF attempt_state",
		"FROM webhook.deliveries AS delivery_state",
		"FOR UPDATE OF delivery_state",
		"FROM infra.outbox_events AS outbox_state",
		"FOR UPDATE OF outbox_state",
		"FROM fulfillment.holds AS hold_state",
		"FOR UPDATE OF hold_state",
		".workflow_effect_receipts AS receipt_state",
		"FOR UPDATE OF receipt_state",
		".consumer_outbox_acks AS ack_state",
		"FOR UPDATE OF ack_state",
		"allocation_count <> 0",
		"delivery_count_value <> 0",
		"receipt_count <> 0",
		"ack_count <> 0",
		"REVOKE ALL ON FUNCTION",
		"FROM PUBLIC;",
		"SECURITY DEFINER",
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("Schema57 effect-set source lost %q", required)
		}
	}
	for _, forbidden := range []string{
		"GRANT EXECUTE", "GRANT USAGE", "INSERT INTO", "UPDATE payments.",
		"UPDATE webhook.", "UPDATE infra.", "UPDATE fulfillment.",
		"DELETE FROM", "clock_timestamp", "statement_timestamp", "ON CONFLICT",
	} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("Schema57 effect-set source acquired forbidden surface %q", forbidden)
		}
	}
	position := -1
	for _, marker := range []string{
		"._lock_v28_exact_paid_intent_reservation_v1(",
		"PERFORM allocation_state.id",
		"PERFORM history_state.id",
		"PERFORM attempt_state.id",
		"PERFORM delivery_state.id",
		"PERFORM outbox_state.id",
		"PERFORM outbox_state.id\n  FROM infra.outbox_events AS outbox_state\n  WHERE outbox_state.aggregate_type = 'INVOICE'\n    AND outbox_state.aggregate_id = authority.invoice_id\n    AND outbox_state.aggregate_version BETWEEN",
		"PERFORM hold_state.id",
		"PERFORM receipt_state.effect_id",
		"PERFORM ack_state.outbox_id",
	} {
		next := strings.Index(text, marker)
		if next <= position {
			t.Fatalf("Schema57 effect-set lock order drifted at %q", marker)
		}
		position = next
	}
}
