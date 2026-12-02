package migration

import (
	"context"
	"crypto/sha256"
	"errors"
	"strings"
	"testing"
)

type schema56PostgresAdminPlaneFulfillmentHoldACKTransactionFixture struct {
	rows       [][]string
	err        error
	query      string
	capability schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability
}

func (fixture *schema56PostgresAdminPlaneFulfillmentHoldACKTransactionFixture) loadFulfillmentHoldACKRows(
	_ context.Context,
	capability schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability,
	query string,
) ([][]string, error) {
	fixture.capability, fixture.query = capability, query
	return fixture.rows, fixture.err
}

func schema56PostgresAdminPlaneValidFulfillmentHoldACKRow(invoice, state string) []string {
	eventID, deliveryID, manualReviewAt := "<EMPTY>", "<EMPTY>", "<EMPTY>"
	if state == "ACKNOWLEDGED" {
		eventID = "evt_11111111111111111111111111111111"
		deliveryID = "whd_11111111111111111111111111111111"
	}
	if state == "MANUAL_REVIEW" {
		manualReviewAt = "2026-08-19T02:03:04.000005Z"
	}
	return []string{
		invoice,
		"21111111-1111-7111-8111-111111111111",
		"fack_" + strings.Repeat("a", 64),
		state,
		eventID,
		deliveryID,
		"2026-08-20T01:02:03.000004Z",
		manualReviewAt,
		strings.Repeat("b", 64),
	}
}

func TestSchema56PostgresAdminPlaneFulfillmentHoldACKSQLIsFixed(t *testing.T) {
	t.Parallel()
	query := schema56PostgresAdminPlaneFulfillmentHoldACKAuditSQL()
	for exact, expected := range map[string]int{
		"FROM fulfillment.holds AS hold":                                            1,
		"invoice.status IN ('PAID','MANUAL_REVIEW')":                                2,
		"outbox.event_type = 'payment.paid'":                                        3,
		"LEFT JOIN fulfillment.holds AS hold":                                       1,
		"LEFT JOIN webhook.events AS webhook_event":                                 1,
		"LEFT JOIN webhook.deliveries AS delivery":                                  1,
		"LEFT JOIN audit.audit_logs AS acknowledged_audit":                          1,
		"LEFT JOIN audit.audit_logs AS rejected_audit":                              1,
		"LEFT JOIN infra.outbox_events AS rejected_outbox":                          1,
		"hold.invoice_version = paid_outbox.aggregate_version":                      1,
		"hold.state = 'HOLD_PENDING'":                                               1,
		"hold.state = 'ACKNOWLEDGED'":                                               1,
		"hold.state = 'MANUAL_REVIEW'":                                              1,
		"hold.processing_result IN ('ACCEPTED','DUPLICATE')":                        1,
		"hold.processing_result = 'REJECTED'":                                       1,
		"delivery.status IN ('PROCESSING','DELIVERED')":                             2,
		"acknowledged_audit.action = 'fulfillment.acknowledged'":                    1,
		"rejected_audit.action = 'fulfillment.rejected'":                            1,
		"rejected_outbox.event_type = 'fulfillment.manual_review'":                  1,
		"ELSE '<MISMATCH>'":                                                         1,
		"ORDER BY candidate.invoice_id,hold.id NULLS FIRST,hold.ack_id NULLS FIRST": 1,
	} {
		if actual := strings.Count(query, exact); actual != expected {
			t.Fatalf("fulfillment Hold/ACK SQL count %q = %d, want %d", exact, actual, expected)
		}
	}
	for _, forbidden := range []string{"clock_timestamp()", "statement_timestamp()", "LIMIT ", "UPDATE ", "INSERT ", "DELETE "} {
		if strings.Contains(query, forbidden) {
			t.Fatalf("fulfillment Hold/ACK SQL contains %q", forbidden)
		}
	}
}

func TestSchema56PostgresAdminPlaneFulfillmentHoldACKRowsAcceptStates(t *testing.T) {
	t.Parallel()
	states := []string{"HOLD_PENDING", "ACKNOWLEDGED", "MANUAL_REVIEW"}
	for index, state := range states {
		invoice := []string{
			"11111111-1111-4111-8111-111111111111",
			"12222222-2222-4222-8222-222222222222",
			"13333333-3333-4333-8333-333333333333",
		}[index]
		row := schema56PostgresAdminPlaneValidFulfillmentHoldACKRow(invoice, state)
		digest, err := schema56PostgresAdminPlaneClassifyFulfillmentHoldACKRows([][]string{row})
		if err != nil || digest == ([sha256.Size]byte{}) {
			t.Fatalf("state %s = %x/%v", state, digest, err)
		}
	}
	empty, err := schema56PostgresAdminPlaneClassifyFulfillmentHoldACKRows(nil)
	if err != nil || empty == ([sha256.Size]byte{}) {
		t.Fatalf("empty = %x/%v", empty, err)
	}
}

func TestSchema56PostgresAdminPlaneFulfillmentHoldACKRowsRefuseDrift(t *testing.T) {
	t.Parallel()
	tests := map[string]func([]string) []string{
		"short":    func(row []string) []string { return row[:8] },
		"invoice":  func(row []string) []string { row[0] = "bad"; return row },
		"hold":     func(row []string) []string { row[1] = "<NULL>"; return row },
		"ack":      func(row []string) []string { row[2] = "bad"; return row },
		"state":    func(row []string) []string { row[3] = "FULFILLED"; return row },
		"event":    func(row []string) []string { row[4] = "evt_bad"; return row },
		"delivery": func(row []string) []string { row[5] = "whd_bad"; return row },
		"delivery orphan": func(row []string) []string {
			row[4] = "<EMPTY>"
			return row
		},
		"deadline": func(row []string) []string { row[6] = "2026-08-20T01:02:03Z"; return row },
		"pending manual": func(row []string) []string {
			row[7] = "2026-08-19T02:03:04.000005Z"
			return row
		},
		"manual absent": func(row []string) []string { row[3] = "MANUAL_REVIEW"; return row },
		"facts":         func(row []string) []string { row[8] = "<MISMATCH>"; return row },
	}
	for name, mutate := range tests {
		state := "HOLD_PENDING"
		if name == "event" || name == "delivery" || name == "delivery orphan" {
			state = "ACKNOWLEDGED"
		}
		row := mutate(schema56PostgresAdminPlaneValidFulfillmentHoldACKRow(
			"11111111-1111-4111-8111-111111111111", state,
		))
		if digest, err := schema56PostgresAdminPlaneClassifyFulfillmentHoldACKRows([][]string{row}); !errors.Is(err, errSchema56PostgresAdminPlaneFulfillmentHoldACKAudit) || digest != ([sha256.Size]byte{}) {
			t.Fatalf("%s = %x/%v", name, digest, err)
		}
	}
	ackWithoutDelivery := schema56PostgresAdminPlaneValidFulfillmentHoldACKRow("11111111-1111-4111-8111-111111111111", "ACKNOWLEDGED")
	ackWithoutDelivery[5] = "<EMPTY>"
	if _, err := schema56PostgresAdminPlaneClassifyFulfillmentHoldACKRows([][]string{ackWithoutDelivery}); !errors.Is(err, errSchema56PostgresAdminPlaneFulfillmentHoldACKAudit) {
		t.Fatalf("ACK without delivery = %v", err)
	}
	first := schema56PostgresAdminPlaneValidFulfillmentHoldACKRow("11111111-1111-4111-8111-111111111111", "HOLD_PENDING")
	second := schema56PostgresAdminPlaneValidFulfillmentHoldACKRow("12222222-2222-4222-8222-222222222222", "HOLD_PENDING")
	if _, err := schema56PostgresAdminPlaneClassifyFulfillmentHoldACKRows([][]string{second, first}); !errors.Is(err, errSchema56PostgresAdminPlaneFulfillmentHoldACKAudit) {
		t.Fatalf("ordering = %v", err)
	}
	if _, err := schema56PostgresAdminPlaneClassifyFulfillmentHoldACKRows([][]string{first, first}); !errors.Is(err, errSchema56PostgresAdminPlaneFulfillmentHoldACKAudit) {
		t.Fatalf("duplicate = %v", err)
	}
}

func TestSchema56PostgresAdminPlaneFulfillmentHoldACKUsesOpaqueCapability(t *testing.T) {
	t.Parallel()
	transition := sha256.Sum256([]byte("fulfillment-hold-ack"))
	capability := schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability{
		state: &schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapabilityState{transitionSHA256: transition},
	}
	fixture := &schema56PostgresAdminPlaneFulfillmentHoldACKTransactionFixture{}
	digest, err := schema56PostgresAdminPlaneAuditFulfillmentHoldACK(context.Background(), capability, fixture)
	if err != nil || digest == ([sha256.Size]byte{}) || fixture.query != schema56PostgresAdminPlaneFulfillmentHoldACKAuditSQL() || fixture.capability.state != capability.state {
		t.Fatalf("audit = %x/%v", digest, err)
	}
	fixture.err = errors.New("query")
	if _, err := schema56PostgresAdminPlaneAuditFulfillmentHoldACK(context.Background(), capability, fixture); !errors.Is(err, errSchema56PostgresAdminPlaneFulfillmentHoldACKAudit) {
		t.Fatalf("query error = %v", err)
	}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	for name, call := range map[string]func() error{
		"nil context": func() error {
			_, err := schema56PostgresAdminPlaneAuditFulfillmentHoldACK(nil, capability, fixture)
			return err
		},
		"canceled": func() error {
			_, err := schema56PostgresAdminPlaneAuditFulfillmentHoldACK(canceled, capability, fixture)
			return err
		},
		"capability": func() error {
			_, err := schema56PostgresAdminPlaneAuditFulfillmentHoldACK(context.Background(), schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability{}, fixture)
			return err
		},
		"transaction": func() error {
			_, err := schema56PostgresAdminPlaneAuditFulfillmentHoldACK(context.Background(), capability, nil)
			return err
		},
	} {
		if err := call(); !errors.Is(err, errSchema56PostgresAdminPlaneFulfillmentHoldACKAudit) {
			t.Fatalf("%s = %v", name, err)
		}
	}
}
