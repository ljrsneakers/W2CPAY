package migration

import (
	"context"
	"crypto/sha256"
	"errors"
	"strings"
	"testing"
)

type schema56PostgresAdminPlaneDeliveryIrreversibilityTransactionFixture struct {
	rows       [][]string
	err        error
	query      string
	capability schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability
}

func (fixture *schema56PostgresAdminPlaneDeliveryIrreversibilityTransactionFixture) loadDeliveryIrreversibilityRows(
	_ context.Context,
	capability schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability,
	query string,
) ([][]string, error) {
	fixture.capability, fixture.query = capability, query
	return fixture.rows, fixture.err
}

func schema56PostgresAdminPlaneValidDeliveryIrreversibilityRow(action string) []string {
	delivery, attempt, ack := "<EMPTY>", "<EMPTY>", "<EMPTY>"
	uncertainty, containment := "NO_ESCAPE_EVIDENCE", "NO_CONTAINMENT_REQUIRED"
	switch action {
	case "PUBLISHED":
		delivery = "whd_11111111111111111111111111111111"
		uncertainty, containment = "MATERIALIZED_NOT_SENT_UNPROVEN", "PUBLISHED_EXTERNAL_ACTION_REQUIRED"
	case "SEND_STARTED":
		delivery, attempt = "whd_11111111111111111111111111111111", "1"
		uncertainty, containment = "SEND_OUTCOME_UNCERTAIN", "SEND_OUTCOME_UNCERTAIN"
	case "DELIVERED":
		delivery, attempt = "whd_11111111111111111111111111111111", "1"
		uncertainty, containment = "HTTP_ACCEPTED_FULFILLMENT_UNKNOWN", "DELIVERED_EXTERNAL_ACTION_REQUIRED"
	case "ACKNOWLEDGED":
		delivery, attempt = "whd_11111111111111111111111111111111", "1"
		ack = "fack_" + strings.Repeat("a", 64)
		uncertainty, containment = "EXTERNAL_FULFILLMENT_REQUIRES_OPERATOR", "ACKNOWLEDGED_EXTERNAL_ACTION_REQUIRED"
	}
	return []string{
		"11111111-1111-4111-8111-111111111111", "7", delivery, attempt, ack,
		action, uncertainty, containment, strings.Repeat("b", 64),
	}
}

func TestSchema56PostgresAdminPlaneDeliveryIrreversibilitySQLIsFixed(t *testing.T) {
	t.Parallel()
	query := schema56PostgresAdminPlaneDeliveryIrreversibilityAuditSQL()
	for exact, expected := range map[string]int{
		"FROM webhook.delivery_attempts AS attempt":                              1,
		"FROM infra.outbox_events AS outbox":                                     1,
		"LEFT JOIN webhook.events AS webhook_event":                              1,
		"LEFT JOIN webhook.deliveries AS delivery":                               1,
		"LEFT JOIN webhook.delivery_attempts AS attempt":                         1,
		"LEFT JOIN fulfillment.holds AS hold":                                    1,
		"summary.succeeded_count":                                                5,
		"'ACKNOWLEDGED_EXTERNAL_ACTION_REQUIRED'":                                1,
		"'DELIVERED_EXTERNAL_ACTION_REQUIRED'":                                   1,
		"'PUBLISHED_EXTERNAL_ACTION_REQUIRED'":                                   1,
		"'SEND_OUTCOME_UNCERTAIN'":                                               2,
		"ELSE '<MISMATCH>'":                                                      1,
		"ORDER BY paid.aggregate_id,paid.aggregate_version,delivery.delivery_id": 1,
	} {
		if actual := strings.Count(query, exact); actual != expected {
			t.Fatalf("delivery irreversibility SQL count %q = %d, want %d", exact, actual, expected)
		}
	}
	for _, forbidden := range []string{"clock_timestamp()", "statement_timestamp()", "LIMIT ", "UPDATE ", "INSERT ", "DELETE "} {
		if strings.Contains(query, forbidden) {
			t.Fatalf("delivery irreversibility SQL contains %q", forbidden)
		}
	}
}

func TestSchema56PostgresAdminPlaneDeliveryIrreversibilityRowsAcceptEvidenceClasses(t *testing.T) {
	t.Parallel()
	for _, action := range []string{"NONE", "PUBLISHED", "SEND_STARTED", "DELIVERED", "ACKNOWLEDGED"} {
		row := schema56PostgresAdminPlaneValidDeliveryIrreversibilityRow(action)
		digest, err := schema56PostgresAdminPlaneClassifyDeliveryIrreversibilityRows([][]string{row})
		if err != nil || digest == ([sha256.Size]byte{}) {
			t.Fatalf("%s = %x/%v", action, digest, err)
		}
	}
	contained := schema56PostgresAdminPlaneValidDeliveryIrreversibilityRow("NONE")
	contained[7] = "PRE_PUBLICATION_CONTAINED"
	if digest, err := schema56PostgresAdminPlaneClassifyDeliveryIrreversibilityRows([][]string{contained}); err != nil || digest == ([sha256.Size]byte{}) {
		t.Fatalf("contained = %x/%v", digest, err)
	}
	if digest, err := schema56PostgresAdminPlaneClassifyDeliveryIrreversibilityRows(nil); err != nil || digest == ([sha256.Size]byte{}) {
		t.Fatalf("empty = %x/%v", digest, err)
	}
}

func TestSchema56PostgresAdminPlaneDeliveryIrreversibilityRowsRefuseDrift(t *testing.T) {
	t.Parallel()
	tests := map[string]func([]string) []string{
		"short":      func(row []string) []string { return row[:8] },
		"invoice":    func(row []string) []string { row[0] = "bad"; return row },
		"generation": func(row []string) []string { row[1] = "07"; return row },
		"delivery":   func(row []string) []string { row[2] = "whd_bad"; return row },
		"attempt":    func(row []string) []string { row[3] = "0"; return row },
		"ack":        func(row []string) []string { row[4] = "fack_bad"; return row },
		"action":     func(row []string) []string { row[5] = "DELIVERED"; return row },
		"uncertainty": func(row []string) []string {
			row[6] = "CERTAIN"
			return row
		},
		"containment": func(row []string) []string { row[7] = "RETRY"; return row },
		"facts":       func(row []string) []string { row[8] = "<MISMATCH>"; return row },
	}
	for name, mutate := range tests {
		row := mutate(schema56PostgresAdminPlaneValidDeliveryIrreversibilityRow("SEND_STARTED"))
		if digest, err := schema56PostgresAdminPlaneClassifyDeliveryIrreversibilityRows([][]string{row}); !errors.Is(err, errSchema56PostgresAdminPlaneDeliveryIrreversibilityAudit) || digest != ([sha256.Size]byte{}) {
			t.Fatalf("%s = %x/%v", name, digest, err)
		}
	}
	ackless := schema56PostgresAdminPlaneValidDeliveryIrreversibilityRow("ACKNOWLEDGED")
	ackless[4] = "<EMPTY>"
	if _, err := schema56PostgresAdminPlaneClassifyDeliveryIrreversibilityRows([][]string{ackless}); !errors.Is(err, errSchema56PostgresAdminPlaneDeliveryIrreversibilityAudit) {
		t.Fatalf("ACK without identity = %v", err)
	}
	orphanAttempt := schema56PostgresAdminPlaneValidDeliveryIrreversibilityRow("SEND_STARTED")
	orphanAttempt[2] = "<EMPTY>"
	if _, err := schema56PostgresAdminPlaneClassifyDeliveryIrreversibilityRows([][]string{orphanAttempt}); !errors.Is(err, errSchema56PostgresAdminPlaneDeliveryIrreversibilityAudit) {
		t.Fatalf("orphan attempt = %v", err)
	}
	first := schema56PostgresAdminPlaneValidDeliveryIrreversibilityRow("NONE")
	second := append([]string(nil), first...)
	second[0] = "22222222-2222-4222-8222-222222222222"
	if _, err := schema56PostgresAdminPlaneClassifyDeliveryIrreversibilityRows([][]string{second, first}); !errors.Is(err, errSchema56PostgresAdminPlaneDeliveryIrreversibilityAudit) {
		t.Fatalf("ordering = %v", err)
	}
	if _, err := schema56PostgresAdminPlaneClassifyDeliveryIrreversibilityRows([][]string{first, first}); !errors.Is(err, errSchema56PostgresAdminPlaneDeliveryIrreversibilityAudit) {
		t.Fatalf("duplicate = %v", err)
	}
}

func TestSchema56PostgresAdminPlaneDeliveryIrreversibilityUsesOpaqueCapability(t *testing.T) {
	t.Parallel()
	transition := sha256.Sum256([]byte("delivery-irreversibility"))
	capability := schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability{
		state: &schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapabilityState{transitionSHA256: transition},
	}
	fixture := &schema56PostgresAdminPlaneDeliveryIrreversibilityTransactionFixture{}
	digest, err := schema56PostgresAdminPlaneAuditDeliveryIrreversibility(context.Background(), capability, fixture)
	if err != nil || digest == ([sha256.Size]byte{}) || fixture.query != schema56PostgresAdminPlaneDeliveryIrreversibilityAuditSQL() || fixture.capability.state != capability.state {
		t.Fatalf("audit = %x/%v", digest, err)
	}
	fixture.err = errors.New("query")
	if _, err := schema56PostgresAdminPlaneAuditDeliveryIrreversibility(context.Background(), capability, fixture); !errors.Is(err, errSchema56PostgresAdminPlaneDeliveryIrreversibilityAudit) {
		t.Fatalf("query error = %v", err)
	}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	for name, call := range map[string]func() error{
		"nil context": func() error {
			_, err := schema56PostgresAdminPlaneAuditDeliveryIrreversibility(nil, capability, fixture)
			return err
		},
		"canceled": func() error {
			_, err := schema56PostgresAdminPlaneAuditDeliveryIrreversibility(canceled, capability, fixture)
			return err
		},
		"capability": func() error {
			_, err := schema56PostgresAdminPlaneAuditDeliveryIrreversibility(context.Background(), schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability{}, fixture)
			return err
		},
		"transaction": func() error {
			_, err := schema56PostgresAdminPlaneAuditDeliveryIrreversibility(context.Background(), capability, nil)
			return err
		},
	} {
		if err := call(); !errors.Is(err, errSchema56PostgresAdminPlaneDeliveryIrreversibilityAudit) {
			t.Fatalf("%s = %v", name, err)
		}
	}
}
