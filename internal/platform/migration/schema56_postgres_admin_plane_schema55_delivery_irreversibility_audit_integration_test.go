package migration

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"os"
	"testing"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
)

type schema56PostgresAdminPlaneDeliveryIrreversibilityPG16Transaction struct{ transaction *sql.Tx }

func (transaction schema56PostgresAdminPlaneDeliveryIrreversibilityPG16Transaction) loadDeliveryIrreversibilityRows(
	ctx context.Context,
	_ schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability,
	query string,
) ([][]string, error) {
	rows, err := transaction.transaction.QueryContext(ctx, query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	columns, err := rows.Columns()
	if err != nil || len(columns) != schema56PostgresAdminPlaneDeliveryIrreversibilityRawWidth {
		return nil, errSchema56PostgresAdminPlaneDeliveryIrreversibilityAudit
	}
	result := make([][]string, 0)
	for rows.Next() {
		values := make([]sql.NullString, schema56PostgresAdminPlaneDeliveryIrreversibilityRawWidth)
		destinations := make([]any, len(values))
		for index := range values {
			destinations[index] = &values[index]
		}
		if err := rows.Scan(destinations...); err != nil {
			return nil, err
		}
		row := make([]string, len(values))
		for index, value := range values {
			if !value.Valid {
				return nil, errSchema56PostgresAdminPlaneDeliveryIrreversibilityAudit
			}
			row[index] = value.String
		}
		result = append(result, row)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return result, nil
}

func schema56PostgresAdminPlaneRunDeliveryIrreversibilityPG16(
	t *testing.T, databaseURL, marker string, expectedRows int,
) {
	t.Helper()
	if databaseURL == "" {
		t.Skip("set delivery irreversibility PG16 database URL")
	}
	database, err := sql.Open("pgx", databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	database.SetMaxOpenConns(1)
	database.SetMaxIdleConns(1)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	connection, err := database.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	transaction, err := connection.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: false})
	if err != nil {
		t.Fatal(err)
	}
	defer transaction.Rollback()
	transition := sha256.Sum256([]byte(marker))
	capability := schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability{
		state: &schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapabilityState{transitionSHA256: transition},
	}
	adapter := schema56PostgresAdminPlaneDeliveryIrreversibilityPG16Transaction{transaction: transaction}
	rows, err := adapter.loadDeliveryIrreversibilityRows(ctx, capability, schema56PostgresAdminPlaneDeliveryIrreversibilityAuditSQL())
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != expectedRows {
		t.Fatalf("delivery irreversibility rows = %d, want %d: %v", len(rows), expectedRows, rows)
	}
	digest, err := schema56PostgresAdminPlaneAuditDeliveryIrreversibility(ctx, capability, adapter)
	if err != nil || digest == ([sha256.Size]byte{}) {
		t.Fatalf("delivery irreversibility audit = %x/%v rows=%v", digest, err, rows)
	}
	if expectedRows > 0 {
		for _, row := range rows {
			if row[5] != "NONE" || row[6] != "NO_ESCAPE_EVIDENCE" {
				t.Fatalf("unexpected committed delivery evidence = %v", row)
			}
		}
	}
	if err := transaction.Rollback(); err != nil {
		t.Fatal(err)
	}
	t.Log(marker)
}

func TestSchema56PostgresAdminPlaneDeliveryIrreversibilityAuditPG16QueryABI(t *testing.T) {
	schema56PostgresAdminPlaneRunDeliveryIrreversibilityPG16(
		t,
		os.Getenv("W2CPAY_SCHEMA56_AUTHORITY_CLASSIFIER_DATABASE_URL"),
		"SCHEMA56_POSTGRES_ADMIN_PLANE_DELIVERY_IRREVERSIBILITY_AUDIT_PG16_OK|1",
		0,
	)
}

func TestSchema56PostgresAdminPlaneDeliveryIrreversibilityAuditPG16SQL088Committed(t *testing.T) {
	schema56PostgresAdminPlaneRunDeliveryIrreversibilityPG16(
		t,
		os.Getenv("W2CPAY_SCHEMA56_SQL088_DATABASE_URL"),
		"SCHEMA56_POSTGRES_ADMIN_PLANE_DELIVERY_IRREVERSIBILITY_AUDIT_SQL088_PG16_OK|1",
		1,
	)
}

func TestSchema56PostgresAdminPlaneDeliveryIrreversibilityAuditPG16Positive(t *testing.T) {
	databaseURL := os.Getenv("W2CPAY_SCHEMA56_AUTHORITY_CLASSIFIER_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("set delivery irreversibility PG16 database URL")
	}
	database, err := sql.Open("pgx", databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	database.SetMaxOpenConns(1)
	database.SetMaxIdleConns(1)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	connection, err := database.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	transaction, err := connection.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: false})
	if err != nil {
		t.Fatal(err)
	}
	defer transaction.Rollback()
	if _, err := transaction.ExecContext(ctx, `
SET LOCAL session_replication_role='replica';
SET LOCAL ROLE w2cpay_table_owner;
INSERT INTO payments.invoices(id,invoice_no,payment_intent_id,attempt_no,merchant_id,store_id,
 wallet_id,chain_asset_id,network,asset,token_contract,asset_decimals,base_payment_amount,
 expected_payment_amount,base_amount_atomic,expected_amount_atomic,payment_address,
 payment_address_canonical,exchange_rate_quote_id,exchange_rate,rate_source,
 quote_valid_until_at_creation,status,funding_outcome,paid_at,invoice_version,checkout_token_hash,
 checkout_token_ciphertext,checkout_token_nonce,checkout_token_key_version,created_at,expires_at,
 matching_until,reuse_after)
VALUES('57000000-0000-7000-8000-000000000001','inv_57000000000000000000000000',
 '57000000-0000-7000-8000-000000000002',1,'57000000-0000-7000-8000-000000000003',
 '57000000-0000-7000-8000-000000000004','57000000-0000-7000-8000-000000000005',
 '57000000-0000-7000-8000-000000000006','TRON','USDT',
 'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t',6,1,1,1000000,1000000,
 'T111111111111111111111111111111111',decode('41'||repeat('57',20),'hex'),
 '57000000-0000-7000-8000-000000000007',1,'S56_DELIVERY',
 statement_timestamp()+interval '5 minutes','PAID','EXACT',statement_timestamp(),9,
 decode(repeat('57',32),'hex'),decode(repeat('58',16),'hex'),decode(repeat('59',12),'hex'),1,
 statement_timestamp(),statement_timestamp()+interval '15 minutes',
 statement_timestamp()+interval '1 day',statement_timestamp()+interval '2 days');
INSERT INTO infra.outbox_events(id,event_id,aggregate_type,aggregate_id,aggregate_version,event_type,
 payload,state,published_at,created_at)
VALUES('57000000-0000-7000-8000-000000000010','evt_57000000000000000000000000000010',
 'INVOICE','57000000-0000-7000-8000-000000000001',9,'payment.paid','{}','PUBLISHED',
 statement_timestamp(),statement_timestamp());
INSERT INTO webhook.events(id,event_id,source_outbox_event_id,merchant_id,store_id,invoice_id,
 invoice_version,event_type,payload_json,payload_bytes,created_at,materialized_at)
VALUES('57000000-0000-7000-8000-000000000011','evt_57000000000000000000000000000011',
 '57000000-0000-7000-8000-000000000010','57000000-0000-7000-8000-000000000003',
 '57000000-0000-7000-8000-000000000004','57000000-0000-7000-8000-000000000001',9,
 'payment.paid','{}',convert_to('{}','UTF8'),statement_timestamp(),statement_timestamp());
INSERT INTO webhook.deliveries(id,delivery_id,webhook_event_id,endpoint_id,endpoint_config_version,
 secret_version,callback_url_snapshot,status,attempt_count,lease_generation,last_http_status,
 delivered_at,created_at,updated_at)
VALUES('57000000-0000-7000-8000-000000000012','whd_57000000000000000000000000000012',
 '57000000-0000-7000-8000-000000000011','57000000-0000-7000-8000-000000000013',1,1,
 'https://delivery.example.invalid/hook','DELIVERED',1,1,204,statement_timestamp(),
 statement_timestamp(),statement_timestamp());
INSERT INTO webhook.delivery_attempts(id,delivery_id,attempt_no,lease_generation,lease_owner,
 request_timestamp,protocol_signature_version,secret_version,started_at,lease_expires_at,
 completed_at,duration_ms,outcome,resolved_ip,remote_ip,response_status,response_body_digest)
VALUES('57000000-0000-7000-8000-000000000014','57000000-0000-7000-8000-000000000012',
 1,1,'57000000-0000-7000-8000-000000000015',5700000000,'v1',1,
 statement_timestamp()-interval '2 seconds',statement_timestamp()+interval '1 minute',
 statement_timestamp(),2000,'SUCCEEDED','203.0.113.57','203.0.113.58',204,decode(repeat('5a',32),'hex'));
RESET ROLE;
SET LOCAL session_replication_role='origin'`); err != nil {
		t.Fatal(err)
	}
	transition := sha256.Sum256([]byte("delivery-irreversibility-positive"))
	capability := schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability{
		state: &schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapabilityState{transitionSHA256: transition},
	}
	adapter := schema56PostgresAdminPlaneDeliveryIrreversibilityPG16Transaction{transaction: transaction}
	rows, err := adapter.loadDeliveryIrreversibilityRows(ctx, capability, schema56PostgresAdminPlaneDeliveryIrreversibilityAuditSQL())
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0][5] != "DELIVERED" || rows[0][6] != "HTTP_ACCEPTED_FULFILLMENT_UNKNOWN" || rows[0][7] != "DELIVERED_EXTERNAL_ACTION_REQUIRED" {
		t.Fatalf("delivered evidence = %v", rows)
	}
	digest, err := schema56PostgresAdminPlaneAuditDeliveryIrreversibility(ctx, capability, adapter)
	if err != nil || digest == ([sha256.Size]byte{}) {
		t.Fatalf("delivered audit = %x/%v rows=%v", digest, err, rows)
	}
	if _, err := transaction.ExecContext(ctx, `
SET LOCAL session_replication_role='replica';
UPDATE webhook.events SET invoice_version=10 WHERE id='57000000-0000-7000-8000-000000000011';
SET LOCAL session_replication_role='origin'`); err != nil {
		t.Fatal(err)
	}
	if drift, driftErr := schema56PostgresAdminPlaneAuditDeliveryIrreversibility(ctx, capability, adapter); !errors.Is(driftErr, errSchema56PostgresAdminPlaneDeliveryIrreversibilityAudit) || drift != ([sha256.Size]byte{}) {
		t.Fatalf("rewritten delivery evidence = %x/%v", drift, driftErr)
	}
	if err := transaction.Rollback(); err != nil {
		t.Fatal(err)
	}
	t.Log("SCHEMA56_POSTGRES_ADMIN_PLANE_DELIVERY_IRREVERSIBILITY_AUDIT_POSITIVE_PG16_OK|1")
}
