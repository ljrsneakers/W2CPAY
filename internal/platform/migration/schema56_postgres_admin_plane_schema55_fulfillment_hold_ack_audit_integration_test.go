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

type schema56PostgresAdminPlaneFulfillmentHoldACKPG16Transaction struct{ transaction *sql.Tx }

func (transaction schema56PostgresAdminPlaneFulfillmentHoldACKPG16Transaction) loadFulfillmentHoldACKRows(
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
	if err != nil || len(columns) != schema56PostgresAdminPlaneFulfillmentHoldACKRawWidth {
		return nil, errSchema56PostgresAdminPlaneFulfillmentHoldACKAudit
	}
	result := make([][]string, 0)
	for rows.Next() {
		values := make([]sql.NullString, schema56PostgresAdminPlaneFulfillmentHoldACKRawWidth)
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
				return nil, errSchema56PostgresAdminPlaneFulfillmentHoldACKAudit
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

func schema56PostgresAdminPlaneRunFulfillmentHoldACKPG16(
	t *testing.T, databaseURL, marker string, expectedRows int,
) {
	t.Helper()
	if databaseURL == "" {
		t.Skip("set fulfillment Hold/ACK PG16 database URL")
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
	var beforePID int64
	var beforeXID sql.NullInt64
	if err := transaction.QueryRowContext(ctx, `SELECT pg_backend_pid()::bigint,txid_current_if_assigned()::bigint`).Scan(&beforePID, &beforeXID); err != nil {
		t.Fatal(err)
	}
	if beforeXID.Valid {
		t.Fatalf("fulfillment Hold/ACK transaction already has xid %d", beforeXID.Int64)
	}
	transition := sha256.Sum256([]byte(marker))
	capability := schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability{
		state: &schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapabilityState{transitionSHA256: transition},
	}
	adapter := schema56PostgresAdminPlaneFulfillmentHoldACKPG16Transaction{transaction: transaction}
	rows, err := adapter.loadFulfillmentHoldACKRows(ctx, capability, schema56PostgresAdminPlaneFulfillmentHoldACKAuditSQL())
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != expectedRows {
		t.Fatalf("fulfillment Hold/ACK rows = %d, want %d: %v", len(rows), expectedRows, rows)
	}
	for _, row := range rows {
		if row[3] != "HOLD_PENDING" || row[4] != "<EMPTY>" || row[5] != "<EMPTY>" {
			t.Fatalf("unexpected committed Hold/ACK row = %v", row)
		}
	}
	digest, err := schema56PostgresAdminPlaneAuditFulfillmentHoldACK(ctx, capability, adapter)
	if err != nil || digest == ([sha256.Size]byte{}) {
		t.Fatalf("fulfillment Hold/ACK audit = %x/%v rows=%v", digest, err, rows)
	}
	if expectedRows > 0 {
		if _, err := transaction.ExecContext(ctx, `UPDATE fulfillment.holds SET invoice_version=invoice_version+1 WHERE id=$1::uuid`, rows[0][1]); err != nil {
			t.Fatal(err)
		}
		if drift, driftErr := schema56PostgresAdminPlaneAuditFulfillmentHoldACK(ctx, capability, adapter); !errors.Is(driftErr, errSchema56PostgresAdminPlaneFulfillmentHoldACKAudit) || drift != ([sha256.Size]byte{}) {
			t.Fatalf("rewritten fulfillment Hold/ACK = %x/%v", drift, driftErr)
		}
	}
	var afterPID int64
	if err := transaction.QueryRowContext(ctx, `SELECT pg_backend_pid()::bigint`).Scan(&afterPID); err != nil {
		t.Fatal(err)
	}
	if beforePID <= 0 || afterPID != beforePID {
		t.Fatalf("backend = %d/%d", beforePID, afterPID)
	}
	if err := transaction.Rollback(); err != nil {
		t.Fatal(err)
	}
	t.Log(marker)
}

func TestSchema56PostgresAdminPlaneFulfillmentHoldACKAuditPG16QueryABI(t *testing.T) {
	schema56PostgresAdminPlaneRunFulfillmentHoldACKPG16(
		t,
		os.Getenv("W2CPAY_SCHEMA56_AUTHORITY_CLASSIFIER_DATABASE_URL"),
		"SCHEMA56_POSTGRES_ADMIN_PLANE_FULFILLMENT_HOLD_ACK_AUDIT_PG16_OK|1",
		0,
	)
}

func TestSchema56PostgresAdminPlaneFulfillmentHoldACKAuditPG16SQL088Committed(t *testing.T) {
	schema56PostgresAdminPlaneRunFulfillmentHoldACKPG16(
		t,
		os.Getenv("W2CPAY_SCHEMA56_SQL088_DATABASE_URL"),
		"SCHEMA56_POSTGRES_ADMIN_PLANE_FULFILLMENT_HOLD_ACK_AUDIT_SQL088_PG16_OK|1",
		1,
	)
}

func TestSchema56PostgresAdminPlaneFulfillmentHoldACKAuditPG16PositiveEvidence(t *testing.T) {
	databaseURL := os.Getenv("W2CPAY_SCHEMA56_AUTHORITY_CLASSIFIER_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("set fulfillment Hold/ACK PG16 database URL")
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
INSERT INTO merchant.merchants(id,merchant_no,name,status,timezone,default_pricing_currency_id,version)
VALUES('56000000-0000-7000-8000-000000000001','m_s56_ack','S56 ACK','ACTIVE','UTC','56000000-0000-7000-8000-000000000099',1);
INSERT INTO merchant.stores(id,merchant_id,store_no,name,domain,status,default_pricing_currency_id,version)
VALUES('56000000-0000-7000-8000-000000000002','56000000-0000-7000-8000-000000000001','s_s56_ack','S56 ACK Store','s56-ack.example.invalid','ACTIVE','56000000-0000-7000-8000-000000000099',1);
INSERT INTO merchant.api_keys(id,issuance_id,merchant_id,store_id,key_id,secret_envelope_version,
 secret_ciphertext,secret_nonce,secret_key_version,secret_hash,secret_fingerprint,permissions,
 allowed_ips,status,version,created_at,updated_at)
VALUES('56000000-0000-7000-8000-000000000003','56000000-0000-7000-8000-000000000004',
 '56000000-0000-7000-8000-000000000001','56000000-0000-7000-8000-000000000002',
	 'w2c_pk_live_'||repeat('a',32),1,decode(repeat('11',71),'hex'),decode(repeat('22',12),'hex'),1,
	 decode(repeat('33',32),'hex'),'3333333333333333',ARRAY['fulfillment.ack']::text[],
 ARRAY['203.0.113.56/32'::cidr],'ACTIVE',1,statement_timestamp(),statement_timestamp());
INSERT INTO payments.payment_intents(id,payment_id,merchant_id,store_id,external_order_id,
 pricing_currency_id,pricing_currency_code,pricing_amount,request_fingerprint)
SELECT ('56000000-0000-7000-8000-'||pg_catalog.lpad(series::text,12,'0'))::uuid,
 'pi_56ACK'||pg_catalog.lpad(series::text,26,'0'),
 '56000000-0000-7000-8000-000000000001','56000000-0000-7000-8000-000000000002',
 'ORDER-S56-ACK-'||series,'56000000-0000-7000-8000-000000000099','USD',1,
 pg_catalog.repeat(pg_catalog.to_hex(series),64)
FROM pg_catalog.generate_series(10,11) AS series;
INSERT INTO payments.invoices(id,invoice_no,payment_intent_id,attempt_no,merchant_id,store_id,
 wallet_id,chain_asset_id,network,asset,token_contract,asset_decimals,base_payment_amount,
 expected_payment_amount,base_amount_atomic,expected_amount_atomic,payment_address,
	 payment_address_canonical,exchange_rate_quote_id,exchange_rate,rate_source,
	 quote_valid_until_at_creation,status,funding_outcome,paid_at,invoice_version,checkout_token_hash,
 checkout_token_ciphertext,checkout_token_nonce,checkout_token_key_version,created_at,expires_at,
 matching_until,reuse_after)
SELECT ('56000000-0000-7000-8001-'||pg_catalog.lpad(series::text,12,'0'))::uuid,
 'inv_56ACK'||pg_catalog.lpad(series::text,23,'0'),
 ('56000000-0000-7000-8000-'||pg_catalog.lpad(series::text,12,'0'))::uuid,1,
 '56000000-0000-7000-8000-000000000001','56000000-0000-7000-8000-000000000002',
 '56000000-0000-7000-8000-000000000098','56000000-0000-7000-8000-000000000097',
 'TRON','USDT','TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t',6,1,1,1000000,1000000,
	 'T1111111111111111111111111111111'||series,
	 decode('41'||repeat('11',19)||pg_catalog.lpad(pg_catalog.to_hex(series),2,'0'),'hex'),
	 ('56000000-0000-7000-8096-'||pg_catalog.lpad(series::text,12,'0'))::uuid,
	 1,'S56_ACK',statement_timestamp()+interval '5 minutes',
	 'PAID','EXACT',statement_timestamp()-interval '1 minute',7,
	 decode(repeat(pg_catalog.lpad(pg_catalog.to_hex(series),2,'0'),32),'hex'),decode(repeat('66',16),'hex'),
 decode(repeat('77',12),'hex'),1,statement_timestamp(),statement_timestamp()+interval '15 minutes',
 statement_timestamp()+interval '1 day',statement_timestamp()+interval '2 days'
FROM pg_catalog.generate_series(10,11) AS series;
INSERT INTO infra.outbox_events(id,event_id,aggregate_type,aggregate_id,aggregate_version,event_type,payload,available_at)
SELECT ('56000000-0000-7000-8002-'||pg_catalog.lpad(series::text,12,'0'))::uuid,
 'evt_'||pg_catalog.lpad(pg_catalog.to_hex(series),32,'0'),'INVOICE',
 ('56000000-0000-7000-8001-'||pg_catalog.lpad(series::text,12,'0'))::uuid,7,'payment.paid',
 pg_catalog.jsonb_build_object('invoice_no','inv_56ACK'||pg_catalog.lpad(series::text,23,'0'),
  'invoice_version',7,'status','PAID','funding_outcome','EXACT'),statement_timestamp()
FROM pg_catalog.generate_series(10,11) AS series;
INSERT INTO webhook.events(id,event_id,source_outbox_event_id,merchant_id,store_id,invoice_id,
 invoice_version,event_type,payload_json,payload_bytes,created_at,materialized_at)
SELECT ('56000000-0000-7000-8003-'||pg_catalog.lpad(series::text,12,'0'))::uuid,
 'evt_'||pg_catalog.lpad(pg_catalog.to_hex(series),32,'0'),
 ('56000000-0000-7000-8002-'||pg_catalog.lpad(series::text,12,'0'))::uuid,
 '56000000-0000-7000-8000-000000000001','56000000-0000-7000-8000-000000000002',
 ('56000000-0000-7000-8001-'||pg_catalog.lpad(series::text,12,'0'))::uuid,7,'payment.paid',
 pg_catalog.jsonb_build_object('id','evt_'||pg_catalog.lpad(pg_catalog.to_hex(series),32,'0')),
 pg_catalog.convert_to(pg_catalog.jsonb_build_object('id','evt_'||pg_catalog.lpad(pg_catalog.to_hex(series),32,'0'))::text,'UTF8'),
 statement_timestamp(),statement_timestamp()
FROM pg_catalog.generate_series(10,11) AS series;
INSERT INTO webhook.deliveries(id,delivery_id,webhook_event_id,endpoint_id,endpoint_config_version,
 secret_version,callback_url_snapshot,status,attempt_count,next_attempt_at,lease_owner,
 lease_generation,locked_until,last_http_status,delivered_at,created_at,updated_at)
SELECT ('56000000-0000-7000-8004-'||pg_catalog.lpad(series::text,12,'0'))::uuid,
 'whd_'||pg_catalog.lpad(pg_catalog.to_hex(series),32,'0'),
 ('56000000-0000-7000-8003-'||pg_catalog.lpad(series::text,12,'0'))::uuid,
 '56000000-0000-7000-8000-000000000090',1,1,'https://s56-ack.example.invalid/hook',
 CASE WHEN series=10 THEN 'PROCESSING' ELSE 'DELIVERED' END,1,statement_timestamp(),
 CASE WHEN series=10 THEN '56000000-0000-7000-8000-000000000091'::uuid ELSE NULL END,1,
 CASE WHEN series=10 THEN statement_timestamp()+interval '1 minute' ELSE NULL END,
 CASE WHEN series=11 THEN 204 ELSE NULL END,
 CASE WHEN series=11 THEN statement_timestamp() ELSE NULL END,statement_timestamp(),statement_timestamp()
FROM pg_catalog.generate_series(10,11) AS series;
INSERT INTO fulfillment.holds(id,ack_id,invoice_id,merchant_id,store_id,webhook_event_id,
 webhook_delivery_id,event_id,delivery_id,invoice_version,state,ack_deadline,created_at,updated_at)
SELECT ('56000000-0000-7000-8005-'||pg_catalog.lpad(series::text,12,'0'))::uuid,
 'fack_'||pg_catalog.repeat(CASE WHEN series=10 THEN '8' ELSE '9' END,64),
 ('56000000-0000-7000-8001-'||pg_catalog.lpad(series::text,12,'0'))::uuid,
 '56000000-0000-7000-8000-000000000001','56000000-0000-7000-8000-000000000002',
 ('56000000-0000-7000-8003-'||pg_catalog.lpad(series::text,12,'0'))::uuid,
 ('56000000-0000-7000-8004-'||pg_catalog.lpad(series::text,12,'0'))::uuid,
 'evt_'||pg_catalog.lpad(pg_catalog.to_hex(series),32,'0'),
 'whd_'||pg_catalog.lpad(pg_catalog.to_hex(series),32,'0'),7,'HOLD_PENDING',
 statement_timestamp()+interval '24 hours',statement_timestamp(),statement_timestamp()
	FROM pg_catalog.generate_series(10,11) AS series;
	RESET ROLE;
	SET LOCAL session_replication_role='origin';
	`); err != nil {
		t.Fatal(err)
	}
	if _, err := transaction.ExecContext(ctx, `
SET LOCAL ROLE w2cpay_table_owner;
DO $fixture$
DECLARE
 n timestamptz:=statement_timestamp();
 accepted fulfillment.holds%ROWTYPE;
 rejected fulfillment.holds%ROWTYPE;
BEGIN
 UPDATE fulfillment.holds SET state='ACKNOWLEDGED',acknowledged_at=n,
  acknowledged_by_api_key_id='56000000-0000-7000-8000-000000000003',
  processing_result='ACCEPTED',merchant_order_status='ORDER.10',
  idempotency_key_hash=decode(repeat('aa',32),'hex'),
  request_fingerprint=decode(repeat('bb',32),'hex'),version=version+1,updated_at=n
 WHERE id='56000000-0000-7000-8005-000000000010' RETURNING * INTO STRICT accepted;
 INSERT INTO audit.audit_logs(merchant_id,store_id,action,resource_type,resource_id,
  old_data,new_data,ip_address,created_at)
 VALUES(accepted.merchant_id,accepted.store_id,'fulfillment.acknowledged','FULFILLMENT_HOLD',accepted.id,
  jsonb_build_object('state','HOLD_PENDING'),jsonb_build_object('state',accepted.state,
   'ack_id',accepted.ack_id,'api_key_id',accepted.acknowledged_by_api_key_id,
   'processing_result',accepted.processing_result,'merchant_order_status',accepted.merchant_order_status,
   'event_id',accepted.event_id,'delivery_id',accepted.delivery_id),'203.0.113.56',n);

 UPDATE fulfillment.holds SET state='MANUAL_REVIEW',acknowledged_at=n,manual_review_at=n,
  acknowledged_by_api_key_id='56000000-0000-7000-8000-000000000003',
  processing_result='REJECTED',merchant_order_status='ORDER.11',
  idempotency_key_hash=decode(repeat('cc',32),'hex'),
  request_fingerprint=decode(repeat('dd',32),'hex'),version=version+1,updated_at=n
 WHERE id='56000000-0000-7000-8005-000000000011' RETURNING * INTO STRICT rejected;
 INSERT INTO audit.audit_logs(merchant_id,store_id,action,resource_type,resource_id,
  old_data,new_data,ip_address,created_at)
 VALUES(rejected.merchant_id,rejected.store_id,'fulfillment.acknowledged','FULFILLMENT_HOLD',rejected.id,
  jsonb_build_object('state','HOLD_PENDING'),jsonb_build_object('state',rejected.state,
   'ack_id',rejected.ack_id,'api_key_id',rejected.acknowledged_by_api_key_id,
   'processing_result',rejected.processing_result,'merchant_order_status',rejected.merchant_order_status,
   'event_id',rejected.event_id,'delivery_id',rejected.delivery_id),'203.0.113.56',n);
 INSERT INTO infra.outbox_events(event_id,aggregate_type,aggregate_id,aggregate_version,event_type,payload,available_at)
 VALUES('evt_'||repeat('e',32),'INVOICE',rejected.invoice_id,rejected.invoice_version,
  'fulfillment.manual_review',jsonb_build_object('ack_id',rejected.ack_id,'invoice_id',rejected.invoice_id,
   'event_id',rejected.event_id,'delivery_id',rejected.delivery_id,'reason','MERCHANT_REJECTED',
   'processing_result',rejected.processing_result,'merchant_order_status',rejected.merchant_order_status),n);
 INSERT INTO audit.audit_logs(merchant_id,store_id,action,resource_type,resource_id,
  old_data,new_data,reason,ip_address,created_at)
 VALUES(rejected.merchant_id,rejected.store_id,'fulfillment.rejected','FULFILLMENT_HOLD',rejected.id,
  jsonb_build_object('state','HOLD_PENDING'),
  jsonb_build_object('state','MANUAL_REVIEW','processing_result','REJECTED'),
  'merchant rejected paid event processing','203.0.113.56',n);
END
$fixture$;
RESET ROLE`); err != nil {
		t.Fatal(err)
	}
	transition := sha256.Sum256([]byte("fulfillment-hold-ack-real-acknowledgements"))
	capability := schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability{
		state: &schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapabilityState{transitionSHA256: transition},
	}
	adapter := schema56PostgresAdminPlaneFulfillmentHoldACKPG16Transaction{transaction: transaction}
	rows, err := adapter.loadFulfillmentHoldACKRows(ctx, capability, schema56PostgresAdminPlaneFulfillmentHoldACKAuditSQL())
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 || rows[0][3] != "ACKNOWLEDGED" || rows[1][3] != "MANUAL_REVIEW" {
		t.Fatalf("real ACK rows = %v", rows)
	}
	digest, err := schema56PostgresAdminPlaneAuditFulfillmentHoldACK(ctx, capability, adapter)
	if err != nil || digest == ([sha256.Size]byte{}) {
		t.Fatalf("real ACK audit = %x/%v rows=%v", digest, err, rows)
	}
	if _, err := transaction.ExecContext(ctx, `
SET LOCAL session_replication_role='replica';
UPDATE audit.audit_logs
SET new_data=new_data||'{"processing_result":"ACCEPTED"}'::jsonb
WHERE action='fulfillment.rejected' AND resource_id='56000000-0000-7000-8005-000000000011';
SET LOCAL session_replication_role='origin'`); err != nil {
		t.Fatal(err)
	}
	if drift, driftErr := schema56PostgresAdminPlaneAuditFulfillmentHoldACK(ctx, capability, adapter); !errors.Is(driftErr, errSchema56PostgresAdminPlaneFulfillmentHoldACKAudit) || drift != ([sha256.Size]byte{}) {
		t.Fatalf("rewritten rejection evidence = %x/%v", drift, driftErr)
	}
	if err := transaction.Rollback(); err != nil {
		t.Fatal(err)
	}
	t.Log("SCHEMA56_POSTGRES_ADMIN_PLANE_FULFILLMENT_HOLD_ACK_AUDIT_POSITIVE_PG16_OK|1")
}
