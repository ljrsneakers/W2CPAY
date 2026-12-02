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

type schema56PostgresAdminPlaneImmutableMatchingWindowPG16Transaction struct{ transaction *sql.Tx }

func (transaction schema56PostgresAdminPlaneImmutableMatchingWindowPG16Transaction) loadImmutableMatchingWindowRows(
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
	if err != nil || len(columns) != schema56PostgresAdminPlaneImmutableMatchingWindowRawWidth {
		return nil, errSchema56PostgresAdminPlaneImmutableMatchingWindowAudit
	}
	result := make([][]string, 0)
	for rows.Next() {
		values := make([]sql.NullString, schema56PostgresAdminPlaneImmutableMatchingWindowRawWidth)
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
				return nil, errSchema56PostgresAdminPlaneImmutableMatchingWindowAudit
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

func schema56PostgresAdminPlaneRunImmutableMatchingWindowPG16(
	t *testing.T, databaseURL, marker string, expectedRows int,
) {
	t.Helper()
	if databaseURL == "" {
		t.Skip("set immutable matching-window PG16 database URL")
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
	adapter := schema56PostgresAdminPlaneImmutableMatchingWindowPG16Transaction{transaction: transaction}
	rows, err := adapter.loadImmutableMatchingWindowRows(ctx, capability, schema56PostgresAdminPlaneImmutableMatchingWindowAuditSQL())
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != expectedRows {
		t.Fatalf("immutable matching-window rows = %d, want %d: %v", len(rows), expectedRows, rows)
	}
	digest, err := schema56PostgresAdminPlaneAuditImmutableMatchingWindow(ctx, capability, adapter)
	if err != nil || digest == ([sha256.Size]byte{}) {
		t.Fatalf("immutable matching-window audit = %x/%v rows=%v", digest, err, rows)
	}
	for _, row := range rows {
		if row[9] != "IN_WINDOW" {
			t.Fatalf("unexpected eligibility = %v", row)
		}
	}
	if err := transaction.Rollback(); err != nil {
		t.Fatal(err)
	}
	t.Log(marker)
}

func TestSchema56PostgresAdminPlaneImmutableMatchingWindowAuditPG16QueryABI(t *testing.T) {
	schema56PostgresAdminPlaneRunImmutableMatchingWindowPG16(
		t,
		os.Getenv("W2CPAY_SCHEMA56_AUTHORITY_CLASSIFIER_DATABASE_URL"),
		"SCHEMA56_POSTGRES_ADMIN_PLANE_IMMUTABLE_MATCHING_WINDOW_AUDIT_PG16_OK|1",
		0,
	)
}

func TestSchema56PostgresAdminPlaneImmutableMatchingWindowAuditPG16SQL088Committed(t *testing.T) {
	schema56PostgresAdminPlaneRunImmutableMatchingWindowPG16(
		t,
		os.Getenv("W2CPAY_SCHEMA56_SQL088_DATABASE_URL"),
		"SCHEMA56_POSTGRES_ADMIN_PLANE_IMMUTABLE_MATCHING_WINDOW_AUDIT_SQL088_PG16_OK|1",
		1,
	)
}

func TestSchema56PostgresAdminPlaneImmutableMatchingWindowAuditPG16Positive(t *testing.T) {
	databaseURL := os.Getenv("W2CPAY_SCHEMA56_AUTHORITY_CLASSIFIER_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("set immutable matching-window PG16 database URL")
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
INSERT INTO chain.chain_assets(id,currency_id,network,chain_id,asset_code,token_standard,
 contract_address,contract_address_canonical,decimals,finality_policy,status,config_version)
VALUES('58000000-0000-7000-8000-000000000001','58000000-0000-7000-8000-000000000002',
	 'TRON','mainnet','USDT','TRC20','TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t',
 decode('41a614f803b6fd780986a42c78ec9c7f77e6ded13c','hex'),6,'SOLIDIFIED','ACTIVE',1);
INSERT INTO wallet.wallets(id,merchant_id,chain_asset_id,network,asset,address,address_canonical,
 status,health_status,ownership_status,compliance_status,version)
VALUES('58000000-0000-7000-8000-000000000003','58000000-0000-7000-8000-000000000004',
 '58000000-0000-7000-8000-000000000001','TRON','USDT','T111111111111111111111111111111111',
 decode('41'||repeat('59',20),'hex'),'ACTIVE','HEALTHY','VERIFIED','CLEAR',7);
INSERT INTO payments.invoices(id,invoice_no,payment_intent_id,attempt_no,merchant_id,store_id,
 wallet_id,chain_asset_id,network,asset,token_contract,asset_decimals,base_payment_amount,
 expected_payment_amount,base_amount_atomic,expected_amount_atomic,payment_address,
 payment_address_canonical,exchange_rate_quote_id,exchange_rate,rate_source,
 quote_valid_until_at_creation,status,funding_outcome,invoice_version,checkout_token_hash,
 checkout_token_ciphertext,checkout_token_nonce,checkout_token_key_version,created_at,expires_at,
 matching_until,reuse_after)
VALUES('58000000-0000-7000-8000-000000000005','inv_58000000000000000000000000',
 '58000000-0000-7000-8000-000000000006',1,'58000000-0000-7000-8000-000000000004',
 '58000000-0000-7000-8000-000000000007','58000000-0000-7000-8000-000000000003',
 '58000000-0000-7000-8000-000000000001','TRON','USDT',
 'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t',6,1,1,1000000,1000000,
 'T111111111111111111111111111111111',decode('41'||repeat('59',20),'hex'),
 '58000000-0000-7000-8000-000000000008',1,'S56_WINDOW',
 '2026-08-19 01:05:00+00','PAID','EXACT',4,decode(repeat('58',32),'hex'),
 decode(repeat('59',16),'hex'),decode(repeat('5a',12),'hex'),1,
 '2026-08-19 01:00:00+00','2026-08-19 03:00:00+00',
 '2026-08-19 04:00:00+00','2026-08-19 05:00:00+00');
INSERT INTO payments.invoice_amount_reservations(id,invoice_id,store_id,wallet_id,chain_asset_id,
 base_amount_atomic,expected_amount_atomic,base_bucket_id,suffix_config_version,suffix_units,
 suffix_scale,reserved_at,expires_at,reuse_after)
VALUES('58000000-0000-7000-8000-000000000009','58000000-0000-7000-8000-000000000005',
 '58000000-0000-7000-8000-000000000007','58000000-0000-7000-8000-000000000003',
 '58000000-0000-7000-8000-000000000001',1000000,1000000,
 '58000000-0000-7000-8000-000000000010',1,0,6,'2026-08-19 01:00:00+00',
 '2026-08-19 03:00:00+00','2026-08-19 05:00:00+00');
	INSERT INTO chain.blockchain_transactions(id,network,chain_asset_id,txid,event_index,block_number,
	 block_hash,token_contract,from_address,to_address,from_address_canonical,to_address_canonical,
	 amount,amount_atomic,transaction_status,confirmation_status,finality_status,match_status,
	 block_timestamp,first_seen_at,discovery_contract_version,discovery_provider_group_id,
	 discovery_provider_group_config_version,discovery_provider_id,discovery_provider_config_version,
	 discovery_endpoint_id,discovery_endpoint_config_version,discovery_event_fingerprint_sha256,
	 raw_response_digest_sha256,last_seen_at)
VALUES('58000000-0000-7000-8000-000000000011','TRON',
 '58000000-0000-7000-8000-000000000001',repeat('5b',32),0,580,
 repeat('5c',32),'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t',
 'T222222222222222222222222222222222','T111111111111111111111111111111111',
 decode('41'||repeat('5d',20),'hex'),decode('41'||repeat('59',20),'hex'),1,1000000,
	 'SUCCESS','CONFIRMED','SATISFIED','ALLOCATED','2026-08-19 02:00:00+00',
	 '2026-08-19 02:01:00+00',2,'58000000-0000-7000-8000-000000000013',1,
	 '58000000-0000-7000-8000-000000000014',1,'58000000-0000-7000-8000-000000000015',1,
	 decode(repeat('5f',32),'hex'),decode(repeat('60',32),'hex'),'2026-08-19 02:02:00+00');
	INSERT INTO payments.payment_allocations(id,invoice_id,blockchain_transaction_id,
	 allocated_amount_atomic,match_method,status,reservation_id,discovery_batch_id,
	 wallet_compliance_check_id,match_contract_version,match_evidence_sha256,
	 finality_decision_id,confirmed_at,created_at)
VALUES('58000000-0000-7000-8000-000000000012','58000000-0000-7000-8000-000000000005',
 '58000000-0000-7000-8000-000000000011',1000000,'EXACT_AMOUNT','CONFIRMED',
	 '58000000-0000-7000-8000-000000000009','58000000-0000-7000-8000-000000000016',
	 '58000000-0000-7000-8000-000000000017',1,decode(repeat('61',32),'hex'),
	 '58000000-0000-7000-8000-000000000018','2026-08-19 02:31:00+00',
	 '2026-08-19 02:30:00+00');
RESET ROLE;
SET LOCAL session_replication_role='origin'`); err != nil {
		t.Fatal(err)
	}
	transition := sha256.Sum256([]byte("immutable-matching-window-positive"))
	capability := schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability{
		state: &schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapabilityState{transitionSHA256: transition},
	}
	adapter := schema56PostgresAdminPlaneImmutableMatchingWindowPG16Transaction{transaction: transaction}
	rows, err := adapter.loadImmutableMatchingWindowRows(ctx, capability, schema56PostgresAdminPlaneImmutableMatchingWindowAuditSQL())
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0][9] != "IN_WINDOW" {
		t.Fatalf("immutable matching-window evidence = %v", rows)
	}
	digest, err := schema56PostgresAdminPlaneAuditImmutableMatchingWindow(ctx, capability, adapter)
	if err != nil || digest == ([sha256.Size]byte{}) {
		t.Fatalf("immutable matching-window audit = %x/%v rows=%v", digest, err, rows)
	}
	if _, err := transaction.ExecContext(ctx, `
SET LOCAL session_replication_role='replica';
UPDATE wallet.wallets SET address_canonical=decode('41'||repeat('5e',20),'hex')
 WHERE id='58000000-0000-7000-8000-000000000003';
SET LOCAL session_replication_role='origin'`); err != nil {
		t.Fatal(err)
	}
	if drift, driftErr := schema56PostgresAdminPlaneAuditImmutableMatchingWindow(ctx, capability, adapter); !errors.Is(driftErr, errSchema56PostgresAdminPlaneImmutableMatchingWindowAudit) || drift != ([sha256.Size]byte{}) {
		t.Fatalf("drifted matching-window evidence = %x/%v", drift, driftErr)
	}
	if err := transaction.Rollback(); err != nil {
		t.Fatal(err)
	}
	t.Log("SCHEMA56_POSTGRES_ADMIN_PLANE_IMMUTABLE_MATCHING_WINDOW_AUDIT_POSITIVE_PG16_OK|1")
}
