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

type schema56PostgresAdminPlaneV2AuthoritativeTransferPG16Transaction struct{ transaction *sql.Tx }

func (transaction schema56PostgresAdminPlaneV2AuthoritativeTransferPG16Transaction) loadV2AuthoritativeTransferRows(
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
	if err != nil || len(columns) != schema56PostgresAdminPlaneV2AuthoritativeTransferRawWidth {
		return nil, errSchema56PostgresAdminPlaneV2AuthoritativeTransferAudit
	}
	result := make([][]string, 0)
	for rows.Next() {
		values := make([]sql.NullString, schema56PostgresAdminPlaneV2AuthoritativeTransferRawWidth)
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
				return nil, errSchema56PostgresAdminPlaneV2AuthoritativeTransferAudit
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

func schema56PostgresAdminPlaneRunV2AuthoritativeTransferPG16(
	t *testing.T, databaseURL, marker string, expectedRows int,
) {
	t.Helper()
	if databaseURL == "" {
		t.Skip("set V2 authoritative transfer PG16 database URL")
	}
	database, err := sql.Open("pgx", databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	database.SetMaxOpenConns(1)
	database.SetMaxIdleConns(1)
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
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
	capability := schema56PostgresAdminPlaneV2AuthoritativeTransferCapability()
	adapter := schema56PostgresAdminPlaneV2AuthoritativeTransferPG16Transaction{transaction: transaction}
	rows, err := adapter.loadV2AuthoritativeTransferRows(ctx, capability, schema56PostgresAdminPlaneV2AuthoritativeTransferAuditSQL())
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != expectedRows {
		t.Fatalf("V2 authoritative rows = %d, want %d: %v", len(rows), expectedRows, rows)
	}
	digest, err := schema56PostgresAdminPlaneAuditV2AuthoritativeTransfers(ctx, capability, adapter)
	if err != nil || digest == ([sha256.Size]byte{}) {
		t.Fatalf("V2 authoritative audit = %x/%v rows=%v", digest, err, rows)
	}
	if expectedRows > 0 {
		if _, err := transaction.ExecContext(ctx, `
SET LOCAL session_replication_role='replica';
UPDATE chain.chain_dual_discovery_event_decisions
SET fact_fingerprint_sha256 = decode(repeat('ab', 32), 'hex')
WHERE blockchain_transaction_id = (
	SELECT id FROM chain.blockchain_transactions
	WHERE discovery_contract_version = 2
	ORDER BY network, txid, event_index
	LIMIT 1
);
SET LOCAL session_replication_role='origin'`); err != nil {
			t.Fatal(err)
		}
		drift, driftErr := schema56PostgresAdminPlaneAuditV2AuthoritativeTransfers(ctx, capability, adapter)
		if !errors.Is(driftErr, errSchema56PostgresAdminPlaneV2AuthoritativeTransferAudit) ||
			drift != ([sha256.Size]byte{}) {
			t.Fatalf("drifted V2 authority = %x/%v", drift, driftErr)
		}
	}
	if err := transaction.Rollback(); err != nil {
		t.Fatal(err)
	}
	t.Log(marker)
}

func TestSchema56PostgresAdminPlaneV2AuthoritativeTransferAuditPG16QueryABI(t *testing.T) {
	schema56PostgresAdminPlaneRunV2AuthoritativeTransferPG16(
		t,
		os.Getenv("W2CPAY_SCHEMA56_AUTHORITY_CLASSIFIER_DATABASE_URL"),
		"SCHEMA56_POSTGRES_ADMIN_PLANE_V2_AUTHORITATIVE_TRANSFER_AUDIT_PG16_OK|1",
		0,
	)
}

func TestSchema56PostgresAdminPlaneV2AuthoritativeTransferAuditPG16SQL088Committed(t *testing.T) {
	schema56PostgresAdminPlaneRunV2AuthoritativeTransferPG16(
		t,
		os.Getenv("W2CPAY_SCHEMA56_SQL088_DATABASE_URL"),
		"SCHEMA56_POSTGRES_ADMIN_PLANE_V2_AUTHORITATIVE_TRANSFER_AUDIT_SQL088_PG16_OK|1",
		1,
	)
}
