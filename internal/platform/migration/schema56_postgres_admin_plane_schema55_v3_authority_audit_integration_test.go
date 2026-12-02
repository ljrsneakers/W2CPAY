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

type schema56PostgresAdminPlaneV3AuthorityPG16Transaction struct{ transaction *sql.Tx }

func (transaction schema56PostgresAdminPlaneV3AuthorityPG16Transaction) loadV3AuthorityRows(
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
	if err != nil || len(columns) != schema56PostgresAdminPlaneV3AuthorityRawWidth {
		return nil, errSchema56PostgresAdminPlaneV3AuthorityAudit
	}
	result := make([][]string, 0)
	for rows.Next() {
		values := make([]sql.NullString, schema56PostgresAdminPlaneV3AuthorityRawWidth)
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
				return nil, errSchema56PostgresAdminPlaneV3AuthorityAudit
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

func schema56PostgresAdminPlaneRunV3AuthorityPG16(t *testing.T, databaseURL, marker string, expectedRows int) {
	t.Helper()
	if databaseURL == "" {
		t.Skip("set V3 authority PG16 database URL")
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
	capability := schema56PostgresAdminPlaneV3AuthorityCapability()
	adapter := schema56PostgresAdminPlaneV3AuthorityPG16Transaction{transaction: transaction}
	rows, err := adapter.loadV3AuthorityRows(ctx, capability, schema56PostgresAdminPlaneV3AuthorityAuditSQL())
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != expectedRows {
		t.Fatalf("V3 authority rows = %d, want %d: %v", len(rows), expectedRows, rows)
	}
	digest, err := schema56PostgresAdminPlaneAuditV3Authority(ctx, capability, adapter)
	if err != nil || digest == ([sha256.Size]byte{}) {
		t.Fatalf("V3 authority audit = %x/%v rows=%v", digest, err, rows)
	}
	if expectedRows > 0 {
		if _, err := transaction.ExecContext(ctx, `
SET LOCAL session_replication_role='replica';
UPDATE chain.chain_discovery_transaction_provenance_v1
SET activation_attribution='AMBIGUOUS', activation_attestation_id=NULL
WHERE blockchain_transaction_id = (
	SELECT id FROM chain.blockchain_transactions
	WHERE discovery_contract_version = 3
	ORDER BY network, txid, event_index
	LIMIT 1
);
SET LOCAL session_replication_role='origin'`); err != nil {
			t.Fatal(err)
		}
		drift, driftErr := schema56PostgresAdminPlaneAuditV3Authority(ctx, capability, adapter)
		if !errors.Is(driftErr, errSchema56PostgresAdminPlaneV3AuthorityAudit) || drift != ([sha256.Size]byte{}) {
			t.Fatalf("drifted V3 authority = %x/%v", drift, driftErr)
		}
	}
	if err := transaction.Rollback(); err != nil {
		t.Fatal(err)
	}
	t.Log(marker)
}

func TestSchema56PostgresAdminPlaneV3AuthorityAuditPG16QueryABI(t *testing.T) {
	schema56PostgresAdminPlaneRunV3AuthorityPG16(
		t,
		os.Getenv("W2CPAY_SCHEMA56_AUTHORITY_CLASSIFIER_DATABASE_URL"),
		"SCHEMA56_POSTGRES_ADMIN_PLANE_V3_AUTHORITY_AUDIT_PG16_OK|1",
		0,
	)
}

func TestSchema56PostgresAdminPlaneV3AuthorityAuditPG16SQL088Committed(t *testing.T) {
	schema56PostgresAdminPlaneRunV3AuthorityPG16(
		t,
		os.Getenv("W2CPAY_SCHEMA56_SQL088_DATABASE_URL"),
		"SCHEMA56_POSTGRES_ADMIN_PLANE_V3_AUTHORITY_AUDIT_SQL088_PG16_OK|1",
		1,
	)
}
