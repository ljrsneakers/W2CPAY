package migration

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"os"
	"testing"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
)

type schema56PostgresAdminPlaneInvoiceFundingProjectionPG16Transaction struct {
	transaction *sql.Tx
}

func (transaction schema56PostgresAdminPlaneInvoiceFundingProjectionPG16Transaction) loadInvoiceFundingProjectionRows(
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
	if err != nil || len(columns) != schema56PostgresAdminPlaneInvoiceFundingProjectionRawWidth {
		return nil, errSchema56PostgresAdminPlaneInvoiceFundingProjectionAudit
	}
	result := make([][]string, 0)
	for rows.Next() {
		values := make([]sql.NullString, schema56PostgresAdminPlaneInvoiceFundingProjectionRawWidth)
		destinations := make([]any, schema56PostgresAdminPlaneInvoiceFundingProjectionRawWidth)
		for index := range values {
			destinations[index] = &values[index]
		}
		if err := rows.Scan(destinations...); err != nil {
			return nil, err
		}
		row := make([]string, schema56PostgresAdminPlaneInvoiceFundingProjectionRawWidth)
		for index, value := range values {
			if !value.Valid {
				return nil, errSchema56PostgresAdminPlaneInvoiceFundingProjectionAudit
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

func TestSchema56PostgresAdminPlaneInvoiceFundingProjectionAuditPG16QueryABI(t *testing.T) {
	databaseURL := os.Getenv("W2CPAY_SCHEMA56_AUTHORITY_CLASSIFIER_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("set W2CPAY_SCHEMA56_AUTHORITY_CLASSIFIER_DATABASE_URL for PG16 funding ABI evidence")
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
	transaction, err := connection.BeginTx(ctx, &sql.TxOptions{
		Isolation: sql.LevelRepeatableRead,
		ReadOnly:  false,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer transaction.Rollback()
	var beforePID int64
	var beforeXID sql.NullInt64
	if err := transaction.QueryRowContext(
		ctx, `SELECT pg_backend_pid()::bigint,txid_current_if_assigned()::bigint`,
	).Scan(&beforePID, &beforeXID); err != nil {
		t.Fatal(err)
	}
	if beforeXID.Valid {
		t.Fatalf("funding transaction already has xid %d", beforeXID.Int64)
	}
	transition := sha256.Sum256([]byte("pg16-invoice-funding-projection"))
	capability := schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability{
		state: &schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapabilityState{
			transitionSHA256: transition,
		},
	}
	digest, err := schema56PostgresAdminPlaneAuditInvoiceFundingProjection(
		ctx, capability,
		schema56PostgresAdminPlaneInvoiceFundingProjectionPG16Transaction{transaction: transaction},
	)
	if err != nil || digest == ([sha256.Size]byte{}) {
		t.Fatalf("PG16 funding ABI = %x/%v", digest, err)
	}
	var afterPID int64
	var afterXID sql.NullInt64
	if err := transaction.QueryRowContext(
		ctx, `SELECT pg_backend_pid()::bigint,txid_current_if_assigned()::bigint`,
	).Scan(&afterPID, &afterXID); err != nil {
		t.Fatal(err)
	}
	if beforePID <= 0 || afterPID != beforePID || afterXID.Valid {
		t.Fatalf("funding backend/xid before-after = %d/%d/%v", beforePID, afterPID, afterXID)
	}
	if err := transaction.Rollback(); err != nil {
		t.Fatal(err)
	}
	t.Log("SCHEMA56_POSTGRES_ADMIN_PLANE_INVOICE_FUNDING_PROJECTION_AUDIT_PG16_OK|1")
}

func TestSchema56PostgresAdminPlaneInvoiceFundingProjectionAuditPG16SQL088Committed(t *testing.T) {
	databaseURL := os.Getenv("W2CPAY_SCHEMA56_SQL088_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("set W2CPAY_SCHEMA56_SQL088_DATABASE_URL for committed funding projection evidence")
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
	transaction, err := connection.BeginTx(ctx, &sql.TxOptions{
		Isolation: sql.LevelRepeatableRead,
		ReadOnly:  false,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer transaction.Rollback()
	var beforePID int64
	var beforeXID sql.NullInt64
	if err := transaction.QueryRowContext(
		ctx, `SELECT pg_backend_pid()::bigint,txid_current_if_assigned()::bigint`,
	).Scan(&beforePID, &beforeXID); err != nil {
		t.Fatal(err)
	}
	if beforeXID.Valid {
		t.Fatalf("SQL088 funding transaction already has xid %d", beforeXID.Int64)
	}
	transition := sha256.Sum256([]byte("pg16-sql088-invoice-funding-projection"))
	capability := schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability{
		state: &schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapabilityState{
			transitionSHA256: transition,
		},
	}
	adapter := schema56PostgresAdminPlaneInvoiceFundingProjectionPG16Transaction{transaction: transaction}
	rows, err := adapter.loadInvoiceFundingProjectionRows(
		ctx, capability, schema56PostgresAdminPlaneInvoiceFundingProjectionAuditSQL(),
	)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 {
		t.Fatalf("SQL088 funding row count = %d, want 1: %v", len(rows), rows)
	}
	row := rows[0]
	if len(row) != schema56PostgresAdminPlaneInvoiceFundingProjectionRawWidth ||
		row[1] != row[2] || row[1] != row[3] || row[1] != row[4] ||
		row[5] != "EXACT" || row[6] != "PAID" || row[7] != "false" || row[8] != "4" {
		t.Fatalf("SQL088 funding row = %v", row)
	}
	digest, err := schema56PostgresAdminPlaneAuditInvoiceFundingProjection(ctx, capability, adapter)
	if err != nil || digest == ([sha256.Size]byte{}) {
		t.Fatalf("SQL088 funding result = %x/%v", digest, err)
	}
	var afterPID int64
	var afterXID sql.NullInt64
	if err := transaction.QueryRowContext(
		ctx, `SELECT pg_backend_pid()::bigint,txid_current_if_assigned()::bigint`,
	).Scan(&afterPID, &afterXID); err != nil {
		t.Fatal(err)
	}
	if beforePID <= 0 || afterPID != beforePID || afterXID.Valid {
		t.Fatalf("SQL088 funding backend/xid before-after = %d/%d/%v", beforePID, afterPID, afterXID)
	}
	if err := transaction.Rollback(); err != nil {
		t.Fatal(err)
	}
	t.Log("SCHEMA56_POSTGRES_ADMIN_PLANE_INVOICE_FUNDING_PROJECTION_AUDIT_SQL088_PG16_OK|1")
}
