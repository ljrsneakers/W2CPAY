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

type schema56PostgresAdminPlaneAllocationOwnershipPG16Transaction struct {
	transaction *sql.Tx
}

func (transaction schema56PostgresAdminPlaneAllocationOwnershipPG16Transaction) loadAllocationGlobalOwnershipRows(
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
	if err != nil || len(columns) != schema56PostgresAdminPlaneAllocationRawWidth {
		return nil, errSchema56PostgresAdminPlaneAllocationOwnershipAudit
	}
	result := make([][]string, 0)
	for rows.Next() {
		values := make([]sql.NullString, schema56PostgresAdminPlaneAllocationRawWidth)
		destinations := make([]any, schema56PostgresAdminPlaneAllocationRawWidth)
		for index := range values {
			destinations[index] = &values[index]
		}
		if err := rows.Scan(destinations...); err != nil {
			return nil, err
		}
		row := make([]string, schema56PostgresAdminPlaneAllocationRawWidth)
		for index, value := range values {
			if !value.Valid {
				return nil, errSchema56PostgresAdminPlaneAllocationOwnershipAudit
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

func TestSchema56PostgresAdminPlaneAllocationOwnershipAuditPG16EmptyABI(t *testing.T) {
	databaseURL := os.Getenv("W2CPAY_SCHEMA56_AUTHORITY_CLASSIFIER_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("set W2CPAY_SCHEMA56_AUTHORITY_CLASSIFIER_DATABASE_URL for PG16 allocation audit ABI evidence")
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
	transaction, err := connection.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead})
	if err != nil {
		t.Fatal(err)
	}
	defer transaction.Rollback()
	transition := sha256.Sum256([]byte("pg16-empty-allocation-ownership"))
	capability := schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability{
		state: &schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapabilityState{
			transitionSHA256: transition,
		},
	}
	adapter := schema56PostgresAdminPlaneAllocationOwnershipPG16Transaction{transaction: transaction}
	rows, err := adapter.loadAllocationGlobalOwnershipRows(
		ctx, capability, schema56PostgresAdminPlaneAllocationOwnershipAuditSQL(),
	)
	if err != nil || len(rows) != 0 {
		t.Fatalf("empty allocation ownership rows = %d/%v", len(rows), err)
	}
	digest, err := schema56PostgresAdminPlaneAuditAllocationGlobalOwnership(ctx, capability, adapter)
	if err != nil || digest == ([sha256.Size]byte{}) {
		t.Fatalf("empty allocation ownership audit = %x/%v", digest, err)
	}
	if err := transaction.Rollback(); err != nil {
		t.Fatal(err)
	}
	t.Log("SCHEMA56_POSTGRES_ADMIN_PLANE_ALLOCATION_GLOBAL_OWNERSHIP_AUDIT_PG16_OK|1")
}

func TestSchema56PostgresAdminPlaneAllocationOwnershipAuditPG16SQL088CommittedV1(t *testing.T) {
	databaseURL := os.Getenv("W2CPAY_SCHEMA56_SQL088_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("set W2CPAY_SCHEMA56_SQL088_DATABASE_URL for committed allocation ownership evidence")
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
	var beforePID int64
	if err := connection.QueryRowContext(ctx, `SELECT pg_backend_pid()::bigint`).Scan(&beforePID); err != nil {
		t.Fatal(err)
	}
	transaction, err := connection.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead})
	if err != nil {
		t.Fatal(err)
	}
	defer transaction.Rollback()
	var beforeXID sql.NullInt64
	if err := transaction.QueryRowContext(ctx, `SELECT txid_current_if_assigned()::bigint`).Scan(&beforeXID); err != nil {
		t.Fatal(err)
	}
	if beforeXID.Valid {
		t.Fatalf("allocation ownership transaction already has xid %d", beforeXID.Int64)
	}
	transition := sha256.Sum256([]byte("pg16-sql088-allocation-ownership"))
	capability := schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability{
		state: &schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapabilityState{
			transitionSHA256: transition,
		},
	}
	adapter := schema56PostgresAdminPlaneAllocationOwnershipPG16Transaction{transaction: transaction}
	rows, err := adapter.loadAllocationGlobalOwnershipRows(
		ctx, capability, schema56PostgresAdminPlaneAllocationOwnershipAuditSQL(),
	)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || len(rows[0]) != schema56PostgresAdminPlaneAllocationRawWidth ||
		rows[0][10] != "1" || rows[0][36] != "1" || rows[0][37] != "1" {
		t.Fatalf("SQL088 allocation ownership shape = %d/%v", len(rows), rows)
	}
	digest, err := schema56PostgresAdminPlaneAuditAllocationGlobalOwnership(ctx, capability, adapter)
	if err != nil || digest == ([sha256.Size]byte{}) {
		t.Fatalf("SQL088 allocation ownership audit = %x/%v", digest, err)
	}
	var afterPID int64
	if err := transaction.QueryRowContext(ctx, `SELECT pg_backend_pid()::bigint`).Scan(&afterPID); err != nil {
		t.Fatal(err)
	}
	if beforePID <= 0 || afterPID != beforePID {
		t.Fatalf("allocation ownership backend PID before/after = %d/%d", beforePID, afterPID)
	}
	var afterXID sql.NullInt64
	if err := transaction.QueryRowContext(ctx, `SELECT txid_current_if_assigned()::bigint`).Scan(&afterXID); err != nil {
		t.Fatal(err)
	}
	if afterXID.Valid {
		t.Fatalf("allocation ownership audit assigned write xid %d", afterXID.Int64)
	}
	if err := transaction.Rollback(); err != nil {
		t.Fatal(err)
	}
	t.Log("SCHEMA56_POSTGRES_ADMIN_PLANE_ALLOCATION_GLOBAL_OWNERSHIP_AUDIT_SQL088_PG16_OK|1")
}
