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

type schema56PostgresAdminPlaneUnallocatedAuthorityPG16Transaction struct {
	transaction *sql.Tx
}

func (transaction schema56PostgresAdminPlaneUnallocatedAuthorityPG16Transaction) loadUnallocatedPositiveAuthorityRows(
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
	if err != nil || len(columns) != 10 {
		return nil, errSchema56PostgresAdminPlaneUnallocatedAuthorityAudit
	}
	result := make([][]string, 0)
	for rows.Next() {
		values := make([]sql.NullString, 10)
		destinations := make([]any, 10)
		for index := range values {
			destinations[index] = &values[index]
		}
		if err := rows.Scan(destinations...); err != nil {
			return nil, err
		}
		row := make([]string, 10)
		for index, value := range values {
			if !value.Valid {
				return nil, errSchema56PostgresAdminPlaneUnallocatedAuthorityAudit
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

func TestSchema56PostgresAdminPlaneUnallocatedAuthorityAuditPG16QueryABI(t *testing.T) {
	databaseURL := os.Getenv("W2CPAY_SCHEMA56_AUTHORITY_CLASSIFIER_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("set W2CPAY_SCHEMA56_AUTHORITY_CLASSIFIER_DATABASE_URL for PG16 audit ABI evidence")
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
	transaction, err := connection.BeginTx(ctx, &sql.TxOptions{
		Isolation: sql.LevelRepeatableRead,
		ReadOnly:  false,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer transaction.Rollback()
	var isolation, readOnly string
	if err := transaction.QueryRowContext(
		ctx,
		`SELECT current_setting('transaction_isolation'), current_setting('transaction_read_only')`,
	).Scan(&isolation, &readOnly); err != nil {
		t.Fatal(err)
	}
	if isolation != "repeatable read" || readOnly != "off" {
		t.Fatalf("audit transaction mode = %q/%q", isolation, readOnly)
	}
	transitionSHA256 := sha256.Sum256([]byte("pg16-unallocated-authority-audit"))
	capability := schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability{
		state: &schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapabilityState{
			transitionSHA256: transitionSHA256,
		},
	}
	digest, err := schema56PostgresAdminPlaneAuditUnallocatedPositiveAuthority(
		ctx,
		capability,
		schema56PostgresAdminPlaneUnallocatedAuthorityPG16Transaction{transaction: transaction},
	)
	if err != nil || digest == ([sha256.Size]byte{}) {
		t.Fatalf("PG16 audit ABI = %x/%v", digest, err)
	}
	var afterPID int64
	if err := transaction.QueryRowContext(ctx, `SELECT pg_backend_pid()::bigint`).Scan(&afterPID); err != nil {
		t.Fatal(err)
	}
	if beforePID <= 0 || afterPID != beforePID {
		t.Fatalf("audit backend PID before/after = %d/%d", beforePID, afterPID)
	}
	if err := transaction.Rollback(); err != nil {
		t.Fatal(err)
	}
	t.Log("SCHEMA56_POSTGRES_ADMIN_PLANE_UNALLOCATED_POSITIVE_AUTHORITY_AUDIT_PG16_OK|1")
}

func TestSchema56PostgresAdminPlaneUnallocatedAuthorityAuditPG16SQL088CommittedV3(t *testing.T) {
	databaseURL := os.Getenv("W2CPAY_SCHEMA56_SQL088_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("set W2CPAY_SCHEMA56_SQL088_DATABASE_URL for committed SQL088 evidence")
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
	transaction, err := connection.BeginTx(ctx, &sql.TxOptions{
		Isolation: sql.LevelRepeatableRead,
		ReadOnly:  false,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer transaction.Rollback()
	var beforeXID sql.NullInt64
	if err := transaction.QueryRowContext(ctx, `SELECT txid_current_if_assigned()::bigint`).Scan(&beforeXID); err != nil {
		t.Fatal(err)
	}
	if beforeXID.Valid {
		t.Fatalf("SQL088 audit transaction already has xid %d", beforeXID.Int64)
	}
	adapter := schema56PostgresAdminPlaneUnallocatedAuthorityPG16Transaction{transaction: transaction}
	transitionSHA256 := sha256.Sum256([]byte("pg16-sql088-unallocated-authority-audit"))
	capability := schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability{
		state: &schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapabilityState{
			transitionSHA256: transitionSHA256,
		},
	}
	rows, err := adapter.loadUnallocatedPositiveAuthorityRows(
		ctx, capability, schema56PostgresAdminPlaneUnallocatedAuthorityAuditSQL(),
	)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 {
		t.Fatalf("SQL088 authority row count = %d, want 2", len(rows))
	}
	var v2Count, v3Count int
	for _, row := range rows {
		if len(row) != 10 {
			t.Fatalf("SQL088 authority row width = %d", len(row))
		}
		switch row[5] {
		case "V2":
			v2Count++
			if row[8] != "SUCCESS|CONFIRMED|SATISFIED|V2_SHARED" || row[9] != "1" {
				t.Fatalf("SQL088 V2 proof/allocation = %q/%q", row[8], row[9])
			}
		case "V3":
			v3Count++
			if row[8] != "SUCCESS|CONFIRMED|SATISFIED|V3_EXACT" || row[9] != "0" {
				t.Fatalf("SQL088 V3 proof/allocation = %q/%q", row[8], row[9])
			}
		default:
			t.Fatalf("SQL088 authority version = %q", row[5])
		}
	}
	if v2Count != 1 || v3Count != 1 {
		t.Fatalf("SQL088 V2/V3 row count = %d/%d", v2Count, v3Count)
	}
	if digest, err := schema56PostgresAdminPlaneAuditUnallocatedPositiveAuthority(
		ctx, capability, adapter,
	); !errors.Is(err, errSchema56PostgresAdminPlaneUnallocatedAuthorityAudit) ||
		digest != ([sha256.Size]byte{}) {
		t.Fatalf("SQL088 unallocated authority result = %x/%v", digest, err)
	}
	var afterPID int64
	if err := transaction.QueryRowContext(ctx, `SELECT pg_backend_pid()::bigint`).Scan(&afterPID); err != nil {
		t.Fatal(err)
	}
	if beforePID <= 0 || afterPID != beforePID {
		t.Fatalf("SQL088 audit backend PID before/after = %d/%d", beforePID, afterPID)
	}
	var afterXID sql.NullInt64
	if err := transaction.QueryRowContext(ctx, `SELECT txid_current_if_assigned()::bigint`).Scan(&afterXID); err != nil {
		t.Fatal(err)
	}
	if afterXID.Valid {
		t.Fatalf("SQL088 audit assigned write xid %d", afterXID.Int64)
	}
	if err := transaction.Rollback(); err != nil {
		t.Fatal(err)
	}
	t.Log("SCHEMA56_POSTGRES_ADMIN_PLANE_UNALLOCATED_POSITIVE_AUTHORITY_AUDIT_SQL088_PG16_OK|1")
}
