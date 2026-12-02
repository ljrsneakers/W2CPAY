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

type schema56PostgresAdminPlaneCompetingSplitAuthorityPG16Transaction struct {
	transaction *sql.Tx
}

func (transaction schema56PostgresAdminPlaneCompetingSplitAuthorityPG16Transaction) loadCompetingSplitAuthorityRows(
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
	if err != nil || len(columns) != schema56PostgresAdminPlaneCompetingSplitAuthorityRawWidth {
		return nil, errSchema56PostgresAdminPlaneCompetingSplitAuthorityAudit
	}
	result := make([][]string, 0)
	for rows.Next() {
		values := make([]sql.NullString, schema56PostgresAdminPlaneCompetingSplitAuthorityRawWidth)
		destinations := make([]any, schema56PostgresAdminPlaneCompetingSplitAuthorityRawWidth)
		for index := range values {
			destinations[index] = &values[index]
		}
		if err := rows.Scan(destinations...); err != nil {
			return nil, err
		}
		row := make([]string, schema56PostgresAdminPlaneCompetingSplitAuthorityRawWidth)
		for index, value := range values {
			if !value.Valid {
				return nil, errSchema56PostgresAdminPlaneCompetingSplitAuthorityAudit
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

func TestSchema56PostgresAdminPlaneCompetingSplitAuthorityAuditPG16QueryABI(t *testing.T) {
	databaseURL := os.Getenv("W2CPAY_SCHEMA56_AUTHORITY_CLASSIFIER_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("set W2CPAY_SCHEMA56_AUTHORITY_CLASSIFIER_DATABASE_URL for PG16 competing-authority ABI evidence")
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
		t.Fatalf("audit transaction already has xid %d", beforeXID.Int64)
	}
	transition := sha256.Sum256([]byte("pg16-competing-authority-audit"))
	capability := schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability{
		state: &schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapabilityState{
			transitionSHA256: transition,
		},
	}
	digest, err := schema56PostgresAdminPlaneAuditCompetingSplitAuthority(
		ctx, capability,
		schema56PostgresAdminPlaneCompetingSplitAuthorityPG16Transaction{transaction: transaction},
	)
	if err != nil || digest == ([sha256.Size]byte{}) {
		t.Fatalf("PG16 competing-authority ABI = %x/%v", digest, err)
	}
	var afterPID int64
	var afterXID sql.NullInt64
	if err := transaction.QueryRowContext(
		ctx, `SELECT pg_backend_pid()::bigint,txid_current_if_assigned()::bigint`,
	).Scan(&afterPID, &afterXID); err != nil {
		t.Fatal(err)
	}
	if beforePID <= 0 || afterPID != beforePID || afterXID.Valid {
		t.Fatalf("audit backend/xid before-after = %d/%d/%v", beforePID, afterPID, afterXID)
	}
	if err := transaction.Rollback(); err != nil {
		t.Fatal(err)
	}
	t.Log("SCHEMA56_POSTGRES_ADMIN_PLANE_COMPETING_SPLIT_AUTHORITY_AUDIT_PG16_OK|1")
}

func TestSchema56PostgresAdminPlaneCompetingSplitAuthorityAuditPG16SQL088Committed(t *testing.T) {
	databaseURL := os.Getenv("W2CPAY_SCHEMA56_SQL088_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("set W2CPAY_SCHEMA56_SQL088_DATABASE_URL for committed competing-authority evidence")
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
		t.Fatalf("SQL088 audit transaction already has xid %d", beforeXID.Int64)
	}
	transition := sha256.Sum256([]byte("pg16-sql088-competing-authority-audit"))
	capability := schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability{
		state: &schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapabilityState{
			transitionSHA256: transition,
		},
	}
	adapter := schema56PostgresAdminPlaneCompetingSplitAuthorityPG16Transaction{transaction: transaction}
	rows, err := adapter.loadCompetingSplitAuthorityRows(
		ctx, capability, schema56PostgresAdminPlaneCompetingSplitAuthorityAuditSQL(),
	)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 {
		t.Fatalf("SQL088 competing-authority row count = %d, want 2: %v", len(rows), rows)
	}
	var v2Count, v3Count int
	reservation := rows[0][0]
	for _, row := range rows {
		if len(row) != schema56PostgresAdminPlaneCompetingSplitAuthorityRawWidth ||
			row[0] != reservation || !schema56PostgresAdminPlaneAuditTXIDPattern.MatchString(row[9]) {
			t.Fatalf("SQL088 competing-authority row shape = %v", row)
		}
		switch row[8] {
		case "V2":
			v2Count++
		case "V3":
			v3Count++
		default:
			t.Fatalf("SQL088 competing-authority version = %q", row[8])
		}
	}
	if v2Count != 1 || v3Count != 1 {
		t.Fatalf("SQL088 competing-authority versions = %d/%d", v2Count, v3Count)
	}
	if digest, err := schema56PostgresAdminPlaneAuditCompetingSplitAuthority(
		ctx, capability, adapter,
	); !errors.Is(err, errSchema56PostgresAdminPlaneCompetingSplitAuthorityAudit) ||
		digest != ([sha256.Size]byte{}) {
		t.Fatalf("SQL088 competing-authority result = %x/%v", digest, err)
	}
	var afterPID int64
	var afterXID sql.NullInt64
	if err := transaction.QueryRowContext(
		ctx, `SELECT pg_backend_pid()::bigint,txid_current_if_assigned()::bigint`,
	).Scan(&afterPID, &afterXID); err != nil {
		t.Fatal(err)
	}
	if beforePID <= 0 || afterPID != beforePID || afterXID.Valid {
		t.Fatalf("SQL088 audit backend/xid before-after = %d/%d/%v", beforePID, afterPID, afterXID)
	}
	if err := transaction.Rollback(); err != nil {
		t.Fatal(err)
	}
	t.Log("SCHEMA56_POSTGRES_ADMIN_PLANE_COMPETING_SPLIT_AUTHORITY_AUDIT_SQL088_PG16_OK|1")
}
