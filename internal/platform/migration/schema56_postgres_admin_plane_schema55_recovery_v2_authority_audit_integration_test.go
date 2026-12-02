package migration

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"fmt"
	"os"
	"testing"
	"time"
)

type schema56PostgresAdminPlaneRecoveryV2AuthorityPostgresTransaction struct {
	transaction *sql.Tx
}

func (transaction *schema56PostgresAdminPlaneRecoveryV2AuthorityPostgresTransaction) loadRecoveryV2AuthorityRows(
	ctx context.Context,
	_ schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability,
	query string,
) ([][]string, error) {
	if transaction == nil || transaction.transaction == nil {
		return nil, errSchema56PostgresAdminPlaneRecoveryV2AuthorityAudit
	}
	rows, err := transaction.transaction.QueryContext(ctx, query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	columns, err := rows.Columns()
	if err != nil || len(columns) != schema56PostgresAdminPlaneRecoveryV2AuthorityAuditRawWidth {
		return nil, errSchema56PostgresAdminPlaneRecoveryV2AuthorityAudit
	}
	result := make([][]string, 0)
	for rows.Next() {
		row := make([]string, len(columns))
		destinations := make([]any, len(columns))
		for index := range row {
			destinations[index] = &row[index]
		}
		if err := rows.Scan(destinations...); err != nil {
			return nil, err
		}
		result = append(result, row)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return result, nil
}

func TestSchema56PostgresAdminPlaneRecoveryV2AuthorityPostgresIntegration(t *testing.T) {
	databaseURL := os.Getenv("W2CPAY_SCHEMA56_RECOVERY_V2_AUTHORITY_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("Schema56 recovery V2 authority PostgreSQL integration is not enabled")
	}
	database, err := sql.Open("pgx", databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	database.SetMaxOpenConns(1)
	database.SetMaxIdleConns(1)
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	transaction, err := database.BeginTx(ctx, &sql.TxOptions{
		Isolation: sql.LevelRepeatableRead,
		ReadOnly:  true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer transaction.Rollback()
	transition := sha256.Sum256([]byte("schema56-recovery-v2-authority-pg16"))
	capability := schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability{
		state: &schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapabilityState{
			transitionSHA256: transition,
		},
	}
	digest, err := schema56PostgresAdminPlaneAuditRecoveryV2Authority(
		ctx,
		capability,
		&schema56PostgresAdminPlaneRecoveryV2AuthorityPostgresTransaction{
			transaction: transaction,
		},
	)
	if err != nil || digest == ([sha256.Size]byte{}) {
		t.Fatalf("recovery V2 authority audit = %x/%v", digest, err)
	}
	if err := transaction.Commit(); err != nil {
		t.Fatal(err)
	}
	fmt.Printf("SCHEMA56_RECOVERY_V2_AUTHORITY_PG16_OK|%x\n", digest)
}
