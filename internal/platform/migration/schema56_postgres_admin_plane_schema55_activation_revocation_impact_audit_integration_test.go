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

type schema56PostgresAdminPlaneActivationRevocationImpactPostgresTransaction struct {
	transaction *sql.Tx
}

func (transaction *schema56PostgresAdminPlaneActivationRevocationImpactPostgresTransaction) loadActivationRevocationImpactRows(
	ctx context.Context,
	_ schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability,
	query string,
) ([][]string, error) {
	if transaction == nil || transaction.transaction == nil {
		return nil, errSchema56PostgresAdminPlaneActivationRevocationImpactAudit
	}
	rows, err := transaction.transaction.QueryContext(ctx, query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	columns, err := rows.Columns()
	if err != nil || len(columns) != schema56PostgresAdminPlaneActivationRevocationImpactAuditRawWidth {
		return nil, errSchema56PostgresAdminPlaneActivationRevocationImpactAudit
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

func TestSchema56PostgresAdminPlaneActivationRevocationImpactPostgresIntegration(t *testing.T) {
	databaseURL := os.Getenv("W2CPAY_SCHEMA56_ACTIVATION_REVOCATION_IMPACT_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("Schema56 activation/revocation impact PostgreSQL integration is not enabled")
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
	transition := sha256.Sum256([]byte("schema56-activation-revocation-impact-pg16"))
	capability := schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability{
		state: &schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapabilityState{
			transitionSHA256: transition,
		},
	}
	digest, err := schema56PostgresAdminPlaneAuditActivationRevocationImpact(
		ctx,
		capability,
		&schema56PostgresAdminPlaneActivationRevocationImpactPostgresTransaction{
			transaction: transaction,
		},
	)
	if err != nil || digest == ([sha256.Size]byte{}) {
		t.Fatalf("activation/revocation impact audit = %x/%v", digest, err)
	}
	if err := transaction.Commit(); err != nil {
		t.Fatal(err)
	}
	fmt.Printf("SCHEMA56_ACTIVATION_REVOCATION_IMPACT_PG16_OK|%x\n", digest)
}
