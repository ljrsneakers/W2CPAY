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

type schema56PostgresAdminPlaneCleanSourceCatalogPG16Transaction struct{ transaction *sql.Tx }

func (transaction schema56PostgresAdminPlaneCleanSourceCatalogPG16Transaction) loadCleanSourceCatalogRows(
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
	if err != nil || len(columns) != schema56PostgresAdminPlaneCleanSourceCatalogRawWidth {
		return nil, errSchema56PostgresAdminPlaneCleanSourceCatalogAudit
	}
	result := make([][]string, 0, 1)
	for rows.Next() {
		values := make([]sql.NullString, schema56PostgresAdminPlaneCleanSourceCatalogRawWidth)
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
				return nil, errSchema56PostgresAdminPlaneCleanSourceCatalogAudit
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

func schema56PostgresAdminPlaneRunCleanSourceCatalogPG16(
	t *testing.T, databaseURL, marker string, wantSuccess bool,
) {
	t.Helper()
	if databaseURL == "" {
		t.Skip("set clean Schema55 source/catalog PG16 database URL")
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
	transaction, err := connection.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	defer transaction.Rollback()
	transition := sha256.Sum256([]byte(marker))
	capability := schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability{
		state: &schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapabilityState{transitionSHA256: transition},
	}
	adapter := schema56PostgresAdminPlaneCleanSourceCatalogPG16Transaction{transaction: transaction}
	digest, auditErr := schema56PostgresAdminPlaneAuditCleanSourceCatalog(ctx, capability, adapter)
	if wantSuccess {
		if auditErr != nil || digest == ([sha256.Size]byte{}) {
			t.Fatalf("clean Schema55 source/catalog audit = %x/%v", digest, auditErr)
		}
	} else if !errors.Is(auditErr, errSchema56PostgresAdminPlaneCleanSourceCatalogAudit) ||
		digest != ([sha256.Size]byte{}) {
		t.Fatalf("non-Schema55 audit = %x/%v", digest, auditErr)
	}
	if err := transaction.Rollback(); err != nil {
		t.Fatal(err)
	}
	t.Log(marker)
}

func TestSchema56PostgresAdminPlaneCleanSourceCatalogAuditPG16Clean54Refuses(t *testing.T) {
	schema56PostgresAdminPlaneRunCleanSourceCatalogPG16(
		t,
		os.Getenv("W2CPAY_SCHEMA56_AUTHORITY_CLASSIFIER_DATABASE_URL"),
		"SCHEMA56_POSTGRES_ADMIN_PLANE_CLEAN_SOURCE_CATALOG_AUDIT_CLEAN54_REFUSAL_PG16_OK|1",
		false,
	)
}

func TestSchema56PostgresAdminPlaneCleanSourceCatalogAuditPG16SQL088Committed(t *testing.T) {
	schema56PostgresAdminPlaneRunCleanSourceCatalogPG16(
		t,
		os.Getenv("W2CPAY_SCHEMA56_SQL088_DATABASE_URL"),
		"SCHEMA56_POSTGRES_ADMIN_PLANE_CLEAN_SOURCE_CATALOG_AUDIT_SQL088_PG16_OK|1",
		true,
	)
}
