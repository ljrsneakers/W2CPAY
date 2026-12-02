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

type schema56PostgresAdminPlaneSchema55BusinessFingerprintPG16Transaction struct {
	*schema56PostgresAdminPlaneCleanSourceCatalogPG16Transaction
	*schema56PostgresAdminPlaneV2AuthoritativeTransferPG16Transaction
	*schema56PostgresAdminPlaneV3AuthorityPG16Transaction
	*schema56PostgresAdminPlaneCompetingSplitAuthorityPG16Transaction
	*schema56PostgresAdminPlaneAllocationOwnershipPG16Transaction
	*schema56PostgresAdminPlaneUnallocatedAuthorityPG16Transaction
	*schema56PostgresAdminPlaneInvoiceFundingProjectionPG16Transaction
	*schema56PostgresAdminPlaneInvoiceHistoryPaidGenerationPG16Transaction
	*schema56PostgresAdminPlanePaidOutboxEffectPG16Transaction
	*schema56PostgresAdminPlaneM29ManualReviewPG16Transaction
	*schema56PostgresAdminPlaneFulfillmentHoldACKPG16Transaction
	*schema56PostgresAdminPlaneDeliveryIrreversibilityPG16Transaction
	*schema56PostgresAdminPlaneImmutableMatchingWindowPG16Transaction
}

func schema56PostgresAdminPlaneSchema55BusinessFingerprintPG16Adapter(
	transaction *sql.Tx,
) schema56PostgresAdminPlaneSchema55BusinessFingerprintPG16Transaction {
	return schema56PostgresAdminPlaneSchema55BusinessFingerprintPG16Transaction{
		&schema56PostgresAdminPlaneCleanSourceCatalogPG16Transaction{transaction: transaction},
		&schema56PostgresAdminPlaneV2AuthoritativeTransferPG16Transaction{transaction: transaction},
		&schema56PostgresAdminPlaneV3AuthorityPG16Transaction{transaction: transaction},
		&schema56PostgresAdminPlaneCompetingSplitAuthorityPG16Transaction{transaction: transaction},
		&schema56PostgresAdminPlaneAllocationOwnershipPG16Transaction{transaction: transaction},
		&schema56PostgresAdminPlaneUnallocatedAuthorityPG16Transaction{transaction: transaction},
		&schema56PostgresAdminPlaneInvoiceFundingProjectionPG16Transaction{transaction: transaction},
		&schema56PostgresAdminPlaneInvoiceHistoryPaidGenerationPG16Transaction{transaction: transaction},
		&schema56PostgresAdminPlanePaidOutboxEffectPG16Transaction{transaction: transaction},
		&schema56PostgresAdminPlaneM29ManualReviewPG16Transaction{transaction: transaction},
		&schema56PostgresAdminPlaneFulfillmentHoldACKPG16Transaction{transaction: transaction},
		&schema56PostgresAdminPlaneDeliveryIrreversibilityPG16Transaction{transaction: transaction},
		&schema56PostgresAdminPlaneImmutableMatchingWindowPG16Transaction{transaction: transaction},
	}
}

func TestSchema56PostgresAdminPlaneSchema55BusinessFingerprintPG16CleanSchema55(t *testing.T) {
	databaseURL := os.Getenv("W2CPAY_SCHEMA56_SCHEMA55_CLEAN_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("set clean Schema55 business fingerprint database URL")
	}
	database, err := sql.Open("pgx", databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	database.SetMaxOpenConns(1)
	database.SetMaxIdleConns(1)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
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
	adapter := schema56PostgresAdminPlaneSchema55BusinessFingerprintPG16Adapter(transaction)
	first, err := schema56PostgresAdminPlaneAuditSchema55BusinessFingerprint(ctx, capability, adapter)
	if err != nil || first == ([sha256.Size]byte{}) {
		t.Fatalf("first business fingerprint = %x/%v", first, err)
	}
	second, err := schema56PostgresAdminPlaneAuditSchema55BusinessFingerprint(ctx, capability, adapter)
	if err != nil || second != first {
		t.Fatalf("second business fingerprint = %x/%v, want %x", second, err, first)
	}
	if err := transaction.Rollback(); err != nil {
		t.Fatal(err)
	}
	t.Log("SCHEMA56_POSTGRES_ADMIN_PLANE_SCHEMA55_BUSINESS_FINGERPRINT_CLEAN_PG16_OK|1")
}

func TestSchema56PostgresAdminPlaneSchema55BusinessFingerprintPG16SQL088Refuses(t *testing.T) {
	databaseURL := os.Getenv("W2CPAY_SCHEMA56_SQL088_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("set Schema55 business fingerprint SQL088 database URL")
	}
	database, err := sql.Open("pgx", databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	database.SetMaxOpenConns(1)
	database.SetMaxIdleConns(1)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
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
	digest, auditErr := schema56PostgresAdminPlaneAuditSchema55BusinessFingerprint(
		ctx,
		schema56PostgresAdminPlaneV3AuthorityCapability(),
		schema56PostgresAdminPlaneSchema55BusinessFingerprintPG16Adapter(transaction),
	)
	if !errors.Is(auditErr, errSchema56PostgresAdminPlaneSchema55BusinessFingerprint) ||
		digest != ([sha256.Size]byte{}) {
		t.Fatalf("SQL088 business fingerprint = %x/%v", digest, auditErr)
	}
	if err := transaction.Rollback(); err != nil {
		t.Fatal(err)
	}
	t.Log("SCHEMA56_POSTGRES_ADMIN_PLANE_SCHEMA55_BUSINESS_FINGERPRINT_SQL088_REFUSAL_PG16_OK|1")
}
