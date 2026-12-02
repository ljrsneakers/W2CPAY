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

type schema56PostgresAdminPlaneM29ManualReviewPG16Transaction struct{ transaction *sql.Tx }

func (transaction schema56PostgresAdminPlaneM29ManualReviewPG16Transaction) loadM29ManualReviewRows(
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
	if err != nil || len(columns) != schema56PostgresAdminPlaneM29ManualReviewRawWidth {
		return nil, errSchema56PostgresAdminPlaneM29ManualReviewAudit
	}
	result := make([][]string, 0)
	for rows.Next() {
		values := make([]sql.NullString, schema56PostgresAdminPlaneM29ManualReviewRawWidth)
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
				return nil, errSchema56PostgresAdminPlaneM29ManualReviewAudit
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

func schema56PostgresAdminPlaneRunM29ManualReviewPG16(
	t *testing.T, databaseURL, marker string, expectedRows int,
) {
	t.Helper()
	if databaseURL == "" {
		t.Skip("set M29 manual-review PG16 database URL")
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
	transaction, err := connection.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: false})
	if err != nil {
		t.Fatal(err)
	}
	defer transaction.Rollback()
	var beforePID int64
	var beforeXID sql.NullInt64
	if err := transaction.QueryRowContext(ctx, `SELECT pg_backend_pid()::bigint,txid_current_if_assigned()::bigint`).Scan(&beforePID, &beforeXID); err != nil {
		t.Fatal(err)
	}
	if beforeXID.Valid {
		t.Fatalf("M29 transaction already has xid %d", beforeXID.Int64)
	}
	transition := sha256.Sum256([]byte(marker))
	capability := schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability{
		state: &schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapabilityState{transitionSHA256: transition},
	}
	adapter := schema56PostgresAdminPlaneM29ManualReviewPG16Transaction{transaction: transaction}
	rows, err := adapter.loadM29ManualReviewRows(ctx, capability, schema56PostgresAdminPlaneM29ManualReviewAuditSQL())
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != expectedRows {
		t.Fatalf("M29 rows = %d, want %d: %v", len(rows), expectedRows, rows)
	}
	digest, err := schema56PostgresAdminPlaneAuditM29ManualReview(ctx, capability, adapter)
	if err != nil || digest == ([sha256.Size]byte{}) {
		t.Fatalf("M29 audit = %x/%v rows=%v", digest, err, rows)
	}
	if expectedRows > 0 {
		if _, err := transaction.ExecContext(ctx, `SET LOCAL session_replication_role='replica'`); err != nil {
			t.Fatal(err)
		}
		if _, err := transaction.ExecContext(ctx, `UPDATE payments.invoice_status_history SET snapshot=snapshot||'{"finding_type":"FORGED"}'::jsonb WHERE id=$1::uuid`, rows[0][6]); err != nil {
			t.Fatal(err)
		}
		if drift, driftErr := schema56PostgresAdminPlaneAuditM29ManualReview(ctx, capability, adapter); !errors.Is(driftErr, errSchema56PostgresAdminPlaneM29ManualReviewAudit) || drift != ([sha256.Size]byte{}) {
			t.Fatalf("rewritten M29 history = %x/%v", drift, driftErr)
		}
	}
	var afterPID int64
	if err := transaction.QueryRowContext(ctx, `SELECT pg_backend_pid()::bigint`).Scan(&afterPID); err != nil {
		t.Fatal(err)
	}
	if beforePID <= 0 || afterPID != beforePID {
		t.Fatalf("backend = %d/%d", beforePID, afterPID)
	}
	if err := transaction.Rollback(); err != nil {
		t.Fatal(err)
	}
	t.Log(marker)
}

func TestSchema56PostgresAdminPlaneM29ManualReviewAuditPG16QueryABI(t *testing.T) {
	schema56PostgresAdminPlaneRunM29ManualReviewPG16(
		t,
		os.Getenv("W2CPAY_SCHEMA56_AUTHORITY_CLASSIFIER_DATABASE_URL"),
		"SCHEMA56_POSTGRES_ADMIN_PLANE_M29_MANUAL_REVIEW_AUDIT_PG16_OK|1",
		0,
	)
}

func TestSchema56PostgresAdminPlaneM29ManualReviewAuditPG16SQL088Empty(t *testing.T) {
	schema56PostgresAdminPlaneRunM29ManualReviewPG16(
		t,
		os.Getenv("W2CPAY_SCHEMA56_SQL088_DATABASE_URL"),
		"SCHEMA56_POSTGRES_ADMIN_PLANE_M29_MANUAL_REVIEW_AUDIT_SQL088_EMPTY_PG16_OK|1",
		0,
	)
}

func TestSchema56PostgresAdminPlaneM29ManualReviewAuditPG16Positive(t *testing.T) {
	databaseURL := os.Getenv("W2CPAY_SCHEMA56_M29_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("set M29 positive PG16 database URL")
	}
	database, err := sql.Open("pgx", databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	database.SetMaxOpenConns(1)
	database.SetMaxIdleConns(1)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var findingCount, reviewCount int64
	if err := database.QueryRowContext(ctx, `
SELECT
	(SELECT count(*) FROM payments.payment_reconciliation_findings),
	(SELECT count(*) FROM payments.invoices WHERE status='MANUAL_REVIEW' AND review_required)
`).Scan(&findingCount, &reviewCount); err != nil {
		database.Close()
		t.Fatal(err)
	}
	if findingCount != 5 || reviewCount != 3 {
		database.Close()
		t.Fatalf("M29 committed fixture = %d findings/%d reviews", findingCount, reviewCount)
	}
	if err := database.Close(); err != nil {
		t.Fatal(err)
	}
	schema56PostgresAdminPlaneRunM29ManualReviewPG16(
		t,
		databaseURL,
		"SCHEMA56_POSTGRES_ADMIN_PLANE_M29_MANUAL_REVIEW_AUDIT_POSITIVE_PG16_OK|1",
		5,
	)
}
