package migration

import (
	"context"
	"database/sql"
	"encoding/hex"
	"os"
	"sort"
	"testing"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
)

func TestSchema56PostgresAdminPlaneTargetCatalogAuditPG16(t *testing.T) {
	databaseURLs := []string{os.Getenv("W2CPAY_SCHEMA56_TARGET_CATALOG_DATABASE_URL")}
	if cloneURL := os.Getenv("W2CPAY_SCHEMA56_TARGET_CATALOG_CLONE_DATABASE_URL"); cloneURL != "" {
		databaseURLs = append(databaseURLs, cloneURL)
	}
	if databaseURLs[0] == "" {
		t.Skip("set Schema56 target catalog PG16 database URL")
	}
	var firstDigest [32]byte
	var approvalErr error
	for index, databaseURL := range databaseURLs {
		digest, err := schema56PostgresAdminPlaneRunTargetCatalogAuditPG16(t, databaseURL)
		if index == 0 {
			firstDigest = digest
		} else if digest != firstDigest {
			t.Fatalf("target catalog path drift = %x, want %x", digest, firstDigest)
		}
		if err != nil {
			approvalErr = err
		}
	}
	if approvalErr != nil {
		t.Fatal(approvalErr)
	}
	t.Log("SCHEMA56_POSTGRES_ADMIN_PLANE_TARGET_CATALOG_AUDIT_PG16_OK|1")
}

func schema56PostgresAdminPlaneRunTargetCatalogAuditPG16(
	t *testing.T,
	databaseURL string,
) ([32]byte, error) {
	t.Helper()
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
	transaction, err := connection.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	defer transaction.Rollback()
	probe, err := transaction.QueryContext(ctx, schema56PostgresAdminPlaneTargetCatalogAuditSQL())
	if err != nil {
		t.Fatalf("target catalog SQL: %v", err)
	}
	if err := probe.Close(); err != nil {
		t.Fatal(err)
	}
	rows, err := schema56PostgresAdminPlaneReadTargetCatalogRows(ctx, transaction)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := schema56PostgresAdminPlaneTargetCatalogRowsSHA256(rows)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("SCHEMA56_TARGET_CATALOG_OBSERVED|%d|%s", len(rows), hex.EncodeToString(digest[:]))
	authorizationRows, err := schema56PostgresAdminPlaneTargetAuthorizationRows(rows)
	if err != nil {
		t.Fatal(err)
	}
	authorizationDigest, err := schema56PostgresAdminPlaneTargetAuthorizationRowsSHA256(rows)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf(
		"SCHEMA56_TARGET_AUTHORIZATION_OBSERVED|%d|%s",
		len(authorizationRows),
		hex.EncodeToString(authorizationDigest[:]),
	)
	byCategory := make(map[string][][]string)
	for _, row := range rows {
		byCategory[row[0]] = append(byCategory[row[0]], row)
	}
	categories := make([]string, 0, len(byCategory))
	for category := range byCategory {
		categories = append(categories, category)
	}
	sort.Strings(categories)
	for _, category := range categories {
		categoryDigest, digestErr := schema56PostgresAdminPlaneTargetCatalogRowsSHA256(byCategory[category])
		if digestErr != nil {
			t.Fatal(digestErr)
		}
		t.Logf("SCHEMA56_TARGET_CATALOG_CATEGORY|%s|%d|%s", category, len(byCategory[category]), hex.EncodeToString(categoryDigest[:]))
	}
	approved, err := schema56PostgresAdminPlaneAuditTargetCatalog(ctx, transaction)
	if err != nil || approved != digest {
		return digest, err
	}
	approvedAuthorization, err := schema56PostgresAdminPlaneAuditTargetAuthorizationRows(rows)
	if err != nil || approvedAuthorization != authorizationDigest {
		return digest, err
	}
	if err := transaction.Rollback(); err != nil {
		t.Fatal(err)
	}
	return digest, nil
}
