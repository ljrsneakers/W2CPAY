package migration

import (
	"context"
	"crypto/sha256"
	"errors"
	"testing"
)

type schema56PostgresAdminPlaneCleanSourceCatalogFakeTransaction struct {
	rows  [][]string
	err   error
	calls int
	query string
}

func (transaction *schema56PostgresAdminPlaneCleanSourceCatalogFakeTransaction) loadCleanSourceCatalogRows(
	_ context.Context,
	_ schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability,
	query string,
) ([][]string, error) {
	transaction.calls++
	transaction.query = query
	return transaction.rows, transaction.err
}

func schema56PostgresAdminPlaneCleanSourceCatalogValidRow() []string {
	return []string{
		"55",
		"false",
		schema56PostgresAdminPlaneSchema55MigrationUpSHA256,
		schema56PostgresAdminPlaneSchema55MigrationDownSHA256,
		schema56PostgresAdminPlaneSchema55CatalogSHA256,
	}
}

func schema56PostgresAdminPlaneCleanSourceCatalogCapability() schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability {
	transition := sha256.Sum256([]byte("clean-source-catalog"))
	return schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability{
		state: &schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapabilityState{transitionSHA256: transition},
	}
}

func TestSchema56PostgresAdminPlaneCleanSourceCatalogAuditExactSingleton(t *testing.T) {
	t.Parallel()
	transaction := &schema56PostgresAdminPlaneCleanSourceCatalogFakeTransaction{
		rows: [][]string{schema56PostgresAdminPlaneCleanSourceCatalogValidRow()},
	}
	digest, err := schema56PostgresAdminPlaneAuditCleanSourceCatalog(
		context.Background(), schema56PostgresAdminPlaneCleanSourceCatalogCapability(), transaction,
	)
	if err != nil || digest == ([sha256.Size]byte{}) || transaction.calls != 1 ||
		transaction.query != schema56PostgresAdminPlaneCleanSourceCatalogAuditSQL() {
		t.Fatalf("audit = %x/%v calls=%d query-match=%v", digest, err, transaction.calls,
			transaction.query == schema56PostgresAdminPlaneCleanSourceCatalogAuditSQL())
	}
	second, err := schema56PostgresAdminPlaneClassifyCleanSourceCatalogRows(
		[][]string{schema56PostgresAdminPlaneCleanSourceCatalogValidRow()},
	)
	if err != nil || second != digest {
		t.Fatalf("deterministic digest = %x/%x/%v", digest, second, err)
	}
}

func TestSchema56PostgresAdminPlaneCleanSourceCatalogAuditRefusesEveryDrift(t *testing.T) {
	t.Parallel()
	valid := schema56PostgresAdminPlaneCleanSourceCatalogValidRow()
	tests := []struct {
		name string
		rows [][]string
	}{
		{name: "missing"},
		{name: "duplicate", rows: [][]string{valid, valid}},
		{name: "short", rows: [][]string{{"55"}}},
	}
	for index := range valid {
		row := append([]string(nil), valid...)
		row[index] = "<MISMATCH>"
		tests = append(tests, struct {
			name string
			rows [][]string
		}{name: "field-drift", rows: [][]string{row}})
	}
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			digest, err := schema56PostgresAdminPlaneClassifyCleanSourceCatalogRows(test.rows)
			if !errors.Is(err, errSchema56PostgresAdminPlaneCleanSourceCatalogAudit) ||
				digest != ([sha256.Size]byte{}) {
				t.Fatalf("classify = %x/%v rows=%v", digest, err, test.rows)
			}
		})
	}
}

func TestSchema56PostgresAdminPlaneCleanSourceCatalogAuditInputAndStoreFailures(t *testing.T) {
	t.Parallel()
	valid := [][]string{schema56PostgresAdminPlaneCleanSourceCatalogValidRow()}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	tests := []struct {
		name       string
		ctx        context.Context
		capability schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability
		store      schema56PostgresAdminPlaneCleanSourceCatalogAuditTransaction
	}{
		{name: "nil-context", capability: schema56PostgresAdminPlaneCleanSourceCatalogCapability(), store: &schema56PostgresAdminPlaneCleanSourceCatalogFakeTransaction{rows: valid}},
		{name: "cancelled", ctx: cancelled, capability: schema56PostgresAdminPlaneCleanSourceCatalogCapability(), store: &schema56PostgresAdminPlaneCleanSourceCatalogFakeTransaction{rows: valid}},
		{name: "zero-capability", ctx: context.Background(), store: &schema56PostgresAdminPlaneCleanSourceCatalogFakeTransaction{rows: valid}},
		{name: "nil-store", ctx: context.Background(), capability: schema56PostgresAdminPlaneCleanSourceCatalogCapability()},
		{name: "store-error", ctx: context.Background(), capability: schema56PostgresAdminPlaneCleanSourceCatalogCapability(), store: &schema56PostgresAdminPlaneCleanSourceCatalogFakeTransaction{err: errors.New("read failed")}},
	}
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			digest, err := schema56PostgresAdminPlaneAuditCleanSourceCatalog(test.ctx, test.capability, test.store)
			if !errors.Is(err, errSchema56PostgresAdminPlaneCleanSourceCatalogAudit) ||
				digest != ([sha256.Size]byte{}) {
				t.Fatalf("audit = %x/%v", digest, err)
			}
		})
	}
}
