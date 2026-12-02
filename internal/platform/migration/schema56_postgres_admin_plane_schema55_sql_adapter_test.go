package migration

import (
	"context"
	"database/sql"
	"errors"
	"testing"
)

func TestSchema56PostgresAdminPlaneSchema55SQLAdapterUsesExactCapabilityAndQuery(t *testing.T) {
	t.Parallel()
	capability := schema56PostgresAdminPlaneV3AuthorityCapability()
	transaction := &schema56PostgresAdminPlaneAuthorityFakeTransaction{
		rowsFactory: func(int) *schema56PostgresAdminPlaneAuthorityFakeRows {
			row := schema56PostgresAdminPlaneCleanSourceCatalogValidRow()
			values := make([]any, len(row))
			columns := make([]string, len(row))
			for index, value := range row {
				values[index] = sql.NullString{String: value, Valid: true}
				columns[index] = "column"
			}
			return &schema56PostgresAdminPlaneAuthorityFakeRows{columns: columns, rows: [][]any{values}}
		},
	}
	adapter, err := newSchema56PostgresAdminPlaneSchema55SQLAdapter(transaction, capability)
	if err != nil {
		t.Fatal(err)
	}
	rows, err := adapter.loadCleanSourceCatalogRows(
		context.Background(), capability, schema56PostgresAdminPlaneCleanSourceCatalogAuditSQL(),
	)
	if err != nil || len(rows) != 1 || len(transaction.queries) != 1 ||
		transaction.queries[0] != schema56PostgresAdminPlaneCleanSourceCatalogAuditSQL() {
		t.Fatalf("SQL adapter rows/queries = %#v/%v/%v", rows, transaction.queries, err)
	}
	if _, err := adapter.loadCleanSourceCatalogRows(
		context.Background(), capability, "SELECT caller_sql",
	); !errors.Is(err, errSchema56PostgresAdminPlaneSchema55SQLAdapter) {
		t.Fatalf("caller SQL error = %v", err)
	}
	otherCapability := schema56PostgresAdminPlaneV3AuthorityCapability()
	if _, err := adapter.loadCleanSourceCatalogRows(
		context.Background(), otherCapability, schema56PostgresAdminPlaneCleanSourceCatalogAuditSQL(),
	); !errors.Is(err, errSchema56PostgresAdminPlaneSchema55SQLAdapter) {
		t.Fatalf("capability drift error = %v", err)
	}
}

func TestSchema56PostgresAdminPlaneSchema55SQLAdapterRejectsRowsBoundaryDrift(t *testing.T) {
	t.Parallel()
	capability := schema56PostgresAdminPlaneV3AuthorityCapability()
	for name, rowsFactory := range map[string]func(int) *schema56PostgresAdminPlaneAuthorityFakeRows{
		"width": func(int) *schema56PostgresAdminPlaneAuthorityFakeRows {
			return &schema56PostgresAdminPlaneAuthorityFakeRows{columns: []string{"short"}}
		},
		"null": func(int) *schema56PostgresAdminPlaneAuthorityFakeRows {
			columns := make([]string, schema56PostgresAdminPlaneCleanSourceCatalogRawWidth)
			values := make([]any, schema56PostgresAdminPlaneCleanSourceCatalogRawWidth)
			for index := range values {
				values[index] = sql.NullString{String: "value", Valid: index != 0}
			}
			return &schema56PostgresAdminPlaneAuthorityFakeRows{columns: columns, rows: [][]any{values}}
		},
		"scan": func(int) *schema56PostgresAdminPlaneAuthorityFakeRows {
			return &schema56PostgresAdminPlaneAuthorityFakeRows{
				columns: make([]string, schema56PostgresAdminPlaneCleanSourceCatalogRawWidth),
				rows:    [][]any{{}},
				scanErr: errors.New("scan failed"),
			}
		},
		"rows": func(int) *schema56PostgresAdminPlaneAuthorityFakeRows {
			return &schema56PostgresAdminPlaneAuthorityFakeRows{
				columns: make([]string, schema56PostgresAdminPlaneCleanSourceCatalogRawWidth),
				err:     errors.New("rows failed"),
			}
		},
		"close": func(int) *schema56PostgresAdminPlaneAuthorityFakeRows {
			return &schema56PostgresAdminPlaneAuthorityFakeRows{
				columns:  make([]string, schema56PostgresAdminPlaneCleanSourceCatalogRawWidth),
				closeErr: errors.New("close failed"),
			}
		},
	} {
		transaction := &schema56PostgresAdminPlaneAuthorityFakeTransaction{rowsFactory: rowsFactory}
		adapter, err := newSchema56PostgresAdminPlaneSchema55SQLAdapter(transaction, capability)
		if err != nil {
			t.Fatal(err)
		}
		if rows, err := adapter.loadCleanSourceCatalogRows(
			context.Background(), capability, schema56PostgresAdminPlaneCleanSourceCatalogAuditSQL(),
		); !errors.Is(err, errSchema56PostgresAdminPlaneSchema55SQLAdapter) || rows != nil {
			t.Fatalf("%s = %#v/%v", name, rows, err)
		}
	}
}

func TestSchema56PostgresAdminPlaneSchema55SQLAdapterRejectsInvalidConstruction(t *testing.T) {
	t.Parallel()
	capability := schema56PostgresAdminPlaneV3AuthorityCapability()
	var typedNil *schema56PostgresAdminPlaneAuthorityFakeTransaction
	if adapter, err := newSchema56PostgresAdminPlaneSchema55SQLAdapter(typedNil, capability); !errors.Is(
		err, errSchema56PostgresAdminPlaneSchema55SQLAdapter,
	) || adapter != nil {
		t.Fatalf("typed nil adapter = %#v/%v", adapter, err)
	}
	transaction := &schema56PostgresAdminPlaneAuthorityFakeTransaction{}
	if adapter, err := newSchema56PostgresAdminPlaneSchema55SQLAdapter(
		transaction, schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability{},
	); !errors.Is(err, errSchema56PostgresAdminPlaneSchema55SQLAdapter) || adapter != nil {
		t.Fatalf("missing capability adapter = %#v/%v", adapter, err)
	}
}
