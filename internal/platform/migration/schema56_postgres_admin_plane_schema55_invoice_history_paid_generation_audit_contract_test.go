package migration

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestSchema56PostgresAdminPlaneInvoiceHistoryPaidGenerationAuditSurface(t *testing.T) {
	t.Parallel()
	path := "schema56_postgres_admin_plane_schema55_invoice_history_paid_generation_audit.go"
	parsed, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.AllErrors)
	if err != nil {
		t.Fatal(err)
	}
	expectedImports := map[string]bool{
		"context": false, "crypto/sha256": false, "errors": false,
		"regexp": false, "strconv": false, "time": false,
	}
	expectedFunctions := map[string]bool{
		"schema56PostgresAdminPlaneInvoiceHistoryPaidGenerationAuditSQL":     false,
		"schema56PostgresAdminPlaneAuditInvoiceHistoryPaidGeneration":        false,
		"schema56PostgresAdminPlaneClassifyInvoiceHistoryPaidGenerationRows": false,
		"schema56PostgresAdminPlaneValidatePaidHistoryGeneration":            false,
	}
	expectedTypes := map[string]bool{
		"schema56PostgresAdminPlaneInvoiceHistoryPaidGenerationAuditTransaction": false,
	}
	for _, item := range parsed.Imports {
		value, unquoteErr := strconv.Unquote(item.Path.Value)
		if unquoteErr != nil {
			t.Fatal(unquoteErr)
		}
		if _, ok := expectedImports[value]; !ok {
			t.Fatalf("unexpected paid-history import %q", value)
		}
		expectedImports[value] = true
	}
	for _, declaration := range parsed.Decls {
		switch value := declaration.(type) {
		case *ast.FuncDecl:
			if ast.IsExported(value.Name.Name) {
				t.Fatalf("exported paid-history function %q", value.Name.Name)
			}
			if _, ok := expectedFunctions[value.Name.Name]; !ok {
				t.Fatalf("unexpected paid-history function %q", value.Name.Name)
			}
			expectedFunctions[value.Name.Name] = true
			ast.Inspect(value.Body, func(node ast.Node) bool {
				switch node.(type) {
				case *ast.ForStmt, *ast.GoStmt:
					t.Fatalf("paid-history function %s gained retry or goroutine", value.Name.Name)
				}
				return true
			})
		case *ast.GenDecl:
			for _, specification := range value.Specs {
				switch item := specification.(type) {
				case *ast.TypeSpec:
					if ast.IsExported(item.Name.Name) {
						t.Fatalf("exported paid-history type %q", item.Name.Name)
					}
					if _, ok := expectedTypes[item.Name.Name]; !ok {
						t.Fatalf("unexpected paid-history type %q", item.Name.Name)
					}
					expectedTypes[item.Name.Name] = true
				case *ast.ValueSpec:
					for _, name := range item.Names {
						if ast.IsExported(name.Name) {
							t.Fatalf("exported paid-history value %q", name.Name)
						}
					}
				}
			}
		}
	}
	for name, seen := range expectedImports {
		if !seen {
			t.Fatalf("missing paid-history import %q", name)
		}
	}
	for name, seen := range expectedFunctions {
		if !seen {
			t.Fatalf("missing paid-history function %q", name)
		}
	}
	for name, seen := range expectedTypes {
		if !seen {
			t.Fatalf("missing paid-history type %q", name)
		}
	}
}

func TestSchema56PostgresAdminPlaneInvoiceHistoryPaidGenerationHasNoActivation(t *testing.T) {
	t.Parallel()
	repository := filepath.Clean(filepath.Join("..", "..", ".."))
	definition := filepath.Clean(filepath.Join(repository, "internal", "platform", "migration", "schema56_postgres_admin_plane_schema55_invoice_history_paid_generation_audit.go"))
	businessFingerprint := filepath.Clean(filepath.Join(repository, "internal", "platform", "migration", "schema56_postgres_admin_plane_schema55_business_fingerprint.go"))
	err := filepath.WalkDir(repository, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			if entry.Name() == ".git" || entry.Name() == "vendor" || entry.Name() == "tests" {
				return filepath.SkipDir
			}
			return nil
		}
		if strings.HasSuffix(entry.Name(), "_test.go") || (filepath.Ext(path) != ".go" && filepath.Ext(path) != ".sql") {
			return nil
		}
		data, readErr := os.ReadFile(path)
		if readErr != nil {
			return readErr
		}
		cleanPath := filepath.Clean(path)
		if strings.Contains(string(data), schema56PostgresAdminPlaneInvoiceHistoryPaidGenerationAuditDomain) && cleanPath != definition && cleanPath != businessFingerprint {
			t.Fatalf("unexpected paid-history domain consumer in %s", path)
		}
		if strings.Contains(string(data), "schema56PostgresAdminPlaneAuditInvoiceHistoryPaidGeneration") && cleanPath != definition && cleanPath != businessFingerprint {
			t.Fatalf("unexpected paid-history audit consumer in %s", path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(definition)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	for _, exact := range []string{
		"schema55-invoice-history-paid-generation-audit-v1",
		"schema55/invoice-history-paid-generation-audit/v1",
		"allocation_set.allocation_count = 1",
		"FROM pg_catalog.jsonb_object_keys(history.snapshot)",
		") = 12",
		"history.invoice_version = paid.invoice_version - 2",
		"history.invoice_version = paid.invoice_version - 1",
		"history.invoice_version = paid.invoice_version)",
		"group := make([][]string, 0, 3)",
		"row[0] <= currentInvoice",
		"versions[index-1]+1 != version",
		"schema56PostgresAdminPlaneClassifyInvoiceHistoryPaidGenerationRows(rows)",
	} {
		if strings.Count(text, exact) != 1 {
			t.Fatalf("paid-history contract count %q = %d", exact, strings.Count(text, exact))
		}
	}
	load := strings.Index(text, "rows, err := transaction.loadInvoiceHistoryPaidGenerationRows(")
	classify := strings.Index(text, "schema56PostgresAdminPlaneClassifyInvoiceHistoryPaidGenerationRows(rows)")
	if load < 0 || classify <= load {
		t.Fatalf("paid-history load/classify order = %d/%d", load, classify)
	}
	for _, forbidden := range []string{
		"database/sql", "pgx", "net/http", "sql.Open", "stdlib.OpenDB", "os.Getenv",
		"os.ReadFile", "exec.Command", "INSERT INTO", "UPDATE ", "DELETE ", "CREATE TABLE",
		"CREATE SCHEMA", "SetVersion(", "Force(", "ALLOW_CONNECTIONS true", "LOGIN", "GRANT",
		"compiledCandidateTargetDescriptors", "statement_timestamp()", "clock_timestamp()",
	} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("paid-history audit contains implementation authority %q", forbidden)
		}
	}
	if ReleaseSchemaMax != 54 || IsCompiledCandidateTarget(56) {
		t.Fatalf("release max/compiled 56 = %d/%v", ReleaseSchemaMax, IsCompiledCandidateTarget(56))
	}
}
