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

func TestSchema56PostgresAdminPlaneInvoiceFundingProjectionAuditSurface(t *testing.T) {
	t.Parallel()
	path := "schema56_postgres_admin_plane_schema55_invoice_funding_projection_audit.go"
	set := token.NewFileSet()
	parsed, err := parser.ParseFile(set, path, nil, parser.AllErrors)
	if err != nil {
		t.Fatal(err)
	}
	expectedImports := map[string]bool{
		"context": false, "crypto/sha256": false, "errors": false,
		"math/big": false, "regexp": false, "strconv": false,
	}
	expectedFunctions := map[string]bool{
		"schema56PostgresAdminPlaneInvoiceFundingProjectionAuditSQL":     false,
		"schema56PostgresAdminPlaneAuditInvoiceFundingProjection":        false,
		"schema56PostgresAdminPlaneClassifyInvoiceFundingProjectionRows": false,
		"schema56PostgresAdminPlaneValidateInvoiceFundingProjectionRow":  false,
		"schema56PostgresAdminPlaneValidUnfundedInvoiceState":            false,
		"schema56PostgresAdminPlaneValidFundedInvoiceState":              false,
	}
	expectedTypes := map[string]bool{
		"schema56PostgresAdminPlaneInvoiceFundingProjectionAuditTransaction": false,
	}
	for _, item := range parsed.Imports {
		value, unquoteErr := strconv.Unquote(item.Path.Value)
		if unquoteErr != nil {
			t.Fatal(unquoteErr)
		}
		if _, ok := expectedImports[value]; !ok {
			t.Fatalf("unexpected funding-projection import %q", value)
		}
		expectedImports[value] = true
	}
	for _, declaration := range parsed.Decls {
		switch value := declaration.(type) {
		case *ast.FuncDecl:
			if ast.IsExported(value.Name.Name) {
				t.Fatalf("exported funding-projection function %q", value.Name.Name)
			}
			if _, ok := expectedFunctions[value.Name.Name]; !ok {
				t.Fatalf("unexpected funding-projection function %q", value.Name.Name)
			}
			expectedFunctions[value.Name.Name] = true
			ast.Inspect(value.Body, func(node ast.Node) bool {
				switch node.(type) {
				case *ast.ForStmt, *ast.GoStmt:
					t.Fatalf("funding-projection function %s gained retry or goroutine", value.Name.Name)
				}
				return true
			})
		case *ast.GenDecl:
			for _, specification := range value.Specs {
				switch item := specification.(type) {
				case *ast.TypeSpec:
					if ast.IsExported(item.Name.Name) {
						t.Fatalf("exported funding-projection type %q", item.Name.Name)
					}
					if _, ok := expectedTypes[item.Name.Name]; !ok {
						t.Fatalf("unexpected funding-projection type %q", item.Name.Name)
					}
					expectedTypes[item.Name.Name] = true
				case *ast.ValueSpec:
					for _, name := range item.Names {
						if ast.IsExported(name.Name) {
							t.Fatalf("exported funding-projection value %q", name.Name)
						}
					}
				}
			}
		}
	}
	for name, seen := range expectedImports {
		if !seen {
			t.Fatalf("missing funding-projection import %q", name)
		}
	}
	for name, seen := range expectedFunctions {
		if !seen {
			t.Fatalf("missing funding-projection function %q", name)
		}
	}
	for name, seen := range expectedTypes {
		if !seen {
			t.Fatalf("missing funding-projection type %q", name)
		}
	}
}

func TestSchema56PostgresAdminPlaneInvoiceFundingProjectionAuditHasNoActivation(t *testing.T) {
	t.Parallel()
	repository := filepath.Clean(filepath.Join("..", "..", ".."))
	definition := filepath.Clean(filepath.Join(
		repository, "internal", "platform", "migration",
		"schema56_postgres_admin_plane_schema55_invoice_funding_projection_audit.go",
	))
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
		if strings.HasSuffix(entry.Name(), "_test.go") ||
			(filepath.Ext(path) != ".go" && filepath.Ext(path) != ".sql") {
			return nil
		}
		data, readErr := os.ReadFile(path)
		if readErr != nil {
			return readErr
		}
		cleanPath := filepath.Clean(path)
		if strings.Contains(string(data), schema56PostgresAdminPlaneInvoiceFundingProjectionAuditDomain) &&
			cleanPath != definition && cleanPath != businessFingerprint {
			t.Fatalf("unexpected funding-projection domain consumer in %s", path)
		}
		if strings.Contains(string(data), "schema56PostgresAdminPlaneAuditInvoiceFundingProjection") &&
			cleanPath != definition && cleanPath != businessFingerprint {
			t.Fatalf("unexpected funding-projection audit consumer in %s", path)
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
		"schema55-invoice-funding-projection-audit-v1",
		"schema55/invoice-funding-projection-audit/v1",
		"sum(allocation.allocated_amount_atomic)",
		"FILTER (WHERE allocation.status = 'CONFIRMED')",
		"confirmed.Cmp(allocationSum) != 0",
		"received.Cmp(allocationSum) != 0",
		"allocationSum.Cmp(expected) != 0",
		"schema56PostgresAdminPlaneClassifyInvoiceFundingProjectionRows(rows)",
	} {
		if strings.Count(text, exact) != 1 {
			t.Fatalf("funding-projection contract count %q = %d", exact, strings.Count(text, exact))
		}
	}
	load := strings.Index(text, "rows, err := transaction.loadInvoiceFundingProjectionRows(")
	classify := strings.Index(text, "schema56PostgresAdminPlaneClassifyInvoiceFundingProjectionRows(rows)")
	if load < 0 || classify <= load {
		t.Fatalf("funding-projection load/classify order = %d/%d", load, classify)
	}
	for _, forbidden := range []string{
		"database/sql", "pgx", "net/http", "sql.Open", "stdlib.OpenDB", "os.Getenv",
		"os.ReadFile", "exec.Command", "INSERT INTO", "UPDATE ", "DELETE ",
		"CREATE TABLE", "CREATE SCHEMA", "SetVersion(", "Force(", "ALLOW_CONNECTIONS true",
		"LOGIN", "GRANT", "compiledCandidateTargetDescriptors", "statement_timestamp()",
		"clock_timestamp()",
	} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("funding-projection audit contains implementation authority %q", forbidden)
		}
	}
	if ReleaseSchemaMax != 54 || IsCompiledCandidateTarget(56) {
		t.Fatalf("release max/compiled 56 = %d/%v", ReleaseSchemaMax, IsCompiledCandidateTarget(56))
	}
}
