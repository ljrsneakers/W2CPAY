package migration

import (
	"crypto/sha256"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestSchema56PostgresAdminPlaneCleanSourceCatalogAuditContract(t *testing.T) {
	t.Parallel()
	path := "schema56_postgres_admin_plane_schema55_clean_source_catalog_audit.go"
	parsed, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.AllErrors)
	if err != nil {
		t.Fatal(err)
	}
	imports := map[string]bool{"context": false, "crypto/sha256": false, "errors": false}
	functions := map[string]bool{
		"schema56PostgresAdminPlaneCleanSourceCatalogAuditSQL":     false,
		"schema56PostgresAdminPlaneAuditCleanSourceCatalog":        false,
		"schema56PostgresAdminPlaneClassifyCleanSourceCatalogRows": false,
	}
	interfaces := map[string]bool{
		"schema56PostgresAdminPlaneCleanSourceCatalogAuditTransaction": false,
	}
	for _, item := range parsed.Imports {
		value, unquoteErr := strconv.Unquote(item.Path.Value)
		if unquoteErr != nil {
			t.Fatal(unquoteErr)
		}
		if _, exists := imports[value]; !exists {
			t.Fatalf("unexpected clean source/catalog import %q", value)
		}
		imports[value] = true
	}
	for _, declaration := range parsed.Decls {
		switch value := declaration.(type) {
		case *ast.FuncDecl:
			if value.Recv != nil || ast.IsExported(value.Name.Name) {
				t.Fatalf("unexpected clean source/catalog method/function %s", value.Name.Name)
			}
			if _, exists := functions[value.Name.Name]; !exists {
				t.Fatalf("unexpected clean source/catalog function %s", value.Name.Name)
			}
			functions[value.Name.Name] = true
			ast.Inspect(value.Body, func(node ast.Node) bool {
				switch node.(type) {
				case *ast.ForStmt, *ast.GoStmt:
					t.Fatalf("clean source/catalog function %s gained retry or goroutine", value.Name.Name)
				}
				return true
			})
		case *ast.GenDecl:
			for _, specification := range value.Specs {
				typeSpecification, ok := specification.(*ast.TypeSpec)
				if !ok {
					continue
				}
				if ast.IsExported(typeSpecification.Name.Name) {
					t.Fatalf("exported clean source/catalog type %s", typeSpecification.Name.Name)
				}
				if _, ok := typeSpecification.Type.(*ast.InterfaceType); ok {
					if _, exists := interfaces[typeSpecification.Name.Name]; !exists {
						t.Fatalf("unexpected clean source/catalog interface %s", typeSpecification.Name.Name)
					}
					interfaces[typeSpecification.Name.Name] = true
				}
			}
		}
	}
	for name, seen := range imports {
		if !seen {
			t.Fatalf("missing clean source/catalog import %s", name)
		}
	}
	for name, seen := range functions {
		if !seen {
			t.Fatalf("missing clean source/catalog function %s", name)
		}
	}
	for name, seen := range interfaces {
		if !seen {
			t.Fatalf("missing clean source/catalog interface %s", name)
		}
	}
	source, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text := string(source)
	for _, exact := range []string{
		"w2cpay/schema56/admin-plane/schema55/clean-source-catalog-audit/v1",
		"payments.assert_v28_invoice_funding_v1()",
		"payments.record_v28_exact_transition_facts_v1(uuid,character varying,uuid,uuid,character varying,character varying)",
		"ct_assert_v28_invoice_funding",
		schema56PostgresAdminPlaneSchema55MigrationUpSHA256,
		schema56PostgresAdminPlaneSchema55MigrationDownSHA256,
		schema56PostgresAdminPlaneSchema55CatalogSHA256,
		"d1a596db6769fb622f45c0738364b3db92b6105601a61a48a37d963b9993862c",
		"8a01ee024245fbe218acb35b00de232064b06969c5b1f169a21d8dac3a590fb2",
		"b3ab00c13b773f5d8cdc6e62aa08584274223601f5955c91c880f2a7fc92b389",
	} {
		if !strings.Contains(text, exact) {
			t.Fatalf("clean source/catalog contract missing %q", exact)
		}
	}
	for _, forbidden := range []string{
		"database/sql", "pgx", "sql.Open", "os.Getenv", "exec.Command", "time.Now",
		"INSERT ", "UPDATE ", "DELETE ", "CREATE TABLE ", "CREATE FUNCTION ",
		"ALTER TABLE ", "DROP TABLE ", "TRUNCATE ",
		"SetVersion(", "ReleaseSchemaMax", "000056", "ALLOW_CONNECTIONS true",
	} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("clean source/catalog audit contains authority %q", forbidden)
		}
	}
}

func TestSchema56PostgresAdminPlaneCleanSourceCatalogAuditPinsReviewedMigrationBytes(t *testing.T) {
	t.Parallel()
	repository := filepath.Clean(filepath.Join("..", "..", ".."))
	files := map[string]string{
		filepath.Join(repository, "migrations", "000055_v28_outbox_binding_repair.up.sql"):   schema56PostgresAdminPlaneSchema55MigrationUpSHA256,
		filepath.Join(repository, "migrations", "000055_v28_outbox_binding_repair.down.sql"): schema56PostgresAdminPlaneSchema55MigrationDownSHA256,
	}
	for path, want := range files {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if got := fmt.Sprintf("%x", sha256.Sum256(data)); got != want {
			t.Fatalf("migration digest %s = %s, want %s", path, got, want)
		}
	}
	if ReleaseSchemaMax != 54 || IsCompiledCandidateTarget(56) {
		t.Fatalf("release max/compiled target = %d/%v", ReleaseSchemaMax, IsCompiledCandidateTarget(56))
	}
}
