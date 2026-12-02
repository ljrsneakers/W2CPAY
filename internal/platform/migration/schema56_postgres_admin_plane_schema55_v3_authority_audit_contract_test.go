package migration

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"strconv"
	"strings"
	"testing"
)

func TestSchema56PostgresAdminPlaneV3AuthorityAuditContract(t *testing.T) {
	t.Parallel()
	path := "schema56_postgres_admin_plane_schema55_v3_authority_audit.go"
	parsed, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.AllErrors)
	if err != nil {
		t.Fatal(err)
	}
	imports := map[string]bool{
		"context": false, "crypto/sha256": false, "errors": false,
		"regexp": false, "strconv": false, "strings": false,
	}
	functions := map[string]bool{
		"schema56PostgresAdminPlaneV3AuthorityAuditSQL":     false,
		"schema56PostgresAdminPlaneAuditV3Authority":        false,
		"schema56PostgresAdminPlaneClassifyV3AuthorityRows": false,
		"schema56PostgresAdminPlaneValidateV3AuthorityRow":  false,
	}
	interfaces := map[string]bool{
		"schema56PostgresAdminPlaneV3AuthorityAuditTransaction": false,
	}
	for _, item := range parsed.Imports {
		value, unquoteErr := strconv.Unquote(item.Path.Value)
		if unquoteErr != nil {
			t.Fatal(unquoteErr)
		}
		if _, exists := imports[value]; !exists {
			t.Fatalf("unexpected V3 audit import %q", value)
		}
		imports[value] = true
	}
	for _, declaration := range parsed.Decls {
		switch value := declaration.(type) {
		case *ast.FuncDecl:
			if value.Recv != nil {
				if value.Name.Name != "less" {
					t.Fatalf("unexpected V3 audit method %s", value.Name.Name)
				}
				continue
			}
			if ast.IsExported(value.Name.Name) {
				t.Fatalf("exported V3 audit function %s", value.Name.Name)
			}
			if _, exists := functions[value.Name.Name]; !exists {
				t.Fatalf("unexpected V3 audit function %s", value.Name.Name)
			}
			functions[value.Name.Name] = true
			ast.Inspect(value.Body, func(node ast.Node) bool {
				switch node.(type) {
				case *ast.ForStmt, *ast.GoStmt:
					t.Fatalf("V3 audit function %s gained retry or goroutine", value.Name.Name)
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
					t.Fatalf("exported V3 audit type %s", typeSpecification.Name.Name)
				}
				if _, ok := typeSpecification.Type.(*ast.InterfaceType); ok {
					if _, exists := interfaces[typeSpecification.Name.Name]; !exists {
						t.Fatalf("unexpected V3 audit interface %s", typeSpecification.Name.Name)
					}
					interfaces[typeSpecification.Name.Name] = true
				}
			}
		}
	}
	for name, seen := range imports {
		if !seen {
			t.Fatalf("missing V3 audit import %s", name)
		}
	}
	for name, seen := range functions {
		if !seen {
			t.Fatalf("missing V3 audit function %s", name)
		}
	}
	for name, seen := range interfaces {
		if !seen {
			t.Fatalf("missing V3 audit interface %s", name)
		}
	}
	source, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text := string(source)
	for _, exact := range []string{
		"w2cpay/schema56/admin-plane/schema55/v3-authority-audit/v1",
		"WHERE transaction_state.discovery_contract_version = 3",
		"chain.chain_discovery_transaction_provenance_v1",
		"chain.chain_discovery_aggregations_v3",
		"chain.chain_discovery_promotions_v1",
		"chain.chain_production_activation_attestations_v1",
		"partial-spliced-ambiguous-revoked-or-unreconciled-v3-authority",
	} {
		if !strings.Contains(text, exact) {
			t.Fatalf("V3 audit contract missing %q", exact)
		}
	}
	for _, forbidden := range []string{
		"database/sql", "pgx", "sql.Open", "os.Getenv", "exec.Command", "time.Now",
		"INSERT ", "UPDATE ", "DELETE ", "CREATE TABLE ", "ALTER TABLE ",
		"DROP TABLE ", "TRUNCATE ", "SetVersion(", "ReleaseSchemaMax", "000056",
		"ALLOW_CONNECTIONS true", "LOGIN", "GRANT ",
	} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("V3 audit contains authority %q", forbidden)
		}
	}
}
