package migration

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestSchema56PostgresAdminPlaneDeliveryIrreversibilityAuditSurface(t *testing.T) {
	t.Parallel()
	path := "schema56_postgres_admin_plane_schema55_delivery_irreversibility_audit.go"
	parsed, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.AllErrors)
	if err != nil {
		t.Fatal(err)
	}
	imports := map[string]bool{"context": false, "crypto/sha256": false, "errors": false, "fmt": false, "strconv": false}
	functions := map[string]bool{
		"schema56PostgresAdminPlaneDeliveryIrreversibilityAuditSQL":     false,
		"schema56PostgresAdminPlaneAuditDeliveryIrreversibility":        false,
		"schema56PostgresAdminPlaneClassifyDeliveryIrreversibilityRows": false,
		"schema56PostgresAdminPlaneValidateDeliveryIrreversibilityRow":  false,
	}
	types := map[string]bool{"schema56PostgresAdminPlaneDeliveryIrreversibilityAuditTransaction": false}
	for _, item := range parsed.Imports {
		value, unquoteErr := strconv.Unquote(item.Path.Value)
		if unquoteErr != nil {
			t.Fatal(unquoteErr)
		}
		if _, ok := imports[value]; !ok {
			t.Fatalf("unexpected import %q", value)
		}
		imports[value] = true
	}
	for _, declaration := range parsed.Decls {
		switch value := declaration.(type) {
		case *ast.FuncDecl:
			if value.Recv != nil {
				t.Fatalf("unexpected receiver method %s", value.Name.Name)
			}
			if ast.IsExported(value.Name.Name) {
				t.Fatalf("exported function %s", value.Name.Name)
			}
			if _, ok := functions[value.Name.Name]; !ok {
				t.Fatalf("unexpected function %s", value.Name.Name)
			}
			functions[value.Name.Name] = true
		case *ast.GenDecl:
			for _, specification := range value.Specs {
				typeSpecification, ok := specification.(*ast.TypeSpec)
				if !ok {
					continue
				}
				if ast.IsExported(typeSpecification.Name.Name) {
					t.Fatalf("exported type %s", typeSpecification.Name.Name)
				}
				if _, ok := types[typeSpecification.Name.Name]; !ok {
					t.Fatalf("unexpected type %s", typeSpecification.Name.Name)
				}
				types[typeSpecification.Name.Name] = true
			}
		}
	}
	for name, seen := range imports {
		if !seen {
			t.Fatalf("missing import %s", name)
		}
	}
	for name, seen := range functions {
		if !seen {
			t.Fatalf("missing function %s", name)
		}
	}
	for name, seen := range types {
		if !seen {
			t.Fatalf("missing type %s", name)
		}
	}
}

func TestSchema56PostgresAdminPlaneDeliveryIrreversibilityHasNoActivation(t *testing.T) {
	t.Parallel()
	repository := filepath.Clean(filepath.Join("..", "..", ".."))
	definition := filepath.Clean(filepath.Join(repository, "internal", "platform", "migration", "schema56_postgres_admin_plane_schema55_delivery_irreversibility_audit.go"))
	businessFingerprint := filepath.Clean(filepath.Join(repository, "internal", "platform", "migration", "schema56_postgres_admin_plane_schema55_business_fingerprint.go"))
	err := filepath.WalkDir(repository, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			if entry.Name() == ".git" || entry.Name() == "vendor" || entry.Name() == "tests" {
				return filepath.SkipDir
			}
			return nil
		}
		if strings.HasSuffix(entry.Name(), "_test.go") || filepath.Ext(path) != ".go" {
			return nil
		}
		data, readErr := os.ReadFile(path)
		if readErr != nil {
			return readErr
		}
		clean := filepath.Clean(path)
		if strings.Contains(string(data), schema56PostgresAdminPlaneDeliveryIrreversibilityAuditDomain) && clean != definition && clean != businessFingerprint {
			t.Fatalf("unexpected delivery irreversibility domain consumer in %s", path)
		}
		if strings.Contains(string(data), "schema56PostgresAdminPlaneAuditDeliveryIrreversibility") && clean != definition && clean != businessFingerprint {
			t.Fatalf("unexpected delivery irreversibility consumer in %s", path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestSchema56PostgresAdminPlaneDeliveryIrreversibilityContractIsFrozen(t *testing.T) {
	t.Parallel()
	data, err := os.ReadFile("schema56_postgres_admin_plane_schema55_delivery_irreversibility_audit.go")
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	for _, exact := range []string{
		"schema55-delivery-irreversibility-uncertainty-audit-v1",
		"schema55/delivery-irreversibility-uncertainty-audit/v1",
		"FROM webhook.delivery_attempts AS attempt",
		"LEFT JOIN webhook.delivery_attempts AS attempt",
		"'ACKNOWLEDGED_EXTERNAL_ACTION_REQUIRED'",
		"'DELIVERED_EXTERNAL_ACTION_REQUIRED'",
		"'SEND_OUTCOME_UNCERTAIN'",
		"ELSE '<MISMATCH>'",
		"schema56PostgresAdminPlaneClassifyDeliveryIrreversibilityRows(rows)",
	} {
		if strings.Count(text, exact) < 1 {
			t.Fatalf("delivery irreversibility contract missing %q", exact)
		}
	}
	load := strings.Index(text, "rows, err := transaction.loadDeliveryIrreversibilityRows(")
	classify := strings.Index(text, "schema56PostgresAdminPlaneClassifyDeliveryIrreversibilityRows(rows)")
	if load < 0 || classify <= load {
		t.Fatalf("load/classify = %d/%d", load, classify)
	}
	for _, forbidden := range []string{
		"database/sql", "github.com/jackc/pgx", "sql.Open", "BeginTx(", "ExecContext(",
		"UPDATE ", "INSERT ", "DELETE ", "CREATE ", "ALTER ", "DROP ", "TRUNCATE ",
		"SetVersion", "ReleaseSchemaMax", "000056", "LOGIN", "GRANT ", "ALLOW_CONNECTIONS",
	} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("delivery irreversibility contract contains %q", forbidden)
		}
	}
}
