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

func TestSchema56PostgresAdminPlaneImmutableMatchingWindowAuditSurface(t *testing.T) {
	t.Parallel()
	path := "schema56_postgres_admin_plane_schema55_immutable_matching_window_audit.go"
	parsed, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.AllErrors)
	if err != nil {
		t.Fatal(err)
	}
	imports := map[string]bool{
		"context": false, "crypto/sha256": false, "errors": false, "regexp": false,
		"strconv": false, "strings": false, "time": false,
	}
	functions := map[string]bool{
		"schema56PostgresAdminPlaneImmutableMatchingWindowAuditSQL":     false,
		"schema56PostgresAdminPlaneAuditImmutableMatchingWindow":        false,
		"schema56PostgresAdminPlaneClassifyImmutableMatchingWindowRows": false,
		"schema56PostgresAdminPlaneValidateImmutableMatchingWindowRow":  false,
	}
	types := map[string]bool{"schema56PostgresAdminPlaneImmutableMatchingWindowAuditTransaction": false}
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

func TestSchema56PostgresAdminPlaneImmutableMatchingWindowHasNoActivation(t *testing.T) {
	t.Parallel()
	repository := filepath.Clean(filepath.Join("..", "..", ".."))
	definition := filepath.Clean(filepath.Join(repository, "internal", "platform", "migration", "schema56_postgres_admin_plane_schema55_immutable_matching_window_audit.go"))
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
		if strings.Contains(string(data), schema56PostgresAdminPlaneImmutableMatchingWindowAuditDomain) && clean != definition && clean != businessFingerprint {
			t.Fatalf("unexpected immutable matching-window domain consumer in %s", path)
		}
		if strings.Contains(string(data), "schema56PostgresAdminPlaneAuditImmutableMatchingWindow") && clean != definition && clean != businessFingerprint {
			t.Fatalf("unexpected immutable matching-window consumer in %s", path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestSchema56PostgresAdminPlaneImmutableMatchingWindowContractIsFrozen(t *testing.T) {
	t.Parallel()
	data, err := os.ReadFile("schema56_postgres_admin_plane_schema55_immutable_matching_window_audit.go")
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	for _, exact := range []string{
		"schema55-immutable-matching-window-audit-v1",
		"schema55/immutable-matching-window-audit/v1",
		"FROM payments.payment_allocations AS allocation",
		"LEFT JOIN payments.invoice_amount_reservations AS reservation",
		"LEFT JOIN wallet.wallets AS wallet",
		"LEFT JOIN chain.chain_assets AS chain_asset",
		"LEFT JOIN chain.blockchain_transactions AS transaction",
		"block_timestamp BETWEEN created_at AND expires_at",
		"schema56PostgresAdminPlaneClassifyImmutableMatchingWindowRows(rows)",
	} {
		if strings.Count(text, exact) < 1 {
			t.Fatalf("immutable matching-window contract missing %q", exact)
		}
	}
	load := strings.Index(text, "rows, err := transaction.loadImmutableMatchingWindowRows(")
	classify := strings.Index(text, "schema56PostgresAdminPlaneClassifyImmutableMatchingWindowRows(rows)")
	if load < 0 || classify <= load {
		t.Fatalf("load/classify = %d/%d", load, classify)
	}
	for _, forbidden := range []string{
		"database/sql", "github.com/jackc/pgx", "sql.Open", "BeginTx(", "ExecContext(",
		"UPDATE ", "INSERT ", "DELETE ", "CREATE ", "ALTER ", "DROP ", "TRUNCATE ",
		"SetVersion", "ReleaseSchemaMax", "000056", "LOGIN", "GRANT ", "ALLOW_CONNECTIONS",
	} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("immutable matching-window contract contains %q", forbidden)
		}
	}
}
