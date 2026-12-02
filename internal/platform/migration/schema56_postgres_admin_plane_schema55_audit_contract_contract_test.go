package migration

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

func TestSchema56PostgresAdminPlaneSchema55AuditContractSurface(t *testing.T) {
	t.Parallel()
	path := "schema56_postgres_admin_plane_schema55_audit_contract.go"
	set := token.NewFileSet()
	parsed, err := parser.ParseFile(set, path, nil, parser.AllErrors)
	if err != nil {
		t.Fatal(err)
	}
	expectedImports := map[string]bool{"crypto/sha256": false, "errors": false}
	expectedFunctions := map[string]bool{
		"schema56PostgresAdminPlaneSchema55AuditRequirements":            false,
		"schema56PostgresAdminPlaneSchema55AuditContractRequirements":    false,
		"schema56PostgresAdminPlaneSchema55AuditContractSHA256":          false,
		"schema56PostgresAdminPlaneRequireApprovedSchema55AuditContract": false,
	}
	expectedTypes := map[string]bool{
		"schema56PostgresAdminPlaneSchema55AuditRequirement": false,
	}
	for _, item := range parsed.Imports {
		value, unquoteErr := strconv.Unquote(item.Path.Value)
		if unquoteErr != nil {
			t.Fatal(unquoteErr)
		}
		if _, ok := expectedImports[value]; !ok {
			t.Fatalf("unexpected audit-contract import %q", value)
		}
		expectedImports[value] = true
	}
	for _, declaration := range parsed.Decls {
		switch value := declaration.(type) {
		case *ast.FuncDecl:
			if ast.IsExported(value.Name.Name) {
				t.Fatalf("exported audit-contract function %q", value.Name.Name)
			}
			if _, ok := expectedFunctions[value.Name.Name]; !ok {
				t.Fatalf("unexpected audit-contract function %q", value.Name.Name)
			}
			expectedFunctions[value.Name.Name] = true
			ast.Inspect(value.Body, func(node ast.Node) bool {
				switch node.(type) {
				case *ast.ForStmt, *ast.GoStmt:
					t.Fatalf("audit-contract function %s gained retry or goroutine", value.Name.Name)
				case *ast.RangeStmt:
					if value.Name.Name != "schema56PostgresAdminPlaneSchema55AuditContractSHA256" {
						t.Fatalf("audit-contract function %s gained a range loop", value.Name.Name)
					}
				}
				return true
			})
		case *ast.GenDecl:
			for _, specification := range value.Specs {
				switch item := specification.(type) {
				case *ast.TypeSpec:
					if ast.IsExported(item.Name.Name) {
						t.Fatalf("exported audit-contract type %q", item.Name.Name)
					}
					if _, ok := expectedTypes[item.Name.Name]; !ok {
						t.Fatalf("unexpected audit-contract type %q", item.Name.Name)
					}
					expectedTypes[item.Name.Name] = true
					structure, ok := item.Type.(*ast.StructType)
					if !ok || len(structure.Fields.List) != 4 {
						t.Fatalf("audit requirement shape = %#v", item.Type)
					}
					for _, field := range structure.Fields.List {
						if len(field.Names) != 1 || ast.IsExported(field.Names[0].Name) {
							t.Fatalf("audit requirement gained exported/embedded field %#v", field)
						}
						identifier, ok := field.Type.(*ast.Ident)
						if !ok || identifier.Name != "string" {
							t.Fatalf("audit requirement field type = %#v", field.Type)
						}
					}
				case *ast.ValueSpec:
					for _, name := range item.Names {
						if ast.IsExported(name.Name) {
							t.Fatalf("exported audit-contract value %q", name.Name)
						}
					}
				}
			}
		}
	}
	for value, seen := range expectedImports {
		if !seen {
			t.Fatalf("missing audit-contract import %q", value)
		}
	}
	for value, seen := range expectedFunctions {
		if !seen {
			t.Fatalf("missing audit-contract function %q", value)
		}
	}
	for value, seen := range expectedTypes {
		if !seen {
			t.Fatalf("missing audit-contract type %q", value)
		}
	}
	approval := schema56PostgresAdminPlaneFindFunction(
		t, parsed, "schema56PostgresAdminPlaneRequireApprovedSchema55AuditContract",
	)
	if len(approval.Body.List) != 1 {
		t.Fatalf("audit-contract approval statement count = %d", len(approval.Body.List))
	}
	result, ok := approval.Body.List[0].(*ast.ReturnStmt)
	if !ok || len(result.Results) != 1 {
		t.Fatal("audit-contract approval is not one unconditional error return")
	}
	identifier, ok := result.Results[0].(*ast.Ident)
	if !ok || identifier.Name != "errSchema56PostgresAdminPlaneSchema55AuditContract" {
		t.Fatalf("audit-contract approval return = %#v", result.Results[0])
	}
}

func TestSchema56PostgresAdminPlaneSchema55AuditSQLQualifiesPgcryptoDigest(t *testing.T) {
	t.Parallel()
	unqualified := regexp.MustCompile(`(^|[^A-Za-z0-9_.])digest[[:space:]]*\(`)
	matches, err := filepath.Glob("schema56_postgres_admin_plane_schema55_*_audit.go")
	if err != nil {
		t.Fatal(err)
	}
	if len(matches) == 0 {
		t.Fatal("no Schema55 audit SQL sources found")
	}
	for _, path := range matches {
		data, readErr := os.ReadFile(path)
		if readErr != nil {
			t.Fatal(readErr)
		}
		if location := unqualified.FindIndex(data); location != nil {
			t.Fatalf("Schema55 audit SQL has search_path-dependent digest in %s at byte %d", path, location[0])
		}
	}
}

func TestSchema56PostgresAdminPlaneSchema55AuditContractHasNoActivation(t *testing.T) {
	t.Parallel()
	repository := filepath.Clean(filepath.Join("..", "..", ".."))
	definition := filepath.Clean(filepath.Join(
		repository, "internal", "platform", "migration",
		"schema56_postgres_admin_plane_schema55_audit_contract.go",
	))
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
		if strings.Contains(string(data), schema56PostgresAdminPlaneSchema55AuditContractDomain) &&
			cleanPath != definition {
			t.Fatalf("unexpected audit-contract domain consumer in %s", path)
		}
		if strings.Contains(string(data), "schema56PostgresAdminPlaneRequireApprovedSchema55AuditContract") &&
			cleanPath != definition {
			t.Fatalf("unexpected audit-contract approval consumer in %s", path)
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
		"schema55-sql088-audit-contract-candidate/v1",
		"v2-authoritative-transfer",
		"v3-provenance-aggregation-promotion-activation",
		"competing-and-split-authority",
		"unallocated-positive-authority",
		"invoice-history-and-paid-generation",
		"paid-outbox-and-effect",
		"fulfillment-hold-and-ack",
		"delivery-irreversibility-and-uncertainty",
		"immutable-matching-window",
		"one-drained-current-primary-c1-snapshot",
		"audit-facts-bind-stopped55-record-before-persistence-classification",
	} {
		if strings.Count(text, exact) != 1 {
			t.Fatalf("audit-contract count %q = %d", exact, strings.Count(text, exact))
		}
	}
	for _, forbidden := range []string{
		"database/sql", "pgx", "net/http", "sql.Open", "stdlib.OpenDB", "os.Getenv",
		"os.ReadFile", "exec.Command", "SELECT ", "INSERT ", "UPDATE ", "DELETE ",
		"CREATE TABLE", "CREATE SCHEMA", "SetVersion(", "Force(", "ALLOW_CONNECTIONS true",
		"LOGIN", "GRANT", "compiledCandidateTargetDescriptors",
	} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("audit contract contains implementation authority %q", forbidden)
		}
	}
	if ReleaseSchemaMax != 54 || IsCompiledCandidateTarget(56) {
		t.Fatalf("release max/compiled 56 = %d/%v", ReleaseSchemaMax, IsCompiledCandidateTarget(56))
	}
	matches, err := filepath.Glob(filepath.Join(repository, "migrations", "000056*"))
	if err != nil {
		t.Fatal(err)
	}
	assertApprovedSchema56FoundationMigrations(t, matches)
}
