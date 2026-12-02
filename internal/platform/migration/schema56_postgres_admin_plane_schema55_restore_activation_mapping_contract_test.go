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

func TestSchema56PostgresAdminPlaneSchema55RestoreActivationMappingIsApprovedWithoutNewAuthority(t *testing.T) {
	t.Parallel()
	path := "schema56_postgres_admin_plane_schema55_restore_activation_mapping.go"
	parsed, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.AllErrors)
	if err != nil {
		t.Fatal(err)
	}
	imports := map[string]bool{"crypto/sha256": false, "errors": false}
	functions := map[string]bool{
		"schema56PostgresAdminPlaneSchema55RestoreActivationMappingRequirements":    false,
		"schema56PostgresAdminPlaneSchema55RestoreActivationMappingRefusals":        false,
		"schema56PostgresAdminPlaneSchema55RestoreActivationMappingSHA256":          false,
		"schema56PostgresAdminPlaneRequireApprovedSchema55RestoreActivationMapping": false,
	}
	for _, item := range parsed.Imports {
		value, unquoteErr := strconv.Unquote(item.Path.Value)
		if unquoteErr != nil {
			t.Fatal(unquoteErr)
		}
		if _, exists := imports[value]; !exists {
			t.Fatalf("unexpected restore/activation mapping import %q", value)
		}
		imports[value] = true
	}
	for _, declaration := range parsed.Decls {
		switch value := declaration.(type) {
		case *ast.FuncDecl:
			if value.Recv != nil || ast.IsExported(value.Name.Name) {
				t.Fatalf("unexpected restore/activation mapping method/function %s", value.Name.Name)
			}
			if _, exists := functions[value.Name.Name]; !exists {
				t.Fatalf("unexpected restore/activation mapping function %s", value.Name.Name)
			}
			functions[value.Name.Name] = true
			ast.Inspect(value.Body, func(node ast.Node) bool {
				switch node.(type) {
				case *ast.ForStmt, *ast.GoStmt:
					t.Fatalf("mapping function %s gained retry or goroutine", value.Name.Name)
				case *ast.RangeStmt:
					if value.Name.Name != "schema56PostgresAdminPlaneSchema55RestoreActivationMappingSHA256" {
						t.Fatalf("mapping function %s gained range loop", value.Name.Name)
					}
				}
				return true
			})
		case *ast.GenDecl:
			for _, specification := range value.Specs {
				if typeSpecification, ok := specification.(*ast.TypeSpec); ok {
					t.Fatalf("restore/activation mapping gained approvable type %s", typeSpecification.Name.Name)
				}
			}
		}
	}
	for name, seen := range imports {
		if !seen {
			t.Fatalf("missing mapping import %s", name)
		}
	}
	for name, seen := range functions {
		if !seen {
			t.Fatalf("missing mapping function %s", name)
		}
	}
	approval := schema56PostgresAdminPlaneFindFunction(
		t, parsed, "schema56PostgresAdminPlaneRequireApprovedSchema55RestoreActivationMapping",
	)
	if len(approval.Body.List) != 1 {
		t.Fatalf("mapping approval statement count = %d", len(approval.Body.List))
	}
	result, ok := approval.Body.List[0].(*ast.ReturnStmt)
	if !ok || len(result.Results) != 1 {
		t.Fatal("mapping approval is not one unconditional error return")
	}
	identifier, ok := result.Results[0].(*ast.Ident)
	if !ok || identifier.Name != "nil" {
		t.Fatalf("mapping approval return = %#v", result.Results[0])
	}
	if err := schema56PostgresAdminPlaneRequireApprovedSchema55RestoreActivationMapping(); err != nil {
		t.Fatalf("reviewed mapping refused: %v", err)
	}
	source, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text := string(source)
	for _, exact := range []string{
		"w2cpay/schema56/admin-plane/schema55/restore-activation-mapping-requirements/v1",
		"deployment-identity-issued-by-the-same-external-admin-plane-root",
		"current-schema54-manifest-has-exactly-thirty-four-versioned-domains",
		"schema54-production-restore-approval-must-be-reviewed-to-accept-only-clean54",
		"business-fingerprint-binds-all-thirteen-prior-audit-domain-digests",
		"authority-fingerprint-binds-attestation-provenance-revocation-impact-and-recovery",
		"zero-rows-or-invented-none-sentinel-as-success",
		"schema47-twenty-four-domain-production-restore-as-schema54-proof",
		"schema51-thirty-two-domain-dr-drill-as-production-proof",
		"schema48-hard-coded-approval-check-at-clean54",
	} {
		if strings.Count(text, exact) != 1 {
			t.Fatalf("mapping contract count %q = %d", exact, strings.Count(text, exact))
		}
	}
	for _, forbidden := range []string{
		"database/sql", "pgx", "sql.Open", "os.Getenv", "exec.Command", "SELECT ",
		"CREATE ", "ALTER ", "DROP ", "INSERT ", "UPDATE ", "DELETE ", "TRUNCATE ",
		"SetVersion(", "ReleaseSchemaMax", "000056", "ALLOW_CONNECTIONS true",
	} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("mapping contract contains authority %q", forbidden)
		}
	}
	if ReleaseSchemaMax != 54 || IsCompiledCandidateTarget(56) {
		t.Fatalf("release max/compiled target = %d/%v", ReleaseSchemaMax, IsCompiledCandidateTarget(56))
	}
}

func TestSchema56PostgresAdminPlaneSchema55RestoreActivationMappingHasOneProductionConsumer(t *testing.T) {
	t.Parallel()
	repository := filepath.Clean(filepath.Join("..", "..", ".."))
	definition := filepath.Clean(filepath.Join(repository, "internal", "platform", "migration", "schema56_postgres_admin_plane_schema55_restore_activation_mapping.go"))
	postgresAdapter := filepath.Clean(filepath.Join(repository, "internal", "platform", "migration", "schema56_postgres_admin_plane_pre_marker_bootstrap_postgres.go"))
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
		clean := filepath.Clean(path)
		if clean == definition || clean == postgresAdapter {
			return nil
		}
		data, readErr := os.ReadFile(path)
		if readErr != nil {
			return readErr
		}
		for _, marker := range []string{
			"schema56PostgresAdminPlaneRequireApprovedSchema55RestoreActivationMapping",
			"w2cpay/schema56/admin-plane/schema55/restore-activation-mapping-requirements/v1",
		} {
			if strings.Contains(string(data), marker) {
				t.Fatalf("unexpected restore/activation mapping consumer in %s", path)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
