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

func TestSchema56PostgresAdminPlaneSchema55BusinessFingerprintContract(t *testing.T) {
	t.Parallel()
	path := "schema56_postgres_admin_plane_schema55_business_fingerprint.go"
	parsed, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.AllErrors)
	if err != nil {
		t.Fatal(err)
	}
	imports := map[string]bool{"context": false, "crypto/sha256": false, "errors": false}
	functions := map[string]bool{
		"schema56PostgresAdminPlaneAuditSchema55BusinessFingerprint":           false,
		"schema56PostgresAdminPlaneAuditSchema55BusinessFingerprintComponents": false,
		"schema56PostgresAdminPlaneComposeSchema55BusinessFingerprint":         false,
		"schema56PostgresAdminPlaneWriteSchema55BusinessDomain":                false,
		"schema56PostgresAdminPlaneAuditTargetBusiness":                        false,
		"schema56PostgresAdminPlaneTargetBusinessApprovedCleanSourceRow":       false,
	}
	interfaces := map[string]bool{
		"schema56PostgresAdminPlaneSchema55BusinessFingerprintTransaction": false,
	}
	for _, item := range parsed.Imports {
		value, unquoteErr := strconv.Unquote(item.Path.Value)
		if unquoteErr != nil {
			t.Fatal(unquoteErr)
		}
		if _, exists := imports[value]; !exists {
			t.Fatalf("unexpected business fingerprint import %q", value)
		}
		imports[value] = true
	}
	for _, declaration := range parsed.Decls {
		switch value := declaration.(type) {
		case *ast.FuncDecl:
			if value.Recv != nil || ast.IsExported(value.Name.Name) {
				t.Fatalf("unexpected business fingerprint method/function %s", value.Name.Name)
			}
			if _, exists := functions[value.Name.Name]; !exists {
				t.Fatalf("unexpected business fingerprint function %s", value.Name.Name)
			}
			functions[value.Name.Name] = true
			ast.Inspect(value.Body, func(node ast.Node) bool {
				switch node.(type) {
				case *ast.ForStmt, *ast.RangeStmt, *ast.GoStmt:
					t.Fatalf("business fingerprint function %s gained loop or goroutine", value.Name.Name)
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
					t.Fatalf("exported business fingerprint type %s", typeSpecification.Name.Name)
				}
				if _, ok := typeSpecification.Type.(*ast.InterfaceType); ok {
					if _, exists := interfaces[typeSpecification.Name.Name]; !exists {
						t.Fatalf("unexpected business fingerprint interface %s", typeSpecification.Name.Name)
					}
					interfaces[typeSpecification.Name.Name] = true
				}
			}
		}
	}
	for name, seen := range imports {
		if !seen {
			t.Fatalf("missing business fingerprint import %s", name)
		}
	}
	for name, seen := range functions {
		if !seen {
			t.Fatalf("missing business fingerprint function %s", name)
		}
	}
	for name, seen := range interfaces {
		if !seen {
			t.Fatalf("missing business fingerprint interface %s", name)
		}
	}
	source, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text := string(source)
	previous := -1
	for _, call := range []string{
		"schema56PostgresAdminPlaneAuditCleanSourceCatalog(ctx, capability, transaction)",
		"schema56PostgresAdminPlaneAuditV2AuthoritativeTransfers(ctx, capability, transaction)",
		"schema56PostgresAdminPlaneAuditV3Authority(ctx, capability, transaction)",
		"schema56PostgresAdminPlaneAuditCompetingSplitAuthority(ctx, capability, transaction)",
		"schema56PostgresAdminPlaneAuditAllocationGlobalOwnership(ctx, capability, transaction)",
		"schema56PostgresAdminPlaneAuditUnallocatedPositiveAuthority(ctx, capability, transaction)",
		"schema56PostgresAdminPlaneAuditInvoiceFundingProjection(ctx, capability, transaction)",
		"schema56PostgresAdminPlaneAuditInvoiceHistoryPaidGeneration(ctx, capability, transaction)",
		"schema56PostgresAdminPlaneAuditPaidOutboxEffect(ctx, capability, transaction)",
		"schema56PostgresAdminPlaneAuditM29ManualReview(ctx, capability, transaction)",
		"schema56PostgresAdminPlaneAuditFulfillmentHoldACK(ctx, capability, transaction)",
		"schema56PostgresAdminPlaneAuditDeliveryIrreversibility(ctx, capability, transaction)",
		"schema56PostgresAdminPlaneAuditImmutableMatchingWindow(ctx, capability, transaction)",
	} {
		position := strings.Index(text, call)
		if position <= previous {
			t.Fatalf("missing or out-of-order business audit call %q", call)
		}
		previous = position
	}
	for _, exact := range []string{
		"w2cpay/schema56/admin-plane/schema55/business-fingerprint/v1",
		"schema56PostgresAdminPlaneSchema55AuditContractSHA256()",
		"business-fingerprint-binds-all-thirteen-prior-audit-domain-digests",
	} {
		if exact == "business-fingerprint-binds-all-thirteen-prior-audit-domain-digests" {
			mapping, readErr := os.ReadFile("schema56_postgres_admin_plane_schema55_restore_activation_mapping.go")
			if readErr != nil || !strings.Contains(string(mapping), exact) {
				t.Fatalf("mapping prerequisite missing %q: %v", exact, readErr)
			}
			continue
		}
		if !strings.Contains(text, exact) {
			t.Fatalf("business fingerprint contract missing %q", exact)
		}
	}
	for _, forbidden := range []string{
		"database/sql", "pgx", "sql.Open", "os.Getenv", "exec.Command",
		"SELECT ", "INSERT ", "UPDATE ", "DELETE ", "CREATE ", "ALTER ", "DROP ",
		"SetVersion(", "ReleaseSchemaMax", "000056", "ALLOW_CONNECTIONS true",
	} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("business fingerprint contains authority %q", forbidden)
		}
	}
}

func TestSchema56PostgresAdminPlaneSchema55BusinessFingerprintHasNoProductionConsumer(t *testing.T) {
	t.Parallel()
	repository := filepath.Clean(filepath.Join("..", "..", ".."))
	definition := filepath.Clean(filepath.Join(repository, "internal", "platform", "migration", "schema56_postgres_admin_plane_schema55_business_fingerprint.go"))
	restoreActivationAudit := filepath.Clean(filepath.Join(repository, "internal", "platform", "migration", "schema56_postgres_admin_plane_schema55_restore_activation_audit.go"))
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
		if filepath.Clean(path) == definition || filepath.Clean(path) == restoreActivationAudit {
			return nil
		}
		data, readErr := os.ReadFile(path)
		if readErr != nil {
			return readErr
		}
		for _, marker := range []string{
			"schema56PostgresAdminPlaneAuditSchema55BusinessFingerprint",
			"w2cpay/schema56/admin-plane/schema55/business-fingerprint/v1",
		} {
			if strings.Contains(string(data), marker) {
				t.Fatalf("unexpected business fingerprint consumer in %s", path)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
