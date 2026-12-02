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

func TestSchema56PostgresAdminPlaneM29ManualReviewAuditSurface(t *testing.T) {
	t.Parallel()
	path := "schema56_postgres_admin_plane_schema55_m29_manual_review_audit.go"
	parsed, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.AllErrors)
	if err != nil {
		t.Fatal(err)
	}
	imports := map[string]bool{"context": false, "crypto/sha256": false, "errors": false}
	functions := map[string]bool{
		"schema56PostgresAdminPlaneM29ManualReviewAuditSQL":     false,
		"schema56PostgresAdminPlaneAuditM29ManualReview":        false,
		"schema56PostgresAdminPlaneClassifyM29ManualReviewRows": false,
		"schema56PostgresAdminPlaneValidateM29ManualReviewRow":  false,
	}
	types := map[string]bool{"schema56PostgresAdminPlaneM29ManualReviewAuditTransaction": false}
	for _, item := range parsed.Imports {
		value, unquoteErr := strconv.Unquote(item.Path.Value)
		if unquoteErr != nil {
			t.Fatal(unquoteErr)
		}
		if _, ok := imports[value]; !ok {
			t.Fatalf("unexpected M29 import %q", value)
		}
		imports[value] = true
	}
	for _, declaration := range parsed.Decls {
		switch value := declaration.(type) {
		case *ast.FuncDecl:
			if ast.IsExported(value.Name.Name) {
				t.Fatalf("exported M29 function %q", value.Name.Name)
			}
			if _, ok := functions[value.Name.Name]; !ok {
				t.Fatalf("unexpected M29 function %q", value.Name.Name)
			}
			functions[value.Name.Name] = true
			ast.Inspect(value.Body, func(node ast.Node) bool {
				switch node.(type) {
				case *ast.ForStmt, *ast.GoStmt:
					t.Fatalf("M29 function %s gained retry or goroutine", value.Name.Name)
				}
				return true
			})
		case *ast.GenDecl:
			for _, specification := range value.Specs {
				switch item := specification.(type) {
				case *ast.TypeSpec:
					if ast.IsExported(item.Name.Name) {
						t.Fatalf("exported M29 type %q", item.Name.Name)
					}
					if _, ok := types[item.Name.Name]; !ok {
						t.Fatalf("unexpected M29 type %q", item.Name.Name)
					}
					types[item.Name.Name] = true
				case *ast.ValueSpec:
					for _, name := range item.Names {
						if ast.IsExported(name.Name) {
							t.Fatalf("exported M29 value %q", name.Name)
						}
					}
				}
			}
		}
	}
	for name, seen := range imports {
		if !seen {
			t.Fatalf("missing import %q", name)
		}
	}
	for name, seen := range functions {
		if !seen {
			t.Fatalf("missing function %q", name)
		}
	}
	for name, seen := range types {
		if !seen {
			t.Fatalf("missing type %q", name)
		}
	}
}

func TestSchema56PostgresAdminPlaneM29ManualReviewHasNoActivation(t *testing.T) {
	t.Parallel()
	repository := filepath.Clean(filepath.Join("..", "..", ".."))
	definition := filepath.Clean(filepath.Join(repository, "internal", "platform", "migration", "schema56_postgres_admin_plane_schema55_m29_manual_review_audit.go"))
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
		if strings.HasSuffix(entry.Name(), "_test.go") || filepath.Ext(path) != ".go" && filepath.Ext(path) != ".sql" {
			return nil
		}
		data, readErr := os.ReadFile(path)
		if readErr != nil {
			return readErr
		}
		clean := filepath.Clean(path)
		if strings.Contains(string(data), schema56PostgresAdminPlaneM29ManualReviewAuditDomain) && clean != definition && clean != businessFingerprint {
			t.Fatalf("unexpected M29 domain consumer in %s", path)
		}
		if strings.Contains(string(data), "schema56PostgresAdminPlaneAuditM29ManualReview") && clean != definition && clean != businessFingerprint {
			t.Fatalf("unexpected M29 audit consumer in %s", path)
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
		"schema55-m29-manual-review-audit-v1", "schema55/m29-manual-review-audit/v1",
		"payments.invoice_has_unrecorded_paid_reconciliation_v1(invoice.id)",
		"payments.compute_paid_reconciliation_fingerprint_v1(",
		"payments.recompute_paid_reconciliation_evidence_v1(finding.id)",
		"payments.build_paid_reconciliation_history_v1(finding.id)",
		"payments.build_paid_reconciliation_outbox_v1(finding.id)",
		"schema56PostgresAdminPlaneClassifyM29ManualReviewRows(rows)",
	} {
		if strings.Count(text, exact) != 1 {
			t.Fatalf("M29 contract %q = %d", exact, strings.Count(text, exact))
		}
	}
	load := strings.Index(text, "rows, err := transaction.loadM29ManualReviewRows(")
	classify := strings.Index(text, "schema56PostgresAdminPlaneClassifyM29ManualReviewRows(rows)")
	if load < 0 || classify <= load {
		t.Fatalf("load/classify = %d/%d", load, classify)
	}
	for _, forbidden := range []string{
		"database/sql", "pgx", "net/http", "sql.Open", "os.Getenv", "exec.Command",
		"INSERT INTO", "UPDATE ", "DELETE ", "CREATE TABLE", "SetVersion(", "Force(",
		"ALLOW_CONNECTIONS true", "LOGIN", "GRANT",
	} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("M29 audit contains authority %q", forbidden)
		}
	}
	if ReleaseSchemaMax != 54 || IsCompiledCandidateTarget(56) {
		t.Fatalf("release max/compiled = %d/%v", ReleaseSchemaMax, IsCompiledCandidateTarget(56))
	}
}
