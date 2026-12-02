package migration

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"strings"
	"testing"
)

func TestSchema56PostgresAdminPlaneProcessDeathSQLActionExecutorIsPrivateBoundedAndUnregistered(t *testing.T) {
	t.Parallel()
	path := "schema56_postgres_admin_plane_process_death_sql_action_executor.go"
	parsed, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.AllErrors)
	if err != nil {
		t.Fatal(err)
	}
	for _, declaration := range parsed.Decls {
		switch value := declaration.(type) {
		case *ast.FuncDecl:
			if ast.IsExported(value.Name.Name) {
				t.Fatalf("exported SQL action executor function %q", value.Name.Name)
			}
		case *ast.GenDecl:
			for _, specification := range value.Specs {
				if item, ok := specification.(*ast.TypeSpec); ok && ast.IsExported(item.Name.Name) {
					t.Fatalf("exported SQL action executor type %q", item.Name.Name)
				}
			}
		}
	}
	source, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text := string(source)
	for _, required := range []string{
		"compiledCandidateMigrationSource(56)",
		"candidateMigrationSourceMaximumBytes",
		"subtle.ConstantTimeCompare(hash.Sum(nil), want)",
		"schema56PostgresAdminPlaneProcessDeathSQLActionSourcePrefix",
		"schema56PostgresAdminPlaneProcessDeathSQLActionSourceSuffix",
		"transitionStopped55ToDirty56",
		"applySchema56SQL",
		"transitionDirty56ExactToClean56",
		"resolveFresh",
		"CompareAndSwap(false, true)",
		"scope.valid(observation.currentOwner)",
		"executor.source.sha256 != manifest.sourceSHA256",
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("SQL action executor lost invariant %q", required)
		}
	}
	if strings.Count(text, "_ = executor.driver.transitionStopped55ToDirty56(") != 1 ||
		strings.Count(text, "_ = executor.driver.applySchema56SQL(") != 1 ||
		strings.Count(text, "_ = executor.driver.transitionDirty56ExactToClean56(") != 1 ||
		strings.Count(text, "executor.driver.resolveFresh(") != 3 {
		t.Fatal("SQL action executor effect/resolve cardinality drifted")
	}
	for _, forbidden := range []string{
		"database/sql", "sql.Open", "ExecContext", "schema_migrations",
		"ReleaseSchemaMax", "compiledCandidateTargetDescriptors", "ALLOW_CONNECTIONS",
		"ALTER ROLE", "GRANT ", "LOGIN",
	} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("SQL action executor contains forbidden concrete authority %q", forbidden)
		}
	}
	if ReleaseSchemaMax != 54 || IsCompiledCandidateTarget(56) || IsCompiledCandidateTarget(57) {
		t.Fatalf("release max/compiled targets = %d/%v/%v", ReleaseSchemaMax, IsCompiledCandidateTarget(56), IsCompiledCandidateTarget(57))
	}
}
