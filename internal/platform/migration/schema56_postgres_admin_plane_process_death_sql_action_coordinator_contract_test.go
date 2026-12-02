package migration

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"strings"
	"testing"
)

func TestSchema56PostgresAdminPlaneProcessDeathSQLActionCoordinatorIsPrivateReobservingAndUnregistered(t *testing.T) {
	t.Parallel()
	path := "schema56_postgres_admin_plane_process_death_sql_action_coordinator.go"
	parsed, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.AllErrors)
	if err != nil {
		t.Fatal(err)
	}
	for _, declaration := range parsed.Decls {
		switch value := declaration.(type) {
		case *ast.FuncDecl:
			if ast.IsExported(value.Name.Name) {
				t.Fatalf("exported SQL action coordinator function %q", value.Name.Name)
			}
		case *ast.GenDecl:
			for _, specification := range value.Specs {
				if item, ok := specification.(*ast.TypeSpec); ok && ast.IsExported(item.Name.Name) {
					t.Fatalf("exported SQL action coordinator type %q", item.Name.Name)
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
		"withAuthorizedProcessDeathSQLAction(",
		"withExclusiveCrashRecoveryOwner(",
		"readProcessDeathState(",
		"schema56PostgresAdminPlaneProcessDeathSQLActionConditionSHA256(observation) != request.observationSHA256",
		"action != request.action || action != authorization.action",
		"newSchema56PostgresAdminPlaneCrashOwnerScope(owner)",
		"defer scope.close()",
		"executeAuthorizedProcessDeathSQLAction(",
		"snapshot.attempts != 1",
		"snapshot.violation",
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("SQL action coordinator lost invariant %q", required)
		}
	}
	if strings.Index(text, "readProcessDeathState(") > strings.LastIndex(text, "executeAuthorizedProcessDeathSQLAction(") {
		t.Fatal("SQL action coordinator executes before its fresh read")
	}
	if strings.Count(text, ".withAuthorizedProcessDeathSQLAction(") != 1 ||
		strings.Count(text, ".withExclusiveCrashRecoveryOwner(") != 1 {
		t.Fatal("SQL action coordinator authority call cardinality drifted")
	}
	for _, forbidden := range []string{
		"database/sql", "schema_migrations", "000056", "000057",
		"ReleaseSchemaMax", "compiledCandidateTargetDescriptors", "ExecContext",
		"ALTER ROLE", "GRANT ", "ALLOW_CONNECTIONS",
	} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("SQL action coordinator contains forbidden mutation authority %q", forbidden)
		}
	}
	if ReleaseSchemaMax != 54 || IsCompiledCandidateTarget(56) || IsCompiledCandidateTarget(57) {
		t.Fatalf("release max/compiled targets = %d/%v/%v", ReleaseSchemaMax, IsCompiledCandidateTarget(56), IsCompiledCandidateTarget(57))
	}
}
