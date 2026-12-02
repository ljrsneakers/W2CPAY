package migration

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"strings"
	"testing"
)

func TestSchema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationIsPrivateAndNonExecuting(t *testing.T) {
	t.Parallel()
	path := "schema56_postgres_admin_plane_process_death_sql_action_authorization.go"
	parsed, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.AllErrors)
	if err != nil {
		t.Fatal(err)
	}
	for _, declaration := range parsed.Decls {
		switch value := declaration.(type) {
		case *ast.FuncDecl:
			if ast.IsExported(value.Name.Name) {
				t.Fatalf("exported SQL action authorization function %q", value.Name.Name)
			}
		case *ast.GenDecl:
			for _, specification := range value.Specs {
				if item, ok := specification.(*ast.TypeSpec); ok && ast.IsExported(item.Name.Name) {
					t.Fatalf("exported SQL action authorization type %q", item.Name.Name)
				}
			}
		}
	}
	source, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{
		"database/sql", "ExecContext", "QueryContext", "SetVersion(", "Force(",
		"ReleaseSchemaMax", "compiledCandidateTargetDescriptors", "ALLOW_CONNECTIONS",
	} {
		if strings.Contains(string(source), forbidden) {
			t.Fatalf("SQL action authorization contains execution surface %q", forbidden)
		}
	}
	if ReleaseSchemaMax != 54 || IsCompiledCandidateTarget(56) {
		t.Fatalf("release max/compiled target = %d/%v", ReleaseSchemaMax, IsCompiledCandidateTarget(56))
	}
}
