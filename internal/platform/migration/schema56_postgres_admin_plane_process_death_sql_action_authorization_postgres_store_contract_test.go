package migration

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"strings"
	"testing"
)

func TestSchema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationStoreIsPrivateFixedAndUnregistered(t *testing.T) {
	t.Parallel()
	path := "schema56_postgres_admin_plane_process_death_sql_action_authorization_postgres_store.go"
	set := token.NewFileSet()
	parsed, err := parser.ParseFile(set, path, nil, parser.AllErrors)
	if err != nil {
		t.Fatal(err)
	}
	for _, declaration := range parsed.Decls {
		switch value := declaration.(type) {
		case *ast.FuncDecl:
			if ast.IsExported(value.Name.Name) {
				t.Fatalf("exported SQL action authorization store function %q", value.Name.Name)
			}
			if value.Name.Name == "withAuthorizedProcessDeathSQLAction" {
				ast.Inspect(value.Body, func(node ast.Node) bool {
					switch node.(type) {
					case *ast.ForStmt, *ast.RangeStmt, *ast.GoStmt:
						t.Fatal("SQL action authorization consume path gained loop or goroutine")
					}
					return true
				})
			}
		case *ast.GenDecl:
			for _, specification := range value.Specs {
				if item, ok := specification.(*ast.TypeSpec); ok && ast.IsExported(item.Name.Name) {
					t.Fatalf("exported SQL action authorization store type %q", item.Name.Name)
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
		"sql.LevelSerializable",
		"WITH candidate AS MATERIALIZED",
		"WHERE (SELECT count(*) FROM candidate) = 1",
		"process_death_sql_action_authorizations_v1",
		"consume_process_death_sql_action_authorization_v1",
		"request.observationSHA256",
		"row.action != request.action",
		"request.factsSHA256[:]",
		"!consumed",
		"transaction.Commit()",
		"return callback(ctx, evidence)",
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("SQL action authorization store lost invariant %q", required)
		}
	}
	if strings.Count(text, "database.BeginTx(") != 1 || strings.Count(text, "transaction.Commit()") != 1 {
		t.Fatal("SQL action authorization store must use exactly one transaction and one commit")
	}
	if strings.Index(text, "transaction.Commit()") > strings.Index(text, "return callback(ctx, evidence)") {
		t.Fatal("SQL action authorization store invokes callback before durable commit")
	}
	for _, forbidden := range []string{
		"public.schema_migrations", "w2cpay_migration_admin", "000056",
		"ReleaseSchemaMax", "compiledCandidateTargetDescriptors", "ALTER ROLE",
		"GRANT ", "REVOKE ", "ALLOW_CONNECTIONS", "FOR UPDATE",
		"INSERT INTO", "UPDATE w2cpay_schema56_control",
	} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("SQL action authorization store contains forbidden authority %q", forbidden)
		}
	}
	if ReleaseSchemaMax != 54 || IsCompiledCandidateTarget(56) || IsCompiledCandidateTarget(57) {
		t.Fatalf("release max/compiled targets = %d/%v/%v", ReleaseSchemaMax, IsCompiledCandidateTarget(56), IsCompiledCandidateTarget(57))
	}
}
