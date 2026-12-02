package migration

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"strings"
	"testing"
)

func TestSchema56PostgresExternalProcessDeathAuthorizationStoreIsPrivateFixedAndUnregistered(t *testing.T) {
	t.Parallel()
	path := "schema56_postgres_external_admin_plane_process_death_authorization_postgres_store.go"
	set := token.NewFileSet()
	parsed, err := parser.ParseFile(set, path, nil, parser.AllErrors)
	if err != nil {
		t.Fatal(err)
	}
	for _, declaration := range parsed.Decls {
		switch value := declaration.(type) {
		case *ast.FuncDecl:
			if ast.IsExported(value.Name.Name) {
				t.Fatalf("exported external authorization store function %q", value.Name.Name)
			}
			ast.Inspect(value.Body, func(node ast.Node) bool {
				switch node.(type) {
				case *ast.ForStmt, *ast.RangeStmt, *ast.GoStmt:
					t.Fatalf("external authorization store function %s gained loop or goroutine", value.Name.Name)
				}
				return true
			})
		case *ast.GenDecl:
			for _, specification := range value.Specs {
				if item, ok := specification.(*ast.TypeSpec); ok && ast.IsExported(item.Name.Name) {
					t.Fatalf("exported external authorization store type %q", item.Name.Name)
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
		"consume_process_death_authorization_v1",
		"request.factsSHA256[:]",
		"!consumed",
		"transaction.Commit()",
		"return callback(ctx, evidence)",
		"w2cpay_schema56_control.process_death_authorizations_v1",
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("external authorization store lost invariant %q", required)
		}
	}
	if strings.Index(text, "transaction.Commit()") > strings.Index(text, "return callback(ctx, evidence)") {
		t.Fatal("external authorization store invokes callback before durable commit")
	}
	for _, forbidden := range []string{
		"public.schema_migrations", "w2cpay_migration_admin", "000056",
		"ReleaseSchemaMax", "compiledCandidateTargetDescriptors", "ALTER ROLE",
		"GRANT ", "REVOKE ", "LOGIN", "ALLOW_CONNECTIONS", "FOR UPDATE",
	} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("external authorization store contains forbidden authority %q", forbidden)
		}
	}
	if ReleaseSchemaMax != 54 || IsCompiledCandidateTarget(56) {
		t.Fatalf("release max/compiled target = %d/%v", ReleaseSchemaMax, IsCompiledCandidateTarget(56))
	}
}
