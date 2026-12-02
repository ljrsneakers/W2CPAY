package migration

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"strings"
	"testing"
)

func TestSchema56PostgresAdminPlaneProcessDeathRecoveryIsPrivateReadOnlyAndUnregistered(t *testing.T) {
	t.Parallel()
	paths := []string{
		"schema56_postgres_external_admin_plane_process_death_authorization.go",
		"schema56_postgres_admin_plane_process_death_recovery.go",
		"schema56_postgres_admin_plane_process_death_sql_recovery.go",
		"schema56_postgres_admin_plane_process_death_postgres_source.go",
	}
	for _, path := range paths {
		set := token.NewFileSet()
		parsed, err := parser.ParseFile(set, path, nil, parser.AllErrors)
		if err != nil {
			t.Fatal(err)
		}
		for _, declaration := range parsed.Decls {
			switch value := declaration.(type) {
			case *ast.FuncDecl:
				if ast.IsExported(value.Name.Name) {
					t.Fatalf("exported process-death function %q", value.Name.Name)
				}
				ast.Inspect(value.Body, func(node ast.Node) bool {
					switch node.(type) {
					case *ast.ForStmt, *ast.RangeStmt, *ast.GoStmt:
						t.Fatalf("process-death function %s gained retry, loop, or goroutine", value.Name.Name)
					}
					return true
				})
			case *ast.GenDecl:
				for _, specification := range value.Specs {
					switch item := specification.(type) {
					case *ast.TypeSpec:
						if ast.IsExported(item.Name.Name) {
							t.Fatalf("exported process-death type %q", item.Name.Name)
						}
					case *ast.ValueSpec:
						for _, name := range item.Names {
							if ast.IsExported(name.Name) {
								t.Fatalf("exported process-death value %q", name.Name)
							}
						}
					}
				}
			}
		}
		source, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		for _, forbidden := range []string{
			"SetVersion(", "Force(", "ALLOW_CONNECTIONS true", "ALTER ROLE",
			" LOGIN", "GRANT ", "REVOKE ", "INSERT ", "UPDATE ", "DELETE ",
			"CREATE ", "DROP ", "000056", "compiledCandidateTargetDescriptors",
		} {
			if strings.Contains(string(source), forbidden) {
				t.Fatalf("process-death source %s contains forbidden mutation %q", path, forbidden)
			}
		}
	}
	postgresSource, err := os.ReadFile(
		"schema56_postgres_admin_plane_process_death_postgres_source.go",
	)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(string(postgresSource), "ReadOnly:  true") != 1 ||
		strings.Contains(string(postgresSource), "ExecContext") {
		t.Fatal("PostgreSQL process-death source is not structurally read-only")
	}
	recoverySource, err := os.ReadFile("schema56_postgres_admin_plane_process_death_recovery.go")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(string(recoverySource), ".withAuthorizedProcessDeathObservation(") != 1 ||
		strings.Count(string(recoverySource), ".withExclusiveCrashRecoveryOwner(") != 1 {
		t.Fatal("process-death recovery does not have one fixed authorization/owner acquisition")
	}
	authorizationSource, err := os.ReadFile(
		"schema56_postgres_external_admin_plane_process_death_authorization.go",
	)
	if err != nil {
		t.Fatal(err)
	}
	for _, required := range []string{
		"requesterPrincipalSHA256", "consumerPrincipalSHA256",
		"securityApproval", "operationsApproval",
		"schema56PostgresProcessDeathApprovalDutySecurity",
		"schema56PostgresProcessDeathApprovalDutyOperations",
		"ProcessDeathPrincipalsDistinct",
	} {
		if !strings.Contains(string(authorizationSource), required) {
			t.Fatalf("process-death authorization lost duty-separation fact %q", required)
		}
	}
	if ReleaseSchemaMax != 54 || IsCompiledCandidateTarget(56) {
		t.Fatalf("release max/compiled target = %d/%v", ReleaseSchemaMax, IsCompiledCandidateTarget(56))
	}
}
