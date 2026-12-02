package migration

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"strings"
	"testing"
)

func TestSchema56PostgresExternalAdminPlaneProtocolHTTPTransportCandidateRemainsUnregisteredAndHasNoLocalAuthority(t *testing.T) {
	const path = "schema56_postgres_external_admin_plane_protocol_http_transport_candidate.go"
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	source := string(raw)
	for _, forbidden := range []string{
		"database/sql",
		"os.Getenv",
		"os.ReadFile",
		"exec.Command",
		"ReleaseSchemaMax",
		"compiledCandidateTargetDescriptors",
		"ALLOW_CONNECTIONS",
		"ALTER ROLE",
		"GRANT ",
		"SetVersion(",
		"000056",
	} {
		if strings.Contains(source, forbidden) {
			t.Fatalf("HTTP transport contains forbidden local authority/activation surface %q", forbidden)
		}
	}
	parsed, err := parser.ParseFile(token.NewFileSet(), path, raw, parser.AllErrors)
	if err != nil {
		t.Fatal(err)
	}
	for _, declaration := range parsed.Decls {
		function, ok := declaration.(*ast.FuncDecl)
		if ok && function.Recv == nil && ast.IsExported(function.Name.Name) {
			t.Fatalf("HTTP transport exported function %s", function.Name.Name)
		}
		general, ok := declaration.(*ast.GenDecl)
		if !ok {
			continue
		}
		for _, spec := range general.Specs {
			typeSpec, ok := spec.(*ast.TypeSpec)
			if ok && ast.IsExported(typeSpec.Name.Name) {
				t.Fatalf("HTTP transport exported type %s", typeSpec.Name.Name)
			}
		}
	}
	if ReleaseSchemaMax != 54 || IsCompiledCandidateTarget(56) {
		t.Fatalf("release max/compiled target = %d/%v", ReleaseSchemaMax, IsCompiledCandidateTarget(56))
	}
}
