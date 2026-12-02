package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

func TestAdminWitnessCredentialRouteRemainsExactAndUnmountedV2(t *testing.T) {
	_, current, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("administrator Witness credential route caller unavailable")
	}
	directory := filepath.Dir(current)
	set := token.NewFileSet()
	path := filepath.Join(directory, "admin_witness_credential_routes.go")
	file, err := parser.ParseFile(set, path, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	allowedImports := map[string]bool{
		"errors":                   true,
		"net/http":                 true,
		"github.com/gin-gonic/gin": true,
		"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnesscredentialrotationhttpv2": true,
	}
	for _, imported := range file.Imports {
		name, unquoteErr := strconv.Unquote(imported.Path.Value)
		if unquoteErr != nil || !allowedImports[name] {
			t.Fatalf("administrator Witness credential route import is not frozen: %q", name)
		}
	}

	var register *ast.FuncDecl
	for _, declaration := range file.Decls {
		function, isFunction := declaration.(*ast.FuncDecl)
		if isFunction && function.Name.Name == "RegisterAdminWitnessCredentialRoutes" {
			register = function
			break
		}
	}
	if register == nil || register.Body == nil {
		t.Fatal("administrator Witness credential route registration missing")
	}
	calls := map[string]int{}
	var post *ast.CallExpr
	ast.Inspect(register.Body, func(node ast.Node) bool {
		switch value := node.(type) {
		case *ast.CallExpr:
			name := adminWitnessCredentialRouteRenderV2(value.Fun)
			calls[name]++
			if name == "router.POST" {
				post = value
			}
		case *ast.GoStmt, *ast.ForStmt, *ast.RangeStmt:
			t.Fatalf("administrator Witness credential route retries or spawns: %T", value)
		}
		return true
	})
	for name, want := range map[string]int{
		"isNilHTTPHandler":                 1,
		"credentialrotationhttpv2.RouteV2": 1,
		"router.POST":                      1,
		"adaptAdminTenantWriteHTTPHandler": 1,
	} {
		if calls[name] != want {
			t.Fatalf("administrator Witness credential route call %s=%d want=%d", name, calls[name], want)
		}
	}
	for _, forbidden := range []string{"router.GET", "router.PUT", "router.PATCH", "router.DELETE", "router.Any", "router.Handle"} {
		if calls[forbidden] != 0 {
			t.Fatalf("administrator Witness credential route exposes forbidden registration: %s", forbidden)
		}
	}
	adminWitnessCredentialAssertPOSTShapeV2(t, post)
	adminWitnessCredentialAssertUnmountedV2(t, filepath.Dir(directory), path)
}

func adminWitnessCredentialAssertPOSTShapeV2(t *testing.T, post *ast.CallExpr) {
	t.Helper()
	if post == nil || len(post.Args) != 3 ||
		adminWitnessCredentialRouteRenderV2(post.Args[0]) != "AdminWitnessCredentialRotatePath" ||
		adminWitnessCredentialRouteRenderV2(post.Args[1]) != "handlers.Authenticate" {
		t.Fatal("administrator Witness credential POST route arguments drifted")
	}
	adapter, ok := post.Args[2].(*ast.CallExpr)
	if !ok || adminWitnessCredentialRouteRenderV2(adapter.Fun) != "adaptAdminTenantWriteHTTPHandler" ||
		len(adapter.Args) != 1 || adminWitnessCredentialRouteRenderV2(adapter.Args[0]) != "handlers.Rotate" {
		t.Fatal("administrator Witness credential route bypasses authenticated tenant adapter")
	}
}

func adminWitnessCredentialAssertUnmountedV2(t *testing.T, cmdDirectory, routePath string) {
	t.Helper()
	set := token.NewFileSet()
	err := filepath.WalkDir(cmdDirectory, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			return nil
		}
		if path == routePath || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		file, parseErr := parser.ParseFile(set, path, nil, 0)
		if parseErr != nil {
			return parseErr
		}
		ast.Inspect(file, func(node ast.Node) bool {
			call, isCall := node.(*ast.CallExpr)
			if isCall && adminWitnessCredentialRouteRenderV2(call.Fun) == "RegisterAdminWitnessCredentialRoutes" {
				t.Fatalf("administrator Witness credential rotation mounted before trusted assembly exists: %s", path)
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func adminWitnessCredentialRouteRenderV2(expression ast.Expr) string {
	switch value := expression.(type) {
	case *ast.Ident:
		return value.Name
	case *ast.SelectorExpr:
		return adminWitnessCredentialRouteRenderV2(value.X) + "." + value.Sel.Name
	case *ast.ParenExpr:
		return adminWitnessCredentialRouteRenderV2(value.X)
	}
	return ""
}
