package finalityanchorwitnesscredentialrotationv2

import (
	"bytes"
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

const credentialRotationCoreImportPathV2 = "github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnesscredentialrotationv2"

func TestCredentialRotationPayloadSurfaceAndConsumersRemainFrozenV2(t *testing.T) {
	directory := credentialRotationCorePackageDirectoryV2(t)
	set := token.NewFileSet()
	packages, err := parser.ParseDir(set, directory, func(info os.FileInfo) bool {
		return !strings.HasSuffix(info.Name(), "_test.go")
	}, 0)
	if err != nil {
		t.Fatal(err)
	}
	pkg := packages["finalityanchorwitnesscredentialrotationv2"]
	if pkg == nil {
		t.Fatal("credential-rotation payload production package missing")
	}

	exportedTypes := map[string]*ast.TypeSpec{}
	functionCount := 0
	for _, file := range pkg.Files {
		for _, imported := range file.Imports {
			path, unquoteErr := strconv.Unquote(imported.Path.Value)
			if unquoteErr != nil || path != "github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessintentv2" {
				t.Fatalf("credential-rotation payload import is not frozen: %q", path)
			}
		}
		for _, declaration := range file.Decls {
			switch value := declaration.(type) {
			case *ast.FuncDecl:
				functionCount++
			case *ast.GenDecl:
				if value.Tok != token.TYPE {
					continue
				}
				for _, spec := range value.Specs {
					typeSpec, ok := spec.(*ast.TypeSpec)
					if ok && ast.IsExported(typeSpec.Name.Name) {
						exportedTypes[typeSpec.Name.Name] = typeSpec
					}
				}
			}
		}
	}
	if functionCount != 0 {
		t.Fatalf("credential-rotation payload gained authority functions/methods: %d", functionCount)
	}
	if len(exportedTypes) != 1 || exportedTypes["RotationFieldsV2"] == nil {
		t.Fatalf("credential-rotation payload exported types=%v", exportedTypes)
	}
	credentialRotationCoreAssertFieldsV2(t, set, exportedTypes["RotationFieldsV2"])
	credentialRotationCoreAssertConsumersV2(t, directory)
}

func credentialRotationCoreAssertFieldsV2(t *testing.T, set *token.FileSet, typeSpec *ast.TypeSpec) {
	t.Helper()
	structure, ok := typeSpec.Type.(*ast.StructType)
	if !ok {
		t.Fatal("RotationFieldsV2 must remain a struct")
	}
	got := []string{}
	for _, field := range structure.Fields.List {
		if len(field.Names) != 1 {
			t.Fatal("RotationFieldsV2 fields must remain individually named")
		}
		got = append(got, field.Names[0].Name+":"+credentialRotationCoreRenderTypeV2(set, field.Type))
	}
	want := []string{
		"ExpectedPolicyRevision:int64",
		"ExpectedOldManifestSHA256:string",
		"ExpectedOldMappingGeneration:int64",
		"ExpectedOldClientSPKISHA256:string",
		"NewManifestFields:finalityanchorwitnessintentv2.EndpointManifestFieldsV2",
		"ClientCertificateChainDER:[][]byte",
		"CredentialLocator:string",
	}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("RotationFieldsV2 fields=%v want=%v", got, want)
	}
}

func credentialRotationCoreAssertConsumersV2(t *testing.T, directory string) {
	t.Helper()
	repository := filepath.Dir(filepath.Dir(directory))
	allowed := map[string]bool{
		filepath.Join(repository, "internal", "finalityanchorwitnesscredentialrotationapprovalv2"): true,
		filepath.Join(repository, "internal", "finalityanchorwitnesscredentialrotationpgv2"):       true,
		filepath.Join(repository, "internal", "finalityanchorwitnesscredentialrotationwriterpgv2"): true,
	}
	forbidden := []byte(credentialRotationCoreImportPathV2)
	err := filepath.WalkDir(repository, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			if entry.Name() == ".git" || entry.Name() == "vendor" {
				return filepath.SkipDir
			}
			return nil
		}
		if filepath.Dir(path) == directory || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if bytes.Contains(raw, forbidden) && !allowed[filepath.Dir(path)] {
			t.Fatalf("credential-rotation payload has an unauthorized production consumer: %s", path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func credentialRotationCoreRenderTypeV2(set *token.FileSet, expression ast.Expr) string {
	switch value := expression.(type) {
	case *ast.Ident:
		return value.Name
	case *ast.SelectorExpr:
		return credentialRotationCoreRenderTypeV2(set, value.X) + "." + value.Sel.Name
	case *ast.ArrayType:
		return "[]" + credentialRotationCoreRenderTypeV2(set, value.Elt)
	}
	return set.Position(expression.Pos()).String()
}

func credentialRotationCorePackageDirectoryV2(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("credential-rotation payload caller unavailable")
	}
	return filepath.Dir(file)
}
