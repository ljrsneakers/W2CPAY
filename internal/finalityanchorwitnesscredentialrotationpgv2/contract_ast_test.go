package finalityanchorwitnesscredentialrotationpgv2

import (
	"bytes"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestApprovalAndRotationSQLRemainIsolatedV2(t *testing.T) {
	_, current, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("package path unavailable")
	}
	directory := filepath.Dir(current)
	repository := filepath.Dir(filepath.Dir(directory))
	registrations := map[string]int{
		"register_security_approval_v2":   0,
		"register_operations_approval_v2": 0,
		"resolve_security_approval_v2":    0,
		"resolve_operations_approval_v2":  0,
	}
	rotationCalls := 0
	transactionConfigurationCalls := 0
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
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		raw, readErr := os.ReadFile(path)
		if readErr != nil {
			return readErr
		}
		for name := range registrations {
			count := bytes.Count(raw, []byte(name))
			registrations[name] += count
			if count > 0 && filepath.Base(path) != "approval_registrar.go" {
				t.Fatalf("approval SQL bypass outside registrar: %s in %s", name, path)
			}
		}
		count := bytes.Count(raw, []byte("rotate_approved_client_credential_v2"))
		rotationCalls += count
		if count > 0 && filepath.Base(path) != "store.go" {
			t.Fatalf("approved rotation SQL bypass outside Store: %s", path)
		}
		configurationCount := bytes.Count(raw, []byte("configureApprovalTransactionSQLV2"))
		transactionConfigurationCalls += configurationCount
		if configurationCount > 0 && filepath.Base(path) != "approval_registrar.go" {
			t.Fatalf("approval transaction configuration bypass outside registrar: %s", path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if registrations["register_security_approval_v2"] != 1 || registrations["register_operations_approval_v2"] != 1 ||
		registrations["resolve_security_approval_v2"] != 1 || registrations["resolve_operations_approval_v2"] != 1 || rotationCalls != 1 {
		t.Fatalf("authority SQL call graph drifted: registrations=%v rotations=%d", registrations, rotationCalls)
	}
	if transactionConfigurationCalls != 3 {
		t.Fatalf("approval transaction configuration call graph drifted: %d", transactionConfigurationCalls)
	}
}

func TestOnlyApprovedRotationStoreIsExportedV2(t *testing.T) {
	_, current, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("package path unavailable")
	}
	directory := filepath.Dir(current)
	set := token.NewFileSet()
	packages, err := parser.ParseDir(set, directory, func(info os.FileInfo) bool {
		return !strings.HasSuffix(info.Name(), "_test.go")
	}, 0)
	if err != nil {
		t.Fatal(err)
	}
	pkg := packages["finalityanchorwitnesscredentialrotationpgv2"]
	if pkg == nil {
		t.Fatal("credential rotation package missing")
	}
	var newApproved, rotateApproved int
	for _, file := range pkg.Files {
		for _, declaration := range file.Decls {
			switch value := declaration.(type) {
			case *ast.GenDecl:
				for _, specification := range value.Specs {
					typeSpec, typeOK := specification.(*ast.TypeSpec)
					if typeOK && typeSpec.Name.Name == "StoreV2" {
						t.Fatal("unapproved StoreV2 authority was exported")
					}
				}
			case *ast.FuncDecl:
				if value.Recv == nil {
					switch value.Name.Name {
					case "New":
						t.Fatal("unapproved New constructor was exported")
					case "NewApproved":
						newApproved++
					}
					continue
				}
				if value.Name.Name == "Rotate" {
					t.Fatal("unapproved Rotate method was exported")
				}
				if value.Name.Name == "RotateApproved" {
					rotateApproved++
				}
			}
		}
	}
	if newApproved != 1 || rotateApproved != 1 {
		t.Fatalf("approved API shape drifted: NewApproved=%d RotateApproved=%d", newApproved, rotateApproved)
	}
}
