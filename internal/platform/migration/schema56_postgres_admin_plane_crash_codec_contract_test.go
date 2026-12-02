package migration

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestSchema56PostgresAdminPlaneCrashCodecIsPrivateCanonicalAndUnregistered(t *testing.T) {
	t.Parallel()
	path := "schema56_postgres_admin_plane_crash_codec.go"
	set := token.NewFileSet()
	parsed, err := parser.ParseFile(set, path, nil, parser.AllErrors)
	if err != nil {
		t.Fatal(err)
	}
	expectedImports := map[string]bool{
		"crypto/sha256":   false,
		"crypto/subtle":   false,
		"encoding/binary": false,
	}
	for _, item := range parsed.Imports {
		value, unquoteErr := strconv.Unquote(item.Path.Value)
		if unquoteErr != nil {
			t.Fatal(unquoteErr)
		}
		if _, ok := expectedImports[value]; !ok {
			t.Fatalf("unexpected crash codec import %q", value)
		}
		expectedImports[value] = true
	}
	for value, seen := range expectedImports {
		if !seen {
			t.Fatalf("missing crash codec import %q", value)
		}
	}
	expectedFunctions := map[string]bool{
		"schema56PostgresAdminPlaneMarshalCrashRecord":     false,
		"schema56PostgresAdminPlaneUnmarshalCrashRecord":   false,
		"schema56PostgresAdminPlaneMarshalCrashChain":      false,
		"schema56PostgresAdminPlaneUnmarshalCrashChain":    false,
		"schema56PostgresAdminPlaneCrashCodecAppendUint32": false,
		"schema56PostgresAdminPlaneCrashCodecAppendUint64": false,
		"schema56PostgresAdminPlaneCrashCodecAppendBool":   false,
		"schema56PostgresAdminPlaneCrashCodecReadDigest":   false,
		"schema56PostgresAdminPlaneCrashCodecReadUint64":   false,
		"schema56PostgresAdminPlaneCrashCodecReadBool":     false,
	}
	for _, declaration := range parsed.Decls {
		switch value := declaration.(type) {
		case *ast.FuncDecl:
			if ast.IsExported(value.Name.Name) {
				t.Fatalf("exported crash codec function %q", value.Name.Name)
			}
			if _, ok := expectedFunctions[value.Name.Name]; !ok {
				t.Fatalf("unexpected crash codec function %q", value.Name.Name)
			}
			expectedFunctions[value.Name.Name] = true
			ast.Inspect(value.Body, func(node ast.Node) bool {
				switch node.(type) {
				case *ast.ForStmt, *ast.GoStmt:
					t.Fatalf("crash codec function %s gained unbounded loop or goroutine", value.Name.Name)
				case *ast.RangeStmt:
					if value.Name.Name != "schema56PostgresAdminPlaneMarshalCrashChain" &&
						value.Name.Name != "schema56PostgresAdminPlaneUnmarshalCrashChain" {
						t.Fatalf("crash codec function %s gained a range loop", value.Name.Name)
					}
				}
				return true
			})
		case *ast.GenDecl:
			for _, specification := range value.Specs {
				switch item := specification.(type) {
				case *ast.TypeSpec:
					t.Fatalf("crash codec gained type %q", item.Name.Name)
				case *ast.ValueSpec:
					for _, name := range item.Names {
						if ast.IsExported(name.Name) {
							t.Fatalf("exported crash codec value %q", name.Name)
						}
					}
				}
			}
		}
	}
	for value, seen := range expectedFunctions {
		if !seen {
			t.Fatalf("missing crash codec function %q", value)
		}
	}
	source, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text := string(source)
	for _, domain := range []string{
		"w2cpay/schema56/admin-plane/crash-record-codec/v1\\x00",
		"w2cpay/schema56/admin-plane/crash-chain-codec/v1\\x00",
	} {
		if strings.Count(text, domain) != 1 {
			t.Fatalf("crash codec domain count %q = %d", domain, strings.Count(text, domain))
		}
	}
	for _, forbidden := range []string{
		"database/sql", "pgx", "sql.Open", "stdlib.OpenDB", "os.Getenv", "os.ReadFile",
		"time.Now", "exec.Command", "CREATE TABLE", "TEMP", "UNLOGGED", "SetVersion(",
		"ALLOW_CONNECTIONS true", "LOGIN", "GRANT", "000056", "compiledCandidateTargetDescriptors",
	} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("crash codec contains forbidden authority or activation %q", forbidden)
		}
	}
	if ReleaseSchemaMax != 54 || IsCompiledCandidateTarget(56) {
		t.Fatalf("release max/compiled target = %d/%v", ReleaseSchemaMax, IsCompiledCandidateTarget(56))
	}
}

func TestSchema56PostgresAdminPlaneCrashCodecHasOnlyReviewedProductionConsumers(t *testing.T) {
	t.Parallel()
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if entry.IsDir() || strings.HasSuffix(entry.Name(), "_test.go") || filepath.Ext(entry.Name()) != ".go" ||
			entry.Name() == "schema56_postgres_admin_plane_crash_codec.go" ||
			entry.Name() == "schema56_postgres_admin_plane_pre_marker_bootstrap_postgres.go" ||
			entry.Name() == "schema56_postgres_admin_plane_crash_phase_postgres_store.go" {
			continue
		}
		data, readErr := os.ReadFile(entry.Name())
		if readErr != nil {
			t.Fatal(readErr)
		}
		for _, marker := range []string{
			"schema56PostgresAdminPlaneMarshalCrashRecord",
			"schema56PostgresAdminPlaneUnmarshalCrashRecord",
			"schema56PostgresAdminPlaneMarshalCrashChain",
			"schema56PostgresAdminPlaneUnmarshalCrashChain",
		} {
			if strings.Contains(string(data), marker) {
				t.Fatalf("unexpected crash codec consumer %q in %s", marker, entry.Name())
			}
		}
	}
}
