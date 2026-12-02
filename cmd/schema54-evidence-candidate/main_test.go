package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

func TestRunCandidateAndRejectBoundaryChanges(t *testing.T) {
	manifest := writeManifest(t, manifestLines(54))
	doc := validDocument()
	input := marshalDocument(t, doc)
	o := validOptions(manifest)
	var first bytes.Buffer
	if err := run(bytes.NewReader(input), &first, o); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(first.String(), "status=CANDIDATE_NOT_APPROVED\n") || !strings.Contains(first.String(), "migration_files=54\n") {
		t.Fatalf("unexpected output %q", first.String())
	}
	var second bytes.Buffer
	if err := run(bytes.NewReader(input), &second, o); err != nil || first.String() != second.String() {
		t.Fatalf("candidate output is not repeatable: %v", err)
	}
	bad := doc
	bad.Counts.Functions = 30
	if err := run(bytes.NewReader(marshalDocument(t, bad)), &bytes.Buffer{}, o); err == nil {
		t.Fatal("changed function count accepted")
	}
	bad = doc
	bad.Extra.Overloads = []string{"public.digest(integer, integer)"}
	if err := run(bytes.NewReader(marshalDocument(t, bad)), &bytes.Buffer{}, o); err == nil {
		t.Fatal("extra overload accepted")
	}
}

func TestRejectsStrictJSONBoundaries(t *testing.T) {
	input := marshalDocument(t, validDocument())
	o := validOptions(writeManifest(t, manifestLines(54)))
	reject := func(name string, raw []byte, contains string) {
		t.Helper()
		err := run(bytes.NewReader(raw), &bytes.Buffer{}, o)
		if err == nil {
			t.Fatalf("%s accepted", name)
		}
		if contains != "" && !strings.Contains(err.Error(), contains) {
			t.Fatalf("%s error %q does not contain %q", name, err, contains)
		}
	}

	oversize := append(append([]byte(nil), input...), bytes.Repeat([]byte(" "), maxQueryDocumentBytesV1)...)
	reject("oversize valid prefix", oversize, "size limit")
	duplicateTop := append(append([]byte(nil), input[:len(input)-1]...), []byte(`,"schema_dirty":false}`)...)
	reject("duplicate top-level key", duplicateTop, "duplicate object key")
	duplicateNested := bytes.Replace(input, []byte(`"functions":31`), []byte(`"functions":31,"functions":31`), 1)
	if bytes.Equal(duplicateNested, input) {
		t.Fatal("nested duplicate test did not alter JSON")
	}
	reject("duplicate nested key", duplicateNested, "duplicate object key")
	wrongCase := bytes.Replace(input, []byte(`"abi":`), []byte(`"ABI":`), 1)
	if bytes.Equal(wrongCase, input) {
		t.Fatal("key casing test did not alter JSON")
	}
	reject("non-canonical key casing", wrongCase, "exact key")
	reject("multiple trailing JSON values", append(append([]byte(nil), input...), []byte("\n{}")...), "multiple JSON values")

	invalidUTF8 := append([]byte(nil), input...)
	needle := bytes.Index(invalidUTF8, []byte("schema54_object_count"))
	if needle < 0 {
		t.Fatal("test ABI marker missing")
	}
	invalidUTF8[needle] = 0xff
	reject("invalid UTF-8", invalidUTF8, "not valid UTF-8")

	reject("unknown top-level key", mutateTop(t, input, func(top map[string]any) {
		top["unknown"] = true
	}), "key cardinality")
	reject("missing schema_dirty", mutateTop(t, input, func(top map[string]any) {
		delete(top, "schema_dirty")
	}), "key cardinality")
	reject("null schema_dirty", mutateTop(t, input, func(top map[string]any) {
		top["schema_dirty"] = nil
	}), "invalid fixed boundary")
	reject("decimal uint", replaceRequired(t, input, []byte(`"server_version_num":160014`), []byte(`"server_version_num":160014.0`)), "cannot unmarshal")
	reject("exponent uint", replaceRequired(t, input, []byte(`"server_version_num":160014`), []byte(`"server_version_num":1.60014e5`)), "cannot unmarshal")
	reject("negative uint", replaceRequired(t, input, []byte(`"schema_version":54`), []byte(`"schema_version":-1`)), "cannot unmarshal")
	reject("overflow uint", replaceRequired(t, input, []byte(`"schema_version":54`), []byte(`"schema_version":18446744073709551616`)), "cannot unmarshal")
	reject("wrong counts type", mutateTop(t, input, func(top map[string]any) {
		top["counts"].(map[string]any)["functions"] = "31"
	}), "cannot unmarshal")
	reject("missing family key", mutateTop(t, input, func(top map[string]any) {
		delete(top["missing"].(map[string]any), "functions")
	}), "key cardinality")
	reject("null family array", mutateTop(t, input, func(top map[string]any) {
		top["missing"].(map[string]any)["functions"] = nil
	}), "missing missing.functions")
	reject("extra nested key", mutateTop(t, input, func(top map[string]any) {
		top["extra"].(map[string]any)["unexpected"] = []any{}
	}), "key cardinality")
	reject("missing extra object", mutateTop(t, input, func(top map[string]any) {
		delete(top, "extra")
	}), "key cardinality")
	reject("wrong missing object type", mutateTop(t, input, func(top map[string]any) {
		top["missing"] = "not-an-object"
	}), "missing is not an object")
}

func TestMigrationManifestStrictBoundaries(t *testing.T) {
	input := marshalDocument(t, validDocument())
	base := manifestLines(54)
	cases := []struct {
		name  string
		lines []string
		raw   []byte
	}{
		{name: "truncated cardinality", lines: manifestLines(53)},
		{name: "out of order", lines: append([]string{base[1], base[0]}, base[2:]...)},
		{name: "missing final newline", raw: []byte(strings.Join(base, "\n"))},
		{name: "invalid UTF-8", raw: append([]byte(strings.Join(base, "\n")+"\n"), 0xff)},
		{name: "oversize without truncation acceptance", raw: append([]byte(strings.Join(base, "\n")+"\n"), bytes.Repeat([]byte("x"), maxMigrationManifestBytesV1)...)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw := tc.raw
			if raw == nil {
				raw = []byte(strings.Join(tc.lines, "\n") + "\n")
			}
			path := writeManifestBytes(t, raw)
			if err := run(bytes.NewReader(input), &bytes.Buffer{}, validOptions(path)); err == nil {
				t.Fatal("invalid migration manifest accepted")
			}
		})
	}
}

func validDocument() queryDocumentV1 {
	dirty := false
	members := make([]string, 75)
	for i := range members {
		members[i] = fmt.Sprintf("F|schema.function_%03d()|result=void|owner=owner|defsha=%064x", i, i+1)
	}
	sort.Strings(members)
	return queryDocumentV1{
		ABI:              "schema54_object_count_evidence_v1",
		ServerVersionNum: 160014,
		SchemaVersion:    54,
		SchemaDirty:      &dirty,
		Counts: countsV1{
			Functions: 31, Relations: 23, Triggers: 17, Extensions: 1, Overloads: 3, Members: 75,
		},
		Members: members,
		Missing: familiesV1{
			Functions: []string{}, Relations: []string{}, Triggers: []string{}, Extensions: []string{}, Overloads: []string{},
		},
		Extra: familiesV1{
			Functions: []string{}, Relations: []string{}, Triggers: []string{}, Extensions: []string{}, Overloads: []string{},
		},
	}
}

func validOptions(manifest string) optionsV1 {
	h := strings.Repeat("1", 64)
	return optionsV1{
		querySHA: h, sql086SHA: h, migrationsManifest: manifest,
		ociIndex: "sha256:" + h, platformManifest: "sha256:" + strings.Repeat("2", 64),
		osName: "linux", architecture: "amd64", authClosureACL: h, m29m34Catalog: h,
		m29ACL: h, m29Catalog: h, m52ACL: h, m52Catalog: h,
	}
}

func manifestLines(count int) []string {
	lines := make([]string, count)
	for i := range lines {
		lines[i] = fmt.Sprintf("%06d_migration_%02d.up.sql\t%064x", i+1, i+1, i+1)
	}
	return lines
}

func writeManifest(t *testing.T, lines []string) string {
	t.Helper()
	return writeManifestBytes(t, []byte(strings.Join(lines, "\n")+"\n"))
}

func writeManifestBytes(t *testing.T, raw []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "manifest.tsv")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func marshalDocument(t *testing.T, doc queryDocumentV1) []byte {
	t.Helper()
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func mutateTop(t *testing.T, input []byte, mutate func(map[string]any)) []byte {
	t.Helper()
	var top map[string]any
	if err := json.Unmarshal(input, &top); err != nil {
		t.Fatal(err)
	}
	mutate(top)
	raw, err := json.Marshal(top)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func replaceRequired(t *testing.T, input, old, replacement []byte) []byte {
	t.Helper()
	mutated := bytes.Replace(input, old, replacement, 1)
	if bytes.Equal(mutated, input) {
		t.Fatalf("required JSON token %q was not found", old)
	}
	return mutated
}
