package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/w2cpay/w2c-crypto-pay/internal/fundingcompatgate"
)

type cliFixtureV1 struct {
	raw   []byte
	args  []string
	paths map[string]string
}

func fixtureCLIV1(t *testing.T) cliFixtureV1 {
	t.Helper()
	directory := t.TempDir()
	paths := map[string]string{
		"compatibility": filepath.Join(directory, "compatibility.sql"),
		"sql086":        filepath.Join(directory, "086.sql"),
		"runner":        filepath.Join(directory, "runner.ps1"),
		"migrations":    filepath.Join(directory, "migrations.manifest"),
		"build":         filepath.Join(directory, "build.manifest"),
		"runtime":       filepath.Join(directory, "runtime.manifest"),
	}
	writeFixtureFileV1(t, paths["compatibility"], []byte("-- compatibility fixture\n"))
	writeFixtureFileV1(t, paths["sql086"], []byte("-- SQL086 fixture\n"))
	writeFixtureFileV1(t, paths["runner"], []byte("# runner fixture\n"))
	var migrations strings.Builder
	for index := 1; index <= 54; index++ {
		fmt.Fprintf(&migrations, "%06d_test.up.sql\t%064x\n", index, index)
	}
	writeFixtureFileV1(t, paths["migrations"], []byte(migrations.String()))
	build := "cmd/schema54-money-compatibility-candidate/main.go\t" + fmt.Sprintf("%064x", 60) + "\n" +
		"internal/fundingcompatgate/evidence_v1.go\t" + fmt.Sprintf("%064x", 61) + "\n"
	writeFixtureFileV1(t, paths["build"], []byte(build))
	var runtime strings.Builder
	for index, path := range requiredRuntimeSourcePathsV1 {
		fmt.Fprintf(&runtime, "%s\t%064x\n", path, index+100)
	}
	writeFixtureFileV1(t, paths["runtime"], []byte(runtime.String()))

	clean := false
	document := queryDocumentV1{
		ABI:              fundingcompatgate.EvidenceABIV1,
		ServerVersionNum: 160014,
		SchemaVersion:    54,
		SchemaDirty:      &clean,
		Versions: fundingcompatgate.VersionsV1{
			PromotedDiscoveryContract: 3, PendingFinalityDiscoveryContract: 2,
			ExactMatcherDiscoveryContract: 2, ExactMatcherAllocationContract: 1,
			PaidReconcilerAllocationContract: 1, PaidReconcilerAdditionalDiscoveryContract: 2,
		},
		Capabilities: fundingcompatgate.CapabilitiesV1{
			CumulativeMatcher: "DISABLED_SQLSTATE_55000", M29V2: "ABSENT",
			V3FundingWriter: "ABSENT", SingleWriterCutover: "UNPROVEN",
		},
		Scenarios: fundingcompatgate.ScenariosV1{
			PureV3Exact: "UNALLOCATED_INVOICE_NOT_PAID", MixedV2ExactV3Positive: "V1_PAID_V3_UNALLOCATED",
			MixedV2V3Reconciliation: "NO_FINDING_NO_MANUAL_REVIEW", MixedV2V3ReceivedAmount: "V2_ONLY",
		},
		Members: fundingcompatgate.RequiredMembersV1(),
		Digests: digestDocumentV1{
			M28Finality:       "e090d6a8c7469990405fc9189a0a4cb3bb19cbe0342120fb3bcedd08f0fe580b",
			M28Matcher:        "52984e39aa16cbef0c2832a737c1c6ec871e4481b8b8c48c641afe051c06efd1",
			M29Reconciler:     "f1755101e00ed2df5e51ae093ce6f95d6607bcbdd1cf5d174f2097a8e9a51157",
			M34Fulfillment:    "a4e365b41aebb27f46be643f3400dbbb72e74d16763d828de0942bd26657dc66",
			M38Promoter:       "fcc50fb9e5d1e47622cd3cf58ac80f124cf6b23b58eedae24f94441fcac715b4",
			M44Activation:     "0537080573d271c9dec019a30792066f301e0e89888ecd1f2994de1a6c1bb3d2",
			M45Containment:    "ef3c9fae1e7395db75e00ceb4894e3f3e72b9f7437966a0519c6fc7b20759845",
			M52Stub:           "762c3100ae9679de77bc5db3084955f1b43db4a0bbede627dffcc9a132c4f894",
			M53Classifier:     "94dbfc97a243ba0d3fd3dc930ebd0624d5367b54c79cc57d8343c238120ae3c2",
			M54Topology:       "c39f9a851e6a2c541efa2466d38049f126a097c0f1d25be4a89d1ebb0a532298",
			MoneyPathACL:      "ece57484d47405fabcb20867843c1d1bde740036c9ebc3088a56a8a9abd56b0b",
			MoneyPathBehavior: "af50ffd111cc1fe00949a583334cd50695c8846d5cfcfd836c803f2d84b94d4c",
		},
	}
	raw, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	raw = append(raw, '\n')
	image := func(value int) string { return "sha256:" + fmt.Sprintf("%064x", value) }
	args := []string{
		"-compatibility-sql", paths["compatibility"], "-sql086", paths["sql086"],
		"-runner", paths["runner"], "-migrations-manifest", paths["migrations"],
		"-build-manifest", paths["build"], "-runtime-source-manifest", paths["runtime"],
		"-postgres-oci-index-digest", image(20), "-postgres-platform-manifest-digest", image(21),
		"-postgres-os", "linux", "-postgres-architecture", "amd64", "-postgres-variant=",
		"-builder-oci-index-digest", image(22), "-builder-platform-manifest-digest", image(23),
		"-builder-os", "linux", "-builder-architecture", "amd64", "-builder-variant=",
		"-tools-image-id", image(24), "-go-toolchain-version", fundingcompatgate.GoToolchainV1,
	}
	return cliFixtureV1{raw: raw, args: args, paths: paths}
}

func writeFixtureFileV1(t *testing.T, path string, raw []byte) {
	t.Helper()
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestValidCandidateIsAlwaysBlockedExit3(t *testing.T) {
	fixture := fixtureCLIV1(t)
	var out, errOut bytes.Buffer
	if code := realMain(fixture.args, bytes.NewReader(fixture.raw), &out, &errOut); code != exitBlockedV1 {
		t.Fatalf("exit=%d stderr=%q", code, errOut.String())
	}
	if errOut.Len() != 0 {
		t.Fatalf("unexpected stderr: %q", errOut.String())
	}
	lines := strings.Split(strings.TrimSuffix(out.String(), "\n"), "\n")
	prefixes := []string{
		"status=BLOCKED_CANDIDATE_NOT_APPROVED", "decision=BLOCK",
		"code=DISCOVERY_V3_MATCHER_V2_INCOMPATIBLE",
		"abi=schema54_v2_v3_money_compatibility_evidence_v1",
		"member_sha256=", "facts_sha256=", "compatibility_sql_sha256=", "sql086_sha256=",
		"migrations_sha256=", "migration_files=54", "runner_sha256=", "build_manifest_sha256=",
		"build_files=2", "runtime_source_manifest_sha256=", "runtime_source_files=21",
		"evidence_sha256=", "external_trust=UNAVAILABLE",
	}
	if len(lines) != len(prefixes) {
		t.Fatalf("got %d lines: %q", len(lines), out.String())
	}
	for index, prefix := range prefixes {
		if !strings.HasPrefix(lines[index], prefix) {
			t.Fatalf("line %d=%q want prefix %q", index, lines[index], prefix)
		}
	}
	for _, forbidden := range []string{"status=PASS\n", "status=APPROVED\n", "decision=ALLOW\n", "decision=COMPATIBLE\n", "activation=ENABLED\n"} {
		if strings.Contains(out.String(), forbidden) {
			t.Fatalf("forbidden output %q", forbidden)
		}
	}
}

func TestStrictQueryDocumentMutationsReject(t *testing.T) {
	base := fixtureCLIV1(t)
	mutatedDocument := func(change func(*queryDocumentV1)) []byte {
		var document queryDocumentV1
		if err := json.Unmarshal(base.raw, &document); err != nil {
			t.Fatal(err)
		}
		change(&document)
		raw, err := json.Marshal(document)
		if err != nil {
			t.Fatal(err)
		}
		return append(raw, '\n')
	}
	cases := map[string][]byte{
		"leading whitespace": append([]byte{' '}, base.raw...),
		"missing final LF":   append([]byte(nil), base.raw[:len(base.raw)-1]...),
		"CRLF":               bytes.ReplaceAll(base.raw, []byte{'\n'}, []byte{'\r', '\n'}),
		"invalid UTF8":       append([]byte(nil), 0xff, 0xfe),
		"duplicate top key":  bytes.Replace(base.raw, []byte(`{"abi":`), []byte(`{"abi":"duplicate","abi":`), 1),
		"unknown top key":    bytes.Replace(base.raw, []byte{'{'}, []byte(`{"unknown":1,`), 1),
		"second document":    append(append([]byte(nil), base.raw...), []byte("{}\n")...),
		"decimal integer":    bytes.Replace(base.raw, []byte(`"server_version_num":160014`), []byte(`"server_version_num":160014.0`), 1),
		"null schema dirty":  bytes.Replace(base.raw, []byte(`"schema_dirty":false`), []byte(`"schema_dirty":null`), 1),
		"schema 55":          mutatedDocument(func(v *queryDocumentV1) { v.SchemaVersion = 55 }),
		"compatible capability": mutatedDocument(func(v *queryDocumentV1) {
			v.Capabilities.CumulativeMatcher = "ENABLED"
		}),
		"member swap": mutatedDocument(func(v *queryDocumentV1) {
			v.Members[0], v.Members[1] = v.Members[1], v.Members[0]
		}),
		"uppercase digest": mutatedDocument(func(v *queryDocumentV1) {
			v.Digests.M28Finality = strings.Repeat("A", 64)
		}),
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			var out, errOut bytes.Buffer
			if code := realMain(base.args, bytes.NewReader(raw), &out, &errOut); code != exitRejectedV1 {
				t.Fatalf("exit=%d stdout=%q stderr=%q", code, out.String(), errOut.String())
			}
			if out.Len() != 0 {
				t.Fatalf("rejected input emitted stdout: %q", out.String())
			}
		})
	}
}

func TestUsageAndRejectedPathsCanNeverExitZero(t *testing.T) {
	fixture := fixtureCLIV1(t)
	cases := [][]string{
		nil,
		{"-unknown"},
		append(append([]string(nil), fixture.args...), "positional"),
	}
	for _, args := range cases {
		if code := realMain(args, bytes.NewReader(fixture.raw), io.Discard, io.Discard); code != exitUsageV1 {
			t.Fatalf("args=%q exit=%d", args, code)
		}
	}
	oversized := bytes.Repeat([]byte{'x'}, maxQueryDocumentBytesV1+1)
	if code := realMain(fixture.args, bytes.NewReader(oversized), io.Discard, io.Discard); code != exitRejectedV1 {
		t.Fatalf("oversized exit=%d", code)
	}
}

func TestManifestAndSourceMutationsReject(t *testing.T) {
	cases := map[string]func(*testing.T, cliFixtureV1){
		"runtime member missing": func(t *testing.T, f cliFixtureV1) {
			raw, err := os.ReadFile(f.paths["runtime"])
			if err != nil {
				t.Fatal(err)
			}
			firstLF := bytes.IndexByte(raw, '\n')
			writeFixtureFileV1(t, f.paths["runtime"], raw[firstLF+1:])
		},
		"build unsorted": func(t *testing.T, f cliFixtureV1) {
			writeFixtureFileV1(t, f.paths["build"], []byte("z.go\t"+fmt.Sprintf("%064x", 1)+"\na.go\t"+fmt.Sprintf("%064x", 2)+"\n"))
		},
		"migration missing": func(t *testing.T, f cliFixtureV1) {
			raw, err := os.ReadFile(f.paths["migrations"])
			if err != nil {
				t.Fatal(err)
			}
			lastLF := bytes.LastIndexByte(raw[:len(raw)-1], '\n')
			writeFixtureFileV1(t, f.paths["migrations"], raw[:lastLF+1])
		},
		"runner CRLF": func(t *testing.T, f cliFixtureV1) {
			writeFixtureFileV1(t, f.paths["runner"], []byte("# runner\r\n"))
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			fixture := fixtureCLIV1(t)
			mutate(t, fixture)
			if code := realMain(fixture.args, bytes.NewReader(fixture.raw), io.Discard, io.Discard); code != exitRejectedV1 {
				t.Fatalf("exit=%d", code)
			}
		})
	}
}

type failingWriterV1 struct{}

func (failingWriterV1) Write([]byte) (int, error) { return 0, errors.New("write failed") }

type shortWriterV1 struct{}

func (shortWriterV1) Write(value []byte) (int, error) { return len(value) - 1, nil }

func TestOutputFailureRejectsWithoutExitZero(t *testing.T) {
	fixture := fixtureCLIV1(t)
	if code := realMain(fixture.args, bytes.NewReader(fixture.raw), failingWriterV1{}, io.Discard); code != exitRejectedV1 {
		t.Fatalf("exit=%d", code)
	}
	if code := realMain(fixture.args, bytes.NewReader(fixture.raw), shortWriterV1{}, io.Discard); code != exitRejectedV1 {
		t.Fatalf("short write exit=%d", code)
	}
}
