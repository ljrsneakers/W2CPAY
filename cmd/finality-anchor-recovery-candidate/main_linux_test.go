//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorartifact"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorclient"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorjournal"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorlocaloperator"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchoroperatorclient"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorrecovery"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorworkflow"
)

func testConfig(dir string) candidateConfigV1 {
	d := strings.Repeat("a", 64)
	return candidateConfigV1{Schema: configSchemaV1, Endpoint: "https://anchor.example", ServerName: "anchor.example", ServerSPKISHA256: d, RootCAPath: filepath.Join(dir, "ca"), RootCASHA256: d, ClientCertPath: filepath.Join(dir, "cert"), ClientCertSHA256: d, ClientKeyPath: filepath.Join(dir, "key"), ClientKeySHA256: d, RequestTimeoutSeconds: 5, OperatorPath: filepath.Join(dir, "operator"), OperatorSHA256: d, OperatorTimeoutSeconds: 10, JournalPath: filepath.Join(dir, "journal"), ArtifactDirectory: filepath.Join(dir, "artifacts"), WorkDirectory: filepath.Join(dir, "work"), FloorPath: filepath.Join(dir, "floor"), PolicyPath: filepath.Join(dir, "policy"), ReceiptPath: filepath.Join(dir, "receipt"), ChallengePath: filepath.Join(dir, "challenge"), AttestationPath: filepath.Join(dir, "attestation"), PrepareRequestSHA256: d}
}
func TestCanonicalConfigParsing(t *testing.T) {
	value := testConfig(t.TempDir())
	raw, _ := json.Marshal(value)
	got, err := parseConfig(raw)
	if err != nil || got.Schema != configSchemaV1 {
		t.Fatalf("got=%#v err=%v", got, err)
	}
	for _, bad := range [][]byte{nil, append(raw, '\n'), []byte(`{}`)} {
		if _, err = parseConfig(bad); err == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
	value.RequestTimeoutSeconds = 31
	raw, _ = json.Marshal(value)
	if _, err = parseConfig(raw); err == nil {
		t.Fatal("timeout accepted")
	}
	value = testConfig(t.TempDir())
	value.OperatorTimeoutSeconds = 121
	raw, _ = json.Marshal(value)
	if _, err = parseConfig(raw); err == nil {
		t.Fatal("operator timeout accepted")
	}
	value = testConfig(t.TempDir())
	value.OperatorSHA256 = "ABC"
	raw, _ = json.Marshal(value)
	if _, err = parseConfig(raw); err == nil {
		t.Fatal("digest accepted")
	}
	value = testConfig(t.TempDir())
	value.WorkDirectory = "relative"
	raw, _ = json.Marshal(value)
	if _, err = parseConfig(raw); err == nil {
		t.Fatal("path accepted")
	}
	if _, err = parseConfig([]byte(`{"schema":"w2cpay.finality-anchor-recovery-candidate-config.v1","unknown":true}`)); err == nil {
		t.Fatal("unknown accepted")
	}
}
func TestReadProtectedAndPin(t *testing.T) {
	dir := t.TempDir()
	_ = os.Chmod(dir, 0o700)
	path := filepath.Join(dir, "input")
	raw := []byte("protected")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	pin := hex.EncodeToString(sum[:])
	got, err := readProtected(path, uint32(os.Getuid()), 64, pin)
	if err != nil || !bytes.Equal(got, raw) {
		t.Fatalf("got=%q err=%v", got, err)
	}
	if _, err = readProtected(path, uint32(os.Getuid()), 64, strings.Repeat("0", 64)); err == nil {
		t.Fatal("pin accepted")
	}
	_ = os.Chmod(path, 0o644)
	if _, err = readProtected(path, uint32(os.Getuid()), 64, pin); err == nil {
		t.Fatal("mode accepted")
	}
}
func TestUsageAndHelpers(t *testing.T) {
	var out, stderr bytes.Buffer
	if exit := realMain(nil, &out, &stderr); exit != 183 {
		t.Fatalf("exit=%d stderr=%s", exit, stderr.String())
	}
	if !exactFlags([]string{"--uid", "1", "--config", "/x"}) || exactFlags([]string{"--uid", "1", "--uid", "2"}) {
		t.Fatal("flags")
	}
	if allDigests("bad") || !allDigests(strings.Repeat("f", 64)) {
		t.Fatal("digests")
	}
	if emitError(&stderr, &cliFailure{"X", 186}) != 186 {
		t.Fatal("emit")
	}
	stderr.Reset()
	if exit := realMain([]string{"--config", "/missing", "--uid", "0"}, &out, &stderr); exit != 185 {
		t.Fatalf("missing exit=%d", exit)
	}
	stderr.Reset()
	if exit := realMain([]string{"--config", "/missing", "--uid", "bad"}, &out, &stderr); exit != 183 {
		t.Fatalf("uid exit=%d", exit)
	}
	stderr.Reset()
	if exit := emitError(&stderr, errors.New("unknown")); exit != 187 {
		t.Fatalf("unknown exit=%d", exit)
	}
}

func TestRealMainRejectsPinnedInvalidCredentials(t *testing.T) {
	dir := t.TempDir()
	_ = os.Chmod(dir, 0o700)
	value := testConfig(dir)
	for _, item := range []struct {
		path *string
		pin  *string
		raw  string
	}{{&value.RootCAPath, &value.RootCASHA256, "not a ca"}, {&value.ClientCertPath, &value.ClientCertSHA256, "not a cert"}, {&value.ClientKeyPath, &value.ClientKeySHA256, "not a key"}} {
		sum := sha256.Sum256([]byte(item.raw))
		*item.pin = hex.EncodeToString(sum[:])
		if err := os.WriteFile(*item.path, []byte(item.raw), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	raw, _ := json.Marshal(value)
	configPath := filepath.Join(dir, "config.json")
	if err := os.WriteFile(configPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	exit := realMain([]string{"--config", configPath, "--uid", fmt.Sprint(os.Getuid())}, &stdout, &stderr)
	if exit != 184 || !strings.Contains(stderr.String(), "CREDENTIAL_INVALID") {
		t.Fatalf("exit=%d stderr=%s", exit, stderr.String())
	}
}

func TestProtectedInputFailureBranches(t *testing.T) {
	dir := t.TempDir()
	_ = os.Chmod(dir, 0o700)
	if _, err := readProtected("relative", uint32(os.Getuid()), 8, ""); err == nil {
		t.Fatal("relative")
	}
	empty := filepath.Join(dir, "empty")
	_ = os.WriteFile(empty, nil, 0o600)
	if _, err := readProtected(empty, uint32(os.Getuid()), 8, ""); err == nil {
		t.Fatal("empty")
	}
	large := filepath.Join(dir, "large")
	_ = os.WriteFile(large, make([]byte, 9), 0o600)
	if _, err := readProtected(large, uint32(os.Getuid()), 8, ""); err == nil {
		t.Fatal("large")
	}
	target := filepath.Join(dir, "target")
	_ = os.WriteFile(target, []byte("x"), 0o600)
	link := filepath.Join(dir, "link")
	_ = os.Symlink(target, link)
	if _, err := readProtected(link, uint32(os.Getuid()), 8, ""); err == nil {
		t.Fatal("symlink")
	}
	if _, err := readProtected(target, uint32(os.Getuid()+1), 8, ""); err == nil {
		t.Fatal("uid")
	}
}

func TestDependencyAndComponentErrorMapping(t *testing.T) {
	if _, err := runWithDependencies(context.Background(), candidateConfigV1{}, uint32(os.Getuid()), candidateDependencies{}); err == nil {
		t.Fatal("nil dependencies")
	}
	var stderr bytes.Buffer
	cases := []struct {
		err  error
		code int
	}{{&finalityanchorartifact.Failure{Class: finalityanchorartifact.FailureDigest}, 170}, {&finalityanchorjournal.Failure{Class: finalityanchorjournal.FailureConflict}, 160}, {&finalityanchorrecovery.Failure{Class: finalityanchorrecovery.FailureConflict}, 156}, {&finalityanchorworkflow.Failure{Class: finalityanchorworkflow.FailureArtifact}, 164}, {&finalityanchoroperatorclient.Failure{Class: finalityanchoroperatorclient.FailureIdentity}, 175}, {&finalityanchorlocaloperator.Failure{Class: finalityanchorlocaloperator.FailureArtifact}, 180}, {&finalityanchorclient.Failure{Class: finalityanchorclient.FailureTLS}, 184}}
	for _, item := range cases {
		stderr.Reset()
		if got := emitError(&stderr, item.err); got != item.code {
			t.Fatalf("%T=%d", item.err, got)
		}
	}
}
func TestProductionDependencyEntryFailsClosedOnMissingCredentials(t *testing.T) {
	if _, err := run(context.Background(), candidateConfigV1{}, uint32(os.Getuid())); err == nil {
		t.Fatal("missing credentials accepted")
	}
}
