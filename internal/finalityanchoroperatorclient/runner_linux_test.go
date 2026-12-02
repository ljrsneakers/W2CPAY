//go:build linux

package finalityanchoroperatorclient

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalitytrustfloor"
)

func TestOperatorHelper(t *testing.T) {
	if len(os.Args) < 3 || os.Args[len(os.Args)-2] != "W2CPAY_HELPER" {
		return
	}
	switch os.Args[len(os.Args)-1] {
	case "ok":
		os.Stdout.Write([]byte("{\"ok\":true}"))
		os.Exit(0)
	case "empty":
		os.Exit(0)
	case "large":
		chunk := make([]byte, 1024)
		for i := 0; i < maximumOutput/len(chunk)+2; i++ {
			_, _ = os.Stdout.Write(chunk)
		}
		os.Exit(0)
	case "fail":
		os.Exit(9)
	}
}
func copiedExecutable(t *testing.T) (string, string) {
	t.Helper()
	raw, err := os.ReadFile(os.Args[0])
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "operator")
	if err = os.WriteFile(path, raw, 0o500); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	return path, hex.EncodeToString(sum[:])
}
func TestRunnerExecutesPinnedBinaryWithoutShell(t *testing.T) {
	path, pin := copiedExecutable(t)
	runner, err := New(Config{path, pin, uint32(os.Getuid()), 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := runner.Run(context.Background(), "-test.run=^TestOperatorHelper$", "--", "W2CPAY_HELPER", "ok")
	if err != nil || string(raw) != "{\"ok\":true}" {
		t.Fatalf("raw=%q err=%v", raw, err)
	}
}
func TestRunnerRejectsIdentityExecutionAndOutput(t *testing.T) {
	path, pin := copiedExecutable(t)
	if _, err := New(Config{"relative", pin, uint32(os.Getuid()), time.Second}); ClassOf(err) != FailureConfig {
		t.Fatal(err)
	}
	if _, err := New(Config{path, hex.EncodeToString(make([]byte, 32)), uint32(os.Getuid()), time.Second}); ClassOf(err) != FailureIdentity {
		t.Fatal(err)
	}
	runner, _ := New(Config{path, pin, uint32(os.Getuid()), 5 * time.Second})
	for mode, class := range map[string]FailureClass{"empty": FailureOutput, "large": FailureOutput, "fail": FailureExecution} {
		_, err := runner.Run(context.Background(), "-test.run=^TestOperatorHelper$", "--", "W2CPAY_HELPER", mode)
		if ClassOf(err) != class {
			t.Fatalf("%s: %v", mode, err)
		}
	}
	if err := os.Chmod(path, 0o522); err != nil {
		t.Fatal(err)
	}
	if _, err := runner.Run(context.Background(), "x"); ClassOf(err) != FailureIdentity {
		t.Fatal(err)
	}
}
func TestClassificationAndExits(t *testing.T) {
	if ClassOf(errors.New("x")) != FailureExecution {
		t.Fatal("class")
	}
	if FailureConfig.ExitCode() != 174 || FailureIdentity.ExitCode() != 175 || FailureOutput.ExitCode() != 176 || FailureExecution.ExitCode() != 177 {
		t.Fatal("exits")
	}
}

func TestReleaseBuiltFloorOperatorSnapshotV5(t *testing.T) {
	path := os.Getenv("W2CPAY_RELEASE_FLOOR_OPERATOR")
	if path == "" {
		t.Skip("release-built operator not supplied by managed runner")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	runner, err := New(Config{Executable: path, SHA256: hex.EncodeToString(sum[:]), UID: uint32(os.Getuid()), Timeout: 10 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	z := strings.Repeat("0", 64)
	state := finalitytrustfloor.StateV5{Schema: finalitytrustfloor.SchemaV5, RootSHA256: testDigest("root"), EmergencyRootSHA256: testDigest("emergency"), MinimumBundleSequence: 1, CurrentBundleSHA256: testDigest("bundle"), CurrentRotationSHA256: z, CurrentRevocationSHA256: z, RevokedTargets: []finalitytrustfloor.RevokedTargetV3{}, ConsumedHandoffs: []finalitytrustfloor.ConsumedHandoffV4{}, AnchorEpoch: 1, AnchorCheckpointSHA256: testDigest("checkpoint"), PendingPrepareSHA256: z}
	stateRaw, err := finalitytrustfloor.CanonicalStateV5(state)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err = os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	floor := filepath.Join(dir, "floor.json")
	if err = os.WriteFile(floor, stateRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	output, err := runner.Run(context.Background(), "snapshot-v5", "--floor", floor, "--uid", fmt.Sprint(os.Getuid()))
	if err != nil {
		t.Fatal(err)
	}
	output = bytes.TrimSuffix(output, []byte("\n"))
	if !bytes.Equal(output, stateRaw) {
		t.Fatalf("output=%s", output)
	}
}
func testDigest(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}
