package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityadmission"
)

func validArguments(t *testing.T) []string {
	t.Helper()
	directory := t.TempDir()
	paths := make([]string, 4)
	for index, name := range []string{"bundle.json", "signature-a.json", "signature-b.json", "trust.json"} {
		paths[index] = filepath.Join(directory, name)
		if err := os.WriteFile(paths[index], []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	digest := strings.Repeat("ab", 32)
	return []string{
		"-bundle", paths[0],
		"-signature-a", paths[1],
		"-signature-b", paths[2],
		"-trust-store", paths[3],
		"-trust-store-sha256", digest,
		"-verifier-build-sha256", digest,
	}
}

func TestArgumentsFailClosed(t *testing.T) {
	digest := strings.Repeat("ab", 32)
	duplicate := append(validArguments(t), "--bundle=duplicate.json")
	tests := [][]string{
		nil,
		{"-unknown"},
		duplicate,
		{"-bundle", "relative.json", "-signature-a", "relative.json", "-signature-b", "relative.json", "-trust-store", "relative.json", "-trust-store-sha256", digest, "-verifier-build-sha256", digest, "extra"},
		{"-bundle", "x", "-signature-a", "y", "-signature-b", "z", "-trust-store", "t", "-trust-store-sha256", "not-a-digest", "-verifier-build-sha256", digest},
		{"-bundle", "x", "-signature-a", "y", "-signature-b", "z", "-trust-store", "t", "-trust-store-sha256", strings.ToUpper(digest), "-verifier-build-sha256", digest},
		{"-bundle", "x", "-signature-a", "y", "-signature-b", "z", "-trust-store", "t", "-trust-store-sha256", strings.Repeat("0", 64), "-verifier-build-sha256", digest},
	}
	for _, args := range tests {
		var stdout, stderr bytes.Buffer
		code := realMain(args, &stdout, &stderr, dependencies{
			timeout: time.Second,
			verify: func(context.Context, options) ([]byte, error) {
				t.Fatal("verification called for invalid arguments")
				return nil, nil
			},
		})
		if code != exitInputOrCanonicalizationInvalid &&
			code != exitTrustedPolicyOrBuildInvalid {
			t.Fatalf("args=%q exit=%d stderr=%q", args, code, stderr.String())
		}
		if stdout.Len() != 0 || !strings.Contains(stderr.String(), `"status":"FAILED"`) {
			t.Fatalf("args=%q stdout=%q stderr=%q", args, stdout.String(), stderr.String())
		}
	}
}

func TestSuccessfulVerificationWritesExactlyOneReceiptLine(t *testing.T) {
	args := validArguments(t)
	want := []byte(`{"schema":"w2cpay.finality-signature-verification-receipt.v1","receipt_sha256":"abababababababababababababababababababababababababababababababab"}`)
	called := false
	var stdout, stderr bytes.Buffer
	code := realMain(args, &stdout, &stderr, dependencies{
		timeout: time.Second,
		verify: func(ctx context.Context, received options) ([]byte, error) {
			called = true
			if ctx == nil || received.bundlePath == "" || received.signatureAPath == "" ||
				received.signatureBPath == "" ||
				received.trustStorePath == "" || received.pinnedTrustStoreSHA256 == "" ||
				received.verifierBuildSHA256 == "" {
				t.Fatal("verification entrypoint received incomplete input")
			}
			return append([]byte(nil), want...), nil
		},
	})
	if code != exitSuccess || !called {
		t.Fatalf("exit=%d called=%v stderr=%q", code, called, stderr.String())
	}
	if stderr.Len() != 0 || stdout.String() != string(want)+"\n" ||
		strings.Count(stdout.String(), "\n") != 1 {
		t.Fatalf("stdout=%q stderr=%q", stdout.String(), stderr.String())
	}
}

func TestFailureNeverLeaksSensitiveErrorOrPaths(t *testing.T) {
	args := validArguments(t)
	secret := "api-key=DO-NOT-LEAK"
	var stdout, stderr bytes.Buffer
	code := realMain(args, &stdout, &stderr, dependencies{
		timeout: time.Second,
		verify: func(context.Context, options) ([]byte, error) {
			return nil, errors.New(secret + " " + args[1])
		},
	})
	if code != exitInternalOrDependencyUnavailable || stdout.Len() != 0 {
		t.Fatalf("exit=%d stdout=%q", code, stdout.String())
	}
	if strings.Contains(stderr.String(), secret) || strings.Contains(stderr.String(), args[1]) ||
		stderr.String() != `{"class":"INTERNAL_OR_DEPENDENCY_UNAVAILABLE","stage":"VERIFY_BUNDLE","status":"FAILED"}`+"\n" {
		t.Fatalf("stderr leaked sensitive input: %q", stderr.String())
	}
}

func TestLibraryFailureClassesMapToStableExitABI(t *testing.T) {
	tests := []struct {
		class finalityadmission.FailureClass
		want  int
	}{
		{finalityadmission.FailureInput, exitInputOrCanonicalizationInvalid},
		{finalityadmission.FailureSignature, exitSignatureOrKeyInvalid},
		{finalityadmission.FailureTimeNonce, exitTimeOrNonceInvalid},
		{finalityadmission.FailureDNSEvidence, exitDNSNetworkEvidenceUnverifiable},
		{finalityadmission.FailureIndependence, exitIndependenceNotProven},
		{finalityadmission.FailureTrustedPolicy, exitTrustedPolicyOrBuildInvalid},
		{finalityadmission.FailureInternal, exitInternalOrDependencyUnavailable},
	}
	for _, test := range tests {
		err := &finalityadmission.Failure{
			Class:  test.class,
			Reason: finalityadmission.ReasonContextUnavailable,
		}
		class := classifyFailure(err)
		if got := exitForClass(class); got != test.want {
			t.Fatalf("class=%q got=%d want=%d", test.class, got, test.want)
		}
	}
}

func TestVerificationTimeoutFailsClosed(t *testing.T) {
	args := validArguments(t)
	var stdout, stderr bytes.Buffer
	code := realMain(args, &stdout, &stderr, dependencies{
		timeout: 10 * time.Millisecond,
		verify: func(ctx context.Context, _ options) ([]byte, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		},
	})
	if code != exitInternalOrDependencyUnavailable || stdout.Len() != 0 ||
		!strings.Contains(stderr.String(), string(failureUnavailable)) {
		t.Fatalf("exit=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}
}

func TestReadTimeoutIsDependencyFailure(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if got := classifyFailure(classifyReadFailure(
		ctx,
		failureInput,
		context.Canceled,
	)); got != failureUnavailable {
		t.Fatalf("cancelled read class=%q", got)
	}
	if got := classifyFailure(classifyReadFailure(
		context.Background(),
		failureInput,
		errors.New("bad file"),
	)); got != failureInput {
		t.Fatalf("ordinary read class=%q", got)
	}
}

func TestVerificationPanicFailsClosedWithoutDisclosure(t *testing.T) {
	args := validArguments(t)
	var stdout, stderr bytes.Buffer
	code := realMain(args, &stdout, &stderr, dependencies{
		timeout: time.Second,
		verify: func(context.Context, options) ([]byte, error) {
			panic("secret panic material")
		},
	})
	if code != exitInternalOrDependencyUnavailable || stdout.Len() != 0 ||
		strings.Contains(stderr.String(), "secret") ||
		!strings.Contains(stderr.String(), string(failureUnavailable)) {
		t.Fatalf("exit=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}
}

func TestReceiptOutputMustBeOneJSONLine(t *testing.T) {
	args := validArguments(t)
	for _, document := range [][]byte{
		nil,
		[]byte("not-json"),
		[]byte("{}\n"),
		[]byte("[]"),
		[]byte("{}"),
		[]byte(`{"schema":"w2cpay.finality-signature-verification-receipt.v1", "receipt_sha256":"abababababababababababababababababababababababababababababababab"}`),
		[]byte(`{"schema":"wrong","receipt_sha256":"abababababababababababababababababababababababababababababababab"}`),
		[]byte(`{"schema":"w2cpay.finality-signature-verification-receipt.v1","receipt_sha256":"abababababababababababababababababababababababababababababababab","status":"VERIFIED"}`),
		[]byte(`{"schema":"w2cpay.finality-signature-verification-receipt.v1","receipt_sha256":"abababababababababababababababababababababababababababababababab","production_admitted":false}`),
	} {
		var stdout, stderr bytes.Buffer
		code := realMain(args, &stdout, &stderr, dependencies{
			timeout: time.Second,
			verify: func(context.Context, options) ([]byte, error) {
				return append([]byte(nil), document...), nil
			},
		})
		if code != exitInternalOrDependencyUnavailable || stdout.Len() != 0 {
			t.Fatalf("document=%q exit=%d stdout=%q", document, code, stdout.String())
		}
	}
}

func TestReadRegularFileRejectsRelativeSymlinkAndOversize(t *testing.T) {
	if _, err := readRegularFile(context.Background(), "relative", 32); err == nil {
		t.Fatal("relative path accepted")
	}
	directory := t.TempDir()
	target := filepath.Join(directory, "target")
	if err := os.WriteFile(target, []byte("payload"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(directory, "link")
	if err := os.Symlink(target, link); err == nil {
		if _, err := readRegularFile(context.Background(), link, 32); err == nil {
			t.Fatal("symlink accepted")
		}
	}
	if _, err := readRegularFile(context.Background(), target, 3); err == nil {
		t.Fatal("oversized input accepted")
	}
	raw, err := readRegularFile(context.Background(), target, 32)
	if err != nil || string(raw) != "payload" {
		t.Fatalf("raw=%q err=%v", raw, err)
	}
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) {
	return 0, io.ErrClosedPipe
}

func TestOutputFailureIsNonzero(t *testing.T) {
	args := validArguments(t)
	var stderr bytes.Buffer
	code := realMain(args, failingWriter{}, &stderr, dependencies{
		timeout: time.Second,
		verify: func(context.Context, options) ([]byte, error) {
			return []byte(`{"schema":"w2cpay.finality-signature-verification-receipt.v1","receipt_sha256":"abababababababababababababababababababababababababababababababab"}`), nil
		},
	})
	if code != exitInternalOrDependencyUnavailable ||
		!strings.Contains(stderr.String(), string(failureUnavailable)) {
		t.Fatalf("exit=%d stderr=%q", code, stderr.String())
	}
}
