//go:build linux

package finalityanchorartifact

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"syscall"
	"testing"
)

func openTestStore(t *testing.T) (*Store, string) {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	store, err := Open(dir, uint32(os.Getuid()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return store, dir
}

func TestPutGetAndIdempotency(t *testing.T) {
	store, _ := openTestStore(t)
	raw := []byte("signed anchor prepare evidence")
	value, err := store.Put(context.Background(), raw)
	if err != nil || value != digest(raw) {
		t.Fatalf("put: %q %v", value, err)
	}
	again, err := store.Put(context.Background(), append([]byte(nil), raw...))
	if err != nil || again != value {
		t.Fatalf("repeat: %q %v", again, err)
	}
	got, err := store.Get(context.Background(), value)
	if err != nil || !bytes.Equal(got, raw) {
		t.Fatalf("get: %q %v", got, err)
	}
	got[0] ^= 1
	clean, _ := store.Get(context.Background(), value)
	if !bytes.Equal(clean, raw) {
		t.Fatal("Get exposed mutable storage")
	}
}

func TestRejectsInvalidInputsAndPermissions(t *testing.T) {
	store, dir := openTestStore(t)
	if _, err := store.Put(context.Background(), nil); ClassOf(err) != FailureSize {
		t.Fatalf("empty: %v", err)
	}
	if _, err := store.Put(context.Background(), make([]byte, maximumArtifact+1)); ClassOf(err) != FailureSize {
		t.Fatalf("large: %v", err)
	}
	if _, err := store.Get(context.Background(), "ABC"); ClassOf(err) != FailureDigest {
		t.Fatalf("digest: %v", err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Put(context.Background(), []byte("x")); ClassOf(err) != FailurePath {
		t.Fatalf("directory: %v", err)
	}
}

func TestDetectsTamperingAndSymlink(t *testing.T) {
	store, dir := openTestStore(t)
	raw := []byte("immutable")
	value, err := store.Put(context.Background(), raw)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, artifactName(value))
	if err = os.WriteFile(path, []byte("tampered"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err = store.Get(context.Background(), value); ClassOf(err) != FailureConflict {
		t.Fatalf("tamper: %v", err)
	}
	other := []byte("link target")
	otherValue := digest(other)
	target := filepath.Join(dir, "outside")
	if err = os.WriteFile(target, other, 0o600); err != nil {
		t.Fatal(err)
	}
	if err = os.Symlink(target, filepath.Join(dir, artifactName(otherValue))); err != nil {
		t.Fatal(err)
	}
	if _, err = store.Get(context.Background(), otherValue); ClassOf(err) != FailurePath {
		t.Fatalf("symlink: %v", err)
	}
}

func TestConcurrentPuts(t *testing.T) {
	store, _ := openTestStore(t)
	ctx := context.Background()
	var wg sync.WaitGroup
	errs := make(chan error, 32)
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			value, err := store.Put(ctx, []byte("same"))
			if err != nil || value != digest([]byte("same")) {
				errs <- err
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent put: %v", err)
	}
}

func TestRecoversDurableNextFile(t *testing.T) {
	store, dir := openTestStore(t)
	raw := []byte("crash before rename")
	if err := os.WriteFile(filepath.Join(dir, nextName), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := store.Get(context.Background(), digest(raw))
	if err != nil || !bytes.Equal(got, raw) {
		t.Fatalf("recover: %q %v", got, err)
	}
	if _, err = os.Stat(filepath.Join(dir, nextName)); !os.IsNotExist(err) {
		t.Fatalf("temp remains: %v", err)
	}
}

func TestPutCrashHelper(t *testing.T) {
	if os.Getenv("W2CPAY_ARTIFACT_HELPER") != "1" {
		return
	}
	store, err := Open(os.Getenv("W2CPAY_ARTIFACT_DIR"), uint32(os.Getuid()))
	if err != nil {
		os.Exit(70)
	}
	store.faultHook = func(point string) {
		if point == os.Getenv("W2CPAY_ARTIFACT_POINT") {
			os.Exit(77)
		}
	}
	_, _ = store.Put(context.Background(), []byte("subprocess crash artifact"))
	os.Exit(71)
}

func TestSubprocessCrashRecoveryBoundaries(t *testing.T) {
	for _, point := range []string{"after-next-sync", "after-rename"} {
		t.Run(point, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.Chmod(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			command := exec.Command(os.Args[0], "-test.run=^TestPutCrashHelper$")
			command.Env = append(os.Environ(), "W2CPAY_ARTIFACT_HELPER=1", "W2CPAY_ARTIFACT_DIR="+dir, "W2CPAY_ARTIFACT_POINT="+point)
			err := command.Run()
			var exit *exec.ExitError
			if !errors.As(err, &exit) || exit.ExitCode() != 77 {
				t.Fatalf("child=%v", err)
			}
			store, err := Open(dir, uint32(os.Getuid()))
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()
			raw := []byte("subprocess crash artifact")
			got, err := store.Get(context.Background(), digest(raw))
			if err != nil || !bytes.Equal(got, raw) {
				t.Fatalf("recovery: %q %v", got, err)
			}
		})
	}
}

func TestRejectsCorruptNextAndWrongFileMode(t *testing.T) {
	store, dir := openTestStore(t)
	if err := os.WriteFile(filepath.Join(dir, nextName), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Put(context.Background(), []byte("new")); ClassOf(err) != FailureSize {
		t.Fatalf("empty next: %v", err)
	}
	if err := os.Remove(filepath.Join(dir, nextName)); err != nil {
		t.Fatal(err)
	}
	raw := []byte("bad mode")
	path := filepath.Join(dir, artifactName(digest(raw)))
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Get(context.Background(), digest(raw)); ClassOf(err) != FailurePath {
		t.Fatalf("mode: %v", err)
	}
}

func TestOpenGetCloseAndLockFailureBranches(t *testing.T) {
	if store, err := Open("relative", uint32(os.Getuid())); err == nil || store != nil || ClassOf(err) != FailurePath {
		t.Fatalf("relative: %v", err)
	}
	missing := filepath.Join(t.TempDir(), "missing")
	if _, err := Open(missing, uint32(os.Getuid())); ClassOf(err) != FailurePath {
		t.Fatalf("missing: %v", err)
	}
	wrongMode := t.TempDir()
	if err := os.Chmod(wrongMode, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(wrongMode, uint32(os.Getuid())); ClassOf(err) != FailurePath {
		t.Fatalf("mode: %v", err)
	}
	if (*Store)(nil).Close() != nil {
		t.Fatal("nil close")
	}

	store, dir := openTestStore(t)
	if _, err := store.Get(context.Background(), digest([]byte("missing"))); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing artifact: %v", err)
	}
	lock, err := store.root.OpenFile(lockName, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err = store.Put(ctx, []byte("blocked")); ClassOf(err) != FailureIO {
		t.Fatalf("cancelled lock: %v", err)
	}
	_ = syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)
	_ = lock.Close()
	_ = dir
}

func TestRecoveryDeduplicatesExistingAndDistinctPuts(t *testing.T) {
	store, dir := openTestStore(t)
	first := []byte("first")
	firstDigest, err := store.Put(context.Background(), first)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(dir, nextName), first, 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := store.Get(context.Background(), firstDigest)
	if err != nil || !bytes.Equal(got, first) {
		t.Fatalf("deduplicate: %q %v", got, err)
	}
	second := []byte("second")
	secondDigest, err := store.Put(context.Background(), second)
	if err != nil || secondDigest == firstDigest {
		t.Fatalf("distinct: %s %v", secondDigest, err)
	}
	if _, err = store.Get(context.Background(), secondDigest); err != nil {
		t.Fatal(err)
	}
}

func TestFailureClassificationAndDigestValidation(t *testing.T) {
	if ClassOf(errors.New("unknown")) != FailureIO {
		t.Fatal("unknown classification")
	}
	if !validDigest(digest([]byte("valid"))) || validDigest("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA") || validDigest("0") {
		t.Fatal("digest validation")
	}
	if artifactName("abc") != "abc.artifact" {
		t.Fatal("artifact name")
	}
}

func TestNilContextWrongOwnerAndLockProtection(t *testing.T) {
	store, dir := openTestStore(t)
	if _, err := (*Store)(nil).Put(context.Background(), []byte("x")); ClassOf(err) != FailurePath {
		t.Fatalf("nil store put: %v", err)
	}
	if _, err := (*Store)(nil).Get(context.Background(), digest([]byte("x"))); ClassOf(err) != FailurePath {
		t.Fatalf("nil store get: %v", err)
	}
	if _, err := store.Put(nil, []byte("x")); ClassOf(err) != FailurePath {
		t.Fatalf("nil context put: %v", err)
	}
	if _, err := store.Get(nil, digest([]byte("x"))); ClassOf(err) != FailurePath {
		t.Fatalf("nil context get: %v", err)
	}
	if _, err := Open(dir, uint32(os.Getuid()+1)); ClassOf(err) != FailurePath {
		t.Fatalf("wrong owner: %v", err)
	}
	lockPath := filepath.Join(dir, lockName)
	if err := os.WriteFile(lockPath, []byte("bad lock"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Put(context.Background(), []byte("locked")); ClassOf(err) != FailurePath {
		t.Fatalf("lock protection: %v", err)
	}
}

func TestExitCodes(t *testing.T) {
	want := map[FailureClass]int{FailurePath: 169, FailureDigest: 170, FailureConflict: 171, FailureSize: 172, FailureIO: 173}
	for class, code := range want {
		if class.ExitCode() != code {
			t.Fatalf("%s=%d", class, class.ExitCode())
		}
	}
}
