package activationverifier

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestParseInputStrict(t *testing.T) {
	id := "49100000-0000-7000-8000-000000000001"
	digest := strings.Repeat("ab", 32)
	in, err := ParseInput(id, digest, digest)
	if err != nil || in.AttestationID != id {
		t.Fatalf("input=%+v err=%v", in, err)
	}
	for _, bad := range []string{"", strings.Repeat("AB", 32), strings.Repeat("a", 63), strings.Repeat("gg", 32)} {
		if _, err := ParseInput(id, bad, digest); err == nil {
			t.Fatalf("accepted digest %q", bad)
		}
	}
}
func TestReadPrivateDSN(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dsn")
	if err := os.WriteFile(path, []byte("postgres://verifier:secret@postgres/w2cpay"), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(path, 0o600)
	data, err := ReadPrivateDSN(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(data), "postgres://") {
		t.Fatal("wrong DSN")
	}
	_ = os.Chmod(path, 0o644)
	if _, err = ReadPrivateDSN(path); err == nil {
		t.Fatal("wide permissions accepted")
	}
}
func TestReadPrivateDSNRejectsSymlinkAndNewline(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	_ = os.WriteFile(target, []byte("postgres://verifier:secret@postgres/w2cpay\n"), 0o600)
	_ = os.Chmod(target, 0o600)
	if _, err := ReadPrivateDSN(target); err == nil {
		t.Fatal("newline accepted")
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Skip(err)
	}
	if _, err := ReadPrivateDSN(link); err == nil {
		t.Fatal("symlink accepted")
	}
}
func TestMarshalCanonicalContainsNoDSN(t *testing.T) {
	result := Result{Status: "VERIFIED", AttestationID: "49100000-0000-7000-8000-000000000001", RequestID: "49100000-0000-7000-8000-000000000002", RequestFingerprintSHA256: strings.Repeat("ab", 32), ValidUntil: time.Now().UTC().Format(time.RFC3339Nano)}
	document, err := MarshalCanonical(result)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(document), "postgres") || !json.Valid(document) {
		t.Fatalf("document=%s", document)
	}
}
func TestWipe(t *testing.T) {
	value := []byte("postgres://secret")
	wipe(value)
	for _, b := range value {
		if b != 0 {
			t.Fatal("DSN not wiped")
		}
	}
}
