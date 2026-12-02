//go:build linux

package migration

import (
	"bytes"
	"crypto/sha256"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentAtomicHBACandidate(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "pg_hba.conf")
	original := []byte("local all postgres peer\n")
	policy := []byte("local all postgres peer\nhostssl all all 10.0.0.0/24 scram-sha-256\n")
	if err := os.WriteFile(path, original, 0o600); err != nil {
		t.Fatal(err)
	}
	beforeInfo, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	before := beforeInfo.Sys().(*syscall.Stat_t)
	digest, err := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentAtomicReplaceLinuxCandidate(
		path, policy, uint32(os.Geteuid()),
	)
	if err != nil {
		t.Fatal(err)
	}
	if digest != sha256.Sum256(policy) {
		t.Fatal("reopened HBA digest mismatch")
	}
	actual, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(actual, policy) {
		t.Fatalf("policy = %q, err = %v", actual, err)
	}
	afterInfo, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	after := afterInfo.Sys().(*syscall.Stat_t)
	if before.Ino == after.Ino || before.Uid != after.Uid || before.Gid != after.Gid ||
		beforeInfo.Mode().Perm() != afterInfo.Mode().Perm() {
		t.Fatalf("metadata drift: before=%#v after=%#v", before, after)
	}
	entries, err := os.ReadDir(directory)
	if err != nil || len(entries) != 1 || entries[0].Name() != "pg_hba.conf" {
		t.Fatalf("temporary file remained: entries=%v err=%v", entries, err)
	}
}

func TestSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentAtomicHBARefusesUnsafeTargetsCandidate(t *testing.T) {
	directory := t.TempDir()
	target := filepath.Join(directory, "real.conf")
	link := filepath.Join(directory, "pg_hba.conf")
	original := []byte("local all postgres peer\n")
	if err := os.WriteFile(target, original, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if _, err := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentAtomicReplaceLinuxCandidate(
		link, []byte("local all all reject\n"), uint32(os.Geteuid()),
	); err == nil {
		t.Fatal("accepted symlink HBA target")
	}
	actual, err := os.ReadFile(target)
	if err != nil || !bytes.Equal(actual, original) {
		t.Fatalf("symlink target changed: %q err=%v", actual, err)
	}
	hardlink := filepath.Join(directory, "hardlink.conf")
	if err := os.Link(target, hardlink); err != nil {
		t.Fatal(err)
	}
	if _, err := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentAtomicReplaceLinuxCandidate(
		target, []byte("local all all reject\n"), uint32(os.Geteuid()),
	); err == nil {
		t.Fatal("accepted multiply linked HBA target")
	}
	if _, err := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentAtomicReplaceLinuxCandidate(
		hardlink, []byte("missing final newline"), uint32(os.Geteuid()),
	); err == nil {
		t.Fatal("accepted non-canonical HBA policy")
	}
}
