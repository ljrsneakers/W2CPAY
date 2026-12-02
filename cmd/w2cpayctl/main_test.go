package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/w2cpay/w2c-crypto-pay/internal/platform/config"
)

func TestBootstrapDatabaseConfigUsesSingleConnection(t *testing.T) {
	original := config.DatabaseConfig{
		URL:            "postgres://bootstrap:secret@postgres/w2cpay",
		MaxConnections: 20,
		MinConnections: 2,
	}
	got := bootstrapDatabaseConfig(original)
	if got.MaxConnections != 1 || got.MinConnections != 0 {
		t.Fatalf(
			"unexpected bootstrap connection limits: min=%d max=%d",
			got.MinConnections,
			got.MaxConnections,
		)
	}
	if original.MaxConnections != 20 || original.MinConnections != 2 {
		t.Fatal("bootstrap database configuration mutated its input")
	}
}

func TestReadPasswordFileAndWipe(t *testing.T) {
	path := filepath.Join(t.TempDir(), "admin-password")
	if err := os.WriteFile(path, []byte("a-secure-bootstrap-password\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	password, err := readPasswordFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := string(password); got != "a-secure-bootstrap-password" {
		t.Fatalf("unexpected password contents %q", got)
	}
	wipe(password)
	for _, value := range password {
		if value != 0 {
			t.Fatal("password buffer was not wiped")
		}
	}
}

func TestReadPasswordFileRejectsDirectory(t *testing.T) {
	if _, err := readPasswordFile(t.TempDir()); err == nil {
		t.Fatal("expected regular-file error")
	}
}
