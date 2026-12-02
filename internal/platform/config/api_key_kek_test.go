package config

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestParseAPIKeyKEKKeyringSupportsActiveAndHistoricalVersions(t *testing.T) {
	second := strings.Repeat("7a", apiKeyKEKSize)
	keys, err := parseAPIKeyKEKKeyring([]byte(
		"1=" + validAPIKeyKEKHex + "\n2=" + second + "\n",
	))
	if err != nil {
		t.Fatal(err)
	}
	defer wipeAPIKeyKEKMap(keys)
	if len(keys) != 2 || len(keys[1]) != apiKeyKEKSize ||
		len(keys[2]) != apiKeyKEKSize {
		t.Fatalf("parsed keyring shape = %#v", keys)
	}
}

func TestParseAPIKeyKEKKeyringRejectsMalformedAndDuplicateMaterial(t *testing.T) {
	testCases := map[string]string{
		"blank":              "\n",
		"leading zero":       "01=" + validAPIKeyKEKHex + "\n",
		"zero version":       "0=" + validAPIKeyKEKHex + "\n",
		"uppercase":          "1=" + strings.ToUpper(validAPIKeyKEKHex) + "\n",
		"short":              "1=abcd\n",
		"zero key":           "1=" + strings.Repeat("0", 64) + "\n",
		"duplicate version":  "1=" + validAPIKeyKEKHex + "\n1=" + strings.Repeat("7a", 32) + "\n",
		"duplicate material": "1=" + validAPIKeyKEKHex + "\n2=" + validAPIKeyKEKHex + "\n",
		"whitespace":         "1=" + validAPIKeyKEKHex + " \n",
	}
	for name, input := range testCases {
		t.Run(name, func(t *testing.T) {
			keys, err := parseAPIKeyKEKKeyring([]byte(input))
			if err == nil {
				wipeAPIKeyKEKMap(keys)
				t.Fatal("malformed keyring was accepted")
			}
		})
	}
}

func TestLoadAPIKeyKEKKeyringRejectsDirectEnvironmentCarrier(t *testing.T) {
	t.Setenv(apiKeyKEKKeyringEnv, validAPIKeyKEKHex)
	t.Setenv(apiKeyKEKActiveVersionEnv, "1")
	if keys, _, err := loadAPIKeyKEKKeyring(); err == nil {
		wipeAPIKeyKEKMap(keys)
		t.Fatal("direct API Key KEK environment carrier was accepted")
	}
}

func TestLoadAPIKeyKEKKeyringRejectsSymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("ordinary Windows test users may not create symlinks")
	}
	directory := t.TempDir()
	target := filepath.Join(directory, "target")
	link := filepath.Join(directory, "link")
	if err := os.WriteFile(
		target,
		[]byte("1="+validAPIKeyKEKHex+"\n"),
		0o600,
	); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	t.Setenv(apiKeyKEKKeyringFileEnv, link)
	t.Setenv(apiKeyKEKActiveVersionEnv, "1")
	if keys, _, err := loadAPIKeyKEKKeyring(); err == nil {
		wipeAPIKeyKEKMap(keys)
		t.Fatal("symlink API Key KEK keyring was accepted")
	}
}

func TestLoadAPIKeyKEKKeyringRejectsWritableFileAndMissingActiveVersion(
	t *testing.T,
) {
	if runtime.GOOS != "windows" {
		t.Run("writable", func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "keyring")
			if err := os.WriteFile(
				path,
				[]byte("1="+validAPIKeyKEKHex+"\n"),
				0o622,
			); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(path, 0o622); err != nil {
				t.Fatal(err)
			}
			info, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			if info.Mode().Perm()&0o022 == 0 {
				t.Skip("backing filesystem does not preserve writable mode bits")
			}
			t.Setenv(apiKeyKEKKeyringFileEnv, path)
			t.Setenv(apiKeyKEKActiveVersionEnv, "1")
			if keys, _, err := loadAPIKeyKEKKeyring(); err == nil {
				wipeAPIKeyKEKMap(keys)
				t.Fatal("group/world writable API Key KEK keyring was accepted")
			}
		})
	}

	t.Run("missing active", func(t *testing.T) {
		path := writeSecret(t, "1="+validAPIKeyKEKHex+"\n")
		t.Setenv(apiKeyKEKKeyringFileEnv, path)
		t.Setenv(apiKeyKEKActiveVersionEnv, "2")
		if keys, _, err := loadAPIKeyKEKKeyring(); err == nil {
			wipeAPIKeyKEKMap(keys)
			t.Fatal("missing active API Key KEK version was accepted")
		}
	})
}

func TestValidateAPIKeyKEKConfigRequiresIndependentKeys(t *testing.T) {
	key := bytes.Repeat([]byte{0x4a}, apiKeyKEKSize)
	if err := validateAPIKeyKEKConfig(
		map[int32][]byte{1: key},
		1,
		key,
	); err == nil {
		t.Fatal("API Key KEK reused another process key")
	}
	if err := validateAPIKeyKEKConfig(
		map[int32][]byte{
			1: bytes.Repeat([]byte{0x4a}, apiKeyKEKSize),
			2: bytes.Repeat([]byte{0x4a}, apiKeyKEKSize),
		},
		1,
	); err == nil {
		t.Fatal("duplicate API Key KEK material was accepted")
	}
}
