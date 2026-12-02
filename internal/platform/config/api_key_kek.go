package config

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
)

const (
	apiKeyKEKSize             = 32
	maximumAPIKeyKEKVersions  = 32
	apiKeyKEKKeyringEnv       = "W2CPAY_API_KEY_KEK_KEYRING"
	apiKeyKEKKeyringFileEnv   = apiKeyKEKKeyringEnv + "_FILE"
	apiKeyKEKActiveVersionEnv = "W2CPAY_API_KEY_KEK_ACTIVE_VERSION"
)

// loadAPIKeyKEKKeyring deliberately supports only an external file carrier.
// API Key KEKs must not be placed directly in the process environment.
func loadAPIKeyKEKKeyring() (map[int32][]byte, int32, error) {
	if _, exists := os.LookupEnv(apiKeyKEKKeyringEnv); exists {
		return nil, 0, fmt.Errorf(
			"%s is forbidden; use %s",
			apiKeyKEKKeyringEnv,
			apiKeyKEKKeyringFileEnv,
		)
	}

	fileName, exists := os.LookupEnv(apiKeyKEKKeyringFileEnv)
	if !exists || strings.TrimSpace(fileName) == "" ||
		fileName != strings.TrimSpace(fileName) ||
		strings.IndexByte(fileName, 0) >= 0 {
		return nil, 0, fmt.Errorf("%s is required", apiKeyKEKKeyringFileEnv)
	}
	activeText, exists := os.LookupEnv(apiKeyKEKActiveVersionEnv)
	if !exists || activeText == "" || activeText != strings.TrimSpace(activeText) {
		return nil, 0, fmt.Errorf("%s is required", apiKeyKEKActiveVersionEnv)
	}
	active, err := strconv.ParseInt(activeText, 10, 32)
	if err != nil || active < 1 {
		return nil, 0, fmt.Errorf(
			"%s must be a positive int32",
			apiKeyKEKActiveVersionEnv,
		)
	}

	data, err := readProtectedAPIKeyKEKFile(filepath.Clean(fileName))
	if err != nil {
		return nil, 0, err
	}
	defer wipeBytes(data)

	keys, err := parseAPIKeyKEKKeyring(data)
	if err != nil {
		return nil, 0, err
	}
	if _, ok := keys[int32(active)]; !ok {
		wipeAPIKeyKEKMap(keys)
		return nil, 0, fmt.Errorf(
			"%s does not exist in %s",
			apiKeyKEKActiveVersionEnv,
			apiKeyKEKKeyringFileEnv,
		)
	}
	return keys, int32(active), nil
}

func readProtectedAPIKeyKEKFile(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("inspect %s: %w", apiKeyKEKKeyringFileEnv, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s must reference a regular non-symlink file", apiKeyKEKKeyringFileEnv)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o022 != 0 {
		return nil, fmt.Errorf("%s must not be group/world writable", apiKeyKEKKeyringFileEnv)
	}
	if info.Size() < 1 || info.Size() > maximumSecretFileSize {
		return nil, fmt.Errorf("%s has an invalid size", apiKeyKEKKeyringFileEnv)
	}

	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", apiKeyKEKKeyringFileEnv, err)
	}
	defer file.Close()
	openedInfo, err := file.Stat()
	if err != nil || !openedInfo.Mode().IsRegular() ||
		!os.SameFile(info, openedInfo) {
		return nil, fmt.Errorf("%s changed during secure open", apiKeyKEKKeyringFileEnv)
	}

	data, err := io.ReadAll(io.LimitReader(file, maximumSecretFileSize+1))
	if err != nil {
		wipeBytes(data)
		return nil, fmt.Errorf("read %s: %w", apiKeyKEKKeyringFileEnv, err)
	}
	if len(data) < 1 || len(data) > maximumSecretFileSize {
		wipeBytes(data)
		return nil, fmt.Errorf("%s has an invalid size", apiKeyKEKKeyringFileEnv)
	}
	return data, nil
}

func parseAPIKeyKEKKeyring(data []byte) (map[int32][]byte, error) {
	if len(data) == 0 || bytes.IndexByte(data, 0) >= 0 {
		return nil, errors.New("API Key KEK keyring is empty or malformed")
	}

	keys := make(map[int32][]byte)
	seenKeys := make(map[[apiKeyKEKSize]byte]struct{})
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 128), 256)
	lineNumber := 0
	for scanner.Scan() {
		lineNumber++
		line := scanner.Bytes()
		if len(line) == 0 || len(line) > 80 ||
			!bytes.Equal(bytes.TrimSpace(line), line) ||
			bytes.Count(line, []byte{'='}) != 1 {
			wipeAPIKeyKEKMap(keys)
			return nil, fmt.Errorf("API Key KEK keyring line %d is malformed", lineNumber)
		}
		versionText, keyText, _ := bytes.Cut(line, []byte{'='})
		versionNumber, err := strconv.ParseInt(string(versionText), 10, 32)
		if err != nil || versionNumber < 1 ||
			strconv.FormatInt(versionNumber, 10) != string(versionText) {
			wipeAPIKeyKEKMap(keys)
			return nil, fmt.Errorf("API Key KEK keyring line %d has an invalid version", lineNumber)
		}
		version := int32(versionNumber)
		if _, exists := keys[version]; exists ||
			len(keys) >= maximumAPIKeyKEKVersions ||
			len(keyText) != hex.EncodedLen(apiKeyKEKSize) ||
			!isLowerHex(keyText) {
			wipeAPIKeyKEKMap(keys)
			return nil, fmt.Errorf("API Key KEK keyring line %d is invalid", lineNumber)
		}
		key := make([]byte, apiKeyKEKSize)
		if _, err := hex.Decode(key, keyText); err != nil || allZero(key) {
			wipeBytes(key)
			wipeAPIKeyKEKMap(keys)
			return nil, fmt.Errorf("API Key KEK keyring line %d is invalid", lineNumber)
		}
		var comparable [apiKeyKEKSize]byte
		copy(comparable[:], key)
		if _, duplicate := seenKeys[comparable]; duplicate {
			wipeBytes(key)
			wipeBytes(comparable[:])
			wipeAPIKeyKEKMap(keys)
			return nil, fmt.Errorf("API Key KEK keyring line %d duplicates key material", lineNumber)
		}
		seenKeys[comparable] = struct{}{}
		wipeBytes(comparable[:])
		keys[version] = key
	}
	if err := scanner.Err(); err != nil || lineNumber == 0 {
		wipeAPIKeyKEKMap(keys)
		return nil, errors.New("API Key KEK keyring is malformed")
	}
	return keys, nil
}

func validateAPIKeyKEKConfig(
	keys map[int32][]byte,
	activeVersion int32,
	independentSecrets ...[]byte,
) error {
	if activeVersion < 1 || len(keys) < 1 ||
		len(keys) > maximumAPIKeyKEKVersions {
		return errors.New("API Key KEK keyring configuration is invalid")
	}
	activeFound := false
	seen := make(map[[apiKeyKEKSize]byte]struct{}, len(keys))
	for version, key := range keys {
		if version < 1 || len(key) != apiKeyKEKSize || allZero(key) {
			return errors.New("API Key KEK keyring configuration is invalid")
		}
		for _, other := range independentSecrets {
			if len(other) > 0 && bytes.Equal(key, other) {
				return errors.New("API Key KEKs must be independent from other process keys")
			}
		}
		var comparable [apiKeyKEKSize]byte
		copy(comparable[:], key)
		if _, duplicate := seen[comparable]; duplicate {
			wipeBytes(comparable[:])
			return errors.New("API Key KEK versions must use independent key material")
		}
		seen[comparable] = struct{}{}
		wipeBytes(comparable[:])
		if version == activeVersion {
			activeFound = true
		}
	}
	if !activeFound {
		return errors.New("active API Key KEK version is unavailable")
	}
	return nil
}

func isLowerHex(value []byte) bool {
	for _, character := range value {
		if !((character >= '0' && character <= '9') ||
			(character >= 'a' && character <= 'f')) {
			return false
		}
	}
	return len(value) > 0
}

func allZero(value []byte) bool {
	var aggregate byte
	for _, item := range value {
		aggregate |= item
	}
	return aggregate == 0
}

func wipeAPIKeyKEKMap(keys map[int32][]byte) {
	for version, key := range keys {
		wipeBytes(key)
		delete(keys, version)
	}
}
