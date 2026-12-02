package config

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
)

const maximumSecretFileSize = 64 << 10

// secretKeyOrFile loads key material without including it in any returned
// error. Hex carriers are decoded so the length check measures key bytes rather
// than printable characters.
func secretKeyOrFile(name string, minimumBytes int) ([]byte, error) {
	direct, directOK := os.LookupEnv(name)
	fileName, fileOK := os.LookupEnv(name + "_FILE")
	if directOK && fileOK {
		return nil, fmt.Errorf("%s and %s_FILE cannot both be set", name, name)
	}

	var carrier []byte
	switch {
	case directOK:
		carrier = []byte(direct)
	case fileOK:
		if strings.TrimSpace(fileName) == "" {
			return nil, fmt.Errorf("%s_FILE cannot be empty", name)
		}
		data, err := os.ReadFile(filepath.Clean(fileName))
		if err != nil {
			return nil, fmt.Errorf("read %s_FILE: %w", name, err)
		}
		if len(data) > maximumSecretFileSize {
			wipeBytes(data)
			return nil, fmt.Errorf("%s_FILE exceeds 64 KiB", name)
		}
		carrier = data
		for len(carrier) > 0 && (carrier[len(carrier)-1] == '\n' || carrier[len(carrier)-1] == '\r') {
			carrier = carrier[:len(carrier)-1]
		}
	default:
		return nil, fmt.Errorf("%s or %s_FILE is required", name, name)
	}
	defer wipeBytes(carrier)

	if len(carrier) == 0 {
		return nil, fmt.Errorf("%s or %s_FILE is required", name, name)
	}
	if bytes.IndexByte(carrier, 0) >= 0 || !bytes.Equal(bytes.TrimSpace(carrier), carrier) {
		return nil, fmt.Errorf("%s contains an invalid key carrier", name)
	}

	if isHexCarrier(carrier) {
		if len(carrier)%2 != 0 {
			return nil, fmt.Errorf("%s contains an invalid hex key carrier", name)
		}
		decoded := make([]byte, hex.DecodedLen(len(carrier)))
		if _, err := hex.Decode(decoded, carrier); err != nil {
			wipeBytes(decoded)
			return nil, fmt.Errorf("%s contains an invalid hex key carrier", name)
		}
		if len(decoded) < minimumBytes {
			wipeBytes(decoded)
			return nil, fmt.Errorf("%s must carry at least %d bytes", name, minimumBytes)
		}
		if allZero(decoded) {
			wipeBytes(decoded)
			return nil, fmt.Errorf("%s contains an invalid key carrier", name)
		}
		return decoded, nil
	}

	if len(carrier) < minimumBytes {
		return nil, fmt.Errorf("%s must carry at least %d bytes", name, minimumBytes)
	}
	if allZero(carrier) {
		return nil, fmt.Errorf("%s contains an invalid key carrier", name)
	}
	return bytes.Clone(carrier), nil
}

func exactSecretKeyOrFile(name string, exactBytes int) ([]byte, error) {
	key, err := secretKeyOrFile(name, 1)
	if err != nil {
		return nil, err
	}
	if len(key) != exactBytes {
		wipeBytes(key)
		return nil, fmt.Errorf("%s must carry exactly %d bytes", name, exactBytes)
	}
	return key, nil
}

func parseTrustedProxies(raw, environment string) ([]string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" || strings.EqualFold(raw, "none") {
		if environment == "production" || environment == "staging" {
			return nil, errors.New("W2CPAY_TRUSTED_PROXIES is required in production or staging")
		}
		return nil, nil
	}

	parts := strings.Split(raw, ",")
	proxies := make([]string, 0, len(parts))
	seen := make(map[string]struct{}, len(parts))
	for _, part := range parts {
		candidate := strings.TrimSpace(part)
		if candidate == "" || strings.EqualFold(candidate, "none") {
			return nil, errors.New("W2CPAY_TRUSTED_PROXIES contains an invalid entry")
		}

		normalized, err := normalizeTrustedProxy(candidate)
		if err != nil {
			return nil, fmt.Errorf("W2CPAY_TRUSTED_PROXIES contains an invalid IP or CIDR")
		}
		if _, exists := seen[normalized]; exists {
			continue
		}
		seen[normalized] = struct{}{}
		proxies = append(proxies, normalized)
	}
	return proxies, nil
}

func normalizeTrustedProxy(candidate string) (string, error) {
	if ip := net.ParseIP(candidate); ip != nil {
		if ip.IsUnspecified() {
			return "", errors.New("unspecified address is not a trusted proxy")
		}
		return ip.String(), nil
	}

	_, network, err := net.ParseCIDR(candidate)
	if err != nil {
		return "", err
	}
	prefix, _ := network.Mask.Size()
	if prefix == 0 {
		return "", errors.New("universal CIDR is not a trusted proxy")
	}
	return network.String(), nil
}

func isHexCarrier(value []byte) bool {
	if len(value) == 0 {
		return false
	}
	for _, character := range value {
		if !((character >= '0' && character <= '9') ||
			(character >= 'a' && character <= 'f') ||
			(character >= 'A' && character <= 'F')) {
			return false
		}
	}
	return true
}

func wipeBytes(value []byte) {
	for index := range value {
		value[index] = 0
	}
}

func needsEncryptionKey(component string) bool {
	return component == ComponentAPI ||
		component == ComponentWorker ||
		component == ComponentCLI
}

func needsMFASecretKeyVersion(component string) bool {
	return component == ComponentAPI || component == ComponentCLI
}
