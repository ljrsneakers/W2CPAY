package config

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

const (
	discoveryAuthNone             = "NONE"
	discoveryAuthAPIKeyHeader     = "API_KEY_HEADER"
	discoveryAPIKeyMaxBytes       = 512
	productionDiscoveryAPIKeyPath = "/run/w2cpay-secrets/provider_api_key"
)

var discoveryCredentialRefPattern = regexp.MustCompile(`^[a-z][a-z0-9+.-]*://[A-Za-z0-9._~:/@-]+$`)

func loadDiscoveryProviderAuth(environment string) (DiscoveryProviderAuthConfig, error) {
	scheme := strings.ToUpper(strings.TrimSpace(envOrDefault("W2CPAY_DISCOVERY_PROVIDER_AUTH_SCHEME", discoveryAuthNone)))
	ref := strings.TrimSpace(os.Getenv("W2CPAY_DISCOVERY_PROVIDER_CREDENTIAL_REF"))
	direct, directSet := os.LookupEnv("W2CPAY_DISCOVERY_PROVIDER_API_KEY")
	path, fileSet := os.LookupEnv("W2CPAY_DISCOVERY_PROVIDER_API_KEY_FILE")
	if directSet && fileSet {
		return DiscoveryProviderAuthConfig{}, errors.New("discovery provider API key and API key file cannot both be set")
	}

	switch scheme {
	case discoveryAuthNone:
		if environment == "staging" || environment == "production" {
			return DiscoveryProviderAuthConfig{}, errors.New("discovery provider authentication NONE is forbidden in staging and production")
		}
		if ref != "" || directSet || fileSet {
			return DiscoveryProviderAuthConfig{}, errors.New("discovery provider NONE authentication cannot carry credential configuration")
		}
		return DiscoveryProviderAuthConfig{Scheme: scheme}, nil
	case discoveryAuthAPIKeyHeader:
		if len(ref) < 8 || len(ref) > 255 || !discoveryCredentialRefPattern.MatchString(ref) {
			return DiscoveryProviderAuthConfig{}, errors.New("invalid discovery provider credential reference")
		}
		if (environment == "staging" || environment == "production") && directSet {
			return DiscoveryProviderAuthConfig{}, errors.New("plaintext discovery provider API key environment input is forbidden in staging and production")
		}
		if (environment == "staging" || environment == "production") && (!fileSet || path != productionDiscoveryAPIKeyPath) {
			return DiscoveryProviderAuthConfig{}, errors.New("discovery provider API key file must use the dedicated runtime secret path")
		}
		var key []byte
		var err error
		if fileSet {
			key, err = readDiscoveryAPIKeyFile(path)
		} else if directSet {
			key = []byte(direct)
		} else {
			err = errors.New("discovery provider API key file is required")
		}
		if err != nil {
			return DiscoveryProviderAuthConfig{}, err
		}
		if err := validateDiscoveryAPIKeyForEnvironment(key, environment); err != nil {
			wipeBytes(key)
			return DiscoveryProviderAuthConfig{}, err
		}
		return DiscoveryProviderAuthConfig{Scheme: scheme, CredentialRef: ref, APIKey: key}, nil
	default:
		return DiscoveryProviderAuthConfig{}, errors.New("unsupported discovery provider authentication scheme")
	}
}

func readDiscoveryAPIKeyFile(path string) ([]byte, error) {
	if strings.TrimSpace(path) == "" || !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, errors.New("discovery provider API key file must be an absolute clean path")
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("inspect discovery provider API key file: %w", err)
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0o077 != 0 {
		return nil, errors.New("discovery provider API key file must be a private regular file")
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil || resolved != path {
		return nil, errors.New("discovery provider API key file must not traverse symbolic links")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read discovery provider API key file: %w", err)
	}
	if len(data) > discoveryAPIKeyMaxBytes {
		wipeBytes(data)
		return nil, errors.New("discovery provider API key file is too large")
	}
	return data, nil
}

func validateDiscoveryAPIKey(key []byte) error {
	if len(key) < 8 || len(key) > discoveryAPIKeyMaxBytes || !bytes.Equal(key, bytes.TrimSpace(key)) {
		return errors.New("invalid discovery provider API key")
	}
	for _, b := range key {
		if b < 0x21 || b > 0x7e {
			return errors.New("invalid discovery provider API key")
		}
	}
	return nil
}

func validateDiscoveryAPIKeyForEnvironment(key []byte, environment string) error {
	if err := validateDiscoveryAPIKey(key); err != nil {
		return err
	}
	if (environment == "staging" || environment == "production") && len(key) < 32 {
		return errors.New("discovery provider API key must contain at least 32 bytes in staging and production")
	}
	return nil
}
