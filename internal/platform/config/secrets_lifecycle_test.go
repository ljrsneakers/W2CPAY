package config

import "testing"

func TestWipeSecretsOverwritesBuffers(t *testing.T) {
	jwt := []byte("01234567890123456789012345678901")
	encryption := []byte("abcdefghijklmnopqrstuvwxyzABCDEF")
	rateLimit := []byte("FEDCBAabcdefghijklmnopqrstuvwxyz")
	apiKeyKEK := []byte("api-key-kek-material-32-bytes!!")
	cfg := Config{Secrets: SecretsConfig{
		JWTSigningKey:       jwt,
		ConfigEncryptionKey: encryption,
		AuthRateLimitKey:    rateLimit,
		APIKeyKEKs:          map[int32][]byte{1: apiKeyKEK},
	}}

	cfg.WipeSecrets()
	if cfg.Secrets.JWTSigningKey != nil ||
		cfg.Secrets.ConfigEncryptionKey != nil ||
		cfg.Secrets.AuthRateLimitKey != nil ||
		cfg.Secrets.APIKeyKEKs != nil {
		t.Fatal("secret references were not released")
	}
	for _, buffer := range [][]byte{jwt, encryption, rateLimit, apiKeyKEK} {
		for _, value := range buffer {
			if value != 0 {
				t.Fatal("secret buffer was not overwritten")
			}
		}
	}
}
