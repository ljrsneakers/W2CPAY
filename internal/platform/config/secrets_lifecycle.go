package config

// Wipe overwrites loaded key buffers and releases their slice references.
// Go cannot guarantee removal of copies made by the runtime or callers, so
// callers must also avoid converting key material to strings or copying Config.
func (secrets *SecretsConfig) Wipe() {
	if secrets == nil {
		return
	}
	wipeBytes(secrets.JWTSigningKey)
	wipeBytes(secrets.ConfigEncryptionKey)
	wipeBytes(secrets.AuthRateLimitKey)
	for version, key := range secrets.APIKeyKEKs {
		wipeBytes(key)
		delete(secrets.APIKeyKEKs, version)
	}
	secrets.JWTSigningKey = nil
	secrets.ConfigEncryptionKey = nil
	secrets.AuthRateLimitKey = nil
	secrets.APIKeyKEKs = nil
}

func (config *Config) WipeSecrets() {
	if config == nil {
		return
	}
	config.Secrets.Wipe()
	wipeBytes(config.DiscoveryProviderAuth.APIKey)
	config.DiscoveryProviderAuth.APIKey = nil
}
