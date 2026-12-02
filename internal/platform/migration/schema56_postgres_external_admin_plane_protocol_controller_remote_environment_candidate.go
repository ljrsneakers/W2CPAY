package migration

import "strings"

const (
	schema56PostgresExternalAdminPlaneProtocolControllerRemoteManifestFileEnvironmentCandidate          = "W2CPAY_SCHEMA56_CONTROLLER_REMOTE_MANIFEST_FILE"
	schema56PostgresExternalAdminPlaneProtocolControllerRemoteServerCAFileEnvironmentCandidate          = "W2CPAY_SCHEMA56_CONTROLLER_REMOTE_SERVER_CA_FILE"
	schema56PostgresExternalAdminPlaneProtocolControllerRemoteClientCertificateFileEnvironmentCandidate = "W2CPAY_SCHEMA56_CONTROLLER_REMOTE_CLIENT_CERTIFICATE_FILE"
	schema56PostgresExternalAdminPlaneProtocolControllerRemoteClientPrivateKeyFileEnvironmentCandidate  = "W2CPAY_SCHEMA56_CONTROLLER_REMOTE_CLIENT_PRIVATE_KEY_FILE"
	schema56PostgresExternalAdminPlaneProtocolControllerRemoteServerPinFileEnvironmentCandidate         = "W2CPAY_SCHEMA56_CONTROLLER_REMOTE_SERVER_LEAF_SPKI_SHA256_FILE"

	schema56PostgresExternalAdminPlaneProtocolControllerRemoteManifestSecretPathCandidate          = "/run/secrets/schema56_controller_remote_manifest"
	schema56PostgresExternalAdminPlaneProtocolControllerRemoteServerCASecretPathCandidate          = "/run/secrets/schema56_controller_remote_server_ca"
	schema56PostgresExternalAdminPlaneProtocolControllerRemoteClientCertificateSecretPathCandidate = "/run/secrets/schema56_controller_remote_client_certificate"
	schema56PostgresExternalAdminPlaneProtocolControllerRemoteClientPrivateKeySecretPathCandidate  = "/run/secrets/schema56_controller_remote_client_private_key"
	schema56PostgresExternalAdminPlaneProtocolControllerRemoteServerPinSecretPathCandidate         = "/run/secrets/schema56_controller_remote_server_leaf_spki_sha256"
)

var schema56PostgresExternalAdminPlaneProtocolControllerRemoteEnvironmentCandidate = [...]struct {
	name string
	path string
}{
	{schema56PostgresExternalAdminPlaneProtocolControllerRemoteManifestFileEnvironmentCandidate, schema56PostgresExternalAdminPlaneProtocolControllerRemoteManifestSecretPathCandidate},
	{schema56PostgresExternalAdminPlaneProtocolControllerRemoteServerCAFileEnvironmentCandidate, schema56PostgresExternalAdminPlaneProtocolControllerRemoteServerCASecretPathCandidate},
	{schema56PostgresExternalAdminPlaneProtocolControllerRemoteClientCertificateFileEnvironmentCandidate, schema56PostgresExternalAdminPlaneProtocolControllerRemoteClientCertificateSecretPathCandidate},
	{schema56PostgresExternalAdminPlaneProtocolControllerRemoteClientPrivateKeyFileEnvironmentCandidate, schema56PostgresExternalAdminPlaneProtocolControllerRemoteClientPrivateKeySecretPathCandidate},
	{schema56PostgresExternalAdminPlaneProtocolControllerRemoteServerPinFileEnvironmentCandidate, schema56PostgresExternalAdminPlaneProtocolControllerRemoteServerPinSecretPathCandidate},
}

func schema56PostgresExternalAdminPlaneProtocolControllerRemoteEnvironmentNameCandidate(name string) bool {
	for _, expected := range schema56PostgresExternalAdminPlaneProtocolControllerRemoteEnvironmentCandidate {
		if name == expected.name {
			return true
		}
	}
	return false
}

func schema56PostgresExternalAdminPlaneProtocolControllerBaseEnvironmentNameCandidate(name string) bool {
	for _, expected := range schema56PostgresExternalAdminPlaneProtocolControllerProcessEnvironmentCandidate {
		if name == expected.name {
			return true
		}
	}
	return false
}

// This parser accepts only the five compiled remote-client Secret selectors.
// The eight base controller selectors may coexist in the same process
// environment but are parsed by their own strict mapper.
func schema56PostgresExternalAdminPlaneProtocolControllerRemoteFilesFromEnvironmentCandidate(
	environment []string,
) (schema56PostgresExternalAdminPlaneProtocolControllerRemoteFilesCandidate, error) {
	values := make(map[string]string, len(schema56PostgresExternalAdminPlaneProtocolControllerRemoteEnvironmentCandidate))
	for _, assignment := range environment {
		name, value, ok := strings.Cut(assignment, "=")
		if !ok || name == "" || strings.HasPrefix(name, "PG") {
			return schema56PostgresExternalAdminPlaneProtocolControllerRemoteFilesCandidate{},
				errSchema56PostgresExternalAdminPlaneProtocolControllerRemoteConfigCandidate
		}
		managed := false
		for _, expected := range schema56PostgresExternalAdminPlaneProtocolControllerRemoteEnvironmentCandidate {
			if name != expected.name {
				continue
			}
			managed = true
			if value != expected.path {
				return schema56PostgresExternalAdminPlaneProtocolControllerRemoteFilesCandidate{},
					errSchema56PostgresExternalAdminPlaneProtocolControllerRemoteConfigCandidate
			}
			if _, duplicate := values[name]; duplicate {
				return schema56PostgresExternalAdminPlaneProtocolControllerRemoteFilesCandidate{},
					errSchema56PostgresExternalAdminPlaneProtocolControllerRemoteConfigCandidate
			}
			values[name] = value
			break
		}
		if !managed && strings.HasPrefix(name, "W2CPAY_SCHEMA56_CONTROLLER_") &&
			!schema56PostgresExternalAdminPlaneProtocolControllerBaseEnvironmentNameCandidate(name) {
			return schema56PostgresExternalAdminPlaneProtocolControllerRemoteFilesCandidate{},
				errSchema56PostgresExternalAdminPlaneProtocolControllerRemoteConfigCandidate
		}
	}
	for _, expected := range schema56PostgresExternalAdminPlaneProtocolControllerRemoteEnvironmentCandidate {
		if values[expected.name] != expected.path {
			return schema56PostgresExternalAdminPlaneProtocolControllerRemoteFilesCandidate{},
				errSchema56PostgresExternalAdminPlaneProtocolControllerRemoteConfigCandidate
		}
	}
	return schema56PostgresExternalAdminPlaneProtocolControllerRemoteFilesCandidate{
		manifestFile:             schema56PostgresExternalAdminPlaneProtocolControllerRemoteManifestSecretPathCandidate,
		serverCAFile:             schema56PostgresExternalAdminPlaneProtocolControllerRemoteServerCASecretPathCandidate,
		clientCertificateFile:    schema56PostgresExternalAdminPlaneProtocolControllerRemoteClientCertificateSecretPathCandidate,
		clientPrivateKeyFile:     schema56PostgresExternalAdminPlaneProtocolControllerRemoteClientPrivateKeySecretPathCandidate,
		serverLeafSPKISHA256File: schema56PostgresExternalAdminPlaneProtocolControllerRemoteServerPinSecretPathCandidate,
	}, nil
}
