package migration

import (
	"os"
	"strings"
)

const (
	schema56PostgresExternalAdminPlaneProtocolControllerManifestFileEnvironmentCandidate          = "W2CPAY_SCHEMA56_CONTROLLER_MANIFEST_FILE"
	schema56PostgresExternalAdminPlaneProtocolControllerDatabaseURLFileEnvironmentCandidate       = "W2CPAY_SCHEMA56_CONTROLLER_DATABASE_URL_FILE"
	schema56PostgresExternalAdminPlaneProtocolControllerDatabaseCAFileEnvironmentCandidate        = "W2CPAY_SCHEMA56_CONTROLLER_DATABASE_CA_FILE"
	schema56PostgresExternalAdminPlaneProtocolControllerServerCertificateFileEnvironmentCandidate = "W2CPAY_SCHEMA56_CONTROLLER_SERVER_CERTIFICATE_FILE"
	schema56PostgresExternalAdminPlaneProtocolControllerServerPrivateKeyFileEnvironmentCandidate  = "W2CPAY_SCHEMA56_CONTROLLER_SERVER_PRIVATE_KEY_FILE"
	schema56PostgresExternalAdminPlaneProtocolControllerClientCAFileEnvironmentCandidate          = "W2CPAY_SCHEMA56_CONTROLLER_CLIENT_CA_FILE"
	schema56PostgresExternalAdminPlaneProtocolControllerClientPinFileEnvironmentCandidate         = "W2CPAY_SCHEMA56_CONTROLLER_CLIENT_LEAF_SPKI_SHA256_FILE"
	schema56PostgresExternalAdminPlaneProtocolControllerAuthorityFileEnvironmentCandidate         = "W2CPAY_SCHEMA56_CONTROLLER_EXTERNAL_AUTHORITY_SHA256_FILE"

	schema56PostgresExternalAdminPlaneProtocolControllerManifestSecretPathCandidate          = "/run/secrets/schema56_controller_manifest"
	schema56PostgresExternalAdminPlaneProtocolControllerDatabaseURLSecretPathCandidate       = "/run/secrets/schema56_controller_database_url"
	schema56PostgresExternalAdminPlaneProtocolControllerDatabaseCASecretPathCandidate        = "/run/secrets/schema56_controller_database_ca"
	schema56PostgresExternalAdminPlaneProtocolControllerServerCertificateSecretPathCandidate = "/run/secrets/schema56_controller_server_certificate"
	schema56PostgresExternalAdminPlaneProtocolControllerServerPrivateKeySecretPathCandidate  = "/run/secrets/schema56_controller_server_private_key"
	schema56PostgresExternalAdminPlaneProtocolControllerClientCASecretPathCandidate          = "/run/secrets/schema56_controller_client_ca"
	schema56PostgresExternalAdminPlaneProtocolControllerClientPinSecretPathCandidate         = "/run/secrets/schema56_controller_client_leaf_spki_sha256"
	schema56PostgresExternalAdminPlaneProtocolControllerAuthoritySecretPathCandidate         = "/run/secrets/schema56_controller_external_authority_sha256"
)

var schema56PostgresExternalAdminPlaneProtocolControllerProcessEnvironmentCandidate = [...]struct {
	name string
	path string
}{
	{schema56PostgresExternalAdminPlaneProtocolControllerManifestFileEnvironmentCandidate, schema56PostgresExternalAdminPlaneProtocolControllerManifestSecretPathCandidate},
	{schema56PostgresExternalAdminPlaneProtocolControllerDatabaseURLFileEnvironmentCandidate, schema56PostgresExternalAdminPlaneProtocolControllerDatabaseURLSecretPathCandidate},
	{schema56PostgresExternalAdminPlaneProtocolControllerDatabaseCAFileEnvironmentCandidate, schema56PostgresExternalAdminPlaneProtocolControllerDatabaseCASecretPathCandidate},
	{schema56PostgresExternalAdminPlaneProtocolControllerServerCertificateFileEnvironmentCandidate, schema56PostgresExternalAdminPlaneProtocolControllerServerCertificateSecretPathCandidate},
	{schema56PostgresExternalAdminPlaneProtocolControllerServerPrivateKeyFileEnvironmentCandidate, schema56PostgresExternalAdminPlaneProtocolControllerServerPrivateKeySecretPathCandidate},
	{schema56PostgresExternalAdminPlaneProtocolControllerClientCAFileEnvironmentCandidate, schema56PostgresExternalAdminPlaneProtocolControllerClientCASecretPathCandidate},
	{schema56PostgresExternalAdminPlaneProtocolControllerClientPinFileEnvironmentCandidate, schema56PostgresExternalAdminPlaneProtocolControllerClientPinSecretPathCandidate},
	{schema56PostgresExternalAdminPlaneProtocolControllerAuthorityFileEnvironmentCandidate, schema56PostgresExternalAdminPlaneProtocolControllerAuthoritySecretPathCandidate},
}

// schema56PostgresExternalAdminPlaneProtocolControllerProcessFilesFromEnvironmentCandidate
// maps exactly eight public path selectors. Secret material, a DSN, a listen
// address and a migration target can never arrive through the environment.
// Every accepted value is a compiled /run/secrets path.
func schema56PostgresExternalAdminPlaneProtocolControllerProcessFilesFromEnvironmentCandidate(
	environment []string,
) (schema56PostgresExternalAdminPlaneProtocolControllerProcessFilesCandidate, error) {
	values := make(map[string]string, len(schema56PostgresExternalAdminPlaneProtocolControllerProcessEnvironmentCandidate))
	for _, assignment := range environment {
		name, value, ok := strings.Cut(assignment, "=")
		if !ok || name == "" || strings.HasPrefix(name, "PG") {
			return schema56PostgresExternalAdminPlaneProtocolControllerProcessFilesCandidate{},
				errSchema56PostgresExternalAdminPlaneProtocolControllerProcessConfigCandidate
		}
		managed := false
		for _, expected := range schema56PostgresExternalAdminPlaneProtocolControllerProcessEnvironmentCandidate {
			if name != expected.name {
				continue
			}
			managed = true
			if value != expected.path {
				return schema56PostgresExternalAdminPlaneProtocolControllerProcessFilesCandidate{},
					errSchema56PostgresExternalAdminPlaneProtocolControllerProcessConfigCandidate
			}
			if _, duplicate := values[name]; duplicate {
				return schema56PostgresExternalAdminPlaneProtocolControllerProcessFilesCandidate{},
					errSchema56PostgresExternalAdminPlaneProtocolControllerProcessConfigCandidate
			}
			values[name] = value
			break
		}
		if !managed && strings.HasPrefix(name, "W2CPAY_SCHEMA56_CONTROLLER_") &&
			!schema56PostgresExternalAdminPlaneProtocolControllerRemoteEnvironmentNameCandidate(name) {
			return schema56PostgresExternalAdminPlaneProtocolControllerProcessFilesCandidate{},
				errSchema56PostgresExternalAdminPlaneProtocolControllerProcessConfigCandidate
		}
	}
	for _, expected := range schema56PostgresExternalAdminPlaneProtocolControllerProcessEnvironmentCandidate {
		if values[expected.name] != expected.path {
			return schema56PostgresExternalAdminPlaneProtocolControllerProcessFilesCandidate{},
				errSchema56PostgresExternalAdminPlaneProtocolControllerProcessConfigCandidate
		}
	}
	return schema56PostgresExternalAdminPlaneProtocolControllerProcessFilesCandidate{
		manifestFile:                schema56PostgresExternalAdminPlaneProtocolControllerManifestSecretPathCandidate,
		databaseURLFile:             schema56PostgresExternalAdminPlaneProtocolControllerDatabaseURLSecretPathCandidate,
		databaseCAFile:              schema56PostgresExternalAdminPlaneProtocolControllerDatabaseCASecretPathCandidate,
		serverCertificateFile:       schema56PostgresExternalAdminPlaneProtocolControllerServerCertificateSecretPathCandidate,
		serverPrivateKeyFile:        schema56PostgresExternalAdminPlaneProtocolControllerServerPrivateKeySecretPathCandidate,
		clientCAFile:                schema56PostgresExternalAdminPlaneProtocolControllerClientCASecretPathCandidate,
		clientLeafSPKISHA256File:    schema56PostgresExternalAdminPlaneProtocolControllerClientPinSecretPathCandidate,
		externalAuthoritySHA256File: schema56PostgresExternalAdminPlaneProtocolControllerAuthoritySecretPathCandidate,
	}, nil
}

// This is the only ambient-environment reader for the controller candidate.
// The caller still supplies and therefore attests the non-root process UID.
func loadSchema56PostgresExternalAdminPlaneProtocolControllerProcessConfigFromEnvironmentCandidate(
	expectedUID uint32,
) (schema56PostgresExternalAdminPlaneProtocolControllerProcessConfigCandidate, error) {
	files, err := schema56PostgresExternalAdminPlaneProtocolControllerProcessFilesFromEnvironmentCandidate(os.Environ())
	if err != nil {
		return schema56PostgresExternalAdminPlaneProtocolControllerProcessConfigCandidate{}, err
	}
	return loadSchema56PostgresExternalAdminPlaneProtocolControllerProcessConfigCandidate(files, expectedUID)
}
