package migration

import "testing"

func TestSchema56PostgresExternalAdminPlaneProtocolControllerProcessEnvironmentMapsOnlyFixedFiles(t *testing.T) {
	environment := []string{"PATH=/usr/bin", "HOME=/non-secret"}
	for _, item := range schema56PostgresExternalAdminPlaneProtocolControllerProcessEnvironmentCandidate {
		environment = append(environment, item.name+"="+item.path)
	}
	files, err := schema56PostgresExternalAdminPlaneProtocolControllerProcessFilesFromEnvironmentCandidate(environment)
	if err != nil {
		t.Fatal(err)
	}
	if files.manifestFile != schema56PostgresExternalAdminPlaneProtocolControllerManifestSecretPathCandidate ||
		files.databaseURLFile != schema56PostgresExternalAdminPlaneProtocolControllerDatabaseURLSecretPathCandidate ||
		files.databaseCAFile != schema56PostgresExternalAdminPlaneProtocolControllerDatabaseCASecretPathCandidate ||
		files.serverCertificateFile != schema56PostgresExternalAdminPlaneProtocolControllerServerCertificateSecretPathCandidate ||
		files.serverPrivateKeyFile != schema56PostgresExternalAdminPlaneProtocolControllerServerPrivateKeySecretPathCandidate ||
		files.clientCAFile != schema56PostgresExternalAdminPlaneProtocolControllerClientCASecretPathCandidate ||
		files.clientLeafSPKISHA256File != schema56PostgresExternalAdminPlaneProtocolControllerClientPinSecretPathCandidate ||
		files.externalAuthoritySHA256File != schema56PostgresExternalAdminPlaneProtocolControllerAuthoritySecretPathCandidate {
		t.Fatalf("unexpected controller process file mapping: %#v", files)
	}
}

func TestSchema56PostgresExternalAdminPlaneProtocolControllerProcessEnvironmentRefusesDrift(t *testing.T) {
	valid := func() []string {
		environment := make([]string, 0, len(schema56PostgresExternalAdminPlaneProtocolControllerProcessEnvironmentCandidate))
		for _, item := range schema56PostgresExternalAdminPlaneProtocolControllerProcessEnvironmentCandidate {
			environment = append(environment, item.name+"="+item.path)
		}
		return environment
	}
	for name, mutate := range map[string]func([]string) []string{
		"missing":   func(environment []string) []string { return environment[1:] },
		"duplicate": func(environment []string) []string { return append(environment, environment[0]) },
		"different path": func(environment []string) []string {
			environment[0] += ".other"
			return environment
		},
		"unknown managed": func(environment []string) []string {
			return append(environment, "W2CPAY_SCHEMA56_CONTROLLER_DATABASE_URL=secret")
		},
		"ambient libpq": func(environment []string) []string {
			return append(environment, "PGSERVICE=attacker")
		},
		"malformed": func(environment []string) []string { return append(environment, "BROKEN") },
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := schema56PostgresExternalAdminPlaneProtocolControllerProcessFilesFromEnvironmentCandidate(
				mutate(valid()),
			); err == nil {
				t.Fatal("controller process environment unexpectedly accepted drift")
			}
		})
	}
}
