package migration

import "testing"

func TestSchema56PostgresExternalAdminPlaneProtocolControllerRemoteEnvironmentMapsOnlyFixedFiles(t *testing.T) {
	environment := []string{"PATH=/usr/bin", "HOME=/non-secret"}
	for _, item := range schema56PostgresExternalAdminPlaneProtocolControllerProcessEnvironmentCandidate {
		environment = append(environment, item.name+"="+item.path)
	}
	for _, item := range schema56PostgresExternalAdminPlaneProtocolControllerRemoteEnvironmentCandidate {
		environment = append(environment, item.name+"="+item.path)
	}
	if _, err := schema56PostgresExternalAdminPlaneProtocolControllerProcessFilesFromEnvironmentCandidate(
		environment,
	); err != nil {
		t.Fatalf("base environment rejected exact remote selectors: %v", err)
	}
	files, err := schema56PostgresExternalAdminPlaneProtocolControllerRemoteFilesFromEnvironmentCandidate(
		environment,
	)
	if err != nil {
		t.Fatal(err)
	}
	if files.manifestFile != schema56PostgresExternalAdminPlaneProtocolControllerRemoteManifestSecretPathCandidate ||
		files.serverCAFile != schema56PostgresExternalAdminPlaneProtocolControllerRemoteServerCASecretPathCandidate ||
		files.clientCertificateFile != schema56PostgresExternalAdminPlaneProtocolControllerRemoteClientCertificateSecretPathCandidate ||
		files.clientPrivateKeyFile != schema56PostgresExternalAdminPlaneProtocolControllerRemoteClientPrivateKeySecretPathCandidate ||
		files.serverLeafSPKISHA256File != schema56PostgresExternalAdminPlaneProtocolControllerRemoteServerPinSecretPathCandidate {
		t.Fatalf("unexpected remote file mapping: %#v", files)
	}
}

func TestSchema56PostgresExternalAdminPlaneProtocolControllerRemoteEnvironmentRejectsDrift(t *testing.T) {
	valid := func() []string {
		environment := make([]string, 0, len(schema56PostgresExternalAdminPlaneProtocolControllerRemoteEnvironmentCandidate))
		for _, item := range schema56PostgresExternalAdminPlaneProtocolControllerRemoteEnvironmentCandidate {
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
			return append(environment, "W2CPAY_SCHEMA56_CONTROLLER_REMOTE_ENDPOINT=https://secret")
		},
		"ambient libpq": func(environment []string) []string {
			return append(environment, "PGPASSWORD=attacker")
		},
		"malformed": func(environment []string) []string { return append(environment, "BROKEN") },
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := schema56PostgresExternalAdminPlaneProtocolControllerRemoteFilesFromEnvironmentCandidate(
				mutate(valid()),
			); err == nil {
				t.Fatal("remote environment accepted drift")
			}
		})
	}
}
