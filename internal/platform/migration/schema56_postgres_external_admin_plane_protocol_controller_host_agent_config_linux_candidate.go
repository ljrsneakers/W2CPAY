//go:build linux

package migration

import "os"

var schema56PostgresExternalAdminPlaneProtocolControllerHostAgentCurrentFilesCandidate = schema56PostgresExternalAdminPlaneProtocolControllerHostAgentFilesCandidate{
	manifestFile:        "/run/secrets/schema56_host_agent_manifest.json",
	databaseURLFile:     "/run/secrets/schema56_host_agent_database_url",
	databaseCAFile:      "/run/secrets/schema56_host_agent_database_ca.pem",
	hbaPolicyFile:       "/run/secrets/schema56_host_agent_closed_hba.conf",
	credentialDirectory: "/run/secrets/schema56_host_agent_credentials",
}

func loadSchema56PostgresExternalAdminPlaneProtocolControllerCurrentHostAgentConfigCandidate() (
	schema56PostgresExternalAdminPlaneProtocolControllerHostAgentConfigCandidate,
	error,
) {
	if os.Geteuid() != 0 {
		return schema56PostgresExternalAdminPlaneProtocolControllerHostAgentConfigCandidate{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	return loadSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentConfigCandidate(
		schema56PostgresExternalAdminPlaneProtocolControllerHostAgentCurrentFilesCandidate,
		0,
	)
}
