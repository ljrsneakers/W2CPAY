//go:build linux

package migration

import (
	"context"
	"os"
)

// newSchema56PostgresExternalAdminPlaneProtocolControllerRemoteCurrentProcessCandidate
// is the Linux seam that owns the complete outbound remote-coordinator chain.
// It accepts no path, endpoint, identity or secret as an argument.
func newSchema56PostgresExternalAdminPlaneProtocolControllerRemoteCurrentProcessCandidate(
	ctx context.Context,
) (*schema56PostgresExternalAdminPlaneProtocolControllerRemoteProcessCandidate, error) {
	effectiveUID := os.Geteuid()
	if ctx == nil || ctx.Err() != nil || effectiveUID <= 0 {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerRemoteProcessCandidate
	}
	environment := os.Environ()
	processFiles, err := schema56PostgresExternalAdminPlaneProtocolControllerProcessFilesFromEnvironmentCandidate(
		environment,
	)
	if err != nil {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerRemoteProcessCandidate
	}
	remoteFiles, err := schema56PostgresExternalAdminPlaneProtocolControllerRemoteFilesFromEnvironmentCandidate(
		environment,
	)
	if err != nil || !schema56PostgresExternalAdminPlaneProtocolControllerRemoteFilesDisjointCandidate(
		processFiles, remoteFiles,
	) {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerRemoteProcessCandidate
	}
	processConfig, err := loadSchema56PostgresExternalAdminPlaneProtocolControllerProcessConfigCandidate(
		processFiles, uint32(effectiveUID),
	)
	if err != nil {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerRemoteProcessCandidate
	}
	remoteConfig, err := loadSchema56PostgresExternalAdminPlaneProtocolControllerRemoteConfigCandidate(
		remoteFiles, uint32(effectiveUID), processConfig.runtimeConfig.externalAuthoritySHA256,
	)
	if err != nil {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerRemoteProcessCandidate
	}
	return newSchema56PostgresExternalAdminPlaneProtocolControllerRemoteProcessCandidate(
		ctx, processConfig, remoteConfig,
	)
}

func schema56PostgresExternalAdminPlaneProtocolControllerRemoteFilesDisjointCandidate(
	processFiles schema56PostgresExternalAdminPlaneProtocolControllerProcessFilesCandidate,
	remoteFiles schema56PostgresExternalAdminPlaneProtocolControllerRemoteFilesCandidate,
) bool {
	paths := []string{
		processFiles.manifestFile,
		processFiles.databaseURLFile,
		processFiles.databaseCAFile,
		processFiles.serverCertificateFile,
		processFiles.serverPrivateKeyFile,
		processFiles.clientCAFile,
		processFiles.clientLeafSPKISHA256File,
		processFiles.externalAuthoritySHA256File,
		remoteFiles.manifestFile,
		remoteFiles.serverCAFile,
		remoteFiles.clientCertificateFile,
		remoteFiles.clientPrivateKeyFile,
		remoteFiles.serverLeafSPKISHA256File,
	}
	seen := make(map[string]struct{}, len(paths))
	for _, path := range paths {
		if path == "" {
			return false
		}
		if _, exists := seen[path]; exists {
			return false
		}
		seen[path] = struct{}{}
	}
	return true
}
