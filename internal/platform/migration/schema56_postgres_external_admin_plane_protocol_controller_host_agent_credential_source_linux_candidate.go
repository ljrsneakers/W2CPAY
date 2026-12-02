//go:build linux

package migration

import (
	"context"
	"io"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

type schema56PostgresExternalAdminPlaneProtocolControllerHostAgentCredentialFileSourceLinuxCandidate struct {
	directory   string
	expectedUID uint32
	roles       []string
}

func newSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCredentialFileSourceLinuxCandidate(
	directory string,
	expectedUID uint32,
	roles []string,
) (*schema56PostgresExternalAdminPlaneProtocolControllerHostAgentCredentialFileSourceLinuxCandidate, error) {
	if directory == "" || !filepath.IsAbs(directory) || filepath.Clean(directory) != directory || len(roles) == 0 || len(roles) > 32 {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	copyRoles := append([]string(nil), roles...)
	for index, role := range copyRoles {
		if role == "" || len(role) > 63 || !schema56DatabaseConnectionFenceIdentifierPattern.MatchString(role) ||
			(index > 0 && copyRoles[index-1] >= role) {
			return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
		}
	}
	return &schema56PostgresExternalAdminPlaneProtocolControllerHostAgentCredentialFileSourceLinuxCandidate{
		directory: directory, expectedUID: expectedUID, roles: copyRoles,
	}, nil
}

func (source *schema56PostgresExternalAdminPlaneProtocolControllerHostAgentCredentialFileSourceLinuxCandidate) loadSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCredentialsCandidate(
	_ context.Context,
) ([]schema56PostgresExternalAdminPlaneProtocolControllerHostAgentCredentialCandidate, error) {
	if source == nil || source.directory == "" || len(source.roles) == 0 {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	directoryFD, err := unix.Open(source.directory, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_DIRECTORY|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	defer unix.Close(directoryFD)
	var directoryStat unix.Stat_t
	if unix.Fstat(directoryFD, &directoryStat) != nil || directoryStat.Mode&unix.S_IFMT != unix.S_IFDIR ||
		directoryStat.Uid != source.expectedUID || directoryStat.Mode&0o777 != 0o700 {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	credentials := make([]schema56PostgresExternalAdminPlaneProtocolControllerHostAgentCredentialCandidate, 0, len(source.roles))
	for _, role := range source.roles {
		password, readErr := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentReadCredentialAtLinuxCandidate(
			directoryFD, role+".password", source.expectedUID,
		)
		if readErr != nil {
			schema56PostgresExternalAdminPlaneProtocolControllerHostAgentWipeCredentialsCandidate(credentials)
			return nil, readErr
		}
		credentials = append(credentials, schema56PostgresExternalAdminPlaneProtocolControllerHostAgentCredentialCandidate{
			role: role, password: password,
		})
	}
	return credentials, nil
}

func schema56PostgresExternalAdminPlaneProtocolControllerHostAgentReadCredentialAtLinuxCandidate(
	directoryFD int,
	name string,
	expectedUID uint32,
) ([]byte, error) {
	fd, err := unix.Openat(directoryFD, name, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	file := os.NewFile(uintptr(fd), name)
	if file == nil {
		_ = unix.Close(fd)
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	defer file.Close()
	var before unix.Stat_t
	if unix.Fstat(fd, &before) != nil || before.Mode&unix.S_IFMT != unix.S_IFREG || before.Uid != expectedUID ||
		before.Mode&0o777 != 0o600 || before.Nlink != 1 || before.Size < 32 || before.Size > 128 {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	raw, err := io.ReadAll(io.LimitReader(file, 129))
	if err != nil || len(raw) < 32 || len(raw) > 128 {
		schema56PostgresExternalAdminPlaneWipeBytes(raw)
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	var after unix.Stat_t
	if unix.Fstat(fd, &after) != nil || before.Dev != after.Dev || before.Ino != after.Ino || before.Mode != after.Mode ||
		before.Uid != after.Uid || before.Gid != after.Gid || before.Nlink != after.Nlink || before.Size != after.Size {
		schema56PostgresExternalAdminPlaneWipeBytes(raw)
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	return raw, nil
}
