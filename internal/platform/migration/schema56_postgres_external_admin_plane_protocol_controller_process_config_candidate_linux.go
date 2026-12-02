//go:build linux

package migration

import (
	"io"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

func schema56PostgresExternalAdminPlaneProtocolControllerReadProtectedFileCandidate(
	path string,
	expectedUID uint32,
	maximum int64,
) ([]byte, error) {
	if path == "" || maximum <= 0 || !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerProcessConfigCandidate
	}
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerProcessConfigCandidate
	}
	file := os.NewFile(uintptr(fd), path)
	if file == nil {
		_ = unix.Close(fd)
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerProcessConfigCandidate
	}
	defer file.Close()
	var before unix.Stat_t
	if unix.Fstat(fd, &before) != nil || before.Mode&unix.S_IFMT != unix.S_IFREG ||
		before.Uid != expectedUID || before.Mode&0o777 != 0o600 || before.Nlink != 1 ||
		before.Size <= 0 || before.Size > maximum {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerProcessConfigCandidate
	}
	raw, err := io.ReadAll(io.LimitReader(file, maximum+1))
	if err != nil || len(raw) == 0 || int64(len(raw)) > maximum {
		schema56PostgresExternalAdminPlaneWipeBytes(raw)
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerProcessConfigCandidate
	}
	var after unix.Stat_t
	if unix.Fstat(fd, &after) != nil || before.Dev != after.Dev || before.Ino != after.Ino ||
		before.Uid != after.Uid || before.Mode != after.Mode || before.Nlink != after.Nlink ||
		before.Size != after.Size {
		schema56PostgresExternalAdminPlaneWipeBytes(raw)
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerProcessConfigCandidate
	}
	return raw, nil
}
