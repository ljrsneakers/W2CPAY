//go:build linux

package migration

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

// The production entry point is root-only and preserves the PostgreSQL-owned
// target's exact UID, GID and permission bits. It returns the bytes actually
// reopened after rename, not merely the requested input digest.
func schema56PostgresExternalAdminPlaneProtocolControllerHostAgentReplaceHBALinuxCandidate(
	path string,
	policy []byte,
	expectedPostgresUID uint32,
) ([sha256.Size]byte, error) {
	if os.Geteuid() != 0 || expectedPostgresUID == 0 {
		return [sha256.Size]byte{}, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	return schema56PostgresExternalAdminPlaneProtocolControllerHostAgentAtomicReplaceLinuxCandidate(
		path, policy, expectedPostgresUID,
	)
}

func schema56PostgresExternalAdminPlaneProtocolControllerHostAgentAtomicReplaceLinuxCandidate(
	path string,
	content []byte,
	expectedOwnerUID uint32,
) ([sha256.Size]byte, error) {
	if path == "" || !filepath.IsAbs(path) || filepath.Clean(path) != path ||
		filepath.Base(path) == "." || filepath.Base(path) == string(filepath.Separator) ||
		len(filepath.Base(path)) > 180 ||
		len(content) == 0 || len(content) > schema56PostgresExternalAdminPlaneProtocolControllerHostAgentHBAMaximumBytesCandidate ||
		content[len(content)-1] != '\n' || strings.IndexByte(string(content), 0) >= 0 {
		return [sha256.Size]byte{}, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	directory := filepath.Dir(path)
	base := filepath.Base(path)
	directoryFD, err := unix.Open(directory, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_DIRECTORY|unix.O_NOFOLLOW, 0)
	if err != nil {
		return [sha256.Size]byte{}, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	defer unix.Close(directoryFD)
	targetFD, err := unix.Openat(directoryFD, base, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return [sha256.Size]byte{}, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	var original unix.Stat_t
	if unix.Fstat(targetFD, &original) != nil || original.Mode&unix.S_IFMT != unix.S_IFREG ||
		original.Uid != expectedOwnerUID || original.Nlink != 1 ||
		(original.Mode&0o777 != 0o600 && original.Mode&0o777 != 0o640) {
		_ = unix.Close(targetFD)
		return [sha256.Size]byte{}, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	if unix.Close(targetFD) != nil {
		return [sha256.Size]byte{}, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	temporary, err := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentHBATemporaryNameCandidate(base)
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	temporaryFD, err := unix.Openat(
		directoryFD, temporary,
		unix.O_WRONLY|unix.O_CLOEXEC|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW,
		original.Mode&0o777,
	)
	if err != nil {
		return [sha256.Size]byte{}, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	temporaryPresent := true
	defer func() {
		_ = unix.Close(temporaryFD)
		if temporaryPresent {
			_ = unix.Unlinkat(directoryFD, temporary, 0)
		}
	}()
	if unix.Fchown(temporaryFD, int(original.Uid), int(original.Gid)) != nil ||
		unix.Fchmod(temporaryFD, original.Mode&0o777) != nil ||
		schema56PostgresExternalAdminPlaneProtocolControllerHostAgentWriteFDAllCandidate(temporaryFD, content) != nil ||
		unix.Fsync(temporaryFD) != nil {
		return [sha256.Size]byte{}, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	var temporaryStat unix.Stat_t
	if unix.Fstat(temporaryFD, &temporaryStat) != nil || temporaryStat.Mode&unix.S_IFMT != unix.S_IFREG ||
		temporaryStat.Uid != original.Uid || temporaryStat.Gid != original.Gid ||
		temporaryStat.Mode&0o777 != original.Mode&0o777 || temporaryStat.Nlink != 1 ||
		temporaryStat.Size != int64(len(content)) {
		return [sha256.Size]byte{}, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	var current unix.Stat_t
	if unix.Fstatat(directoryFD, base, &current, unix.AT_SYMLINK_NOFOLLOW) != nil ||
		current.Mode&unix.S_IFMT != unix.S_IFREG || current.Dev != original.Dev || current.Ino != original.Ino ||
		current.Uid != original.Uid || current.Gid != original.Gid || current.Mode != original.Mode ||
		current.Nlink != original.Nlink || current.Size != original.Size {
		return [sha256.Size]byte{}, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	if unix.Renameat(directoryFD, temporary, directoryFD, base) != nil {
		return [sha256.Size]byte{}, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	temporaryPresent = false
	if unix.Fsync(directoryFD) != nil {
		return [sha256.Size]byte{}, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	return schema56PostgresExternalAdminPlaneProtocolControllerHostAgentVerifyReplacedLinuxCandidate(
		directoryFD, base, content, original,
	)
}

func schema56PostgresExternalAdminPlaneProtocolControllerHostAgentVerifyReplacedLinuxCandidate(
	directoryFD int,
	base string,
	expected []byte,
	original unix.Stat_t,
) ([sha256.Size]byte, error) {
	fd, err := unix.Openat(directoryFD, base, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return [sha256.Size]byte{}, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	file := os.NewFile(uintptr(fd), base)
	if file == nil {
		_ = unix.Close(fd)
		return [sha256.Size]byte{}, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	defer file.Close()
	var replaced unix.Stat_t
	if unix.Fstat(fd, &replaced) != nil || replaced.Mode&unix.S_IFMT != unix.S_IFREG ||
		replaced.Uid != original.Uid || replaced.Gid != original.Gid ||
		replaced.Mode&0o777 != original.Mode&0o777 || replaced.Nlink != 1 ||
		replaced.Size != int64(len(expected)) || replaced.Ino == original.Ino {
		return [sha256.Size]byte{}, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	actual := make([]byte, len(expected))
	if _, err := file.ReadAt(actual, 0); err != nil || !bytes.Equal(actual, expected) {
		schema56PostgresExternalAdminPlaneWipeBytes(actual)
		return [sha256.Size]byte{}, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	digest := sha256.Sum256(actual)
	schema56PostgresExternalAdminPlaneWipeBytes(actual)
	return digest, nil
}

func schema56PostgresExternalAdminPlaneProtocolControllerHostAgentHBATemporaryNameCandidate(
	base string,
) (string, error) {
	var random [16]byte
	if _, err := rand.Read(random[:]); err != nil {
		return "", errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	return "." + base + ".w2cpay-schema56-" + hex.EncodeToString(random[:]) + ".tmp", nil
}

func schema56PostgresExternalAdminPlaneProtocolControllerHostAgentWriteFDAllCandidate(
	fd int,
	content []byte,
) error {
	for len(content) > 0 {
		written, err := unix.Write(fd, content)
		if err != nil || written <= 0 || written > len(content) {
			return errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
		}
		content = content[written:]
	}
	return nil
}
